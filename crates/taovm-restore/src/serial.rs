// @author kongweiguang
//!
//! 串口日志解析与恢复失败分类。
//!
//! 串口是 preview.3 唯一可靠的真实阶段来源；JSON 状态不能替代它。这里只读取
//! `serial.log`，保留原文在机器日志目录，不把整段 Apple 日志写进状态或 UI。失败
//! 分类严格沿用上游证据：只有“传输不完整 + splat 安装失败 + 拒绝/最终状态失败”
//! 同时出现才归为可重试的 transfer，其它拒绝与 FDR 失败一律不可自动重跑。

use crate::error::{Error, ErrorCode, Result};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;

/// 标准恢复完成标记。
pub const STOCK_COMPLETE_MARKER: &str =
    "INSTALL protocol complete; restart into recoveryOS (Stela)";
/// 开发恢复完成标记。preview.3 只认与本次恢复模式匹配的那一条。
pub const DEVELOPMENT_COMPLETE_MARKER: &str = "DEVELOPMENT INSTALL protocol complete; TSS enabled, FDR offline/unprovisioned; installed boot remains unqualified";
/// 传输中断的稳定文案，必须与上游 `transferFailure` 保持一致。
pub const TRANSFER_FAILURE_TEXT: &str =
    "ARM macOS SystemOS transfer incomplete; start the VM again to retry the restore";
/// FDR 拒绝的稳定文案。
pub const FDR_DENIED_TEXT: &str =
    "Apple denied device provisioning (FDR DeviceAuth). The ARM installation could not finish.";

/// 解析模式：恢复阶段按开发/标准区分完成标记；安装后按首次启动或设置助理解析。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SerialMode {
    Restore { development_restore: bool },
    FirstBoot,
    SetupAssistant,
}

/// 失败类别。`retryable` 与类别绑定，避免调用方把拒绝误当成传输中断。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SerialFailureKind {
    TransferIncomplete,
    FdrDenied,
    InstallRefused,
    FirmwareFatal,
    Unknown,
}

/// 可持久化的失败证据。消息已截断，完整原文仍在 serial.log。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerialFailure {
    pub kind: SerialFailureKind,
    pub message: String,
    pub retryable: bool,
    pub amr_error: Option<String>,
    pub checkpoint_failure: Option<String>,
}

/// 一次解析的完整进度。`percent=-1` 表示该阶段还没有可靠百分比（包括恢复阶段
/// 只看到 `image=unknown` 或普通遥测时）；调用方不得把负值当作 0%。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerialProgress {
    pub step: Option<String>,
    pub phase_key: String,
    pub percent: i32,
    pub image_done_mib: u64,
    pub image_total_mib: u64,
    pub image_percent: Option<u32>,
    pub user_percent: Option<u32>,
    pub elapsed_sec: Option<u64>,
    pub guest_mem_mib: Option<u64>,
    pub complete_marker_seen: bool,
    pub wrong_mode_marker_seen: bool,
    pub failure: Option<SerialFailure>,
    pub restart_code_15: bool,
    pub watchdog_reset: bool,
    pub power_off: bool,
    pub frame_ready: bool,
    pub language_or_setup_seen: bool,
    pub desktop_or_login_ready: bool,
    pub bundle_repair_seen: bool,
    pub bundle_repair_restart: bool,
    pub hard_fatal: Option<String>,
    pub install_refused: Option<String>,
    pub fdr_denied: bool,
    pub transfer_incomplete: bool,
    pub failed_splat: bool,
    pub amr_error: Option<String>,
    pub checkpoint_failure: Option<String>,
    pub summary_key: String,
    pub summary_en: String,
}

impl SerialProgress {
    /// 为指定模式创建初始进度；恢复阶段在出现真实用户/镜像百分比前保持未知
    /// (`-1`)，避免把 `image=unknown` 或普通串口遥测伪造成 0% 进度。
    pub fn new(mode: SerialMode) -> Self {
        let restore = matches!(mode, SerialMode::Restore { .. });
        Self {
            step: None,
            phase_key: if restore {
                "booting".to_string()
            } else {
                String::new()
            },
            percent: -1,
            image_done_mib: 0,
            image_total_mib: 0,
            image_percent: None,
            user_percent: None,
            elapsed_sec: None,
            guest_mem_mib: None,
            complete_marker_seen: false,
            wrong_mode_marker_seen: false,
            failure: None,
            restart_code_15: false,
            watchdog_reset: false,
            power_off: false,
            frame_ready: false,
            language_or_setup_seen: false,
            desktop_or_login_ready: false,
            bundle_repair_seen: false,
            bundle_repair_restart: false,
            hard_fatal: None,
            install_refused: None,
            fdr_denied: false,
            transfer_incomplete: false,
            failed_splat: false,
            amr_error: None,
            checkpoint_failure: None,
            summary_key: if restore {
                "restore_booting".to_string()
            } else if matches!(mode, SerialMode::FirstBoot) {
                "first_boot".to_string()
            } else {
                "setup_assistant_starting".to_string()
            },
            summary_en: if restore {
                "Starting the ARM recovery environment (no VM window opens during restore)"
                    .to_string()
            } else if matches!(mode, SerialMode::FirstBoot) {
                "First boot: preparing Metal graphics directories; restarts automatically"
                    .to_string()
            } else {
                "Starting installed macOS and opening the graphics window".to_string()
            },
        }
    }
}

/// 单行串口日志的硬上限（含换行）；超过时在固定内存内直接拒绝，避免损坏日志
/// 或超长无换行输出把解析器内存无限撑大。
const MAX_SERIAL_LINE_BYTES: usize = 4 * 1024 * 1024;

/// 从文件指定偏移读取新增完整行，返回进度与下一次读取偏移。偏移必须落在合法
/// 字节边界，且只在消费了完整换行行后推进；末尾未换行的片段保留在偏移处等待
/// 下一次分片补齐。文件被截断时拒绝继续，避免漏掉完成标记。
pub fn read_serial(path: &Path, offset: u64, mode: SerialMode) -> Result<(SerialProgress, u64)> {
    read_serial_from(path, offset, mode, None)
}

/// 增量读取串口并以上一轮进度为基线。只消费换行终止的完整行；末尾不完整行
/// 不推进偏移，下一次追加后缀时会从同一偏移重新读取完整行，避免分片的
/// `INSTALL PROGRESS` 或 `DeviceAuth get SCRT failed` 永远无法匹配。
pub fn read_serial_from(
    path: &Path,
    offset: u64,
    mode: SerialMode,
    previous: Option<&SerialProgress>,
) -> Result<(SerialProgress, u64)> {
    read_serial_internal(path, offset, mode, previous, false)
}

/// 进程已退出时的最终尾读：除完整行外也解析文件末尾没有换行的最后片段。
/// 只用于监督退出结算，常规轮询必须走 [`read_serial_from`] 以保留分片边界。
pub fn read_serial_tail_from(
    path: &Path,
    offset: u64,
    mode: SerialMode,
    previous: Option<&SerialProgress>,
) -> Result<(SerialProgress, u64)> {
    read_serial_internal(path, offset, mode, previous, true)
}

/// 文件读取统一实现。`include_final_tail` 仅在进程结束后为 true；常规增量轮询
/// 不消费不完整尾行，确保同一条日志行跨分片写入后仍可被完整解析。
fn read_serial_internal(
    path: &Path,
    offset: u64,
    mode: SerialMode,
    previous: Option<&SerialProgress>,
    include_final_tail: bool,
) -> Result<(SerialProgress, u64)> {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if offset > 0 {
                return Err(Error::new(
                    ErrorCode::SerialUnreadable,
                    format!(
                        "serial log {} disappeared after attempt started (offset {offset})",
                        path.display()
                    ),
                )
                .with_remediation("inspect the machine logs; do not reset the stage silently"));
            }
            return Ok((
                previous
                    .cloned()
                    .unwrap_or_else(|| SerialProgress::new(mode)),
                offset,
            ));
        }
        Err(e) => {
            return Err(Error::io(format!("stat serial log {}", path.display()), &e));
        }
    };
    if offset > metadata.len() {
        return Err(Error::new(
            ErrorCode::SerialUnreadable,
            format!(
                "serial log {} is shorter than the recorded offset {} (possibly rotated or truncated)",
                path.display(),
                offset
            ),
        )
        .with_remediation("inspect the machine logs; do not reset the stage silently"));
    }
    let mut file = File::open(path)
        .map_err(|e| Error::io(format!("open serial log {}", path.display()), &e))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| Error::io(format!("seek serial log {}", path.display()), &e))?;
    let mut reader = BufReader::with_capacity(128 * 1024, file);
    let mut parser = match previous {
        Some(progress) => Parser::from_progress(mode, progress),
        None => Parser::new(mode),
    };
    let mut next_offset = offset;
    let mut line = Vec::new();
    loop {
        line.clear();
        let (read, complete) = read_line_bounded(&mut reader, &mut line, MAX_SERIAL_LINE_BYTES)?;
        if read == 0 {
            break;
        }
        if !complete && !include_final_tail {
            // 保留未换行尾行给下一次轮询；偏移不前进，不让半行证据被消费。
            break;
        }
        next_offset += read as u64;
        parser.observe_bytes(&line);
    }
    Ok((parser.finish(), next_offset))
}

/// 从内存解析，供可复验的 replay 与单元测试使用；不接触真实日志。
pub fn parse_serial_bytes(bytes: &[u8], mode: SerialMode) -> SerialProgress {
    parse_serial_bytes_from(bytes, mode, None)
}

/// 以已有进度为基线解析一段完整字节；用于回归增量块和独立 replay 的等价性。
pub fn parse_serial_bytes_from(
    bytes: &[u8],
    mode: SerialMode,
    previous: Option<&SerialProgress>,
) -> SerialProgress {
    let mut parser = match previous {
        Some(progress) => Parser::from_progress(mode, progress),
        None => Parser::new(mode),
    };
    for line in bytes.split(|byte| *byte == b'\n') {
        parser.observe_bytes(line);
    }
    parser.finish()
}

/// 合并同一阶段/尝试的两次进度观察。阶段/尝试切换必须由调用方清空旧值后再用，
/// 本函数只防止同一阶段内旧消息、普通遥测或后续块把已确认的阶段、百分比与
/// 失败/完成证据回退或冲掉；`GUEST|` 等前缀不改变证据分类。
pub fn merge_progress(
    mode: SerialMode,
    previous: &SerialProgress,
    incoming: &SerialProgress,
) -> SerialProgress {
    let restore = matches!(mode, SerialMode::Restore { .. });
    let mut merged = previous.clone();
    merged.guest_mem_mib = incoming.guest_mem_mib.or(previous.guest_mem_mib);
    merged.complete_marker_seen = previous.complete_marker_seen || incoming.complete_marker_seen;
    merged.wrong_mode_marker_seen =
        previous.wrong_mode_marker_seen || incoming.wrong_mode_marker_seen;
    merged.restart_code_15 = previous.restart_code_15 || incoming.restart_code_15;
    merged.watchdog_reset = previous.watchdog_reset || incoming.watchdog_reset;
    merged.power_off = previous.power_off || incoming.power_off;
    merged.frame_ready = previous.frame_ready || incoming.frame_ready;
    merged.language_or_setup_seen =
        previous.language_or_setup_seen || incoming.language_or_setup_seen;
    merged.desktop_or_login_ready =
        previous.desktop_or_login_ready || incoming.desktop_or_login_ready;
    merged.bundle_repair_seen = previous.bundle_repair_seen || incoming.bundle_repair_seen;
    merged.bundle_repair_restart = previous.bundle_repair_restart || incoming.bundle_repair_restart;
    merged.hard_fatal = previous
        .hard_fatal
        .clone()
        .or_else(|| incoming.hard_fatal.clone());
    merged.install_refused = previous
        .install_refused
        .clone()
        .or_else(|| incoming.install_refused.clone());
    merged.fdr_denied = previous.fdr_denied || incoming.fdr_denied;
    merged.transfer_incomplete = previous.transfer_incomplete || incoming.transfer_incomplete;
    merged.failed_splat = previous.failed_splat || incoming.failed_splat;
    merged.amr_error = previous
        .amr_error
        .clone()
        .or_else(|| incoming.amr_error.clone());
    merged.checkpoint_failure = previous
        .checkpoint_failure
        .clone()
        .or_else(|| incoming.checkpoint_failure.clone());

    if restore {
        merged.elapsed_sec = max_option(previous.elapsed_sec, incoming.elapsed_sec);
        merged.user_percent = max_option(previous.user_percent, incoming.user_percent);
        let use_incoming_image = match (previous.image_percent, incoming.image_percent) {
            (None, Some(_)) => true,
            (Some(prev), Some(next)) => {
                next > prev || (next == prev && incoming.image_done_mib >= previous.image_done_mib)
            }
            _ => false,
        };
        if use_incoming_image {
            merged.image_done_mib = incoming.image_done_mib;
            merged.image_total_mib = incoming.image_total_mib;
            merged.image_percent = incoming.image_percent;
        }
        let previous_rank = restore_phase_rank(&previous.phase_key);
        let incoming_rank = restore_phase_rank(&incoming.phase_key);
        let stale_by_elapsed = matches!(
            (incoming.elapsed_sec, previous.elapsed_sec),
            (Some(incoming), Some(previous)) if incoming < previous
        );
        let stale_at_same_time =
            matches!(
                (incoming.elapsed_sec, previous.elapsed_sec),
                (Some(incoming), Some(previous)) if incoming == previous
            ) && earlier_known_format_step(previous.step.as_deref(), incoming.step.as_deref());
        if !stale_by_elapsed
            && !stale_at_same_time
            && (incoming_rank > previous_rank
                || (incoming_rank == previous_rank && incoming.step.is_some()))
        {
            if !incoming.phase_key.is_empty() {
                merged.phase_key = incoming.phase_key.clone();
            }
            if incoming.step.is_some() {
                merged.step = incoming.step.clone();
            }
        }
    } else {
        if merged.bundle_repair_restart {
            merged.phase_key = "bundle_repair".to_string();
            merged.step = Some("bundle_repair_restarting".to_string());
        } else if merged.bundle_repair_seen {
            merged.phase_key = "bundle_repair".to_string();
            if merged.step.is_none() {
                merged.step = Some("bundle_repair".to_string());
            }
        } else if !incoming.phase_key.is_empty() {
            merged.phase_key = incoming.phase_key.clone();
        }
        if incoming.step.is_some() && !merged.bundle_repair_restart {
            merged.step = incoming.step.clone();
        }
        if incoming.percent >= 0 {
            merged.percent = incoming.percent;
        }
    }
    finalize_progress(merged, mode)
}

/// 判断新的累计进度是否比旧进度产生了需要持久化的变化。耗时和来宾内存只是
/// 普通遥测，更新它们不应周期性重写状态文件或追加 `serial_progress` 事件。
pub fn progress_has_meaningful_change(
    previous: Option<&SerialProgress>,
    current: &SerialProgress,
) -> bool {
    let Some(previous) = previous else {
        return !is_empty_progress(current);
    };
    previous.step != current.step
        || previous.phase_key != current.phase_key
        || previous.percent != current.percent
        || previous.image_done_mib != current.image_done_mib
        || previous.image_total_mib != current.image_total_mib
        || previous.image_percent != current.image_percent
        || previous.user_percent != current.user_percent
        || previous.complete_marker_seen != current.complete_marker_seen
        || previous.wrong_mode_marker_seen != current.wrong_mode_marker_seen
        || previous.failure != current.failure
        || previous.restart_code_15 != current.restart_code_15
        || previous.watchdog_reset != current.watchdog_reset
        || previous.power_off != current.power_off
        || previous.frame_ready != current.frame_ready
        || previous.language_or_setup_seen != current.language_or_setup_seen
        || previous.desktop_or_login_ready != current.desktop_or_login_ready
        || previous.bundle_repair_seen != current.bundle_repair_seen
        || previous.bundle_repair_restart != current.bundle_repair_restart
        || previous.hard_fatal != current.hard_fatal
        || previous.install_refused != current.install_refused
        || previous.fdr_denied != current.fdr_denied
        || previous.transfer_incomplete != current.transfer_incomplete
        || previous.failed_splat != current.failed_splat
        || previous.amr_error != current.amr_error
        || previous.checkpoint_failure != current.checkpoint_failure
}

/// 只把单调的阶段、有效数字或一次性的安装标记当作超时续期证据；耗时、内存、
/// 未知步骤和反复打印同一行都不能证明安装正在前进。
pub(crate) fn progress_advances(
    mode: SerialMode,
    previous: Option<&SerialProgress>,
    current: &SerialProgress,
) -> bool {
    let initial = SerialProgress::new(mode);
    let previous = previous.unwrap_or(&initial);
    let image_advanced = current.image_total_mib > 0
        && current.image_done_mib <= current.image_total_mib
        && current.image_percent.is_some_and(|percent| percent <= 100)
        && (previous.image_total_mib == 0 || current.image_total_mib == previous.image_total_mib)
        && current.image_done_mib > previous.image_done_mib;
    image_advanced
        || current.user_percent.unwrap_or(0) > previous.user_percent.unwrap_or(0)
        || restore_phase_rank(&current.phase_key) > restore_phase_rank(&previous.phase_key)
        || (current.phase_key == "booting_macos" && previous.phase_key.is_empty())
        || (current.bundle_repair_seen && !previous.bundle_repair_seen)
        || (current.bundle_repair_restart && !previous.bundle_repair_restart)
        || (current.frame_ready && !previous.frame_ready)
        || (current.language_or_setup_seen && !previous.language_or_setup_seen)
        || (current.desktop_or_login_ready && !previous.desktop_or_login_ready)
        || (current.complete_marker_seen && !previous.complete_marker_seen)
}

/// 没有任何安装证据的初始进度（或只带 `guest_mem_mib` 等遥测的块）不应触发落盘。
fn is_empty_progress(progress: &SerialProgress) -> bool {
    progress.step.is_none()
        && progress.percent < 0
        && (progress.phase_key.is_empty() || progress.phase_key == "booting")
        && progress.image_done_mib == 0
        && progress.image_total_mib == 0
        && progress.image_percent.is_none()
        && progress.user_percent.is_none()
        && progress.elapsed_sec.is_none()
        && !progress.complete_marker_seen
        && !progress.wrong_mode_marker_seen
        && progress.failure.is_none()
        && !progress.restart_code_15
        && !progress.watchdog_reset
        && !progress.power_off
        && !progress.frame_ready
        && !progress.language_or_setup_seen
        && !progress.desktop_or_login_ready
        && !progress.bundle_repair_seen
        && !progress.bundle_repair_restart
        && progress.hard_fatal.is_none()
        && progress.install_refused.is_none()
        && !progress.fdr_denied
        && !progress.transfer_incomplete
        && !progress.failed_splat
        && progress.amr_error.is_none()
        && progress.checkpoint_failure.is_none()
}

/// 取两个可选数值中的较大者，用于百分比/耗时等只能单调推进的字段。
fn max_option<T: Ord + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

/// 有界逐行读取：返回 `(读取字节数, 是否遇到换行)`。逐块从 BufRead 填充，
/// 任何时刻 line 长度不超过 `max_bytes`；超长行在越过上限前立即拒绝，而不是
/// 先整行读入再检查，避免无换行超长输出造成无界内存占用。
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<(usize, bool)> {
    let mut read = 0usize;
    loop {
        let available = reader.fill_buf().map_err(|e| {
            Error::new(
                ErrorCode::SerialUnreadable,
                format!("read serial line: {e}"),
            )
        })?;
        if available.is_empty() {
            return Ok((read, false));
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(available.len(), |index| index + 1);
        let remaining = max_bytes.saturating_sub(line.len());
        if take > remaining {
            return Err(Error::new(
                ErrorCode::SerialUnreadable,
                format!("serial line exceeds {max_bytes} bytes"),
            ));
        }
        line.extend_from_slice(&available[..take]);
        let complete = newline.is_some();
        reader.consume(take);
        read += take;
        if complete {
            return Ok((read, true));
        }
    }
}

/// 内部增量解析器。只保留少量标记和计数，状态大小与日志总长度无关。
struct Parser {
    mode: SerialMode,
    progress: SerialProgress,
    user_percent: Option<u32>,
    image_percent: Option<u32>,
}

impl Parser {
    /// 初始化与模式匹配的进度对象；恢复模式会记录期望的完成标记。
    fn new(mode: SerialMode) -> Self {
        Self {
            mode,
            progress: SerialProgress::new(mode),
            user_percent: None,
            image_percent: None,
        }
    }

    /// 以同一阶段/尝试的上一轮进度为基线解析新增行。普通遥测块没有识别到的
    /// 标记时保留旧阶段、步骤、百分比与失败/完成证据，避免回到默认 booting。
    fn from_progress(mode: SerialMode, previous: &SerialProgress) -> Self {
        Self {
            mode,
            progress: previous.clone(),
            user_percent: previous.user_percent,
            image_percent: previous.image_percent,
        }
    }

    /// 处理一行原始字节：去 ANSI、去 CR、按模式提取标记，最后统一分类失败。
    fn observe_bytes(&mut self, raw: &[u8]) {
        let cleaned = strip_ansi(raw);
        let line = String::from_utf8_lossy(&cleaned);
        let line = line.trim();
        if line.is_empty() {
            return;
        }
        self.observe_line(line);
    }

    /// 单行语义解析。顺序刻意先收集原始证据，再在 `finish` 中分类，避免先到的
    /// 普通行覆盖后到的致命标记。
    fn observe_line(&mut self, line: &str) {
        if let Some(rest) = line.strip_prefix("HOST MEMORY ")
            && let Some(value) = find_guest_memory_mib(rest)
        {
            self.progress.guest_mem_mib = Some(value);
        }
        if line.contains("STELA FATAL") {
            self.progress.hard_fatal = Some(concise(line));
        }
        if line.contains("INSTALL REFUSED") {
            self.progress.install_refused = Some(concise(line));
            // 上游把 INSTALL REFUSED 同时写成 hardFatal；保留这个兼容行为，
            // 否则开发恢复的拒绝会被漏判。
            self.progress.hard_fatal = Some(format!("ARM macOS restore refused: {line}"));
        }
        if line.contains("DeviceAuth get SCRT failed") {
            self.progress.fdr_denied = true;
        }
        if line.contains("Transfer: incomplete - received") {
            self.progress.transfer_incomplete = true;
        }
        if line.contains("failed to install splat") {
            self.progress.failed_splat = true;
        }
        if line.contains("STELA RESTART code=0x15") {
            self.progress.restart_code_15 = true;
        }
        if let Some(code) = parse_non_zero_amr_error(line) {
            self.progress.amr_error = Some(code);
        }
        if let Some(code) = parse_checkpoint_failure(line) {
            self.progress.checkpoint_failure = Some(code);
        }

        match self.mode {
            SerialMode::Restore {
                development_restore,
            } => {
                self.observe_restore_line(line, development_restore);
            }
            SerialMode::FirstBoot | SerialMode::SetupAssistant => {
                self.observe_installed_line(line);
            }
        }
    }

    /// 恢复阶段的标记：完成标记、INSTALL STAGE/INSTALL PROGRESS、镜像/用户进度、
    /// 安装器细节。`STEP DETAIL` 只作补充，结构化步骤行与阶段升级优先；旧消息
    /// 或普通遥测不能把阶段/步骤/百分比改回去。
    fn observe_restore_line(&mut self, line: &str, development_restore: bool) {
        let view = line
            .strip_prefix("GUEST|")
            .map(str::trim_start)
            .unwrap_or(line);
        let expected = if development_restore {
            DEVELOPMENT_COMPLETE_MARKER
        } else {
            STOCK_COMPLETE_MARKER
        };
        let wrong = if development_restore {
            STOCK_COMPLETE_MARKER
        } else {
            DEVELOPMENT_COMPLETE_MARKER
        };
        if view == expected {
            self.progress.complete_marker_seen = true;
        }
        if view == wrong {
            self.progress.wrong_mode_marker_seen = true;
        }
        if let Some(stage) = parse_install_stage(view) {
            // 同一尝试内耗时是单调时间证据；较低 elapsed 的旧步骤/旧阶段消息
            // 直接忽略，不能覆盖当前 step、阶段或镜像/耗时证据。
            let stale_by_elapsed = matches!(
                (stage.elapsed_sec, self.progress.elapsed_sec),
                (Some(incoming), Some(current)) if incoming < current
            );
            let stale_at_same_time =
                matches!(
                    (stage.elapsed_sec, self.progress.elapsed_sec),
                    (Some(incoming), Some(current)) if incoming == current
                ) && earlier_known_format_step(self.progress.step.as_deref(), Some(&stage.step));
            if stale_by_elapsed || stale_at_same_time {
                return;
            }
            if self.apply_restore_step(&stage.step, true) {
                if let Some(elapsed) = stage.elapsed_sec {
                    self.progress.elapsed_sec =
                        max_option(self.progress.elapsed_sec, Some(elapsed));
                }
                if let Some((done, total, percent)) = stage.image {
                    let image_should_advance =
                        self.image_percent.is_none_or(|current| percent >= current);
                    if image_should_advance {
                        self.progress.image_done_mib = done;
                        self.progress.image_total_mib = total;
                        self.progress.image_percent = Some(percent);
                        self.image_percent = Some(percent);
                    }
                }
            }
            return;
        }
        if let Some(value) = parse_user_progress(view) {
            self.user_percent = Some(
                self.user_percent
                    .map_or(value, |current| current.max(value)),
            );
            self.progress.user_percent = self.user_percent;
            return;
        }
        if let Some(detail) = view.strip_prefix("STEP DETAIL installer:") {
            let detail = clean_installer_detail(detail);
            if !detail.is_empty() {
                self.apply_restore_step(&detail, false);
            }
        }
    }

    /// 在同一恢复尝试内应用结构化步骤或细节分类：已知阶段只允许单调前进；
    /// 未知步骤显式保留原始标识但不改动最后已知阶段（不能把它当 booting 旧阶段
    /// 拒绝，也不能伪造新阶段进度）；`STEP DETAIL` 仅在尚无步骤时补全。
    fn apply_restore_step(&mut self, step: &str, structured: bool) -> bool {
        let raw_step = step.trim();
        let Some(phase) = classify_known_restore_phase(raw_step) else {
            if structured {
                if !raw_step.is_empty() {
                    self.progress.step = Some(raw_step.to_string());
                }
                return true;
            }
            if self.progress.step.is_none() && !raw_step.is_empty() {
                self.progress.step = Some(raw_step.to_string());
            }
            return false;
        };
        let current_rank = restore_phase_rank(&self.progress.phase_key);
        let new_rank = restore_phase_rank(phase);
        if new_rank < current_rank {
            return false;
        }
        if (structured || self.progress.step.is_none()) && !step.is_empty() {
            self.progress.step = Some(step.to_string());
        }
        if self.progress.phase_key.is_empty()
            || new_rank > current_rank
            || structured
            || (phase != "booting" && self.progress.phase_key == "booting")
        {
            self.progress.phase_key = phase.to_string();
        }
        true
    }

    /// 安装后阶段的标记：Metal 修复、首次启动重启、图形帧、Finder/设置助理。
    /// 与恢复阶段相同，`GUEST|` 前缀不影响分类，且已到达的修复/重启/帧证据
    /// 不会被后续普通遥测块重置。
    fn observe_installed_line(&mut self, line: &str) {
        let view = line
            .strip_prefix("GUEST|")
            .map(str::trim_start)
            .unwrap_or(line);
        if view.starts_with("BOOT macOS, single-user to repair the Metal plugin") {
            self.progress.phase_key = "bundle_repair".to_string();
            self.progress.step = Some("bundle_repair".to_string());
            self.progress.bundle_repair_seen = true;
        } else if line.contains("BUNDLE REPAIR directories created; restarting") {
            self.progress.phase_key = "bundle_repair".to_string();
            self.progress.step = Some("bundle_repair_restarting".to_string());
            self.progress.bundle_repair_restart = true;
        } else if view.starts_with("BOOT macOS (") && self.progress.phase_key.is_empty() {
            self.progress.phase_key = "booting_macos".to_string();
        }
        if line.contains("STOP reset: Restart: apple-wdt:") {
            self.progress.watchdog_reset = true;
        }
        if line.starts_with("STELA POWER-OFF code=0x17") || line.contains("STOP reset: PowerOff:") {
            self.progress.power_off = true;
        }
        if let Some(shown) = parse_reims_present(line)
            && shown > 0
        {
            self.progress.frame_ready = true;
        }
        if line.contains("RGFX: newUserClient") {
            if line.contains("from Language Chooser[") || line.contains("from Setup Assistant[") {
                self.progress.language_or_setup_seen = true;
            } else if line.contains("from Finder[")
                || (line.contains("from SecurityAgent[") && !self.progress.language_or_setup_seen)
            {
                self.progress.desktop_or_login_ready = true;
            }
        }
    }

    /// 完成百分比、失败分类与摘要。百分比映射沿用上游：只有真实用户进度或
    /// 数字镜像进度存在时才计算百分比，否则保持 `-1`；完成标记出现前不显示 100%。
    fn finish(self) -> SerialProgress {
        finalize_progress(self.progress, self.mode)
    }
}

/// 按模式收尾进度：计算可信百分比（无证据保持 `-1`）、分类失败并生成摘要。
/// 合并/解析/状态提交共用同一收尾，避免不同入口出现 0% 或失败丢失的分歧。
fn finalize_progress(mut progress: SerialProgress, mode: SerialMode) -> SerialProgress {
    if matches!(mode, SerialMode::Restore { .. }) {
        // 保留已提交的可靠百分比下限：用户进度越过 24% 或后续旧消息/未知
        // 字段出现时，已到达的镜像映射百分比不能回退。没有百分比证据的旧
        // 占位值不参与下限，避免把未知重新变成 0%。
        let percent_floor = progress.percent;
        let has_percent_evidence =
            progress.user_percent.is_some() || progress.image_percent.is_some();
        let mut percent = match (progress.user_percent, progress.image_percent) {
            (Some(user), _) => Some(user as i32),
            (None, Some(_)) => Some(0),
            (None, None) => None,
        };
        if let Some(image) = progress.image_percent
            && image > 0
            && progress.user_percent.unwrap_or(0) <= 24
        {
            let mapped = 24 + (image * 61) / 100;
            percent = Some(percent.map_or(mapped as i32, |current| current.max(mapped as i32)));
        }
        if progress.complete_marker_seen {
            percent = Some(100);
        } else {
            if let Some(value) = percent.as_mut()
                && *value >= 100
            {
                *value = 99;
            }
            if has_percent_evidence && percent_floor >= 0 {
                let floor = percent_floor.min(99);
                percent = Some(percent.map_or(floor, |current| current.max(floor)));
            }
        }
        progress.percent = percent.map_or(-1, |value| value.clamp(0, 100));
    }
    progress.failure = classify_failure(&progress, mode);
    let (summary_key, summary_en) = summarize(&progress, mode);
    progress.summary_key = summary_key.to_string();
    progress.summary_en = summary_en;
    progress
}

/// 按上游证据顺序分类失败。恢复完成标记出现后不再追认传输失败，避免把已完成的
/// 安装误报为需要重跑。
fn classify_failure(progress: &SerialProgress, mode: SerialMode) -> Option<SerialFailure> {
    let restore = matches!(mode, SerialMode::Restore { .. });
    let development = matches!(
        mode,
        SerialMode::Restore {
            development_restore: true
        }
    );
    if restore && progress.complete_marker_seen {
        return None;
    }
    if restore
        && progress.transfer_incomplete
        && progress.failed_splat
        && progress
            .amr_error
            .as_deref()
            .is_none_or(|code| code == "100")
        && evidence_matches_transfer_refusal(progress)
    {
        return Some(SerialFailure {
            kind: SerialFailureKind::TransferIncomplete,
            message: TRANSFER_FAILURE_TEXT.to_string(),
            retryable: true,
            amr_error: progress.amr_error.clone(),
            checkpoint_failure: progress.checkpoint_failure.clone(),
        });
    }
    if restore && !development && progress.fdr_denied {
        return Some(fdr_failure(progress));
    }
    if progress.install_refused.is_some()
        || (restore && !development && progress.amr_error.is_some())
    {
        return Some(refused_failure(progress));
    }
    if let Some(fatal) = &progress.hard_fatal {
        if fatal.starts_with("ARM macOS restore refused:") {
            return Some(refused_failure(progress));
        }
        return Some(firmware_failure(fatal, progress));
    }
    if progress.fdr_denied && !progress.complete_marker_seen && (!restore || !development) {
        return Some(fdr_failure(progress));
    }
    None
}

/// transfer 的严格证据：必须同时是拒绝/最终状态失败，不能把无关 FATAL 当成可重试。
fn evidence_matches_transfer_refusal(progress: &SerialProgress) -> bool {
    // install_refused 仅由实际包含 INSTALL REFUSED 的串口行写入；前缀
    // "ARM macOS restore refused:" 属于 hard_fatal，不能拿来检验原始字段。
    let refused = progress.install_refused.is_some();
    let fatal_suffix = progress.hard_fatal.as_deref().is_some_and(|line| {
        line.ends_with("STELA FATAL the development install failed: device final status is failure")
            || line.ends_with("STELA FATAL the install failed: device final status is failure")
    });
    refused || fatal_suffix
}

/// 构造 FDR 失败；不可重试，必须由用户处理 Apple 设备配置/许可。
fn fdr_failure(progress: &SerialProgress) -> SerialFailure {
    SerialFailure {
        kind: SerialFailureKind::FdrDenied,
        message: FDR_DENIED_TEXT.to_string(),
        retryable: false,
        amr_error: progress.amr_error.clone(),
        checkpoint_failure: progress.checkpoint_failure.clone(),
    }
}

/// 构造标准恢复拒绝失败；保留 AMRError/checkpoint 码供诊断，不把成因写成定论。
fn refused_failure(progress: &SerialProgress) -> SerialFailure {
    let code = progress
        .amr_error
        .clone()
        .or_else(|| progress.checkpoint_failure.clone())
        .unwrap_or_else(|| "unknown".to_string());
    let message = if code == "unknown" {
        "Apple's restore service refused this virtual device in this attempt; inspect serial.log before drawing a cause".to_string()
    } else {
        format!(
            "Apple's restore service refused this virtual device in this attempt (restore error {code}); inspect serial.log; this is not a universal standard-restore result"
        )
    };
    SerialFailure {
        kind: SerialFailureKind::InstallRefused,
        message,
        retryable: false,
        amr_error: progress.amr_error.clone(),
        checkpoint_failure: progress.checkpoint_failure.clone(),
    }
}

/// 构造固件致命失败；保留截断后的原文，完整日志仍在 serial.log。
fn firmware_failure(fatal: &str, progress: &SerialProgress) -> SerialFailure {
    SerialFailure {
        kind: SerialFailureKind::FirmwareFatal,
        message: concise(fatal),
        retryable: false,
        amr_error: progress.amr_error.clone(),
        checkpoint_failure: progress.checkpoint_failure.clone(),
    }
}

/// 生成稳定摘要键与英文文案；UI 可按键本地化，调用方直接显示英文。
fn summarize(progress: &SerialProgress, mode: SerialMode) -> (&'static str, String) {
    match mode {
        SerialMode::Restore { .. } => {
            if progress.complete_marker_seen {
                return (
                    "restore_complete",
                    "System restore complete; restarting automatically to configure graphics"
                        .to_string(),
                );
            }
            match progress.phase_key.as_str() {
                "formatting" => (
                    "restore_formatting",
                    "Partitioning and formatting the virtual system disk".to_string(),
                ),
                "writing_image" => {
                    if progress.image_total_mib > 0 {
                        (
                            "restore_writing_image",
                            format!(
                                "Writing the macOS system image ({} / {} MiB)",
                                progress.image_done_mib, progress.image_total_mib
                            ),
                        )
                    } else {
                        (
                            "restore_writing_image",
                            "Writing the macOS system image".to_string(),
                        )
                    }
                }
                "boot_policy" => (
                    "restore_boot_policy",
                    "Building boot policies and the recovery volume".to_string(),
                ),
                "sealing" => (
                    "restore_sealing",
                    "Sealing the system volume and creating the system snapshot".to_string(),
                ),
                _ => (
                    "restore_booting",
                    "Starting the ARM recovery environment (no VM window opens during restore)"
                        .to_string(),
                ),
            }
        }
        SerialMode::FirstBoot => {
            if progress.bundle_repair_restart {
                (
                    "first_boot_restarting",
                    "Graphics bundle ready; restarting automatically into macOS Setup Assistant"
                        .to_string(),
                )
            } else {
                (
                    "first_boot",
                    "First boot: preparing Metal graphics directories; restarts automatically"
                        .to_string(),
                )
            }
        }
        SerialMode::SetupAssistant => {
            if progress.desktop_or_login_ready {
                ("ready", "System ready".to_string())
            } else if progress.frame_ready {
                (
                    "setup_assistant_ready",
                    "Finish Setup Assistant in the VM window".to_string(),
                )
            } else {
                (
                    "setup_assistant_starting",
                    "Starting installed macOS and opening the graphics window".to_string(),
                )
            }
        }
    }
}

/// 解析 `INSTALL STAGE step=... elapsed=... s image=...` 与
/// `INSTALL PROGRESS step=... image=unknown rate=unknown eta=unknown elapsed=14 min`。
/// 返回步骤、换算后的秒耗时和可选的数字镜像进度；`unknown` 字段保留为空，不猜值。
struct InstallStageLine {
    step: String,
    elapsed_sec: Option<u64>,
    image: Option<(u64, u64, u32)>,
}

/// 从一行提取结构化安装进度字段；不使用正则，避免额外依赖与回溯风险。
fn parse_install_stage(line: &str) -> Option<InstallStageLine> {
    let rest = line
        .strip_prefix("INSTALL STAGE ")
        .or_else(|| line.strip_prefix("INSTALL PROGRESS "))?;
    let step = field_value(rest, "step=")?.to_string();
    let elapsed_sec = parse_elapsed_seconds(rest);
    let image = field_value_rest(rest, "image=").and_then(|value| {
        // unknown 是镜像字段的值，而不是后面其他字段中偶然出现的数字进度。
        (value.split_whitespace().next() != Some("unknown"))
            .then(|| parse_image_progress(value))
            .flatten()
    });
    Some(InstallStageLine {
        step,
        elapsed_sec,
        image,
    })
}

/// 解析 `elapsed=<num> <unit>`，兼容秒与分钟（上游新格式用 `elapsed=14 min`），
/// 统一保存为秒；未知单位返回 None 而不是按秒误读。
fn parse_elapsed_seconds(line: &str) -> Option<u64> {
    let marker = "elapsed=";
    let start = line.find(marker)? + marker.len();
    let rest = &line[start..];
    let digits_end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if digits_end == 0 {
        return None;
    }
    let value = rest[..digits_end].parse::<u64>().ok()?;
    let after = rest[digits_end..].trim_start();
    let unit: String = after
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    let multiplier = match unit.to_ascii_lowercase().as_str() {
        "" | "s" | "sec" | "secs" | "second" | "seconds" => 1,
        "m" | "min" | "mins" | "minute" | "minutes" => 60,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3600,
        _ => return None,
    };
    value.checked_mul(multiplier)
}

/// 取 `key=value` 中到下一个空白为止的值。
fn field_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let start = line.find(key)? + key.len();
    let rest = &line[start..];
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    Some(&rest[..end])
}

/// 取 `key=` 之后到行尾的剩余文本，用于 image 字段中的空格分隔内容。
fn field_value_rest<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let start = line.find(key)? + key.len();
    Some(line[start..].trim())
}

/// 解析 `123/456 MiB (7%)`。容忍前后空白；任何缺项都返回 None。
fn parse_image_progress(value: &str) -> Option<(u64, u64, u32)> {
    let (counts, _) = value.split_once(" MiB (")?;
    let (done, total) = counts.rsplit_once('/')?;
    let done = done.split_whitespace().last()?.parse::<u64>().ok()?;
    let total = total.trim().parse::<u64>().ok()?;
    let percent_start = value.find('(')? + 1;
    let percent_end = value[percent_start..].find('%')? + percent_start;
    let percent = value[percent_start..percent_end]
        .trim()
        .parse::<u32>()
        .ok()?;
    Some((done, total, percent))
}

/// 解析 `restore-step-user-progress = 42`，只接受 0..=100。
fn parse_user_progress(line: &str) -> Option<u32> {
    let marker = "restore-step-user-progress";
    let index = line.find(marker)? + marker.len();
    let value = line[index..]
        .trim_start_matches(|c: char| c.is_whitespace() || c == '=' || c == ':')
        .split_whitespace()
        .next()?;
    value.parse::<u32>().ok().filter(|value| *value <= 100)
}

/// 解析 `HOST MEMORY ... guest=16384M`。
fn find_guest_memory_mib(value: &str) -> Option<u64> {
    let marker = "guest=";
    let start = value.find(marker)? + marker.len();
    let rest = &value[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<u64>().ok().filter(|value| *value > 0)
}

/// 解析 `ReimsGraphics: present N shown, status 0`，返回 N。
fn parse_reims_present(line: &str) -> Option<u64> {
    let marker = "ReimsGraphics: present ";
    let start = line.find(marker)? + marker.len();
    let rest = &line[start..];
    let end = rest.find(char::is_whitespace)?;
    let shown = rest[..end].parse::<u64>().ok()?;
    rest[end..].contains("shown, status 0").then_some(shown)
}

/// 解析非零 AMRError（兼容 `"AMRError": 53` 与 `Integer(53)`）。
fn parse_non_zero_amr_error(line: &str) -> Option<String> {
    let start = line.find("AMRError")? + "AMRError".len();
    let rest = line[start..]
        .trim_start_matches(['"', ':', ' '])
        .strip_prefix("Integer(")
        .unwrap_or_else(|| line[start..].trim_start_matches(['"', ':', ' ']));
    let rest = rest.trim_start_matches(')').trim_start_matches(['"', ' ']);
    let digits: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    if digits.is_empty() || digits == "0" || digits == "-0" {
        None
    } else {
        Some(digits)
    }
}

/// 解析 `CHECKPOINT FAILURE:(FAILURE:-N)` 中的非零码。
fn parse_checkpoint_failure(line: &str) -> Option<String> {
    let marker = "CHECKPOINT FAILURE:(FAILURE:";
    let start = line.find(marker)? + marker.len();
    let rest = &line[start..];
    let digits: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    if digits.is_empty() || digits == "0" || digits == "-0" {
        None
    } else {
        Some(digits)
    }
}

/// 清理安装器细节：去掉 ` |` 之后内容与尾部 ` ms=NNN`，避免把动态耗时写进阶段键。
fn clean_installer_detail(raw: &str) -> String {
    let mut value = raw.trim();
    if let Some(index) = value.find(" |") {
        value = &value[..index];
    }
    if let Some(index) = value.rfind(" ms=")
        && value[index + 4..].trim().parse::<u64>().is_ok()
    {
        value = &value[..index];
    }
    value.trim().to_string()
}

/// 恢复展示阶段的单调顺序；用于阻止旧步骤或普通遥测把阶段回退。
fn restore_phase_rank(phase: &str) -> u8 {
    match phase {
        "formatting" => 1,
        "writing_image" => 2,
        "boot_policy" => 3,
        "sealing" => 4,
        _ => 0,
    }
}

/// 同一分钟内仅对有明确先后关系的已知步骤拒绝回退；未知步骤和其他顺序
/// 保持原样，避免凭不完整步骤表猜测安装器内部流程。
fn earlier_known_format_step(previous: Option<&str>, incoming: Option<&str>) -> bool {
    previous.is_some_and(|step| step.eq_ignore_ascii_case("init_gigalocker"))
        && incoming.is_some_and(|step| step.eq_ignore_ascii_case("format_media"))
}

/// 按上游前缀表把安装器步骤归到已知展示阶段；未知步骤返回 None，由调用方
/// 保留原始标识并回退最后已知阶段，不能猜成 booting 或被 rank 静默丢弃。
fn classify_known_restore_phase(step: &str) -> Option<&'static str> {
    let low = step.trim().to_lowercase();
    if low.is_empty() {
        return None;
    }
    const SEALING: &[&str] = &[
        "set_bootable",
        "seal_",
        "create_system_snapshot",
        "create system snapshot",
        "set_autoboot_delay",
        "set autoboot delay",
        "unmount_filesystems",
        "cleanup_",
        "cleanup ",
    ];
    const BOOT_POLICY: &[&str] = &[
        "create_protected_filesystems",
        "create_production_",
        "create production ",
        "create_volume_group",
        "reserve_overprov_space",
        "install_regulatory_images",
        "install regulatory images",
        "read_new_os_build_version",
        "install_splat",
        "install splat",
        "generate_boot_policies",
        "preserve_source_boot_objects",
        "preserve source boot objects",
        "generate_default_local_policy",
        "populate_",
        "populate ",
        "bless_",
        "bless ",
        "boot_global_centauri_preboot",
        "boot_global_centauri_paired_recovery",
        "restored_fixup_system",
        "install_kernel_cache",
        "write_ticket",
        "check_mounted",
        "fixup_var",
        "create_partition_mountpoints",
        "attest_restore",
        "set_one_time_boot_command",
        "set_nvram_variables",
        "persistent_boot_args",
        "set_tdm",
        "recovery_os_",
        "fsck_recovery_",
        "fsck recovery ",
        "mount_recovery_",
        "mount recovery ",
        "macos_",
        "macos ",
        "set_boot_command",
    ];
    const WRITING_IMAGE: &[&str] = &[
        "restore_system_image",
        "load_sep_os",
        "load sep os",
        "write_persistent_files",
        "write persistent files",
        "read_persistent_files",
        "read persistent files",
        "perform_short_prepare",
        "perform_restore_installing",
        "fdr_restore_",
        "fdr_prepare",
        "fdr_recover",
        "fdr recover",
        "fdr_auto_",
        "fdr_verify_",
        "verify_fdr_",
        "stage_fdr_",
        "ensure_fdr_",
        "update_",
        "update ",
        "install_fud",
        "await_update_",
        "await update ",
        "boot_global_centauri_host",
        "commit_sep_os",
        "commit sep os",
        "await_system_image_invert_retry",
    ];
    const FORMATTING: &[&str] = &[
        "preload_keys_for_fsck",
        "fsck_filesystems",
        "mount_system_partition",
        "unmount_unconditionally",
        "clean_",
        "clear_",
        "clear ",
        "format_",
        "format ",
        "create_filesystem_partitions",
        "perform_main_os_prepare",
        "reload_filesystem_partitions",
        "find_volumes_after_format",
        "prepare_for_system_image",
        "prepare for system image",
        "init_gigalocker",
        "init gigalocker",
        "init_permanent_update_volume",
        "init permanent update volume",
        "mount_filesystem",
        "mount filesystem",
    ];
    if SEALING.iter().any(|prefix| low.starts_with(prefix)) {
        Some("sealing")
    } else if BOOT_POLICY.iter().any(|prefix| low.starts_with(prefix)) {
        Some("boot_policy")
    } else if WRITING_IMAGE.iter().any(|prefix| low.starts_with(prefix)) {
        Some("writing_image")
    } else if FORMATTING.iter().any(|prefix| low.starts_with(prefix)) {
        Some("formatting")
    } else {
        None
    }
}

/// 截断诊断文本到 240 字符，完整原文保留在 serial.log，避免状态文件膨胀。
fn concise(value: &str) -> String {
    let value = if let Some(index) = value.find("INSTALL REFUSED") {
        value[..index].trim_end_matches([',', ' ']).to_string() + "INSTALL REFUSED"
    } else {
        value.to_string()
    };
    let mut chars = value.chars();
    let head: String = chars.by_ref().take(240).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

/// 去掉 ANSI CSI 控制序列（如 `\x1b[0m`），保留其余可见字符。串口日志常混入颜色码。
fn strip_ansi(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut index = 0;
    while index < raw.len() {
        if raw[index] == 0x1b && raw.get(index + 1) == Some(&b'[') {
            index += 2;
            while index < raw.len() {
                let byte = raw[index];
                index += 1;
                if byte.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(raw[index]);
            index += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 三项传输中断证据完整时，拒绝行不能被错误归类为不可重试的设备拒绝。
    #[test]
    fn p09_review_transfer_refusal_with_complete_evidence_is_retryable() {
        for development_restore in [false, true] {
            let mode = SerialMode::Restore {
                development_restore,
            };
            let raw = b"GUEST| Transfer: incomplete - received 10 bytes\nGUEST| failed to install splat\nGUEST| INSTALL REFUSED: transfer interrupted\n";
            let progress = parse_serial_bytes(raw, mode);
            let failure = progress.failure.expect("transfer failure");
            assert_eq!(failure.kind, SerialFailureKind::TransferIncomplete);
            assert!(failure.retryable);
            let refusal = parse_serial_bytes(b"GUEST| INSTALL REFUSED: denied\n", mode);
            assert_eq!(
                refusal.failure.unwrap().kind,
                SerialFailureKind::InstallRefused
            );
        }
    }

    /// 分钟粒度耗时相同时，已知较早步骤不能覆盖较晚步骤；两种入口应一致。
    #[test]
    fn p09_review_same_minute_old_format_step_does_not_replace_gigalocker() {
        let mode = SerialMode::Restore {
            development_restore: true,
        };
        let current = parse_serial_bytes(
            b"INSTALL PROGRESS step=init_gigalocker image=unknown elapsed=14 min\n",
            mode,
        );
        let old_line = b"INSTALL PROGRESS step=format_media image=unknown elapsed=14 min\n";
        let incremental = parse_serial_bytes_from(old_line, mode, Some(&current));
        let separate = parse_serial_bytes(old_line, mode);
        let merged = merge_progress(mode, &current, &separate);
        assert_eq!(incremental.step.as_deref(), Some("init_gigalocker"));
        assert_eq!(merged.step.as_deref(), Some("init_gigalocker"));
        assert_eq!(incremental.percent, -1);
    }

    /// 超长无换行输入必须在读取整行之前拒绝；恰好达到限制的完整行仍可解析。
    #[test]
    fn p09_serial_line_limit_is_enforced_during_read() {
        let mut complete = vec![b'x'; MAX_SERIAL_LINE_BYTES];
        *complete.last_mut().expect("nonempty") = b'\n';
        let mut reader = BufReader::with_capacity(8192, std::io::Cursor::new(complete));
        let mut line = Vec::new();
        assert_eq!(
            read_line_bounded(&mut reader, &mut line, MAX_SERIAL_LINE_BYTES).expect("boundary"),
            (MAX_SERIAL_LINE_BYTES, true)
        );

        let data = vec![b'x'; MAX_SERIAL_LINE_BYTES * 3];
        let mut reader = BufReader::with_capacity(8192, std::io::Cursor::new(data));
        line.clear();
        let error = read_line_bounded(&mut reader, &mut line, MAX_SERIAL_LINE_BYTES)
            .expect_err("overlong unterminated line");
        assert_eq!(error.code(), ErrorCode::SerialUnreadable);
        assert!(line.len() <= MAX_SERIAL_LINE_BYTES);
        assert!(reader.get_ref().position() <= (MAX_SERIAL_LINE_BYTES + 8192) as u64);
    }

    /// unknown 镜像字段后出现其他数字也不能被误读为真实镜像进度。
    #[test]
    fn p09_unknown_image_does_not_consume_other_numeric_fields() {
        let mode = SerialMode::Restore {
            development_restore: true,
        };
        let progress = parse_serial_bytes(
            b"INSTALL PROGRESS step=future_unknown_step image=unknown rate=10/20 MiB (50%) elapsed=1 min\n",
            mode,
        );
        assert_eq!(progress.step.as_deref(), Some("future_unknown_step"));
        assert_eq!(progress.image_percent, None);
        assert_eq!(progress.percent, -1);
    }

    /// 已知阶段后出现的新步骤需保留原名供上层回退阶段文案，不能倒退到 booting。
    #[test]
    fn p09_unknown_step_after_known_phase_keeps_its_identifier() {
        let mode = SerialMode::Restore {
            development_restore: true,
        };
        let first = parse_serial_bytes(
            b"INSTALL PROGRESS step=format_media image=unknown elapsed=1 min\n",
            mode,
        );
        let next = parse_serial_bytes_from(
            b"INSTALL PROGRESS step=future_unknown_step image=unknown elapsed=2 min\n",
            mode,
            Some(&first),
        );
        assert_eq!(next.phase_key, "formatting");
        assert_eq!(next.step.as_deref(), Some("future_unknown_step"));
        assert_eq!(next.percent, -1);
    }

    /// 对外合并也必须拒绝同一阶段耗时较小的旧步骤，不能依赖解析入口恰好
    /// 已经丢弃过该消息。
    #[test]
    fn p09_merge_rejects_stale_step_within_same_phase() {
        let mode = SerialMode::Restore {
            development_restore: true,
        };
        let current = parse_serial_bytes(
            b"INSTALL PROGRESS step=init_gigalocker image=unknown elapsed=2 min\n",
            mode,
        );
        let stale = parse_serial_bytes(
            b"INSTALL PROGRESS step=format_media image=unknown elapsed=1 min\n",
            mode,
        );
        let merged = merge_progress(mode, &current, &stale);
        assert_eq!(merged.phase_key, "formatting");
        assert_eq!(merged.step.as_deref(), Some("init_gigalocker"));
        assert_eq!(merged.elapsed_sec, Some(120));
    }

    /// 验证恢复阶段能提取步骤、镜像进度、用户进度并映射百分比。
    #[test]
    fn parses_restore_progress() {
        let raw = b"\x1b[0mINSTALL STAGE step=restore_system_image elapsed=42 s image=installer.raw 100/400 MiB (25%)\nrestore-step-user-progress = 24\n";
        let progress = parse_serial_bytes(
            raw,
            SerialMode::Restore {
                development_restore: true,
            },
        );
        assert_eq!(progress.step.as_deref(), Some("restore_system_image"));
        assert_eq!(progress.phase_key, "writing_image");
        assert_eq!(progress.image_done_mib, 100);
        assert_eq!(progress.image_total_mib, 400);
        assert_eq!(progress.percent, 39); // 24 + 25*61/100 = 39
    }

    /// 验证开发恢复完成标记只认对应模式，错误模式的标记不能推进阶段。
    #[test]
    fn complete_marker_must_match_mode() {
        let progress = parse_serial_bytes(
            format!("{STOCK_COMPLETE_MARKER}\n").as_bytes(),
            SerialMode::Restore {
                development_restore: true,
            },
        );
        assert!(!progress.complete_marker_seen);
        assert!(progress.wrong_mode_marker_seen);
        let progress = parse_serial_bytes(
            format!("{DEVELOPMENT_COMPLETE_MARKER}\n").as_bytes(),
            SerialMode::Restore {
                development_restore: true,
            },
        );
        assert!(progress.complete_marker_seen);
        assert_eq!(progress.percent, 100);
        assert!(progress.failure.is_none());
    }

    /// 验证 transfer 分类要求完整证据；单独一条 INSTALL REFUSED 不能算可重试。
    #[test]
    fn transfer_requires_all_evidence() {
        let raw = b"INSTALL REFUSED: incompatible restore bundle\n";
        let progress = parse_serial_bytes(
            raw,
            SerialMode::Restore {
                development_restore: true,
            },
        );
        let failure = progress.failure.expect("refusal");
        assert_eq!(failure.kind, SerialFailureKind::InstallRefused);
        assert!(!failure.retryable);
    }

    /// 验证完整 transfer 证据被归为可重试，但仍需用户再次发起，不是自动循环。
    #[test]
    fn transfer_evidence_is_retryable() {
        let raw = "Transfer: incomplete - received 0 bytes\nfailed to install splat\n\"AMRError\": 100\nSTELA FATAL the development install failed: device final status is failure\n";
        let progress = parse_serial_bytes(
            raw.as_bytes(),
            SerialMode::Restore {
                development_restore: true,
            },
        );
        let failure = progress.failure.expect("transfer");
        assert_eq!(failure.kind, SerialFailureKind::TransferIncomplete);
        assert!(failure.retryable);
    }

    /// 验证 FDR 拒绝在标准恢复中被单列，且不可重试。
    #[test]
    fn fdr_denial_is_sticky() {
        let raw = b"DeviceAuth get SCRT failed: denied\n";
        let progress = parse_serial_bytes(
            raw,
            SerialMode::Restore {
                development_restore: false,
            },
        );
        let failure = progress.failure.expect("fdr");
        assert_eq!(failure.kind, SerialFailureKind::FdrDenied);
        assert!(!failure.retryable);
    }

    /// 验证首次启动的 Metal 修复与重启标记，以及设置助理帧/桌面标记。
    #[test]
    fn parses_first_boot_and_setup_assistant() {
        let first = parse_serial_bytes(
            b"BOOT macOS, single-user to repair the Metal plugin\nBUNDLE REPAIR directories created; restarting\nSTELA RESTART code=0x15\n",
            SerialMode::FirstBoot,
        );
        assert!(first.bundle_repair_seen);
        assert!(first.bundle_repair_restart);
        assert!(first.restart_code_15);
        let setup = parse_serial_bytes(
            b"ReimsGraphics: present 1 shown, status 0\nRGFX: newUserClient from Finder[\n",
            SerialMode::SetupAssistant,
        );
        assert!(setup.frame_ready);
        assert!(setup.desktop_or_login_ready);
        assert_eq!(setup.summary_key, "ready");
    }

    /// 验证 AMRError 的多种文本形式都能提取，0 不算失败。
    #[test]
    fn parses_amr_error_forms() {
        assert_eq!(
            parse_non_zero_amr_error("\"AMRError\": 53, request: ..."),
            Some("53".to_string())
        );
        assert_eq!(
            parse_non_zero_amr_error("AMRError: Integer(100)"),
            Some("100".to_string())
        );
        assert_eq!(parse_non_zero_amr_error("AMRError: 0"), None);
    }

    /// 真实 TCG 串口先给 STEP DETAIL 再给 INSTALL PROGRESS；未知镜像/速率/ETA
    /// 不能伪造 0%，分钟耗时换算为秒，且结构化步骤最终覆盖细节文本。
    #[test]
    fn parses_install_progress_without_fake_percent() {
        let raw = b"STEP DETAIL installer: format media ms=299\nGUEST| INSTALL PROGRESS step=format_media image=unknown rate=unknown eta=unknown elapsed=14 min\nHOST MEMORY free=15322M guest=16384M\n";
        let progress = parse_serial_bytes(
            raw,
            SerialMode::Restore {
                development_restore: true,
            },
        );
        assert_eq!(progress.step.as_deref(), Some("format_media"));
        assert_eq!(progress.phase_key, "formatting");
        assert_eq!(progress.percent, -1);
        assert_eq!(progress.elapsed_sec, Some(14 * 60));
        assert_eq!(progress.guest_mem_mib, Some(16384));
        assert_eq!(progress.summary_key, "restore_formatting");
    }

    /// load_sep_os/read_persistent_files 是正常镜像/持久文件步骤，必须进入
    /// writing_image 阶段而不是退回 booting；持续更新步骤时百分比仍保持未知。
    #[test]
    fn maps_new_restore_steps_to_writing_image() {
        for step in ["load_sep_os", "read_persistent_files"] {
            let raw = format!(
                "INSTALL PROGRESS step={step} image=unknown rate=unknown eta=unknown elapsed=1 min\n"
            );
            let progress = parse_serial_bytes(
                raw.as_bytes(),
                SerialMode::Restore {
                    development_restore: true,
                },
            );
            assert_eq!(progress.phase_key, "writing_image", "step {step}");
            assert_eq!(progress.step.as_deref(), Some(step));
            assert_eq!(progress.percent, -1);
            assert_eq!(progress.elapsed_sec, Some(60));
        }
    }

    /// 增量块以旧进度为基线：普通遥测不能清空 formatting/步骤，后续正常步骤
    /// 可以推进，而旧 INSTALL PROGRESS/STEP DETAIL 不能把阶段、步骤或耗时改回去。
    #[test]
    fn incremental_parse_keeps_progress_and_rejects_stale_regression() {
        let mode = SerialMode::Restore {
            development_restore: true,
        };
        let first = parse_serial_bytes(
            b"STEP DETAIL installer: format media ms=299\nINSTALL PROGRESS step=format_media image=unknown rate=unknown eta=unknown elapsed=14 min\n",
            mode,
        );
        let telemetry = parse_serial_bytes_from(
            b"HOST MEMORY free=15322M guest=9088M\nBdsDxe: unrelated telemetry\n",
            mode,
            Some(&first),
        );
        assert_eq!(telemetry.phase_key, "formatting");
        assert_eq!(telemetry.step.as_deref(), Some("format_media"));
        assert_eq!(telemetry.percent, -1);
        assert_eq!(telemetry.elapsed_sec, Some(840));

        let advanced = parse_serial_bytes_from(
            b"INSTALL PROGRESS step=load_sep_os image=unknown rate=unknown eta=unknown elapsed=15 min\n",
            mode,
            Some(&telemetry),
        );
        assert_eq!(advanced.phase_key, "writing_image");
        assert_eq!(advanced.step.as_deref(), Some("load_sep_os"));
        assert_eq!(advanced.elapsed_sec, Some(900));

        let stale = parse_serial_bytes_from(
            b"STEP DETAIL installer: format media ms=299\nINSTALL PROGRESS step=format_media image=unknown rate=unknown eta=unknown elapsed=14 min\n",
            mode,
            Some(&advanced),
        );
        assert_eq!(stale.phase_key, "writing_image");
        assert_eq!(stale.step.as_deref(), Some("load_sep_os"));
        assert_eq!(stale.percent, -1);
        assert_eq!(stale.elapsed_sec, Some(900));
    }

    /// 用户进度单调上升，旧消息不能回退百分比；失败证据在后续遥测和显式
    /// merge_progress 中都保持可分类，不会被新块覆盖为空。
    #[test]
    fn user_progress_is_monotonic_and_failure_is_sticky() {
        let mode = SerialMode::Restore {
            development_restore: true,
        };
        let first = parse_serial_bytes(b"GUEST| restore-step-user-progress = 24\n", mode);
        assert_eq!(first.percent, 24);
        let older =
            parse_serial_bytes_from(b"restore-step-user-progress = 20\n", mode, Some(&first));
        assert_eq!(older.percent, 24);
        assert_eq!(older.user_percent, Some(24));

        let failed = parse_serial_bytes(
            b"Transfer: incomplete - received 0 bytes\nfailed to install splat\n\"AMRError\": 100\nSTELA FATAL the development install failed: device final status is failure\n",
            mode,
        );
        let failure = failed.failure.clone().expect("transfer failure");
        assert_eq!(failure.kind, SerialFailureKind::TransferIncomplete);
        let telemetry = parse_serial_bytes(b"HOST MEMORY free=1M\n", mode);
        let merged = merge_progress(mode, &failed, &telemetry);
        assert_eq!(merged.failure, Some(failure));
        let later = parse_serial_bytes_from(
            b"HOST MEMORY free=1M\nINSTALL PROGRESS step=restore_system_image image=unknown rate=unknown eta=unknown elapsed=2 min\n",
            mode,
            Some(&failed),
        );
        assert_eq!(
            later.failure.map(|failure| failure.kind),
            Some(SerialFailureKind::TransferIncomplete)
        );
        assert_eq!(later.phase_key, "writing_image");
    }

    /// 数字镜像进度映射到 24..85 区间；旧的低阶段/低百分比消息不能把已确认
    /// 的百分比或镜像计数回退。
    #[test]
    fn numeric_image_progress_does_not_regress() {
        let mode = SerialMode::Restore {
            development_restore: true,
        };
        let first = parse_serial_bytes(
            b"INSTALL STAGE step=restore_system_image elapsed=42 s image=installer.raw 100/400 MiB (25%)\nrestore-step-user-progress = 24\n",
            mode,
        );
        assert_eq!(first.percent, 39);
        assert_eq!(first.phase_key, "writing_image");
        let stale = parse_serial_bytes_from(
            b"INSTALL STAGE step=format_media elapsed=1 s image=unknown\nrestore-step-user-progress = 20\n",
            mode,
            Some(&first),
        );
        assert_eq!(stale.phase_key, "writing_image");
        assert_eq!(stale.step.as_deref(), Some("restore_system_image"));
        assert_eq!(stale.percent, 39);
        assert_eq!(stale.image_done_mib, 100);
        assert_eq!(stale.image_total_mib, 400);
        assert_eq!(stale.image_percent, Some(25));
    }

    /// 仅遥测（来宾内存/耗时）变化不构成需要落盘的进度变化；初始未知进度
    /// 也不是有意义变化，避免空转时持续刷新状态。
    #[test]
    fn telemetry_only_changes_are_not_meaningful() {
        let mode = SerialMode::Restore {
            development_restore: true,
        };
        let initial = SerialProgress::new(mode);
        assert_eq!(initial.percent, -1);
        assert!(!progress_has_meaningful_change(None, &initial));
        let progress = parse_serial_bytes(
            b"INSTALL PROGRESS step=format_media image=unknown rate=unknown eta=unknown elapsed=14 min\n",
            mode,
        );
        let mut telemetry = progress.clone();
        telemetry.guest_mem_mib = Some(16384);
        telemetry.elapsed_sec = Some(1000);
        assert!(!progress_has_meaningful_change(Some(&progress), &telemetry));
        let mut advanced = progress.clone();
        advanced.phase_key = "writing_image".to_string();
        assert!(progress_has_meaningful_change(Some(&progress), &advanced));
    }
}
