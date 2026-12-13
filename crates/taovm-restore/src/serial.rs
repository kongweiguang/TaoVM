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

/// 一次解析的完整进度。`percent=-1` 表示该阶段没有可靠百分比（安装后阶段）。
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
    /// 为指定模式创建初始进度；恢复阶段从 0% 开始，安装后阶段未知百分比。
    pub fn new(mode: SerialMode) -> Self {
        let restore = matches!(mode, SerialMode::Restore { .. });
        Self {
            step: None,
            phase_key: if restore {
                "booting".to_string()
            } else {
                String::new()
            },
            percent: if restore { 0 } else { -1 },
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

/// 从文件指定偏移读取新增行，返回进度与下一次读取偏移。偏移必须落在合法字节边界，
/// 且由本组件在上一轮读完完整行后记录；文件被截断时拒绝继续，避免漏掉完成标记。
pub fn read_serial(path: &Path, offset: u64, mode: SerialMode) -> Result<(SerialProgress, u64)> {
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
            return Ok((SerialProgress::new(mode), offset));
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
    let mut parser = Parser::new(mode);
    let mut next_offset = offset;
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = read_line_bounded(&mut reader, &mut line, 4 * 1024 * 1024)?;
        if read == 0 {
            break;
        }
        next_offset += read as u64;
        parser.observe_bytes(&line);
    }
    Ok((parser.finish(), next_offset))
}

/// 从内存解析，供可复验的 replay 与单元测试使用；不接触真实日志。
pub fn parse_serial_bytes(bytes: &[u8], mode: SerialMode) -> SerialProgress {
    let mut parser = Parser::new(mode);
    for line in bytes.split(|byte| *byte == b'\n') {
        parser.observe_bytes(line);
    }
    parser.finish()
}

/// 逐行读取并限制单行大小，避免损坏日志导致无界内存增长。
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize> {
    let read = reader.read_until(b'\n', line).map_err(|e| {
        Error::new(
            ErrorCode::SerialUnreadable,
            format!("read serial line: {e}"),
        )
    })?;
    if line.len() > max_bytes {
        return Err(Error::new(
            ErrorCode::SerialUnreadable,
            format!("serial line exceeds {max_bytes} bytes"),
        ));
    }
    Ok(read)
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

    /// 恢复阶段的标记：完成标记、INSTALL STAGE、镜像/用户进度、安装器细节。
    fn observe_restore_line(&mut self, line: &str, development_restore: bool) {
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
        if line == expected {
            self.progress.complete_marker_seen = true;
        }
        if line == wrong {
            self.progress.wrong_mode_marker_seen = true;
        }
        if let Some(stage) = parse_install_stage(line) {
            self.progress.step = Some(stage.step.clone());
            self.progress.phase_key = classify_restore_phase(&stage.step).to_string();
            self.progress.elapsed_sec = stage.elapsed_sec;
            if let Some((done, total, percent)) = stage.image {
                self.progress.image_done_mib = done;
                self.progress.image_total_mib = total;
                self.progress.image_percent = Some(percent);
                self.image_percent = Some(percent);
            }
            return;
        }
        if let Some(value) = parse_user_progress(line) {
            self.progress.user_percent = Some(value);
            self.user_percent = Some(value);
            return;
        }
        if let Some(detail) = line.strip_prefix("STEP DETAIL installer:") {
            let detail = clean_installer_detail(detail);
            if !detail.is_empty() {
                if self.progress.step.is_none() {
                    self.progress.step = Some(detail.clone());
                }
                let phase = classify_restore_phase(&detail);
                if phase != "booting" || self.progress.phase_key.is_empty() {
                    self.progress.phase_key = phase.to_string();
                }
            }
        }
    }

    /// 安装后阶段的标记：Metal 修复、首次启动重启、图形帧、Finder/设置助理。
    fn observe_installed_line(&mut self, line: &str) {
        if line.starts_with("BOOT macOS, single-user to repair the Metal plugin") {
            self.progress.phase_key = "bundle_repair".to_string();
            self.progress.step = Some("bundle_repair".to_string());
            self.progress.bundle_repair_seen = true;
        } else if line.contains("BUNDLE REPAIR directories created; restarting") {
            self.progress.phase_key = "bundle_repair".to_string();
            self.progress.step = Some("bundle_repair_restarting".to_string());
            self.progress.bundle_repair_restart = true;
        } else if line.starts_with("BOOT macOS (") && self.progress.phase_key.is_empty() {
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

    /// 完成百分比、失败分类与摘要。百分比映射沿用上游：镜像 0..100 映射到 24..85，
    /// 完成标记出现前不显示 100%。
    fn finish(mut self) -> SerialProgress {
        if matches!(self.mode, SerialMode::Restore { .. }) {
            let mut percent = self.user_percent.unwrap_or(0);
            if let Some(image) = self.image_percent
                && image > 0
                && self.user_percent.unwrap_or(0) <= 24
            {
                percent = percent.max(24 + (image * 61) / 100);
            }
            if percent >= 100 && !self.progress.complete_marker_seen {
                percent = 99;
            }
            if self.progress.complete_marker_seen {
                percent = 100;
            }
            self.progress.percent = percent.min(100) as i32;
        }
        self.progress.failure = classify_failure(&self.progress, self.mode);
        let (summary_key, summary_en) = summarize(&self.progress, self.mode);
        self.progress.summary_key = summary_key.to_string();
        self.progress.summary_en = summary_en;
        self.progress
    }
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
    let refused = progress
        .install_refused
        .as_deref()
        .is_some_and(|line| line.starts_with("ARM macOS restore refused:"));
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

/// 解析 `INSTALL STAGE step=... elapsed=... s image=...`。返回步骤、耗时和镜像进度。
struct InstallStageLine {
    step: String,
    elapsed_sec: Option<u64>,
    image: Option<(u64, u64, u32)>,
}

/// 从一行提取 INSTALL STAGE 字段；不使用正则，避免额外依赖与回溯风险。
fn parse_install_stage(line: &str) -> Option<InstallStageLine> {
    let rest = line.strip_prefix("INSTALL STAGE ")?;
    let step = field_value(rest, "step=")?.to_string();
    let elapsed_sec = field_value(rest, "elapsed=")
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse::<u64>().ok());
    let image = field_value_rest(rest, "image=").and_then(parse_image_progress);
    Some(InstallStageLine {
        step,
        elapsed_sec,
        image,
    })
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

/// 按上游前缀表把安装器步骤归到展示阶段；未知步骤按 booting 处理，不猜。
fn classify_restore_phase(step: &str) -> &'static str {
    let low = step.trim().to_lowercase();
    if low.is_empty() {
        return "booting";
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
        "write_persistent_files",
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
        "sealing"
    } else if BOOT_POLICY.iter().any(|prefix| low.starts_with(prefix)) {
        "boot_policy"
    } else if WRITING_IMAGE.iter().any(|prefix| low.starts_with(prefix)) {
        "writing_image"
    } else if FORMATTING.iter().any(|prefix| low.starts_with(prefix)) {
        "formatting"
    } else {
        "booting"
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
}
