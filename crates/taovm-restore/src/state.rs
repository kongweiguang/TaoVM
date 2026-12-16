// @author kongweiguang
//!
//! 每机安装状态、preview.3 介质回执与阶段决策。
//!
//! 状态机把“恢复 → 首次启动 → 设置助理 → 就绪”拆成显式阶段，并把进程状态与
//! 串口证据分开保存。中断恢复时只复用已有介质与系统盘，不重新制作介质、不删除
//! 虚拟机；拒绝/FDR/未知阶段永远不会被自动重跑。所有路径与日志偏移都持久化，
//! 重启后可以从 serial.log 的已读位置继续。
//!
//! 关键边界：`next_action` 只描述“该做什么”，不生成未持久化的启动许可证；
//! `begin_launch` 先把 `Launching` 写进状态，再返回带 permit 的 `LaunchSpec`。
//! P08 必须按这个顺序执行，崩溃后才只需对账而不会重复启动。

use crate::command::{
    BootPlanExpectation, LaunchPhase, MediaPaths, ProcessCommand, QemuRequirements,
    RuntimeCommandPaths, build_boot_plan_command, build_media_prepare_command,
    validate_media_paths_for_phase,
};
use crate::error::{Diagnostic, Error, ErrorCode, Result};
use crate::fsx::{
    canonicalize_existing, ensure_existing_dir, ensure_regular_file, is_within, read_json,
    same_canonical_path, sha256_file, validate_sha256_hex,
};
use crate::image::IpswIdentity;
use crate::layout::RecoveryLayout;
use crate::network::LoopbackForward;
use crate::p04::P04BindingRecord;
use crate::runtime::RuntimeIdentity;
use crate::serial::{SerialFailure, SerialMode, SerialProgress, merge_progress, progress_advances};
use crate::time::{Timestamp, elapsed_ms};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use taovm_images::{
    CancelToken as ImageCancelToken, FnProgress, HashOptions, ImageError, ProgressSink,
};
use uuid::Uuid;

/// 状态文件 schema；字段含义变化必须递增。
pub const RECORD_SCHEMA_VERSION: u32 = 1;
/// 恢复总上限；即使磁盘持续写入也不能无限延长一次尝试。
pub const RESTORE_TOTAL_TIMEOUT_MS: i64 = 24 * 60 * 60 * 1000;
/// 连续没有有效进展的上限；任意串口字节与重复遥测不算进展。
pub const RESTORE_SILENCE_TIMEOUT_MS: i64 = 60 * 60 * 1000;
/// 首次启动和设置助理首帧前的受控总上限。
pub const FIRST_BOOT_TIMEOUT_MS: i64 = 8 * 60 * 60 * 1000;
/// 已显示首帧后由用户决定何时停止，不再执行等待首帧的上限。
pub const SETUP_FRAME_TIMEOUT_MS: i64 = 8 * 60 * 60 * 1000;
/// 系统盘累计写入至少增加 1 MiB 才刷新有效进展时间。
pub const DISK_PROGRESS_BYTES: u64 = 1024 * 1024;
/// 启动请求发出后等待 P08 回报 PID 的上限。
pub const LAUNCH_ACK_TIMEOUT_MS: i64 = 5 * 60 * 1000;
/// 同一阶段最多尝试次数，防止自动/人工重试无限循环。
pub const MAX_STAGE_ATTEMPTS: u32 = 3;
/// 恢复进程未写完成标记就退出时的稳定文案。
pub const RESTORE_UNFINISHED_TEXT: &str = "ARM macOS system restore did not finish (the process exited before the completion marker); installation media and system disk are retained; start again to retry from the beginning";

/// 安装阶段。前五个与 preview.3 上游阶段对应，后四个是 TaoVM 的控制阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Preparing,
    Prepared,
    MediaReady,
    Restoring,
    FirstBoot,
    SetupAssistant,
    Ready,
    Blocked,
    Failed,
}

impl Stage {
    /// 稳定阶段名，用于日志和 P08 状态映射。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::Prepared => "prepared",
            Self::MediaReady => "restore_pending",
            Self::Restoring => "restoring",
            Self::FirstBoot => "first_boot",
            Self::SetupAssistant => "setup_assistant",
            Self::Ready => "ready",
            Self::Blocked => "blocked",
            Self::Failed => "failed",
        }
    }

    /// 是否处于上游可继续观察/自动续接的安装阶段。
    pub const fn is_install_stage(self) -> bool {
        matches!(
            self,
            Self::MediaReady | Self::Restoring | Self::FirstBoot | Self::SetupAssistant
        )
    }

    /// 是否已经到达需要用户完成设置助理或桌面。
    pub const fn is_terminal_success(self) -> bool {
        matches!(self, Self::Ready)
    }

    /// 是否需要已校验介质才能继续。Failed/Blocked 可能发生在介质之前，因此不在此列。
    pub const fn requires_media(self) -> bool {
        matches!(
            self,
            Self::MediaReady
                | Self::Restoring
                | Self::FirstBoot
                | Self::SetupAssistant
                | Self::Ready
        )
    }

    /// 任务取消策略。恢复写盘/自动重启属于不可取消期：请求只能记录，
    /// 实际停止要由 P08 显式停止进程后在下一个检查点生效。
    pub const fn cancel_policy(self) -> CancelPolicy {
        match self {
            Self::Preparing | Self::Prepared | Self::MediaReady => CancelPolicy::Allowed,
            Self::Restoring | Self::FirstBoot | Self::SetupAssistant => CancelPolicy::RecordOnly,
            Self::Ready | Self::Blocked | Self::Failed => CancelPolicy::NotRunning,
        }
    }
}

/// 取消语义；与 P04 任务模型的 CancelRequested 对齐，不把“记录请求”当成已停止。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelPolicy {
    Allowed,
    RecordOnly,
    NotRunning,
}

/// 进程状态。`Launching` 必须先持久化，再允许 P08 spawn，确保崩溃后不会重复启动。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ProcessState {
    NotStarted,
    Launching {
        permit_id: Uuid,
        requested_at: Timestamp,
    },
    Running {
        permit_id: Uuid,
        pid: u32,
        started_at: Timestamp,
        /// 启动时记录的进程启动时间；旧状态没有该字段，重开时按“无法证明”处理。
        #[serde(default)]
        process_start_time: Option<u64>,
    },
    Exited {
        permit_id: Uuid,
        exit_code: Option<i32>,
        at: Timestamp,
    },
}

impl ProcessState {
    /// 是否有已发出但尚未确认的启动请求；此时禁止再次 spawn。
    pub fn is_launching(&self) -> bool {
        matches!(self, Self::Launching { .. })
    }

    /// 是否有已确认运行的进程。
    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running { .. })
    }

    /// 是否仍占用一个运行中的进程/启动请求。
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Launching { .. } | Self::Running { .. })
    }

    /// 当前 PID，供 P08 对账。
    pub fn pid(&self) -> Option<u32> {
        match self {
            Self::Running { pid, .. } => Some(*pid),
            _ => None,
        }
    }

    /// 当前 permit，供 P08 证明启动请求与回报匹配。
    pub fn permit_id(&self) -> Option<Uuid> {
        match self {
            Self::Launching { permit_id, .. }
            | Self::Running { permit_id, .. }
            | Self::Exited { permit_id, .. } => Some(*permit_id),
            Self::NotStarted => None,
        }
    }
}

/// 一次启动的许可证。持久化在状态中，P08 的 ACK 必须带回同一个 ID。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchPermit {
    pub id: Uuid,
    pub machine_id: Uuid,
    pub phase: LaunchPhase,
    pub attempt: u32,
    pub requested_at: Timestamp,
}

/// P08 启动成功的回报。`qemu_args_sha256` 用于证明实际参数与计划一致。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchAck {
    pub permit_id: Uuid,
    pub pid: u32,
    pub started_at: Timestamp,
    pub qemu_args_sha256: String,
    pub qmp_socket: PathBuf,
    /// 进程启动时间（sysinfo 口径）。用于重开对账时区分 PID 复用；旧状态/读取
    /// 失败时为 None，此时不能证明 PID 仍属于本机，也不能据此重复开盘。
    #[serde(default)]
    pub process_start_time: Option<u64>,
    /// 本次启动真正带上的回环转发规则。
    ///
    /// 为什么不从当前配置反推：配置可以改，argv 不会变。只有启动时记录下来的这份
    /// 规则能回答“运行中的会话到底开过哪些转发”；旧记录缺失时为空，代表未知
    /// 而不是“没有转发”。
    #[serde(default)]
    pub port_forwards: Vec<LoopbackForward>,
    /// 写许可前是否真的对每个宿主端口做过独占绑定检查（本记录只用于取证）。
    #[serde(default)]
    pub port_check_passed: bool,
}

/// 交给 P08 的完整启动描述：先跑 boot-plan，再按 QemuRequirements 改写并启动 QEMU。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchSpec {
    pub phase: LaunchPhase,
    pub attempt: u32,
    pub permit: LaunchPermit,
    pub boot_plan_command: ProcessCommand,
    pub boot_plan_expectation: BootPlanExpectation,
    pub qemu: QemuRequirements,
    pub serial_log: PathBuf,
    pub qemu_stdout_log: PathBuf,
    pub qemu_stderr_log: PathBuf,
    pub timeout_ms: u64,
}

/// 恢复尝试。`wrote_any` 区分“启动后没写任何东西”和“写了一半中断”，前者可安静退回。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreAttempt {
    pub attempt: u32,
    pub started_at: Timestamp,
    pub last_serial_growth_at: Timestamp,
    /// 新字段对旧状态默认空值；旧记录从本次启动时间起计算无进展时长。
    #[serde(default)]
    pub progress_watch: ProgressWatch,
    pub log_offset: u64,
    pub wrote_any: bool,
    pub development_restore: bool,
    pub process: ProcessState,
    pub completion: CompletionEvidence,
    pub last_progress: Option<SerialProgress>,
    pub user_stopped: bool,
    pub retry_pending: bool,
    pub last_error: Option<Diagnostic>,
    pub qemu_args_sha256: Option<String>,
    pub qmp_socket: Option<PathBuf>,
    /// 已确认启动实际使用的回环转发；与 `qemu_args_sha256` 同源，旧记录为空。
    /// 安装器阶段永远为空，非空说明状态被手改。
    #[serde(default)]
    pub port_forwards: Vec<LoopbackForward>,
    /// 启动前是否做过宿主端口独占绑定检查（安装器阶段无转发时为 true，
    /// 表示“检查执行且无需检查任何端口”）。
    #[serde(default)]
    pub port_check_passed: bool,
}

/// 完成证据。`promoted=true` 表示已经切换到已安装启动，后续不得再挂安装盘。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletionEvidence {
    pub complete_marker_seen: bool,
    pub wrong_mode_marker_seen: bool,
    pub promoted: bool,
}

/// 安装后阶段（首次启动 / 设置助理）。与恢复尝试分开，避免把安装盘路径带进已安装启动。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostInstallState {
    pub stage: Stage,
    /// 记录实际启动进程所属阶段；首帧可提前推进展示阶段，退出仍须按启动阶段结算。
    /// 旧记录没有此字段时保留未知，不能凭首帧猜测历史进程的启动阶段。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_phase: Option<LaunchPhase>,
    pub attempt: u32,
    pub started_at: Timestamp,
    pub last_serial_growth_at: Timestamp,
    #[serde(default)]
    pub progress_watch: ProgressWatch,
    pub log_offset: u64,
    pub process: ProcessState,
    pub repair_restarted: bool,
    pub last_progress: Option<SerialProgress>,
    pub user_stopped: bool,
    pub retry_pending: bool,
    pub last_error: Option<Diagnostic>,
    pub qemu_args_sha256: Option<String>,
    pub qmp_socket: Option<PathBuf>,
    /// 已确认启动实际使用的回环转发；与 `qemu_args_sha256` 同源，旧记录为空。
    #[serde(default)]
    pub port_forwards: Vec<LoopbackForward>,
    /// 启动前是否做过宿主端口独占绑定检查。
    #[serde(default)]
    pub port_check_passed: bool,
}

/// 同一进程尝试的有效进展时间及系统盘写入高水位；普通遥测不刷新。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressWatch {
    pub last_progress_at: Option<Timestamp>,
    pub disk_written_bytes: Option<u64>,
}

impl ProgressWatch {
    /// 只接受向前的观测时间，避免时钟倒退把已经记录的进展时间倒拨。
    fn advance(&mut self, now: &Timestamp) {
        if self
            .last_progress_at
            .as_ref()
            .is_none_or(|last| now.unix_ms > last.unix_ms)
        {
            self.last_progress_at = Some(now.clone());
        }
    }

    /// 首次采样只建立基线，计数回退或不足 1 MiB 的增量不能续命。
    fn observe_disk_writes(&mut self, bytes: u64, now: &Timestamp) {
        match self.disk_written_bytes {
            None => self.disk_written_bytes = Some(bytes),
            Some(previous) if bytes.saturating_sub(previous) >= DISK_PROGRESS_BYTES => {
                self.disk_written_bytes = Some(bytes);
                self.advance(now);
            }
            _ => {}
        }
    }
}

/// 介质制作来源与 IPSW 路径；状态重开后无需再问 UI 要一次。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourcePaths {
    pub runtime_dir: PathBuf,
    pub ipsw_path: PathBuf,
}

/// 资源与 build 约束；CPU/内存/磁盘来自 P04 机器配置，P09 不再让调用方覆盖。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcePlan {
    pub cpus: u32,
    pub memory_mib: u64,
    pub disk_gib: u64,
    pub expected_build: String,
    pub development_restore: bool,
}

/// 启动加速器的显式兼容策略。默认 WHPX 保持产品既有路径；TCG 兼容策略只由
/// 专用隔离验收入口在创建恢复目录时显式写入，并随安装记录持久化，后续阶段与
/// 重开时沿用同一策略，避免中途回落 WHPX 或接受任意 QEMU 参数。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcceleratorPolicy {
    /// 产品默认 WHPX；恢复使用 host CPU，安装后使用已审查的 max/Intel CPU。
    #[default]
    Whpx,
    /// 隔离验收专用：要求上游 boot-plan 原始模板为 `tcg,thread=multi` 与
    /// `max,vendor=GenuineIntel`，并逐字重建同一对参数。
    TcgCompatibility,
}

impl AcceleratorPolicy {
    /// 稳定标签，用于状态注释与启动计划诊断；不代表能力认证。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Whpx => "whpx",
            Self::TcgCompatibility => "tcg_compatibility",
        }
    }

    /// 默认 WHPX 不写入新字段，保持旧状态 JSON 形状不变；只有显式 TCG 策略
    /// 才在记录中出现，便于审计与后续阶段延续。
    pub const fn is_whpx(&self) -> bool {
        matches!(self, Self::Whpx)
    }
}

/// Role of one media file. The restore phase uses installer+system; later phases
/// use the installed boot volume and the writable system disk, whose content is
/// expected to change after installation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaFileRole {
    #[default]
    Unknown,
    Installer,
    SystemDisk,
    BootVolume,
}

/// 介质文件的完整内容证据。大小用于快速检查，SHA-256 用于启动前重算；
/// 两者都必须匹配，尺寸相同的替换文件不能通过。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaFile {
    pub relative: String,
    pub bytes: u64,
    /// Lowercase 64-character SHA-256. Older receipts may deserialize as empty;
    /// `begin_launch` rejects those instead of booting unverified media.
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub role: MediaFileRole,
}

/// preview.3 `install.json` 回执的已校验形式。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaReceipt {
    pub build: String,
    pub installer: String,
    pub boot_volume: String,
    pub disk: String,
    pub development_restore: bool,
    pub install_dir: PathBuf,
    pub installer_path: PathBuf,
    pub system_path: PathBuf,
    pub boot_volume_path: PathBuf,
    pub receipt_sha256: String,
    pub files: Vec<MediaFile>,
    /// Hard-link identity path for the writable system disk. It shares the file
    /// object with system.raw, so guest writes preserve identity while a same-size
    /// replacement changes it. A receipt without this identity is rejected; no
    /// size or timestamp fallback is accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_disk_link: Option<PathBuf>,
    /// 已核对内容后绑定的安装盘文件对象；后续空间核算用硬链接核对身份，
    /// 不以时间戳假定文件内容不变。旧回执可缺省。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer_disk_link: Option<PathBuf>,
    /// 核验安装盘摘要前观察到的实际分配上限；后续即使同一文件增长，也不能把
    /// 未核验时新增的占用全额抵扣。缺失表示需要重新核验，不能按逻辑长度推算。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installer_verified_allocation: Option<u64>,
    /// Explicit retirement of the restore-only installer. Never set implicitly;
    /// a FirstBoot/Setup stage may retire it after promotion, while Restore
    /// still requires the source content.
    #[serde(default)]
    pub installer_retired: bool,
    pub validated_at: Timestamp,
}

/// install.json 的原始字段；只读取后端实际写入的五个键。
#[derive(Debug, Deserialize)]
struct RawInstallReceipt {
    build: String,
    installer: String,
    boot_volume: String,
    disk: String,
    development_restore: bool,
}

impl MediaReceipt {
    /// 读取并严格校验 `install/<receipt>`。名称必须是 preview.3 的固定产物，
    /// 所有路径必须位于 install 目录内，安装盘与系统盘必须是不同文件。
    pub fn load_and_validate(
        install_dir: &Path,
        expected_build: &str,
        expected_development_restore: bool,
        now: Timestamp,
    ) -> Result<Self> {
        ensure_existing_dir(install_dir, "media install directory")?;
        let install_dir = canonicalize_existing(install_dir, "media install directory")?;
        let receipt_path = install_dir.join("install.json");
        ensure_regular_file(&receipt_path, "install.json receipt")?;
        let raw: RawInstallReceipt = read_json(&receipt_path, 1024 * 1024)?;
        if !raw.build.eq_ignore_ascii_case(expected_build) {
            return Err(Error::new(
                ErrorCode::MediaReceiptMismatch,
                format!(
                    "install.json build {:?} does not match expected {:?}",
                    raw.build, expected_build
                ),
            )
            .with_remediation(
                "use the IPSW build supported by this preview.3 runtime; do not edit install.json",
            ));
        }
        if raw.development_restore != expected_development_restore {
            return Err(Error::new(
                ErrorCode::MediaReceiptMismatch,
                format!(
                    "install.json development_restore={} does not match requested {}",
                    raw.development_restore, expected_development_restore
                ),
            ));
        }
        for (name, expected) in [
            (&raw.installer, "installer.raw"),
            (&raw.disk, "system.raw"),
            (&raw.boot_volume, "installed-boot"),
        ] {
            if name != expected {
                return Err(Error::new(
                    ErrorCode::MediaReceiptMismatch,
                    format!("install.json names {name:?}, expected {expected:?}"),
                ));
            }
        }
        let installer_path = install_dir.join(&raw.installer);
        let system_path = install_dir.join(&raw.disk);
        let boot_volume_path = install_dir.join(&raw.boot_volume);
        for path in [&installer_path, &system_path] {
            let bytes = ensure_regular_file(path, "media file")?;
            if bytes == 0 {
                return Err(Error::new(
                    ErrorCode::MediaFileMissing,
                    format!("media file is empty: {}", path.display()),
                ));
            }
        }
        if !boot_volume_path.is_dir() {
            return Err(Error::new(
                ErrorCode::MediaFileMissing,
                format!(
                    "installed boot volume missing: {}",
                    boot_volume_path.display()
                ),
            ));
        }
        let boot_metadata = std::fs::symlink_metadata(&boot_volume_path)
            .map_err(|e| Error::io(format!("stat {}", boot_volume_path.display()), &e))?;
        if boot_metadata.file_type().is_symlink() {
            return Err(Error::new(
                ErrorCode::PathConflict,
                format!(
                    "installed boot volume is a symlink: {}",
                    boot_volume_path.display()
                ),
            ));
        }
        let canonical_boot = canonicalize_existing(&boot_volume_path, "installed boot volume")?;
        if !is_within(&install_dir, &canonical_boot) {
            return Err(Error::new(
                ErrorCode::PathEscape,
                format!(
                    "installed boot volume {} escapes {}",
                    canonical_boot.display(),
                    install_dir.display()
                ),
            ));
        }
        let stela_cfg = boot_volume_path.join("EFI").join("stela").join("stela.cfg");
        let cfg_bytes = ensure_regular_file(&stela_cfg, "installed boot stela.cfg")?;
        if cfg_bytes == 0 {
            return Err(Error::new(
                ErrorCode::MediaFileMissing,
                format!("installed boot stela.cfg is empty: {}", stela_cfg.display()),
            ));
        }
        if same_canonical_path(&installer_path, &system_path, "media files")? {
            return Err(Error::new(
                ErrorCode::MediaReceiptMismatch,
                "installer.raw and system.raw must be different files",
            ));
        }
        let receipt_digest = sha256_file(&receipt_path, None)?;
        let installer_digest = sha256_file(&installer_path, None)?;
        let system_digest = sha256_file(&system_path, None)?;
        let cfg_digest = sha256_file(&stela_cfg, None)?;
        let files = vec![
            MediaFile {
                relative: raw.installer.clone(),
                bytes: installer_digest.bytes,
                sha256: installer_digest.sha256,
                role: MediaFileRole::Installer,
            },
            MediaFile {
                relative: raw.disk.clone(),
                bytes: system_digest.bytes,
                sha256: system_digest.sha256,
                role: MediaFileRole::SystemDisk,
            },
            MediaFile {
                relative: format!("{}/EFI/stela/stela.cfg", raw.boot_volume),
                bytes: cfg_digest.bytes,
                sha256: cfg_digest.sha256,
                role: MediaFileRole::BootVolume,
            },
        ];
        let system_disk_link = ensure_system_disk_link(&install_dir, &system_path)?;
        Ok(Self {
            build: raw.build,
            installer: raw.installer,
            boot_volume: raw.boot_volume,
            disk: raw.disk,
            development_restore: raw.development_restore,
            install_dir,
            installer_path,
            system_path,
            boot_volume_path,
            receipt_sha256: receipt_digest.sha256,
            files,
            system_disk_link: Some(system_disk_link),
            installer_disk_link: None,
            installer_verified_allocation: None,
            installer_retired: false,
            validated_at: now,
        })
    }

    /// 恢复阶段使用 installer.raw + system.raw；首次启动使用 installed-boot + system.raw。
    pub fn paths(&self) -> MediaPaths {
        MediaPaths {
            installer_raw: self.installer_path.clone(),
            system_raw: self.system_path.clone(),
            installed_boot: self.boot_volume_path.clone(),
        }
    }

    /// Check only the files required by this phase. Restore consumes the source
    /// installer and, before any launch evidence, the original system media;
    /// FirstBoot/Setup consume installed-boot and the writable system disk.
    pub fn verify_for_phase(&self, phase: LaunchPhase) -> Result<()> {
        let cancel = ImageCancelToken::new();
        let mut progress = taovm_images::NoopProgress;
        self.verify_for_phase_with_policy(phase, true, &cancel, &mut progress)
    }

    /// Cancellable/progress-aware phase check. The callback receives bytes and
    /// total for the current file; cancellation is checked between bounded reads
    /// by the shared image hasher. This wrapper keeps the original-system-hash
    /// behavior for callers that have no restore attempt context.
    pub fn verify_for_phase_with(
        &self,
        phase: LaunchPhase,
        cancel: &ImageCancelToken,
        progress: &mut dyn ProgressSink,
    ) -> Result<()> {
        self.verify_for_phase_with_policy(phase, true, cancel, progress)
    }

    /// Phase check with an explicit policy for the writable system image.
    /// `verify_system_source` is true only before the first launch/write; after
    /// that the original media hash is no longer evidence for the writable disk.
    pub fn verify_for_phase_with_policy(
        &self,
        phase: LaunchPhase,
        verify_system_source: bool,
        cancel: &ImageCancelToken,
        progress: &mut dyn ProgressSink,
    ) -> Result<()> {
        if phase == LaunchPhase::Restore && self.installer_retired {
            return Err(Error::new(
                ErrorCode::MediaFileMissing,
                "installer.raw has been explicitly retired; restore cannot start",
            )
            .with_remediation(
                "create a new machine for a fresh restore; do not reuse a retired media set",
            ));
        }
        let required: &[MediaFileRole] = match phase {
            LaunchPhase::Restore if verify_system_source => {
                &[MediaFileRole::Installer, MediaFileRole::SystemDisk]
            }
            LaunchPhase::Restore => &[MediaFileRole::Installer],
            LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant => &[MediaFileRole::BootVolume],
        };
        self.verify_roles(required, cancel, progress)?;
        // The writable disk identity is checked in every phase; content is only
        // compared above when the original media is still authoritative.
        self.verify_writable_disk()?;
        Ok(())
    }

    /// Hash only the requested roles. Missing required roles are a hard failure
    /// so a receipt cannot silently degrade to "nothing to check".
    pub(crate) fn verify_roles(
        &self,
        roles: &[MediaFileRole],
        cancel: &ImageCancelToken,
        progress: &mut dyn ProgressSink,
    ) -> Result<()> {
        for role in roles {
            if !self.files.iter().any(|file| file.role == *role) {
                return Err(Error::new(
                    ErrorCode::MediaFileMissing,
                    format!("media receipt has no {} file", role.label()),
                )
                .with_remediation("rebuild media with the current recovery preparation"));
            }
        }
        for file in self.files.iter().filter(|file| roles.contains(&file.role)) {
            validate_sha256_hex(&file.sha256, "media file sha256").map_err(|_| {
                Error::new(
                    ErrorCode::MediaReceiptMismatch,
                    format!("media file {} has no valid content digest", file.relative),
                )
                .with_remediation(
                    "rebuild media with the current recovery preparation; do not boot unverified media",
                )
            })?;
            let relative = crate::fsx::safe_relative_path(&file.relative, "media file")?;
            let path = self.install_dir.join(&relative);
            if !crate::fsx::is_within(&self.install_dir, &path) {
                return Err(Error::new(
                    ErrorCode::PathEscape,
                    format!("media file escapes install directory: {}", path.display()),
                ));
            }
            let digest = media_file_digest(&path, cancel, progress)?;
            if digest.0 != file.bytes || !digest.1.eq_ignore_ascii_case(&file.sha256) {
                return Err(Error::new(
                    ErrorCode::MediaReceiptMismatch,
                    format!("media file content changed: {}", path.display()),
                )
                .with_remediation("rebuild media; a same-size replacement must not be launched"));
            }
        }
        Ok(())
    }

    /// 显式退场安装盘时同时释放经过同文件核对的身份硬链接，否则该链接仍会占用
    /// 磁盘。删除任一步失败时尽力恢复身份链接；身份不明时拒绝触碰未知文件。
    pub fn retire_installer(&mut self) -> Result<()> {
        if self.installer_retired {
            return Ok(());
        }
        if !crate::fsx::is_within(&self.install_dir, &self.installer_path) {
            return Err(Error::new(
                ErrorCode::PathEscape,
                "installer.raw is outside the install directory",
            ));
        }
        let metadata = std::fs::symlink_metadata(&self.installer_path).map_err(|error| {
            Error::new(
                ErrorCode::MediaFileMissing,
                format!(
                    "installer.raw is missing or unreadable: {} ({error})",
                    self.installer_path.display()
                ),
            )
        })?;
        if crate::fsx::is_link_like(&metadata) || !metadata.is_file() {
            return Err(Error::new(
                ErrorCode::PathConflict,
                "installer.raw is not a regular file",
            )
            .with_remediation("do not remove links or unknown entries"));
        }
        let identity = self.install_dir.join("installer.raw.taovm-id");
        if self
            .installer_disk_link
            .as_ref()
            .is_some_and(|path| *path != identity)
        {
            return Err(Error::new(
                ErrorCode::MediaReceiptMismatch,
                "installer identity path changed",
            ));
        }
        let has_identity = match std::fs::symlink_metadata(&identity) {
            Ok(metadata) => {
                if crate::fsx::is_link_like(&metadata)
                    || !metadata.is_file()
                    || !same_file::is_same_file(&self.installer_path, &identity).map_err(
                        |error| Error::io("compare installer identity before retirement", &error),
                    )?
                {
                    return Err(Error::new(
                        ErrorCode::MediaReceiptMismatch,
                        "installer identity changed before retirement",
                    ));
                }
                true
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && self.installer_disk_link.is_none() =>
            {
                false
            }
            Err(error) => {
                return Err(Error::io(
                    "stat installer identity before retirement",
                    &error,
                ));
            }
        };
        if has_identity {
            std::fs::remove_file(&identity)
                .map_err(|error| Error::io("remove installer identity", &error))?;
        }
        if let Err(error) = std::fs::remove_file(&self.installer_path) {
            if has_identity
                && let Err(rollback) = std::fs::hard_link(&self.installer_path, &identity)
            {
                return Err(Error::new(
                    ErrorCode::MediaReceiptMismatch,
                    format!(
                        "installer retirement failed ({error}); identity restoration failed ({rollback})"
                    ),
                ));
            }
            return Err(Error::io(
                format!("remove {}", self.installer_path.display()),
                &error,
            ));
        }
        self.installer_disk_link = None;
        self.installer_verified_allocation = None;
        self.installer_retired = true;
        Ok(())
    }

    /// 已安装系统的轻量身份检查：boot volume 仍是 receipt 记录的那个普通文件，
    /// 系统盘仍是 receipt 绑定的文件对象。
    ///
    /// 为什么单独提供：正常运行每次启动都要证明“这是当初安装出来的那套介质”，
    /// 但系统盘在安装后已被来宾写入，不能按初始内容重算哈希；这里只核对硬链接
    /// 身份与 boot volume 的存在性，内容校验在 spawn 前另行完成。
    pub fn verify_installed_identity(&self) -> Result<()> {
        let boot = self
            .files
            .iter()
            .find(|file| file.role == MediaFileRole::BootVolume)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::MediaFileMissing,
                    "media receipt has no installed boot volume",
                )
                .with_remediation("rebuild media with the current recovery preparation")
            })?;
        let relative = crate::fsx::safe_relative_path(&boot.relative, "boot volume")?;
        // Receipt paths are relative to the install directory (the boot volume is a
        // directory inside it), so the boundary check uses `install_dir` exactly as
        // `verify_roles` does for the content check.
        let path = self.install_dir.join(&relative);
        if !crate::fsx::is_within(&self.install_dir, &path) {
            return Err(Error::new(
                ErrorCode::PathEscape,
                format!(
                    "boot volume file escapes {}: {}",
                    self.install_dir.display(),
                    path.display()
                ),
            ));
        }
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            Error::new(
                ErrorCode::MediaFileMissing,
                format!(
                    "installed boot volume file is missing: {} ({error})",
                    path.display()
                ),
            )
            .with_remediation(
                "restore the boot volume from the user's backup; do not substitute another directory",
            )
        })?;
        if crate::fsx::is_link_like(&metadata) || !metadata.is_file() {
            return Err(Error::new(
                ErrorCode::PathConflict,
                format!(
                    "installed boot volume file is not a regular file: {}",
                    path.display()
                ),
            )
            .with_remediation("do not launch from a linked or replaced boot volume"));
        }
        // QEMU receives `fat:<boot_volume_path>`, so the directory itself must be a
        // real directory under the install root; otherwise a junction could point the
        // guest's boot files at an unrelated host directory.
        if !crate::fsx::is_within(&self.install_dir, &self.boot_volume_path) {
            return Err(Error::new(
                ErrorCode::PathEscape,
                format!(
                    "installed boot volume is outside the install directory: {}",
                    self.boot_volume_path.display()
                ),
            ));
        }
        let boot_dir = std::fs::symlink_metadata(&self.boot_volume_path).map_err(|error| {
            Error::new(
                ErrorCode::MediaFileMissing,
                format!(
                    "installed boot volume is missing: {} ({error})",
                    self.boot_volume_path.display()
                ),
            )
            .with_remediation("restore the boot volume from the user's backup")
        })?;
        if crate::fsx::is_link_like(&boot_dir) || !boot_dir.is_dir() {
            return Err(Error::new(
                ErrorCode::PathConflict,
                format!(
                    "installed boot volume is not a real directory: {}",
                    self.boot_volume_path.display()
                ),
            )
            .with_remediation("do not launch with a redirected boot volume"));
        }
        self.verify_writable_disk()
    }

    /// The installed system disk is writable after restore. Compare its identity
    /// (regular file, not smaller, same creation time when available), never its
    /// content against the immutable media hash.
    fn verify_writable_disk(&self) -> Result<()> {
        let system = self
            .files
            .iter()
            .find(|file| file.role == MediaFileRole::SystemDisk)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::MediaFileMissing,
                    "media receipt has no system disk",
                )
            })?;
        let metadata = std::fs::symlink_metadata(&self.system_path).map_err(|error| {
            Error::new(
                ErrorCode::MediaFileMissing,
                format!(
                    "installed system disk is missing or unreadable: {} ({error})",
                    self.system_path.display()
                ),
            )
        })?;
        if crate::fsx::is_link_like(&metadata) || !metadata.is_file() {
            return Err(Error::new(
                ErrorCode::PathConflict,
                format!(
                    "installed system disk is not a regular file: {}",
                    self.system_path.display()
                ),
            )
            .with_remediation(
                "restore the disk from the user's backup; do not substitute a link",
            ));
        }
        if metadata.len() < system.bytes {
            return Err(Error::new(
                ErrorCode::MediaReceiptMismatch,
                format!(
                    "installed system disk shrank below its media size: {} < {}",
                    metadata.len(),
                    system.bytes
                ),
            )
            .with_remediation("do not launch a truncated system disk"));
        }
        let Some(link) = &self.system_disk_link else {
            return Err(Error::new(
                ErrorCode::MediaFileMissing,
                "media receipt has no bound writable-disk identity",
            )
            .with_remediation(
                "recreate media with the current recovery preparation; size or timestamps are not accepted as disk identity",
            ));
        };
        let link_meta = std::fs::symlink_metadata(link).map_err(|error| {
            Error::new(
                ErrorCode::MediaFileMissing,
                format!(
                    "writable disk identity link is missing: {} ({error})",
                    link.display()
                ),
            )
            .with_remediation("restore the original disk or create a new machine; do not delete the identity link")
        })?;
        if crate::fsx::is_link_like(&link_meta) || !link_meta.is_file() {
            return Err(Error::new(
                ErrorCode::PathConflict,
                format!(
                    "writable disk identity link is not a regular file: {}",
                    link.display()
                ),
            ));
        }
        let same = same_file::is_same_file(&self.system_path, link).map_err(|error| {
            Error::new(
                ErrorCode::MediaFileMissing,
                format!(
                    "cannot compare writable disk identity {} with {}: {error}",
                    self.system_path.display(),
                    link.display()
                ),
            )
            .with_remediation("do not launch when the bound disk identity cannot be verified")
        })?;
        if !same {
            return Err(Error::new(
                ErrorCode::MediaReceiptMismatch,
                "installed system disk identity changed (not the bound file object)",
            )
            .with_remediation(
                "do not replace the writable disk between restore attempts; restore from backup",
            ));
        }
        Ok(())
    }
}

impl MediaFileRole {
    /// User-facing role label for diagnostics; not persisted.
    const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Installer => "installer.raw",
            Self::SystemDisk => "system.raw",
            Self::BootVolume => "installed-boot",
        }
    }
}

/// Hash one media file with cancellation, progress and file-change detection.
/// The image hasher is reused because it checks the opened handle identity before
/// and after reading; a same-size replacement cannot be attributed to old bytes.
fn media_file_digest(
    path: &Path,
    cancel: &ImageCancelToken,
    progress: &mut dyn ProgressSink,
) -> Result<(u64, String)> {
    let options = HashOptions {
        cancel: cancel.clone(),
        ..HashOptions::default()
    };
    let mut sink = FnProgress(|observation| progress.on_progress(observation));
    taovm_images::hash_file(path, &options, &mut sink)
        .map(|report| (report.bytes_hashed, report.digest.to_string()))
        .map_err(|error| match error {
            ImageError::Cancelled => Error::new(
                ErrorCode::Cancelled,
                "media verification cancelled before it completed",
            )
            .with_remediation("retry when ready; no media was changed"),
            ImageError::FileChanged { .. } => Error::new(
                ErrorCode::MediaReceiptMismatch,
                format!("media file changed while hashing: {}", path.display()),
            )
            .with_remediation("do not launch a file that changed during verification"),
            ImageError::Io { .. }
            | ImageError::NotRegularFile { .. }
            | ImageError::EmptyFile { .. } => Error::new(
                ErrorCode::MediaFileMissing,
                format!("media file is missing or unreadable: {}", path.display()),
            ),
            other => Error::new(
                ErrorCode::MediaReceiptMismatch,
                format!("cannot verify media file {}: {other}", path.display()),
            ),
        })
}

/// Create (or re-verify) a hard-link identity for the writable system disk.
/// A hard link shares the object with `system.raw`, survives guest writes, and
/// stops matching when the path is replaced by another same-size file. Hard
/// links are required; silently falling back to a length-only check would defeat
/// the disk-identity guarantee.
fn ensure_system_disk_link(install_dir: &Path, system_path: &Path) -> Result<PathBuf> {
    let name = system_path
        .file_name()
        .ok_or_else(|| Error::new(ErrorCode::InvalidPath, "system disk has no file name"))?;
    let link = install_dir.join(format!("{}.taovm-id", name.to_string_lossy()));
    match std::fs::symlink_metadata(&link) {
        Ok(metadata) => {
            if crate::fsx::is_link_like(&metadata) || !metadata.is_file() {
                return Err(Error::new(
                    ErrorCode::PathConflict,
                    format!(
                        "disk identity path is not a regular file: {}",
                        link.display()
                    ),
                )
                .with_remediation(
                    "remove only the replacement link after confirming the disk; do not guess",
                ));
            }
            if !same_file::is_same_file(system_path, &link).map_err(|error| {
                Error::io(
                    format!(
                        "compare disk identity {} and {}",
                        system_path.display(),
                        link.display()
                    ),
                    &error,
                )
            })? {
                return Err(Error::new(
                    ErrorCode::MediaReceiptMismatch,
                    format!(
                        "disk identity link no longer points to system.raw: {}",
                        link.display()
                    ),
                )
                .with_remediation(
                    "do not replace the writable disk; restore the original file or create a new machine",
                ));
            }
            Ok(link)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::hard_link(system_path, &link).map_err(|error| {
                Error::new(
                    ErrorCode::MediaReceiptMismatch,
                    format!(
                        "cannot bind writable disk identity {}: {error}",
                        link.display()
                    ),
                )
                .with_remediation(
                    "use a filesystem with hard-link support (NTFS/APFS) for the recovery directory; do not weaken identity checks",
                )
            })?;
            Ok(link)
        }
        Err(error) => Err(Error::io(format!("stat {}", link.display()), &error)),
    }
}

/// 显式重试前保存终结尝试，避免新的启动覆盖原始固件错误和进程证据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostInstallFirmwareFailure {
    pub revision: u64,
    pub post_install: PostInstallState,
    pub diagnostic: Diagnostic,
}

/// 每机完整状态。字段只追加不重命名，`schema_version` 控制迁移。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallRecord {
    pub schema_version: u32,
    pub revision: u64,
    pub machine_id: Uuid,
    pub display_name: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub stage: Stage,
    pub source: SourcePaths,
    pub runtime: RuntimeIdentity,
    pub image: IpswIdentity,
    pub resources: ResourcePlan,
    /// 显式加速器兼容策略；旧状态缺少该字段时按产品默认 WHPX 解码。
    #[serde(default, skip_serializing_if = "AcceleratorPolicy::is_whpx")]
    pub accelerator_policy: AcceleratorPolicy,
    pub p04: P04BindingRecord,
    /// Monotonic fact that a launch was authorized and may have accessed or
    /// written system.raw. Set before `begin_launch` returns and never cleared;
    /// this must not depend on serial log progress. A later failed launch cannot
    /// erase the fact from an earlier attempt.
    #[serde(default)]
    pub system_disk_exposed: bool,
    pub media: Option<MediaReceipt>,
    pub restore: Option<RestoreAttempt>,
    pub post_install: Option<PostInstallState>,
    /// 旧状态缺少此字段时为空；每次显式重试前保留完整终结尝试。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub post_install_firmware_failures: Vec<PostInstallFirmwareFailure>,
    pub last_error: Option<Diagnostic>,
    pub notices: Vec<String>,
}

impl InstallRecord {
    /// 创建 Prepared 记录。参数与持久化字段一一对应，保持构造处可读；调用方只在
    /// 预检通过后使用，不能把未校验的 runtime/image 传进来。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        machine_id: Uuid,
        display_name: String,
        now: Timestamp,
        source: SourcePaths,
        runtime: RuntimeIdentity,
        image: IpswIdentity,
        resources: ResourcePlan,
        p04: P04BindingRecord,
    ) -> Self {
        Self {
            schema_version: RECORD_SCHEMA_VERSION,
            revision: 1,
            machine_id,
            display_name,
            created_at: now.clone(),
            updated_at: now,
            stage: Stage::Prepared,
            source,
            runtime,
            image,
            resources,
            accelerator_policy: AcceleratorPolicy::Whpx,
            p04,
            system_disk_exposed: false,
            media: None,
            restore: None,
            post_install: None,
            post_install_firmware_failures: Vec::new(),
            last_error: None,
            notices: Vec::new(),
        }
    }

    /// 以完成标记、提升、原始介质回执和已结算的恢复为依据确认安装后阶段。
    /// 即使当前是终态，仍可用持久化的安装后阶段解释现场。
    pub fn restored_post_install_phase(&self) -> Option<LaunchPhase> {
        if !self.system_disk_exposed || self.media.is_none() {
            return None;
        }
        let restore = self.restore.as_ref()?;
        if !matches!(restore.process, ProcessState::Exited { .. })
            || !restore.completion.complete_marker_seen
            || !restore.completion.promoted
            || restore.completion.wrong_mode_marker_seen
        {
            return None;
        }
        let post = self.post_install.as_ref()?;
        if self.stage != post.stage
            && !matches!(self.stage, Stage::Failed | Stage::Blocked | Stage::Ready)
        {
            return None;
        }
        match post.stage {
            Stage::FirstBoot => Some(LaunchPhase::FirstBoot),
            Stage::SetupAssistant => Some(LaunchPhase::SetupAssistant),
            _ => None,
        }
    }

    /// 已退出且无失败证据的安装后会话可明确续接。尝试序号仍递增，供审计和防止重放。
    pub fn can_resume_interrupted_post_install(&self) -> bool {
        matches!(self.stage, Stage::FirstBoot | Stage::SetupAssistant)
            && self.restored_post_install_phase().is_some()
            && self.last_error.is_none()
            && self.post_install.as_ref().is_some_and(|post| {
                (1..u32::MAX).contains(&post.attempt)
                    && post.last_error.is_none()
                    && post
                        .last_progress
                        .as_ref()
                        .is_none_or(|progress| progress.failure.is_none())
                    && matches!(post.process, ProcessState::Exited { .. })
            })
    }

    /// 只对已确认恢复完成、安装后进程已结算且诊断一致的固件终态开放重试。
    pub fn post_install_firmware_retry_phase(&self) -> Option<LaunchPhase> {
        if self.stage != Stage::Failed {
            return None;
        }
        let phase = self.restored_post_install_phase()?;
        let post = self.post_install.as_ref()?;
        if !matches!(post.process, ProcessState::Exited { .. })
            || post.attempt == 0
            || post.attempt >= MAX_STAGE_ATTEMPTS
        {
            return None;
        }
        let diagnostic = self.last_error.as_ref()?;
        let serial_failure = post.last_progress.as_ref()?.failure.as_ref()?;
        if diagnostic.code != ErrorCode::FirmwareFatal
            || diagnostic.retryable
            || diagnostic.stage.as_deref() != Some(post.stage.as_str())
            || post.last_error.as_ref() != Some(diagnostic)
            || serial_failure.kind != crate::serial::SerialFailureKind::FirmwareFatal
            || serial_failure.retryable
        {
            return None;
        }
        Some(phase)
    }

    /// 仅消费绑定机器、修订、阶段和下一次次数的显式确认；先保存旧证据再开放同阶段重试。
    pub fn rearm_post_install_firmware_retry(
        &mut self,
        machine_id: Uuid,
        phase: LaunchPhase,
        next_attempt: u32,
        revision: u64,
        now: Timestamp,
    ) -> Result<()> {
        let eligible = self.post_install_firmware_retry_phase() == Some(phase);
        let post = self.post_install.as_ref();
        if !eligible
            || self.machine_id != machine_id
            || self.revision != revision
            || post.and_then(|post| post.attempt.checked_add(1)) != Some(next_attempt)
        {
            return Err(Error::new(
                ErrorCode::RetryNotAllowed,
                "firmware retry confirmation does not match the settled post-install failure",
            ));
        }
        let post = self
            .post_install
            .as_ref()
            .expect("eligible post-install state");
        let diagnostic = self
            .last_error
            .as_ref()
            .expect("eligible firmware diagnostic");
        self.post_install_firmware_failures
            .push(PostInstallFirmwareFailure {
                revision: self.revision,
                post_install: post.clone(),
                diagnostic: diagnostic.clone(),
            });
        self.stage = post.stage;
        let post = self
            .post_install
            .as_mut()
            .expect("eligible post-install state");
        post.retry_pending = true;
        post.last_error
            .as_mut()
            .expect("eligible post-install diagnostic")
            .retryable = true;
        self.last_error
            .as_mut()
            .expect("eligible firmware diagnostic")
            .retryable = true;
        self.updated_at = now;
        Ok(())
    }

    /// 加载/提交前的一致性检查，防止手工编辑把状态推进到没有证据的阶段。
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != RECORD_SCHEMA_VERSION {
            return Err(Error::new(
                ErrorCode::StateCorrupt,
                format!(
                    "unsupported state schema {} (expected {})",
                    self.schema_version, RECORD_SCHEMA_VERSION
                ),
            ));
        }
        if self.p04.machine_id != self.machine_id {
            return Err(Error::new(
                ErrorCode::StateCorrupt,
                "P04 binding machine id does not match state machine id",
            ));
        }
        if self.stage.requires_media() && self.media.is_none() {
            return Err(Error::new(
                ErrorCode::StateCorrupt,
                "stage requires a validated media receipt",
            ));
        }
        if !self.system_disk_exposed
            && matches!(
                self.stage,
                Stage::Restoring | Stage::FirstBoot | Stage::SetupAssistant | Stage::Ready
            )
        {
            return Err(Error::new(
                ErrorCode::StateCorrupt,
                "stage implies a possible disk launch but the exposure fact is missing",
            )
            .with_remediation(
                "inspect the original disk and recovery evidence; do not re-hash the writable disk as if it were media",
            ));
        }
        if self.stage == Stage::Restoring && self.restore.is_none() {
            return Err(Error::new(
                ErrorCode::StateCorrupt,
                "restoring stage has no restore attempt",
            ));
        }
        // 安装器阶段永远不建立回环转发；出现非空规则说明状态被手改过，
        // 不能把它当成“监听已建立”的证据带进端口/SSH 报告。
        if self
            .restore
            .as_ref()
            .is_some_and(|restore| !restore.port_forwards.is_empty())
        {
            return Err(Error::new(
                ErrorCode::StateCorrupt,
                "restore attempt records loopback forwards, which the installer phase never opens",
            )
            .with_remediation(
                "inspect the state file; do not hand-edit launch evidence or port rules",
            ));
        }
        if matches!(self.stage, Stage::FirstBoot | Stage::SetupAssistant)
            && self.post_install.is_none()
        {
            return Err(Error::new(
                ErrorCode::StateCorrupt,
                "post-install stage has no post-install state",
            ));
        }
        // 有转发规则却没有“启动前端口检查通过”的记录，说明证据被手改或写回不完整：
        // 报告无法把监听归到本次启动，必须把状态本身报成损坏而不是默默降级。
        if self
            .post_install
            .as_ref()
            .is_some_and(|post| !post.port_forwards.is_empty() && !post.port_check_passed)
        {
            return Err(Error::new(
                ErrorCode::StateCorrupt,
                "post-install forwards are recorded without the launch-time port check",
            )
            .with_remediation(
                "inspect the state file; do not hand-edit launch evidence or port rules",
            ));
        }
        if let Some(post) = &self.post_install
            && post.stage != self.stage
            && matches!(self.stage, Stage::FirstBoot | Stage::SetupAssistant)
        {
            return Err(Error::new(
                ErrorCode::StateCorrupt,
                "post-install state stage does not match record stage",
            ));
        }
        if let Some(post) = &self.post_install
            && let Some(phase) = post.launch_phase
            && (phase == LaunchPhase::Restore
                || (self.stage == Stage::FirstBoot && phase != LaunchPhase::FirstBoot)
                || (self.stage == Stage::SetupAssistant
                    && phase == LaunchPhase::FirstBoot
                    && !post
                        .last_progress
                        .as_ref()
                        .is_some_and(|progress| progress.frame_ready)))
        {
            return Err(Error::new(
                ErrorCode::StateCorrupt,
                "post-install launch phase is inconsistent with its evidence",
            ));
        }
        Ok(())
    }

    /// 最近一次**已确认**启动实际使用的回环转发规则。
    ///
    /// 只返回 `qemu_args_sha256` 存在（即已经 ACK）的那一份：仍在 `Launching` 的
    /// 会话没有“已建立”的证据，返回空切片，调用方必须把它当成未知而不是
    /// “没转发”。当前配置与这份规则不同时，说明改动要到下一次启动才生效。
    pub fn launched_forwards(&self) -> &[LoopbackForward] {
        if let Some(post) = &self.post_install
            && post.qemu_args_sha256.is_some()
        {
            return &post.port_forwards;
        }
        if let Some(restore) = &self.restore
            && restore.qemu_args_sha256.is_some()
        {
            return &restore.port_forwards;
        }
        &[]
    }

    /// 最近一次已确认启动是否记录过“启动前端口检查通过”。
    ///
    /// 与 [`Self::launched_forwards`] 一一对应：只有已 ACK 的那一份才能作为
    /// “启动那一刻端口空闲”的证据；旧记录缺该字段时为 false。
    pub fn port_check_passed(&self) -> bool {
        if let Some(post) = &self.post_install
            && post.qemu_args_sha256.is_some()
        {
            return post.port_check_passed;
        }
        if let Some(restore) = &self.restore
            && restore.qemu_args_sha256.is_some()
        {
            return restore.port_check_passed;
        }
        false
    }

    /// 记录已校验介质。相同回执重复记录是幂等的；不同回执拒绝，防止静默换介质。
    pub fn record_media(&mut self, receipt: MediaReceipt, now: Timestamp) -> Result<()> {
        if let Some(existing) = &self.media {
            if existing.receipt_sha256 == receipt.receipt_sha256 {
                return Ok(());
            }
            return Err(Error::new(
                ErrorCode::MediaReceiptMismatch,
                "a different media receipt is already bound to this machine",
            )
            .with_remediation("create a new machine for a different IPSW/media set; do not replace media in place"));
        }
        if !matches!(self.stage, Stage::Prepared | Stage::MediaReady) {
            return Err(Error::new(
                ErrorCode::StageTransitionInvalid,
                format!("cannot attach media in stage {}", self.stage.as_str()),
            ));
        }
        self.media = Some(receipt);
        self.stage = Stage::MediaReady;
        self.restore = None;
        self.post_install = None;
        self.last_error = None;
        self.notices.clear();
        self.updated_at = now;
        Ok(())
    }

    /// 显式退役恢复专用 installer.raw。只在首次启动/设置助理/就绪阶段可用；
    /// 不自动删除，不接受“腾空间”之类的隐式路径。
    pub fn retire_installer_media(&mut self, now: Timestamp) -> Result<()> {
        if !matches!(
            self.stage,
            Stage::FirstBoot | Stage::SetupAssistant | Stage::Ready
        ) {
            return Err(Error::new(
                ErrorCode::StageTransitionInvalid,
                format!(
                    "cannot retire installer.raw in stage {}",
                    self.stage.as_str()
                ),
            )
            .with_remediation(
                "retire only after the restore is promoted; keep the installer for restore/retry",
            ));
        }
        let media = self.media.as_mut().ok_or_else(|| {
            Error::new(
                ErrorCode::MediaNotReady,
                "cannot retire installer.raw without a media receipt",
            )
        })?;
        media.retire_installer()?;
        self.updated_at = now;
        Ok(())
    }

    /// 为某个阶段持久化 `Launching` 并生成启动描述。状态必须先由调用方提交，
    /// 再让 P08 执行；这样崩溃后最多需要一次进程对账，不会重复启动。
    pub fn begin_launch(
        &mut self,
        phase: LaunchPhase,
        now: Timestamp,
        serial_size: u64,
        layout: &RecoveryLayout,
    ) -> Result<LaunchSpec> {
        // Keep the historical API uncancellable for callers that only need a
        // one-shot launch; the adapter uses `begin_launch_with` so a 40 GB media
        // re-check can be interrupted without weakening the verification.
        let cancel = ImageCancelToken::new();
        let mut progress = taovm_images::NoopProgress;
        self.begin_launch_with(phase, now, serial_size, layout, &cancel, &mut progress)
    }

    /// Cancellable/progress-aware variant of [`Self::begin_launch`]. The permit
    /// is still allocated only after the phase media check succeeds, and the
    /// caller must commit the returned spec before spawning anything.
    pub fn begin_launch_with(
        &mut self,
        phase: LaunchPhase,
        now: Timestamp,
        serial_size: u64,
        layout: &RecoveryLayout,
        cancel: &ImageCancelToken,
        progress: &mut dyn ProgressSink,
    ) -> Result<LaunchSpec> {
        self.begin_launch_inner(phase, now, serial_size, layout, cancel, progress, None)
    }

    /// 安装执行入口把空间门禁放在同一次可取消介质校验之后、状态变化之前；
    /// 这样不会重复计算安装盘摘要，也不会因空间失败留下 Launching 许可。
    #[allow(clippy::too_many_arguments)]
    pub fn begin_launch_with_space(
        &mut self,
        phase: LaunchPhase,
        now: Timestamp,
        serial_size: u64,
        layout: &RecoveryLayout,
        cancel: &ImageCancelToken,
        progress: &mut dyn ProgressSink,
        policy: &crate::space::SpacePolicy,
    ) -> Result<LaunchSpec> {
        self.begin_launch_inner(
            phase,
            now,
            serial_size,
            layout,
            cancel,
            progress,
            Some(policy),
        )
    }

    /// 两种入口共用同一阶段转换，确保新增空间门禁不能绕过既有介质或许可校验。
    #[allow(clippy::too_many_arguments)]
    fn begin_launch_inner(
        &mut self,
        phase: LaunchPhase,
        now: Timestamp,
        serial_size: u64,
        layout: &RecoveryLayout,
        cancel: &ImageCancelToken,
        progress: &mut dyn ProgressSink,
        policy: Option<&crate::space::SpacePolicy>,
    ) -> Result<LaunchSpec> {
        let permit_id = Uuid::new_v4();
        if let Some(media) = &mut self.media {
            // Before the first launch/write, the original system.raw content is
            // still authoritative. Once a launch may have exposed the writable
            // disk, only the bound disk identity is checked; hashing old media
            // again would reject a legitimate restore retry. This fact is
            // persisted and monotonic, not derived from serial log progress.
            let verify_system_source = !self.system_disk_exposed;
            if let Some(policy) = policy {
                media.verify_and_check_space(
                    phase,
                    verify_system_source,
                    layout,
                    policy,
                    cancel,
                    progress,
                )?;
            } else {
                media.verify_for_phase_with_policy(
                    phase,
                    verify_system_source,
                    cancel,
                    progress,
                )?;
            }
        }
        match phase {
            LaunchPhase::Restore => self.begin_restore(now.clone(), serial_size, permit_id)?,
            LaunchPhase::FirstBoot => {
                self.begin_post_install(Stage::FirstBoot, now.clone(), serial_size, permit_id)?
            }
            LaunchPhase::SetupAssistant => {
                self.begin_post_install(Stage::SetupAssistant, now.clone(), serial_size, permit_id)?
            }
        }
        // Persist the possibility of disk access before returning a launch spec;
        // P08 must commit this state before spawning. Never reset on retry failure.
        self.system_disk_exposed = true;
        self.updated_at = now.clone();
        let permit = LaunchPermit {
            id: permit_id,
            machine_id: self.machine_id,
            phase,
            attempt: self.current_attempt(phase),
            requested_at: now,
        };
        self.build_launch_spec(layout, phase, permit)
    }

    /// 开始/重试恢复。恢复完成但尚未提升时拒绝再次启动，必须先走提升逻辑。
    fn begin_restore(&mut self, now: Timestamp, serial_size: u64, permit_id: Uuid) -> Result<()> {
        // 只有待启动或可重试的恢复阶段允许进入；Failed/Blocked/Ready 一律拒绝，
        // 防止把拒绝或未知阶段包装成一次新尝试。
        if !matches!(self.stage, Stage::MediaReady | Stage::Restoring) {
            return Err(Error::new(
                ErrorCode::StageTransitionInvalid,
                format!("cannot launch restore from stage {}", self.stage.as_str()),
            ));
        }
        if self.media.is_none() {
            return Err(Error::new(
                ErrorCode::MediaNotReady,
                "cannot launch restore before media is built and validated",
            ));
        }
        let attempt = if let Some(restore) = &self.restore {
            if restore.process.is_active() {
                return Err(Error::new(
                    ErrorCode::LaunchAlreadyPending,
                    "restore process is already launching or running",
                ));
            }
            if restore.completion.complete_marker_seen {
                return Err(Error::new(
                    ErrorCode::StageTransitionInvalid,
                    "restore already reached its completion marker; promote to first boot instead",
                ));
            }
            restore.attempt.saturating_add(1)
        } else {
            1
        };
        if attempt > MAX_STAGE_ATTEMPTS {
            return Err(Error::new(
                ErrorCode::RetryNotAllowed,
                format!("restore attempt {attempt} exceeds the {MAX_STAGE_ATTEMPTS}-attempt limit"),
            )
            .with_remediation(
                "inspect serial.log and the data directory; do not loop destructive restores",
            ));
        }
        self.stage = Stage::Restoring;
        self.restore = Some(RestoreAttempt {
            attempt,
            started_at: now.clone(),
            last_serial_growth_at: now.clone(),
            progress_watch: ProgressWatch::default(),
            log_offset: serial_size,
            wrote_any: false,
            development_restore: self.resources.development_restore,
            process: ProcessState::Launching {
                permit_id,
                requested_at: now,
            },
            completion: CompletionEvidence::default(),
            last_progress: None,
            user_stopped: false,
            retry_pending: false,
            last_error: None,
            qemu_args_sha256: None,
            qmp_socket: None,
            port_forwards: Vec::new(),
            port_check_passed: false,
        });
        self.last_error = None;
        self.post_install = None;
        Ok(())
    }

    /// 开始/重试首次启动或设置助理。FirstBoot → SetupAssistant 是自动续接，不是重跑安装。
    fn begin_post_install(
        &mut self,
        phase_stage: Stage,
        now: Timestamp,
        serial_size: u64,
        permit_id: Uuid,
    ) -> Result<()> {
        if self.restored_post_install_phase().is_none() {
            return Err(Error::new(
                ErrorCode::StageTransitionInvalid,
                "cannot start the installed system without a settled, completed restore",
            ));
        }
        let transition_to_setup =
            phase_stage == Stage::SetupAssistant && self.stage == Stage::FirstBoot;
        if !transition_to_setup && self.stage != phase_stage {
            return Err(Error::new(
                ErrorCode::StageTransitionInvalid,
                format!(
                    "cannot launch {:?} from stage {}",
                    phase_stage,
                    self.stage.as_str()
                ),
            ));
        }
        let previous = self.post_install.clone();
        if let Some(post) = &previous
            && post.process.is_active()
        {
            return Err(Error::new(
                ErrorCode::LaunchAlreadyPending,
                "post-install process is already launching or running",
            ));
        }
        let attempt = if transition_to_setup {
            1
        } else {
            previous
                .as_ref()
                .map_or(Some(1), |post| post.attempt.checked_add(1))
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::RetryNotAllowed,
                        "post-install attempt number exhausted",
                    )
                })?
        };
        if attempt > MAX_STAGE_ATTEMPTS && !self.can_resume_interrupted_post_install() {
            return Err(Error::new(
                ErrorCode::RetryNotAllowed,
                format!(
                    "post-install attempt {attempt} exceeds the {MAX_STAGE_ATTEMPTS}-attempt limit"
                ),
            ));
        }
        let repair_restarted =
            transition_to_setup || previous.as_ref().is_some_and(|post| post.repair_restarted);
        self.stage = phase_stage;
        self.post_install = Some(PostInstallState {
            stage: phase_stage,
            launch_phase: Some(if phase_stage == Stage::FirstBoot {
                LaunchPhase::FirstBoot
            } else {
                LaunchPhase::SetupAssistant
            }),
            attempt,
            started_at: now.clone(),
            last_serial_growth_at: now.clone(),
            progress_watch: ProgressWatch::default(),
            log_offset: serial_size,
            process: ProcessState::Launching {
                permit_id,
                requested_at: now,
            },
            repair_restarted,
            last_progress: None,
            user_stopped: false,
            retry_pending: false,
            last_error: None,
            qemu_args_sha256: None,
            qmp_socket: None,
            port_forwards: Vec::new(),
            port_check_passed: false,
        });
        self.last_error = None;
        Ok(())
    }

    /// 返回当前阶段尝试号，供 permit 与 LaunchSpec 使用。
    fn current_attempt(&self, phase: LaunchPhase) -> u32 {
        match phase {
            LaunchPhase::Restore => self.restore.as_ref().map_or(1, |value| value.attempt),
            LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant => {
                self.post_install.as_ref().map_or(1, |value| value.attempt)
            }
        }
    }

    /// 确认 P08 已启动进程。重复 ACK 同一个 permit/PID 是幂等的；不同 permit 拒绝。
    pub fn acknowledge_launch(&mut self, ack: LaunchAck) -> Result<()> {
        validate_sha256_hex(&ack.qemu_args_sha256, "launch qemu_args_sha256")?;
        let stage = self.stage;
        let process = match stage {
            Stage::Restoring => self.restore.as_mut().map(|value| &mut value.process),
            Stage::FirstBoot | Stage::SetupAssistant => {
                self.post_install.as_mut().map(|value| &mut value.process)
            }
            _ => None,
        }
        .ok_or_else(|| {
            Error::new(
                ErrorCode::LaunchNotReconciled,
                "no active launch slot for acknowledgement",
            )
        })?;
        let current = process.clone();
        match current {
            ProcessState::Launching { permit_id, .. } if permit_id == ack.permit_id => {
                *process = ProcessState::Running {
                    permit_id: ack.permit_id,
                    pid: ack.pid,
                    started_at: ack.started_at.clone(),
                    process_start_time: ack.process_start_time,
                };
            }
            ProcessState::Running { permit_id, pid, .. }
                if permit_id == ack.permit_id && pid == ack.pid => {}
            _ => {
                return Err(Error::new(
                    ErrorCode::LaunchNotReconciled,
                    format!(
                        "launch acknowledgement {} does not match the pending permit",
                        ack.permit_id
                    ),
                ));
            }
        }
        match stage {
            Stage::Restoring => {
                if let Some(restore) = &mut self.restore {
                    restore.qemu_args_sha256 = Some(ack.qemu_args_sha256);
                    restore.qmp_socket = Some(ack.qmp_socket);
                    restore.port_forwards = ack.port_forwards;
                    restore.port_check_passed = ack.port_check_passed;
                }
            }
            Stage::FirstBoot | Stage::SetupAssistant => {
                if let Some(post) = &mut self.post_install {
                    post.qemu_args_sha256 = Some(ack.qemu_args_sha256);
                    post.qmp_socket = Some(ack.qmp_socket);
                    post.port_forwards = ack.port_forwards;
                    post.port_check_passed = ack.port_check_passed;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// 合并串口进度。同一阶段/尝试内先与上一次进度合并，普通遥测和旧消息不能
    /// 冲掉阶段、百分比或失败/完成证据；恢复完成标记出现后不追认失败；错误模式
    /// 标记直接阻断。`next_offset` 必须不小于已记录偏移，否则说明日志被截断/轮转。
    pub fn observe_serial(
        &mut self,
        progress: SerialProgress,
        next_offset: u64,
        now: Timestamp,
    ) -> Result<()> {
        if self.stage == Stage::Restoring {
            let (development_restore, previous) = {
                let restore = self.restore.as_ref().ok_or_else(|| {
                    Error::new(
                        ErrorCode::StateCorrupt,
                        "restoring stage has no restore attempt",
                    )
                })?;
                (restore.development_restore, restore.last_progress.clone())
            };
            let mode = SerialMode::Restore {
                development_restore,
            };
            let progress = match previous.as_ref() {
                Some(previous) => merge_progress(mode, previous, &progress),
                None => progress,
            };
            let advanced = progress_advances(mode, previous.as_ref(), &progress);
            let restore = self.restore.as_mut().ok_or_else(|| {
                Error::new(
                    ErrorCode::StateCorrupt,
                    "restoring stage has no restore attempt",
                )
            })?;
            if next_offset < restore.log_offset {
                return Err(Error::new(
                    ErrorCode::SerialUnreadable,
                    "serial log moved backwards; refusing to skip completion evidence",
                ));
            }
            if next_offset > restore.log_offset {
                restore.wrote_any = true;
                restore.last_serial_growth_at = now.clone();
            }
            if advanced {
                restore.progress_watch.advance(&now);
            }
            restore.log_offset = next_offset;
            restore.last_progress = Some(progress.clone());
            if progress.wrong_mode_marker_seen {
                restore.completion.wrong_mode_marker_seen = true;
                let diagnostic = Error::new(
                    ErrorCode::StageTransitionInvalid,
                    "serial log shows the completion marker for a different restore mode",
                )
                .with_remediation(
                    "inspect serial.log and recreate media with the intended mode; do not promote",
                )
                .at_stage(Stage::Restoring.as_str())
                .diagnostic;
                self.stage = Stage::Blocked;
                self.last_error = Some(diagnostic);
                return Ok(());
            }
            if progress.complete_marker_seen {
                restore.completion.complete_marker_seen = true;
                return Ok(());
            }
            if let Some(failure) = &progress.failure {
                let diagnostic = diagnostic_from_failure(failure, Stage::Restoring);
                if failure.retryable {
                    restore.retry_pending = true;
                    restore.last_error = Some(diagnostic.clone());
                    self.last_error = Some(diagnostic);
                } else {
                    restore.retry_pending = false;
                    restore.last_error = Some(diagnostic.clone());
                    self.last_error = Some(diagnostic);
                    self.stage = Stage::Failed;
                }
            }
            return Ok(());
        }
        if matches!(self.stage, Stage::FirstBoot | Stage::SetupAssistant) {
            let stage = self.stage;
            let mode = if stage == Stage::FirstBoot {
                SerialMode::FirstBoot
            } else {
                SerialMode::SetupAssistant
            };
            let previous = self
                .post_install
                .as_ref()
                .and_then(|post| post.last_progress.clone());
            let progress = match previous.as_ref() {
                Some(previous) => merge_progress(mode, previous, &progress),
                None => progress,
            };
            let advanced = progress_advances(mode, previous.as_ref(), &progress);
            let post = self.post_install.as_mut().ok_or_else(|| {
                Error::new(ErrorCode::StateCorrupt, "post-install stage has no state")
            })?;
            if next_offset < post.log_offset {
                return Err(Error::new(
                    ErrorCode::SerialUnreadable,
                    "serial log moved backwards; refusing to skip completion evidence",
                ));
            }
            if next_offset > post.log_offset {
                post.last_serial_growth_at = now.clone();
            }
            if advanced {
                post.progress_watch.advance(&now);
            }
            post.log_offset = next_offset;
            post.last_progress = Some(progress.clone());
            // 明确失败与桌面证据同批到达时先保留失败，不能把任务包装成 Ready。
            if let Some(failure) = &progress.failure {
                let diagnostic = diagnostic_from_failure(failure, stage);
                post.retry_pending = failure.retryable;
                post.last_error = Some(diagnostic.clone());
                self.last_error = Some(diagnostic);
                if !failure.retryable {
                    self.stage = Stage::Failed;
                }
                return Ok(());
            }
            if progress.desktop_or_login_ready {
                post.retry_pending = false;
                post.last_error = None;
                self.last_error = None;
                self.stage = Stage::Ready;
                return Ok(());
            }
            if stage == Stage::FirstBoot && progress.frame_ready {
                self.stage = Stage::SetupAssistant;
                post.stage = Stage::SetupAssistant;
                post.repair_restarted = true;
            }
            if progress.watchdog_reset {
                push_notice(&mut self.notices, "watchdog_reset");
            }
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::StageTransitionInvalid,
            format!(
                "cannot merge serial progress in stage {}",
                self.stage.as_str()
            ),
        ))
    }

    /// 处理进程退出并决定自动续接/重试/失败。首次启动按实际启动阶段结算，
    /// 取消与完成交错时只记录已完成事实，不自动启动下一阶段。
    pub fn on_process_exit(
        &mut self,
        exit_code: Option<i32>,
        progress: &SerialProgress,
        serial_size: u64,
        now: Timestamp,
    ) -> Result<ExitDecision> {
        let was_running_post_install = self.restored_post_install_phase().is_some()
            && self
                .post_install
                .as_ref()
                .is_some_and(|post| post.process.is_running());
        // 先用退出前的阶段确定这是哪一次尝试；串口合并可能把 FirstBoot 推进到
        // SetupAssistant，但退出的进程仍应走 first-boot 决策。
        let unknown_legacy_launch = self.stage == Stage::SetupAssistant
            && self
                .post_install
                .as_ref()
                .is_some_and(|post| post.launch_phase.is_none());
        let phase = match self.stage {
            Stage::Restoring => LaunchPhase::Restore,
            Stage::FirstBoot => LaunchPhase::FirstBoot,
            Stage::SetupAssistant => self
                .post_install
                .as_ref()
                .and_then(|post| post.launch_phase)
                .unwrap_or(LaunchPhase::SetupAssistant),
            Stage::Ready => {
                self.mark_any_active_process_exited(exit_code, now.clone())?;
                return Ok(ExitDecision::Ready);
            }
            Stage::Failed => {
                let transfer_retry = self.refine_failed_terminal_progress(progress, serial_size)?;
                self.mark_any_active_process_exited(exit_code, now.clone())?;
                return if transfer_retry {
                    Ok(ExitDecision::RetryAvailable {
                        phase: LaunchPhase::Restore,
                    })
                } else {
                    Ok(ExitDecision::Failed)
                };
            }
            Stage::Blocked => {
                self.mark_any_active_process_exited(exit_code, now.clone())?;
                return Ok(ExitDecision::NeedsUser {
                    reason: "stage is blocked pending user decision".to_string(),
                });
            }
            _ => {
                return Ok(ExitDecision::NeedsUser {
                    reason: format!("process exited in stage {}", self.stage.as_str()),
                });
            }
        };
        self.observe_serial(progress.clone(), serial_size, now.clone())?;
        if matches!(self.stage, Stage::Ready | Stage::Failed | Stage::Blocked) {
            self.mark_process_exited(phase, exit_code, now.clone())?;
            return match self.stage {
                Stage::Ready => Ok(ExitDecision::Ready),
                Stage::Failed => Ok(ExitDecision::Failed),
                Stage::Blocked => Ok(ExitDecision::NeedsUser {
                    reason: "stage is blocked pending user decision".to_string(),
                }),
                _ => Ok(ExitDecision::NeedsUser {
                    reason: "unexpected stage after serial merge".to_string(),
                }),
            };
        }
        // 退出决策必须使用已合并的持久进度：调用方可能只传入最后一块普通遥测，
        // 若沿用原始入参，先前的失败/完成/帧证据会在退出瞬间被冲掉。
        let effective = self
            .last_progress()
            .cloned()
            .unwrap_or_else(|| progress.clone());
        self.mark_process_exited(phase, exit_code, now.clone())?;
        if self.user_stopped(phase) {
            if phase == LaunchPhase::Restore && effective.complete_marker_seen {
                self.promote_after_restore(serial_size, now)?;
            } else if phase == LaunchPhase::FirstBoot && effective.frame_ready {
                self.enter_setup_assistant(serial_size, now)?;
            }
            return Ok(ExitDecision::Stopped);
        }
        // 进程已结算但未知退出码，本身不能证明启动故障。已知的首启交接仍交给
        // 原有推进逻辑，其他情况保留当前已恢复的阶段，等待用户明确续接。
        let first_boot_handoff = phase == LaunchPhase::FirstBoot
            && (effective.frame_ready
                || (effective.bundle_repair_restart && effective.restart_code_15));
        if was_running_post_install
            && !unknown_legacy_launch
            && !first_boot_handoff
            && (exit_code.is_none()
                || (phase == LaunchPhase::SetupAssistant
                    && exit_code == Some(0)
                    && effective.frame_ready))
            && self.can_resume_interrupted_post_install()
        {
            return Ok(ExitDecision::Stopped);
        }
        if unknown_legacy_launch {
            // 旧记录在首帧后可能来自首次启动，也可能来自设置助理；两者退出
            // 决策不同，不能仅凭展示阶段或 frame_ready 猜测并自动续接/重试。
            let diagnostic = Error::new(
                ErrorCode::LaunchNotReconciled,
                "legacy post-install state does not identify the exited launch phase",
            )
            .with_remediation(
                "inspect the original launch evidence before choosing the next action",
            )
            .at_stage(Stage::SetupAssistant.as_str())
            .diagnostic;
            self.last_error = Some(diagnostic.clone());
            if let Some(post) = &mut self.post_install {
                post.last_error = Some(diagnostic);
                post.retry_pending = false;
            }
            return Ok(ExitDecision::NeedsUser {
                reason: "legacy launch phase is unknown".to_owned(),
            });
        }
        match phase {
            LaunchPhase::Restore => self.exit_restore(&effective, serial_size, now),
            LaunchPhase::FirstBoot => self.exit_first_boot(&effective, serial_size, now),
            LaunchPhase::SetupAssistant => self.exit_setup_assistant(&effective),
        }
    }

    /// 失败已确定后补充同一尝试的尾部证据，不因迟到的完成标记伪造成功；
    /// 通用拒绝仅能被更具体的 FDR 或完整传输中断证据修正，后者仍需显式重试；
    /// 其他已确认的失败保持原诊断。
    fn refine_failed_terminal_progress(
        &mut self,
        progress: &SerialProgress,
        serial_size: u64,
    ) -> Result<bool> {
        let Some((mode, offset)) = self.serial_attempt_cursor() else {
            return Ok(false);
        };
        if serial_size < offset {
            return Err(Error::new(
                ErrorCode::SerialUnreadable,
                "serial log moved backwards",
            ));
        }
        let Some(previous) = self.last_progress().cloned() else {
            return Ok(false);
        };
        if self.last_error.is_none() {
            let saved = self
                .post_install
                .as_ref()
                .and_then(|post| post.last_error.clone())
                .or_else(|| {
                    self.restore
                        .as_ref()
                        .and_then(|restore| restore.last_error.clone())
                });
            let evidence = previous.failure.as_ref().map(|failure| {
                let stage = match mode {
                    SerialMode::Restore { .. } => Stage::Restoring,
                    SerialMode::FirstBoot => Stage::FirstBoot,
                    SerialMode::SetupAssistant => Stage::SetupAssistant,
                };
                diagnostic_from_failure(failure, stage)
            });
            self.last_error = saved.or(evidence);
        }
        let mut merged = merge_progress(mode, &previous, progress);
        let mut previous_for_failure = previous.clone();
        previous_for_failure.complete_marker_seen = false;
        let mut incoming_for_failure = progress.clone();
        incoming_for_failure.complete_marker_seen = false;
        let candidate = merge_progress(mode, &previous_for_failure, &incoming_for_failure).failure;
        let more_specific_fdr = self
            .last_error
            .as_ref()
            .is_some_and(|d| d.code == ErrorCode::RestoreRefused)
            && candidate
                .as_ref()
                .is_some_and(|failure| failure.kind == crate::serial::SerialFailureKind::FdrDenied);
        let transfer_retry = self
            .last_error
            .as_ref()
            .is_some_and(|d| d.code == ErrorCode::RestoreRefused)
            && matches!(mode, SerialMode::Restore { .. })
            && candidate.as_ref().is_some_and(|failure| {
                failure.kind == crate::serial::SerialFailureKind::TransferIncomplete
            })
            && !merged.complete_marker_seen
            && !merged.wrong_mode_marker_seen
            && self
                .restore
                .as_ref()
                .is_some_and(|restore| !restore.user_stopped);
        merged.failure = if more_specific_fdr || transfer_retry {
            candidate
        } else {
            previous.failure.clone().or(candidate)
        };
        if merged.complete_marker_seen && merged.failure.is_some() {
            merged.percent = previous.percent.min(99);
        }
        if (more_specific_fdr || transfer_retry)
            && let Some(failure) = &merged.failure
        {
            let diagnostic = diagnostic_from_failure(failure, Stage::Restoring);
            self.last_error = Some(diagnostic.clone());
            if let Some(restore) = &mut self.restore {
                restore.last_error = Some(diagnostic);
                restore.retry_pending = transfer_retry;
            }
        }
        if let Some(post) = &mut self.post_install {
            post.log_offset = serial_size;
            post.last_progress = Some(merged);
        } else if let Some(restore) = &mut self.restore {
            restore.log_offset = serial_size;
            restore.last_progress = Some(merged);
        }
        if transfer_retry {
            self.stage = Stage::Restoring;
        }
        Ok(transfer_retry)
    }

    /// 把当前阶段进程标记为 Exited；保留原 permit 以证明是哪一次尝试退出。
    fn mark_process_exited(
        &mut self,
        phase: LaunchPhase,
        exit_code: Option<i32>,
        now: Timestamp,
    ) -> Result<()> {
        let process = match phase {
            LaunchPhase::Restore => self.restore.as_mut().map(|value| &mut value.process),
            LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant => {
                self.post_install.as_mut().map(|value| &mut value.process)
            }
        }
        .ok_or_else(|| Error::new(ErrorCode::StateCorrupt, "missing process state"))?;
        let permit_id = process
            .permit_id()
            .ok_or_else(|| Error::new(ErrorCode::LaunchNotReconciled, "process has no permit"))?;
        *process = ProcessState::Exited {
            permit_id,
            exit_code,
            at: now,
        };
        Ok(())
    }

    /// 在阶段已经变成 Ready/Failed/Blocked 后，仍把实际退出的进程标记为 Exited。
    /// 否则 P08 停止 QEMU 后状态会一直显示 Running，后续对账和诊断都会失真。
    fn mark_any_active_process_exited(
        &mut self,
        exit_code: Option<i32>,
        now: Timestamp,
    ) -> Result<()> {
        if self
            .restore
            .as_ref()
            .is_some_and(|restore| restore.process.is_active())
        {
            self.mark_process_exited(LaunchPhase::Restore, exit_code, now.clone())?;
        }
        if let Some(post) = &self.post_install
            && post.process.is_active()
        {
            let phase = if post.stage == Stage::FirstBoot {
                LaunchPhase::FirstBoot
            } else {
                LaunchPhase::SetupAssistant
            };
            self.mark_process_exited(phase, exit_code, now)?;
        }
        Ok(())
    }

    /// 恢复退出决策：完成标记优先提升；可重试失败保留介质与磁盘；其余终止。
    fn exit_restore(
        &mut self,
        progress: &SerialProgress,
        serial_size: u64,
        now: Timestamp,
    ) -> Result<ExitDecision> {
        let (complete, wrong, wrote_any) = {
            let restore = self.restore.as_ref().ok_or_else(|| {
                Error::new(
                    ErrorCode::StateCorrupt,
                    "restoring stage has no restore attempt",
                )
            })?;
            (
                restore.completion.complete_marker_seen,
                restore.completion.wrong_mode_marker_seen,
                restore.wrote_any,
            )
        };
        if complete {
            if wrong {
                return Ok(ExitDecision::NeedsUser {
                    reason: "wrong restore mode marker".to_string(),
                });
            }
            self.promote_after_restore(serial_size, now)?;
            return Ok(ExitDecision::LaunchFirstBoot);
        }
        if let Some(error) = &self.last_error
            && !error.retryable
        {
            self.stage = Stage::Failed;
            return Ok(ExitDecision::Failed);
        }
        if let Some(failure) = &progress.failure
            && failure.retryable
        {
            return Ok(ExitDecision::RetryAvailable {
                phase: LaunchPhase::Restore,
            });
        }
        // 保留触发停止的超时等原始诊断；不能用笼统的未完成覆盖它。
        if self
            .last_error
            .as_ref()
            .is_some_and(|error| error.retryable)
        {
            return Ok(ExitDecision::RetryAvailable {
                phase: LaunchPhase::Restore,
            });
        }
        if wrote_any {
            let diagnostic = Error::new(ErrorCode::RestoreIncomplete, RESTORE_UNFINISHED_TEXT)
                .retryable(true)
                .at_stage(Stage::Restoring.as_str())
                .with_remediation(
                    "start the same machine again; media and disk are retained and will be reused",
                )
                .diagnostic;
            if let Some(restore) = &mut self.restore {
                restore.retry_pending = true;
                restore.last_error = Some(diagnostic.clone());
            }
            self.last_error = Some(diagnostic);
            return Ok(ExitDecision::RetryAvailable {
                phase: LaunchPhase::Restore,
            });
        }
        // 进程在写入任何串口内容前退出：没有证据表明安装器动过盘，安静退回待启动。
        self.stage = Stage::MediaReady;
        self.last_error = None;
        if let Some(restore) = &mut self.restore {
            restore.retry_pending = true;
            restore.last_error = None;
        }
        push_notice(&mut self.notices, "restore_exited_before_writing");
        Ok(ExitDecision::RetryAvailable {
            phase: LaunchPhase::Restore,
        })
    }

    /// 首次启动退出决策：Metal 修复重启或首帧进入设置助理；缺少证据则允许人工重试。
    fn exit_first_boot(
        &mut self,
        progress: &SerialProgress,
        serial_size: u64,
        now: Timestamp,
    ) -> Result<ExitDecision> {
        if self.stage == Stage::Ready {
            return Ok(ExitDecision::Ready);
        }
        if let Some(error) = &self.last_error
            && !error.retryable
        {
            self.stage = Stage::Failed;
            return Ok(ExitDecision::Failed);
        }
        if progress.desktop_or_login_ready {
            self.stage = Stage::Ready;
            self.last_error = None;
            return Ok(ExitDecision::Ready);
        }
        if (progress.bundle_repair_restart && progress.restart_code_15) || progress.frame_ready {
            self.enter_setup_assistant(serial_size, now)?;
            return Ok(ExitDecision::LaunchSetupAssistant);
        }
        if self.attempt_exhausted(LaunchPhase::FirstBoot) {
            let mut diagnostic = self.last_error.clone().unwrap_or_else(|| {
                Error::new(
                    ErrorCode::ProcessFailed,
                    "ARM macOS exited during first-boot graphics setup; check serial.log",
                )
                .retryable(false)
                .at_stage(Stage::FirstBoot.as_str())
                .diagnostic
            });
            diagnostic.retryable = false;
            if let Some(post) = &mut self.post_install {
                post.retry_pending = false;
                post.last_error = Some(diagnostic.clone());
            }
            self.stage = Stage::Failed;
            self.last_error = Some(diagnostic);
            return Ok(ExitDecision::Failed);
        }
        if self
            .last_error
            .as_ref()
            .is_some_and(|error| error.retryable)
        {
            return Ok(ExitDecision::RetryAvailable {
                phase: LaunchPhase::FirstBoot,
            });
        }
        let diagnostic = Error::new(
            ErrorCode::ProcessFailed,
            "ARM macOS exited during first-boot graphics setup; check serial.log",
        )
        .retryable(true)
        .at_stage(Stage::FirstBoot.as_str())
        .with_remediation("start the same machine again; the installed system disk is retained")
        .diagnostic;
        if let Some(post) = &mut self.post_install {
            post.retry_pending = true;
            post.last_error = Some(diagnostic.clone());
        }
        self.last_error = Some(diagnostic);
        Ok(ExitDecision::RetryAvailable {
            phase: LaunchPhase::FirstBoot,
        })
    }

    /// 设置助理退出决策：桌面出现即就绪；首帧后进程退出仍允许重开窗口，不重跑安装。
    fn exit_setup_assistant(&mut self, progress: &SerialProgress) -> Result<ExitDecision> {
        if progress.desktop_or_login_ready {
            self.stage = Stage::Ready;
            self.last_error = None;
            return Ok(ExitDecision::Ready);
        }
        if let Some(error) = &self.last_error
            && !error.retryable
        {
            self.stage = Stage::Failed;
            return Ok(ExitDecision::Failed);
        }
        if self.attempt_exhausted(LaunchPhase::SetupAssistant) {
            let mut diagnostic = self.last_error.clone().unwrap_or_else(|| {
                Error::new(
                    ErrorCode::ProcessFailed,
                    "ARM macOS exited during Setup Assistant; check serial.log",
                )
                .retryable(false)
                .at_stage(Stage::SetupAssistant.as_str())
                .diagnostic
            });
            diagnostic.retryable = false;
            if let Some(post) = &mut self.post_install {
                post.retry_pending = false;
                post.last_error = Some(diagnostic.clone());
            }
            self.stage = Stage::Failed;
            self.last_error = Some(diagnostic);
            return Ok(ExitDecision::Failed);
        }
        if self
            .last_error
            .as_ref()
            .is_some_and(|error| error.retryable)
        {
            return Ok(ExitDecision::RetryAvailable {
                phase: LaunchPhase::SetupAssistant,
            });
        }
        let message = if progress.frame_ready {
            "ARM macOS exited after showing Setup Assistant; open the VM again to continue"
        } else {
            "ARM macOS exited before opening Setup Assistant; check serial.log"
        };
        let diagnostic = Error::new(ErrorCode::ProcessFailed, message)
            .retryable(true)
            .at_stage(Stage::SetupAssistant.as_str())
            .with_remediation(
                "start the same machine again; do not rebuild media or recreate the machine",
            )
            .diagnostic;
        if let Some(post) = &mut self.post_install {
            post.retry_pending = true;
            post.last_error = Some(diagnostic.clone());
        }
        self.last_error = Some(diagnostic);
        Ok(ExitDecision::RetryAvailable {
            phase: LaunchPhase::SetupAssistant,
        })
    }

    /// 从恢复提升到已安装启动：保留 restore 证据，但后续启动只用 installed-boot。
    fn promote_after_restore(&mut self, serial_size: u64, now: Timestamp) -> Result<()> {
        if let Some(restore) = &mut self.restore {
            restore.completion.promoted = true;
            restore.retry_pending = false;
            restore.last_error = None;
        }
        self.stage = Stage::FirstBoot;
        self.post_install = Some(PostInstallState {
            stage: Stage::FirstBoot,
            launch_phase: None,
            attempt: 0,
            started_at: now.clone(),
            last_serial_growth_at: now,
            progress_watch: ProgressWatch::default(),
            log_offset: serial_size,
            process: ProcessState::NotStarted,
            repair_restarted: false,
            last_progress: None,
            user_stopped: false,
            retry_pending: false,
            last_error: None,
            qemu_args_sha256: None,
            qmp_socket: None,
            port_forwards: Vec::new(),
            port_check_passed: false,
        });
        self.last_error = None;
        push_notice(&mut self.notices, "restore_complete_promoted");
        Ok(())
    }

    /// 首次启动进入设置助理；这是自动续接，不重新挂安装盘，并按新阶段清空旧
    /// 串口进度，避免首次启动的帧/修复步骤被当成设置助理已经完成的证据。
    fn enter_setup_assistant(&mut self, serial_size: u64, now: Timestamp) -> Result<()> {
        let previous = self.post_install.clone();
        let repair_restarted = previous.as_ref().is_some_and(|post| post.repair_restarted);
        self.stage = Stage::SetupAssistant;
        self.post_install = Some(PostInstallState {
            stage: Stage::SetupAssistant,
            launch_phase: None,
            attempt: 0,
            started_at: now.clone(),
            last_serial_growth_at: now,
            progress_watch: ProgressWatch::default(),
            log_offset: serial_size,
            process: ProcessState::NotStarted,
            repair_restarted,
            last_progress: None,
            user_stopped: false,
            retry_pending: false,
            last_error: None,
            qemu_args_sha256: None,
            qmp_socket: None,
            port_forwards: Vec::new(),
            port_check_passed: false,
        });
        self.last_error = None;
        Ok(())
    }

    /// 只标记当前阶段的用户停止；已有故障证据不能因取消被擦除。
    pub fn mark_user_stopped(&mut self) {
        match self.stage {
            Stage::Restoring => {
                if let Some(restore) = &mut self.restore {
                    restore.user_stopped = true;
                }
            }
            Stage::FirstBoot | Stage::SetupAssistant => {
                if let Some(post) = &mut self.post_install {
                    post.user_stopped = true;
                }
            }
            _ => {}
        }
    }

    /// QMP 系统盘写入量只属于当前运行中的尝试；没有基线时不把已有累计量当进展。
    pub fn observe_disk_writes(&mut self, bytes: u64, now: Timestamp) {
        match self.stage {
            Stage::Restoring => {
                if let Some(restore) = &mut self.restore
                    && restore.process.is_running()
                {
                    restore.progress_watch.observe_disk_writes(bytes, &now);
                }
            }
            Stage::FirstBoot | Stage::SetupAssistant => {
                if let Some(post) = &mut self.post_install
                    && post.process.is_running()
                {
                    post.progress_watch.observe_disk_writes(bytes, &now);
                }
            }
            _ => {}
        }
    }

    /// 把监督故障放在当前尝试中；已有串口失败或超时优先，避免收尾错误覆盖根因。
    pub fn record_supervision_fault(&mut self, mut diagnostic: Diagnostic) -> bool {
        if self.last_error.is_some() {
            return false;
        }
        diagnostic.stage = Some(self.stage.as_str().to_owned());
        match self.stage {
            Stage::Restoring => {
                let Some(restore) = &mut self.restore else {
                    return false;
                };
                restore.retry_pending = diagnostic.retryable;
                restore.last_error = Some(diagnostic.clone());
            }
            Stage::FirstBoot | Stage::SetupAssistant => {
                let Some(post) = &mut self.post_install else {
                    return false;
                };
                post.retry_pending = diagnostic.retryable;
                post.last_error = Some(diagnostic.clone());
            }
            _ => return false,
        }
        self.last_error = Some(diagnostic);
        true
    }

    /// 当前阶段最近一次解析到的串口进度；没有新字节时轮询应返回它而不是初始值。
    /// 终态（Ready/Failed/Blocked）仍返回最后一次尝试保留的证据，以便监督在
    /// 停止子进程和退出结算时保留原始失败/完成记录，而不是退回初始进度。
    pub fn last_progress(&self) -> Option<&SerialProgress> {
        match self.stage {
            Stage::Restoring => self
                .restore
                .as_ref()
                .and_then(|restore| restore.last_progress.as_ref()),
            Stage::FirstBoot | Stage::SetupAssistant | Stage::Ready => self
                .post_install
                .as_ref()
                .and_then(|post| post.last_progress.as_ref()),
            Stage::Failed | Stage::Blocked => self
                .post_install
                .as_ref()
                .and_then(|post| post.last_progress.as_ref())
                .or_else(|| {
                    self.restore
                        .as_ref()
                        .and_then(|restore| restore.last_progress.as_ref())
                }),
            _ => None,
        }
    }

    /// 返回产生当前/最近串口进度的尝试模式与已读偏移。安装后优先使用实际启动
    /// 阶段，首帧提前改变展示阶段后尾读仍按原进程解析；旧记录沿用现有阶段。
    pub fn serial_attempt_cursor(&self) -> Option<(SerialMode, u64)> {
        let restore_cursor = |restore: &RestoreAttempt| {
            (
                SerialMode::Restore {
                    development_restore: restore.development_restore,
                },
                restore.log_offset,
            )
        };
        let post_cursor = |post: &PostInstallState| {
            let mode = if post.launch_phase == Some(LaunchPhase::FirstBoot) {
                SerialMode::FirstBoot
            } else if post.stage == Stage::SetupAssistant {
                SerialMode::SetupAssistant
            } else {
                SerialMode::FirstBoot
            };
            (mode, post.log_offset)
        };
        match self.stage {
            Stage::Restoring => self.restore.as_ref().map(restore_cursor),
            Stage::FirstBoot | Stage::SetupAssistant | Stage::Ready => self
                .post_install
                .as_ref()
                .map(post_cursor)
                .or_else(|| self.restore.as_ref().map(restore_cursor)),
            Stage::Failed | Stage::Blocked => self
                .post_install
                .as_ref()
                .map(post_cursor)
                .or_else(|| self.restore.as_ref().map(restore_cursor)),
            _ => None,
        }
    }

    /// 判断当前阶段是否已超过尝试上限。
    fn attempt_exhausted(&self, phase: LaunchPhase) -> bool {
        let attempt = match phase {
            LaunchPhase::Restore => self.restore.as_ref().map_or(0, |value| value.attempt),
            LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant => {
                self.post_install.as_ref().map_or(0, |value| value.attempt)
            }
        };
        attempt >= MAX_STAGE_ATTEMPTS
    }

    /// 读取当前阶段是否被用户停止。
    fn user_stopped(&self, phase: LaunchPhase) -> bool {
        match phase {
            LaunchPhase::Restore => self
                .restore
                .as_ref()
                .is_some_and(|value| value.user_stopped),
            LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant => self
                .post_install
                .as_ref()
                .is_some_and(|value| value.user_stopped),
        }
    }

    /// 检查超时。只写诊断并请求 P08 停止，不在这里杀进程；P08 拥有进程生命周期。
    pub fn evaluate_timers(&mut self, now: Timestamp) -> Option<Diagnostic> {
        let violation = {
            let (phase, process, attempt_started_at, progress_at, frame_ready) = match self.stage {
                Stage::Restoring => {
                    let restore = self.restore.as_ref()?;
                    (
                        LaunchPhase::Restore,
                        &restore.process,
                        &restore.started_at,
                        restore.progress_watch.last_progress_at.as_ref(),
                        false,
                    )
                }
                Stage::FirstBoot | Stage::SetupAssistant => {
                    let post = self.post_install.as_ref()?;
                    (
                        if self.stage == Stage::FirstBoot {
                            LaunchPhase::FirstBoot
                        } else {
                            LaunchPhase::SetupAssistant
                        },
                        &post.process,
                        &post.started_at,
                        post.progress_watch.last_progress_at.as_ref(),
                        post.last_progress
                            .as_ref()
                            .is_some_and(|progress| progress.frame_ready),
                    )
                }
                _ => return None,
            };
            // 媒体验证/boot-plan 可能耗时很长，运行期预算从真实 ACK 开始，
            // 不能把启动前的准备时间算成 QEMU 卡死。
            let started_at = match process {
                ProcessState::Running { started_at, .. } => started_at,
                _ => attempt_started_at,
            };
            let last_growth = progress_at.unwrap_or(started_at);
            if let Some(diagnostic) = &self.last_error
                && !diagnostic.retryable
            {
                return None;
            }
            if let ProcessState::Launching { requested_at, .. } = process
                && elapsed_ms(&now, requested_at) > LAUNCH_ACK_TIMEOUT_MS
            {
                Some((
                    ErrorCode::LaunchNotReconciled,
                    "P08 did not acknowledge the launch request within 5 minutes",
                    phase,
                    false,
                ))
            } else if !process.is_running() {
                None
            } else if phase == LaunchPhase::Restore
                && elapsed_ms(&now, started_at) > RESTORE_TOTAL_TIMEOUT_MS
            {
                Some((
                    ErrorCode::ProcessTimeout,
                    "ARM macOS restore timed out (24 hour total limit)",
                    phase,
                    true,
                ))
            } else if phase == LaunchPhase::Restore
                && elapsed_ms(&now, last_growth) > RESTORE_SILENCE_TIMEOUT_MS
            {
                Some((
                    ErrorCode::ProcessTimeout,
                    "ARM macOS restore timed out (no effective progress for 60 minutes)",
                    phase,
                    true,
                ))
            } else if phase == LaunchPhase::FirstBoot
                && elapsed_ms(&now, started_at) > FIRST_BOOT_TIMEOUT_MS
            {
                Some((
                    ErrorCode::ProcessTimeout,
                    "ARM macOS first-boot setup timed out (8 hour total limit)",
                    phase,
                    true,
                ))
            } else if phase == LaunchPhase::FirstBoot
                && elapsed_ms(&now, last_growth) > RESTORE_SILENCE_TIMEOUT_MS
            {
                Some((
                    ErrorCode::ProcessTimeout,
                    "ARM macOS first-boot setup timed out (no effective progress for 60 minutes)",
                    phase,
                    true,
                ))
            } else if phase == LaunchPhase::SetupAssistant
                && !frame_ready
                && elapsed_ms(&now, started_at) > SETUP_FRAME_TIMEOUT_MS
            {
                Some((
                    ErrorCode::ProcessTimeout,
                    "ARM macOS did not open its display window within the 8 hour total limit",
                    phase,
                    true,
                ))
            } else if phase == LaunchPhase::SetupAssistant
                && !frame_ready
                && elapsed_ms(&now, last_growth) > RESTORE_SILENCE_TIMEOUT_MS
            {
                Some((
                    ErrorCode::ProcessTimeout,
                    "ARM macOS setup timed out (no effective progress for 60 minutes)",
                    phase,
                    true,
                ))
            } else {
                None
            }
        };
        violation.map(|(code, message, phase, retryable)| {
            self.set_timer_error(code, message, phase, retryable, now)
        })
    }

    /// 设置超时诊断并标记可人工重试；不改变阶段，交由 P08 停止后走退出决策。
    fn set_timer_error(
        &mut self,
        code: ErrorCode,
        message: &str,
        phase: LaunchPhase,
        retryable: bool,
        now: Timestamp,
    ) -> Diagnostic {
        let diagnostic = Error::new(code, message)
            .retryable(retryable)
            .at_stage(self.stage.as_str())
            .diagnostic;
        self.last_error = Some(diagnostic.clone());
        match phase {
            LaunchPhase::Restore => {
                if let Some(restore) = &mut self.restore {
                    restore.retry_pending = retryable;
                    restore.last_error = Some(diagnostic.clone());
                }
            }
            LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant => {
                if let Some(post) = &mut self.post_install {
                    post.retry_pending = retryable;
                    post.last_error = Some(diagnostic.clone());
                }
            }
        }
        self.updated_at = now;
        diagnostic
    }

    /// 生成下一步动作。启动动作只描述阶段；P08 必须调用 `begin_launch` 取得
    /// 已持久化的 permit 与命令，避免“先生成 permit 再落盘”的竞态。
    pub fn next_action(&self, layout: &RecoveryLayout) -> Result<NextAction> {
        match self.stage {
            Stage::Prepared => {
                let command = build_media_prepare_command(
                    layout,
                    &RuntimeCommandPaths::new(&self.source.runtime_dir),
                    &self.source.ipsw_path,
                    self.resources.development_restore,
                )?;
                Ok(NextAction::BuildMedia {
                    command,
                    receipt_path: layout.install_receipt_path(),
                })
            }
            Stage::MediaReady => {
                if let Some(restore) = &self.restore
                    && restore.process.is_active()
                {
                    return self.active_action(LaunchPhase::Restore);
                }
                if self
                    .last_error
                    .as_ref()
                    .is_some_and(|error| !error.retryable)
                {
                    return Ok(self.needs_user("previous restore attempt failed"));
                }
                Ok(self.launch_or_retry(LaunchPhase::Restore))
            }
            Stage::Restoring => {
                let restore = self.restore.as_ref().ok_or_else(|| {
                    Error::new(
                        ErrorCode::StateCorrupt,
                        "restoring stage has no restore attempt",
                    )
                })?;
                if restore.process.is_active() {
                    return self.active_action(LaunchPhase::Restore);
                }
                if restore.completion.complete_marker_seen {
                    return Ok(self.needs_user(
                        "restore completed but was not promoted; reopen the machine state",
                    ));
                }
                if self
                    .last_error
                    .as_ref()
                    .is_some_and(|error| !error.retryable)
                {
                    return Ok(self.needs_user("restore failed with a non-retryable error"));
                }
                Ok(self.launch_or_retry(LaunchPhase::Restore))
            }
            Stage::FirstBoot | Stage::SetupAssistant => {
                let phase = if self.stage == Stage::FirstBoot {
                    LaunchPhase::FirstBoot
                } else {
                    LaunchPhase::SetupAssistant
                };
                let post = self.post_install.as_ref().ok_or_else(|| {
                    Error::new(ErrorCode::StateCorrupt, "post-install stage has no state")
                })?;
                if post.process.is_active() {
                    if phase == LaunchPhase::SetupAssistant
                        && post
                            .last_progress
                            .as_ref()
                            .is_some_and(|progress| progress.frame_ready)
                    {
                        return Ok(NextAction::WaitingForUser {
                            reason: "Setup Assistant frame is ready; finish it in the VM window"
                                .to_string(),
                        });
                    }
                    return self.active_action(phase);
                }
                if self.restored_post_install_phase() != Some(phase) {
                    return Ok(self.needs_user("restore completion evidence is missing"));
                }
                if self
                    .last_error
                    .as_ref()
                    .is_some_and(|error| !error.retryable)
                {
                    return Ok(
                        self.needs_user("post-install stage failed with a non-retryable error")
                    );
                }
                Ok(self.launch_or_retry(phase))
            }
            Stage::Ready => Ok(NextAction::Done { stage: self.stage }),
            Stage::Blocked => Ok(NextAction::NeedsUserDecision {
                reason: "stage is blocked pending user decision".to_string(),
                diagnostic: self.last_error.clone(),
            }),
            Stage::Failed => match self.post_install_firmware_retry_phase() {
                Some(LaunchPhase::FirstBoot) => Ok(NextAction::RetryFirstBoot),
                Some(LaunchPhase::SetupAssistant) => Ok(NextAction::RetrySetupAssistant),
                _ => Ok(NextAction::NeedsUserDecision {
                    reason: "stage failed; inspect diagnosis before creating a new machine"
                        .to_string(),
                    diagnostic: self.last_error.clone(),
                }),
            },
            Stage::Preparing => Ok(NextAction::NeedsUserDecision {
                reason: "machine preparation did not finish".to_string(),
                diagnostic: self.last_error.clone(),
            }),
        }
    }

    /// 已尝试过的运行都绑定下一序号。退出且无故障的安装后会话仍允许手动续接。
    fn launch_or_retry(&self, phase: LaunchPhase) -> NextAction {
        let retry = match phase {
            LaunchPhase::Restore => self
                .restore
                .as_ref()
                .is_some_and(|attempt| attempt.attempt > 0),
            LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant => self
                .post_install
                .as_ref()
                .is_some_and(|attempt| attempt.attempt > 0),
        };
        if retry
            && self.attempt_exhausted(phase)
            && !(phase != LaunchPhase::Restore && self.can_resume_interrupted_post_install())
        {
            return self.needs_user("stage attempt limit reached; inspect the retained evidence");
        }
        match (phase, retry) {
            (LaunchPhase::Restore, false) => NextAction::LaunchRestore,
            (LaunchPhase::Restore, true) => NextAction::RetryRestore,
            (LaunchPhase::FirstBoot, false) => NextAction::LaunchFirstBoot,
            (LaunchPhase::FirstBoot, true) => NextAction::RetryFirstBoot,
            (LaunchPhase::SetupAssistant, false) => NextAction::LaunchSetupAssistant,
            (LaunchPhase::SetupAssistant, true) => NextAction::RetrySetupAssistant,
        }
    }

    /// 供上层解释已停止的重试为何没有入口，次数以当前持久化阶段为准。
    pub fn launch_attempt_limit_reached(&self) -> bool {
        let phase = self
            .restored_post_install_phase()
            .unwrap_or(LaunchPhase::Restore);
        self.attempt_exhausted(phase)
    }

    /// 活动进程的动作：Launching 需要对账，Running 需要等待或停止。
    fn active_action(&self, phase: LaunchPhase) -> Result<NextAction> {
        let process = match phase {
            LaunchPhase::Restore => self.restore.as_ref().map(|value| &value.process),
            LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant => {
                self.post_install.as_ref().map(|value| &value.process)
            }
        }
        .ok_or_else(|| Error::new(ErrorCode::StateCorrupt, "missing process state"))?;
        if let ProcessState::Launching {
            permit_id,
            requested_at,
        } = process
        {
            if let Some(error) = &self.last_error
                && error.code == ErrorCode::LaunchNotReconciled
            {
                return Ok(NextAction::Stop {
                    reason: error.message.clone(),
                    diagnostic: error.clone(),
                });
            }
            return Ok(NextAction::ReconcileLaunch {
                permit: LaunchPermit {
                    id: *permit_id,
                    machine_id: self.machine_id,
                    phase,
                    attempt: self.current_attempt(phase),
                    requested_at: requested_at.clone(),
                },
                phase,
            });
        }
        if process.is_running() {
            if let Some(error) = &self.last_error
                && matches!(
                    error.code,
                    ErrorCode::ProcessTimeout
                        | ErrorCode::LaunchNotReconciled
                        | ErrorCode::RestoreRefused
                        | ErrorCode::FdrDenied
                        | ErrorCode::FirmwareFatal
                )
            {
                return Ok(NextAction::Stop {
                    reason: error.message.clone(),
                    diagnostic: error.clone(),
                });
            }
            return Ok(NextAction::Wait {
                phase,
                pid: process.pid(),
            });
        }
        Err(Error::new(
            ErrorCode::StageTransitionInvalid,
            "active_action called without active process",
        ))
    }

    /// 构造 boot-plan 命令、期望值与 QEMU 约束。
    fn build_launch_spec(
        &self,
        layout: &RecoveryLayout,
        phase: LaunchPhase,
        permit: LaunchPermit,
    ) -> Result<LaunchSpec> {
        let media = self.media.as_ref().ok_or_else(|| {
            Error::new(ErrorCode::MediaNotReady, "media receipt is not available")
        })?;
        let paths = media.paths();
        validate_media_paths_for_phase(layout, &paths, phase, media.installer_retired)?;
        let runtime = RuntimeCommandPaths::new(&self.source.runtime_dir);
        let boot_plan_command = build_boot_plan_command(
            layout,
            &runtime,
            self.resources.cpus,
            self.resources.memory_mib,
            phase,
            &paths,
        )?;
        let timeout_ms = match phase {
            LaunchPhase::Restore => RESTORE_TOTAL_TIMEOUT_MS as u64,
            LaunchPhase::FirstBoot | LaunchPhase::SetupAssistant => FIRST_BOOT_TIMEOUT_MS as u64,
        };
        Ok(LaunchSpec {
            phase,
            attempt: permit.attempt,
            permit,
            boot_plan_command,
            boot_plan_expectation: BootPlanExpectation::for_machine(layout, &runtime),
            qemu: QemuRequirements::for_phase(phase, &layout.qmp_socket()),
            serial_log: layout.serial_log(),
            qemu_stdout_log: layout.qemu_log(),
            qemu_stderr_log: layout.qemu_log(),
            timeout_ms,
        })
    }

    /// 构造需要用户处理的动作，保留最近一次诊断。
    fn needs_user(&self, reason: &str) -> NextAction {
        NextAction::NeedsUserDecision {
            reason: reason.to_string(),
            diagnostic: self.last_error.clone(),
        }
    }
}

/// 进程退出后的决策。P08 按此执行自动续接或把控制权交还用户。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ExitDecision {
    LaunchFirstBoot,
    LaunchSetupAssistant,
    Ready,
    RetryAvailable { phase: LaunchPhase },
    Failed,
    Stopped,
    NeedsUser { reason: String },
}

/// 下一步动作。启动动作只描述阶段；具体命令由 `begin_launch` 返回。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum NextAction {
    BuildMedia {
        command: ProcessCommand,
        receipt_path: PathBuf,
    },
    LaunchRestore,
    LaunchFirstBoot,
    LaunchSetupAssistant,
    RetryRestore,
    RetryFirstBoot,
    RetrySetupAssistant,
    ReconcileLaunch {
        permit: LaunchPermit,
        phase: LaunchPhase,
    },
    Wait {
        phase: LaunchPhase,
        pid: Option<u32>,
    },
    Stop {
        reason: String,
        diagnostic: Diagnostic,
    },
    WaitingForUser {
        reason: String,
    },
    Done {
        stage: Stage,
    },
    NeedsUserDecision {
        reason: String,
        diagnostic: Option<Diagnostic>,
    },
}

/// 把串口失败转成稳定诊断，保留 AMRError/checkpoint 码供排查。
fn diagnostic_from_failure(failure: &SerialFailure, stage: Stage) -> Diagnostic {
    let (code, remediation) = match failure.kind {
        crate::serial::SerialFailureKind::TransferIncomplete => (
            ErrorCode::ProcessFailed,
            "start the same machine again; media and disk are retained and will be reused from the beginning",
        ),
        crate::serial::SerialFailureKind::FdrDenied => (
            ErrorCode::FdrDenied,
            "Apple denied FDR device provisioning; use a mode/path that does not require FDR, and do not retry the same standard restore blindly",
        ),
        crate::serial::SerialFailureKind::InstallRefused => (
            ErrorCode::RestoreRefused,
            "inspect serial.log; this attempt was refused. Do not claim Apple rejects every virtual device or erase the disk",
        ),
        crate::serial::SerialFailureKind::FirmwareFatal => (
            ErrorCode::FirmwareFatal,
            "inspect serial.log and runtime/firmware identity; do not substitute a different EFI silently",
        ),
        crate::serial::SerialFailureKind::Unknown => (ErrorCode::Unsupported, "inspect serial.log"),
    };
    Diagnostic {
        code,
        message: failure.message.clone(),
        remediation: Some(remediation.to_string()),
        stage: Some(stage.as_str().to_string()),
        retryable: failure.retryable,
    }
}

/// 去重追加通知，避免长时间轮询把同一 watchdog 事件写满状态。
fn push_notice(notices: &mut Vec<String>, notice: &str) {
    if !notices.iter().any(|item| item == notice) {
        notices.push(notice.to_string());
    }
    if notices.len() > 20 {
        notices.drain(0..notices.len() - 20);
    }
}

/// 读取串口模式；仅供 P08/调用方在调用 `read_serial` 时保持一致。
pub fn serial_mode_for(record: &InstallRecord) -> Option<SerialMode> {
    match record.stage {
        Stage::Restoring => Some(SerialMode::Restore {
            development_restore: record
                .restore
                .as_ref()
                .is_some_and(|value| value.development_restore),
        }),
        Stage::FirstBoot => Some(SerialMode::FirstBoot),
        Stage::SetupAssistant => Some(SerialMode::SetupAssistant),
        _ => None,
    }
}

#[cfg(test)]
mod accelerator_policy_tests {
    use super::AcceleratorPolicy;

    /// 默认策略必须保持 WHPX，且 TCG 兼容策略可稳定序列化/反序列化；这是
    /// prepare 持久化后跨阶段与重开沿用的基础，不依赖任何真实机器目录。
    #[test]
    fn accelerator_policy_defaults_to_whpx_and_round_trips_tcg() {
        assert_eq!(AcceleratorPolicy::default(), AcceleratorPolicy::Whpx);
        assert!(AcceleratorPolicy::Whpx.is_whpx());
        assert_eq!(
            serde_json::to_string(&AcceleratorPolicy::TcgCompatibility).expect("serialize"),
            "\"tcg_compatibility\""
        );
        let parsed: AcceleratorPolicy =
            serde_json::from_str("\"tcg_compatibility\"").expect("parse");
        assert_eq!(parsed, AcceleratorPolicy::TcgCompatibility);
        assert!(!parsed.is_whpx());
    }
}
