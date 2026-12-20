// @author kongweiguang
//!
//! `stela-dev hosted-install` 介质制作与回执登记。
//!
//! 失败/重试语义：
//! - 每次只允许向尚不存在的 `recovery/install/` 写入；命令来自 P09 的
//!   `NextAction::BuildMedia`，程序路径必须是受信副本内的 `bin/stela-dev.exe`。
//! - 进程非零退出、超时、取消、缺少 `install.json`、回执/哈希/硬链接校验失败
//!   都不会被当成成功。失败现场不删除，只把整个 `install/` 重命名到
//!   `recovery/media-failed-<uuid>/`（保留全部未知文件），下一次尝试得到新的
//!   `install/`，因此既不覆盖也能安全重试。
//! - 只有 `MediaReceipt::load_and_validate` 通过后，才通过编排器 `record_media`
//!   绑定回执；绑定后阶段变为 `MediaReady`，仍不代表系统已安装。

use crate::cancel::InstallCancelToken;
use crate::error::{Result, blocked};
use crate::exec::{CommandSpec, RunResult, run_to_completion};
use crate::prepare::PreparedInstall;
use std::path::{Path, PathBuf};
use std::time::Instant;
use taovm_images::ProgressSink;
use taovm_restore::ErrorCode;
use taovm_restore::command::{ProcessCommand, RuntimeCommandPaths};
use taovm_restore::fsx::path_absent;
use taovm_restore::state::{MediaFileRole, MediaReceipt, NextAction, Stage};
use taovm_restore::time::Timestamp;
use taovm_stambha::process::ExitInfo;
use uuid::Uuid;

/// 介质制作一次执行的结果。字段保留“谁终止了进程”的事实。
#[derive(Debug, Clone)]
pub struct MediaRun {
    pub exit: Option<ExitInfo>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub duration_ms: u128,
    pub stderr_tail: String,
}

/// 介质制作执行接口。生产实现启动受信副本内的 stela-dev；测试替身只写合成
/// 文件，不启动任何外部程序。命令本身由 P09 构造，调用方不能传任意 argv。
pub trait MediaExecutor: Send {
    /// 执行 P09 生成的介质命令；返回真实退出/超时/取消证据，不判断安装成功。
    fn run(&mut self, command: &ProcessCommand, cancel: &InstallCancelToken) -> Result<MediaRun>;
}

/// 真实介质制作执行器。stdout/stderr 由命令描述落到 recovery 日志，带 1 小时
/// 超时（上游默认）和可取消等待。
#[derive(Debug, Default)]
pub(crate) struct RealMediaExecutor;

impl MediaExecutor for RealMediaExecutor {
    fn run(&mut self, command: &ProcessCommand, cancel: &InstallCancelToken) -> Result<MediaRun> {
        let spec = CommandSpec::from_process_command(command, &command.cwd)?;
        let RunResult {
            exit,
            timed_out,
            cancelled,
            duration_ms,
            stderr_tail,
            ..
        } = run_to_completion(&spec, cancel)?;
        Ok(MediaRun {
            exit,
            timed_out,
            cancelled,
            duration_ms,
            stderr_tail,
        })
    }
}

/// 介质制作成功的证据。`receipt_sha256` 与各文件大小来自实际回执，不是调用方值。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaReport {
    pub stage: Stage,
    pub build: String,
    pub development_restore: bool,
    pub receipt_sha256: String,
    pub installer_bytes: u64,
    pub system_bytes: u64,
    pub boot_volume: PathBuf,
    pub duration_ms: u128,
    pub quarantined: Option<PathBuf>,
}

impl MediaReport {
    /// 从已校验回执构造报告。缺少某个角色时返回错误，而不是填 0。
    fn from_receipt(
        receipt: &MediaReceipt,
        duration_ms: u128,
        quarantined: Option<PathBuf>,
    ) -> Result<Self> {
        let size = |role: MediaFileRole| -> Result<u64> {
            receipt
                .files
                .iter()
                .find(|file| file.role == role)
                .map(|file| file.bytes)
                .ok_or_else(|| {
                    blocked(
                        ErrorCode::MediaReceiptMismatch,
                        format!("receipt has no {role:?} file"),
                        "rebuild media; do not synthesize missing evidence",
                    )
                })
        };
        Ok(Self {
            stage: Stage::MediaReady,
            build: receipt.build.clone(),
            development_restore: receipt.development_restore,
            receipt_sha256: receipt.receipt_sha256.clone(),
            installer_bytes: size(MediaFileRole::Installer)?,
            system_bytes: size(MediaFileRole::SystemDisk)?,
            boot_volume: receipt.boot_volume_path.clone(),
            duration_ms,
            quarantined,
        })
    }

    /// 稳定 JSON 证据。
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "stage": self.stage.as_str(),
            "build": self.build,
            "development_restore": self.development_restore,
            "receipt_sha256": self.receipt_sha256,
            "installer_bytes": self.installer_bytes,
            "system_bytes": self.system_bytes,
            "boot_volume": self.boot_volume.display().to_string(),
            "duration_ms": self.duration_ms.min(u64::MAX as u128) as u64,
            "quarantined": self.quarantined.as_ref().map(|path| path.display().to_string()),
        })
    }
}

/// 制作介质并绑定回执。`progress` 只用于 IPSW 现场重算，不伪造 stela-dev 进度；
/// stela-dev 自己的 stdout/stderr 写入 recovery 日志，Manager 可从文件读取。
pub fn produce_media<E: MediaExecutor>(
    prepared: &mut PreparedInstall,
    executor: &mut E,
    cancel: &InstallCancelToken,
    progress: &mut dyn ProgressSink,
) -> Result<MediaReport> {
    // 已登记介质时幂等返回；不重新运行 stela-dev，也不因重开客户端而覆盖现场。
    if let Some(receipt) = prepared.media_receipt() {
        return MediaReport::from_receipt(receipt, 0, None);
    }
    if prepared.record().stage != Stage::Prepared {
        return Err(blocked(
            ErrorCode::StageTransitionInvalid,
            format!(
                "cannot build media in stage {}",
                prepared.record().stage.as_str()
            ),
            "inspect the machine stage; do not rebuild media over an installed system",
        ));
    }
    prepared
        .authorization()
        .ensure_machine(prepared.record().machine_id)?;
    prepared.authorization().ensure_mode(prepared.record())?;
    // 执行前重新跑副本标记/批准/全量哈希闸门；prepare 之后目录仍可能被追加文件。
    prepared.refresh_trust()?;
    // 临执行前的完整门禁：实际摘要记录、镜像库实时来源、宿主 WHPX/内存/空间
    // 与三项用户授权必须同时成立。先查轻量门禁再流式重算 25 GiB，避免在来源
    // 或 WHPX 已明确不成立时白读整份 IPSW。
    prepared.ensure_media_gates()?;
    prepared.ensure_ipsw_current(cancel, progress)?;

    let action = prepared.next_action()?;
    let (command, receipt_path) = match action {
        NextAction::BuildMedia {
            command,
            receipt_path,
        } => (command, receipt_path),
        NextAction::LaunchRestore
        | NextAction::RetryRestore
        | NextAction::LaunchFirstBoot
        | NextAction::LaunchSetupAssistant
        | NextAction::RetryFirstBoot
        | NextAction::RetrySetupAssistant
        | NextAction::ReconcileLaunch { .. }
        | NextAction::Wait { .. }
        | NextAction::Stop { .. }
        | NextAction::WaitingForUser { .. }
        | NextAction::Done { .. }
        | NextAction::NeedsUserDecision { .. } => {
            return Err(blocked(
                ErrorCode::StageTransitionInvalid,
                "next action is not media preparation",
                "inspect the recovery stage; do not reuse a media command from another phase",
            ));
        }
    };
    ensure_media_command(prepared, &command)?;
    if receipt_path != prepared.layout().install_receipt_path() {
        return Err(blocked(
            ErrorCode::InvalidPath,
            format!(
                "receipt path {} is not the recovery install receipt",
                receipt_path.display()
            ),
            "fix the recovery layout; never accept an alternate receipt location",
        ));
    }
    let install_dir = prepared.layout().install_dir();
    if !path_absent(&install_dir)? {
        return Err(blocked(
            ErrorCode::MediaExists,
            format!(
                "media output already exists; refusing to overwrite: {}",
                install_dir.display()
            ),
            "inspect the existing recovery/install and quarantine it only after user confirmation; do not delete unknown files",
        ));
    }

    let started = Instant::now();
    // 镜像哈希结束后向调用方报告“进入介质制作”这一阶段变化；这里不伪造字节
    // 百分比，`stela-dev` 自己的输出只写入 recovery 日志。
    progress.on_progress(taovm_images::Progress::new(
        taovm_images::ProgressPhase::Committing,
        0,
        None,
    ));
    let run = match executor.run(&command, cancel) {
        Ok(run) => run,
        Err(error) => {
            // 失败可能发生在已经 spawn 之后（等待/管道错误）。只要 install/ 已经
            // 出现，就把它整体隔离，保证下一次重试不会撞上半个目录；不删除任何文件。
            let quarantined = quarantine_media(prepared, &install_dir)?;
            return Err(error.with_remediation(quarantine_remediation(quarantined.as_deref())));
        }
    };
    let duration_ms = started.elapsed().as_millis();
    let mut quarantined = None;
    if run.cancelled || run.timed_out {
        quarantined = quarantine_media(prepared, &install_dir)?;
        let code = if run.cancelled {
            ErrorCode::Cancelled
        } else {
            ErrorCode::ProcessTimeout
        };
        return Err(blocked(
            code,
            format!(
                "stela-dev did not complete: cancelled={} timed_out={} stderr={}",
                run.cancelled,
                run.timed_out,
                run.stderr_tail.trim()
            ),
            &quarantine_remediation(quarantined.as_deref()),
        ));
    }
    let exit = run.exit.ok_or_else(|| {
        blocked(
            ErrorCode::ProcessFailed,
            "stela-dev produced no exit status",
            "inspect the machine logs; media cannot be adopted without a real exit",
        )
    })?;
    if !exit.success {
        quarantined = quarantine_media(prepared, &install_dir)?;
        return Err(blocked(
            ErrorCode::ProcessFailed,
            format!(
                "stela-dev exited with {:?}: {}",
                exit.code,
                run.stderr_tail.trim()
            ),
            &quarantine_remediation(quarantined.as_deref()),
        ));
    }

    // 退出码 0 不足以证明介质可用：必须存在可校验回执，且哈希/硬链接全部成立。
    let expected_build = prepared.record().resources.expected_build.clone();
    let development = prepared.record().resources.development_restore;
    let receipt = match MediaReceipt::load_and_validate(
        &install_dir,
        &expected_build,
        development,
        Timestamp::now(),
    ) {
        Ok(receipt) => receipt,
        Err(error) => {
            quarantined = quarantine_media(prepared, &install_dir)?;
            return Err(blocked(
                error.code(),
                format!(
                    "media receipt validation failed: {}",
                    error.diagnostic.message
                ),
                &quarantine_remediation(quarantined.as_deref()),
            ));
        }
    };
    if receipt.build != expected_build || receipt.development_restore != development {
        quarantined = quarantine_media(prepared, &install_dir)?;
        return Err(blocked(
            ErrorCode::MediaReceiptMismatch,
            "media receipt build/mode changed between validation and adoption",
            &quarantine_remediation(quarantined.as_deref()),
        ));
    }
    // stela-dev 只生成启动配置；像上游启动器一样，先补入绑定运行时的 EFI，
    // 但绝不覆盖已有文件。介质尚未登记，失败继续保留完整现场。
    let efi_result = prepared.refresh_trust().and_then(|()| {
        crate::boot_efi::ensure_boot_efi(
            prepared.layout(),
            prepared.record(),
            &receipt,
            prepared.trusted_runtime(),
            cancel,
        )
    });
    if let Err(error) = efi_result {
        quarantined = quarantine_media(prepared, &install_dir)?;
        return Err(error.with_remediation(quarantine_remediation(quarantined.as_deref())));
    }
    prepared
        .orchestrator_mut()
        .record_media(receipt.clone(), Timestamp::now())?;
    MediaReport::from_receipt(&receipt, duration_ms, quarantined)
}

/// 生产入口：用真实 `stela-dev` 执行介质制作。真实执行器保持 crate 私有，
/// 调用方不能把任意 `ProcessCommand` 直接交给它；只能走本函数，先经过
/// `produce_media` 的授权、受信副本、IPSW 摘要与输出路径校验。
pub fn produce_media_with_default(
    prepared: &mut PreparedInstall,
    cancel: &InstallCancelToken,
    progress: &mut dyn ProgressSink,
) -> Result<MediaReport> {
    let mut executor = RealMediaExecutor;
    produce_media(prepared, &mut executor, cancel, progress)
}

/// 校验 BuildMedia 命令确实是受信副本内的 stela-dev，且工作目录是 recovery。
/// 这阻止“把另一个程序塞进 ProcessCommand”的路径，即使调用方伪造了 trait 输入。
fn ensure_media_command(prepared: &PreparedInstall, command: &ProcessCommand) -> Result<()> {
    command.validate()?;
    let paths = RuntimeCommandPaths::new(&prepared.trusted_runtime().root);
    if !taovm_restore::fsx::same_canonical_path(
        &command.program,
        &paths.stela_dev(),
        "media program",
    )? {
        return Err(blocked(
            ErrorCode::PathEscape,
            format!(
                "media program {} is not the verified stela-dev",
                command.program.display()
            ),
            "use the verified runtime copy only; never execute an arbitrary program",
        ));
    }
    if !taovm_restore::fsx::same_canonical_path(
        &command.cwd,
        prepared.layout().recovery_dir(),
        "media working directory",
    )? {
        return Err(blocked(
            ErrorCode::PathEscape,
            "media working directory is not the machine recovery",
            "fix the recovery layout; logs and temp files must stay inside the machine",
        ));
    }
    for prepend in &command.path_prepend {
        if !prepend.is_absolute()
            || !taovm_restore::fsx::is_within_canonical(
                &prepared.trusted_runtime().root,
                prepend,
                "media PATH prepend",
            )?
        {
            return Err(blocked(
                ErrorCode::PathEscape,
                format!(
                    "media PATH prepend {} is outside the trusted runtime",
                    prepend.display()
                ),
                "only the runtime bin directories may be prepended",
            ));
        }
    }
    // 参数形态由 P09 固定；这里再做一次逐字检查，避免未来重构把 --output 指到别处。
    let output_index = command
        .args
        .iter()
        .position(|arg| arg == "--output")
        .ok_or_else(|| {
            blocked(
                ErrorCode::InvalidInput,
                "media command has no --output argument",
                "rebuild the command from P09; do not hand-assemble argv",
            )
        })?;
    let output = command.args.get(output_index + 1).ok_or_else(|| {
        blocked(
            ErrorCode::InvalidInput,
            "media command --output has no value",
            "rebuild the command from P09",
        )
    })?;
    // 输出目录尚不存在；canonicalize_for_compare 会向上找最近已存在祖先
    // （recovery 目录）规范化后拼回 `install`，因此双侧统一基准后仍可比较。
    // 双向包含等价于路径相等，防止 --output 被指到 recovery/install 之外。
    let output_path = Path::new(output);
    let install_dir = prepared.layout().install_dir();
    if !(taovm_restore::fsx::is_within_canonical(&install_dir, output_path, "media output")?
        && taovm_restore::fsx::is_within_canonical(output_path, &install_dir, "media output")?)
    {
        return Err(blocked(
            ErrorCode::PathEscape,
            format!(
                "media command output {:?} is not the recovery install directory",
                output
            ),
            "media must be written to recovery/install; do not overwrite another location",
        ));
    }
    Ok(())
}

/// 把失败/取消的 `install/` 整体重命名到唯一隔离目录。绝不删除任何文件；如果
/// 隔离失败，返回错误，让 Manager 在保留现场的前提下要求人工检查。
fn quarantine_media(prepared: &PreparedInstall, install_dir: &Path) -> Result<Option<PathBuf>> {
    let metadata = match std::fs::symlink_metadata(install_dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(blocked(
                ErrorCode::Io,
                format!("stat media output {}: {error}", install_dir.display()),
                "inspect the recovery directory; do not delete unknown files",
            ));
        }
    };
    if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() {
        return Err(blocked(
            ErrorCode::PathConflict,
            format!(
                "media output is a link or non-directory: {}",
                install_dir.display()
            ),
            "do not rename links; inspect the recovery directory manually",
        ));
    }
    let parent = install_dir.parent().ok_or_else(|| {
        blocked(
            ErrorCode::InvalidPath,
            "media output has no parent",
            "fix the recovery layout",
        )
    })?;
    if !taovm_restore::fsx::is_within(prepared.layout().recovery_dir(), install_dir) {
        return Err(blocked(
            ErrorCode::PathEscape,
            "media output escapes the recovery directory",
            "fix the recovery layout; never move arbitrary directories",
        ));
    }
    for _ in 0..4 {
        let target = parent.join(format!("media-failed-{}", Uuid::new_v4()));
        match std::fs::rename(install_dir, &target) {
            Ok(()) => return Ok(Some(target)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(blocked(
                    ErrorCode::Io,
                    format!(
                        "quarantine media {} -> {}: {error}",
                        install_dir.display(),
                        target.display()
                    ),
                    "keep the failed media for inspection; do not delete it or overwrite install/",
                ));
            }
        }
    }
    Err(blocked(
        ErrorCode::PathConflict,
        "could not allocate a unique media quarantine directory",
        "inspect recovery for existing media-failed-* entries; do not delete unknown data",
    ))
}

/// 拼出稳定补救文案；不把绝对路径写进 UI 日志正文之外的结构化字段。
fn quarantine_remediation(quarantined: Option<&Path>) -> String {
    match quarantined {
        Some(path) => format!(
            "failed media was preserved at {}; inspect it, then retry to create a fresh install directory",
            path.display()
        ),
        None => "no media directory was created; retry after fixing the cause".to_owned(),
    }
}

/// 供 Manager 展示的介质产物说明；不读取文件。
pub const MEDIA_ARTIFACTS: [&str; 3] = [
    "install.json",
    "installer.raw",
    "system.raw + installed-boot/EFI/stela/stela.cfg",
];

#[cfg(test)]
mod tests {
    use super::*;

    /// 未绑定的回执不能生成成功报告；缺失角色必须报错而不是填 0。
    #[test]
    fn report_requires_all_media_roles() {
        let receipt = MediaReceipt {
            build: "26B131".to_owned(),
            installer: "installer.raw".to_owned(),
            boot_volume: "installed-boot".to_owned(),
            disk: "system.raw".to_owned(),
            development_restore: true,
            install_dir: PathBuf::from("C:/recovery/install"),
            installer_path: PathBuf::from("C:/recovery/install/installer.raw"),
            system_path: PathBuf::from("C:/recovery/install/system.raw"),
            boot_volume_path: PathBuf::from("C:/recovery/install/installed-boot"),
            receipt_sha256: "a".repeat(64),
            files: vec![taovm_restore::state::MediaFile {
                relative: "installer.raw".to_owned(),
                bytes: 10,
                sha256: "b".repeat(64),
                role: MediaFileRole::Installer,
            }],
            system_disk_link: None,
            installer_disk_link: None,
            installer_verified_allocation: None,
            installer_retired: false,
            validated_at: Timestamp::from_unix_ms(0),
        };
        let error = MediaReport::from_receipt(&receipt, 0, None).expect_err("missing system");
        assert_eq!(error.code(), ErrorCode::MediaReceiptMismatch);
    }

    /// 阶段名必须与状态机一致；报告不能把 MediaReady 写成已安装。
    #[test]
    fn media_stage_is_never_ready() {
        assert_eq!(Stage::MediaReady.as_str(), "restore_pending");
        assert!(!Stage::MediaReady.is_terminal_success());
        assert!(Stage::MediaReady.requires_media());
    }
}
