// @author kongweiguang

//! P09 restore preflight and preparation wiring.
//!
//! P04 owns `machines/<uuid>/`, the marker, `machine.json`, `runtime.lock` and the
//! SQLite authority. This module checks that all of those agree with the live
//! machine record before P09 is allowed to create `recovery/`. It never edits a
//! P04 file, never runs `stela-dev`, never downloads an IPSW and never accepts
//! Apple or runtime terms. The explicit preflight may create and immediately
//! delete one temporary empty WHPX partition as dynamic evidence; the prepare
//! revalidation does not create a second one. `media_execution_allowed` therefore
//! remains closed.

use crate::ManagerBackend;
use crate::runtime::ensure_real_runtime_dir;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use taovm_application::host::{FeatureState, HostReport, Outcome as HostOutcome};
use taovm_application::restore::{
    RestoreAcceleratorPolicy, RestoreCheck, RestoreCheckStatus, RestoreMode,
    RestorePreflightRequest, RestorePreflightResult, RestorePreparationState,
    RestorePreparationStatus, RestorePrepareObserver, RestorePreparePhase, RestorePrepareResult,
};
use taovm_application::{ActivityKind, CancelToken, ServiceError, ServiceErrorCode};
use taovm_domain::{ImageBinding, Machine, MachineId};
use taovm_images::{
    CancelToken as ImageCancelToken, FnProgress, HashOptions, ImageError, ProgressPhase,
};
use taovm_infrastructure::projection::{machine_projection_bytes, runtime_lock_bytes};
use taovm_restore as restore;
use taovm_restore::preflight::{
    CatalogTrustEvidence, CheckStatus, HostFacts, HostFeatureState, MediaAuthorization,
    PreflightPolicy, PreflightReport, PreflightRequest, run_preflight,
};
use taovm_restore::runtime::{PREVIEW3_BUILD, RuntimePolicy};
use taovm_restore::store::{PreparedChange, PreparedProjection};

/// Reject a non-macOS guest before the IPSW-only install/restore path.
///
/// P09 rehashes an IPSW and builds Apple recovery media. A Linux ISO binding
/// must never enter that contract: it would be rehashed under IPSW rules and
/// could report an Apple-specific failure for a perfectly valid Ubuntu image.
/// Linux installation is a later runtime phase, so this is an explicit "not
/// supported yet", not a degraded success.
pub(crate) fn ensure_ipsw_guest(machine: &Machine) -> Result<(), ServiceError> {
    if machine.spec().guest.family != taovm_domain::GuestFamily::Macos {
        return Err(ServiceError::new(
            ServiceErrorCode::RestorePreflightFailed,
            "当前安装与恢复只支持 macOS IPSW",
        )
        .with_hint("Linux ISO 目前只完成识别、校验与建机绑定；安装执行尚未接入"));
    }
    Ok(())
}

/// Upper bound for the prepare-time IPSW rehash. Generous for a 25 GB image on
/// a slow disk; the progress callback also observes user cancellation.
const IPSW_RECHECK_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// 临时 WHPX 分区自检是本进程内唯一需要互斥的短操作。不同机器的安装/预检可以
/// 并行；只在真正创建-配置-Setup-释放临时分区的瞬间串行，避免两个自检或
/// 自检与另一个自检互相观察半个周期。这里不阻止其他机器启动或预检。
static PARTITION_PROBE_LOCK: Mutex<()> = Mutex::new(());

/// Stable failure for a P04/projection mismatch. The message names the exact
/// comparison, because "preflight failed" would hide an authority conflict.
fn p04_mismatch(message: impl Into<String>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::RestorePreflightFailed, message)
        .with_hint("先让机器记录完成恢复并核对配置；恢复准备不修复 marker、投影或 SQLite")
}

/// Remove internal phase abbreviations from text that is rendered in the app.
/// Code comments and test names may keep the phase labels for traceability.
fn user_facing(text: impl Into<String>) -> String {
    text.into()
        .replace("P04", "机器记录")
        .replace("P07", "镜像库")
        .replace("P08", "运行引擎")
        .replace("P09", "恢复准备")
}

/// Map P09 errors to the application contract. Cancellation keeps its own code
/// so the UI shows a neutral terminal state instead of a red failure.
pub(crate) fn map_restore_error(error: restore::Error, code: ServiceErrorCode) -> ServiceError {
    if error.code() == restore::ErrorCode::Cancelled {
        return ServiceError::cancelled();
    }
    let hint = error
        .diagnostic
        .remediation
        .clone()
        .unwrap_or_else(|| "修正报告中的阻断项后重试；不会自动删除或覆盖任何数据".to_owned());
    ServiceError::new(code, error.diagnostic.message.clone()).with_hint(hint)
}

/// Compare the raw projection bytes with the canonical bytes derived from the
/// SQLite record. P09 only hashes the projection; this is the extra authority
/// check that makes "marker/SQLite/投影均一致" a real precondition.
fn check_projection_bytes(
    machine: &Machine,
    machine_dir: &std::path::Path,
) -> Result<(), ServiceError> {
    let expected_machine = machine_projection_bytes(machine).map_err(ServiceError::from)?;
    let actual_machine = std::fs::read(machine_dir.join("machine.json"))
        .map_err(|error| p04_mismatch(format!("无法读取 machine.json：{error}")))?;
    if actual_machine != expected_machine {
        return Err(p04_mismatch(
            "machine.json 与 SQLite 权威记录不一致（投影漂移）",
        ));
    }
    let expected_runtime = runtime_lock_bytes(machine).map_err(ServiceError::from)?;
    let actual_runtime = std::fs::read(machine_dir.join("runtime.lock"))
        .map_err(|error| p04_mismatch(format!("无法读取 runtime.lock：{error}")))?;
    if actual_runtime != expected_runtime {
        return Err(p04_mismatch(
            "runtime.lock 与 SQLite 权威记录不一致（投影漂移）",
        ));
    }
    Ok(())
}

/// Compare every identity/resource field P09 will adopt with the live record.
fn check_p04_record(machine: &Machine, binding: &restore::P04Binding) -> Result<(), ServiceError> {
    if binding.machine_id != machine.id().as_uuid() {
        return Err(p04_mismatch("机器目录 UUID 与 SQLite 记录不一致"));
    }
    if binding.record.revision != machine.revision() {
        return Err(p04_mismatch(format!(
            "机器记录投影 revision={}，SQLite revision={}；不能基于旧投影准备",
            binding.record.revision,
            machine.revision()
        )));
    }
    if binding.record.display_name != machine.spec().name.as_str() {
        return Err(p04_mismatch("机器记录投影名称与 SQLite 记录不一致"));
    }
    if binding.record.cpus != u32::from(machine.spec().cpu_count)
        || binding.record.memory_mib != machine.spec().memory_mib
        || binding.record.disk_gib != machine.spec().disk_gib
    {
        return Err(p04_mismatch(
            "机器记录投影的 CPU/内存/磁盘与 SQLite 记录不一致",
        ));
    }
    if binding.record.guest_family != "macos" || binding.record.guest_arch != "aarch64" {
        return Err(p04_mismatch("恢复准备只支持 macOS ARM64 机器"));
    }
    if !binding.record.operations_empty {
        return Err(p04_mismatch(
            "机器仍有未完成的任务；恢复准备只能在全新、未安装的机器上执行",
        ));
    }
    Ok(())
}

/// Convert a P09 check to the application's severity.
fn map_check_status(status: CheckStatus) -> RestoreCheckStatus {
    match status {
        CheckStatus::Pass => RestoreCheckStatus::Pass,
        CheckStatus::Warn => RestoreCheckStatus::Warn,
        CheckStatus::Fail => RestoreCheckStatus::Fail,
        CheckStatus::Unverified => RestoreCheckStatus::Unverified,
    }
}

/// Convert a P09 next action to a natural Chinese sentence without exposing
/// internal enum names.
pub(crate) fn next_action_text(action: &restore::state::NextAction) -> String {
    use restore::state::NextAction;
    match action {
        NextAction::BuildMedia { .. } => {
            "等待用户在安装卡片确认三项介质条款后制作安装介质".to_owned()
        }
        NextAction::LaunchRestore | NextAction::RetryRestore => {
            user_facing("下一步由 P08 启动恢复（尚未执行）")
        }
        NextAction::LaunchFirstBoot | NextAction::RetryFirstBoot => {
            user_facing("下一步由 P08 启动首次引导（尚未执行）")
        }
        NextAction::LaunchSetupAssistant | NextAction::RetrySetupAssistant => {
            user_facing("下一步由 P08 启动设置助理（尚未执行）")
        }
        NextAction::ReconcileLaunch { .. } => user_facing("上次启动未确认，需要 P08 先对账再继续"),
        NextAction::Wait { .. } => "等待当前启动阶段完成".to_owned(),
        NextAction::Stop { reason, .. } => format!("需要停止当前阶段：{reason}"),
        NextAction::WaitingForUser { reason } => format!("等待用户处理：{reason}"),
        NextAction::Done { .. } => "恢复准备已完成（不代表系统已安装）".to_owned(),
        NextAction::NeedsUserDecision { reason, diagnostic } => match diagnostic {
            Some(diagnostic) => format!(
                "需要用户决定：{reason}；{}",
                terminal_diagnostic_text(diagnostic)
            ),
            None => format!("需要用户决定：{reason}"),
        },
    }
}

/// 将状态机的稳定诊断映射到简短说明；不直接暴露可能含本地路径的原始错误。
pub(crate) fn terminal_diagnostic_text(diagnostic: &restore::error::Diagnostic) -> String {
    use restore::ErrorCode;
    match diagnostic.code {
        ErrorCode::FdrDenied => "Apple 设备授权被拒绝（FDR）；本次恢复不能继续".to_owned(),
        ErrorCode::RestoreRefused => "恢复服务拒绝了本次请求；请查看串口日志".to_owned(),
        ErrorCode::FirmwareFatal => "固件报告致命错误；请查看串口日志".to_owned(),
        ErrorCode::RestoreIncomplete => "恢复未完成；保留介质并检查重试条件".to_owned(),
        code => format!("恢复遇到问题（{}）", code.as_str()),
    }
}

/// Convert a P09 stage into a compact Chinese label.
///
/// The label is display text only; the stable stage string is kept separately for
/// diagnostics and persisted state. No label claims an installed guest.
pub(crate) fn stage_label(stage: restore::state::Stage) -> &'static str {
    use restore::state::Stage;
    match stage {
        Stage::Preparing => "准备中",
        Stage::Prepared => "已准备",
        Stage::MediaReady => "等待恢复启动",
        Stage::Restoring => "正在恢复",
        Stage::FirstBoot => "首次启动",
        Stage::SetupAssistant => "设置助理",
        Stage::Ready => "已就绪",
        Stage::Blocked => "已阻止",
        Stage::Failed => "失败",
    }
}

/// Convert bytes to MiB without rounding up. A shortfall must stay visible, so
/// this floors rather than hiding a borderline case behind a rounded value.
fn bytes_to_mib(bytes: u64) -> u64 {
    bytes / (1024 * 1024)
}

/// Map the probe's optional-feature state onto P09's copy.
///
/// The mapping is explicit so an unknown or newly added state is reported as
/// unknown instead of being guessed as enabled.
fn map_host_feature(state: FeatureState) -> HostFeatureState {
    match state {
        FeatureState::Enabled => HostFeatureState::Enabled,
        FeatureState::Disabled => HostFeatureState::Disabled,
        FeatureState::Absent => HostFeatureState::Absent,
        FeatureState::Unknown => HostFeatureState::Unknown,
    }
}

/// Convert a launch-relevant persisted/current difference to compact Chinese
/// text. The list is shown under the prepared card so the user can see which
/// check failed instead of a generic "machine changed".
fn prepared_change_label(change: PreparedChange) -> &'static str {
    match change {
        PreparedChange::MachineId => "机器归属不一致",
        PreparedChange::Marker => "机器标记不一致",
        PreparedChange::Resources => "CPU/内存/磁盘配置变化",
        PreparedChange::Guest => "来宾系统变化",
        PreparedChange::Image => "安装镜像绑定变化",
        PreparedChange::Operations => "准备后新增了未完成任务",
        PreparedChange::Projection => "机器配置投影变化（可能影响启动资格）",
    }
}

/// Convert a P06 host report into the facts P09 needs.
///
/// Only measured sections become values: an unavailable/unknown memory or WHPX
/// section leaves the corresponding facts empty and keeps the probe's reason in
/// `note`, so the preflight shows "unverified" rather than a fabricated pass.
/// Physical availability, commit headroom, the WHPX API result and the optional
/// feature state stay separate all the way into the report.
pub(crate) fn host_facts_from_report(report: &HostReport) -> HostFacts {
    let mut notes = Vec::new();
    let (physical_available_mib, commit_limit_mib, commit_available_mib) = match &report.memory {
        HostOutcome::Available { value } => (
            Some(bytes_to_mib(value.free_physical_bytes)),
            value.commit_limit_bytes.map(bytes_to_mib),
            value.available_commit_bytes.map(bytes_to_mib),
        ),
        HostOutcome::Unavailable { reason } => {
            notes.push(format!("内存探测不可用：{reason}"));
            (None, None, None)
        }
        HostOutcome::Unknown { reason } => {
            notes.push(format!("内存探测未完成：{reason}"));
            (None, None, None)
        }
    };
    let (whpx_api_present, whpx_feature, whpx_check_note) = match &report.whpx {
        HostOutcome::Available { value } => (
            value.api_hypervisor_present,
            value.optional_feature.map(map_host_feature),
            value.note.clone(),
        ),
        HostOutcome::Unavailable { reason } => {
            notes.push(format!("WHPX 探测不可用：{reason}"));
            (None, None, None)
        }
        HostOutcome::Unknown { reason } => {
            notes.push(format!("WHPX 探测未完成：{reason}"));
            (None, None, None)
        }
    };
    if let Some(note) = whpx_check_note {
        notes.push(note);
    }
    HostFacts {
        physical_available_mib,
        commit_limit_mib,
        commit_available_mib,
        whpx_api_present,
        whpx_feature,
        // The normal P06 probe never creates a partition. Only the explicit P09
        // preflight fills these fields via the separate host adapter call.
        whpx_partition_passed: None,
        whpx_partition_released: false,
        whpx_partition_detail: None,
        note: (!notes.is_empty()).then(|| notes.join("；")),
        source: "P06 宿主探测（只读）".to_owned(),
    }
}

/// Apply the explicit P09 partition self-check to the host facts.
///
/// The dynamic report always fills the partition fields. Only when the whole
/// cycle passed (the self-check reaches that state only after verifying
/// present=1, written=4 and all five HRESULTs) and the P06 WHPX section left the
/// API fact empty does it supplement `whpx_api_present`. A definitive P06
/// `Some(false)` is never overwritten. The original P06 note and source are
/// preserved and the supplement is appended, so a static conflict or a missing
/// P06 segment remains visible.
pub(crate) fn apply_partition_report(
    facts: &mut HostFacts,
    report: &taovm_host::WhpxPartitionReport,
) {
    facts.whpx_partition_passed = report.passed;
    facts.whpx_partition_released = report.released;
    facts.whpx_partition_detail = Some(report.detail.clone());
    if facts.whpx_api_present.is_none() && report.passed == Some(true) {
        facts.whpx_api_present = Some(true);
        facts.source = format!("{} + 本次临时分区自检", facts.source);
        let supplement = "P06 WHPX 段不可用；已由本次临时分区自检补充 API present=1/written=4";
        facts.note = Some(match facts.note.take() {
            Some(note) if !note.is_empty() => format!("{note}；{supplement}"),
            _ => supplement.to_owned(),
        });
    }
}

/// Measure the host facts shared by restore preflight and the normal-run engine.
///
/// Why a free function: the run engine adapter has the data root but not the
/// `ManagerBackend`. Both paths must use the same read-only probe and the same
/// optional WHPX partition self-check, otherwise “preflight said ready” and
/// “engine refuses to start” could disagree about the host.
pub(crate) fn probe_host_facts(
    data_root: &std::path::Path,
    cancel: &CancelToken,
    run_partition_check: bool,
) -> Result<HostFacts, ServiceError> {
    let options = taovm_host::ProbeOptions::new().with_data_dir(data_root.to_path_buf());
    let mut facts = match taovm_host::HostProbe::new(options).probe_with_cancel(cancel) {
        Ok(report) => host_facts_from_report(&report),
        Err(taovm_host::ProbeError::Cancelled) => return Err(ServiceError::cancelled()),
        Err(error) => HostFacts {
            note: Some(format!("宿主探测失败：{error}")),
            source: "P06 宿主探测（失败）".to_owned(),
            ..HostFacts::default()
        },
    };
    if run_partition_check {
        // Only the explicit P09 preflight/P09d fresh launch and the normal-run
        // start call this. Normal P06/settings never creates a partition. The
        // mutex covers only this short probe, not the whole preflight or
        // installation, so another machine can still preflight/start independently.
        let _probe = PARTITION_PROBE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let report =
            taovm_host::whpx_partition_self_check(cancel).map_err(|error| match error {
                taovm_host::ProbeError::Cancelled => ServiceError::cancelled(),
                other => ServiceError::new(
                    ServiceErrorCode::RestorePreflightFailed,
                    format!("临时分区自检未完成：{other}"),
                ),
            })?;
        apply_partition_report(&mut facts, &report);
    }
    Ok(facts)
}

impl ManagerBackend {
    /// Measure the host facts for a restore preflight.
    ///
    /// The preflight must not pretend it knows the host: it asks P06's fixed,
    /// read-only probe for measured system facts. No runtime or firmware path is
    /// supplied, so the 940-file runtime verification and the 25 GB IPSW hash are
    /// not repeated here; report sections other than memory/WHPX are ignored. A
    /// non-cancel probe failure is downgraded to unverified facts with the reason,
    /// because the preflight still has value while the host evidence is missing;
    /// cancellation remains a cancellation.
    pub(crate) fn host_facts_for_preflight(
        &self,
        cancel: &CancelToken,
        run_partition_check: bool,
    ) -> Result<HostFacts, ServiceError> {
        probe_host_facts(&self.data_root, cancel, run_partition_check)
    }

    /// Read back an existing recovery preparation for the overview.
    ///
    /// This is display-only: `read_prepared_state` opens no lock, writes nothing
    /// and classifies a name/revision change instead of rejecting the card. It
    /// never authorizes execution; the strict reader remains in the launch path.
    /// A missing recovery is a normal "absent" value, not an error.
    pub(crate) fn restore_preparation(
        &self,
        machine_id: MachineId,
    ) -> Result<RestorePreparationStatus, ServiceError> {
        // Reject an unknown or undecodable machine before reading any directory.
        let machine = self.service.get_machine(machine_id)?;
        if machine.spec().guest.family != taovm_domain::GuestFamily::Macos {
            // 与 `restore_install_status` 同一理由：P09 的恢复目录只属于
            // macOS；Linux 的 Ubuntu 安装不使用它。
            return Err(crate::install::macos_only_status_error(
                machine.spec().guest.family,
            ));
        }
        let machine_dir = self
            .store
            .data_root()
            .machine_dir(machine_id)
            .map_err(ServiceError::from)?;
        let Some(prepared) =
            taovm_restore::store::read_prepared_state(&machine_dir).map_err(|error| {
                let mapped = map_restore_error(error, ServiceErrorCode::RestorePreflightFailed);
                if mapped.hint().is_some() {
                    mapped
                } else {
                    mapped
                        .with_hint("不要删除或覆盖恢复目录；先修复机器记录，或创建新机器后重新准备")
                }
            })?
        else {
            return Ok(RestorePreparationStatus::absent(machine_id));
        };
        let record = prepared.record;
        let (state, changes) = match prepared.projection {
            PreparedProjection::Current => (RestorePreparationState::Current, Vec::new()),
            PreparedProjection::DisplayOnly {
                display_name_changed,
                revision_changed,
                projection_changed,
            } => {
                let mut changes = Vec::new();
                if display_name_changed {
                    changes.push("机器名称已更改".to_owned());
                }
                if revision_changed {
                    changes.push("机器修订号已更新".to_owned());
                }
                if projection_changed {
                    changes.push("机器配置投影已更新".to_owned());
                }
                (RestorePreparationState::Changed, changes)
            }
            PreparedProjection::Blocked(changes) => (
                RestorePreparationState::Blocked,
                changes
                    .into_iter()
                    .map(|change| prepared_change_label(change).to_owned())
                    .collect(),
            ),
        };
        let layout = restore::layout::RecoveryLayout::open(&machine_dir)
            .map_err(|error| map_restore_error(error, ServiceErrorCode::RestorePreflightFailed))?;
        let next_action = match record.next_action(&layout) {
            Ok(action) => user_facing(next_action_text(&action)),
            Err(error) => user_facing(error.diagnostic.message),
        };
        // The prepare-time actual digest is persisted in `restore-state.json`.
        // Reading it back lets the overview show that the 25 GiB file was really
        // re-hashed, without hashing it again just to reopen the page.
        let image_sha256 = record.image.verified_content_sha256.clone();
        let digest_verified = image_sha256.as_deref().is_some_and(|value| {
            record
                .p04
                .image
                .as_ref()
                .is_some_and(|binding| value.eq_ignore_ascii_case(&binding.content_sha256))
        });
        Ok(RestorePreparationStatus {
            machine_id,
            recovery_exists: true,
            mode: Some(if record.resources.development_restore {
                RestoreMode::Development
            } else {
                RestoreMode::Standard
            }),
            stage: Some(record.stage.as_str().to_owned()),
            stage_label: stage_label(record.stage).to_owned(),
            next_action,
            installation_label: if record.stage.is_terminal_success() {
                "恢复阶段已到达就绪；系统安装结果仍需实际验收".to_owned()
            } else {
                "未安装（恢复准备不等于安装完成）".to_owned()
            },
            digest_verified,
            image_sha256,
            state,
            changes,
        })
    }
}

impl ManagerBackend {
    /// Shared raw preflight. The raw P09 report is kept for `prepare`, while the
    /// view receives a path-free contract with stable check codes.
    ///
    /// `run_partition_check` is true only for the explicit preflight. The
    /// prepare-time revalidation reuses the host facts without creating a second
    /// temporary partition; the launch gate is not part of prepare.
    fn preflight_p09(
        &self,
        request: &RestorePreflightRequest,
        verified_ipsw_sha256: Option<String>,
        cancel: &CancelToken,
        run_partition_check: bool,
    ) -> Result<(PreflightReport, PreflightRequest, RestorePreflightResult), ServiceError> {
        cancel.check()?;
        let machine = self.service.get_machine(request.machine_id)?;
        ensure_ipsw_guest(&machine)?;
        let machine_dir = self
            .store
            .data_root()
            .machine_dir(request.machine_id)
            .map_err(ServiceError::from)?;
        let binding = restore::P04Binding::read(&machine_dir)
            .map_err(|error| map_restore_error(error, ServiceErrorCode::RestorePreflightFailed))?;
        check_p04_record(&machine, &binding)?;
        check_projection_bytes(&machine, &machine_dir)?;

        let status = self.runtime_status_for(&machine)?;
        if !status.ready {
            return Err(ServiceError::new(
                ServiceErrorCode::RestorePreflightFailed,
                "运行环境尚未就绪，不能进行恢复预检",
            )
            .with_hint(status.blockers.join("；")));
        }
        let install_rel = status
            .install_rel
            .clone()
            .ok_or_else(|| p04_mismatch("机器已绑定运行时，但数据根内找不到已登记副本"))?;
        let descriptor = {
            let catalog = self.service.list_runtimes()?;
            let runtime_id = status
                .runtime_id
                .ok_or_else(|| p04_mismatch("机器已绑定运行时，但缺少运行时标识"))?;
            catalog
                .get(runtime_id)
                .cloned()
                .ok_or_else(|| p04_mismatch("机器绑定的运行时不在已登记列表中"))?
        };
        let runtime_dir = self.store.data_root().runtimes_dir().join(&install_rel);
        ensure_real_runtime_dir(&runtime_dir)?;
        // P09 prepare will read this directory; require the full hash set and no
        // unlisted files/reparse points before it can influence a recovery.
        let runtime_manifest = taovm_stambha::manifest::Manifest::load(
            &runtime_dir.join("manifest.json"),
        )
        .map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::RestorePreflightFailed,
                format!("无法读取运行时清单：{error}"),
            )
            .with_hint("重新导入同一份已核对运行时；不要用同名目录替换")
        })?;
        taovm_stambha::integrity::verify_for_execution(&runtime_dir, &runtime_manifest).map_err(
            |error| {
                ServiceError::new(
                    ServiceErrorCode::RestorePreflightFailed,
                    format!("运行时执行前闸门未通过：{error}"),
                )
                .with_hint("移除副本中清单外的文件或重解析点，或重新导入已核对副本")
            },
        )?;
        let image_snapshot = machine.spec().image.as_ref().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::RestorePreflightFailed,
                "这台虚拟机还没有绑定安装镜像",
            )
            .with_hint("在机器配置中绑定已核对的 IPSW；恢复准备不会猜测镜像")
        })?;
        // The catalog is the path/digest authority; the machine snapshot may
        // predate a relocation or an explicit re-verification. Read the live row
        // separately so trust evidence is never copied from the historical
        // binding.
        let image = self.images.current_binding(image_snapshot)?;
        let image_record = self.images.record(image.reference_id)?.ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::RestorePreflightFailed,
                "镜像库中找不到这台虚拟机绑定的镜像引用",
            )
            .with_hint("刷新镜像库；不要按文件名猜测")
        })?;
        let historical_digest_matches = image_snapshot
            .content_sha256
            .eq_ignore_ascii_case(&image.content_sha256)
            && image_snapshot.size_bytes == image.size_bytes;
        let live_trust = image_record.trust;
        let binding_trust = image_snapshot.trust;
        let source_reference_url = image_record
            .source_reference
            .as_ref()
            .map(|reference| reference.source_url.clone());
        if image.path.trim().is_empty() {
            return Err(p04_mismatch("镜像绑定缺少路径"));
        }
        let ipsw_path = PathBuf::from(&image.path);
        if !ipsw_path.is_absolute() {
            return Err(p04_mismatch("镜像路径不是绝对路径"));
        }
        let digest_supplied = verified_ipsw_sha256.is_some();
        // P06 facts are measured for every preflight instead of being invented
        // here. No runtime or firmware asset is passed, so neither the 940-file
        // verification nor the 25 GiB IPSW hash is repeated; no Windows setting
        // is changed.
        let host = self.host_facts_for_preflight(cancel, run_partition_check)?;
        let catalog_trust = CatalogTrustEvidence {
            trust: live_trust.as_str().to_owned(),
            content_sha256: Some(image_record.content_sha256.clone()),
            source_url: source_reference_url.clone(),
            source: "镜像库当前引用".to_owned(),
        };
        let runtime_policy = RuntimePolicy {
            verify_all_files: true,
            ..RuntimePolicy::default()
        }
        .with_cancel(cancel.shared_flag());
        let p09_request = PreflightRequest {
            machine_dir: machine_dir.clone(),
            runtime_dir: runtime_dir.clone(),
            ipsw_path: ipsw_path.clone(),
            expected_build: PREVIEW3_BUILD.to_owned(),
            development_restore: request.mode == RestoreMode::Development,
            verified_ipsw_sha256,
            // Never supply authorization here. Media execution must remain a
            // separate, explicit user action outside this preflight.
            media_authorization: MediaAuthorization::default(),
            host,
            catalog_trust,
            policy: PreflightPolicy {
                runtime: runtime_policy,
                ..PreflightPolicy::default()
            },
        };
        let report = run_preflight(&p09_request, None)
            .map_err(|error| map_restore_error(error, ServiceErrorCode::RestorePreflightFailed))?;
        cancel.check()?;

        let runtime_matches_binding = report.runtime.as_ref().is_some_and(|identity| {
            identity.manifest_sha256 == descriptor.manifest_sha256.as_str()
                && identity
                    .file(taovm_restore::runtime::QEMU_SYSTEM)
                    .is_some_and(|file| {
                        file.sha256
                            .eq_ignore_ascii_case(taovm_stambha::preview3::PREVIEW3_ENGINE_SHA256)
                    })
        });
        let checks = report
            .checks
            .iter()
            .map(|check| RestoreCheck {
                id: check.id.clone(),
                status: map_check_status(check.status),
                summary: user_facing(check.summary.clone()),
                remediation: check.remediation.clone().map(user_facing),
            })
            .collect::<Vec<_>>();
        let mut notes = vec![
            "只读预检：未创建 recovery、未制作介质、未启动虚拟机".to_owned(),
            "普通预检只显示机器记录与镜像库的历史摘要；准备前会流式重算 IPSW SHA-256".to_owned(),
        ];
        if digest_supplied {
            notes.push("本次摘要来自准备阶段的实际流式读取".to_owned());
        }
        if !historical_digest_matches {
            notes.push("机器记录的历史绑定与镜像库目录摘要不一致；准备门禁保持关闭".to_owned());
        }
        if !runtime_matches_binding {
            notes.push("预检使用的运行时与机器绑定不一致；准备门禁保持关闭".to_owned());
        }
        let gates = &report.gates;
        // Use P09's exact reviewed digest/URL verdict, not a weaker local guess
        // from the stored trust string.
        let source_trusted = gates.source_trust_ok;
        let actual_digest_verified = digest_supplied && !gates.digest_recheck_required;
        let result = RestorePreflightResult {
            machine_id: request.machine_id,
            mode: request.mode,
            overall: map_check_status(report.overall),
            checks,
            prepare_allowed: gates.prepare_allowed
                && runtime_matches_binding
                && historical_digest_matches,
            media_plan_ready: gates.media_plan_ready
                && runtime_matches_binding
                && historical_digest_matches,
            media_execution_allowed: false,
            launch_prerequisites_met: gates.launch_prerequisites_met
                && runtime_matches_binding
                && actual_digest_verified,
            blocking: gates.blocking.iter().cloned().map(user_facing).collect(),
            runtime_matches_binding,
            historical_digest_matches,
            actual_digest_verified,
            digest_recheck_required: gates.digest_recheck_required,
            source_trusted,
            binding_trust,
            live_trust,
            source_reference_url,
            media_execution_authorized: false,
            installed: false,
            installation_label: "未安装（预检与准备不会安装系统）".to_owned(),
            notes,
        };
        Ok((report, p09_request, result))
    }

    /// Read-only preflight for the selected machine. It deliberately supplies no
    /// verified digest; prepare performs the actual stream and re-runs this with
    /// that value.
    pub(crate) fn restore_preflight(
        &self,
        request: RestorePreflightRequest,
        cancel: &CancelToken,
    ) -> Result<RestorePreflightResult, ServiceError> {
        // 不同机器可以独立预检/安装；只有临时 WHPX 分区自检在
        // `host_facts_for_preflight` 内短暂互斥，不在此处全局阻断。
        self.preflight_p09(&request, None, cancel, true)
            .map(|(_, _, result)| result)
    }

    /// 准备恢复目录并持久化显式加速器策略。预检、摘要重算、运行时/介质与
    /// WHPX 临时分区门禁与默认 `prepare_restore` 完全相同；仅当调用方显式传入
    /// `TcgCompatibility` 时把策略写进新安装记录，后续阶段只读取该记录，不再
    /// 接受临时参数覆盖。
    pub(crate) fn prepare_restore_with_accelerator_inner(
        &self,
        request: RestorePreflightRequest,
        accelerator: RestoreAcceleratorPolicy,
        cancel: &CancelToken,
        observer: std::sync::Arc<dyn RestorePrepareObserver>,
    ) -> Result<RestorePrepareResult, ServiceError> {
        let accelerator_policy = match accelerator {
            RestoreAcceleratorPolicy::Whpx => restore::state::AcceleratorPolicy::Whpx,
            RestoreAcceleratorPolicy::TcgCompatibility => {
                restore::state::AcceleratorPolicy::TcgCompatibility
            }
        };
        cancel.check()?;
        self.ensure_no_install_session(request.machine_id, "准备恢复目录")?;
        // 预检前的取消/并发拒绝不记“已开始”；进入准备流程后记录开始，后续
        // 成功、失败、取消由 Manager 包装器补齐为同一任务时间线。
        self.record_activity_code(request.machine_id, ActivityKind::InstallStarted, "PREPARE");
        let machine = self.service.get_machine(request.machine_id)?;
        let image = self.current_image_for(&machine)?;
        observer.observe(
            RestorePreparePhase::VerifyingIpsw,
            0,
            Some(image.size_bytes),
        );
        let actual = self.rehash_ipsw(&image, cancel, observer.as_ref())?;
        observer.observe(RestorePreparePhase::VerifyingRuntime, 0, None);
        let (report, p09_request, summary) =
            self.preflight_p09(&request, Some(actual), cancel, false)?;
        cancel.check()?;
        if !summary.prepare_allowed
            || summary.digest_recheck_required
            || !summary.actual_digest_verified
            || !summary.historical_digest_matches
        {
            return Err(ServiceError::new(
                ServiceErrorCode::RestorePrepareFailed,
                "恢复预检尚未通过，不能创建 recovery 目录",
            )
            .with_hint(if summary.blocking.is_empty() {
                "摘要重算、运行时与历史绑定必须同时通过".to_owned()
            } else {
                summary.blocking.join("；")
            }));
        }
        observer.observe(RestorePreparePhase::CreatingRecovery, 0, None);
        // Recovery publication is atomic and not cancellable once entered. A
        // request that arrived before this point stops here, so no directory is
        // published; a request during the publish is reported after it returns.
        cancel.check()?;
        let orchestrator = restore::Orchestrator::prepare_with_accelerator_policy(
            &report,
            &p09_request,
            accelerator_policy,
        )
        .map_err(|error| map_restore_error(error, ServiceErrorCode::RestorePrepareFailed))?;
        let cancellation_ignored = cancel.is_cancelled();
        let stage = orchestrator.record().stage.as_str().to_owned();
        let next_action = orchestrator
            .next_action()
            .map(|action| next_action_text(&action))
            .unwrap_or_else(|error| error.diagnostic.message);
        Ok(RestorePrepareResult {
            prepared: true,
            stage,
            next_action,
            installation_label: "未安装（recovery 已准备，安装尚未开始）".to_owned(),
            cancellation_ignored,
        })
    }

    /// Resolve the machine's image through the live catalog; a detached or
    /// removed reference is a hard preflight failure.
    fn current_image_for(&self, machine: &Machine) -> Result<ImageBinding, ServiceError> {
        ensure_ipsw_guest(machine)?;
        let snapshot = machine.spec().image.as_ref().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::RestorePreflightFailed,
                "这台虚拟机还没有绑定安装镜像",
            )
            .with_hint("在机器配置中绑定已核对的 IPSW；恢复准备不会猜测镜像")
        })?;
        self.images.current_binding(snapshot)
    }

    /// Stream the IPSW and compare the actual digest with the catalog. The
    /// progress callback checks both the user token and a one-hour deadline; a
    /// changed file is an error, never a digest attributed to the wrong bytes.
    fn rehash_ipsw(
        &self,
        image: &ImageBinding,
        cancel: &CancelToken,
        observer: &dyn RestorePrepareObserver,
    ) -> Result<String, ServiceError> {
        let path = PathBuf::from(&image.path);
        let images_cancel = ImageCancelToken::new();
        let options = HashOptions {
            cancel: images_cancel.clone(),
            ..HashOptions::default()
        };
        let started = Instant::now();
        let mut timed_out = false;
        let mut sink = FnProgress(|progress: taovm_images::Progress| {
            if progress.phase == ProgressPhase::Hashing {
                observer.observe(
                    RestorePreparePhase::VerifyingIpsw,
                    progress.processed,
                    progress.total,
                );
            }
            if cancel.is_cancelled() {
                images_cancel.cancel();
            }
            if started.elapsed() > IPSW_RECHECK_TIMEOUT {
                timed_out = true;
                images_cancel.cancel();
            }
        });
        let report =
            taovm_images::hash_file(&path, &options, &mut sink).map_err(|error| match error {
                ImageError::Cancelled if timed_out => ServiceError::new(
                    ServiceErrorCode::RestorePrepareFailed,
                    "IPSW 摘要重算超时；未创建 recovery",
                )
                .with_hint("检查磁盘与文件大小后重试；不会使用历史摘要代替实际读取"),
                ImageError::Cancelled => ServiceError::cancelled(),
                ImageError::FileChanged { .. } => ServiceError::new(
                    ServiceErrorCode::RestorePrepareFailed,
                    "IPSW 在摘要重算期间发生变化；未创建 recovery",
                )
                .with_hint("确认文件未被替换或移动后重新预检与准备"),
                other => ServiceError::new(
                    ServiceErrorCode::RestorePrepareFailed,
                    format!("无法重新计算 IPSW 摘要：{other}"),
                )
                .with_hint("确认镜像文件可读且未被其它程序占用"),
            })?;
        let actual = report.digest.to_string();
        if report.bytes_hashed != image.size_bytes {
            return Err(ServiceError::new(
                ServiceErrorCode::RestorePrepareFailed,
                format!(
                    "IPSW 实际大小 {} 与机器记录绑定 {} 不一致",
                    report.bytes_hashed, image.size_bytes
                ),
            )
            .with_hint("重新导入并绑定当前文件；不要只改绑定值"));
        }
        if !actual.eq_ignore_ascii_case(&image.content_sha256) {
            return Err(ServiceError::new(
                ServiceErrorCode::RestorePrepareFailed,
                "IPSW 实际 SHA-256 与镜像库目录/机器记录绑定不一致",
            )
            .with_hint("拒绝基于历史摘要准备；重新导入并核对真实文件"));
        }
        observer.observe(
            RestorePreparePhase::VerifyingIpsw,
            report.bytes_hashed,
            Some(report.bytes_hashed),
        );
        Ok(actual)
    }
}
