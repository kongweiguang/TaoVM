// @author kongweiguang

//! P09 restore preflight and preparation wiring.
//!
//! P04 owns `machines/<uuid>/`, the marker, `machine.json`, `runtime.lock` and the
//! SQLite authority. This module checks that all of those agree with the live
//! machine record before P09 is allowed to create `recovery/`. It never edits a
//! P04 file, never runs `stela-dev`, never downloads an IPSW and never accepts
//! Apple or runtime terms. `media_execution_allowed` therefore remains closed.

use crate::ManagerBackend;
use crate::runtime::ensure_real_runtime_dir;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use taovm_application::restore::{
    RestoreCheck, RestoreCheckStatus, RestoreMode, RestorePreflightRequest, RestorePreflightResult,
    RestorePrepareObserver, RestorePreparePhase, RestorePrepareResult,
};
use taovm_application::{CancelToken, ServiceError, ServiceErrorCode};
use taovm_domain::{ImageBinding, ImageTrust, Machine};
use taovm_images::{
    CancelToken as ImageCancelToken, FnProgress, HashOptions, ImageError, ProgressPhase,
};
use taovm_infrastructure::projection::{machine_projection_bytes, runtime_lock_bytes};
use taovm_restore as restore;
use taovm_restore::preflight::{
    CheckStatus, HostFacts, MediaAuthorization, PreflightPolicy, PreflightReport, PreflightRequest,
    run_preflight,
};
use taovm_restore::runtime::{PREVIEW3_BUILD, RuntimePolicy};

/// Upper bound for the prepare-time IPSW rehash. Generous for a 25 GB image on
/// a slow disk; the progress callback also observes user cancellation.
const IPSW_RECHECK_TIMEOUT: Duration = Duration::from_secs(60 * 60);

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
fn map_restore_error(error: restore::Error, code: ServiceErrorCode) -> ServiceError {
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
fn next_action_text(action: &restore::state::NextAction) -> String {
    use restore::state::NextAction;
    match action {
        NextAction::BuildMedia { .. } => {
            "等待用户单独确认制作安装介质；本阶段不会执行，也不会联系 Apple 服务".to_owned()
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
        NextAction::NeedsUserDecision { reason, .. } => format!("需要用户决定：{reason}"),
    }
}

impl ManagerBackend {
    /// Shared raw preflight. The raw P09 report is kept for `prepare`, while the
    /// view receives a path-free contract with stable check codes.
    fn preflight_p09(
        &self,
        request: &RestorePreflightRequest,
        verified_ipsw_sha256: Option<String>,
        cancel: &CancelToken,
    ) -> Result<(PreflightReport, PreflightRequest, RestorePreflightResult), ServiceError> {
        cancel.check()?;
        let machine = self.service.get_machine(request.machine_id)?;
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
        // predate a relocation or an explicit re-verification.
        let image = self.images.current_binding(image_snapshot)?;
        let historical_digest_matches = image_snapshot
            .content_sha256
            .eq_ignore_ascii_case(&image.content_sha256)
            && image_snapshot.size_bytes == image.size_bytes;
        let source_trusted = image.trust == ImageTrust::VerifiedDigest;
        if image.path.trim().is_empty() {
            return Err(p04_mismatch("镜像绑定缺少路径"));
        }
        let ipsw_path = PathBuf::from(&image.path);
        if !ipsw_path.is_absolute() {
            return Err(p04_mismatch("镜像路径不是绝对路径"));
        }
        let digest_supplied = verified_ipsw_sha256.is_some();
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
            host: HostFacts::default(),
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
        self.preflight_p09(&request, None, cancel)
            .map(|(_, _, result)| result)
    }

    /// Create only `machines/<uuid>/recovery/` after the gates pass. The IPSW is
    /// streamed again and compared with the catalog binding before P09 is asked
    /// to write. Progress, timeout, cancellation and file-change detection are
    /// all part of this step; no media is built and no process starts.
    pub(crate) fn prepare_restore(
        &self,
        request: RestorePreflightRequest,
        cancel: &CancelToken,
        observer: std::sync::Arc<dyn RestorePrepareObserver>,
    ) -> Result<RestorePrepareResult, ServiceError> {
        cancel.check()?;
        let machine = self.service.get_machine(request.machine_id)?;
        let image = self.current_image_for(&machine)?;
        observer.observe(
            RestorePreparePhase::VerifyingIpsw,
            0,
            Some(image.size_bytes),
        );
        let actual = self.rehash_ipsw(&image, cancel, observer.as_ref())?;
        observer.observe(RestorePreparePhase::VerifyingRuntime, 0, None);
        let (report, p09_request, summary) = self.preflight_p09(&request, Some(actual), cancel)?;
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
        let orchestrator = restore::Orchestrator::prepare(&report, &p09_request)
            .map_err(|error| map_restore_error(error, ServiceErrorCode::RestorePrepareFailed))?;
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
        })
    }

    /// Resolve the machine's image through the live catalog; a detached or
    /// removed reference is a hard preflight failure.
    fn current_image_for(&self, machine: &Machine) -> Result<ImageBinding, ServiceError> {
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
