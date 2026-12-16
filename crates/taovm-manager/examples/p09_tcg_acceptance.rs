// @author kongweiguang
//!
//! 受控隔离的 P09 WHPX/TCG 兼容验收入口。
//!
//! 该命令只走现有 Manager/WorkbenchBackend 安装流程：导入只读 IPSW 与已批准的
//! preview.3 运行时、创建全新机器、执行无盘 QMP/恢复预检、准备恢复目录（显式
//! 写入所选加速器策略）并运行媒体制作/恢复/首次启动/设置助理。必须显式选择
//! `--whpx` 或 `--tcg-compat`；TCG 只接受工作区内固定的 `tcg,thread=multi` +
//! `max,vendor=GenuineIntel` 上游模板。命令不接受磁盘、
//! 旧恢复目录或任意 QEMU 参数，数据根必须不存在或为空，绝不覆盖旧介质/旧盘。
//!
//! 用法（占位路径由主控替换为全新隔离目录）：
//! ```text
//! cargo run -p taovm-manager --example p09_tcg_acceptance -- `
//!   --data-root <全新的绝对数据根目录> `
//!   --runtime <已批准的 preview.3 目录> `
//!   --ipsw <原始 26B131 IPSW 文件> `
//!   --machine-name p09-acceptance `
//!   --restore-mode development `
//!   --whpx `
//!   --confirm-apple-terms --confirm-network-signing --confirm-trusted-source `
//!   --stop-on-setup-assistant
//! ```

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;
use taovm_application::restore::{RestoreAcceleratorPolicy, RestoreMode};
use taovm_application::{
    CancelToken, ImageImportObserver, ImageImportPhase, ImageImportProgress, ImageImportRequest,
    InstallConsent, RestoreInstallObserver, RestoreInstallProgress, RestoreInstallRequest,
    RestorePreparePhase, RuntimeImportRequest,
};
use taovm_domain::{GuestArch, GuestFamily, GuestProfile, ImageArch, MachineName, MachineSpec};
use taovm_manager::Manager;

use taovm_application::restore::RestorePrepareResult;
use taovm_application::restore::{RestorePreflightRequest, RestorePrepareObserver};

/// 停止策略必须由主控显式选择：到设置助理出现后受控停止，或按秒触发
/// CancelToken 验证可控停止；二者互斥，避免命令无界阻塞或悄悄留下进程。
#[derive(Clone, Copy)]
enum StopPlan {
    OnSetupAssistant,
    AfterSeconds(u64),
}

/// 解析后的命令行；所有路径/确认/策略均无隐式默认值。
struct Args {
    data_root: PathBuf,
    runtime: PathBuf,
    ipsw: PathBuf,
    machine_name: String,
    mode: RestoreMode,
    accelerator_policy: RestoreAcceleratorPolicy,
    apple_terms: bool,
    network_signing: bool,
    trusted_source: bool,
    stop: StopPlan,
}

/// Reject ambiguous accelerator selection, missing confirmations and unsafe paths
/// before opening any data root; neither accelerator is an implicit default.
fn parse_args(raw: impl IntoIterator<Item = OsString>) -> Result<Args, String> {
    let mut data_root = None;
    let mut runtime = None;
    let mut ipsw = None;
    let mut machine_name = None;
    let mut mode = None;
    let mut whpx = false;
    let mut tcg_compat = false;
    let mut apple_terms = false;
    let mut network_signing = false;
    let mut trusted_source = false;
    let mut stop_on_setup = false;
    let mut cancel_after = None;
    let mut iter = raw.into_iter();
    while let Some(arg) = iter.next() {
        let arg = arg.to_string_lossy();
        let mut value = |name: &str| -> Result<String, String> {
            iter.next()
                .map(|value| value.to_string_lossy().into_owned())
                .ok_or_else(|| format!("{name} 缺少参数值"))
        };
        match arg.as_ref() {
            "--data-root" => data_root = Some(PathBuf::from(value("--data-root")?)),
            "--runtime" => runtime = Some(PathBuf::from(value("--runtime")?)),
            "--ipsw" => ipsw = Some(PathBuf::from(value("--ipsw")?)),
            "--machine-name" => machine_name = Some(value("--machine-name")?),
            "--restore-mode" => {
                mode = Some(match value("--restore-mode")?.as_str() {
                    "development" => RestoreMode::Development,
                    "standard" => RestoreMode::Standard,
                    other => {
                        return Err(format!(
                            "未知恢复模式 {other:?}；使用 development 或 standard"
                        ));
                    }
                });
            }
            "--whpx" => whpx = true,
            "--tcg-compat" => tcg_compat = true,
            "--confirm-apple-terms" => apple_terms = true,
            "--confirm-network-signing" => network_signing = true,
            "--confirm-trusted-source" => trusted_source = true,
            "--stop-on-setup-assistant" => stop_on_setup = true,
            "--cancel-after-seconds" => {
                let raw = value("--cancel-after-seconds")?;
                let seconds = raw
                    .parse::<u64>()
                    .map_err(|_| "--cancel-after-seconds 必须是正整数".to_owned())?;
                if seconds == 0 {
                    return Err("--cancel-after-seconds 必须大于 0".to_owned());
                }
                cancel_after = Some(seconds);
            }
            "--help" | "-h" => return Err(usage()),
            other => return Err(format!("未知参数 {other:?}；{}", usage())),
        }
    }
    let data_root = data_root.ok_or("必须显式给出 --data-root")?;
    let runtime = runtime.ok_or("必须显式给出 --runtime")?;
    let ipsw = ipsw.ok_or("必须显式给出 --ipsw")?;
    for (name, path) in [
        ("--data-root", &data_root),
        ("--runtime", &runtime),
        ("--ipsw", &ipsw),
    ] {
        if !path.is_absolute() {
            return Err(format!("{name} 必须是绝对路径；命令不使用默认用户目录"));
        }
    }
    let machine_name = machine_name.ok_or("必须显式给出 --machine-name")?;
    let mode = mode.ok_or("必须显式给出 --restore-mode")?;
    let accelerator_policy = match (whpx, tcg_compat) {
        (true, false) => RestoreAcceleratorPolicy::Whpx,
        (false, true) => RestoreAcceleratorPolicy::TcgCompatibility,
        _ => return Err("必须在 --whpx 和 --tcg-compat 中显式选择且只能选择一个".to_owned()),
    };
    if !(apple_terms && network_signing && trusted_source) {
        return Err(
            "必须同时传 --confirm-apple-terms、--confirm-network-signing、--confirm-trusted-source；命令不会代替用户确认"
                .to_owned(),
        );
    }
    let stop = match (stop_on_setup, cancel_after) {
        (true, None) => StopPlan::OnSetupAssistant,
        (false, Some(seconds)) => StopPlan::AfterSeconds(seconds),
        (true, Some(_)) => {
            return Err(
                "--stop-on-setup-assistant 与 --cancel-after-seconds 不能同时使用".to_owned(),
            );
        }
        (false, None) => {
            return Err(
                "必须显式选择停止策略：--stop-on-setup-assistant 或 --cancel-after-seconds <秒>"
                    .to_owned(),
            );
        }
    };
    Ok(Args {
        data_root,
        runtime,
        ipsw,
        machine_name,
        mode,
        accelerator_policy,
        apple_terms,
        network_signing,
        trusted_source,
        stop,
    })
}

/// Show mutually exclusive choices so rejection messages never suggest defaults.
fn usage() -> String {
    "用法：--data-root <全新绝对目录> --runtime <批准的 preview.3 目录> --ipsw <原始 26B131 IPSW> \
     --machine-name <名称> --restore-mode development|standard (--whpx | --tcg-compat) \
     --confirm-apple-terms --confirm-network-signing --confirm-trusted-source \
     (--stop-on-setup-assistant | --cancel-after-seconds <正整数>)"
        .to_owned()
}

/// 全新数据根断言：只允许不存在或空目录，且拒绝链接/重解析点；不删除/不修复
/// 任何已有内容，防止误把已有安装/介质/盘当作验收目标。
fn ensure_fresh_data_root(path: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if taovm_stambha::fsutil::is_reparse_point(&metadata)
                || metadata.file_type().is_symlink()
                || !metadata.is_dir()
            {
                return Err("--data-root 已存在且不是普通目录；拒绝继续".to_owned());
            }
            let mut entries = std::fs::read_dir(path)
                .map_err(|error| format!("读取 --data-root 失败：{error}"))?;
            if entries.next().is_some() {
                return Err("--data-root 非空；必须使用全新数据根，绝不覆盖旧数据/旧盘".to_owned());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("检查 --data-root 失败：{error}")),
    }
    Ok(())
}

/// 解析数据根的目标规范路径：已有前缀由 `canonicalize` 解开 junction/symlink，
/// 尚未创建的后缀按字面拼接；这样调用方尚未创建数据根时也能与只读来源做
/// 真实祖先关系比较，避免 `Manager::open` 先在运行时源目录内落盘。
fn canonical_data_root_target(path: &Path) -> Result<PathBuf, String> {
    let absolute = taovm_restore::fsx::absolutize(path)
        .map_err(|error| format!("规范化 --data-root 失败：{}", error.diagnostic.message))?;
    let ancestor = taovm_restore::fsx::nearest_existing_ancestor(&absolute).map_err(|error| {
        format!(
            "查找 --data-root 已存在祖先失败：{}",
            error.diagnostic.message
        )
    })?;
    let canonical_ancestor =
        taovm_restore::fsx::canonicalize_existing(&ancestor, "data root ancestor").map_err(
            |error| format!("规范化 --data-root 祖先失败：{}", error.diagnostic.message),
        )?;
    let suffix = absolute
        .strip_prefix(&ancestor)
        .map_err(|_| "--data-root 的规范化前缀与词法路径不一致；拒绝继续".to_owned())?;
    Ok(canonical_ancestor.join(suffix))
}

/// 确保只读来源路径不与新数据根重叠，避免把运行时或 IPSW 写进验收目录。
fn ensure_sources_outside_root(args: &Args) -> Result<(), String> {
    let runtime = std::fs::symlink_metadata(&args.runtime)
        .map_err(|error| format!("无法读取 --runtime：{error}"))?;
    if taovm_stambha::fsutil::is_reparse_point(&runtime)
        || runtime.file_type().is_symlink()
        || !runtime.is_dir()
    {
        return Err("--runtime 必须是普通目录".to_owned());
    }
    let ipsw = std::fs::symlink_metadata(&args.ipsw)
        .map_err(|error| format!("无法读取 --ipsw：{error}"))?;
    if taovm_stambha::fsutil::is_reparse_point(&ipsw)
        || ipsw.file_type().is_symlink()
        || !ipsw.is_file()
    {
        return Err("--ipsw 必须是普通文件".to_owned());
    }
    let runtime_target = taovm_restore::fsx::canonicalize_existing(&args.runtime, "runtime source")
        .map_err(|error| format!("规范化 --runtime 失败：{}", error.diagnostic.message))?;
    let ipsw_target = taovm_restore::fsx::canonicalize_existing(&args.ipsw, "IPSW source")
        .map_err(|error| format!("规范化 --ipsw 失败：{}", error.diagnostic.message))?;
    let data_target = canonical_data_root_target(&args.data_root)?;
    if taovm_restore::fsx::is_within(&runtime_target, &data_target)
        || taovm_restore::fsx::is_within(&data_target, &runtime_target)
    {
        return Err(
            "--data-root 与只读 --runtime 目录不得相同、互相包含或经链接指向彼此；拒绝继续"
                .to_owned(),
        );
    }
    if data_target == ipsw_target
        || taovm_restore::fsx::is_within(&data_target, &ipsw_target)
        || taovm_restore::fsx::is_within(&ipsw_target, &data_target)
    {
        return Err("--data-root 与只读 --ipsw 不得重合或互相包含；拒绝继续".to_owned());
    }
    Ok(())
}

/// Bounded image-import progress printer; only phase names and whole percentages.
struct ImportProgress {
    last_phase: AtomicU8,
    last_percent: AtomicU8,
}

impl ImportProgress {
    /// Start with sentinel values so the first phase and 0% are shown once.
    fn new() -> Self {
        Self {
            last_phase: AtomicU8::new(u8::MAX),
            last_percent: AtomicU8::new(u8::MAX),
        }
    }
}

impl ImageImportObserver for ImportProgress {
    /// Print bounded progress without paths or image content.
    fn observe(&self, progress: ImageImportProgress) {
        let phase = match progress.phase {
            ImageImportPhase::Inspecting => 0,
            ImageImportPhase::Hashing => 1,
            ImageImportPhase::Committing => 2,
            ImageImportPhase::Verifying => 3,
            ImageImportPhase::Copying => 4,
            ImageImportPhase::CopyVerifying => 5,
            ImageImportPhase::CopyPublishing => 6,
        };
        if self.last_phase.swap(phase, Ordering::Relaxed) != phase {
            eprintln!("[import] {}", progress.phase.label());
        }
        if let Some(percent) = progress.percent() {
            let bucket = percent / 10 * 10;
            if self.last_percent.swap(bucket, Ordering::Relaxed) != bucket {
                eprintln!("[import] {} {bucket}%", progress.phase.label());
            }
        }
    }
}

/// 约束恢复准备进度只打印阶段与字节数量级，不输出路径/日志内容。
struct PrepareProgress;

impl RestorePrepareObserver for PrepareProgress {
    /// Print a short phase line when the Manager calls back; detail is omitted.
    fn observe(&self, phase: RestorePreparePhase, processed: u64, total: Option<u64>) {
        if total.is_some() && processed > 0 {
            eprintln!("[prepare] {} bytes={processed}", phase.label());
        } else {
            eprintln!("[prepare] {}", phase.label());
        }
    }
}

/// Observer shared with the supervisor: prints bounded progress and optionally
/// requests the existing cooperative cancel path when Setup Assistant appears.
struct AcceptanceObserver {
    cancel: CancelToken,
    stop_on_setup_assistant: bool,
    setup_assistant_seen: AtomicBool,
}

impl AcceptanceObserver {
    /// Build an observer bound to the same cancellation token used by Manager.
    fn new(cancel: CancelToken, stop_on_setup_assistant: bool) -> Self {
        Self {
            cancel,
            stop_on_setup_assistant,
            setup_assistant_seen: AtomicBool::new(false),
        }
    }
}

impl RestoreInstallObserver for AcceptanceObserver {
    /// Only emit the stable phase and concise human activity; never dump serial/
    /// qemu logs or invent a percentage when progress is unknown.
    fn observe(&self, progress: RestoreInstallProgress) {
        let activity = progress.activity_label();
        if let Some(percent) = progress.percent {
            eprintln!("[install] {} {percent}% {activity}", progress.phase.label());
        } else {
            eprintln!("[install] {} {activity}", progress.phase.label());
        }
        if self.stop_on_setup_assistant
            && progress.detail.starts_with("设置助理已出现")
            && !self.setup_assistant_seen.swap(true, Ordering::SeqCst)
        {
            eprintln!(
                "[install] Setup Assistant observed during {}; requesting controlled stop via existing cancel path",
                progress.phase.label()
            );
            self.cancel.cancel();
        }
    }
}

/// Print only the stable stage/gate subset of preflight, never checks' free text.
fn print_preflight(result: &taovm_application::restore::RestorePreflightResult) {
    println!(
        "preflight: overall={:?} prepare_allowed={} media_plan_ready={} launch_prerequisites_met={} actual_digest_verified={} source_trusted={} installed={}",
        result.overall,
        result.prepare_allowed,
        result.media_plan_ready,
        result.launch_prerequisites_met,
        result.actual_digest_verified,
        result.source_trusted,
        result.installed
    );
}

/// 打印只读恢复状态；该结构本来面向界面，不含完整日志或凭据。
fn print_status(status: &taovm_application::RestoreInstallStatus) -> Result<(), String> {
    let value = serde_json::json!({
        "machine_id": status.machine_id,
        "recovery_exists": status.recovery_exists,
        "mode": status.mode,
        "accelerator_policy": status.accelerator_policy,
        "stage": status.stage,
        "stage_label": status.stage_label,
        "next_action": status.next_action,
        "installation_label": status.installation_label,
        "media_ready": status.media_ready,
        "digest_verified": status.digest_verified,
        "preparation_state": status.preparation_state,
        "reconciliation": status.reconciliation,
        "may_launch": status.may_launch,
        "start_allowed": status.start_allowed(),
        "active": status.active,
        "pending_launch": status.pending_launch.is_some(),
        "notes": status.notes,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&value).map_err(|error| error.to_string())?
    );
    Ok(())
}

/// 重开后的安全门禁：只接受持久化策略与显式选择一致、阶段一致、无活动/待确认启动、
/// 已对账回收且可重新启动的状态；任何一项不成立都必须让验收失败。
fn validate_reopened_status(
    status: &taovm_application::RestoreInstallStatus,
    expected_stage: &str,
    expected_policy: RestoreAcceleratorPolicy,
) -> Result<(), String> {
    if status.accelerator_policy != expected_policy {
        return Err(format!(
            "重开后加速器策略与选择不一致：expected={} actual={}",
            expected_policy.as_str(),
            status.accelerator_policy.as_str()
        ));
    }
    if !status.recovery_exists
        || status.preparation_state != taovm_application::RestorePreparationState::Current
    {
        return Err("重开后恢复目录缺失或与当前机器投影不一致".to_owned());
    }
    if status.active {
        return Err("重开后仍报告活动安装会话；禁止按成功验收".to_owned());
    }
    let can_continue =
        status.start_allowed() || status.retry_allowed() || expected_stage == "ready";
    if status.pending_launch.is_some() || !status.may_launch || !can_continue {
        return Err(format!(
            "重开后存在未确认/未回收启动或不可启动：pending={} may_launch={} start_allowed={} reconciliation={:?}",
            status.pending_launch.is_some(),
            status.may_launch,
            status.start_allowed(),
            status.reconciliation
        ));
    }
    if !matches!(
        status.reconciliation,
        taovm_application::RestoreReconciliationKind::Idle
            | taovm_application::RestoreReconciliationKind::ProcessGone
    ) {
        return Err(format!(
            "重开后进程对账不是已回收状态：{:?}",
            status.reconciliation
        ));
    }
    if status.stage.as_deref() != Some(expected_stage)
        || (expected_stage == "ready" && status.retry.is_some())
    {
        return Err(format!(
            "重开后阶段不符合预期：expected={expected_stage} actual={:?} retry={}",
            status.stage,
            status.retry.is_some()
        ));
    }
    Ok(())
}

/// 运行完整隔离验收入口：显式策略必须持久化并重开核对；失败不清理或重放旧状态。
fn run(args: Args) -> Result<(), String> {
    ensure_fresh_data_root(&args.data_root)?;
    ensure_sources_outside_root(&args)?;
    let source_before =
        std::fs::metadata(&args.ipsw).map_err(|error| format!("无法读取 IPSW 元数据：{error}"))?;
    let manager = Manager::open(args.data_root.clone())
        .map_err(|error| format!("打开全新数据根失败：{error}"))?;
    let backend = manager.backend();
    let cancel = CancelToken::new();
    let consent = InstallConsent::new(args.apple_terms, args.network_signing, args.trusted_source);
    if !consent.all_confirmed() {
        return Err("三项安装/联网/来源授权未全部确认".to_owned());
    }

    // 1) 只读导入 IPSW 到全新目录的镜像库；强制 26B131 macOS ARM64 绑定。
    let imported = backend
        .import_image(
            ImageImportRequest {
                path: args.ipsw.to_string_lossy().into_owned(),
                expected_sha256: None,
                replace_changed: false,
                managed_copy: false,
            },
            &cancel,
            Arc::new(ImportProgress::new()) as Arc<dyn ImageImportObserver>,
        )
        .map_err(|error| format!("IPSW 导入/校验失败：{error}"))?;
    let binding = imported
        .record
        .binding
        .clone()
        .ok_or_else(|| "IPSW 未产生 macOS 安装绑定；拒绝继续".to_owned())?;
    if binding.family != GuestFamily::Macos
        || !binding.product_build.eq_ignore_ascii_case("26B131")
        || !binding
            .architectures
            .iter()
            .any(|arch| matches!(arch, ImageArch::Arm64))
    {
        return Err("IPSW 不是受支持的 macOS ARM64 26B131 绑定；拒绝继续".to_owned());
    }
    println!(
        "image_import: build={} family={} arch=arm64 digest_verified=true",
        binding.product_build, binding.display_name
    );

    // 2) 新建机器（仅配置）；P09 recovery 内的新空 system.raw 由标准流程创建。
    let machine = backend
        .create_machine(
            MachineSpec::new(
                MachineName::parse(&args.machine_name)
                    .map_err(|error| error.message().to_owned())?,
                GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
            )
            .with_image(binding)
            .with_memory_mib(16_384)
            .with_disk_gib(100),
        )
        .map_err(|error| format!("创建新机器失败：{error}"))?;
    println!(
        "machine_created: id={} revision={}",
        machine.id(),
        machine.revision()
    );

    // 3) 只读检查并导入批准的 preview.3 副本，绑定到新机器；来源确认沿用显式开关。
    let inspection = backend
        .inspect_runtime_source(args.runtime.to_string_lossy().as_ref())
        .map_err(|error| format!("运行时来源检查失败：{error}"))?;
    if !inspection.approved {
        return Err("运行时不是已核对的 preview.3；拒绝执行".to_owned());
    }
    let registration = backend
        .import_runtime(
            RuntimeImportRequest {
                source_dir: args.runtime.to_string_lossy().into_owned(),
                trusted_source_confirmed: args.trusted_source,
                user_firmware_path: None,
            },
            &cancel,
        )
        .map_err(|error| format!("导入/登记受信运行时失败：{error}"))?;
    let machine = backend
        .bind_machine_runtime(
            machine.id(),
            machine.revision(),
            registration.runtime_id,
            None,
            false,
        )
        .map_err(|error| format!("绑定运行时失败：{error}"))?;
    let runtime_status = backend
        .machine_runtime_status(machine.id())
        .map_err(|error| format!("读取运行环境状态失败：{error}"))?;
    if !runtime_status.ready {
        return Err(format!("运行环境未就绪：{:?}", runtime_status.blockers));
    }
    println!(
        "runtime_ready: registered={} qemu_hash_verified=true",
        registration.already_registered
    );

    // 4) 保留既有白盘 QMP 检查与只读恢复预检（包括临时空 WHPX 分区自检）。
    let diskless = backend
        .run_diskless_qmp_check(machine.id(), &cancel)
        .map_err(|error| format!("无盘 QMP 检查失败：{error}"))?;
    if !diskless.ok {
        return Err(format!("无盘 QMP 未完成：{}", diskless.summary));
    }
    println!("diskless_qmp: ok=true cleaned_up={}", diskless.cleaned_up);

    let preflight_request = RestorePreflightRequest {
        machine_id: machine.id(),
        mode: args.mode,
    };
    let preflight = backend
        .restore_preflight(preflight_request.clone(), &cancel)
        .map_err(|error| format!("恢复预检失败：{error}"))?;
    print_preflight(&preflight);
    if preflight.overall == taovm_application::restore::RestoreCheckStatus::Fail
        || !preflight.prepare_allowed
    {
        return Err("恢复预检未通过；未准备 recovery，也未启动虚拟机".to_owned());
    }

    // 5) 先持久化策略再启动：prepare 会流式重算 IPSW 摘要并写入全新 recovery。
    let prepared: RestorePrepareResult = backend
        .prepare_restore_with_accelerator(
            preflight_request,
            args.accelerator_policy,
            &cancel,
            Arc::new(PrepareProgress) as Arc<dyn RestorePrepareObserver>,
        )
        .map_err(|error| format!("准备恢复目录失败：{error}"))?;
    if !prepared.prepared {
        return Err("恢复目录未准备成功；拒绝启动".to_owned());
    }
    let status_before = backend
        .restore_install_status(machine.id())
        .map_err(|error| format!("读取恢复状态失败：{error}"))?;
    print_status(&status_before)?;
    if status_before.accelerator_policy != args.accelerator_policy {
        return Err(format!(
            "准备后的持久化加速器策略与选择不一致：expected={} actual={}；拒绝启动",
            args.accelerator_policy.as_str(),
            status_before.accelerator_policy.as_str()
        ));
    }
    println!(
        "prepared: stage={} next_action={} installation_label={} accelerator_policy={}",
        prepared.stage,
        prepared.next_action,
        prepared.installation_label,
        status_before.accelerator_policy.as_str()
    );
    if !status_before.start_allowed() {
        return Err("恢复状态不满足启动条件；避免绕过状态机".to_owned());
    }

    // 可选定时取消仅用于验证现有 CancelToken → 按句柄停止路径；不改变超时策略。
    let timed_stop_requested = Arc::new(AtomicBool::new(false));
    if let StopPlan::AfterSeconds(seconds) = args.stop {
        let timed_cancel = cancel.clone();
        let timed_flag = timed_stop_requested.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(seconds));
            timed_flag.store(true, Ordering::SeqCst);
            timed_cancel.cancel();
        });
    }
    let observer = Arc::new(AcceptanceObserver::new(
        cancel.clone(),
        matches!(args.stop, StopPlan::OnSetupAssistant),
    ));
    let request = RestoreInstallRequest::new(
        machine.id(),
        args.mode,
        InstallConsent::new(args.apple_terms, args.network_signing, args.trusted_source),
        None,
    );
    let result = match backend.run_restore_install(request, &cancel, observer.clone()) {
        Ok(result) => result,
        Err(error) => {
            let cancel_requested = cancel.is_cancelled();
            let state_note = match backend.restore_install_status(machine.id()) {
                Ok(status) => format!(
                    "stage={:?} reconciliation={:?} active={} pending_launch={} may_launch={}",
                    status.stage,
                    status.reconciliation,
                    status.active,
                    status.pending_launch.is_some(),
                    status.may_launch
                ),
                Err(status_error) => format!("状态回读失败：{status_error}"),
            };
            return Err(format!(
                "恢复/安装执行失败（cancel_requested={cancel_requested}）：{error}；{state_note}"
            ));
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&result).map_err(|error| error.to_string())?
    );
    let setup_seen = observer.setup_assistant_seen.load(Ordering::SeqCst);
    let timed_requested = timed_stop_requested.load(Ordering::SeqCst);
    let clean_result = result.fault.is_none() && !result.retry_required;
    let phases_clean =
        !result.phases.is_empty() && result.phases.iter().all(|phase| phase.cleaned_up);
    let last_user_cancelled = result
        .phases
        .last()
        .and_then(|phase| phase.stop_reason.as_deref())
        == Some("user_cancelled");
    let accepted_ready = result.reached_ready()
        && !result.cancelled
        && result.retry.is_none()
        && clean_result
        && phases_clean;
    let expected_setup_stop = matches!(args.stop, StopPlan::OnSetupAssistant)
        && setup_seen
        && result.cancelled
        && clean_result
        && phases_clean
        && last_user_cancelled
        && result.stage == "setup_assistant";
    let expected_timed_stop = matches!(args.stop, StopPlan::AfterSeconds(_))
        && timed_requested
        && result.cancelled
        && clean_result
        && phases_clean
        && last_user_cancelled;
    if !accepted_ready && !expected_setup_stop && !expected_timed_stop {
        return Err(format!(
            "验收未到达预期终态：stage={} retry_required={} retry_present={} cancelled={} fault={:?} phases_clean={} last_user_cancelled={} setup_seen={} timed_requested={}",
            result.stage,
            result.retry_required,
            result.retry.is_some(),
            result.cancelled,
            result.fault,
            phases_clean,
            last_user_cancelled,
            setup_seen,
            timed_requested
        ));
    }

    let source_after = std::fs::metadata(&args.ipsw)
        .map_err(|error| format!("无法重新读取 IPSW 元数据：{error}"))?;
    if source_before.len() != source_after.len()
        || source_before.modified().ok() != source_after.modified().ok()
    {
        return Err("IPSW 源文件在验收过程中发生变化；停止并检查".to_owned());
    }

    // 6) 关闭本进程的 Manager 后重新打开，验证与 GPUI 重开相同的只读状态回读；
    // 安装记录中的持久化策略必须仍与本次显式选择一致。
    backend
        .restore_install_status(machine.id())
        .map_err(|error| format!("重开前读取恢复状态失败：{error}"))?;
    drop(backend);
    drop(manager);
    let reopened = Manager::open(args.data_root.clone())
        .map_err(|error| format!("重开数据根读取状态失败：{error}"))?;
    let status = reopened
        .backend()
        .restore_install_status(machine.id())
        .map_err(|error| format!("重开后读取恢复状态失败：{error}"))?;
    println!("reopen_status:");
    print_status(&status)?;
    validate_reopened_status(&status, &result.stage, args.accelerator_policy)?;
    if status.retry != result.retry {
        return Err("重开后重试提议与受控停止时的结果不一致".to_owned());
    }
    println!(
        "acceptance: accelerator_policy={} setup_assistant_seen={} controlled_stop={} reached_ready={} source_unchanged=true",
        status.accelerator_policy.as_str(),
        setup_seen,
        expected_setup_stop || expected_timed_stop,
        accepted_ready
    );
    Ok(())
}

/// Entry point with a plain exit code for scripting.
fn main() -> ExitCode {
    match parse_args(std::env::args_os().skip(1)).and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("p09_tcg_acceptance: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Supply absolute placeholders without opening data or requiring real media.
    fn valid_args() -> Vec<OsString> {
        let path = std::env::current_dir().expect("current directory must be absolute");
        vec![
            "--data-root".into(),
            path.clone().into_os_string(),
            "--runtime".into(),
            path.clone().into_os_string(),
            "--ipsw".into(),
            path.into_os_string(),
            "--machine-name".into(),
            "parser-test".into(),
            "--restore-mode".into(),
            "development".into(),
            "--confirm-apple-terms".into(),
            "--confirm-network-signing".into(),
            "--confirm-trusted-source".into(),
            "--stop-on-setup-assistant".into(),
        ]
    }

    /// Both choices must parse explicitly; omission or both orders of conflict fail.
    #[test]
    fn accelerator_requires_exactly_one_choice() {
        for (flag, expected) in [
            ("--whpx", RestoreAcceleratorPolicy::Whpx),
            ("--tcg-compat", RestoreAcceleratorPolicy::TcgCompatibility),
        ] {
            let mut raw = valid_args();
            raw.push(flag.into());
            let args = parse_args(raw).unwrap_or_else(|error| panic!("{error}"));
            assert_eq!(args.accelerator_policy, expected);
            assert_eq!(args.mode, RestoreMode::Development);
        }
        for flags in [
            &[][..],
            &["--whpx", "--tcg-compat"][..],
            &["--tcg-compat", "--whpx"][..],
        ] {
            let mut raw = valid_args();
            raw.extend(flags.iter().map(|flag| OsString::from(*flag)));
            match parse_args(raw) {
                Err(error) => assert!(error.contains("--whpx") && error.contains("--tcg-compat")),
                Ok(_) => panic!("ambiguous accelerator selection was accepted"),
            }
        }
    }

    /// Neither accelerator may bypass any of the three explicit authorizations.
    #[test]
    fn both_accelerators_require_all_confirmations() {
        for accelerator in ["--whpx", "--tcg-compat"] {
            for missing in [
                "--confirm-apple-terms",
                "--confirm-network-signing",
                "--confirm-trusted-source",
            ] {
                let mut raw = valid_args();
                raw.retain(|arg| arg.as_os_str() != std::ffi::OsStr::new(missing));
                raw.push(accelerator.into());
                match parse_args(raw) {
                    Err(error) => assert!(error.contains(missing)),
                    Ok(_) => panic!("missing confirmation {missing} was accepted"),
                }
            }
        }
    }
}
