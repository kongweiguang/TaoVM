// @author kongweiguang
//!
//! 受控续接 P09 已恢复系统的首次启动或设置助理。
//!
//! 只接受现有隔离数据根及 Backend 当前提出的安装后重试；恢复完成证据、阶段、
//! 重试次数和准备修订必须一致。此入口不准备恢复、不制作介质、不请求恢复重试。
//! 安装后 FirmwareFatal 终态仅在进程已结算时支持显式同阶段重试。三项确认参数
//! 保留给既有验收命令。实际请求仅授权从原系统盘启动。
//! `Manager::open` 和 Backend 对账可能更新管理状态；应先关闭其他管理器，由用户
//! 显式确认后再运行。看到设置助理后按既有取消路径停止，保留现场供用户接管。
//!
//! ```text
//! cargo run -p taovm-manager --example p09_resume_acceptance -- `
//!   --data-root <既有隔离数据根绝对路径> --machine-id <机器UUID> `
//!   --retry-attempt <Backend当前提议的次数> `
//!   --confirm-apple-terms --confirm-network-signing --confirm-trusted-source `
//!   --stop-on-setup-assistant
//! ```

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use taovm_application::{
    CancelToken, InstallConsent, RestoreInstallObserver, RestoreInstallPhase,
    RestoreInstallProgress, RestoreInstallRequest, RestoreInstallStatus, RestorePostInstallTarget,
    RestoreRetryConfirmation,
};
use taovm_domain::MachineId;
use taovm_manager::Manager;
use taovm_restore::state::InstallRecord;

/// 每次续接须显式提供机器和本次提议中的尝试号。
struct Args {
    data_root: PathBuf,
    machine_id: MachineId,
    retry_attempt: u32,
}

/// 只接收任务指定的参数；重复、缺失和非规范值均在打开数据根之前拒绝。
fn parse_args(raw: impl IntoIterator<Item = OsString>) -> Result<Args, String> {
    let mut data_root = None;
    let mut machine_id = None;
    let mut retry_attempt = None;
    let mut apple_terms = false;
    let mut network_signing = false;
    let mut trusted_source = false;
    let mut stop_on_setup = false;
    let mut iter = raw.into_iter();
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| iter.next().ok_or_else(|| format!("{name} 缺少参数值"));
        match arg.to_str() {
            Some("--data-root") if data_root.is_none() => {
                data_root = Some(PathBuf::from(value("--data-root")?));
            }
            Some("--machine-id") if machine_id.is_none() => {
                let raw = value("--machine-id")?;
                let text = raw.to_str().ok_or("--machine-id 必须是规范 UUID")?;
                machine_id = Some(MachineId::parse(text).map_err(|error| error.to_string())?);
            }
            Some("--retry-attempt") if retry_attempt.is_none() => {
                let raw = value("--retry-attempt")?;
                let attempt = raw
                    .to_str()
                    .and_then(|text| text.parse::<u32>().ok())
                    .filter(|attempt| *attempt > 0)
                    .ok_or("--retry-attempt 必须是正整数")?;
                retry_attempt = Some(attempt);
            }
            Some("--confirm-apple-terms") if !apple_terms => apple_terms = true,
            Some("--confirm-network-signing") if !network_signing => network_signing = true,
            Some("--confirm-trusted-source") if !trusted_source => trusted_source = true,
            Some("--stop-on-setup-assistant") if !stop_on_setup => stop_on_setup = true,
            _ => return Err("存在未知或重复参数；拒绝继续".to_owned()),
        }
    }
    let data_root = data_root.ok_or("必须显式给出 --data-root")?;
    if !data_root.is_absolute() {
        return Err("--data-root 必须是既有数据根的绝对路径".to_owned());
    }
    let machine_id = machine_id.ok_or("必须显式给出 --machine-id")?;
    let retry_attempt = retry_attempt.ok_or("必须显式给出 --retry-attempt")?;
    let consent = InstallConsent::new(apple_terms, network_signing, trusted_source);
    if !consent.all_confirmed() || !stop_on_setup {
        return Err("必须显式确认三项授权并传入 --stop-on-setup-assistant".to_owned());
    }
    Ok(Args {
        data_root,
        machine_id,
        retry_attempt,
    })
}

/// 在 Manager 可能创建目录或打开数据库前，确认目标已是既有机器的普通恢复目录。
fn existing_machine_dir(args: &Args) -> Result<PathBuf, String> {
    let machines = args.data_root.join("machines");
    let machine = machines.join(args.machine_id.canonical());
    let recovery = machine.join("recovery");
    for directory in [&args.data_root, &machines, &machine, &recovery] {
        let metadata = std::fs::symlink_metadata(directory)
            .map_err(|error| format!("既有数据根或恢复目录不可读取：{error}"))?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || taovm_stambha::fsutil::is_reparse_point(&metadata)
        {
            return Err("数据根、机器及恢复目录必须是既有普通目录".to_owned());
        }
    }
    for file in [
        args.data_root.join("state.db"),
        taovm_restore::store::state_path(&machine),
    ] {
        let metadata = std::fs::symlink_metadata(file)
            .map_err(|error| format!("既有状态文件不可读取：{error}"))?;
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || taovm_stambha::fsutil::is_reparse_point(&metadata)
        {
            return Err("既有状态文件必须是普通文件".to_owned());
        }
    }
    Ok(machine)
}

/// 以 Backend 当前重试提议绑定阶段和修订；终态只接受有完整证据的安装后固件错误。
fn validate_resume(
    args: &Args,
    status: &RestoreInstallStatus,
    record: &InstallRecord,
) -> Result<(taovm_application::RestoreMode, RestoreRetryConfirmation), String> {
    let phase = match status.stage.as_deref() {
        Some("first_boot") => RestoreInstallPhase::FirstBoot,
        Some("setup_assistant") => RestoreInstallPhase::SetupAssistant,
        Some("failed") => match record.post_install_firmware_retry_phase() {
            Some(taovm_restore::command::LaunchPhase::FirstBoot) => RestoreInstallPhase::FirstBoot,
            Some(taovm_restore::command::LaunchPhase::SetupAssistant) => {
                RestoreInstallPhase::SetupAssistant
            }
            _ => return Err("终态不是可确认的安装后固件重试；拒绝续接".to_owned()),
        },
        _ => return Err(format!("不是已恢复的安装后阶段：{:?}", status.stage)),
    };
    if status.machine_id != args.machine_id
        || !status.media_ready
        || !status.digest_verified
        || !status.retry_allowed()
    {
        return Err("恢复状态、介质、摘要或进程对账不允许安全续接；请手动检查".to_owned());
    }
    let mode = status.mode.ok_or("恢复状态未记录模式；拒绝续接")?;
    let offer = status
        .retry
        .ok_or("当前没有安装后重试提议；请手动检查最新状态")?;
    if offer.phase != phase
        || offer.next_attempt != args.retry_attempt
        || status.preparation_revision != Some(offer.preparation_revision)
    {
        return Err(format!(
            "重试提议与输入或当前阶段不一致：phase={:?} next_attempt={}；请重新确认",
            offer.phase, offer.next_attempt
        ));
    }
    let completed = record.restore.as_ref().is_some_and(|restore| {
        restore.completion.complete_marker_seen
            && restore.completion.promoted
            && !restore.completion.wrong_mode_marker_seen
    });
    let post_attempt = record
        .post_install
        .as_ref()
        .and_then(|post| post.attempt.checked_add(1));
    if record.machine_id != args.machine_id.as_uuid()
        || record.revision != offer.preparation_revision
        || Some(record.stage.as_str()) != status.stage.as_deref()
        || !completed
        || post_attempt != Some(offer.next_attempt)
    {
        return Err("恢复完成证据或持久化阶段/修订/次数已变化；拒绝续接".to_owned());
    }
    Ok((mode, offer.confirmation(args.machine_id, mode)))
}

/// 进度只转发阶段与现有活动标签；发现设置助理后走产品已有的协作停止路径。
struct ResumeObserver {
    cancel: CancelToken,
    setup_seen: AtomicBool,
    unexpected_restore: AtomicBool,
}

impl RestoreInstallObserver for ResumeObserver {
    /// 不猜测百分比；意外进入恢复阶段时也请求停止并将结果标为失败。
    fn observe(&self, progress: RestoreInstallProgress) {
        let activity = progress.activity_label();
        if let Some(percent) = progress.percent {
            eprintln!("[install] {} {percent}% {activity}", progress.phase.label());
        } else {
            eprintln!("[install] {} {activity}", progress.phase.label());
        }
        if progress.phase == RestoreInstallPhase::Restore {
            self.unexpected_restore.store(true, Ordering::SeqCst);
            self.cancel.cancel();
        } else if progress.detail.starts_with("设置助理已出现")
            && !self.setup_seen.swap(true, Ordering::SeqCst)
        {
            eprintln!("[install] 设置助理已出现；请求受控停止，保留状态供用户接管");
            self.cancel.cancel();
        }
    }
}

/// 显示 Backend 的真实阶段、下一步和重试提议，避免将首帧当作安装完成。
fn print_status(status: &RestoreInstallStatus) -> Result<(), String> {
    let value = serde_json::json!({
        "machine_id": status.machine_id,
        "mode": status.mode,
        "accelerator_policy": status.accelerator_policy,
        "stage": status.stage,
        "stage_label": status.stage_label,
        "next_action": status.next_action,
        "media_ready": status.media_ready,
        "digest_verified": status.digest_verified,
        "preparation_state": status.preparation_state,
        "preparation_revision": status.preparation_revision,
        "reconciliation": status.reconciliation,
        "may_launch": status.may_launch,
        "active": status.active,
        "pending_launch": status.pending_launch.is_some(),
        "retry": status.retry,
        "progress": status.progress.as_ref().map(|progress| progress.activity_label()),
        "notes": status.notes,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&value).map_err(|error| error.to_string())?
    );
    Ok(())
}

/// 只续接已确认的安装后重试；Backend 持锁再次核对提议，随后允许正常阶段衔接。
fn run(args: Args) -> Result<(), String> {
    let machine_dir = existing_machine_dir(&args)?;
    let manager = Manager::open(args.data_root.clone())
        .map_err(|error| format!("打开既有数据根失败：{error}"))?;
    let backend = manager.backend();
    let status = backend
        .restore_install_status(args.machine_id)
        .map_err(|error| format!("读取恢复状态失败：{error}"))?;
    print_status(&status)?;
    let record = taovm_restore::store::read_prepared_state(&machine_dir)
        .map_err(|error| format!("读取恢复完成证据失败：{error}"))?
        .ok_or("恢复记录不存在；拒绝续接")?
        .record;
    let (mode, confirmation) = validate_resume(&args, &status, &record)?;
    let cancel = CancelToken::new();
    let observer = Arc::new(ResumeObserver {
        cancel: cancel.clone(),
        setup_seen: AtomicBool::new(false),
        unexpected_restore: AtomicBool::new(false),
    });
    let request = RestoreInstallRequest::continue_post_install(
        args.machine_id,
        mode,
        RestorePostInstallTarget {
            phase: confirmation.phase,
            preparation_revision: confirmation.preparation_revision,
        },
        Some(confirmation),
    );
    let result = match backend.run_restore_install(request, &cancel, observer.clone()) {
        Ok(result) => result,
        Err(error) => {
            match backend.restore_install_status(args.machine_id) {
                Ok(status) => {
                    if let Err(status_error) = print_status(&status) {
                        eprintln!("状态显示失败：{status_error}");
                    }
                }
                Err(status_error) => eprintln!("状态回读失败：{status_error}"),
            }
            return Err(format!("安装后续接失败；请保留现场：{error}"));
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&result).map_err(|error| error.to_string())?
    );
    let after = backend
        .restore_install_status(args.machine_id)
        .map_err(|error| format!("续接结束后读取状态失败：{error}"))?;
    print_status(&after)?;
    let first_matches = result.phases.first().is_some_and(|phase| {
        phase.phase == confirmation.phase && phase.attempt == args.retry_attempt
    });
    let phases_clean = !result.phases.is_empty()
        && result.phases.iter().all(|phase| {
            phase.cleaned_up
                && matches!(
                    phase.phase,
                    RestoreInstallPhase::FirstBoot | RestoreInstallPhase::SetupAssistant
                )
        });
    let stopped = result
        .phases
        .last()
        .and_then(|phase| phase.stop_reason.as_deref())
        == Some("user_cancelled");
    if observer.unexpected_restore.load(Ordering::SeqCst)
        || !observer.setup_seen.load(Ordering::SeqCst)
        || !first_matches
        || !phases_clean
        || !stopped
        || result.media_built
        || !result.cancelled
        || result.retry_required
        || result.fault.is_some()
        || result.stage != "setup_assistant"
        || after.stage.as_deref() != Some("setup_assistant")
        || after.mode != Some(mode)
        || after.accelerator_policy != status.accelerator_policy
        || !after.post_install_interrupted
        || !(after.start_allowed() || after.retry_allowed())
        || result.retry != after.retry
        || after.pending_launch.is_some()
        || !after.reconciliation.may_launch()
    {
        return Err("未确认设置助理已受控停止并可接管；请依据上述真实状态手动检查".to_owned());
    }
    println!("acceptance: setup_assistant_seen=true controlled_stop=true；后续由用户手动接管");
    Ok(())
}

/// 使用非零退出码区分真实续接失败与到达设置助理后的受控停止。
fn main() -> ExitCode {
    match parse_args(std::env::args_os().skip(1)).and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("p09_resume_acceptance: {message}");
            ExitCode::FAILURE
        }
    }
}
