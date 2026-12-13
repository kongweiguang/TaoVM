// @author kongweiguang
//!
//! 完整恢复状态机测试。媒体与后端都是本目录合成的小输入；没有真实 QEMU、没有
//! 真实 IPSW、没有网络。测试覆盖自动续接、中断重试、拒绝粘滞、错误模式、超时和
//! 启动 ACK 幂等。

mod common;

use common::*;
use taovm_restore::command::LaunchPhase;
use taovm_restore::error::ErrorCode;
use taovm_restore::state::{CancelPolicy, ExitDecision, NextAction, ProcessState, Stage};
use taovm_restore::store::read_record;
use taovm_restore::time::Timestamp;

/// 判断命令 argv 是否包含精确 flag。
fn has_arg(command: &taovm_restore::command::ProcessCommand, flag: &str) -> bool {
    command.args.iter().any(|arg| arg == flag)
}

/// 取 flag 后紧跟的 argv 值，验证路径是独立参数。
fn arg_value<'a>(
    command: &'a taovm_restore::command::ProcessCommand,
    flag: &str,
) -> Option<&'a str> {
    command
        .args
        .windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].as_str())
}

/// 验证从待启动到就绪的完整链路，以及恢复无窗口、首次启动启用宿主 GPU 的约束。
#[test]
fn full_restore_first_boot_setup_assistant_flow() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    assert!(matches!(
        orchestrator.next_action().expect("action"),
        NextAction::BuildMedia { .. }
    ));
    install_synthetic_media(&mut orchestrator);
    assert_eq!(
        orchestrator.record().stage.cancel_policy(),
        CancelPolicy::Allowed
    );

    let now = base_time();
    let restore = orchestrator
        .begin_launch(LaunchPhase::Restore, now.clone())
        .expect("restore launch");
    assert_eq!(restore.attempt, 1);
    assert_eq!(
        orchestrator.record().stage.cancel_policy(),
        CancelPolicy::RecordOnly
    );
    assert!(restore.qemu.no_reboot);
    assert!(!restore.qemu.hosted_gpu);
    assert!(has_arg(&restore.boot_plan_command, "--usb-image"));
    assert!(!has_arg(&restore.boot_plan_command, "--boot-volume"));
    assert!(
        arg_value(&restore.boot_plan_command, "--usb-image")
            .is_some_and(|value| value.ends_with("installer.raw"))
    );
    // 未 ACK 前再次请求必须被拒绝，避免重复 spawn。
    assert!(
        orchestrator
            .begin_launch(LaunchPhase::Restore, later(1))
            .is_err()
    );
    assert!(matches!(
        orchestrator.next_action().expect("action"),
        NextAction::ReconcileLaunch { .. }
    ));
    orchestrator
        .acknowledge_launch(ack_for(&restore, 1001))
        .expect("ack restore");
    assert!(matches!(
        orchestrator.next_action().expect("action"),
        NextAction::Wait { .. }
    ));

    append_serial(
        &orchestrator,
        "INSTALL STAGE step=restore_system_image elapsed=42 s image=installer.raw 100/400 MiB (25%)\nrestore-step-user-progress = 24\nDEVELOPMENT INSTALL protocol complete; TSS enabled, FDR offline/unprovisioned; installed boot remains unqualified\n",
    );
    let progress = orchestrator.poll_serial(later(100)).expect("poll");
    assert!(progress.complete_marker_seen);
    assert_eq!(progress.percent, 100);
    let serial_size = orchestrator.serial_size().expect("serial size");
    let decision = orchestrator
        .on_process_exit(Some(0), &progress, serial_size, later(200))
        .expect("restore exit");
    assert_eq!(decision, ExitDecision::LaunchFirstBoot);
    assert_eq!(orchestrator.record().stage, Stage::FirstBoot);
    assert!(
        orchestrator
            .record()
            .restore
            .as_ref()
            .expect("restore")
            .completion
            .promoted
    );

    let first_boot = orchestrator
        .begin_launch(LaunchPhase::FirstBoot, later(300))
        .expect("first boot launch");
    assert_eq!(first_boot.attempt, 1);
    assert!(first_boot.qemu.hosted_gpu);
    assert!(has_arg(&first_boot.boot_plan_command, "--boot-volume"));
    assert!(!has_arg(&first_boot.boot_plan_command, "--usb-image"));
    orchestrator
        .acknowledge_launch(ack_for(&first_boot, 1002))
        .expect("ack first boot");
    append_serial(
        &orchestrator,
        "BOOT macOS, single-user to repair the Metal plugin\nBUNDLE REPAIR directories created; restarting\nSTELA RESTART code=0x15\n",
    );
    let progress = orchestrator.poll_serial(later(400)).expect("poll first");
    let serial_size = orchestrator.serial_size().expect("serial size");
    let decision = orchestrator
        .on_process_exit(Some(0), &progress, serial_size, later(500))
        .expect("first exit");
    assert_eq!(decision, ExitDecision::LaunchSetupAssistant);
    assert_eq!(orchestrator.record().stage, Stage::SetupAssistant);

    let setup = orchestrator
        .begin_launch(LaunchPhase::SetupAssistant, later(600))
        .expect("setup launch");
    assert_eq!(setup.attempt, 1);
    orchestrator
        .acknowledge_launch(ack_for(&setup, 1003))
        .expect("ack setup");
    append_serial(
        &orchestrator,
        "ReimsGraphics: present 1 shown, status 0\nRGFX: newUserClient from Finder[\n",
    );
    let progress = orchestrator.poll_serial(later(700)).expect("poll setup");
    assert!(progress.desktop_or_login_ready);
    assert_eq!(orchestrator.record().stage, Stage::Ready);
    assert_eq!(
        orchestrator.record().stage.cancel_policy(),
        CancelPolicy::NotRunning
    );
    assert!(matches!(
        orchestrator.next_action().expect("done"),
        NextAction::Done {
            stage: Stage::Ready
        }
    ));
}

/// 验证恢复中断后复用介质与系统盘重试，且第三次之后不再允许无界循环。
#[test]
fn interrupted_restore_retries_without_rebuilding_media() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let receipt_before = orchestrator
        .record()
        .media
        .as_ref()
        .expect("media")
        .receipt_sha256
        .clone();

    let first = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch 1");
    orchestrator
        .acknowledge_launch(ack_for(&first, 2001))
        .expect("ack 1");
    append_serial(
        &orchestrator,
        "INSTALL STAGE step=restore_system_image elapsed=5 s image=installer.raw 10/400 MiB (2%)\n",
    );
    let progress = orchestrator.poll_serial(later(10)).expect("poll 1");
    let size = orchestrator.serial_size().expect("size");
    let decision = orchestrator
        .on_process_exit(Some(1), &progress, size, later(20))
        .expect("exit 1");
    assert_eq!(
        decision,
        ExitDecision::RetryAvailable {
            phase: LaunchPhase::Restore
        }
    );
    assert_eq!(orchestrator.record().stage, Stage::Restoring);
    let error = orchestrator.record().last_error.as_ref().expect("error");
    assert_eq!(error.code, ErrorCode::RestoreIncomplete);
    assert!(error.retryable);
    assert!(matches!(
        orchestrator.next_action().expect("retry"),
        NextAction::RetryRestore
    ));

    let second = orchestrator
        .begin_launch(LaunchPhase::Restore, later(30))
        .expect("launch 2");
    assert_eq!(second.attempt, 2);
    assert!(has_arg(&second.boot_plan_command, "--usb-image"));
    assert_eq!(
        orchestrator
            .record()
            .media
            .as_ref()
            .expect("media")
            .receipt_sha256,
        receipt_before,
        "retry must not rebuild media"
    );
    orchestrator
        .acknowledge_launch(ack_for(&second, 2002))
        .expect("ack 2");
    append_serial(&orchestrator, "INSTALL STAGE step=restore_system_image\n");
    let progress = orchestrator.poll_serial(later(40)).expect("poll 2");
    let size = orchestrator.serial_size().expect("size");
    orchestrator
        .on_process_exit(Some(1), &progress, size, later(50))
        .expect("exit 2");
    let third = orchestrator
        .begin_launch(LaunchPhase::Restore, later(60))
        .expect("launch 3");
    assert_eq!(third.attempt, 3);
    orchestrator
        .acknowledge_launch(ack_for(&third, 2003))
        .expect("ack 3");
    append_serial(&orchestrator, "INSTALL STAGE step=restore_system_image\n");
    let progress = orchestrator.poll_serial(later(70)).expect("poll 3");
    let size = orchestrator.serial_size().expect("size");
    orchestrator
        .on_process_exit(Some(1), &progress, size, later(80))
        .expect("exit 3");
    let error = orchestrator
        .begin_launch(LaunchPhase::Restore, later(90))
        .expect_err("attempt limit");
    assert_eq!(error.code(), ErrorCode::RetryNotAllowed);
}

/// 验证标准恢复拒绝后状态粘滞，不能自动重跑或包装成成功。
#[test]
fn install_refused_is_sticky() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    orchestrator
        .acknowledge_launch(ack_for(&spec, 3001))
        .expect("ack");
    append_serial(
        &orchestrator,
        "INSTALL REFUSED: incompatible restore bundle\n\"AMRError\": 53\n",
    );
    let progress = orchestrator.poll_serial(later(10)).expect("poll");
    let size = orchestrator.serial_size().expect("size");
    let decision = orchestrator
        .on_process_exit(Some(1), &progress, size, later(20))
        .expect("exit");
    assert_eq!(decision, ExitDecision::Failed);
    assert_eq!(orchestrator.record().stage, Stage::Failed);
    let error = orchestrator.record().last_error.as_ref().expect("error");
    assert_eq!(error.code, ErrorCode::RestoreRefused);
    assert!(!error.retryable);
    assert!(matches!(
        orchestrator.next_action().expect("action"),
        NextAction::NeedsUserDecision { .. }
    ));
    let retry = orchestrator
        .begin_launch(LaunchPhase::Restore, later(30))
        .expect_err("refused must not relaunch");
    assert_eq!(retry.code(), ErrorCode::StageTransitionInvalid);
}

/// 验证完整 transfer 证据归为可重试，且仍需用户再次发起。
#[test]
fn transfer_incomplete_is_retryable() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    orchestrator
        .acknowledge_launch(ack_for(&spec, 4001))
        .expect("ack");
    append_serial(
        &orchestrator,
        "Transfer: incomplete - received 0 bytes\nfailed to install splat\n\"AMRError\": 100\nSTELA FATAL the development install failed: device final status is failure\n",
    );
    let progress = orchestrator.poll_serial(later(10)).expect("poll");
    let failure = progress.failure.as_ref().expect("failure");
    assert_eq!(
        failure.kind,
        taovm_restore::serial::SerialFailureKind::TransferIncomplete
    );
    assert!(failure.retryable);
    let size = orchestrator.serial_size().expect("size");
    let decision = orchestrator
        .on_process_exit(Some(1), &progress, size, later(20))
        .expect("exit");
    assert_eq!(
        decision,
        ExitDecision::RetryAvailable {
            phase: LaunchPhase::Restore
        }
    );
    let retry = orchestrator
        .begin_launch(LaunchPhase::Restore, later(30))
        .expect("retry allowed");
    assert_eq!(retry.attempt, 2);
}

/// 验证错误模式的完成标记只会阻断，不会被当成成功提升。
#[test]
fn wrong_mode_completion_marker_blocks() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    orchestrator
        .acknowledge_launch(ack_for(&spec, 5001))
        .expect("ack");
    append_serial(
        &orchestrator,
        "INSTALL protocol complete; restart into recoveryOS (Stela)\n",
    );
    let progress = orchestrator.poll_serial(later(10)).expect("poll");
    assert!(progress.wrong_mode_marker_seen);
    assert_eq!(orchestrator.record().stage, Stage::Blocked);
    let size = orchestrator.serial_size().expect("size");
    let decision = orchestrator
        .on_process_exit(Some(0), &progress, size, later(20))
        .expect("exit");
    assert!(matches!(decision, ExitDecision::NeedsUser { .. }));
    assert!(matches!(
        orchestrator.next_action().expect("action"),
        NextAction::NeedsUserDecision { .. }
    ));
}

/// 验证恢复总超时会生成可诊断错误并要求 P08 停止进程。
#[test]
fn restore_timeout_requests_stop() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    orchestrator
        .acknowledge_launch(ack_for(&spec, 6001))
        .expect("ack");
    let diagnostic = orchestrator
        .evaluate_timers(later(4 * 60 * 60 * 1000 + 1))
        .expect("timeout");
    assert_eq!(diagnostic.code, ErrorCode::ProcessTimeout);
    assert!(diagnostic.retryable);
    assert!(matches!(
        orchestrator.next_action().expect("stop"),
        NextAction::Stop { .. }
    ));
}

/// 验证启动 ACK 缺失超过 5 分钟后不会被无限 Reconcile，而是请求停止。
#[test]
fn unacknowledged_launch_times_out() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let _spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    assert!(matches!(
        orchestrator.next_action().expect("reconcile"),
        NextAction::ReconcileLaunch { .. }
    ));
    let diagnostic = orchestrator
        .evaluate_timers(later(5 * 60 * 1000 + 1))
        .expect("ack timeout");
    assert_eq!(diagnostic.code, ErrorCode::LaunchNotReconciled);
    assert!(matches!(
        orchestrator.next_action().expect("stop"),
        NextAction::Stop { .. }
    ));
}

/// 验证 ACK 缺失超时后，P08 停止进程并调用 on_process_exit 会把进程标记为 Exited。
#[test]
fn unacknowledged_launch_exit_marks_failed_and_exited() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let _spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    let diagnostic = orchestrator
        .evaluate_timers(later(5 * 60 * 1000 + 1))
        .expect("ack timeout");
    assert_eq!(diagnostic.code, ErrorCode::LaunchNotReconciled);
    let progress = orchestrator
        .poll_serial(later(5 * 60 * 1000 + 2))
        .expect("progress");
    let size = orchestrator.serial_size().expect("size");
    let decision = orchestrator
        .on_process_exit(None, &progress, size, later(5 * 60 * 1000 + 3))
        .expect("exit");
    assert_eq!(decision, ExitDecision::Failed);
    assert_eq!(orchestrator.record().stage, Stage::Failed);
    assert!(
        !orchestrator
            .record()
            .restore
            .as_ref()
            .expect("restore")
            .process
            .is_active()
    );
}

/// 验证 ACK 重复提交幂等，不同 permit 被拒绝；状态重开后仍能看到 Running。
#[test]
fn launch_ack_is_idempotent_and_persisted() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    let ack = ack_for(&spec, 7001);
    orchestrator
        .acknowledge_launch(ack.clone())
        .expect("ack once");
    orchestrator
        .acknowledge_launch(ack)
        .expect("ack idempotent");
    let mut foreign = ack_for(&spec, 7001);
    foreign.permit_id = uuid::Uuid::new_v4();
    assert!(orchestrator.acknowledge_launch(foreign).is_err());
    let mut bad_hash = ack_for(&spec, 7001);
    bad_hash.qemu_args_sha256 = "not-a-sha256".to_string();
    assert!(orchestrator.acknowledge_launch(bad_hash).is_err());
    let machine_dir = orchestrator.machine_dir();
    drop(orchestrator);
    let record = read_record(&machine_dir).expect("read after drop");
    assert_eq!(record.stage, Stage::Restoring);
    assert!(record.restore.expect("restore").process.is_running());
    let reopened = taovm_restore::Orchestrator::open(&machine_dir).expect("reopen");
    assert!(matches!(
        reopened.next_action().expect("wait"),
        NextAction::Wait { .. }
    ));
}

/// A same-size replacement of installer.raw must be rejected before launch;
/// size-only receipts were not sufficient evidence.
#[test]
fn changed_size_same_media_blocks_launch() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let install = orchestrator.layout().install_dir();
    let installer = install.join("installer.raw");
    let original = std::fs::read(&installer).expect("read installer");
    let mut replacement = original.clone();
    let last = replacement.len() - 1;
    replacement[last] ^= 0xff;
    assert_eq!(replacement.len(), original.len());
    std::fs::write(&installer, replacement).expect("replace same-size file");

    let error = orchestrator
        .begin_launch(LaunchPhase::Restore, Timestamp::now())
        .expect_err("same-size replacement must not launch");
    assert_eq!(error.code(), ErrorCode::MediaReceiptMismatch);
}

/// FirstBoot/Setup no longer need installer.raw; deleting it must not block the
/// writable-disk stage, while Restore still requires it.
#[test]
fn first_boot_does_not_require_installer_raw() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let receipt = orchestrator.record().media.clone().expect("media receipt");
    std::fs::remove_file(orchestrator.layout().install_dir().join("installer.raw"))
        .expect("remove installer");

    receipt
        .verify_for_phase(LaunchPhase::FirstBoot)
        .expect("first boot does not use installer.raw");
    assert_eq!(
        receipt
            .verify_for_phase(LaunchPhase::Restore)
            .expect_err("restore still needs installer.raw")
            .code(),
        ErrorCode::MediaFileMissing
    );
}

/// The writable system disk is expected to change during install. FirstBoot
/// checks its identity, not the old media hash; Restore still checks content.
#[test]
fn first_boot_does_not_compare_writable_disk_content_to_media_hash() {
    use std::io::{Seek, SeekFrom, Write};

    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let receipt = orchestrator.record().media.clone().expect("media receipt");
    let system = orchestrator.layout().install_dir().join("system.raw");
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&system)
        .expect("open system disk");
    file.seek(SeekFrom::End(-1)).expect("seek");
    file.write_all(&[0xff]).expect("write in place");
    file.sync_all().expect("flush");

    receipt
        .verify_for_phase(LaunchPhase::FirstBoot)
        .expect("writable disk content is expected to change");
    assert_eq!(
        receipt
            .verify_for_phase(LaunchPhase::Restore)
            .expect_err("media source hash still applies before install")
            .code(),
        ErrorCode::MediaReceiptMismatch
    );
}

/// Media verification accepts a shared cancellation token and stops before
/// reading a 20–40 GB file when the user already cancelled.
#[test]
fn media_verification_is_cancellable() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let receipt = orchestrator.record().media.clone().expect("media receipt");
    let cancel = taovm_images::CancelToken::new();
    cancel.cancel();
    let mut progress = taovm_images::NoopProgress;
    let error = receipt
        .verify_for_phase_with(LaunchPhase::Restore, &cancel, &mut progress)
        .expect_err("cancelled verification");
    assert_eq!(error.code(), ErrorCode::Cancelled);
}

/// Explicit retirement removes only installer.raw after promotion; system and
/// boot volume remain, and Restore correctly refuses the retired set.
#[test]
fn explicit_installer_retirement_keeps_system_and_boot() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let mut record = orchestrator.record().clone();
    record.stage = Stage::FirstBoot;
    record
        .retire_installer_media(Timestamp::now())
        .expect("explicit retirement");
    let install = orchestrator.layout().install_dir();
    assert!(!install.join("installer.raw").exists());
    assert!(install.join("system.raw").is_file());
    assert!(install.join("installed-boot/EFI/stela/stela.cfg").is_file());
    let media = record.media.as_ref().expect("media");
    assert!(media.installer_retired);
    media
        .verify_for_phase(LaunchPhase::FirstBoot)
        .expect("first boot does not need installer");
    assert_eq!(
        media
            .verify_for_phase(LaunchPhase::Restore)
            .expect_err("restore needs installer")
            .code(),
        ErrorCode::MediaFileMissing
    );
}

/// The orchestrator refuses implicit retirement before promotion.
#[test]
fn orchestrator_refuses_installer_retirement_before_promotion() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let error = orchestrator
        .retire_installer_media(Timestamp::now())
        .expect_err("media-ready must keep installer");
    assert_eq!(error.code(), ErrorCode::StageTransitionInvalid);
    assert!(
        orchestrator
            .layout()
            .install_dir()
            .join("installer.raw")
            .is_file()
    );
}

/// A first restore attempt that may have written system.raw must be retryable:
/// only installer.raw is content-hashed, while the writable disk is identity-checked.
#[test]
fn restore_retry_after_write_does_not_rehash_system_media() {
    use std::io::{Seek, SeekFrom, Write};

    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let _first = orchestrator
        .begin_launch(LaunchPhase::Restore, Timestamp::now())
        .expect("first restore launch");
    let mut record = orchestrator.record().clone();
    let system = orchestrator.layout().install_dir().join("system.raw");
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&system)
        .expect("open system disk");
    file.seek(SeekFrom::End(-1)).expect("seek");
    file.write_all(&[0x5a]).expect("write in place");
    file.sync_all().expect("flush");
    drop(file);

    let restore = record.restore.as_mut().expect("restore attempt");
    restore.process = ProcessState::NotStarted;
    assert!(record.system_disk_exposed, "launch exposure is persisted");
    record
        .begin_launch(
            LaunchPhase::Restore,
            Timestamp::now(),
            0,
            orchestrator.layout(),
        )
        .expect("retry must not compare old system media hash");
}

/// After a possible write, replacing system.raw with another same-size disk must
/// be rejected by the bound disk identity, not by length. The replacement keeps
/// the same size and, where the filesystem allows, the same timestamps.
#[test]
fn restore_retry_rejects_replaced_system_disk_identity() {
    use std::fs::FileTimes;

    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let _first = orchestrator
        .begin_launch(LaunchPhase::Restore, Timestamp::now())
        .expect("first restore launch");
    let mut record = orchestrator.record().clone();
    let system = orchestrator.layout().install_dir().join("system.raw");
    let before = std::fs::metadata(&system).expect("stat");
    let bytes = before.len();
    let times = FileTimes::new()
        .set_accessed(before.accessed().expect("access time"))
        .set_modified(before.modified().expect("modify time"));
    std::fs::remove_file(&system).expect("remove system disk");
    std::fs::write(&system, vec![0x11; bytes as usize]).expect("replacement same-size disk");
    std::fs::OpenOptions::new()
        .write(true)
        .open(&system)
        .expect("open replacement")
        .set_times(times)
        .expect("copy timestamps");
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let after = std::fs::metadata(&system).expect("stat replacement");
        assert_eq!(
            after.creation_time(),
            before.creation_time(),
            "the replacement must share the creation timestamp to exercise identity"
        );
        assert_eq!(after.last_write_time(), before.last_write_time());
        assert_eq!(after.file_attributes(), before.file_attributes());
    }
    let restore = record.restore.as_mut().expect("restore attempt");
    restore.process = ProcessState::NotStarted;
    assert!(record.system_disk_exposed, "launch exposure is persisted");

    let error = record
        .begin_launch(
            LaunchPhase::Restore,
            Timestamp::now(),
            0,
            orchestrator.layout(),
        )
        .expect_err("same-size, same-time replacement must be rejected");
    assert_eq!(error.code(), ErrorCode::MediaReceiptMismatch);
}

/// A missing hard-link identity is not "nothing to check"; takeover is refused.
#[test]
fn missing_disk_identity_link_rejects_takeover() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let receipt = orchestrator.record().media.clone().expect("media receipt");
    let link = receipt
        .system_disk_link
        .clone()
        .expect("hard-link identity");
    std::fs::remove_file(&link).expect("remove identity link");

    let error = receipt
        .verify_for_phase(LaunchPhase::FirstBoot)
        .expect_err("missing identity link must reject takeover");
    assert_eq!(error.code(), ErrorCode::MediaFileMissing);
}

/// A launch fact is persisted before any serial log exists; a restart retains it,
/// and a later failed launch cannot erase it.
#[test]
fn disk_exposure_persists_without_serial_and_survives_restart() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let _spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("first launch");
    assert!(
        !orchestrator
            .record()
            .restore
            .as_ref()
            .expect("restore")
            .wrote_any,
        "no serial growth yet"
    );
    assert!(orchestrator.record().system_disk_exposed);
    let machine_dir = orchestrator.machine_dir();
    drop(orchestrator);

    let persisted = read_record(&machine_dir).expect("persisted state");
    assert!(persisted.system_disk_exposed);
    assert!(!persisted.restore.expect("restore attempt").wrote_any);

    let mut reopened = taovm_restore::Orchestrator::open(&machine_dir).expect("reopen");
    let error = reopened
        .begin_launch(LaunchPhase::Restore, later(1))
        .expect_err("unreconciled launch must fail");
    assert_eq!(error.code(), ErrorCode::LaunchAlreadyPending);
    assert!(
        reopened.record().system_disk_exposed,
        "a later launch failure must not clear the persisted exposure"
    );
}

/// A receipt without a bound hard-link identity is invalid; no size/time fallback.
#[test]
fn receipt_without_disk_identity_is_rejected() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let mut receipt = orchestrator.record().media.clone().expect("media receipt");
    receipt.system_disk_link = None;
    let error = receipt
        .verify_for_phase(LaunchPhase::FirstBoot)
        .expect_err("missing identity must not degrade to size/time");
    assert_eq!(error.code(), ErrorCode::MediaFileMissing);
}

/// Before any restore attempt, the original system media content is authoritative.
#[test]
fn restore_before_any_launch_rejects_tampered_system_media() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let system = orchestrator.layout().install_dir().join("system.raw");
    let original = std::fs::read(&system).expect("read system");
    let mut changed = original.clone();
    changed[0] ^= 0xff;
    std::fs::write(&system, changed).expect("tamper system media");

    let error = orchestrator
        .begin_launch(LaunchPhase::Restore, Timestamp::now())
        .expect_err("tampered original media must be rejected");
    assert_eq!(error.code(), ErrorCode::MediaReceiptMismatch);
}

/// A truncated writable disk is a different identity and must not be launched.
#[test]
fn first_boot_rejects_truncated_system_disk() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let receipt = orchestrator.record().media.clone().expect("media receipt");
    let system = orchestrator.layout().install_dir().join("system.raw");
    std::fs::write(&system, b"x").expect("truncate");

    assert_eq!(
        receipt
            .verify_for_phase(LaunchPhase::FirstBoot)
            .expect_err("truncated disk")
            .code(),
        ErrorCode::MediaReceiptMismatch
    );
}
