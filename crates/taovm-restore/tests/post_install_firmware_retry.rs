// @author kongweiguang
//!
//! 合成恢复数据验证固件失败重试；不运行 QEMU、不访问真实安装介质。

mod common;

use common::*;
use taovm_restore::command::LaunchPhase;
use taovm_restore::error::ErrorCode;
use taovm_restore::orchestrator::Orchestrator;
use taovm_restore::state::{MAX_STAGE_ATTEMPTS, NextAction, ProcessState, Stage};

/// 构造已完成恢复、首次启动成功衔接且设置助理固件失败的合成记录。
fn failed_setup() -> (TestDir, Orchestrator) {
    let dir = TestDir::new();
    let (mut machine, _, _) = prepared(dir.path());
    install_synthetic_media(&mut machine);
    let restore = machine
        .begin_launch(LaunchPhase::Restore, base_time())
        .unwrap();
    machine.acknowledge_launch(ack_for(&restore, 3001)).unwrap();
    append_serial(
        &machine,
        "DEVELOPMENT INSTALL protocol complete; TSS enabled, FDR offline/unprovisioned; installed boot remains unqualified\n",
    );
    let progress = machine.poll_serial(later(10)).unwrap();
    let size = machine.serial_size().unwrap();
    machine
        .on_process_exit(Some(43), &progress, size, later(20))
        .unwrap();
    let first = machine
        .begin_launch(LaunchPhase::FirstBoot, later(30))
        .unwrap();
    machine.acknowledge_launch(ack_for(&first, 3002)).unwrap();
    append_serial(
        &machine,
        "BUNDLE REPAIR directories created; restarting\nSTELA RESTART code=0x15\n",
    );
    let progress = machine.poll_serial(later(40)).unwrap();
    let size = machine.serial_size().unwrap();
    machine
        .on_process_exit(Some(0), &progress, size, later(50))
        .unwrap();
    let setup = machine
        .begin_launch(LaunchPhase::SetupAssistant, later(60))
        .unwrap();
    machine.acknowledge_launch(ack_for(&setup, 3003)).unwrap();
    append_serial(
        &machine,
        "STELA FATAL macOS cannot run without a GPU: this stela.efi was built without GPU drivers (the nvk feature)\n",
    );
    let progress = machine.poll_serial(later(70)).unwrap();
    assert_eq!(machine.record().stage, Stage::Failed);
    assert!(
        machine
            .record()
            .post_install_firmware_retry_phase()
            .is_none()
    );
    let size = machine.serial_size().unwrap();
    machine
        .on_process_exit(Some(0), &progress, size, later(80))
        .unwrap();
    (dir, machine)
}

/// 终态只能经绑定确认重开同一阶段，重开后保留失败和恢复证据且不挂安装盘。
#[test]
fn firmware_retry_is_explicit_bound_and_preserves_history() {
    let (_dir, mut machine) = failed_setup();
    let original = machine.record().clone();
    assert_eq!(
        original.post_install_firmware_retry_phase(),
        Some(LaunchPhase::SetupAssistant)
    );
    assert!(matches!(
        machine.next_action().unwrap(),
        NextAction::RetrySetupAssistant
    ));
    assert!(
        machine
            .begin_launch(LaunchPhase::SetupAssistant, later(90))
            .is_err()
    );
    assert!(
        machine
            .begin_launch(LaunchPhase::Restore, later(91))
            .is_err()
    );
    let id = original.machine_id;
    let revision = original.revision;
    for (id, phase, attempt, revision) in [
        (
            uuid::Uuid::new_v4(),
            LaunchPhase::SetupAssistant,
            2,
            revision,
        ),
        (id, LaunchPhase::FirstBoot, 2, revision),
        (id, LaunchPhase::SetupAssistant, 1, revision),
        (id, LaunchPhase::SetupAssistant, 2, revision + 1),
    ] {
        assert_eq!(
            machine
                .rearm_post_install_firmware_retry(id, phase, attempt, revision, later(100))
                .unwrap_err()
                .code(),
            ErrorCode::RetryNotAllowed
        );
        assert_eq!(machine.record(), &original);
    }
    machine
        .rearm_post_install_firmware_retry(id, LaunchPhase::SetupAssistant, 2, revision, later(110))
        .unwrap();
    let path = machine.machine_dir();
    drop(machine);
    let mut machine = Orchestrator::open(&path).unwrap();
    assert_eq!(machine.record().stage, Stage::SetupAssistant);
    assert_eq!(machine.record().restore, original.restore);
    let history = &machine.record().post_install_firmware_failures;
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].revision, revision);
    assert_eq!(
        Some(&history[0].post_install),
        original.post_install.as_ref()
    );
    assert_eq!(Some(&history[0].diagnostic), original.last_error.as_ref());
    assert!(matches!(
        machine.next_action().unwrap(),
        NextAction::RetrySetupAssistant
    ));
    let retry = machine
        .begin_launch(LaunchPhase::SetupAssistant, later(120))
        .unwrap();
    assert_eq!(retry.attempt, 2);
    assert!(
        retry
            .boot_plan_command
            .args
            .iter()
            .any(|arg| arg == "--boot-volume")
    );
    assert!(
        !retry
            .boot_plan_command
            .args
            .iter()
            .any(|arg| arg == "--usb-image")
    );
    assert_eq!(
        machine.record().post_install_firmware_failures[0]
            .diagnostic
            .code,
        ErrorCode::FirmwareFatal
    );
}

/// 任一证据不符、未结算或次数耗尽时不能把其他失败转为固件重试。
#[test]
fn firmware_retry_rejects_missing_or_unrelated_evidence() {
    let (_dir, machine) = failed_setup();
    let original = machine.record().clone();
    let mut candidate = original.clone();
    candidate.restore.as_mut().unwrap().completion.promoted = false;
    assert!(candidate.post_install_firmware_retry_phase().is_none());
    let mut candidate = original.clone();
    candidate
        .restore
        .as_mut()
        .unwrap()
        .completion
        .wrong_mode_marker_seen = true;
    assert!(candidate.post_install_firmware_retry_phase().is_none());
    let mut candidate = original.clone();
    candidate.post_install.as_mut().unwrap().process = ProcessState::NotStarted;
    assert!(candidate.post_install_firmware_retry_phase().is_none());
    let mut candidate = original.clone();
    candidate.post_install.as_mut().unwrap().attempt = MAX_STAGE_ATTEMPTS;
    assert!(candidate.post_install_firmware_retry_phase().is_none());
    let mut candidate = original.clone();
    candidate.last_error.as_mut().unwrap().code = ErrorCode::FdrDenied;
    assert!(candidate.post_install_firmware_retry_phase().is_none());
    let mut candidate = original.clone();
    candidate
        .post_install
        .as_mut()
        .unwrap()
        .last_progress
        .as_mut()
        .unwrap()
        .failure = None;
    assert!(candidate.post_install_firmware_retry_phase().is_none());
    let mut candidate = original.clone();
    candidate.stage = Stage::Blocked;
    assert!(candidate.post_install_firmware_retry_phase().is_none());
    let mut candidate = original;
    candidate.post_install.as_mut().unwrap().stage = Stage::FirstBoot;
    candidate
        .post_install
        .as_mut()
        .unwrap()
        .last_error
        .as_mut()
        .unwrap()
        .stage = Some("first_boot".to_owned());
    candidate.last_error.as_mut().unwrap().stage = Some("first_boot".to_owned());
    assert_eq!(
        candidate.post_install_firmware_retry_phase(),
        Some(LaunchPhase::FirstBoot)
    );
}
