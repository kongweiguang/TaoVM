// @author kongweiguang
//!
//! 完整恢复状态机测试。媒体与后端都是本目录合成的小输入；没有真实 QEMU、没有
//! 真实 IPSW、没有网络。测试覆盖自动续接、中断重试、拒绝粘滞、错误模式、超时和
//! 启动 ACK 幂等。

mod common;

use common::*;
use taovm_restore::command::LaunchPhase;
use taovm_restore::error::ErrorCode;
use taovm_restore::serial::{SerialMode, SerialProgress};
use taovm_restore::state::{CancelPolicy, ExitDecision, NextAction, ProcessState, Stage};
use taovm_restore::store::read_record;
use taovm_restore::time::Timestamp;

/// 停止与无串口退出都可能已经暴露系统盘，重开时必须仍显示需要确认的重试。
#[test]
fn p09_retry_after_stop_or_silent_exit_requires_authorization() {
    for stopped in [true, false] {
        let dir = TestDir::new();
        let (mut orchestrator, _, _) = prepared(dir.path());
        install_synthetic_media(&mut orchestrator);
        let spec = orchestrator
            .begin_launch(LaunchPhase::Restore, base_time())
            .expect("launch");
        orchestrator
            .acknowledge_launch(ack_for(&spec, 8001))
            .expect("ack");
        if stopped {
            orchestrator.mark_user_stopped(later(1)).expect("stop");
        }
        let progress = SerialProgress::new(SerialMode::Restore {
            development_restore: true,
        });
        let decision = orchestrator
            .on_process_exit(None, &progress, 0, later(2))
            .expect("exit");
        assert!(matches!(
            decision,
            ExitDecision::Stopped | ExitDecision::RetryAvailable { .. }
        ));
        let machine_dir = orchestrator.machine_dir();
        drop(orchestrator);
        let reopened = taovm_restore::Orchestrator::open(&machine_dir).expect("reopen");
        assert!(matches!(
            reopened.next_action().expect("action"),
            NextAction::RetryRestore
        ));
    }
}

/// 大镜像在低速宿主上可持续数小时；有数字镜像前进时不应被四小时硬限中止。
#[test]
fn p09_slow_restore_with_evidence_survives_four_hours() {
    let dir = TestDir::new();
    let (mut orchestrator, _, _) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    orchestrator
        .acknowledge_launch(ack_for(&spec, 8002))
        .expect("ack");
    append_serial(
        &orchestrator,
        "INSTALL STAGE step=restore_system_image elapsed=14401 s image=installer.raw 10000/10752 MiB (93%)\n",
    );
    orchestrator
        .poll_serial(later(4 * 60 * 60 * 1000 + 1))
        .expect("progress");
    assert!(
        orchestrator
            .evaluate_timers(later(4 * 60 * 60 * 1000 + 2))
            .is_none()
    );
}

/// 以低速持续的系统盘写入续期，但即使一直有写入也要遵守 24 小时总上限。
#[test]
fn p09_disk_progress_extends_idle_watch_but_not_total_limit() {
    use taovm_restore::state::{DISK_PROGRESS_BYTES, RESTORE_TOTAL_TIMEOUT_MS};
    let dir = TestDir::new();
    let (mut orchestrator, _, _) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    orchestrator
        .acknowledge_launch(ack_for(&spec, 8003))
        .expect("ack");
    orchestrator.observe_disk_writes(0, base_time());
    let interval = 10 * 60 * 1000;
    for slot in 1..=(RESTORE_TOTAL_TIMEOUT_MS / interval) {
        let now = later(slot * interval);
        // 420 MiB / 10 min 即实测约 0.7 MiB/s，持续超过旧四小时上限。
        orchestrator.observe_disk_writes(slot as u64 * 420 * DISK_PROGRESS_BYTES, now.clone());
        assert!(orchestrator.evaluate_timers(now).is_none(), "slot {slot}");
    }
    let diagnostic = orchestrator
        .evaluate_timers(later(RESTORE_TOTAL_TIMEOUT_MS + 1))
        .expect("total limit");
    assert_eq!(diagnostic.code, ErrorCode::ProcessTimeout);
    assert!(diagnostic.message.contains("24 hour"));
    let progress = SerialProgress::new(SerialMode::Restore {
        development_restore: true,
    });
    orchestrator
        .on_process_exit(None, &progress, 0, later(RESTORE_TOTAL_TIMEOUT_MS + 2))
        .expect("exit");
    assert_eq!(
        orchestrator.record().last_error.as_ref().unwrap().message,
        diagnostic.message
    );
    assert!(matches!(
        orchestrator.next_action().unwrap(),
        NextAction::RetryRestore
    ));
}

/// 基线、计数回退、小写入、无关日志及耗时递增都不能伪装成有效进展。
#[test]
fn p09_noise_and_invalid_disk_samples_cannot_extend_watchdog() {
    use taovm_restore::state::{DISK_PROGRESS_BYTES, RESTORE_SILENCE_TIMEOUT_MS};
    let dir = TestDir::new();
    let (mut orchestrator, _, _) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    orchestrator
        .acknowledge_launch(ack_for(&spec, 8004))
        .expect("ack");
    orchestrator.observe_disk_writes(10 * DISK_PROGRESS_BYTES, later(1));
    orchestrator.observe_disk_writes(2, later(10));
    orchestrator.observe_disk_writes(11 * DISK_PROGRESS_BYTES - 1, later(20));
    append_serial(
        &orchestrator,
        "HOST MEMORY free=123M guest=16384M\nINSTALL PROGRESS step=future_unknown image=unknown elapsed=59 min\n",
    );
    orchestrator
        .poll_serial(later(RESTORE_SILENCE_TIMEOUT_MS - 1))
        .expect("telemetry");
    let watch = &orchestrator
        .record()
        .restore
        .as_ref()
        .unwrap()
        .progress_watch;
    assert_eq!(watch.disk_written_bytes, Some(10 * DISK_PROGRESS_BYTES));
    assert_eq!(watch.last_progress_at, None);
    let diagnostic = orchestrator
        .evaluate_timers(later(RESTORE_SILENCE_TIMEOUT_MS + 1))
        .expect("stalled");
    assert_eq!(diagnostic.code, ErrorCode::ProcessTimeout);
    assert!(diagnostic.message.contains("no effective progress"));
}

/// 旧记录不含新看门狗字段时按启动时间计算，且可正常反序列化。
#[test]
fn p09_old_attempt_record_defaults_progress_watch() {
    let dir = TestDir::new();
    let (mut orchestrator, _, _) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    let mut json = serde_json::to_value(orchestrator.record()).expect("serialize");
    json["restore"]
        .as_object_mut()
        .unwrap()
        .remove("progress_watch");
    let record: taovm_restore::state::InstallRecord =
        serde_json::from_value(json).expect("old record");
    assert_eq!(
        record.restore.unwrap().progress_watch.last_progress_at,
        None
    );
}

/// 大介质复核或 boot-plan 耗时不能占用 QEMU 的无进展预算。
#[test]
fn p09_running_timeout_starts_at_launch_ack() {
    use taovm_restore::state::RESTORE_SILENCE_TIMEOUT_MS;
    let dir = TestDir::new();
    let (mut orchestrator, _, _) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    let mut ack = ack_for(&spec, 8008);
    ack.started_at = later(2 * 60 * 60_000);
    orchestrator.acknowledge_launch(ack).expect("late ack");
    assert!(
        orchestrator
            .evaluate_timers(later(2 * 60 * 60_000 + RESTORE_SILENCE_TIMEOUT_MS))
            .is_none()
    );
    assert!(
        orchestrator
            .evaluate_timers(later(2 * 60 * 60_000 + RESTORE_SILENCE_TIMEOUT_MS + 1))
            .is_some()
    );
}

/// 安装后两个阶段都必须有有限总时长，并在停止结算后保留原始超时诊断。
#[test]
fn p09_post_install_total_limits_preserve_timeout_diagnosis() {
    use taovm_restore::state::{DISK_PROGRESS_BYTES, FIRST_BOOT_TIMEOUT_MS};
    for phase in [LaunchPhase::FirstBoot, LaunchPhase::SetupAssistant] {
        let dir = TestDir::new();
        let (mut orchestrator, _, _) = prepared(dir.path());
        install_synthetic_media(&mut orchestrator);
        let restore = orchestrator
            .begin_launch(LaunchPhase::Restore, base_time())
            .unwrap();
        orchestrator
            .acknowledge_launch(ack_for(&restore, 8010))
            .unwrap();
        append_serial(
            &orchestrator,
            "DEVELOPMENT INSTALL protocol complete; TSS enabled, FDR offline/unprovisioned; installed boot remains unqualified\n",
        );
        let progress = orchestrator.poll_serial(later(1)).unwrap();
        let size = orchestrator.serial_size().unwrap();
        orchestrator
            .on_process_exit(Some(0), &progress, size, later(2))
            .unwrap();
        if phase == LaunchPhase::SetupAssistant {
            let first = orchestrator
                .begin_launch(LaunchPhase::FirstBoot, later(3))
                .unwrap();
            orchestrator
                .acknowledge_launch(ack_for(&first, 8011))
                .unwrap();
            append_serial(
                &orchestrator,
                "BUNDLE REPAIR directories created; restarting\nSTELA RESTART code=0x15\n",
            );
            let progress = orchestrator.poll_serial(later(4)).unwrap();
            let size = orchestrator.serial_size().unwrap();
            orchestrator
                .on_process_exit(Some(0), &progress, size, later(5))
                .unwrap();
        }
        let start = 1000;
        let spec = orchestrator.begin_launch(phase, later(start)).unwrap();
        orchestrator
            .acknowledge_launch(ack_for(&spec, 8012))
            .unwrap();
        orchestrator.observe_disk_writes(0, later(start));
        let interval = 30 * 60_000;
        for slot in 1..=FIRST_BOOT_TIMEOUT_MS / interval {
            let now = later(start + slot * interval);
            orchestrator.observe_disk_writes(slot as u64 * DISK_PROGRESS_BYTES, now.clone());
            assert!(
                orchestrator.evaluate_timers(now).is_none(),
                "{phase:?} slot {slot}"
            );
        }
        let timeout = orchestrator
            .evaluate_timers(later(start + FIRST_BOOT_TIMEOUT_MS + 1))
            .unwrap();
        assert_eq!(timeout.code, ErrorCode::ProcessTimeout);
        assert!(timeout.message.contains("8 hour"));
        let mode = if phase == LaunchPhase::FirstBoot {
            SerialMode::FirstBoot
        } else {
            SerialMode::SetupAssistant
        };
        let progress = SerialProgress::new(mode);
        let size = orchestrator.serial_size().unwrap();
        orchestrator
            .on_process_exit(
                None,
                &progress,
                size,
                later(start + FIRST_BOOT_TIMEOUT_MS + 2),
            )
            .unwrap();
        assert_eq!(
            orchestrator.record().last_error.as_ref().unwrap().message,
            timeout.message
        );
    }
}

/// 首次启动和设置助理首帧前也允许有证据的慢速写盘；首帧后保留用户操作时间。
#[test]
fn p09_post_install_progress_and_user_wait_are_not_cut_off_at_twenty_minutes() {
    use taovm_restore::state::DISK_PROGRESS_BYTES;
    let dir = TestDir::new();
    let (mut orchestrator, _, _) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let restore = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("restore");
    orchestrator
        .acknowledge_launch(ack_for(&restore, 8005))
        .expect("ack");
    append_serial(
        &orchestrator,
        "DEVELOPMENT INSTALL protocol complete; TSS enabled, FDR offline/unprovisioned; installed boot remains unqualified\n",
    );
    let progress = orchestrator.poll_serial(later(1)).unwrap();
    let size = orchestrator.serial_size().unwrap();
    assert_eq!(
        orchestrator
            .on_process_exit(Some(0), &progress, size, later(2))
            .unwrap(),
        ExitDecision::LaunchFirstBoot
    );

    let first = orchestrator
        .begin_launch(LaunchPhase::FirstBoot, later(3))
        .expect("first boot");
    orchestrator
        .acknowledge_launch(ack_for(&first, 8006))
        .expect("ack");
    orchestrator.observe_disk_writes(0, later(4));
    orchestrator.observe_disk_writes(2 * DISK_PROGRESS_BYTES, later(25 * 60_000));
    assert!(orchestrator.evaluate_timers(later(26 * 60_000)).is_none());
    append_serial(
        &orchestrator,
        "BOOT macOS, single-user to repair the Metal plugin\nBUNDLE REPAIR directories created; restarting\nSTELA RESTART code=0x15\n",
    );
    let progress = orchestrator.poll_serial(later(26 * 60_000 + 1)).unwrap();
    let size = orchestrator.serial_size().unwrap();
    assert_eq!(
        orchestrator
            .on_process_exit(Some(0), &progress, size, later(26 * 60_000 + 2))
            .unwrap(),
        ExitDecision::LaunchSetupAssistant
    );

    let setup = orchestrator
        .begin_launch(LaunchPhase::SetupAssistant, later(26 * 60_000 + 3))
        .expect("setup");
    orchestrator
        .acknowledge_launch(ack_for(&setup, 8007))
        .expect("ack");
    orchestrator.observe_disk_writes(0, later(26 * 60_000 + 4));
    orchestrator.observe_disk_writes(2 * DISK_PROGRESS_BYTES, later(51 * 60_000));
    assert!(orchestrator.evaluate_timers(later(52 * 60_000)).is_none());
    append_serial(&orchestrator, "ReimsGraphics: present 1 shown, status 0\n");
    orchestrator.poll_serial(later(52 * 60_000 + 1)).unwrap();
    assert!(matches!(
        orchestrator.next_action().unwrap(),
        NextAction::WaitingForUser { .. }
    ));
    assert!(
        orchestrator
            .evaluate_timers(later(48 * 60 * 60_000))
            .is_none()
    );
    orchestrator
        .mark_user_stopped(later(48 * 60 * 60_000 + 1))
        .unwrap();
    let progress = orchestrator.record().last_progress().unwrap().clone();
    let size = orchestrator.serial_size().unwrap();
    assert_eq!(
        orchestrator
            .on_process_exit(None, &progress, size, later(48 * 60 * 60_000 + 2))
            .unwrap(),
        ExitDecision::Stopped
    );
    let machine_dir = orchestrator.machine_dir();
    drop(orchestrator);
    let reopened = taovm_restore::Orchestrator::open(&machine_dir).unwrap();
    assert!(matches!(
        reopened.next_action().unwrap(),
        NextAction::RetrySetupAssistant
    ));
}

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

/// 取消与恢复完成标记交错时，应持久化已完成事实并保持停止决定。
#[test]
fn p09_review_cancel_and_restore_completion_keep_stopped_but_promote() {
    for completed_before_cancel in [true, false] {
        let dir = TestDir::new();
        let (mut orchestrator, _request, _report) = prepared(dir.path());
        install_synthetic_media(&mut orchestrator);
        let spec = orchestrator
            .begin_launch(LaunchPhase::Restore, base_time())
            .expect("launch");
        orchestrator
            .acknowledge_launch(ack_for(&spec, 9601))
            .expect("ack");
        if completed_before_cancel {
            append_serial(
                &orchestrator,
                taovm_restore::serial::DEVELOPMENT_COMPLETE_MARKER,
            );
            append_serial(&orchestrator, "\n");
            orchestrator
                .poll_serial(later(10))
                .expect("completed while running");
        }
        orchestrator.mark_user_stopped(later(20)).expect("cancel");
        if !completed_before_cancel {
            append_serial(
                &orchestrator,
                taovm_restore::serial::DEVELOPMENT_COMPLETE_MARKER,
            );
        }
        let (tail, offset) = orchestrator.read_serial_tail().expect("tail");
        let decision = orchestrator
            .on_process_exit(Some(0), &tail, offset, later(30))
            .expect("settle");
        assert_eq!(decision, ExitDecision::Stopped);
        assert_eq!(orchestrator.record().stage, Stage::FirstBoot);
        assert!(
            orchestrator
                .record()
                .restore
                .as_ref()
                .unwrap()
                .completion
                .promoted
        );
        assert!(matches!(
            orchestrator.next_action().unwrap(),
            NextAction::LaunchFirstBoot
        ));
        let machine_dir = orchestrator.machine_dir();
        drop(orchestrator);
        let reopened = taovm_restore::Orchestrator::open(&machine_dir).expect("reopen");
        assert_eq!(reopened.record().stage, Stage::FirstBoot);
        assert!(
            !reopened
                .record()
                .restore
                .as_ref()
                .unwrap()
                .process
                .is_active()
        );
    }
}

/// 首帧先被轮询、进程后退出时，必须按实际首次启动尝试结算并自动续接。
#[test]
fn p09_review_first_boot_frame_before_exit_continues_setup() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let restore = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("restore");
    orchestrator
        .acknowledge_launch(ack_for(&restore, 9602))
        .expect("ack restore");
    append_serial(
        &orchestrator,
        taovm_restore::serial::DEVELOPMENT_COMPLETE_MARKER,
    );
    append_serial(&orchestrator, "\n");
    let progress = orchestrator
        .poll_serial(later(10))
        .expect("restore progress");
    let size = orchestrator.serial_size().expect("size");
    assert_eq!(
        orchestrator
            .on_process_exit(Some(0), &progress, size, later(20))
            .expect("restore exit"),
        ExitDecision::LaunchFirstBoot
    );
    let first = orchestrator
        .begin_launch(LaunchPhase::FirstBoot, later(30))
        .expect("first boot");
    orchestrator
        .acknowledge_launch(ack_for(&first, 9603))
        .expect("ack first boot");
    append_serial(&orchestrator, "ReimsGraphics: present 1 shown, status 0\n");
    let progress = orchestrator.poll_serial(later(40)).expect("frame");
    assert_eq!(orchestrator.record().stage, Stage::SetupAssistant);
    let size = orchestrator.serial_size().expect("size");
    let mut legacy = serde_json::to_value(orchestrator.record().post_install.as_ref().unwrap())
        .expect("serialize");
    legacy.as_object_mut().unwrap().remove("launch_phase");
    let legacy: taovm_restore::state::PostInstallState =
        serde_json::from_value(legacy).expect("old state remains readable");
    assert_eq!(legacy.launch_phase, None);
    let machine_dir = orchestrator.machine_dir();
    drop(orchestrator);
    let mut orchestrator =
        taovm_restore::Orchestrator::open(&machine_dir).expect("reopen before exit");
    assert_eq!(
        orchestrator
            .record()
            .post_install
            .as_ref()
            .unwrap()
            .launch_phase,
        Some(LaunchPhase::FirstBoot)
    );
    let mut ambiguous = orchestrator.record().clone();
    ambiguous.post_install.as_mut().unwrap().launch_phase = None;
    assert!(matches!(
        ambiguous
            .on_process_exit(Some(0), &progress, size, later(49))
            .unwrap(),
        ExitDecision::NeedsUser { .. }
    ));
    assert!(!ambiguous.post_install.as_ref().unwrap().process.is_active());
    assert!(matches!(
        ambiguous.next_action(orchestrator.layout()).unwrap(),
        NextAction::NeedsUserDecision { .. }
    ));
    assert_eq!(
        orchestrator
            .on_process_exit(Some(0), &progress, size, later(50))
            .expect("first exit"),
        ExitDecision::LaunchSetupAssistant
    );
    assert_eq!(orchestrator.record().stage, Stage::SetupAssistant);
    assert!(matches!(
        orchestrator.next_action().unwrap(),
        NextAction::LaunchSetupAssistant
    ));
}

/// 同批串口同时包含桌面与致命失败时，失败证据必须阻止虚假 Ready。
#[test]
fn p09_review_post_install_fatal_is_not_reported_as_ready() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let restore = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("restore");
    orchestrator
        .acknowledge_launch(ack_for(&restore, 9610))
        .expect("ack restore");
    append_serial(
        &orchestrator,
        taovm_restore::serial::DEVELOPMENT_COMPLETE_MARKER,
    );
    append_serial(&orchestrator, "\n");
    let progress = orchestrator
        .poll_serial(later(10))
        .expect("restore complete");
    let size = orchestrator.serial_size().unwrap();
    orchestrator
        .on_process_exit(Some(0), &progress, size, later(20))
        .expect("restore exit");
    let first = orchestrator
        .begin_launch(LaunchPhase::FirstBoot, later(30))
        .expect("first boot");
    orchestrator
        .acknowledge_launch(ack_for(&first, 9611))
        .expect("ack first boot");
    append_serial(
        &orchestrator,
        "STELA FATAL synthetic firmware failure\nRGFX: newUserClient from Finder[1]\n",
    );
    let progress = orchestrator
        .poll_serial(later(40))
        .expect("failure and desktop");
    assert_eq!(orchestrator.record().stage, Stage::Failed);
    assert_eq!(
        orchestrator.record().last_error.as_ref().unwrap().code,
        ErrorCode::FirmwareFatal
    );
    let size = orchestrator.serial_size().unwrap();
    assert_eq!(
        orchestrator
            .on_process_exit(Some(1), &progress, size, later(50))
            .unwrap(),
        ExitDecision::Failed
    );
    assert!(
        !orchestrator
            .record()
            .post_install
            .as_ref()
            .unwrap()
            .process
            .is_active()
    );
}

/// 分片行只在换行后提交；未知步骤保留原始标识，较早的同阶段步骤不得回退。
#[test]
fn p09_fragmented_progress_and_unknown_step_survive_state_commit() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    orchestrator
        .acknowledge_launch(ack_for(&spec, 9501))
        .expect("ack");

    append_serial(&orchestrator, "INSTALL PROGRESS step=format_");
    let pending = orchestrator.poll_serial(later(10)).expect("partial line");
    assert_eq!(pending.step, None);
    assert_eq!(pending.percent, -1);
    assert_eq!(
        orchestrator.record().restore.as_ref().unwrap().log_offset,
        0
    );

    append_serial(&orchestrator, "media image=unknown elapsed=1 min\n");
    let format = orchestrator.poll_serial(later(20)).expect("complete line");
    assert_eq!(format.step.as_deref(), Some("format_media"));
    assert_eq!(format.phase_key, "formatting");
    assert_eq!(format.percent, -1);

    append_serial(
        &orchestrator,
        "INSTALL PROGRESS step=init_gigalocker image=unknown elapsed=2 min\n",
    );
    let newer = orchestrator.poll_serial(later(30)).expect("newer step");
    assert_eq!(newer.step.as_deref(), Some("init_gigalocker"));
    append_serial(
        &orchestrator,
        "INSTALL PROGRESS step=format_media image=unknown elapsed=1 min\n",
    );
    let stale = orchestrator.poll_serial(later(40)).expect("stale step");
    assert_eq!(stale.step.as_deref(), Some("init_gigalocker"));
    assert_eq!(stale.elapsed_sec, Some(120));

    append_serial(
        &orchestrator,
        "INSTALL PROGRESS step=future_unknown_step image=unknown rate=unknown elapsed=3 min\n",
    );
    let unknown = orchestrator.poll_serial(later(50)).expect("unknown step");
    assert_eq!(unknown.step.as_deref(), Some("future_unknown_step"));
    assert_eq!(unknown.phase_key, "formatting");
    assert_eq!(unknown.percent, -1);
    let saved = read_record(&orchestrator.machine_dir()).expect("persisted state");
    assert_eq!(
        saved.last_progress().unwrap().step.as_deref(),
        Some("future_unknown_step")
    );
    assert_eq!(saved.last_progress().unwrap().percent, -1);
}

/// 未换行分片仍记录串口增长，但既不算安装进展，也不能无限延后无进展超时。
#[test]
fn p09_partial_serial_growth_updates_silence_timer_once() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    orchestrator
        .acknowledge_launch(ack_for(&spec, 9503))
        .expect("ack");
    append_serial(&orchestrator, "GUEST| DeviceAuth get");
    let minute = 60_000;
    orchestrator
        .poll_serial(later(19 * minute))
        .expect("partial growth");
    let attempt = orchestrator.record().restore.as_ref().expect("attempt");
    assert_eq!(attempt.log_offset, 0);
    assert!(attempt.wrote_any);
    assert_eq!(attempt.last_serial_growth_at, later(19 * minute));
    assert!(
        orchestrator
            .evaluate_timers(later(20 * minute + 1))
            .is_none()
    );
    orchestrator
        .poll_serial(later(38 * minute))
        .expect("unchanged partial");
    assert_eq!(
        orchestrator
            .record()
            .restore
            .as_ref()
            .unwrap()
            .last_serial_growth_at,
        later(19 * minute)
    );
    assert!(
        orchestrator
            .evaluate_timers(later(60 * minute + 1))
            .is_some()
    );
}

/// 未消费尾行被截断也属于日志倒退，不能从重写后的尾部猜测完整证据。
#[test]
fn p09_partial_serial_truncation_is_rejected() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    orchestrator
        .acknowledge_launch(ack_for(&spec, 9504))
        .expect("ack");
    append_serial(&orchestrator, "GUEST| DeviceAuth get");
    orchestrator.poll_serial(later(10)).expect("partial");
    std::fs::write(orchestrator.layout().serial_log(), b"GUEST|").expect("truncate fixture log");
    assert_eq!(
        orchestrator
            .poll_serial(later(20))
            .expect_err("truncation")
            .code(),
        ErrorCode::SerialUnreadable
    );
}

/// 一旦映射镜像进度并提交，用户百分比越过 24 时状态和返回值都不能下降。
#[test]
fn p09_committed_mapped_progress_does_not_regress() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    orchestrator
        .acknowledge_launch(ack_for(&spec, 9502))
        .expect("ack");
    append_serial(
        &orchestrator,
        "INSTALL STAGE step=restore_system_image elapsed=42 s image=installer.raw 100/400 MiB (25%)\nrestore-step-user-progress = 24\n",
    );
    assert_eq!(
        orchestrator.poll_serial(later(10)).expect("mapped").percent,
        39
    );
    append_serial(&orchestrator, "restore-step-user-progress = 25\n");
    let progress = orchestrator.poll_serial(later(20)).expect("user 25");
    assert_eq!(progress.user_percent, Some(25));
    assert_eq!(progress.percent, 39);
    let saved = read_record(&orchestrator.machine_dir()).expect("persisted state");
    assert_eq!(saved.last_progress().unwrap().percent, 39);
    append_serial(&orchestrator, "restore-step-user-progress = 40\n");
    assert_eq!(
        orchestrator
            .poll_serial(later(30))
            .expect("user 40")
            .percent,
        40
    );
}

/// 真实 TCG 进度块后追加普通遥测不能回到 booting/0%；新步骤可推进，旧步骤
/// 不能回退，且只有有意义变化才写状态/追加 serial_progress 事件。
#[test]
fn serial_progress_survives_telemetry_and_does_not_write_noise() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    orchestrator
        .acknowledge_launch(ack_for(&spec, 9101))
        .expect("ack");

    append_serial(
        &orchestrator,
        "STEP DETAIL installer: format media ms=299\nINSTALL PROGRESS step=format_media image=unknown rate=unknown eta=unknown elapsed=14 min\n",
    );
    let progress = orchestrator.poll_serial(later(10)).expect("poll progress");
    assert_eq!(progress.step.as_deref(), Some("format_media"));
    assert_eq!(progress.phase_key, "formatting");
    assert_eq!(progress.percent, -1);
    assert_eq!(progress.elapsed_sec, Some(840));
    let revision_after_progress = orchestrator.record().revision;
    let log_path = orchestrator.layout().orchestrator_log();
    let events_after_progress = std::fs::read_to_string(&log_path)
        .expect("read events")
        .lines()
        .count();

    append_serial(
        &orchestrator,
        "HOST MEMORY free=15322M guest=16384M\nBdsDxe: ordinary telemetry line\n",
    );
    let telemetry = orchestrator.poll_serial(later(20)).expect("poll telemetry");
    assert_eq!(telemetry.phase_key, "formatting");
    assert_eq!(telemetry.step.as_deref(), Some("format_media"));
    assert_eq!(telemetry.percent, -1);
    assert_eq!(
        orchestrator.record().revision,
        revision_after_progress,
        "telemetry-only bytes must not rewrite state"
    );
    assert_eq!(
        std::fs::read_to_string(&log_path)
            .expect("read events")
            .lines()
            .count(),
        events_after_progress,
        "telemetry-only bytes must not append serial_progress events"
    );
    assert_eq!(
        orchestrator
            .record()
            .restore
            .as_ref()
            .expect("restore")
            .log_offset,
        orchestrator.serial_size().expect("serial size"),
        "in-memory offset advances even when persistence is coalesced"
    );

    append_serial(
        &orchestrator,
        "INSTALL PROGRESS step=load_sep_os image=unknown rate=unknown eta=unknown elapsed=15 min\n",
    );
    let advanced = orchestrator
        .poll_serial(later(30))
        .expect("poll load_sep_os");
    assert_eq!(advanced.phase_key, "writing_image");
    assert_eq!(advanced.step.as_deref(), Some("load_sep_os"));
    assert_eq!(advanced.percent, -1);
    let revision_after_advance = orchestrator.record().revision;
    assert!(revision_after_advance > revision_after_progress);

    append_serial(
        &orchestrator,
        "STEP DETAIL installer: format media ms=299\nINSTALL PROGRESS step=format_media image=unknown rate=unknown eta=unknown elapsed=14 min\n",
    );
    let stale = orchestrator.poll_serial(later(40)).expect("poll stale");
    assert_eq!(stale.phase_key, "writing_image");
    assert_eq!(stale.step.as_deref(), Some("load_sep_os"));
    assert_eq!(stale.percent, -1);
    assert_eq!(stale.elapsed_sec, Some(900));
    assert_eq!(
        orchestrator.record().revision,
        revision_after_advance,
        "stale lines must not rewrite state"
    );

    append_serial(
        &orchestrator,
        "INSTALL PROGRESS step=read_persistent_files image=unknown rate=unknown eta=unknown elapsed=16 min\nrestore-step-user-progress = 24\n",
    );
    let files = orchestrator
        .poll_serial(later(50))
        .expect("poll persistent files");
    assert_eq!(files.phase_key, "writing_image");
    assert_eq!(files.step.as_deref(), Some("read_persistent_files"));
    assert_eq!(files.percent, 24);
    let revision_after_user = orchestrator.record().revision;

    append_serial(&orchestrator, "restore-step-user-progress = 20\n");
    let older = orchestrator
        .poll_serial(later(60))
        .expect("poll older user");
    assert_eq!(older.percent, 24);
    assert_eq!(older.user_percent, Some(24));
    assert_eq!(orchestrator.record().revision, revision_after_user);
}

/// 失败证据不能被后续普通遥测或调用方传入的局部进度冲掉；退出决策仍按已
/// 保存的 transfer 证据给出可重试结论。
#[test]
fn failure_evidence_survives_telemetry_and_exit_decision() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    orchestrator
        .acknowledge_launch(ack_for(&spec, 9201))
        .expect("ack");
    append_serial(
        &orchestrator,
        "Transfer: incomplete - received 0 bytes\nfailed to install splat\n\"AMRError\": 100\nSTELA FATAL the development install failed: device final status is failure\n",
    );
    let failed = orchestrator.poll_serial(later(10)).expect("poll failure");
    assert_eq!(
        failed.failure.as_ref().map(|failure| failure.kind),
        Some(taovm_restore::serial::SerialFailureKind::TransferIncomplete)
    );
    assert!(
        failed
            .failure
            .as_ref()
            .is_some_and(|failure| failure.retryable)
    );
    let error_after_failure = orchestrator.record().last_error.clone();
    assert!(error_after_failure.is_some());

    append_serial(
        &orchestrator,
        "HOST MEMORY free=15322M guest=16384M\nINSTALL PROGRESS step=load_sep_os image=unknown elapsed=15 min\n",
    );
    let later_progress = orchestrator.poll_serial(later(20)).expect("poll telemetry");
    assert_eq!(
        later_progress.failure.as_ref().map(|failure| failure.kind),
        Some(taovm_restore::serial::SerialFailureKind::TransferIncomplete)
    );
    assert_eq!(
        later_progress.phase_key, "writing_image",
        "failure must not freeze ordinary progress evidence"
    );
    assert_eq!(orchestrator.record().last_error, error_after_failure);
    assert!(
        orchestrator
            .record()
            .restore
            .as_ref()
            .expect("restore")
            .retry_pending
    );

    // 即使调用方只带来局部/默认进度，退出也必须先与状态中的失败证据合并。
    let plain = SerialProgress::new(SerialMode::Restore {
        development_restore: true,
    });
    let size = orchestrator.serial_size().expect("size");
    let decision = orchestrator
        .on_process_exit(Some(1), &plain, size, later(30))
        .expect("exit");
    assert_eq!(
        decision,
        ExitDecision::RetryAvailable {
            phase: LaunchPhase::Restore
        }
    );
    assert!(
        orchestrator
            .record()
            .restore
            .as_ref()
            .expect("restore")
            .last_progress
            .as_ref()
            .and_then(|progress| progress.failure.as_ref())
            .is_some(),
        "failure evidence must remain in persisted progress"
    );
}

/// 重试/新阶段必须清空旧阶段串口进度，不能继承上个尝试的阶段、百分比或
/// 待用户证据；首次启动进入设置助理时同样重置当前阶段进度。
#[test]
fn stage_and_retry_reset_serial_progress() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let first = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch 1");
    orchestrator
        .acknowledge_launch(ack_for(&first, 9301))
        .expect("ack 1");
    append_serial(
        &orchestrator,
        "INSTALL PROGRESS step=restore_system_image image=unknown elapsed=2 min\nrestore-step-user-progress = 24\n",
    );
    let progress = orchestrator.poll_serial(later(10)).expect("poll 1");
    assert_eq!(progress.phase_key, "writing_image");
    assert_eq!(progress.percent, 24);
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

    let second = orchestrator
        .begin_launch(LaunchPhase::Restore, later(30))
        .expect("launch 2");
    assert_eq!(second.attempt, 2);
    assert!(orchestrator.record().last_progress().is_none());
    orchestrator
        .acknowledge_launch(ack_for(&second, 9302))
        .expect("ack 2");
    let baseline = orchestrator.poll_serial(later(40)).expect("poll baseline");
    assert_eq!(baseline.phase_key, "booting");
    assert_eq!(baseline.step, None);
    assert_eq!(baseline.percent, -1);

    append_serial(
        &orchestrator,
        "INSTALL PROGRESS step=format_media image=unknown rate=unknown eta=unknown elapsed=1 min\n",
    );
    let fresh = orchestrator.poll_serial(later(50)).expect("poll fresh");
    assert_eq!(fresh.phase_key, "formatting");
    assert_eq!(fresh.step.as_deref(), Some("format_media"));
    assert_eq!(fresh.percent, -1);
    assert_eq!(fresh.failure, None);

    // 完成恢复后进入首次启动再出现首帧，阶段切换不能把首帧进度留在新阶段。
    append_serial(
        &orchestrator,
        "DEVELOPMENT INSTALL protocol complete; TSS enabled, FDR offline/unprovisioned; installed boot remains unqualified\n",
    );
    let complete = orchestrator.poll_serial(later(60)).expect("poll complete");
    assert_eq!(complete.percent, 100);
    let size = orchestrator.serial_size().expect("size 2");
    orchestrator
        .on_process_exit(Some(0), &complete, size, later(70))
        .expect("exit 2");
    assert_eq!(orchestrator.record().stage, Stage::FirstBoot);
    assert!(orchestrator.record().last_progress().is_none());

    let boot = orchestrator
        .begin_launch(LaunchPhase::FirstBoot, later(80))
        .expect("first boot launch");
    orchestrator
        .acknowledge_launch(ack_for(&boot, 9303))
        .expect("ack boot");
    append_serial(
        &orchestrator,
        "BOOT macOS, single-user to repair the Metal plugin\nBUNDLE REPAIR directories created; restarting\nSTELA RESTART code=0x15\n",
    );
    let repair = orchestrator.poll_serial(later(90)).expect("poll repair");
    assert!(repair.bundle_repair_restart);
    let size = orchestrator.serial_size().expect("size 3");
    let decision = orchestrator
        .on_process_exit(Some(0), &repair, size, later(100))
        .expect("exit boot");
    assert_eq!(decision, ExitDecision::LaunchSetupAssistant);
    assert_eq!(orchestrator.record().stage, Stage::SetupAssistant);
    assert!(
        orchestrator.record().last_progress().is_none(),
        "new post-install stage must start with fresh serial progress"
    );
}

/// 非重试类失败进入 Failed 终态后，状态仍保留最后串口证据与最后尝试游标；
/// 再次 poll_serial 不能报“无串口模式”，退出结算必须把进程写回 Exited。
#[test]
fn terminal_failure_keeps_progress_cursor_and_settles_exited() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    orchestrator
        .acknowledge_launch(ack_for(&spec, 9401))
        .expect("ack");
    append_serial(
        &orchestrator,
        "INSTALL REFUSED: incompatible restore bundle\n\"AMRError\": 53\n",
    );
    let failed = orchestrator.poll_serial(later(10)).expect("poll failure");
    assert_eq!(orchestrator.record().stage, Stage::Failed);
    let retained = orchestrator
        .record()
        .last_progress()
        .cloned()
        .expect("terminal failure must keep progress evidence");
    assert_eq!(retained, failed);
    assert_eq!(
        retained.failure.as_ref().map(|failure| failure.kind),
        Some(taovm_restore::serial::SerialFailureKind::InstallRefused)
    );
    let (mode, offset) = orchestrator
        .record()
        .serial_attempt_cursor()
        .expect("terminal cursor");
    assert!(matches!(
        mode,
        SerialMode::Restore {
            development_restore: true
        }
    ));
    assert_eq!(offset, orchestrator.serial_size().expect("serial size"));

    let again = orchestrator
        .poll_serial(later(11))
        .expect("terminal poll returns retained progress");
    assert_eq!(again, retained);
    let size = orchestrator.serial_size().expect("size");
    let decision = orchestrator
        .on_process_exit(Some(1), &retained, size, later(20))
        .expect("exit settlement");
    assert_eq!(decision, ExitDecision::Failed);
    assert!(!matches!(
        orchestrator
            .record()
            .restore
            .as_ref()
            .expect("restore")
            .process,
        ProcessState::Running { .. } | ProcessState::Launching { .. }
    ));

    let machine_dir = orchestrator.machine_dir();
    drop(orchestrator);
    let reopened = taovm_restore::Orchestrator::open(&machine_dir).expect("reopen");
    assert_eq!(reopened.record().stage, Stage::Failed);
    assert!(
        reopened
            .record()
            .restore
            .as_ref()
            .is_some_and(|restore| !restore.process.is_active()),
        "reopened terminal state must not report a fake running process"
    );
}

/// 错误模式标记进入 Blocked 终态后，同样保留最后进度/游标且退出结算写回 Exited，
/// 不能被误判为需要自动重试。
#[test]
fn blocked_terminal_keeps_cursor_and_settles_exited() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let spec = orchestrator
        .begin_launch(LaunchPhase::Restore, base_time())
        .expect("launch");
    orchestrator
        .acknowledge_launch(ack_for(&spec, 9402))
        .expect("ack");
    append_serial(
        &orchestrator,
        "INSTALL protocol complete; restart into recoveryOS (Stela)\n",
    );
    let blocked = orchestrator.poll_serial(later(10)).expect("poll blocked");
    assert!(blocked.wrong_mode_marker_seen);
    assert_eq!(orchestrator.record().stage, Stage::Blocked);
    assert_eq!(
        orchestrator.record().last_progress(),
        Some(&blocked),
        "blocked stage must retain evidence"
    );
    assert!(orchestrator.record().serial_attempt_cursor().is_some());
    assert_eq!(
        orchestrator.poll_serial(later(11)).expect("terminal poll"),
        blocked
    );
    let size = orchestrator.serial_size().expect("size");
    let decision = orchestrator
        .on_process_exit(Some(0), &blocked, size, later(20))
        .expect("exit settlement");
    assert!(matches!(decision, ExitDecision::NeedsUser { .. }));
    assert!(
        orchestrator
            .record()
            .restore
            .as_ref()
            .is_some_and(|restore| !restore.process.is_active()),
        "blocked terminal process must be settled Exited"
    );
}
