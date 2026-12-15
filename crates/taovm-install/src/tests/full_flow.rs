// @author kongweiguang
//!
//! 合成全流程：prepare → media → restore → first boot → setup assistant → ready，
//! 然后重开对账。所有运行时/介质/进程都是临时合成文件或脚本化替身。

use super::common::{
    DESKTOP_READY, DEV_COMPLETE, FRAME_READY, FakeBootPlanner, FakeDriver, FakeMedia, Fixture,
    assert_code, assert_installed_whpx_plan,
};
use crate::authorization::RetryAuthorization;
use crate::driver::MachineDriver;
use crate::media::produce_media;
use crate::prepare::PreparedInstall;
use crate::reconcile::{Reconciliation, reconcile};
use crate::supervise::{
    SupervisorSettings, drive_until_settled, drive_until_settled_with_console,
    run_phase_with_console,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use taovm_images::NoopProgress;
use taovm_restore::command::LaunchPhase;
use taovm_restore::state::{ExitDecision, Stage};
use taovm_restore::time::Timestamp;

/// 合成固件失败必须重新授权，之后在原设置助理阶段使用安装后的 WHPX 计划。
#[test]
fn firmware_failure_retry_requires_grant_and_keeps_post_install_phase() {
    let fixture = Fixture::new("firmware-retry");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let mut planner = FakeBootPlanner::new();
    let settings = SupervisorSettings {
        poll_interval: Duration::from_millis(1),
        qmp_status_every: 0,
    };
    let mut factory = |phase: LaunchPhase| -> crate::Result<Box<dyn MachineDriver>> {
        let lines = match phase {
            LaunchPhase::Restore => vec![DEV_COMPLETE],
            LaunchPhase::FirstBoot => vec![FRAME_READY],
            LaunchPhase::SetupAssistant => vec!["STELA FATAL synthetic firmware failure\n"],
        };
        Ok(Box::new(FakeDriver::new(lines).lines_at_exit()))
    };
    let failed = drive_until_settled(
        &mut prepared,
        None,
        &mut planner,
        &mut factory,
        &fixture.cancel,
        &mut |_| {},
        &settings,
    )
    .expect("failed drive");
    assert_eq!(failed.stage, Stage::Failed);
    let original_restore = prepared.record().restore.clone();
    let revision = prepared.record().revision;
    let grant = RetryAuthorization::explicit(
        fixture.machine_id,
        LaunchPhase::SetupAssistant,
        2,
        Timestamp::now(),
    )
    .unwrap();
    assert!(
        prepared
            .rearm_post_install_firmware_retry(&grant, revision + 1, Timestamp::now())
            .is_err()
    );
    assert_eq!(prepared.record().stage, Stage::Failed);
    prepared
        .rearm_post_install_firmware_retry(&grant, revision, Timestamp::now())
        .unwrap();
    assert_eq!(prepared.record().post_install_firmware_failures.len(), 1);
    let mut invoked = false;
    let mut no_spawn = |_| -> crate::Result<Box<dyn MachineDriver>> {
        invoked = true;
        panic!("retry requires confirmation")
    };
    let awaiting = drive_until_settled(
        &mut prepared,
        None,
        &mut planner,
        &mut no_spawn,
        &fixture.cancel,
        &mut |_| {},
        &settings,
    )
    .unwrap();
    assert!(awaiting.retry_required);
    assert!(!invoked);
    let mut phases = Vec::new();
    let mut resume = |phase: LaunchPhase| -> crate::Result<Box<dyn MachineDriver>> {
        phases.push(phase);
        Ok(Box::new(
            FakeDriver::new(vec![FRAME_READY, DESKTOP_READY])
                .lines_at_exit()
                .with_plan_assertion(assert_installed_whpx_plan),
        ))
    };
    let result = drive_until_settled(
        &mut prepared,
        Some(&grant),
        &mut planner,
        &mut resume,
        &fixture.cancel,
        &mut |_| {},
        &settings,
    )
    .unwrap();
    assert_eq!(result.stage, Stage::Ready);
    assert_eq!(phases, vec![LaunchPhase::SetupAssistant]);
    assert_eq!(prepared.record().restore, original_restore);
    assert_eq!(prepared.record().post_install_firmware_failures.len(), 1);
    drop(prepared);
    fixture.cleanup();
}

/// 监督循环必须在同一驱动上采样系统盘，再由状态机保存实际前进证据。
#[test]
fn p09_supervisor_samples_guest_disk_progress() {
    let fixture = Fixture::new("disk-progress");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let mut planner = FakeBootPlanner::new();
    let mut driver = FakeDriver::new(vec![])
        .with_exit_after(4)
        .with_disk_samples(vec![0, 2 * 1024 * 1024]);
    let settings = SupervisorSettings {
        poll_interval: Duration::from_millis(1),
        qmp_status_every: 1,
    };
    let outcome = crate::run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings,
    )
    .expect("run phase");
    assert!(matches!(
        outcome.decision,
        ExitDecision::RetryAvailable { .. }
    ));
    let watch = &prepared.record().restore.as_ref().unwrap().progress_watch;
    assert_eq!(watch.disk_written_bytes, Some(2 * 1024 * 1024));
    assert!(watch.last_progress_at.is_some());
    drop(prepared);
    fixture.cleanup();
}

/// 完整合成链路必须由状态机（而不是测试替身）产生 Ready；随后重开只能看到
/// Idle/Done，不会因为“日志看起来完整”而伪造安装成功。
#[test]
fn synthetic_flow_reaches_ready_then_reconciles() {
    let fixture = Fixture::new("flow");
    let (mut prepared, report) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    assert!(report.gates.media_execution_allowed);
    assert!(report.gates.prepare_allowed);
    assert!(!report.gates.digest_recheck_required);

    let mut media = FakeMedia::ok();
    let media_report = produce_media(
        &mut prepared,
        &mut media,
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    assert_eq!(media_report.stage, Stage::MediaReady);
    assert!(prepared.media_receipt().is_some());
    assert_eq!(prepared.record().stage, Stage::MediaReady);

    let mut planner = FakeBootPlanner::new();
    let mut factory = |phase: LaunchPhase| -> crate::Result<Box<dyn MachineDriver>> {
        let lines = match phase {
            LaunchPhase::Restore => vec![DEV_COMPLETE],
            LaunchPhase::FirstBoot => vec![FRAME_READY],
            LaunchPhase::SetupAssistant => vec![FRAME_READY, DESKTOP_READY],
        };
        Ok(Box::new(FakeDriver::new(lines).lines_at_exit()))
    };
    let settings = SupervisorSettings {
        poll_interval: Duration::from_millis(1),
        qmp_status_every: 0,
    };
    let mut progress_calls = 0u32;
    let drive = drive_until_settled(
        &mut prepared,
        None,
        &mut planner,
        &mut factory,
        &fixture.cancel,
        &mut |_| progress_calls += 1,
        &settings,
    )
    .expect("drive");
    assert_eq!(
        drive.stage,
        Stage::Ready,
        "retry={} decisions={:?} fault={:?} phases={:#?}",
        drive.retry_required,
        drive.decisions,
        drive.fault,
        drive.phases
    );
    assert_eq!(drive.phases.len(), 3);
    assert!(!drive.retry_required);
    assert!(progress_calls > 0);
    assert_eq!(prepared.record().stage, Stage::Ready);
    assert_eq!(
        prepared
            .record()
            .restore
            .as_ref()
            .map(|restore| restore.attempt),
        Some(1)
    );
    assert!(
        prepared
            .record()
            .restore
            .as_ref()
            .is_some_and(|restore| restore.completion.promoted)
    );

    drop(prepared);
    let reconciliation = reconcile(&fixture.machine_dir).expect("reconcile");
    assert!(
        matches!(
            reconciliation,
            Reconciliation::Idle {
                stage: Stage::Ready,
                ..
            }
        ),
        "unexpected reconciliation: {reconciliation:?}"
    );
    assert!(reconciliation.may_launch());

    fixture.cleanup();
}

/// 不完整日志不能推断成功：恢复进程退出但没有完成标记时，状态机必须给出
/// RetryAvailable，阶段不能变成 Ready。
#[test]
fn incomplete_serial_is_not_success() {
    let fixture = Fixture::new("incomplete");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");

    let mut planner = FakeBootPlanner::new();
    let mut driver = FakeDriver::new(vec![super::common::NO_MARKER]);
    let settings = SupervisorSettings {
        poll_interval: Duration::from_millis(1),
        qmp_status_every: 0,
    };
    let outcome = crate::run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings,
    )
    .expect("phase");
    assert!(
        matches!(
            outcome.decision,
            ExitDecision::RetryAvailable {
                phase: LaunchPhase::Restore
            }
        ),
        "unexpected decision: {:?}",
        outcome.decision
    );
    assert_ne!(prepared.record().stage, Stage::Ready);
    assert!(!prepared.record().stage.is_terminal_success());

    fixture.cleanup();
}

/// boot-plan 返回越界路径时必须拒绝，且状态回到可重试的 MediaReady，不留下
/// “Launching 但没有进程”的假运行态。
#[test]
fn boot_plan_path_escape_is_rejected_and_state_recovers() {
    let fixture = Fixture::new("escape");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");

    let mut planner = FakeBootPlanner::with_extra(vec![
        "-drive".to_owned(),
        "if=none,id=guest,format=raw,file=C:\\host\\outside\\outside.raw".to_owned(),
    ]);
    let mut driver = FakeDriver::new(vec![DEV_COMPLETE]);
    let settings = SupervisorSettings {
        poll_interval: Duration::from_millis(1),
        qmp_status_every: 0,
    };
    let error = crate::run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings,
    )
    .expect_err("path escape");
    assert_code(&error, taovm_restore::ErrorCode::PathEscape);
    assert_eq!(prepared.record().stage, Stage::MediaReady);
    assert!(
        prepared
            .record()
            .restore
            .as_ref()
            .is_none_or(|restore| !restore.process.is_active()),
        "aborted launch must not remain active"
    );

    fixture.cleanup();
}

/// P10：完整 drive 跨恢复→首次启动→设置助理时，同一个 ConsoleHub 必须为
/// 每个阶段分配更大的代次；新 Hub（重新开始任务）也由全局代次保证不复用 1。
#[test]
fn drive_with_console_advances_sessions_across_phases() {
    let fixture = Fixture::new("console-cross-phase");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let hub = crate::console::ConsoleHub::new();
    let mut planner = FakeBootPlanner::new();
    let mut sessions = Vec::new();
    let mut factory = |phase: LaunchPhase| -> crate::Result<Box<dyn MachineDriver>> {
        // 工厂调用发生在上一阶段结束、下一阶段 begin_session 之前。
        sessions.push(hub.status().session);
        let lines = match phase {
            LaunchPhase::Restore => vec![DEV_COMPLETE],
            LaunchPhase::FirstBoot => vec![FRAME_READY],
            LaunchPhase::SetupAssistant => vec![FRAME_READY, DESKTOP_READY],
        };
        Ok(Box::new(
            FakeDriver::new(lines).with_console().lines_at_exit(),
        ))
    };
    let settings = SupervisorSettings {
        poll_interval: Duration::from_millis(1),
        qmp_status_every: 0,
    };
    let drive = drive_until_settled_with_console(
        &mut prepared,
        None,
        &mut planner,
        &mut factory,
        &fixture.cancel,
        &mut |_| {},
        &settings,
        Some(&hub),
    )
    .expect("drive");
    assert_eq!(drive.stage, Stage::Ready, "decisions={:?}", drive.decisions);
    assert_eq!(drive.phases.len(), 3);
    assert_eq!(sessions.len(), 3);
    assert!(
        sessions[0] < sessions[1] && sessions[1] < sessions[2],
        "sessions must increase across phases: {sessions:?}"
    );
    assert!(
        hub.status().session > sessions[2],
        "final phase must own a new session: {:?} vs {:?}",
        hub.status().session,
        sessions
    );
    assert!(hub.status().ended.is_some(), "drive ends the last session");
    fixture.cleanup();
}

/// 同一尝试的回调也必须保留已提交的镜像映射下限，直到用户百分比再次超过它。
#[test]
fn p09_supervisor_callback_keeps_mapped_progress() {
    let fixture = Fixture::new("progress-callback");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let mut planner = FakeBootPlanner::new();
    let mut driver = FakeDriver::new(Vec::new()).with_serial_chunks(vec![
        "INSTALL STAGE step=restore_system_image elapsed=42 s image=installer.raw 100/400 MiB (25%)\nrestore-step-user-progress = 24\n",
        "restore-step-user-progress = 25\n",
        "restore-step-user-progress = 40\n",
    ]).with_exit_after(5);
    let settings = SupervisorSettings {
        poll_interval: Duration::from_millis(1),
        qmp_status_every: 0,
    };
    let mut observed = Vec::new();
    crate::run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut driver,
        &fixture.cancel,
        &mut |progress| observed.push(progress.clone()),
        &settings,
    )
    .expect("phase");
    assert!(
        observed
            .iter()
            .any(|progress| progress.user_percent == Some(24) && progress.percent == 39)
    );
    assert!(
        observed
            .iter()
            .any(|progress| progress.user_percent == Some(25) && progress.percent == 39)
    );
    assert!(
        observed
            .iter()
            .any(|progress| progress.user_percent == Some(40) && progress.percent == 40)
    );
    let values: Vec<_> = observed
        .iter()
        .map(|progress| progress.percent)
        .filter(|percent| *percent >= 0)
        .collect();
    assert!(
        values.windows(2).all(|pair| pair[0] <= pair[1]),
        "{values:?}"
    );
    fixture.cleanup();
}

/// 设置助理进入等待后，多轮普通串口观察必须持续发等待回调；桌面证据出现时
/// 则恢复真实就绪进度，避免等待文案遮住最终结果。
#[test]
fn p09_waiting_callback_survives_polls_until_desktop_ready() {
    let fixture = Fixture::new("waiting-callback");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let settings = SupervisorSettings {
        poll_interval: Duration::from_millis(1),
        qmp_status_every: 0,
    };
    let mut planner = FakeBootPlanner::new();
    let mut restore = FakeDriver::new(vec![DEV_COMPLETE]).lines_at_exit();
    crate::run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut restore,
        &fixture.cancel,
        &mut |_| {},
        &settings,
    )
    .expect("restore");
    let mut first_boot = FakeDriver::new(Vec::new())
        .with_serial_chunks(vec!["", FRAME_READY])
        .with_exit_after(2);
    let first_exit = crate::run_phase(
        &mut prepared,
        LaunchPhase::FirstBoot,
        None,
        &mut planner,
        &mut first_boot,
        &fixture.cancel,
        &mut |_| {},
        &settings,
    )
    .expect("first boot");
    assert_eq!(first_exit.decision, ExitDecision::LaunchSetupAssistant);
    assert_eq!(prepared.record().stage, Stage::SetupAssistant);
    let mut setup = FakeDriver::new(Vec::new())
        .with_serial_chunks(vec![
            "ReimsGraphics: present 1 shown, status 0\n",
            "HOST MEMORY guest=8192M\n",
            "ordinary telemetry\n",
            "RGFX: newUserClient from Finder[123]\n",
        ])
        .with_exit_after(6);
    let mut observed = Vec::new();
    let outcome = crate::run_phase(
        &mut prepared,
        LaunchPhase::SetupAssistant,
        None,
        &mut planner,
        &mut setup,
        &fixture.cancel,
        &mut |progress| observed.push(progress.clone()),
        &settings,
    )
    .expect("setup");
    assert_eq!(outcome.decision, ExitDecision::Ready);
    let start = observed
        .iter()
        .position(|progress| progress.phase_key == "waiting_for_user")
        .expect("waiting callback");
    let end = observed
        .iter()
        .position(|progress| progress.desktop_or_login_ready)
        .expect("ready callback");
    assert!(
        end >= start + 3,
        "need multiple running polls: {observed:?}"
    );
    assert!(
        observed[start..end]
            .iter()
            .all(|progress| progress.phase_key == "waiting_for_user" && progress.step.is_some())
    );
    assert_ne!(observed[end].phase_key, "waiting_for_user");
    fixture.cleanup();
}

/// 退出前只读扫描没有新字节时必须保留已解析的格式化步骤，不能把最后进度
/// 覆盖成默认 booting/None；无可靠百分比时保持 -1 而不是假 0%。
#[test]
fn supervisor_exit_scan_keeps_last_real_progress() {
    let fixture = Fixture::new("progress-exit-scan");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let mut planner = FakeBootPlanner::new();
    let mut driver = FakeDriver::new(vec![
        "STEP DETAIL installer: format media ms=299",
        "INSTALL PROGRESS step=format_media image=unknown rate=unknown eta=unknown elapsed=14 min",
        "HOST MEMORY free=15322M guest=16384M",
    ]);
    let settings = SupervisorSettings {
        poll_interval: Duration::from_millis(1),
        qmp_status_every: 0,
    };
    let mut observed = Vec::new();
    let outcome = crate::run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut driver,
        &fixture.cancel,
        &mut |progress| observed.push(progress.clone()),
        &settings,
    )
    .expect("phase");
    assert_eq!(
        outcome.report.last_progress_step.as_deref(),
        Some("format_media")
    );
    assert_eq!(outcome.report.last_progress_percent, -1);
    assert!(observed.iter().any(|progress| {
        progress.step.as_deref() == Some("format_media")
            && progress.phase_key == "formatting"
            && progress.percent == -1
    }));
    assert!(observed.last().is_some_and(|progress| {
        progress.step.as_deref() == Some("format_media")
            && progress.phase_key == "formatting"
            && progress.percent == -1
    }));
    fixture.cleanup();
}

/// P10：监督线程只借用 FakeDriver 的同一通道建立控制台会话，并按 2 ms
/// 轮询把最新帧发布给门面；客户端停止后仍走 P09 的停止/写回路径。
#[test]
fn supervisor_publishes_console_frames_from_the_same_driver_channel() {
    let fixture = Fixture::new("console-supervisor");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let hub = crate::console::ConsoleHub::new();
    let settings = SupervisorSettings {
        poll_interval: Duration::from_millis(2),
        qmp_status_every: 0,
    };
    let cancel = fixture.cancel.clone();
    let outcome = std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            let mut planner = FakeBootPlanner::new();
            let mut driver = FakeDriver::new(vec![FRAME_READY])
                .with_console()
                .with_exit_after(500);
            run_phase_with_console(
                &mut prepared,
                LaunchPhase::Restore,
                None,
                &mut planner,
                &mut driver,
                &cancel,
                &mut |_| {},
                &settings,
                Some(&hub),
            )
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let session = loop {
            let status = hub.status();
            if status.attached && status.session > 0 {
                break status.session;
            }
            assert!(Instant::now() < deadline, "console did not attach");
            std::thread::sleep(Duration::from_millis(2));
        };
        hub.watch(session).expect("watch");
        let frame = hub
            .wait_frame(session, 0, Duration::from_secs(5))
            .expect("wait frame")
            .expect("a frame from the same channel");
        assert_eq!((frame.marker.width, frame.marker.height), (16, 12));
        assert!(hub.status().absolute_pointer);
        cancel.cancel();
        handle.join().expect("supervisor thread").expect("phase")
    });
    assert!(
        !hub.status().attached,
        "phase end must close the console session"
    );
    assert!(
        matches!(
            outcome.decision,
            ExitDecision::Stopped | ExitDecision::RetryAvailable { .. } | ExitDecision::Failed
        ),
        "unexpected decision: {:?}",
        outcome.decision
    );
    fixture.cleanup();
}

/// 设置助理串口看到桌面后进入 Ready 终态；进程继续运行期间监督不能因终态
/// 无串口模式报错并跳过退出结算，进程真正退出后必须清理句柄并写回 Exited。
#[test]
fn ready_terminal_waits_for_exit_and_settles_without_tail_error() {
    let fixture = Fixture::new("ready-terminal");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let cleanup = Arc::new(AtomicUsize::new(0));
    let setup_cleanup = cleanup.clone();
    let mut planner = FakeBootPlanner::new();
    let mut factory = move |phase: LaunchPhase| -> crate::Result<Box<dyn MachineDriver>> {
        let driver = match phase {
            LaunchPhase::Restore => FakeDriver::new(vec![DEV_COMPLETE]).lines_at_exit(),
            LaunchPhase::FirstBoot => FakeDriver::new(vec![FRAME_READY]).lines_at_exit(),
            LaunchPhase::SetupAssistant => FakeDriver::new(vec![FRAME_READY, DESKTOP_READY])
                .with_exit_after(5)
                .with_cleanup_counter(setup_cleanup.clone()),
        };
        Ok(Box::new(driver) as Box<dyn MachineDriver>)
    };
    let settings = SupervisorSettings {
        poll_interval: Duration::from_millis(1),
        qmp_status_every: 0,
    };
    let drive = drive_until_settled(
        &mut prepared,
        None,
        &mut planner,
        &mut factory,
        &fixture.cancel,
        &mut |_| {},
        &settings,
    )
    .expect("Ready terminal must settle once process exits");
    assert_eq!(drive.stage, Stage::Ready);
    assert_eq!(drive.phases.len(), 3);
    assert!(drive.fault.is_none(), "unexpected fault: {:?}", drive.fault);
    assert!(drive.phases.iter().all(|phase| phase.cleaned_up));
    assert_eq!(
        cleanup.load(Ordering::SeqCst),
        1,
        "ready process must still be cleaned up once"
    );
    assert_eq!(prepared.record().stage, Stage::Ready);
    assert!(
        prepared
            .record()
            .post_install
            .as_ref()
            .is_some_and(|post| !post.process.is_active()),
        "after process exit Ready must not leave fake running"
    );
    fixture.cleanup();
}
