// @author kongweiguang
//!
//! 合成全流程：prepare → media → restore → first boot → setup assistant → ready，
//! 然后重开对账。所有运行时/介质/进程都是临时合成文件或脚本化替身。

use super::common::{
    DESKTOP_READY, DEV_COMPLETE, FRAME_READY, FakeBootPlanner, FakeDriver, FakeMedia, Fixture,
    assert_code,
};
use crate::driver::MachineDriver;
use crate::media::produce_media;
use crate::prepare::PreparedInstall;
use crate::reconcile::{Reconciliation, reconcile};
use crate::supervise::{
    SupervisorSettings, drive_until_settled, drive_until_settled_with_console,
    run_phase_with_console,
};
use std::time::{Duration, Instant};
use taovm_images::NoopProgress;
use taovm_restore::command::LaunchPhase;
use taovm_restore::state::{ExitDecision, Stage};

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
