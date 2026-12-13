// @author kongweiguang
//!
//! 重开对账与取消语义。使用合成状态和脚本化驱动，不启动真实 QEMU。

use super::common::{
    DESKTOP_READY, DEV_COMPLETE, FRAME_READY, FakeBootPlanner, FakeDriver, FakeMedia, Fixture,
    NO_MARKER, assert_code,
};
use crate::RetryAuthorization;
use crate::media::produce_media;
use crate::prepare::PreparedInstall;
use crate::reconcile::{Reconciliation, abandon_unreconciled_launch, reconcile};
use crate::supervise::{SupervisorSettings, drive_until_settled};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use taovm_images::NoopProgress;
use taovm_restore::Orchestrator;
use taovm_restore::command::LaunchPhase;
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::state::{ExitDecision, LaunchAck, Stage};
use taovm_restore::time::Timestamp;

fn settings() -> SupervisorSettings {
    SupervisorSettings {
        poll_interval: Duration::from_millis(1),
        qmp_status_every: 0,
    }
}

/// 未 ACK 的 Launching 不能被猜成已退出；用户显式放弃时必须先通过 permit，
/// 再在系统进程表无受信 QEMU 时写回退出，且不会启动新进程。
#[test]
fn unacknowledged_launch_can_be_abandoned_only_with_matching_permit() {
    let (fixture, prepared) = prepared_fixture("abandon");
    drop(prepared);
    let permit = {
        let mut orchestrator = Orchestrator::open(&fixture.machine_dir).expect("orchestrator");
        orchestrator
            .begin_launch(LaunchPhase::Restore, Timestamp::now())
            .expect("begin launch")
            .permit
            .id
    };
    let qemu = fixture.runtime_dir.join("qemu/bin/qemu-system-x86_64.exe");
    let wrong = uuid::Uuid::new_v4();
    let error = abandon_unreconciled_launch(&fixture.machine_dir, &wrong.to_string(), &qemu, &[])
        .expect_err("wrong permit");
    assert_code(&error, taovm_restore::ErrorCode::LaunchNotReconciled);

    abandon_unreconciled_launch(&fixture.machine_dir, &permit.to_string(), &qemu, &[])
        .expect("abandon");
    let record = taovm_restore::store::read_prepared_state(&fixture.machine_dir)
        .expect("state")
        .expect("prepared")
        .record;
    let process = record
        .restore
        .as_ref()
        .expect("restore attempt")
        .process
        .clone();
    assert!(
        !process.is_active(),
        "unexpected process state: {process:?}"
    );
    assert!(!record.stage.is_terminal_success());

    fixture.cleanup();
}

fn prepared_fixture(prefix: &str) -> (Fixture, PreparedInstall) {
    let fixture = Fixture::new(prefix);
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    (fixture, prepared)
}

/// 没有活动进程时，重开只能得到 Idle；MediaReady 仍不是安装成功。
#[test]
fn idle_media_ready_is_not_installed() {
    let (fixture, prepared) = prepared_fixture("idle");
    drop(prepared);
    let reconciliation = reconcile(&fixture.machine_dir).expect("reconcile");
    match &reconciliation {
        Reconciliation::Idle {
            stage, media_ready, ..
        } => {
            assert_eq!(*stage, Stage::MediaReady);
            assert!(media_ready);
            assert!(!stage.is_terminal_success());
        }
        other => panic!("unexpected reconciliation: {other:?}"),
    }
    assert!(reconciliation.may_launch());
    fixture.cleanup();
}

/// `Launching` 没有 PID，重开不能猜它已退出，也不能再次启动。
#[test]
fn launching_requires_reconciliation_and_blocks_launch() {
    let (fixture, prepared) = prepared_fixture("launching");
    drop(prepared);
    {
        let mut orchestrator = Orchestrator::open(&fixture.machine_dir).expect("orchestrator");
        let spec = orchestrator
            .begin_launch(LaunchPhase::Restore, Timestamp::now())
            .expect("begin launch");
        assert_eq!(spec.phase, LaunchPhase::Restore);
    }
    let reconciliation = reconcile(&fixture.machine_dir).expect("reconcile");
    assert!(
        matches!(reconciliation, Reconciliation::Launching { .. }),
        "unexpected: {reconciliation:?}"
    );
    assert!(!reconciliation.may_launch());
    fixture.cleanup();
}

/// `Running` 但不是原 Child 句柄时，只能报告孤立进程；绝不按 PID 清理。
/// 这里用测试进程自身作为可证明“同一进程”的替身，不启动 QEMU。
#[test]
fn orphan_running_is_reported_without_killing_by_pid() {
    let (fixture, prepared) = prepared_fixture("orphan");
    drop(prepared);
    let layout = RecoveryLayout::open(&fixture.machine_dir).expect("layout");
    {
        let mut orchestrator = Orchestrator::open(&fixture.machine_dir).expect("orchestrator");
        let spec = orchestrator
            .begin_launch(LaunchPhase::Restore, Timestamp::now())
            .expect("begin launch");
        orchestrator
            .acknowledge_launch(LaunchAck {
                permit_id: spec.permit.id,
                pid: std::process::id(),
                started_at: Timestamp::now(),
                qemu_args_sha256: "b".repeat(64),
                qmp_socket: layout.qmp_socket(),
                process_start_time: taovm_stambha::process::ProcessIdentity::capture(
                    std::process::id(),
                )
                .start_time,
            })
            .expect("ack");
    }
    let reconciliation = reconcile(&fixture.machine_dir).expect("reconcile");
    assert!(
        matches!(reconciliation, Reconciliation::OrphanRunning { .. }),
        "unexpected: {reconciliation:?}"
    );
    assert!(!reconciliation.may_launch());
    fixture.cleanup();
}

/// 监督中的 QMP 丢失不能被当成成功；必须停止进程、写回退出并留下 fault。
#[test]
fn qmp_loss_stops_and_preserves_diagnosis() {
    let (fixture, mut prepared) = prepared_fixture("qmp-loss");
    let mut planner = FakeBootPlanner::new();
    let mut driver = FakeDriver::new(vec![NO_MARKER]).fail_qmp();
    let outcome = crate::run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &SupervisorSettings {
            poll_interval: Duration::from_millis(1),
            qmp_status_every: 1,
        },
    )
    .expect("phase");
    assert!(outcome.fault.is_some(), "QMP loss must be reported");
    assert_ne!(outcome.decision, ExitDecision::Ready);
    assert_ne!(prepared.record().stage, Stage::Ready);
    assert!(
        prepared
            .record()
            .restore
            .as_ref()
            .is_some_and(|restore| !restore.process.is_active()),
        "process must not remain active after QMP loss"
    );
    fixture.cleanup();
}

/// 恢复进程退出但没有完成标记：决策必须是重试，不能是 Ready。
#[test]
fn incomplete_log_never_becomes_ready() {
    let (fixture, mut prepared) = prepared_fixture("retry-not-ready");
    let mut planner = FakeBootPlanner::new();
    let mut driver = FakeDriver::new(vec![NO_MARKER]);
    let outcome = crate::run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
    )
    .expect("phase");
    assert!(matches!(
        outcome.decision,
        ExitDecision::RetryAvailable {
            phase: LaunchPhase::Restore
        }
    ));
    assert_ne!(prepared.record().stage, Stage::Ready);
    fixture.cleanup();
}

/// 重试必须有一张绑定下一尝试号的一次性授权；默认 drive 看到 RetryRestore
/// 不能自行启动第 2 次破坏性恢复。
#[test]
fn retry_requires_explicit_attempt_bound_grant() {
    let (fixture, mut prepared) = prepared_fixture("retry-auth");
    let mut planner = FakeBootPlanner::new();
    let mut driver = FakeDriver::new(vec![NO_MARKER]);
    let outcome = crate::run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
    )
    .expect("first attempt");
    assert!(matches!(
        outcome.decision,
        ExitDecision::RetryAvailable {
            phase: LaunchPhase::Restore
        }
    ));
    let next_attempt = prepared
        .record()
        .restore
        .as_ref()
        .expect("restore attempt")
        .attempt
        + 1;

    let spawns = Arc::new(AtomicUsize::new(0));
    let counter = spawns.clone();
    let mut factory = move |phase: LaunchPhase| -> crate::Result<Box<dyn crate::MachineDriver>> {
        let lines = match phase {
            LaunchPhase::Restore => vec![DEV_COMPLETE],
            LaunchPhase::FirstBoot => vec![FRAME_READY],
            LaunchPhase::SetupAssistant => vec![FRAME_READY, DESKTOP_READY],
        };
        Ok(Box::new(
            FakeDriver::new(lines)
                .lines_at_exit()
                .with_spawn_counter(counter.clone()),
        ))
    };
    let mut planner = FakeBootPlanner::new();
    let no_grant = drive_until_settled(
        &mut prepared,
        None,
        &mut planner,
        &mut factory,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
    )
    .expect("no grant drive");
    assert!(no_grant.retry_required);
    assert_eq!(spawns.load(Ordering::SeqCst), 0, "no spawn without grant");

    let stale = RetryAuthorization::explicit(
        fixture.machine_id,
        LaunchPhase::Restore,
        next_attempt + 1,
        Timestamp::now(),
    )
    .expect("stale grant");
    let mut planner = FakeBootPlanner::new();
    let error = drive_until_settled(
        &mut prepared,
        Some(&stale),
        &mut planner,
        &mut factory,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
    )
    .expect_err("stale attempt");
    assert_code(&error, taovm_restore::ErrorCode::RetryNotAllowed);
    assert_eq!(
        spawns.load(Ordering::SeqCst),
        0,
        "stale grant must not spawn"
    );

    let grant = RetryAuthorization::explicit(
        fixture.machine_id,
        LaunchPhase::Restore,
        next_attempt,
        Timestamp::now(),
    )
    .expect("retry grant");
    let mut planner = FakeBootPlanner::new();
    let drive = drive_until_settled(
        &mut prepared,
        Some(&grant),
        &mut planner,
        &mut factory,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
    )
    .expect("granted retry");
    assert_eq!(drive.stage, Stage::Ready);
    assert_eq!(spawns.load(Ordering::SeqCst), 3);
    fixture.cleanup();
}

/// 监督中的取消：先记录请求，再按句柄停止，最后状态机给出 Stopped；不能把
/// 取消包装成成功或失败。
#[test]
fn cancellation_records_then_stops() {
    let (fixture, mut prepared) = prepared_fixture("cancel");
    let mut planner = FakeBootPlanner::new();
    let mut driver = FakeDriver::new(vec![NO_MARKER]).cancel_on_first_poll();
    let outcome = crate::run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
    )
    .expect("phase");
    assert_eq!(outcome.decision, ExitDecision::Stopped);
    assert!(
        prepared
            .record()
            .restore
            .as_ref()
            .is_some_and(|restore| restore.user_stopped)
    );
    fixture.cleanup();
}

/// 启动前已取消：介质校验阶段就返回 Cancelled，阶段仍是 MediaReady，不留下
/// Launching/permit。
#[test]
fn pre_cancelled_launch_does_not_create_a_permit() {
    let (fixture, mut prepared) = prepared_fixture("pre-cancel");
    let mut planner = FakeBootPlanner::new();
    let mut driver = FakeDriver::new(vec![NO_MARKER]);
    let error = crate::run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut driver,
        &super::common::cancelled(),
        &mut |_| {},
        &settings(),
    )
    .expect_err("cancelled");
    assert_eq!(error.code(), taovm_restore::ErrorCode::Cancelled);
    assert_eq!(prepared.record().stage, Stage::MediaReady);
    assert!(
        prepared
            .record()
            .restore
            .as_ref()
            .is_none_or(|restore| restore.process.permit_id().is_none())
    );
    fixture.cleanup();
}
