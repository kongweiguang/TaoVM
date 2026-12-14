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
use crate::reconcile::{
    KnownProcessOwner, Reconciliation, abandon_unreconciled_launch_with_scan, reconcile,
};
use crate::supervise::{SupervisorSettings, drive_until_settled};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use taovm_images::NoopProgress;
use taovm_restore::Orchestrator;
use taovm_restore::command::LaunchPhase;
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::state::{ExitDecision, LaunchAck, Stage};
use taovm_restore::time::Timestamp;
use taovm_stambha::process::{ImageProcessCandidate, ImageProcessScan, ProcessIdentity};

fn settings() -> SupervisorSettings {
    SupervisorSettings {
        poll_interval: Duration::from_millis(1),
        qmp_status_every: 0,
    }
}

/// 未 ACK 的 Launching 不能被猜成已退出；用户显式放弃时必须先通过 permit，
/// 再由注入的进程事实决定是否存在可排除候选，且不会启动新进程。
#[test]
fn unacknowledged_launch_can_be_abandoned_only_with_matching_permit() {
    let (fixture, prepared) = prepared_fixture("abandon");
    drop(prepared);
    let permit = begin_launch(&fixture);
    let qemu = fixture.runtime_dir.join("qemu/bin/qemu-system-x86_64.exe");
    let wrong = uuid::Uuid::new_v4();
    let error = abandon_unreconciled_launch_with_scan(
        &fixture.machine_dir,
        &wrong.to_string(),
        &qemu,
        &[],
        &empty_scan,
    )
    .expect_err("wrong permit");
    assert_code(&error, taovm_restore::ErrorCode::LaunchNotReconciled);

    abandon_unreconciled_launch_with_scan(
        &fixture.machine_dir,
        &permit.to_string(),
        &qemu,
        &[],
        &empty_scan,
    )
    .expect("abandon");
    assert!(!launch_is_active(&fixture));

    fixture.cleanup();
}

/// 同映像未绑定、同名但映像不可读、进程表不可用都必须 fail closed，且不写回
/// 阶段；只有 PID + 启动时间 + 同一已知运行时能证明属于另一台机器时才能排除。
#[test]
fn abandon_is_fail_closed_unless_another_owner_is_proven() {
    let (fixture, prepared) = prepared_fixture("abandon-fail-closed");
    drop(prepared);
    let permit = begin_launch(&fixture);
    let qemu = fixture.runtime_dir.join("qemu/bin/qemu-system-x86_64.exe");
    let same_image = candidate(4242, 7, true, &qemu);
    let unreadable = candidate(4343, 8, false, &qemu);
    let permit_text = permit.to_string();

    let same_scan = |_: &Path| ImageProcessScan::Processes(vec![same_image.clone()]);
    let error = abandon_unreconciled_launch_with_scan(
        &fixture.machine_dir,
        &permit_text,
        &qemu,
        &[],
        &same_scan,
    )
    .expect_err("unowned same image");
    assert_code(&error, taovm_restore::ErrorCode::LaunchNotReconciled);
    assert!(launch_is_active(&fixture), "fail closed must not write");

    let unreadable_scan = |_: &Path| ImageProcessScan::Processes(vec![unreadable.clone()]);
    let error = abandon_unreconciled_launch_with_scan(
        &fixture.machine_dir,
        &permit_text,
        &qemu,
        &[],
        &unreadable_scan,
    )
    .expect_err("unreadable same-name process");
    assert_code(&error, taovm_restore::ErrorCode::LaunchNotReconciled);
    assert!(launch_is_active(&fixture));

    let unavailable = |_: &Path| ImageProcessScan::Unavailable {
        reason: "synthetic process table unavailable".to_owned(),
    };
    let error = abandon_unreconciled_launch_with_scan(
        &fixture.machine_dir,
        &permit_text,
        &qemu,
        &[],
        &unavailable,
    )
    .expect_err("unavailable process table");
    assert_code(&error, taovm_restore::ErrorCode::LaunchNotReconciled);
    assert!(launch_is_active(&fixture));

    let known = vec![KnownProcessOwner {
        pid: 4242,
        start_time: 7,
        runtime_image: qemu.clone(),
    }];
    abandon_unreconciled_launch_with_scan(
        &fixture.machine_dir,
        &permit_text,
        &qemu,
        &known,
        &same_scan,
    )
    .expect("known other machine owner");
    assert!(!launch_is_active(&fixture));

    fixture.cleanup();
}

/// 明确的空进程事实；测试不读取本机进程表。
fn empty_scan(_: &Path) -> ImageProcessScan {
    ImageProcessScan::Processes(Vec::new())
}

/// 构造一个合成候选；`same_image` 为 false 表示同名但映像不可读/路径不一致。
fn candidate(pid: u32, start_time: u64, same_image: bool, image: &Path) -> ImageProcessCandidate {
    ImageProcessCandidate {
        identity: ProcessIdentity {
            pid,
            start_time: Some(start_time),
            image_path: same_image.then(|| image.display().to_string()),
        },
        same_image,
    }
}

/// 在已准备夹具上持久化 Launching，返回 permit。
fn begin_launch(fixture: &Fixture) -> uuid::Uuid {
    let mut orchestrator = Orchestrator::open(&fixture.machine_dir).expect("orchestrator");
    orchestrator
        .begin_launch(LaunchPhase::Restore, Timestamp::now())
        .expect("begin launch")
        .permit
        .id
}

/// 读取夹具状态，确认放弃失败时进程仍是 Launching。
fn launch_is_active(fixture: &Fixture) -> bool {
    taovm_restore::store::read_prepared_state(&fixture.machine_dir)
        .expect("state")
        .expect("prepared")
        .record
        .restore
        .as_ref()
        .is_some_and(|restore| restore.process.is_active())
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
                // 安装器阶段不建立转发；ACK 里出现规则会被 InstallRecord::validate 拒绝。
                port_forwards: Vec::new(),
                port_check_passed: true,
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
