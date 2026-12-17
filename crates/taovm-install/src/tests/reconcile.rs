// @author kongweiguang
//!
//! 重开对账与取消语义。使用合成状态、注入的进程事实和脚本化驱动，
//! 不启动或查询真实 QEMU 进程。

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

/// 只用模拟驱动推进阶段，供状态读取测试构造经过真实状态机的 P09 记录。
fn ready_revision_fixture(stage: Stage) -> Fixture {
    let fixture = Fixture::new(stage.as_str());
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).unwrap();
    if stage != Stage::Prepared {
        produce_media(
            &mut prepared,
            &mut FakeMedia::ok(),
            &fixture.cancel,
            &mut NoopProgress,
        )
        .unwrap();
    }
    let phases = [
        (LaunchPhase::Restore, DEV_COMPLETE),
        (LaunchPhase::FirstBoot, FRAME_READY),
        (LaunchPhase::SetupAssistant, DESKTOP_READY),
    ];
    let phase_count = match stage {
        Stage::Prepared | Stage::Restoring => 0,
        Stage::SetupAssistant => 2,
        Stage::Ready => 3,
        _ => panic!("unexpected fixture stage {stage:?}"),
    };
    let mut planner = FakeBootPlanner::new();
    for (phase, evidence) in phases.into_iter().take(phase_count) {
        crate::run_phase(
            &mut prepared,
            phase,
            None,
            &mut planner,
            &mut FakeDriver::new(vec![evidence]).lines_at_exit(),
            &fixture.cancel,
            &mut |_| {},
            &settings(),
        )
        .unwrap();
    }
    if stage == Stage::Restoring {
        prepared
            .orchestrator_mut()
            .begin_launch(LaunchPhase::Restore, Timestamp::now())
            .unwrap();
    }
    assert_eq!(prepared.record().stage, stage);
    drop(prepared);
    fixture
}

/// 模拟 P04 保存端口并推进修订。恢复目录及其历史快照保持原状。
fn save_port_projection(fixture: &Fixture) {
    let path = fixture.machine_dir.join("machine.json");
    let mut projection: serde_json::Value =
        taovm_restore::fsx::read_json(&path, 64 * 1024).unwrap();
    let machine = &mut projection["machine"];
    machine["revision"] = serde_json::json!(machine["revision"].as_u64().unwrap() + 4);
    machine["spec"]["port_forwards"] = serde_json::json!([{"host_port": 42222, "guest_port": 22}]);
    taovm_restore::fsx::write_json_atomic(&path, &projection).unwrap();
}

/// Ready 回读保留状态字节，与严格核对快照的安装执行入口使用不同门禁。
#[test]
fn ready_revision_after_port_save_stays_ready() {
    use taovm_restore::state::NextAction;
    use taovm_restore::store::{PreparedProjection, read_prepared_state};

    let fixture = ready_revision_fixture(Stage::Ready);
    let state_path = fixture.machine_dir.join("recovery/restore-state.json");
    let before = std::fs::read(&state_path).unwrap();
    save_port_projection(&fixture);
    let result = crate::reconcile::reconcile_with_probe(&fixture.machine_dir, &|_| {
        panic!("settled Ready must not probe a process")
    })
    .unwrap();
    assert!(matches!(
        result,
        Reconciliation::Idle {
            stage: Stage::Ready,
            next_action: NextAction::Done {
                stage: Stage::Ready
            },
            ..
        }
    ));
    let status = read_prepared_state(&fixture.machine_dir).unwrap().unwrap();
    assert_eq!(status.projection, PreparedProjection::Current);
    assert_eq!(status.record.stage, Stage::Ready);
    assert_eq!(std::fs::read(state_path).unwrap(), before);
    let error = Orchestrator::open(&fixture.machine_dir).unwrap_err();
    assert_code(&error, taovm_restore::ErrorCode::P04RevisionChanged);
    fixture.cleanup();
}

/// Ready 可以先于 QEMU 退出。对账在确认进程消失后结算退出，保留终态和历史快照。
#[test]
fn ready_revision_reconciliation_settles_remaining_process() {
    use taovm_restore::state::ProcessState;
    use taovm_restore::store::{read_prepared_state, state_path};

    let fixture = ready_revision_fixture(Stage::Ready);
    let mut record = read_prepared_state(&fixture.machine_dir)
        .unwrap()
        .unwrap()
        .record;
    record.post_install.as_mut().unwrap().process = ProcessState::Running {
        permit_id: uuid::Uuid::new_v4(),
        pid: 4242,
        started_at: Timestamp::now(),
        process_start_time: Some(1),
    };
    taovm_restore::fsx::write_json_atomic(&state_path(&fixture.machine_dir), &record).unwrap();
    save_port_projection(&fixture);

    let result = crate::reconcile::reconcile_with_probe(&fixture.machine_dir, &|pid| {
        assert_eq!(pid, 4242);
        taovm_stambha::process::ProcessProbe::NotRunning
    })
    .unwrap();
    assert!(matches!(
        result,
        Reconciliation::ProcessGone {
            decision: ExitDecision::Ready,
            ..
        }
    ));
    let settled = read_prepared_state(&fixture.machine_dir)
        .unwrap()
        .unwrap()
        .record;
    assert_eq!(settled.stage, Stage::Ready);
    assert_eq!(settled.p04, record.p04);
    assert!(matches!(
        settled.post_install.unwrap().process,
        ProcessState::Exited { .. }
    ));
    fixture.cleanup();
}

/// 准备中、恢复中和设置助理都仍需要采纳时的同一份 P04 投影。
#[test]
fn ready_revision_exception_does_not_apply_before_ready() {
    for stage in [Stage::Prepared, Stage::Restoring, Stage::SetupAssistant] {
        let fixture = ready_revision_fixture(stage);
        save_port_projection(&fixture);
        let error = crate::reconcile::reconcile_with_probe(&fixture.machine_dir, &|_| {
            panic!("projection change must be rejected before probing")
        })
        .unwrap_err();
        assert_code(&error, taovm_restore::ErrorCode::P04RevisionChanged);
        let error = Orchestrator::open(&fixture.machine_dir).unwrap_err();
        assert_code(&error, taovm_restore::ErrorCode::P04RevisionChanged);
        fixture.cleanup();
    }
}

/// 拷入另一台机器的 Ready 记录或快照绑定时，两条状态回读路径都拒绝该身份。
#[test]
fn ready_revision_rejects_foreign_machine_identity() {
    use taovm_restore::store::read_prepared_state;

    let fixture = ready_revision_fixture(Stage::Ready);
    save_port_projection(&fixture);
    let path = fixture.machine_dir.join("recovery/restore-state.json");
    let record: taovm_restore::state::InstallRecord =
        taovm_restore::fsx::read_json(&path, 1024 * 1024).unwrap();
    for wrong_record_id in [false, true] {
        let mut foreign = record.clone();
        foreign.p04.machine_id = uuid::Uuid::new_v4();
        if wrong_record_id {
            foreign.machine_id = foreign.p04.machine_id;
        }
        taovm_restore::fsx::write_json_atomic(&path, &foreign).unwrap();
        let error = read_prepared_state(&fixture.machine_dir).unwrap_err();
        assert_code(&error, taovm_restore::ErrorCode::P04MachineMismatch);
        let error = crate::reconcile::reconcile_with_probe(&fixture.machine_dir, &|_| {
            panic!("foreign machine must be rejected before probing")
        })
        .unwrap_err();
        assert_code(&error, taovm_restore::ErrorCode::P04MachineMismatch);
    }
    fixture.cleanup();
}

/// 生成两次失败和第三次已确认启动的设置助理，模拟工作台离开时仍记录 Running。
fn third_setup_assistant_attempt() -> (Fixture, PreparedInstall) {
    let (fixture, mut prepared) = prepared_fixture("third-setup-interrupted");
    let mut planner = FakeBootPlanner::new();
    for (phase, evidence) in [
        (LaunchPhase::Restore, DEV_COMPLETE),
        (LaunchPhase::FirstBoot, FRAME_READY),
    ] {
        crate::run_phase(
            &mut prepared,
            phase,
            None,
            &mut planner,
            &mut FakeDriver::new(vec![evidence]).lines_at_exit(),
            &fixture.cancel,
            &mut |_| {},
            &settings(),
        )
        .expect("reach Setup Assistant on the restored disk");
    }
    for attempt in 1..=3 {
        let orchestrator = prepared.orchestrator_mut();
        let spec = orchestrator
            .begin_launch(LaunchPhase::SetupAssistant, Timestamp::now())
            .expect("launch setup");
        assert_eq!(spec.attempt, attempt);
        orchestrator
            .acknowledge_launch(LaunchAck {
                permit_id: spec.permit.id,
                pid: 4242,
                started_at: Timestamp::now(),
                qemu_args_sha256: spec.boot_plan_command.fingerprint(),
                qmp_socket: spec.qemu.qmp_socket.clone(),
                process_start_time: Some(1),
                port_forwards: Vec::new(),
                port_check_passed: true,
            })
            .expect("record acknowledged launch");
        if attempt < 3 {
            let (progress, offset) = orchestrator.read_serial_tail().expect("serial tail");
            assert_eq!(
                orchestrator
                    .on_process_exit(Some(1), &progress, offset, Timestamp::now())
                    .unwrap(),
                ExitDecision::RetryAvailable {
                    phase: LaunchPhase::SetupAssistant
                }
            );
        }
    }
    (fixture, prepared)
}

/// 重开结算第三次设置助理残留的 Running，继续使用原系统盘和同一阶段。
#[test]
fn third_setup_assistant_attempt_reopens_and_continues_on_original_disk() {
    let (fixture, prepared) = third_setup_assistant_attempt();
    let original_restore = prepared.record().restore.clone();
    let original_media = prepared.media_receipt().unwrap().clone();
    let restored_disk = original_media.paths().system_raw;
    drop(prepared);
    use taovm_stambha::process::ProcessProbe;
    assert!(matches!(
        crate::reconcile::reconcile_with_probe(&fixture.machine_dir, &|_| {
            ProcessProbe::Unavailable {
                reason: "synthetic probe denial".to_owned(),
            }
        })
        .unwrap(),
        Reconciliation::Unknown { .. },
    ));
    assert!(matches!(
        crate::reconcile::reconcile_with_probe(&fixture.machine_dir, &|_| ProcessProbe::NotRunning)
            .expect("settle lost child"),
        Reconciliation::ProcessGone {
            decision: ExitDecision::Stopped,
            ..
        },
    ));
    let mut reopened = Orchestrator::open(&fixture.machine_dir).expect("reopen settled state");
    assert_eq!(reopened.record().stage, Stage::SetupAssistant);
    let post = reopened.record().post_install.as_ref().unwrap();
    assert!(matches!(
        post.process,
        taovm_restore::state::ProcessState::Exited {
            exit_code: None,
            ..
        }
    ));
    assert_eq!(post.attempt, 3);
    assert!(matches!(
        reopened.next_action().unwrap(),
        taovm_restore::state::NextAction::RetrySetupAssistant
    ));
    let resumed = reopened
        .begin_launch(LaunchPhase::SetupAssistant, Timestamp::now())
        .expect("continue the same stage");
    assert_eq!(resumed.attempt, 4);
    assert_eq!(resumed.phase, LaunchPhase::SetupAssistant);
    assert!(
        resumed
            .boot_plan_command
            .args
            .iter()
            .any(|arg| arg == "--boot-volume")
    );
    assert!(
        !resumed
            .boot_plan_command
            .args
            .iter()
            .any(|arg| arg == "--usb-image")
    );
    assert!(
        resumed
            .boot_plan_command
            .args
            .windows(2)
            .any(|pair| { pair[0] == "--disk" && Path::new(&pair[1]) == restored_disk.as_path() })
    );
    assert_eq!(reopened.record().restore, original_restore);
    assert_eq!(reopened.record().media.as_ref(), Some(&original_media));
    drop(reopened);
    fixture.cleanup();
}

/// 串口文件已不可读且进程确定退出时，按原偏移结算。明确的固件失败仍保留。
#[test]
fn third_setup_assistant_attempt_with_unreadable_serial_keeps_saved_evidence() {
    use taovm_stambha::process::ProcessProbe;

    for failed in [false, true] {
        let (fixture, mut prepared) = third_setup_assistant_attempt();
        let serial = prepared.layout().serial_log();
        if failed {
            use std::io::Write;
            std::fs::OpenOptions::new()
                .append(true)
                .open(&serial)
                .unwrap()
                .write_all(b"STELA FATAL synthetic firmware failure\n")
                .unwrap();
            prepared
                .orchestrator_mut()
                .poll_serial(Timestamp::now())
                .unwrap();
        }
        std::fs::remove_file(&serial).unwrap();
        drop(prepared);
        let result = crate::reconcile::reconcile_with_probe(&fixture.machine_dir, &|_| {
            ProcessProbe::NotRunning
        })
        .expect("settle exited child without new serial evidence");
        assert!(matches!(result, Reconciliation::ProcessGone { .. }));
        let reopened = Orchestrator::open(&fixture.machine_dir).unwrap();
        assert!(
            !reopened
                .record()
                .post_install
                .as_ref()
                .unwrap()
                .process
                .is_active()
        );
        if failed {
            assert!(matches!(
                reopened.next_action().unwrap(),
                taovm_restore::state::NextAction::NeedsUserDecision { .. }
            ));
            assert_eq!(
                reopened.record().last_error.as_ref().unwrap().code,
                taovm_restore::ErrorCode::FirmwareFatal
            );
        } else {
            assert!(matches!(
                reopened.next_action().unwrap(),
                taovm_restore::state::NextAction::RetrySetupAssistant
            ));
        }
        drop(reopened);
        fixture.cleanup();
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

/// 放弃未确认的首次启动时，即便最终首帧没有换行，也要先按首次启动结算，
/// 不能提前把状态改成设置助理后误判退出阶段。
#[test]
fn p09_abandon_first_boot_reads_unterminated_frame_before_settlement() {
    let (fixture, mut prepared) = prepared_fixture("abandon-frame-tail");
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
        &settings(),
    )
    .expect("restore");
    let spec = prepared
        .orchestrator_mut()
        .begin_launch(LaunchPhase::FirstBoot, Timestamp::now())
        .expect("first boot launch");
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(prepared.layout().serial_log())
        .expect("serial");
    file.write_all(FRAME_READY.as_bytes())
        .expect("unterminated frame");
    drop(file);
    drop(prepared);
    let qemu = fixture.runtime_dir.join("qemu/bin/qemu-system-x86_64.exe");
    let decision = abandon_unreconciled_launch_with_scan(
        &fixture.machine_dir,
        &spec.permit.id.to_string(),
        &qemu,
        &[],
        &empty_scan,
    )
    .expect("abandon");
    assert_eq!(decision, ExitDecision::LaunchSetupAssistant);
    let reopened = Orchestrator::open(&fixture.machine_dir).expect("reopen");
    assert_eq!(reopened.record().stage, Stage::SetupAssistant);
    assert!(
        !reopened
            .record()
            .post_install
            .as_ref()
            .unwrap()
            .process
            .is_active()
    );
    drop(reopened);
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

/// 构造标准恢复夹具：FDR 拒绝只在非开发模式分类，因此介质回执也必须与标准
/// 授权一致，不能拿开发恢复夹具冒充真实标准恢复失败路径。
fn prepared_standard_fixture(prefix: &str) -> (Fixture, PreparedInstall) {
    let fixture = Fixture::new(prefix);
    let mut request = fixture.request();
    request.authorization = fixture.authorization(crate::RestoreMode::Standard);
    let (mut prepared, _) = PreparedInstall::prepare(request).expect("prepare standard restore");
    produce_media(
        &mut prepared,
        &mut FakeMedia::standard(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("standard media");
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
    let original = outcome.fault.as_ref().unwrap();
    assert_eq!(
        prepared
            .record()
            .last_error
            .as_ref()
            .map(|error| error.code),
        Some(original.code)
    );
    assert_eq!(
        prepared
            .record()
            .last_error
            .as_ref()
            .map(|error| &error.message),
        Some(&original.message)
    );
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
fn p09_cancel_reopen_requires_attempt_bound_retry_grant() {
    let (fixture, mut prepared) = prepared_fixture("cancel-reopen-retry");
    let mut planner = FakeBootPlanner::new();
    let mut first = FakeDriver::new(vec![NO_MARKER]).cancel_on_first_poll();
    let outcome = crate::run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut first,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
    )
    .expect("cancel first attempt");
    assert_eq!(outcome.decision, ExitDecision::Stopped);
    drop(prepared);
    let request = fixture.request();
    let (mut reopened, _) = PreparedInstall::open(
        &fixture.machine_dir,
        request.authorization,
        request.options,
        Some(request.host),
        request.catalog_trust,
    )
    .expect("reopen");
    let fresh_cancel = crate::InstallCancelToken::new();
    let spawns = Arc::new(AtomicUsize::new(0));
    let count = spawns.clone();
    let mut factory = move |_| -> crate::Result<Box<dyn crate::MachineDriver>> {
        Ok(Box::new(
            FakeDriver::new(vec![NO_MARKER]).with_spawn_counter(count.clone()),
        ))
    };
    let report = drive_until_settled(
        &mut reopened,
        None,
        &mut planner,
        &mut factory,
        &fresh_cancel,
        &mut |_| {},
        &settings(),
    )
    .expect("without retry grant");
    assert!(report.retry_required);
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    let grant = RetryAuthorization::explicit(
        fixture.machine_id,
        LaunchPhase::Restore,
        2,
        Timestamp::now(),
    )
    .expect("grant");
    let report = drive_until_settled(
        &mut reopened,
        Some(&grant),
        &mut planner,
        &mut factory,
        &fresh_cancel,
        &mut |_| {},
        &settings(),
    )
    .expect("authorized retry");
    assert!(report.retry_required);
    assert_eq!(spawns.load(Ordering::SeqCst), 1);
    drop(reopened);
    fixture.cleanup();
}

/// 取消使用显式停止结果，不能把用户停止包装成成功或失败。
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

/// 分片 FDR 拒绝在换行补齐或进程退出无换行时都必须进入失败并回收合成进程。
#[test]
fn p09_fragmented_fdr_failure_settles_with_and_without_final_newline() {
    for (suffix, exit_after) in [(" SCRT failed\n", 4), (" SCRT failed", 2)] {
        let (fixture, mut prepared) = prepared_standard_fixture("fragmented-fdr");
        let mut planner = FakeBootPlanner::new();
        let cleanup = Arc::new(AtomicUsize::new(0));
        let mut driver = FakeDriver::new(Vec::new())
            .with_serial_chunks(vec!["GUEST| DeviceAuth get", suffix])
            .with_exit_after(exit_after)
            .with_cleanup_counter(cleanup.clone());
        let mut observed = Vec::new();
        let outcome = crate::run_phase(
            &mut prepared,
            LaunchPhase::Restore,
            None,
            &mut planner,
            &mut driver,
            &fixture.cancel,
            &mut |progress| observed.push(progress.clone()),
            &settings(),
        )
        .expect("fragmented FDR failure settles");
        assert_eq!(outcome.decision, ExitDecision::Failed);
        assert!(outcome.fault.is_none(), "{:?}", outcome.fault);
        assert_eq!(cleanup.load(Ordering::SeqCst), 1);
        assert!(
            observed
                .first()
                .is_some_and(|progress| !progress.fdr_denied)
        );
        assert!(observed.last().is_some_and(|progress| progress.fdr_denied));
        assert_eq!(prepared.record().stage, Stage::Failed);
        assert_eq!(
            prepared
                .record()
                .last_error
                .as_ref()
                .map(|error| error.code),
            Some(taovm_restore::ErrorCode::FdrDenied)
        );
        assert!(matches!(
            prepared.next_action().expect("next action"),
            taovm_restore::state::NextAction::NeedsUserDecision { .. }
        ));
        drop(prepared);
        let reopened = Orchestrator::open(&fixture.machine_dir).expect("reopen");
        assert_eq!(reopened.record().stage, Stage::Failed);
        assert!(
            !reopened
                .record()
                .restore
                .as_ref()
                .unwrap()
                .process
                .is_active()
        );
        drop(reopened);
        fixture.cleanup();
    }
}

/// 首帧先持久化、首次启动进程之后消失时，重开对账仍按原启动阶段续接。
#[test]
fn p09_review_reconcile_first_boot_after_frame_continues_setup() {
    let (fixture, mut prepared) = prepared_fixture("first-frame-gone");
    let mut planner = FakeBootPlanner::new();
    let mut restore = FakeDriver::new(vec![DEV_COMPLETE]).lines_at_exit();
    let restored = crate::run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut restore,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
    )
    .expect("restore");
    assert_eq!(restored.decision, ExitDecision::LaunchFirstBoot);
    let spec = prepared
        .orchestrator_mut()
        .begin_launch(LaunchPhase::FirstBoot, Timestamp::now())
        .expect("first boot");
    prepared
        .orchestrator_mut()
        .acknowledge_launch(LaunchAck {
            permit_id: spec.permit.id,
            pid: 4242,
            started_at: Timestamp::now(),
            qemu_args_sha256: spec.boot_plan_command.fingerprint(),
            qmp_socket: spec.qemu.qmp_socket.clone(),
            process_start_time: Some(1),
            port_forwards: Vec::new(),
            port_check_passed: true,
        })
        .expect("ack");
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(prepared.layout().serial_log())
        .unwrap();
    file.write_all(b"ReimsGraphics: present 1 shown, status 0\n")
        .unwrap();
    drop(file);
    prepared
        .orchestrator_mut()
        .poll_serial(Timestamp::now())
        .expect("frame");
    assert_eq!(prepared.record().stage, Stage::SetupAssistant);
    drop(prepared);
    let probe = |_: u32| taovm_stambha::process::ProcessProbe::NotRunning;
    let result =
        crate::reconcile::reconcile_with_probe(&fixture.machine_dir, &probe).expect("reconcile");
    assert!(
        matches!(result, Reconciliation::ProcessGone { ref phase, decision: ExitDecision::LaunchSetupAssistant, .. } if phase == "first_boot")
    );
    let reopened = Orchestrator::open(&fixture.machine_dir).expect("reopen");
    assert!(matches!(
        reopened.next_action().unwrap(),
        taovm_restore::state::NextAction::LaunchSetupAssistant
    ));
    drop(reopened);
    fixture.cleanup();
}

/// 先出现通用 AMR 拒绝、停止期间补入 FDR 证据时，终态须保留更具体原因。
#[test]
fn p09_review_terminal_tail_refines_refusal_to_fdr() {
    let (fixture, mut prepared) = prepared_standard_fixture("terminal-tail-fdr");
    let mut planner = FakeBootPlanner::new();
    let cleanup = Arc::new(AtomicUsize::new(0));
    let mut driver = FakeDriver::new(vec!["AMRError: 53"])
        .with_tail_on_stop("GUEST| DeviceAuth get SCRT failed")
        .with_cleanup_counter(cleanup.clone());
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
    .expect("settle");
    assert_eq!(outcome.decision, ExitDecision::Failed);
    assert!(outcome.fault.is_none());
    assert_eq!(cleanup.load(Ordering::SeqCst), 1);
    assert_eq!(
        prepared.record().last_error.as_ref().map(|d| d.code),
        Some(taovm_restore::ErrorCode::FdrDenied),
        "progress={:?}, report={:?}",
        prepared.record().last_progress(),
        outcome.report
    );
    assert!(prepared.record().last_progress().unwrap().fdr_denied);
    assert!(
        !prepared
            .record()
            .restore
            .as_ref()
            .unwrap()
            .process
            .is_active()
    );
    drop(prepared);
    let reopened = Orchestrator::open(&fixture.machine_dir).expect("reopen");
    assert_eq!(
        reopened.record().last_error.as_ref().unwrap().code,
        taovm_restore::ErrorCode::FdrDenied
    );
    drop(reopened);
    fixture.cleanup();
}

/// 拒绝先到、完整传输中断证据在停止期间到达时，只开放用户显式重试。
#[test]
fn p09_review_terminal_tail_can_refine_transfer_without_automatic_retry() {
    let (fixture, mut prepared) = prepared_standard_fixture("terminal-tail-transfer");
    let mut planner = FakeBootPlanner::new();
    let mut driver = FakeDriver::new(vec!["GUEST| INSTALL REFUSED: transfer interrupted"])
        .with_tail_on_stop(
            "GUEST| Transfer: incomplete - received 10 bytes\nGUEST| failed to install splat\n",
        );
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
    .expect("settle");
    assert_eq!(
        outcome.decision,
        ExitDecision::RetryAvailable {
            phase: LaunchPhase::Restore
        }
    );
    assert_eq!(prepared.record().stage, Stage::Restoring);
    assert!(matches!(
        prepared.next_action().unwrap(),
        taovm_restore::state::NextAction::RetryRestore
    ));
    assert!(
        !prepared
            .record()
            .restore
            .as_ref()
            .unwrap()
            .process
            .is_active()
    );
    fixture.cleanup();
}

/// 取消发生在失败已持久化之后时，退出结算仍须保留原始失败而非报告成功。
#[test]
fn p09_review_cancel_after_failure_keeps_terminal_diagnostic() {
    let (fixture, mut prepared) = prepared_standard_fixture("cancel-after-failure");
    let spec = prepared
        .orchestrator_mut()
        .begin_launch(LaunchPhase::Restore, Timestamp::now())
        .expect("launch");
    prepared
        .orchestrator_mut()
        .acknowledge_launch(LaunchAck {
            permit_id: spec.permit.id,
            pid: 4242,
            started_at: Timestamp::now(),
            qemu_args_sha256: spec.boot_plan_command.fingerprint(),
            qmp_socket: spec.qemu.qmp_socket.clone(),
            process_start_time: None,
            port_forwards: Vec::new(),
            port_check_passed: true,
        })
        .expect("ack");
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(prepared.layout().serial_log())
        .unwrap();
    file.write_all(b"GUEST| DeviceAuth get SCRT failed\n")
        .unwrap();
    drop(file);
    let progress = prepared
        .orchestrator_mut()
        .poll_serial(Timestamp::now())
        .expect("failure");
    assert_eq!(prepared.record().stage, Stage::Failed);
    prepared
        .orchestrator_mut()
        .mark_user_stopped(Timestamp::now())
        .expect("cancel");
    let serial_bytes = prepared.orchestrator_mut().serial_size().unwrap();
    let decision = prepared
        .orchestrator_mut()
        .on_process_exit(Some(1), &progress, serial_bytes, Timestamp::now())
        .expect("settle");
    assert_eq!(decision, ExitDecision::Failed);
    assert_eq!(
        prepared.record().last_error.as_ref().unwrap().code,
        taovm_restore::ErrorCode::FdrDenied
    );
    assert!(
        !prepared
            .record()
            .restore
            .as_ref()
            .unwrap()
            .process
            .is_active()
    );
    fixture.cleanup();
}

/// 已有失败证据且原进程可安全放弃时，损坏的合成串口不能阻止退出写回。
#[test]
fn p09_review_abandon_terminal_with_truncated_serial_settles() {
    let (fixture, mut prepared) = prepared_standard_fixture("terminal-truncated");
    let spec = prepared
        .orchestrator_mut()
        .begin_launch(LaunchPhase::Restore, Timestamp::now())
        .expect("launch");
    prepared
        .orchestrator_mut()
        .acknowledge_launch(LaunchAck {
            permit_id: spec.permit.id,
            pid: 4242,
            started_at: Timestamp::now(),
            qemu_args_sha256: spec.boot_plan_command.fingerprint(),
            qmp_socket: spec.qemu.qmp_socket.clone(),
            process_start_time: None,
            port_forwards: Vec::new(),
            port_check_passed: true,
        })
        .expect("ack");
    use std::io::Write;
    let serial = prepared.layout().serial_log();
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&serial)
        .expect("serial");
    file.write_all(b"GUEST| DeviceAuth get SCRT failed\n")
        .expect("failure");
    drop(file);
    prepared
        .orchestrator_mut()
        .poll_serial(Timestamp::now())
        .expect("poll");
    assert_eq!(prepared.record().stage, Stage::Failed);
    std::fs::write(&serial, b"").expect("truncate synthetic serial");
    drop(prepared);
    let qemu = fixture.runtime_dir.join("qemu/bin/qemu-system-x86_64.exe");
    let decision = abandon_unreconciled_launch_with_scan(
        &fixture.machine_dir,
        &spec.permit.id.to_string(),
        &qemu,
        &[],
        &empty_scan,
    )
    .expect("settle terminal despite unreadable tail");
    assert_eq!(decision, ExitDecision::Failed);
    let reopened = Orchestrator::open(&fixture.machine_dir).expect("reopen");
    assert_eq!(
        reopened.record().last_error.as_ref().unwrap().code,
        taovm_restore::ErrorCode::FdrDenied
    );
    assert!(
        !reopened
            .record()
            .restore
            .as_ref()
            .unwrap()
            .process
            .is_active()
    );
    drop(reopened);
    fixture.cleanup();
}

/// 对账仅在进程消失且已有终态证据时容忍缺失/截断日志；活动阶段仍必须报错。
#[test]
fn p09_review_gone_process_terminal_unreadable_log_settles_only_terminal() {
    for (terminal, missing) in [(true, false), (true, true), (false, false)] {
        let (fixture, mut prepared) = prepared_standard_fixture("gone-tail");
        let spec = prepared
            .orchestrator_mut()
            .begin_launch(LaunchPhase::Restore, Timestamp::now())
            .expect("launch");
        prepared
            .orchestrator_mut()
            .acknowledge_launch(LaunchAck {
                permit_id: spec.permit.id,
                pid: 4242,
                started_at: Timestamp::now(),
                qemu_args_sha256: spec.boot_plan_command.fingerprint(),
                qmp_socket: spec.qemu.qmp_socket.clone(),
                process_start_time: Some(1),
                port_forwards: Vec::new(),
                port_check_passed: true,
            })
            .expect("ack");
        use std::io::Write;
        let serial = prepared.layout().serial_log();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&serial)
            .expect("serial");
        file.write_all(if terminal {
            b"GUEST| DeviceAuth get SCRT failed\n"
        } else {
            b"INSTALL PROGRESS step=format_media image=unknown elapsed=1 min\n"
        })
        .expect("serial data");
        drop(file);
        prepared
            .orchestrator_mut()
            .poll_serial(Timestamp::now())
            .expect("poll");
        assert_eq!(
            prepared.record().stage,
            if terminal {
                Stage::Failed
            } else {
                Stage::Restoring
            }
        );
        assert!(
            taovm_restore::store::read_record(&fixture.machine_dir)
                .unwrap()
                .restore
                .unwrap()
                .log_offset
                > 0,
            "the recorded offset must exist before truncating the synthetic log"
        );
        if missing {
            std::fs::remove_file(&serial).expect("remove synthetic log");
        } else {
            std::fs::write(&serial, b"").expect("truncate synthetic log");
        }
        drop(prepared);
        let probe = |_: u32| taovm_stambha::process::ProcessProbe::NotRunning;
        let result = crate::reconcile::reconcile_with_probe(&fixture.machine_dir, &probe);
        if terminal {
            assert!(matches!(
                result.unwrap(),
                Reconciliation::ProcessGone {
                    decision: ExitDecision::Failed,
                    ..
                }
            ));
        } else {
            assert_eq!(
                result.unwrap_err().code(),
                taovm_restore::ErrorCode::SerialUnreadable
            );
        }
        let reopened = Orchestrator::open(&fixture.machine_dir).expect("reopen");
        assert_eq!(
            reopened
                .record()
                .restore
                .as_ref()
                .unwrap()
                .process
                .is_active(),
            !terminal
        );
        if terminal {
            assert_eq!(
                reopened.record().last_error.as_ref().unwrap().code,
                taovm_restore::ErrorCode::FdrDenied
            );
        }
        drop(reopened);
        fixture.cleanup();
    }
}

/// 真实标准恢复的 FDR 拒绝序列：fdr_recover 后出现 DeviceAuth get SCRT failed，
/// 终态失败的尾读与退出结算必须成功，子进程被清理，原始失败保留，重开无假 running。
#[test]
fn standard_fdr_denied_terminal_settles_failure_and_cleans_child() {
    let (fixture, mut prepared) = prepared_standard_fixture("standard-fdr");
    let mut planner = FakeBootPlanner::new();
    let cleanup = Arc::new(AtomicUsize::new(0));
    let mut driver = FakeDriver::new(vec![
        "INSTALL PROGRESS step=fdr_recover image=unknown rate=unknown eta=unknown elapsed=1 min",
        "GUEST| DeviceAuth get SCRT failed",
    ])
    .with_cleanup_counter(cleanup.clone());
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
    .expect("terminal failure must settle instead of returning no-serial-offset error");
    assert_eq!(outcome.decision, ExitDecision::Failed);
    assert!(
        outcome.fault.is_none(),
        "terminal FdrDenied must not be masked by a tail-read fault: {:?}",
        outcome.fault
    );
    assert_eq!(
        cleanup.load(Ordering::SeqCst),
        1,
        "child must be stopped exactly once"
    );
    assert!(outcome.report.cleaned_up);
    assert_eq!(outcome.report.stop_reason.as_deref(), Some("qmp_stopped"));
    assert_eq!(
        outcome.report.last_progress_step.as_deref(),
        Some("fdr_recover")
    );
    assert_eq!(outcome.report.last_progress_percent, -1);
    assert_eq!(prepared.record().stage, Stage::Failed);
    let restore = prepared.record().restore.as_ref().expect("restore");
    assert!(
        matches!(
            restore.process,
            taovm_restore::state::ProcessState::Exited { .. }
        ),
        "persisted process must be settled Exited, got {:?}",
        restore.process
    );
    let error = prepared
        .record()
        .last_error
        .as_ref()
        .expect("original failure preserved");
    assert_eq!(error.code, taovm_restore::ErrorCode::FdrDenied);
    assert_eq!(
        restore
            .last_progress
            .as_ref()
            .and_then(|progress| progress.failure.as_ref())
            .map(|failure| failure.kind),
        Some(taovm_restore::serial::SerialFailureKind::FdrDenied)
    );
    assert!(
        matches!(
            prepared.next_action().expect("next action"),
            taovm_restore::state::NextAction::NeedsUserDecision { .. }
        ),
        "failed terminal must require user decision, not automatic retry"
    );
    drop(prepared);
    let reopened = Orchestrator::open(&fixture.machine_dir).expect("reopen");
    assert_eq!(reopened.record().stage, Stage::Failed);
    assert!(
        reopened
            .record()
            .restore
            .as_ref()
            .is_some_and(|restore| !restore.process.is_active()),
        "reopen must not show a fake running process"
    );
    drop(reopened);
    let reconciliation = reconcile(&fixture.machine_dir).expect("reconcile");
    assert!(
        matches!(
            reconciliation,
            Reconciliation::Idle {
                stage: Stage::Failed,
                ..
            }
        ),
        "unexpected reconciliation: {reconciliation:?}"
    );
    fixture.cleanup();
}

/// 错误模式终态（Blocked）同样经过统一清理与退出结算，不能留下假 running。
#[test]
fn wrong_mode_blocked_terminal_settles_without_fake_running() {
    let (fixture, mut prepared) = prepared_fixture("blocked-terminal");
    let mut planner = FakeBootPlanner::new();
    let cleanup = Arc::new(AtomicUsize::new(0));
    let mut driver = FakeDriver::new(vec![
        "INSTALL protocol complete; restart into recoveryOS (Stela)",
    ])
    .with_cleanup_counter(cleanup.clone());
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
    .expect("blocked terminal must settle");
    assert!(matches!(outcome.decision, ExitDecision::NeedsUser { .. }));
    assert!(outcome.fault.is_none());
    assert_eq!(cleanup.load(Ordering::SeqCst), 1);
    assert!(outcome.report.cleaned_up);
    assert_eq!(prepared.record().stage, Stage::Blocked);
    assert!(
        prepared
            .record()
            .restore
            .as_ref()
            .is_some_and(|restore| !restore.process.is_active()),
        "blocked terminal must not stay active"
    );
    drop(prepared);
    let reopened = Orchestrator::open(&fixture.machine_dir).expect("reopen");
    assert_eq!(reopened.record().stage, Stage::Blocked);
    assert!(
        reopened
            .record()
            .restore
            .as_ref()
            .is_some_and(|restore| !restore.process.is_active())
    );
    drop(reopened);
    let reconciliation = reconcile(&fixture.machine_dir).expect("reconcile");
    assert!(matches!(
        reconciliation,
        Reconciliation::Idle {
            stage: Stage::Blocked,
            ..
        }
    ));
    fixture.cleanup();
}

/// 终态失败写在进程退出同一尾块时，只读尾读与退出结算也必须保留 FdrDenied
/// 并清理子进程，不能被串口尾读异常替代。
#[test]
fn standard_fdr_denied_on_exit_tail_settles_failure() {
    let (fixture, mut prepared) = prepared_standard_fixture("standard-fdr-tail");
    let mut planner = FakeBootPlanner::new();
    let cleanup = Arc::new(AtomicUsize::new(0));
    let mut driver = FakeDriver::new(vec![
        "INSTALL PROGRESS step=fdr_recover image=unknown rate=unknown eta=unknown elapsed=1 min",
        "GUEST| DeviceAuth get SCRT failed",
    ])
    .lines_at_exit()
    .with_cleanup_counter(cleanup.clone());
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
    .expect("exit-tail terminal failure must settle");
    assert_eq!(outcome.decision, ExitDecision::Failed);
    assert!(outcome.fault.is_none());
    assert_eq!(cleanup.load(Ordering::SeqCst), 1);
    assert!(outcome.report.cleaned_up);
    assert_eq!(prepared.record().stage, Stage::Failed);
    assert_eq!(
        prepared
            .record()
            .last_error
            .as_ref()
            .map(|error| error.code),
        Some(taovm_restore::ErrorCode::FdrDenied)
    );
    assert!(
        prepared
            .record()
            .restore
            .as_ref()
            .is_some_and(|restore| matches!(
                restore.process,
                taovm_restore::state::ProcessState::Exited { .. }
            ))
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
