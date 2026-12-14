// @author kongweiguang

//! P10c 正常运行引擎的隔离测试。
//!
//! 所有夹具都在临时数据根内合成：受信运行时副本（QEMU 是 `qemu_fixture` 测试
//! 二进制）、已到达 Ready 的 P09 记录与介质回执。测试会启动真实子进程并走真实
//! QMP 行协议、真实监督线程与真实控制台门面，但不会加载固件/磁盘、不会联网，
//! 也不会触碰用户数据目录。

use super::*;
use crate::driver::{QmpEventInfo, QmpStatus, StopReport};
use crate::prepare::PreparedInstall;
use crate::supervise::SupervisorSettings;
use crate::tests::common::{
    DESKTOP_READY, DEV_COMPLETE, FRAME_READY, FakeBootPlanner, FakeDriver, FakeMedia, Fixture,
};
use std::sync::atomic::AtomicUsize;
use taovm_restore::command::{BootPlan, BootPlanExpectation, ProcessCommand};

/// 测试用适配器工厂：闭包返回计划器/驱动，仍然经过生产预检与最终 argv 校验。
struct FnFactory<F>(F)
where
    F: Fn(&RunPreflight) -> Result<RunLaunch> + Send + Sync;

impl<F> LaunchFactory for FnFactory<F>
where
    F: Fn(&RunPreflight) -> Result<RunLaunch> + Send + Sync,
{
    fn launch(&self, preflight: &RunPreflight) -> Result<RunLaunch> {
        (self.0)(preflight)
    }
}

/// 真实 QEMU 驱动 + 合成计划器：驱动会真正 spawn 夹具并走 QMP。
fn real_driver(preflight: &RunPreflight) -> Result<Box<dyn MachineDriver>> {
    let driver = crate::driver::RealMachineDriver::for_layout(
        &preflight.layout,
        preflight.trusted.root.clone(),
        preflight.trusted.engine_sha256.clone(),
        preflight.trusted.firmware.edk2_code.clone(),
        preflight.trusted.manifest.clone(),
    )?;
    Ok(Box::new(driver))
}

/// 把夹具推进到 `Ready`，并释放安装会话的 recovery 锁。
fn ready_fixture(prefix: &str) -> Fixture {
    let fixture = Fixture::with_qmp_runtime(prefix);
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    crate::media::produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let mut planner = FakeBootPlanner::new();
    let mut factory = |phase: LaunchPhase| -> Result<Box<dyn MachineDriver>> {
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
    let drive = crate::supervise::drive_until_settled(
        &mut prepared,
        None,
        &mut planner,
        &mut factory,
        &fixture.cancel,
        &mut |_| {},
        &settings,
    )
    .expect("drive");
    assert_eq!(
        drive.stage,
        Stage::Ready,
        "decisions={:?} fault={:?}",
        drive.decisions,
        drive.fault
    );
    drop(prepared);
    fixture
}

/// 正常运行的请求；资源与绑定来自夹具里真实的安装记录（4 核 / 16384 MiB）。
fn request(fixture: &Fixture, generation: u64) -> RunRequest {
    let record = taovm_restore::store::read_prepared_state(&fixture.machine_dir)
        .expect("state")
        .expect("prepared")
        .record;
    RunRequest {
        machine_id: fixture.machine_id,
        generation,
        cpus: record.resources.cpus,
        memory_mib: record.resources.memory_mib,
        runtime_manifest_sha256: record.runtime.manifest_sha256.clone(),
        firmware_edk2_code: record
            .runtime
            .file(taovm_restore::runtime::FIRMWARE_CODE)
            .expect("code hash")
            .sha256
            .clone(),
        firmware_edk2_vars: record
            .runtime
            .file(taovm_restore::runtime::FIRMWARE_VARS)
            .map(|file| file.sha256.clone()),
        network_nat: true,
        whpx_ready: true,
    }
}

/// 安装进程探测替身：夹具里的安装 PID 属于合成驱动，不应该拿本机进程表碰运气。
///
/// 返回 `NotRunning` 等价于“可靠证据表明旧进程已退出”，也与真实 Ready 安装里
/// 安装卡已完成对账后的状态一致。
fn no_install_process(_pid: u32) -> ProcessProbe {
    ProcessProbe::NotRunning
}

/// 生产引擎 + 测试信任条目 + 真实驱动。
///
/// 为什么注入空扫描：放弃未确认运行会检查“系统里是否还有同一 QEMU 映像的
/// 进程”。夹具 QEMU 都叫同一个名字，若用真实扫描，任何并行测试 spawn 的夹具
/// 都会让本用例 fail closed。注入只替掉扫描结果，锁、许可与归属判定仍是生产实现。
fn engine(fixture: &Fixture) -> RuntimeEngine {
    RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_stop_grace(Duration::from_millis(300))
        .with_process_scan(Arc::new(|_| {
            taovm_stambha::process::ImageProcessScan::Processes(Vec::new())
        }))
        .with_process_probe(Arc::new(no_install_process))
        .with_launch_factory(Arc::new(FnFactory(|preflight: &RunPreflight| {
            Ok(RunLaunch {
                planner: Box::new(FakeBootPlanner::new()),
                driver: real_driver(preflight)?,
            })
        })))
}

/// 轮询直到条件成立；超时 panic 时带上最后一次错误，便于定位。
fn wait_until<T>(what: &str, mut probe: impl FnMut() -> Result<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let error = match probe() {
            Ok(value) => return value,
            Err(error) => error,
        };
        assert!(Instant::now() < deadline, "{what} timed out: {error}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// 等到观测报告一个退出事实。
fn wait_exit(engine: &RuntimeEngine, machine_id: Uuid, generation: u64) -> RunExit {
    wait_until("exit", || {
        match engine.observe(machine_id, Some(generation))? {
            RunObservation {
                state: RunState::Exited(exit),
                ..
            } => Ok(exit),
            other => Err(blocked(
                ErrorCode::LaunchNotReconciled,
                format!("still {}", other.state.as_str()),
                "wait",
            )),
        }
    })
}

/// 记录终态通知的观察者。
#[derive(Default)]
struct RecordingObserver {
    events: Mutex<Vec<(Uuid, u64)>>,
}

impl RunTerminalObserver for RecordingObserver {
    fn session_terminated(&self, machine_id: Uuid, generation: u64) {
        self.events.lock().unwrap().push((machine_id, generation));
    }
}

/// 来宾自己跑崩（没有任何用户动作）：终态通知必须先于任何观察发生。
///
/// 为什么必须测这条：授权废止不能等界面刷新或重开。监督线程是唯一能在崩溃瞬间
/// 知道事实的地方；若只在 `observe` 里废止，一条不再受控的运行会继续持有配对能力。
#[test]
fn a_natural_crash_notifies_the_terminal_observer_exactly_once() {
    let fixture = ready_fixture("run-terminal-crash");
    std::fs::write(
        fixture
            .machine_dir
            .join("recovery")
            .join("fixture-script.json"),
        br#"{"crash_after_ms": 200}"#,
    )
    .expect("write script");
    let engine = engine(&fixture);
    let observer = Arc::new(RecordingObserver::default());
    engine.set_terminal_observer(observer.clone());
    engine
        .start(&request(&fixture, 7), InstallCancelToken::new())
        .expect("start");

    // 不调用 observe：通知必须由监督线程自己发出。
    wait_until("terminal notification", || {
        if observer.events.lock().unwrap().is_empty() {
            Err(blocked(
                ErrorCode::ProcessTimeout,
                "no terminal notification yet",
                "wait",
            ))
        } else {
            Ok(())
        }
    });
    assert_eq!(
        *observer.events.lock().unwrap(),
        vec![(fixture.machine_id, 7)]
    );

    // 之后无论观察多少次，都不能再补发一次（重复废止会跨代次误伤）。
    let _ = engine.observe(fixture.machine_id, Some(7));
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!(
        observer.events.lock().unwrap().len(),
        1,
        "the terminal fact must be reported once per session"
    );
    fixture.cleanup();
}

/// 用户停止同样经由终态通知：引擎确认退出后授权立即结束。
#[test]
fn a_confirmed_stop_notifies_the_terminal_observer() {
    let fixture = ready_fixture("run-terminal-stop");
    let engine = engine(&fixture);
    let observer = Arc::new(RecordingObserver::default());
    engine.set_terminal_observer(observer.clone());
    engine
        .start(&request(&fixture, 3), InstallCancelToken::new())
        .expect("start");
    assert!(
        observer.events.lock().unwrap().is_empty(),
        "a running session must not report a terminal fact"
    );
    engine.stop(fixture.machine_id, 3).expect("stop");
    assert_eq!(
        *observer.events.lock().unwrap(),
        vec![(fixture.machine_id, 3)]
    );
    fixture.cleanup();
}

/// 一次完整生命周期：启动 → 暂停 → 继续 → 重启 → 停止 → 再启动。
///
/// 每一步都必须由同一 QMP 会话确认；重启不换代次，停止后第二次启动得到新代次。
#[test]
fn start_pause_resume_restart_stop_and_start_again() {
    let fixture = ready_fixture("run-lifecycle");
    let engine = engine(&fixture);

    let report = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start");
    assert_eq!(report.generation, 1);
    assert!(report.pid > 0);
    assert_eq!(report.args_sha256.len(), 64);
    assert_eq!(report.console_device.as_deref(), Some(CONSOLE_DEVICE_ID));

    let observed = engine.observe(fixture.machine_id, Some(1)).unwrap();
    assert_eq!(observed.state, RunState::Running);
    assert_eq!(observed.pid, Some(report.pid));

    // 暂停 → 引擎确认 paused。
    engine.pause(fixture.machine_id, 1).expect("pause");
    assert_eq!(
        engine.observe(fixture.machine_id, Some(1)).unwrap().state,
        RunState::Paused
    );
    // 重复暂停是幂等的：引擎仍报 paused，不换成别的状态。
    engine.pause(fixture.machine_id, 1).expect("pause again");

    // 继续 → running。
    engine.resume(fixture.machine_id, 1).expect("resume");
    assert_eq!(
        engine.observe(fixture.machine_id, Some(1)).unwrap().state,
        RunState::Running
    );

    // 重启保持同一代次与进程：不是“停止再启动”。
    engine.restart(fixture.machine_id, 1).expect("restart");
    let after_restart = engine.observe(fixture.machine_id, Some(1)).unwrap();
    assert_eq!(after_restart.state, RunState::Running);
    assert_eq!(after_restart.pid, Some(report.pid));

    let exit = engine.stop(fixture.machine_id, 1).expect("stop");
    assert_eq!(exit.reason, RunExitReason::UserStop);
    assert!(!exit.terminated || exit.code == Some(0));

    // 停止后运行许可写回 Exited；第二次启动得到新代次与新进程。
    let stored = engine.session_record(fixture.machine_id).unwrap().unwrap();
    assert_eq!(stored.phase, RunSessionPhase::Exited);
    assert_eq!(stored.exit_reason, Some(RunExitReason::UserStop));

    let second = engine
        .start(&request(&fixture, 2), InstallCancelToken::new())
        .expect("second start");
    assert_eq!(second.generation, 2);
    assert_ne!(second.pid, report.pid);
    engine.stop(fixture.machine_id, 2).expect("second stop");
    fixture.cleanup();
}

/// 控制台借用同一 QMP 会话，能取到真实帧；关闭观察不停止虚拟机。
#[test]
fn console_shares_the_only_qmp_session_and_serves_frames() {
    let fixture = ready_fixture("run-console");
    let engine = engine(&fixture);
    engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start");
    let console = engine.console(fixture.machine_id).expect("console");
    assert!(console.hub.status().attached);
    assert!(console.session > 0);
    console.hub.watch(console.session).expect("watch");
    let frame = console
        .hub
        .wait_frame(console.session, 0, Duration::from_secs(5))
        .expect("wait")
        .expect("frame");
    assert_eq!((frame.marker.width, frame.marker.height), (64, 48));
    assert!(console.hub.status().absolute_pointer);

    // 关窗只 detach；虚拟机仍在运行。
    console.hub.detach(console.session);
    let observed = engine.observe(fixture.machine_id, Some(1)).unwrap();
    assert_eq!(observed.state, RunState::Running);

    engine.stop(fixture.machine_id, 1).expect("stop");
    assert!(!console.hub.status().attached);
    fixture.cleanup();
}

/// 异常退出必须以退出事实写回，并且之后仍允许（在证据齐全时）再次启动。
#[test]
fn engine_crash_is_reported_and_allows_a_later_start() {
    let fixture = ready_fixture("run-crash");
    // 夹具剧本：启动后 300 ms 以非零码退出，模拟引擎崩溃。
    std::fs::write(
        fixture
            .machine_dir
            .join("recovery")
            .join("fixture-script.json"),
        br#"{"crash_after_ms": 300}"#,
    )
    .expect("write script");
    let engine = engine(&fixture);
    engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start");
    let exit = wait_exit(&engine, fixture.machine_id, 1);
    assert_eq!(exit.reason, RunExitReason::EngineCrash);
    assert!(!exit.success);

    let stored = engine.session_record(fixture.machine_id).unwrap().unwrap();
    assert_eq!(stored.phase, RunSessionPhase::Exited);
    assert_eq!(stored.exit_reason, Some(RunExitReason::EngineCrash));

    // 移除剧本后可以重新启动；旧退出记录不得阻止新会话。
    std::fs::remove_file(
        fixture
            .machine_dir
            .join("recovery")
            .join("fixture-script.json"),
    )
    .expect("remove script");
    engine
        .start(&request(&fixture, 2), InstallCancelToken::new())
        .expect("restart after crash");
    engine.stop(fixture.machine_id, 2).expect("stop");
    fixture.cleanup();
}

/// 重开客户端时，本进程没有会话：只能按许可 + 进程身份对账。
/// 能证明进程仍是当初那个，就报运行中；但绝不能假装可以停止它。
#[test]
fn reopening_the_client_adopts_a_live_process_without_a_control_handle() {
    let fixture = ready_fixture("run-reopen");
    let first = engine(&fixture);
    let report = first
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start");
    // 第二个“客户端进程”：同一数据根、没有内存会话。用持久化许可里的真实
    // pid + 启动时间构造确定事实，不依赖测试机恰好在那一刻的进程表状态。
    let stored = first
        .session_record(fixture.machine_id)
        .expect("record")
        .expect("permit");
    let live_pid = stored.pid.expect("pid");
    let live_start = stored.process_start_time.expect("pid start time");
    // 进程在 `first.stop` 后真实退出；用开关使探针从 Live 变为 Gone，
    // 既验证“Exited 记录也核对 pid”，又不依赖本机进程表。
    let alive = Arc::new(AtomicBool::new(true));
    let probe_alive = alive.clone();
    let second = engine(&fixture).with_process_probe(Arc::new(move |probed: u32| {
        assert_eq!(probed, live_pid);
        if probe_alive.load(Ordering::SeqCst) {
            live_identity(live_pid, live_start)
        } else {
            ProcessProbe::NotRunning
        }
    }));
    assert_eq!(
        first.control_handle(fixture.machine_id),
        ControlHandle::InProcess
    );
    assert_eq!(
        second.control_handle(fixture.machine_id),
        ControlHandle::Adopted
    );
    let observed = second
        .observe(fixture.machine_id, Some(1))
        .expect("observe from a fresh process");
    assert_eq!(observed.state, RunState::Running);
    assert_eq!(observed.pid, Some(report.pid));
    assert!(
        observed
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("没有控制句柄")),
        "detail must state the missing handle: {:?}",
        observed.detail
    );

    // 新进程没有句柄：暂停/继续/重启/停止都必须明确失败，不能按 PID 操作，
    // 也不能只报一个笼统的“没有会话”让上层以为重试就能关机。
    for error in [
        second.stop(fixture.machine_id, 1).unwrap_err(),
        second.pause(fixture.machine_id, 1).unwrap_err(),
        second.resume(fixture.machine_id, 1).unwrap_err(),
        second.restart(fixture.machine_id, 1).unwrap_err(),
    ] {
        assert_eq!(error.code(), ErrorCode::LaunchNotReconciled);
        assert!(
            error.diagnostic.message.contains("控制句柄"),
            "error must name the missing handle: {error}"
        );
    }
    // 存活的会话不能被“放弃”：原会话持有 recovery 锁（或进程身份仍可证明）。
    let refused = second
        .abandon_unconfirmed(fixture.machine_id, 1, true)
        .expect_err("live session cannot be abandoned");
    assert!(matches!(
        refused.code(),
        ErrorCode::MachineBusy | ErrorCode::LaunchNotReconciled
    ));

    // 原客户端仍可正常停止；停止后新进程看到的是退出事实。
    first.stop(fixture.machine_id, 1).expect("stop");
    alive.store(false, Ordering::SeqCst);
    let gone = second.observe(fixture.machine_id, Some(1)).unwrap();
    assert!(matches!(gone.state, RunState::Exited(_)));
    fixture.cleanup();
}

/// 没有运行许可（start 在 inspect 阶段就被结束/许可被删）时：不能凭缺文件
/// 推断未启动；必须先取得 recovery 锁并排除同映像进程，才允许显式放弃。
#[test]
fn a_missing_permit_needs_the_lock_and_process_checks_before_abandon() {
    let fixture = ready_fixture("run-no-permit");
    let engine = engine(&fixture);
    let layout = RecoveryLayout::open(&fixture.machine_dir).expect("layout");
    assert!(!layout.recovery_dir().join(RUN_SESSION_FILE).exists());
    let error = engine
        .observe(fixture.machine_id, Some(1))
        .expect_err("no permit");
    assert_eq!(error.code(), ErrorCode::LaunchNotReconciled);

    // 另一个会话持有 recovery 锁时（安装或运行中）一律拒绝。
    let held = taovm_restore::RecoveryRunLock::acquire(&fixture.machine_dir).expect("lock");
    let busy = engine
        .abandon_unconfirmed(fixture.machine_id, 1, true)
        .expect_err("lock held");
    assert_eq!(busy.code(), ErrorCode::MachineBusy);
    assert!(!layout.recovery_dir().join(RUN_SESSION_FILE).exists());
    drop(held);

    // 锁与进程都排除后，才按用户确认写出一条可被当前代次观测的退出事实。
    let abandoned = engine
        .abandon_unconfirmed(fixture.machine_id, 1, true)
        .expect("abandon missing permit");
    assert!(matches!(
        abandoned.state,
        RunState::Exited(RunExit {
            reason: RunExitReason::ExplicitAbandon,
            ..
        })
    ));
    let stored = engine
        .session_record(fixture.machine_id)
        .expect("record")
        .expect("permit written");
    assert_eq!(stored.phase, RunSessionPhase::Exited);
    assert_eq!(stored.generation, 1);
    assert_eq!(stored.exit_reason, Some(RunExitReason::ExplicitAbandon));
    let observed = engine
        .observe(fixture.machine_id, Some(1))
        .expect("observe after abandon");
    match observed.state {
        RunState::Exited(exit) => assert_eq!(exit.reason, RunExitReason::ExplicitAbandon),
        other => panic!("unexpected state: {other:?}"),
    }
    fixture.cleanup();
}

/// 许可存在但无法读取（损坏/权限）不能被当成“不存在”：拒绝放弃且不覆盖现场。
#[test]
fn an_unreadable_permit_is_not_treated_as_missing() {
    let fixture = ready_fixture("run-unreadable");
    let engine = engine(&fixture);
    let layout = RecoveryLayout::open(&fixture.machine_dir).expect("layout");
    let path = layout.recovery_dir().join(RUN_SESSION_FILE);
    std::fs::write(&path, b"{not-json").expect("write corrupt permit");

    let error = engine
        .abandon_unconfirmed(fixture.machine_id, 1, true)
        .expect_err("unreadable permit");
    assert_eq!(error.code(), ErrorCode::Json);
    assert!(
        error.diagnostic.message.contains("无法读取"),
        "error must distinguish unreadable from missing: {error}"
    );
    assert_eq!(
        std::fs::read(&path).expect("permit still exists"),
        b"{not-json",
        "an unreadable permit must not be overwritten"
    );
    fixture.cleanup();
}

/// 许可已写入但没有进程身份：既不能当运行中，也不能当已关机；只有用户显式
/// 放弃后才写回退出。
#[test]
fn an_unconfirmed_launch_needs_explicit_abandon() {
    let fixture = ready_fixture("run-unconfirmed");
    let engine = engine(&fixture);
    let layout = RecoveryLayout::open(&fixture.machine_dir).expect("layout");
    // 模拟“写了启动许可，但在记录 PID 之前中断”：许可存在、没有进程身份。
    let record = RunSessionRecord {
        schema_version: RUN_SESSION_SCHEMA,
        machine_id: fixture.machine_id,
        generation: 1,
        phase: RunSessionPhase::Launching,
        permit_id: Uuid::new_v4(),
        pid: None,
        process_start_time: None,
        qemu_args_sha256: String::new(),
        runtime_manifest_sha256: String::new(),
        engine_sha256: String::new(),
        console_device: None,
        started_at: Timestamp::now(),
        updated_at: Timestamp::now(),
        exit_reason: None,
        exit_code: None,
        exit_success: None,
        note: None,
    };
    write_session_record(&layout, &record).expect("write launching record");

    let error = engine
        .observe(fixture.machine_id, Some(1))
        .expect_err("must not guess");
    assert_eq!(error.code(), ErrorCode::LaunchNotReconciled);
    let start = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect_err("must not start twice");
    assert_eq!(start.error.code(), ErrorCode::LaunchNotReconciled);
    assert!(!start.may_have_started);

    let refused = engine
        .abandon_unconfirmed(fixture.machine_id, 1, false)
        .expect_err("confirmation required");
    assert_eq!(refused.code(), ErrorCode::RetryNotAllowed);

    let abandoned = engine
        .abandon_unconfirmed(fixture.machine_id, 1, true)
        .expect("abandon");
    assert!(matches!(
        abandoned.state,
        RunState::Exited(RunExit {
            reason: RunExitReason::ExplicitAbandon,
            ..
        })
    ));
    let stored = engine.session_record(fixture.machine_id).unwrap().unwrap();
    assert_eq!(stored.phase, RunSessionPhase::Exited);
    assert_eq!(stored.exit_reason, Some(RunExitReason::ExplicitAbandon));
    fixture.cleanup();
}

/// P04 绑定与安装记录必须描述同一条引导链：换绑运行时/固件后拒绝启动。
#[test]
fn start_refuses_a_binding_the_install_record_does_not_know() {
    let fixture = ready_fixture("run-rebind");
    let engine = engine(&fixture);

    let mut rebound = request(&fixture, 1);
    rebound.runtime_manifest_sha256 = "b".repeat(64);
    let failure = engine
        .start(&rebound, InstallCancelToken::new())
        .expect_err("runtime rebind");
    assert_eq!(failure.error.code(), ErrorCode::RuntimeManifestMismatch);
    assert!(!failure.may_have_started);

    let mut firmware = request(&fixture, 1);
    firmware.firmware_edk2_code = "c".repeat(64);
    let failure = engine
        .start(&firmware, InstallCancelToken::new())
        .expect_err("firmware rebind");
    assert_eq!(failure.error.code(), ErrorCode::RuntimeHashMismatch);
    assert!(!failure.may_have_started);
    assert!(!engine.active_session(fixture.machine_id));
    fixture.cleanup();
}

/// 非 NAT 网络不能被默默降级成 NAT：配置与启动参数必须一致。
#[test]
fn start_refuses_network_modes_the_plan_cannot_honour() {
    let fixture = ready_fixture("run-network");
    let engine = engine(&fixture);
    let mut bridged = request(&fixture, 1);
    bridged.network_nat = false;
    let failure = engine
        .start(&bridged, InstallCancelToken::new())
        .expect_err("bridged network");
    assert_eq!(failure.error.code(), ErrorCode::Unsupported);
    assert!(!failure.may_have_started);
    assert!(!engine.active_session(fixture.machine_id));
    fixture.cleanup();
}

/// 未完成安装的机器绝不能“因为 Ready 之外看起来有目录”就启动。
#[test]
fn start_refuses_an_install_that_did_not_reach_ready() {
    let fixture = Fixture::with_qmp_runtime("run-not-ready");
    let (prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    assert_eq!(prepared.record().stage, Stage::Prepared);
    drop(prepared);

    let engine = engine(&fixture);
    let failure = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect_err("not installed");
    assert_eq!(failure.error.code(), ErrorCode::RestoreIncomplete);
    assert!(!failure.may_have_started);
    assert!(
        !RecoveryLayout::open(&fixture.machine_dir)
            .expect("layout")
            .recovery_dir()
            .join(RUN_SESSION_FILE)
            .exists(),
        "a refused start must not leave a launch permit"
    );
    fixture.cleanup();
}

/// 已保存的 CPU/内存变更应在下次启动生效：启动参数来自最新配置，而不是
/// 安装时快照；磁盘、介质与运行时绑定仍按安装记录校验。
#[test]
fn next_start_applies_the_current_cpu_and_memory_plan() {
    let fixture = ready_fixture("run-resources");
    let record = taovm_restore::store::read_prepared_state(&fixture.machine_dir)
        .expect("state")
        .expect("prepared")
        .record;
    let mut changed = request(&fixture, 1);
    changed.memory_mib = record.resources.memory_mib + 8_192;
    changed.cpus = record.resources.cpus + 2;
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = seen.clone();
    let engine = RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_stop_grace(Duration::from_millis(200))
        .with_process_probe(Arc::new(no_install_process))
        .with_launch_factory(Arc::new(FnFactory(move |preflight: &RunPreflight| {
            Ok(RunLaunch {
                planner: Box::new(CapturingPlanner {
                    seen: captured.clone(),
                }),
                driver: real_driver(preflight)?,
            })
        })));
    engine
        .start(&changed, InstallCancelToken::new())
        .expect("start with the next-start resources");
    let observed = seen.lock().expect("seen").clone();
    assert_eq!(
        observed,
        vec![
            format!("--memory-mib={}", changed.memory_mib),
            format!("--cpus={}", changed.cpus),
        ],
        "the boot plan must be rebuilt from the saved configuration"
    );
    let summary = engine.preflight(&changed).expect("preflight");
    assert_eq!(summary.cpus, changed.cpus);
    assert_eq!(summary.memory_mib, changed.memory_mib);
    engine.stop(fixture.machine_id, 1).expect("stop");
    fixture.cleanup();
}

/// 计划器：记录 boot-plan 命令里的资源参数，再交给合成计划器。
struct CapturingPlanner {
    seen: Arc<std::sync::Mutex<Vec<String>>>,
}

impl BootPlanner for CapturingPlanner {
    fn plan(
        &mut self,
        command: &ProcessCommand,
        expected: &BootPlanExpectation,
        cancel: &InstallCancelToken,
    ) -> Result<BootPlan> {
        for flag in ["--memory-mib", "--cpus"] {
            let value = command
                .args
                .windows(2)
                .find(|pair| pair[0] == flag)
                .map(|pair| pair[1].clone())
                .unwrap_or_default();
            self.seen
                .lock()
                .expect("seen")
                .push(format!("{flag}={value}"));
        }
        FakeBootPlanner::new().plan(command, expected, cancel)
    }
}

/// 进程已不在、许可却停在 Running：客户端没写回退出事实，不得标成正常关机。
#[test]
fn a_vanished_process_without_an_exit_record_is_a_crash() {
    let fixture = ready_fixture("run-vanished");
    let engine = engine(&fixture);
    let layout = RecoveryLayout::open(&fixture.machine_dir).expect("layout");
    let record = RunSessionRecord {
        schema_version: RUN_SESSION_SCHEMA,
        machine_id: fixture.machine_id,
        generation: 1,
        phase: RunSessionPhase::Running,
        permit_id: Uuid::new_v4(),
        // 999_999 在 Windows 上不可能是有效 PID（PID 为 4 的倍数），在其它平台
        // 也几乎不会命中；即使命中，启动时间也不匹配。
        pid: Some(999_999),
        process_start_time: Some(1),
        qemu_args_sha256: String::new(),
        runtime_manifest_sha256: String::new(),
        engine_sha256: String::new(),
        console_device: None,
        started_at: Timestamp::from_unix_ms(1),
        updated_at: Timestamp::from_unix_ms(1),
        exit_reason: None,
        exit_code: None,
        exit_success: None,
        note: None,
    };
    write_session_record(&layout, &record).expect("write running record");
    let observed = engine
        .observe(fixture.machine_id, Some(1))
        .expect("observe");
    match observed.state {
        RunState::Exited(exit) => {
            assert_eq!(exit.reason, RunExitReason::EngineCrash);
            assert!(!exit.success);
            assert_ne!(exit.reason, RunExitReason::GuestShutdown);
        }
        other => panic!("unexpected state: {other:?}"),
    }
    fixture.cleanup();
}

/// 并发启动被拒绝，且不会产生第二个进程。
#[test]
fn concurrent_start_is_refused_without_a_second_process() {
    let fixture = ready_fixture("run-concurrent");
    let engine = engine(&fixture);
    engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start");
    let failure = engine
        .start(&request(&fixture, 2), InstallCancelToken::new())
        .expect_err("second start");
    assert_eq!(failure.error.code(), ErrorCode::LaunchAlreadyPending);
    assert!(!failure.may_have_started);
    engine.stop(fixture.machine_id, 1).expect("stop");
    fixture.cleanup();
}

/// 控制命令必须绑定当前代次；旧窗口不能控制新会话。
#[test]
fn controls_require_the_current_generation() {
    let fixture = ready_fixture("run-generation");
    let engine = engine(&fixture);
    engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start");
    assert_eq!(
        engine.pause(fixture.machine_id, 2).unwrap_err().code(),
        ErrorCode::StageTransitionInvalid
    );
    assert_eq!(
        engine.restart(fixture.machine_id, 0).unwrap_err().code(),
        ErrorCode::StageTransitionInvalid
    );
    assert_eq!(
        engine
            .observe(fixture.machine_id, Some(9))
            .unwrap_err()
            .code(),
        ErrorCode::StageTransitionInvalid
    );
    engine.stop(fixture.machine_id, 1).expect("stop");
    fixture.cleanup();
}

/// 运行许可只写在 recovery 内，不污染 P04 机器目录或产品树。
#[test]
fn the_launch_permit_lives_inside_the_recovery_directory() {
    let fixture = ready_fixture("run-permit");
    let engine = engine(&fixture);
    engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start");
    assert!(
        fixture
            .machine_dir
            .join("recovery")
            .join(RUN_SESSION_FILE)
            .is_file()
    );
    assert!(!fixture.machine_dir.join(RUN_SESSION_FILE).exists());
    let stored = engine.session_record(fixture.machine_id).unwrap().unwrap();
    assert_eq!(stored.machine_id, fixture.machine_id);
    assert_eq!(stored.generation, 1);
    assert!(stored.pid.is_some());
    assert!(stored.process_start_time.is_some());
    engine.stop(fixture.machine_id, 1).expect("stop");
    fixture.cleanup();
}

/// 只读预检不创建会话、不写许可，并返回可复核证据。
#[test]
fn preflight_is_read_only_and_reports_verifiable_evidence() {
    let fixture = ready_fixture("run-preflight");
    let engine = engine(&fixture);
    let summary = engine.preflight(&request(&fixture, 1)).expect("preflight");
    assert_eq!(summary.stage, Stage::Ready);
    assert_eq!(summary.cpus, 4);
    assert!(summary.verified_files > 0);
    assert!(!summary.engine_sha256.is_empty());
    assert!(summary.evidence().contains("stambha"));
    assert!(
        !RecoveryLayout::open(&fixture.machine_dir)
            .unwrap()
            .recovery_dir()
            .join(RUN_SESSION_FILE)
            .exists()
    );
    assert!(!engine.active_session(fixture.machine_id));
    fixture.cleanup();
}

/// 计划里出现安装器槽位时必须拒绝：正常运行不能重新进入安装器。
/// 同时证明 installer 未退役并不妨碍正常运行（不要求退役、也不使用它）。
#[test]
fn a_plan_that_reuses_the_installer_is_rejected_before_spawn() {
    let fixture = ready_fixture("run-installer");
    let installer = fixture
        .machine_dir
        .join("recovery")
        .join("install")
        .join("installer.raw");
    assert!(
        installer.is_file(),
        "fixture media must contain installer.raw"
    );
    assert!(
        !fixture
            .machine_dir
            .join("recovery")
            .join("install")
            .join("install.json")
            .metadata()
            .map(|metadata| metadata.len() == 0)
            .unwrap_or(true)
    );
    let spawns = Arc::new(AtomicUsize::new(0));
    let counter = spawns.clone();
    let engine = RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_stop_grace(Duration::from_millis(100))
        .with_process_probe(Arc::new(no_install_process))
        .with_launch_factory(Arc::new(FnFactory(move |_preflight: &RunPreflight| {
            let counter = counter.clone();
            Ok(RunLaunch {
                planner: Box::new(InstallerPlanner),
                driver: Box::new(
                    FakeDriver::new(Vec::new())
                        .with_spawn_counter(counter)
                        .with_exit_after(1),
                ),
            })
        })));
    let failure = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect_err("installer argv");
    assert_eq!(failure.error.code(), ErrorCode::PathEscape);
    assert!(!failure.may_have_started);
    assert_eq!(
        spawns.load(Ordering::SeqCst),
        0,
        "no process may be spawned"
    );
    let stored = engine.session_record(fixture.machine_id).unwrap().unwrap();
    assert_eq!(stored.phase, RunSessionPhase::Exited);
    assert_eq!(stored.exit_reason, Some(RunExitReason::LaunchFailed));
    fixture.cleanup();
}

/// 计划阶段取消（用户/上层取消）不能创建进程，且要留下可对账的退出记录。
#[test]
fn cancelled_boot_plan_starts_nothing_and_records_the_failure() {
    let fixture = ready_fixture("run-cancel");
    let spawns = Arc::new(AtomicUsize::new(0));
    let counter = spawns.clone();
    let engine = RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_stop_grace(Duration::from_millis(100))
        .with_process_probe(Arc::new(no_install_process))
        .with_launch_factory(Arc::new(FnFactory(move |_preflight: &RunPreflight| {
            let counter = counter.clone();
            Ok(RunLaunch {
                planner: Box::new(CancelledPlanner),
                driver: Box::new(
                    FakeDriver::new(Vec::new())
                        .with_spawn_counter(counter)
                        .with_exit_after(1),
                ),
            })
        })));
    let failure = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect_err("cancelled plan");
    assert_eq!(failure.error.code(), ErrorCode::Cancelled);
    assert!(!failure.may_have_started);
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    let stored = engine.session_record(fixture.machine_id).unwrap().unwrap();
    assert_eq!(stored.phase, RunSessionPhase::Exited);
    assert_eq!(stored.exit_reason, Some(RunExitReason::LaunchFailed));
    assert!(!engine.active_session(fixture.machine_id));
    fixture.cleanup();
}

/// 计划器：模拟 boot-plan 期间收到取消。
struct CancelledPlanner;

impl BootPlanner for CancelledPlanner {
    fn plan(
        &mut self,
        _command: &ProcessCommand,
        _expected: &BootPlanExpectation,
        _cancel: &InstallCancelToken,
    ) -> Result<BootPlan> {
        Err(blocked(
            ErrorCode::Cancelled,
            "boot-plan was cancelled",
            "retry when ready; no machine was started",
        ))
    }
}

/// 计划器：把真实布局的 installer.raw 塞进 post-install 计划，验证严格解析器
/// 与引擎在 spawn 之前拒绝。它只写夹具文件，不启动进程。
struct InstallerPlanner;

impl BootPlanner for InstallerPlanner {
    fn plan(
        &mut self,
        command: &ProcessCommand,
        expected: &BootPlanExpectation,
        cancel: &InstallCancelToken,
    ) -> Result<BootPlan> {
        let mut base = FakeBootPlanner::new().plan(command, expected, cancel)?;
        let disk = command
            .args
            .windows(2)
            .find(|pair| pair[0] == "--disk")
            .map(|pair| pair[1].clone())
            .expect("fixture command has --disk");
        let installer = PathBuf::from(disk)
            .parent()
            .expect("install dir")
            .join("installer.raw");
        base.args.extend([
            "-drive".to_owned(),
            format!(
                "if=none,id=volume,format=raw,snapshot=on,file={}",
                installer.display()
            ),
        ]);
        Ok(base)
    }
}
/// 许可缺失但系统里仍有同一 QEMU 映像的进程：必须 fail closed，不能把“可能有
/// 进程”当成“可以重新开盘”。
///
/// 为什么注入候选而不是依赖真实进程表：所有夹具 QEMU 同名，并行测试会让这条
/// 断言随“本机恰好有没有别的夹具在跑”而抖动。注入只替换扫描结果，锁、许可与
/// fail-closed 判定仍是生产实现（与 P09 的 885fe49 一致）。
#[test]
fn a_same_image_process_blocks_abandoning_a_missing_permit() {
    let fixture = ready_fixture("run-scan-process");
    let engine = engine(&fixture).with_process_scan(Arc::new(|qemu: &Path| {
        taovm_stambha::process::ImageProcessScan::Processes(vec![
            taovm_stambha::process::ImageProcessCandidate {
                identity: taovm_stambha::process::ProcessIdentity {
                    pid: 4242,
                    start_time: Some(7),
                    image_path: Some(qemu.display().to_string()),
                },
                same_image: true,
            },
        ])
    }));
    let error = engine
        .abandon_unconfirmed(fixture.machine_id, 1, true)
        .expect_err("a same-image process must block the abandon");
    assert_eq!(error.code(), ErrorCode::LaunchNotReconciled);
    assert!(
        error.diagnostic.message.contains("QEMU"),
        "error must name the remaining process: {error}"
    );
    let layout = RecoveryLayout::open(&fixture.machine_dir).expect("layout");
    assert!(
        !layout.recovery_dir().join(RUN_SESSION_FILE).exists(),
        "a refused abandon must not write an exit record"
    );
    fixture.cleanup();
}

/// 进程表不可读时同样不能放弃：拿不到证据就不是“已确认没有进程”。
#[test]
fn an_unavailable_process_table_blocks_abandon() {
    let fixture = ready_fixture("run-scan-unavailable");
    let engine = engine(&fixture).with_process_scan(Arc::new(|_| {
        taovm_stambha::process::ImageProcessScan::Unavailable {
            reason: "synthetic unavailable".to_owned(),
        }
    }));
    let error = engine
        .abandon_unconfirmed(fixture.machine_id, 1, true)
        .expect_err("unknown process table must block the abandon");
    assert_eq!(error.code(), ErrorCode::LaunchNotReconciled);
    fixture.cleanup();
}

/// 把夹具的 `restore-state.json` 改成刻意构造的“安装进程现场”。
///
/// 为什么不通过状态机：这些现场（Ready 但旧 QEMU 仍存活、许可未 ACK、身份缺失、
/// 两条活动记录）正常状态机不会产生，只有真实崩溃/手工破坏才会出现。测试只改
/// 临时夹具文件，不启动安装、不触碰真实恢复目录或用户数据。
fn set_install_process(
    fixture: &Fixture,
    restore_process: Option<serde_json::Value>,
    post_process: serde_json::Value,
) {
    let path = taovm_restore::store::state_path(&fixture.machine_dir);
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read restore state"))
            .expect("parse restore state");
    record["post_install"]["process"] = post_process;
    if let Some(process) = restore_process {
        let restore = record["restore"]
            .as_object_mut()
            .expect("ready fixture keeps the promoted restore attempt");
        restore.insert("process".to_owned(), process);
    }
    std::fs::write(
        &path,
        serde_json::to_vec(&record).expect("serialize restore state"),
    )
    .expect("write restore state");
}

/// 合成 `ProcessState::Running`。`start_time=None` 模拟旧状态/读取失败。
fn running_process(pid: u32, start_time: Option<u64>) -> serde_json::Value {
    let mut value = serde_json::json!({
        "state": "running",
        "permit_id": "00000000-0000-4000-8000-000000000001",
        "pid": pid,
        "started_at": {"unix_ms": 1, "rfc3339": "1970-01-01T00:00:00.001Z"},
    });
    if let Some(start) = start_time {
        value["process_start_time"] = serde_json::json!(start);
    }
    value
}

/// 合成 `ProcessState::Launching`：许可已写、没有进程 ACK。
fn launching_process() -> serde_json::Value {
    serde_json::json!({
        "state": "launching",
        "permit_id": "00000000-0000-4000-8000-000000000002",
        "requested_at": {"unix_ms": 1, "rfc3339": "1970-01-01T00:00:00.001Z"},
    })
}

/// 合成安装进程仍存活的身份。
fn live_identity(pid: u32, start_time: u64) -> ProcessProbe {
    ProcessProbe::Running(ProcessIdentity {
        pid,
        start_time: Some(start_time),
        image_path: Some("synthetic install qemu".to_owned()),
    })
}

/// Ready 但安装阶段的 QEMU 仍被证明存活：正常启动必须拒绝，绝不二次开盘。
///
/// 这是跨进程同盘的核心回归：旧 QEMU 的许可证已经在 P09 崩溃时随进程消失，
/// 只有安装记录里的 `post_install.process` 能证明系统盘仍被占用。
#[test]
fn start_refuses_while_the_install_qemu_is_still_alive() {
    let fixture = ready_fixture("run-install-live");
    set_install_process(&fixture, None, running_process(7777, Some(9)));
    let engine = engine(&fixture).with_process_probe(Arc::new(|pid: u32| {
        assert_eq!(pid, 7777, "the gate must probe the recorded install pid");
        live_identity(pid, 9)
    }));

    let preflight = engine
        .preflight(&request(&fixture, 1))
        .expect_err("a live install QEMU must not look startable");
    assert_eq!(preflight.code(), ErrorCode::MachineBusy);

    let failure = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect_err("a live install QEMU must block normal start");
    assert_eq!(failure.error.code(), ErrorCode::MachineBusy);
    assert!(!failure.may_have_started);
    assert!(!engine.active_session(fixture.machine_id));
    let layout = RecoveryLayout::open(&fixture.machine_dir).expect("layout");
    assert!(
        !layout.recovery_dir().join(RUN_SESSION_FILE).exists(),
        "a refused start must not write a run permit"
    );
    fixture.cleanup();
}

/// 可靠证据证明安装进程已退出后，正常启动可以继续；安装记录由安装卡片对账，
/// 不要求用户先打开安装卡片才能启动（避免死锁）。
#[test]
fn start_proceeds_when_the_install_process_is_provably_gone() {
    let fixture = ready_fixture("run-install-gone");
    set_install_process(&fixture, None, running_process(7777, Some(9)));
    let engine = engine(&fixture);
    engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("a proven-exited install process must not block normal start");
    engine.stop(fixture.machine_id, 1).expect("stop");
    fixture.cleanup();
}

/// PID 被系统复用（启动时间不同）意味着当初的 QEMU 已不在，不阻断启动。
#[test]
fn a_reused_install_pid_does_not_block_normal_start() {
    let fixture = ready_fixture("run-install-reused");
    set_install_process(&fixture, None, running_process(7777, Some(9)));
    let engine = engine(&fixture).with_process_probe(Arc::new(|pid: u32| {
        assert_eq!(pid, 7777);
        live_identity(pid, 10)
    }));
    engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("a reused pid is not the original process");
    engine.stop(fixture.machine_id, 1).expect("stop");
    fixture.cleanup();
}

/// 系统进程表不可读：不能把“不知道”当成“已退出”。
#[test]
fn an_unreadable_install_identity_blocks_normal_start() {
    let fixture = ready_fixture("run-install-unreadable");
    set_install_process(&fixture, None, running_process(7777, Some(9)));
    let engine = engine(&fixture).with_process_probe(Arc::new(|_| ProcessProbe::Unavailable {
        reason: "synthetic process table unavailable".to_owned(),
    }));
    let failure = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect_err("an unreadable identity must block");
    assert_eq!(failure.error.code(), ErrorCode::MachineBusy);
    assert!(
        failure.error.diagnostic.message.contains("身份无法证明"),
        "the error must name the unproven identity: {}",
        failure.error
    );
    fixture.cleanup();
}

/// 旧状态没有进程启动时间：即使 PID 仍存在也不能证明是当初那个进程。
#[test]
fn a_running_install_process_without_a_start_time_blocks_normal_start() {
    let fixture = ready_fixture("run-install-no-start-time");
    set_install_process(&fixture, None, running_process(7777, None));
    let engine = engine(&fixture).with_process_probe(Arc::new(|pid: u32| {
        assert_eq!(pid, 7777);
        live_identity(pid, 9)
    }));
    let failure = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect_err("a missing start time must block");
    assert_eq!(failure.error.code(), ErrorCode::MachineBusy);
    fixture.cleanup();
}

/// 许可已写入但没有进程 ACK：可能已经有 QEMU，不能重新开盘；也不应浪费一次
/// 进程探测去猜一个没有 PID 的许可。
#[test]
fn an_unacknowledged_install_launch_blocks_normal_start() {
    let fixture = ready_fixture("run-install-launching");
    set_install_process(&fixture, None, launching_process());
    let probes = Arc::new(AtomicUsize::new(0));
    let counter = probes.clone();
    let engine = engine(&fixture).with_process_probe(Arc::new(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        ProcessProbe::NotRunning
    }));
    let failure = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect_err("an unacknowledged launch must block");
    assert_eq!(failure.error.code(), ErrorCode::MachineBusy);
    assert!(
        failure.error.diagnostic.message.contains("ACK"),
        "the error must name the missing ACK: {}",
        failure.error
    );
    assert_eq!(
        probes.load(Ordering::SeqCst),
        0,
        "a Launching record has no pid; the gate must not probe"
    );
    fixture.cleanup();
}

/// 两条活动安装进程记录是自相矛盾的状态：不能猜哪一个占用系统盘。
#[test]
fn two_active_install_process_records_block_normal_start() {
    let fixture = ready_fixture("run-install-ambiguous");
    set_install_process(
        &fixture,
        Some(running_process(8888, Some(7))),
        running_process(7777, Some(9)),
    );
    // 如果实现退回“只看 post_install”就会探测并可能放行；用 panic 证明不会。
    let engine = engine(&fixture).with_process_probe(Arc::new(|_| {
        panic!("an ambiguous install record must not be resolved by probing one pid")
    }));
    let failure = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect_err("two active records must block");
    assert_eq!(failure.error.code(), ErrorCode::MachineBusy);
    assert!(
        failure.error.diagnostic.message.contains("多个"),
        "the error must name the ambiguous records: {}",
        failure.error
    );
    fixture.cleanup();
}

/// 跨进程互斥必须在核对安装进程事实之前成立：另一个会话持有 recovery 锁时，
/// 启动直接失败，既不能靠 manager 内存判断，也不能先探测进程再抢锁。
#[test]
fn start_takes_the_recovery_lock_before_the_install_process_gate() {
    let fixture = ready_fixture("run-lock-first");
    set_install_process(&fixture, None, running_process(7777, Some(9)));
    let held =
        taovm_restore::RecoveryRunLock::acquire(&fixture.machine_dir).expect("hold recovery lock");
    let probes = Arc::new(AtomicUsize::new(0));
    let counter = probes.clone();
    let engine = engine(&fixture).with_process_probe(Arc::new(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        ProcessProbe::NotRunning
    }));
    let failure = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect_err("another session holds the recovery lock");
    assert_eq!(failure.error.code(), ErrorCode::MachineBusy);
    assert_eq!(
        probes.load(Ordering::SeqCst),
        0,
        "the lock must be acquired before any install-process probe"
    );
    drop(held);
    fixture.cleanup();
}

/// 停止与按句柄终止都拿不到退出事实的驱动：模拟 QEMU 卡在内核态、回收超时。
///
/// 它只借用 `FakeDriver` 的计划/握手形态，spawn 用当前测试进程的 PID 仅作为
/// “身份事实”，不创建子进程、不发送信号；`try_wait`/`request_stop` 都返回
/// “尚未退出”，`terminate` 失败。这样回归不依赖真实进程表。
struct UnreclaimedDriver {
    inner: FakeDriver,
}

impl MachineDriver for UnreclaimedDriver {
    fn spawn(
        &mut self,
        plan: &FinalBootPlan,
        spec: &LaunchSpec,
        cancel: &InstallCancelToken,
    ) -> Result<DriverSpawn> {
        let mut spawn = self.inner.spawn(plan, spec, cancel)?;
        // 用测试进程自己的 PID：capture 能拿到确定启动时间，便于之后模拟
        // “同一 QEMU 仍存活”。不终止、不操作任何进程。
        spawn.pid = std::process::id();
        Ok(spawn)
    }

    fn handshake(&mut self, cancel: &InstallCancelToken) -> Result<()> {
        self.inner.handshake(cancel)
    }

    fn query_status(&mut self) -> Result<QmpStatus> {
        Ok(QmpStatus {
            status: "running".to_owned(),
            running: true,
        })
    }

    fn try_wait(&mut self) -> Result<Option<ExitInfo>> {
        Ok(None)
    }

    fn request_stop(&mut self, _cancel: &InstallCancelToken) -> Result<StopReport> {
        Ok(StopReport {
            quit: "synthetic".to_owned(),
            exit: None,
            terminated: false,
        })
    }

    fn terminate(&mut self) -> Result<ExitInfo> {
        Err(blocked(
            ErrorCode::ProcessFailed,
            "synthetic terminate failure",
            "manual process check required; do not kill by pid",
        ))
    }

    fn join(&mut self) {}

    fn qmp_events(&self) -> Vec<QmpEventInfo> {
        Vec::new()
    }
}

/// 停止/终止都没有回收事实：不能写 Exited；进程仍被证明存活时第二次启动必须拒绝。
///
/// 这是“未证实回收就重开盘”的核心回归：许可保持 Running + pid + 启动时间，
/// 下一次启动的旧许可检查才能据此拒绝第二个 QEMU。
#[test]
fn an_unreclaimed_stop_keeps_the_permit_and_blocks_a_second_start() {
    let fixture = ready_fixture("run-unreclaimed");
    let first = RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_stop_grace(Duration::from_millis(60))
        .with_process_probe(Arc::new(no_install_process))
        .with_process_scan(Arc::new(|_| {
            taovm_stambha::process::ImageProcessScan::Processes(Vec::new())
        }))
        .with_launch_factory(Arc::new(FnFactory(|_preflight: &RunPreflight| {
            Ok(RunLaunch {
                planner: Box::new(FakeBootPlanner::new()),
                driver: Box::new(UnreclaimedDriver {
                    inner: FakeDriver::new(Vec::new()),
                }),
            })
        })));
    first
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start with an unreclaimable driver");
    let error = first
        .stop(fixture.machine_id, 1)
        .expect_err("unreclaimed stop must not report an exit");
    assert_eq!(error.code(), ErrorCode::ProcessTimeout);

    let stored = first
        .session_record(fixture.machine_id)
        .expect("record")
        .expect("permit still exists");
    assert_eq!(
        stored.phase,
        RunSessionPhase::Running,
        "an unconfirmed stop must not write Exited"
    );
    assert!(stored.exit_reason.is_none());
    let pid = stored.pid.expect("pid kept");
    let start = stored
        .process_start_time
        .expect("the test process start time is readable");
    assert!(
        !first.active_session(fixture.machine_id),
        "session is finished"
    );

    // 新引擎进程（重开）只按许可 + 进程身份对账：进程仍存活 → 拒绝。
    let reopened = engine(&fixture).with_process_probe(Arc::new(move |probed: u32| {
        assert_eq!(probed, pid);
        live_identity(pid, start)
    }));
    let failure = reopened
        .start(&request(&fixture, 2), InstallCancelToken::new())
        .expect_err("a live unreclaimed QEMU must block a second start");
    assert_eq!(failure.error.code(), ErrorCode::LaunchNotReconciled);
    assert!(!failure.may_have_started);
    let after = reopened
        .session_record(fixture.machine_id)
        .unwrap()
        .unwrap();
    assert_eq!(after.pid, Some(pid), "the original permit is preserved");
    assert_eq!(after.generation, 1);
    fixture.cleanup();
}

/// `Exited` 记录也必须核对记录中的 pid + 启动时间：旧客户端/写回竞态可能留下
/// “已退出但进程仍活着”的矛盾许可，不能只凭 phase 放行第二次启动。
#[test]
fn an_exited_permit_with_a_live_recorded_process_blocks_start() {
    let fixture = ready_fixture("run-exited-live");
    let layout = RecoveryLayout::open(&fixture.machine_dir).expect("layout");
    let record = RunSessionRecord {
        schema_version: RUN_SESSION_SCHEMA,
        machine_id: fixture.machine_id,
        generation: 1,
        phase: RunSessionPhase::Exited,
        permit_id: Uuid::new_v4(),
        pid: Some(7777),
        process_start_time: Some(9),
        qemu_args_sha256: String::new(),
        runtime_manifest_sha256: String::new(),
        engine_sha256: String::new(),
        console_device: None,
        started_at: Timestamp::now(),
        updated_at: Timestamp::now(),
        exit_reason: Some(RunExitReason::UserStop),
        exit_code: Some(0),
        exit_success: Some(true),
        note: None,
    };
    write_session_record(&layout, &record).expect("write contradictory exit");
    let engine = engine(&fixture).with_process_probe(Arc::new(|pid: u32| {
        assert_eq!(pid, 7777, "the exit record's pid must be verified");
        live_identity(pid, 9)
    }));
    let failure = engine
        .start(&request(&fixture, 2), InstallCancelToken::new())
        .expect_err("a live process behind an Exited permit must block");
    assert_eq!(failure.error.code(), ErrorCode::LaunchNotReconciled);
    assert!(
        failure.error.diagnostic.message.contains("仍被证明存活"),
        "the error must name the contradiction: {}",
        failure.error
    );
    let err = engine
        .observe(fixture.machine_id, Some(1))
        .expect_err("a contradictory exit must not be reported as gone");
    assert_eq!(err.code(), ErrorCode::LaunchNotReconciled);
    fixture.cleanup();
}

/// 握手失败但按句柄回收成功的驱动：模拟 spawn 后 QMP 不可用。
struct HandshakeFailDriver {
    inner: FakeDriver,
}

impl MachineDriver for HandshakeFailDriver {
    fn spawn(
        &mut self,
        plan: &FinalBootPlan,
        spec: &LaunchSpec,
        cancel: &InstallCancelToken,
    ) -> Result<DriverSpawn> {
        self.inner.spawn(plan, spec, cancel)
    }

    fn handshake(&mut self, _cancel: &InstallCancelToken) -> Result<()> {
        Err(blocked(
            ErrorCode::ProcessFailed,
            "synthetic QMP handshake failure",
            "the supervisor stops the child by handle before reporting",
        ))
    }

    fn query_status(&mut self) -> Result<QmpStatus> {
        self.inner.query_status()
    }

    fn try_wait(&mut self) -> Result<Option<ExitInfo>> {
        self.inner.try_wait()
    }

    fn request_stop(&mut self, cancel: &InstallCancelToken) -> Result<StopReport> {
        self.inner.request_stop(cancel)
    }

    fn terminate(&mut self) -> Result<ExitInfo> {
        self.inner.terminate()
    }

    fn join(&mut self) {}

    fn qmp_events(&self) -> Vec<QmpEventInfo> {
        Vec::new()
    }
}

/// spawn 后握手失败、子进程已按句柄回收：服务会保持 Starting；引擎会话已结束
/// 且许可已写回 Exited(LaunchFailed)。工作台恢复可以丢弃这个已结束会话，再按
/// 许可结算到 Stopped，不会卡死也不留下旧控制权。
#[test]
fn a_finished_handshake_failure_can_be_discarded_and_settles_as_exited() {
    let fixture = ready_fixture("run-handshake-fail");
    let engine = RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_stop_grace(Duration::from_millis(60))
        .with_process_probe(Arc::new(no_install_process))
        .with_process_scan(Arc::new(|_| {
            taovm_stambha::process::ImageProcessScan::Processes(Vec::new())
        }))
        .with_launch_factory(Arc::new(FnFactory(|_preflight: &RunPreflight| {
            Ok(RunLaunch {
                planner: Box::new(FakeBootPlanner::new()),
                driver: Box::new(HandshakeFailDriver {
                    inner: FakeDriver::new(Vec::new()),
                }),
            })
        })));
    let failure = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect_err("QMP handshake fails after spawn");
    assert!(failure.may_have_started);
    assert_eq!(failure.error.code(), ErrorCode::ProcessFailed);
    assert!(
        engine.active_session(fixture.machine_id),
        "the finished session must stay registered until recovery/observe"
    );
    let stored = engine
        .session_record(fixture.machine_id)
        .expect("record")
        .expect("permit");
    assert_eq!(stored.phase, RunSessionPhase::Exited);
    assert_eq!(stored.exit_reason, Some(RunExitReason::LaunchFailed));
    assert!(
        engine.discard_finished_session(fixture.machine_id),
        "a finished session may be discarded by the recovery path"
    );
    assert!(!engine.active_session(fixture.machine_id));
    let observed = engine
        .observe(fixture.machine_id, Some(1))
        .expect("the recorded exit is authoritative");
    match observed.state {
        RunState::Exited(exit) => assert_eq!(exit.reason, RunExitReason::LaunchFailed),
        other => panic!("unexpected state: {other:?}"),
    }
    fixture.cleanup();
}
