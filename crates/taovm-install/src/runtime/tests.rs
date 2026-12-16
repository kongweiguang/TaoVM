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
    assert_installed_whpx_plan, prime_scheduling_console, submit_scheduling_control,
};
use std::sync::atomic::AtomicUsize;
use taovm_restore::command::{BootPlan, BootPlanExpectation, ProcessCommand};
use taovm_restore::network::PortAvailability;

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
        macos_tools: None,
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

/// 正常运行从已持久化的 Ready 记录重开，仍须交付相同托管计划和独立启动卷。
#[test]
fn normal_start_uses_staged_hosted_configuration() {
    let fixture = ready_fixture("normal-hosted-stage");
    let state = taovm_restore::store::read_prepared_state(&fixture.machine_dir)
        .unwrap()
        .unwrap();
    let source = state.record.media.unwrap().boot_volume_path;
    let config_path = source.join("EFI/stela/stela.cfg");
    let original = std::fs::read(&config_path).unwrap();
    let seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen_in_factory = seen.clone();
    let source_in_factory = source.clone();
    let engine = RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_process_probe(Arc::new(no_install_process))
        .with_launch_factory(Arc::new(FnFactory(move |_preflight: &RunPreflight| {
            Ok(RunLaunch {
                planner: Box::new(NormalHostedPlanner {
                    source: source_in_factory.clone(),
                    seen: seen_in_factory.clone(),
                }),
                driver: Box::new(
                    FakeDriver::new(vec![]).with_plan_assertion(assert_installed_whpx_plan),
                ),
            })
        })));
    engine
        .start(&request(&fixture, 1), fixture.cancel.clone())
        .expect("normal start");
    assert!(seen.load(Ordering::SeqCst));
    let _ = wait_exit(&engine, fixture.machine_id, 1);
    assert_eq!(std::fs::read(config_path).unwrap(), original);
    fixture.cleanup();
}

struct NormalHostedPlanner {
    source: PathBuf,
    seen: Arc<std::sync::atomic::AtomicBool>,
}

impl BootPlanner for NormalHostedPlanner {
    /// 在正常运行入口核对副本与固定参数，随后仍交给生产计划校验。
    fn plan(
        &mut self,
        command: &ProcessCommand,
        expected: &BootPlanExpectation,
        cancel: &InstallCancelToken,
    ) -> Result<BootPlan> {
        let boot = PathBuf::from(
            &command
                .args
                .windows(2)
                .find(|pair| pair[0] == "--boot-volume")
                .unwrap()[1],
        );
        assert_ne!(boot, self.source);
        let cfg = std::fs::read_to_string(boot.join("EFI/stela/stela.cfg")).unwrap();
        assert!(cfg.contains("--guest-network"));
        assert!(cfg.contains("--hosted-reims-base 0x300000000"));
        self.seen.store(true, Ordering::SeqCst);
        FakeBootPlanner::new().plan(command, expected, cancel)
    }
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

/// The optional image belongs to one Ready run only; digest failure happens
/// before spawn, and the confirmed stop removes the generated image.
#[test]
fn macos_tools_one_shot_and_digest_failure() {
    let fixture = ready_fixture("run-macos-tools");
    let engine = engine(&fixture);
    let temp = fixture.machine_dir.join("recovery").join("tmp");
    let input =
        crate::macos_tools_media::fixture_input(&temp, fixture.machine_id, b"synthetic archive");
    let images = || {
        std::fs::read_dir(&temp)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("taovm-tools-")
            })
            .count()
    };
    engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .unwrap();
    assert_eq!(images(), 0);
    engine.stop(fixture.machine_id, 1).unwrap();
    let mut bad = request(&fixture, 2);
    bad.macos_tools = Some(crate::macos_tools_media::MacosToolsInput {
        archive_sha256: "0".repeat(64),
        ..input.clone()
    });
    let failure = engine.start(&bad, InstallCancelToken::new()).unwrap_err();
    assert!(!failure.may_have_started);
    assert_eq!(images(), 0);
    let mut requested = request(&fixture, 3);
    requested.macos_tools = Some(input);
    engine.start(&requested, InstallCancelToken::new()).unwrap();
    assert_eq!(images(), 1);
    engine.stop(fixture.machine_id, 3).unwrap();
    wait_until("tools image removal", || {
        if images() == 0 {
            Ok(())
        } else {
            Err(blocked(
                ErrorCode::ProcessTimeout,
                "image still present",
                "wait",
            ))
        }
    });
    engine
        .start(&request(&fixture, 4), InstallCancelToken::new())
        .unwrap();
    assert_eq!(images(), 0);
    engine.stop(fixture.machine_id, 4).unwrap();
    fixture.cleanup();
}

/// A runtime integrity failure before process creation is definite: it must
/// release the permit, image and staged boot files so repair can be retried;
/// cleanup follows the error reply on the supervisor thread and must be awaited.
#[test]
fn macos_tools_pre_spawn_failure_allows_retry() {
    let fixture = ready_fixture("run-macos-tools-uncertain");
    let temp = fixture.machine_dir.join("recovery").join("tmp");
    let mut run = request(&fixture, 1);
    run.macos_tools = Some(crate::macos_tools_media::fixture_input(
        &temp,
        fixture.machine_id,
        b"archive",
    ));
    let engine =
        engine(&fixture).with_launch_factory(Arc::new(FnFactory(|preflight: &RunPreflight| {
            Ok(RunLaunch {
                planner: Box::new(crate::tests::common::MutatingQemuPlanner {
                    qemu: preflight.trusted.root.join(REL_QEMU),
                }),
                driver: real_driver(preflight)?,
            })
        })));
    let error = engine.start(&run, InstallCancelToken::new()).unwrap_err();
    let phase = engine
        .session_record(fixture.machine_id)
        .unwrap()
        .unwrap()
        .phase;
    let images = std::fs::read_dir(&temp)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("taovm-tools-")
        })
        .count();
    wait_until("staged boot removal", || {
        let stages = std::fs::read_dir(fixture.machine_dir.join("recovery"))
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".taovm-boot-")
            })
            .count();
        if stages == 0 {
            Ok(())
        } else {
            Err(blocked(
                ErrorCode::ProcessTimeout,
                "staged boot still present",
                "wait",
            ))
        }
    });
    fixture.cleanup();
    assert!(!error.may_have_started);
    assert_eq!(phase, RunSessionPhase::Exited);
    assert_eq!(images, 0);
}

/// 即使包内身份自洽，也不能把另一台机器的介质挂入当前运行。
#[test]
fn macos_tools_rejects_valid_package_for_a_different_vm() {
    let fixture = ready_fixture("run-macos-tools-cross-machine");
    let temp = fixture.machine_dir.join("recovery").join("tmp");
    let mut run = request(&fixture, 1);
    run.macos_tools = Some(crate::macos_tools_media::fixture_input(
        &temp,
        Uuid::new_v4(),
        b"archive",
    ));
    let failure = engine(&fixture)
        .start(&run, InstallCancelToken::new())
        .unwrap_err();
    let images = std::fs::read_dir(&temp)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("taovm-tools-")
        })
        .count();
    fixture.cleanup();
    assert!(!failure.may_have_started);
    assert_eq!(failure.error.code(), ErrorCode::InvalidInput);
    assert_eq!(images, 0);
}

/// 模拟创建后无法证明是否回收；任何后续操作都不能伪造子进程状态。
struct UnconfirmedSpawnDriver;

impl MachineDriver for UnconfirmedSpawnDriver {
    /// 返回不确定的启动错误，不创建真实进程；默认驱动契约必须按可能已启动处理。
    fn spawn(
        &mut self,
        _plan: &FinalBootPlan,
        _spec: &LaunchSpec,
        _cancel: &InstallCancelToken,
    ) -> Result<DriverSpawn> {
        Err(blocked(
            ErrorCode::ProcessFailed,
            "synthetic uncertain spawn",
            "reconcile",
        ))
    }
    /// 启动未确认时不能继续握手。
    fn handshake(&mut self, _cancel: &InstallCancelToken) -> Result<()> {
        unreachable!()
    }
    /// 启动未确认时没有可查询的 QMP 通道。
    fn query_status(&mut self) -> Result<QmpStatus> {
        unreachable!()
    }
    /// 未持有进程句柄，不能声称已退出。
    fn try_wait(&mut self) -> Result<Option<ExitInfo>> {
        unreachable!()
    }
    /// 未持有进程句柄，不能声称已停止。
    fn request_stop(&mut self, _cancel: &InstallCancelToken) -> Result<StopReport> {
        unreachable!()
    }
    /// 未持有进程句柄，不能伪造回收结果。
    fn terminate(&mut self) -> Result<ExitInfo> {
        unreachable!()
    }
    /// 本替身没有后台资源；不改变未确认事实。
    fn join(&mut self) {}
    /// 未建立 QMP，因此没有事件证据。
    fn qmp_events(&self) -> Vec<QmpEventInfo> {
        Vec::new()
    }
}

/// 未确认回收时须同时保留启动许可、Tools 镜像和原有 P09 引导副本。
#[test]
fn macos_tools_uncertain_spawn_preserves_permit_and_both_media() {
    let fixture = ready_fixture("run-macos-tools-uncertain-spawn");
    let recovery = fixture.machine_dir.join("recovery");
    let temp = recovery.join("tmp");
    let mut run = request(&fixture, 1);
    run.macos_tools = Some(crate::macos_tools_media::fixture_input(
        &temp,
        fixture.machine_id,
        b"archive",
    ));
    let engine = engine(&fixture).with_launch_factory(Arc::new(FnFactory(|_: &RunPreflight| {
        Ok(RunLaunch {
            planner: Box::new(FakeBootPlanner::new()),
            driver: Box::new(UnconfirmedSpawnDriver),
        })
    })));
    let error = engine.start(&run, InstallCancelToken::new()).unwrap_err();
    assert!(error.may_have_started);
    assert_eq!(
        engine
            .session_record(fixture.machine_id)
            .unwrap()
            .unwrap()
            .phase,
        RunSessionPhase::Launching
    );
    assert_eq!(
        std::fs::read_dir(&temp)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry
                .file_name()
                .to_string_lossy()
                .starts_with("taovm-tools-"))
            .count(),
        1
    );
    assert_eq!(
        std::fs::read_dir(&recovery)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry
                .file_name()
                .to_string_lossy()
                .starts_with(".taovm-boot-"))
            .count(),
        1
    );
    drop(engine);
    fixture.cleanup();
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

/// 用通道固定观察者正在执行的窗口，避免依赖线程调度或延长睡眠复现竞态。
struct BlockingObserver {
    entered: std::sync::mpsc::Sender<(Uuid, u64)>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl RunTerminalObserver for BlockingObserver {
    /// 通知测试回调已进入，再等待释放，以检验停止等待的真实先后顺序。
    fn session_terminated(&self, machine_id: Uuid, generation: u64) {
        self.entered.send((machine_id, generation)).unwrap();
        let _ = self.release.lock().unwrap().recv();
    }
}

/// 合成终态只描述进程事实，不依赖真实设备或系统进程。
fn observer_test_exit(reason: RunExitReason) -> RunExit {
    let success = matches!(
        reason,
        RunExitReason::GuestShutdown | RunExitReason::UserStop
    );
    RunExit {
        code: Some(if success { 0 } else { 1 }),
        success,
        terminated: false,
        reason,
        waited_ms: 0,
        reclaimed: true,
    }
}

/// 已发布终态不能让停止等待越过仍在执行的观察者；正常退出、停止、崩溃、
/// 启动失败与未确认回收都保留原事实，重复终态也不能提前结束第一次回调。
#[test]
fn terminal_wait_waits_for_observer_completion() {
    for terminal in [
        RunState::Exited(observer_test_exit(RunExitReason::GuestShutdown)),
        RunState::Exited(observer_test_exit(RunExitReason::UserStop)),
        RunState::Exited(observer_test_exit(RunExitReason::EngineCrash)),
        RunState::Exited(observer_test_exit(RunExitReason::LaunchFailed)),
        RunState::Unverified,
    ] {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let observer = Arc::new(BlockingObserver {
            entered: entered_tx,
            release: Mutex::new(release_rx),
        });
        let session =
            RunSession::prepare(Uuid::nil(), 9, Duration::ZERO, Some(observer), Vec::new());
        let finishing = {
            let session = Arc::clone(&session);
            let terminal = terminal.clone();
            std::thread::spawn(move || session.finish(terminal))
        };
        assert_eq!(
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            (Uuid::nil(), 9)
        );
        assert_eq!(session.current_state(), terminal);
        let waited_for_callback = matches!(
            session.wait_terminal(Duration::ZERO),
            TerminalWait::TimedOut
        );
        session.finish(RunState::Unverified);
        let still_waiting = matches!(
            session.wait_terminal(Duration::ZERO),
            TerminalWait::TimedOut
        );
        let unchanged = session.current_state() == terminal;
        release_tx.send(()).unwrap();
        finishing.join().unwrap();
        assert!(
            waited_for_callback && still_waiting,
            "terminal wait returned before observer completed"
        );
        assert!(
            unchanged,
            "a duplicate terminal must not overwrite the first"
        );
        assert!(
            entered_rx.try_recv().is_err(),
            "observer must run exactly once"
        );
        match terminal {
            RunState::Exited(expected) => match session.wait_terminal(Duration::ZERO) {
                TerminalWait::Exited(actual) => assert_eq!(actual, expected),
                _ => panic!("expected confirmed exit"),
            },
            RunState::Unverified => assert!(matches!(
                session.wait_terminal(Duration::ZERO),
                TerminalWait::Unverified
            )),
            _ => unreachable!(),
        }
    }
}

/// 停止先后两条路径都须等待回调；等待期间旧会话被观测移除并换代时，
/// 旧停止操作不能把新会话从表里删掉。
#[test]
fn stop_waits_for_observer_and_preserves_replacement_session() {
    for terminal_first in [false, true] {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let session = RunSession::prepare(
            Uuid::nil(),
            9,
            Duration::ZERO,
            Some(Arc::new(BlockingObserver {
                entered: entered_tx,
                release: Mutex::new(release_rx),
            })),
            Vec::new(),
        );
        session.set_state(RunState::Running);
        let engine = Arc::new(RuntimeEngine::new(PathBuf::new()));
        engine
            .sessions
            .lock()
            .unwrap()
            .insert(Uuid::nil(), Arc::clone(&session));
        let finish = |session: &Arc<RunSession>| {
            let session = Arc::clone(session);
            std::thread::spawn(move || {
                session.finish(RunState::Exited(observer_test_exit(
                    RunExitReason::UserStop,
                )))
            })
        };
        let first_finish = terminal_first.then(|| finish(&session));
        if terminal_first {
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (stopped_tx, stopped_rx) = std::sync::mpsc::channel();
        let stopping = {
            let engine = Arc::clone(&engine);
            std::thread::spawn(move || {
                started_tx.send(()).unwrap();
                stopped_tx.send(engine.stop(Uuid::nil(), 9)).unwrap();
            })
        };
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let finishing = if let Some(finishing) = first_finish {
            finishing
        } else {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !session.stop_requested() {
                assert!(Instant::now() < deadline, "stop was not requested");
                std::thread::yield_now();
            }
            let finishing = finish(&session);
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            finishing
        };
        let early = stopped_rx.recv_timeout(Duration::from_millis(100));
        let returned_early = early.is_ok();
        let replacement = if terminal_first {
            None
        } else {
            assert!(matches!(
                engine.observe(Uuid::nil(), Some(9)).unwrap().state,
                RunState::Exited(_)
            ));
            let replacement =
                RunSession::prepare(Uuid::nil(), 10, Duration::ZERO, None, Vec::new());
            engine
                .sessions
                .lock()
                .unwrap()
                .insert(Uuid::nil(), Arc::clone(&replacement));
            Some(replacement)
        };
        release_tx.send(()).unwrap();
        finishing.join().unwrap();
        let stopped = match early {
            Ok(result) => result,
            Err(_) => stopped_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        };
        stopping.join().unwrap();
        assert!(!returned_early, "stop returned before observer completed");
        assert!(stopped.unwrap().reclaimed);
        assert!(entered_rx.try_recv().is_err());
        if let Some(replacement) = replacement {
            assert!(Arc::ptr_eq(
                &engine.session_opt(Uuid::nil()).unwrap(),
                &replacement
            ));
        } else {
            assert!(engine.session_opt(Uuid::nil()).is_none());
        }
    }
}

/// 观察者 panic 被隔离后仍须唤醒停止等待，不能丢失已确认退出。
#[test]
fn observer_panic_still_completes_terminal_wait() {
    struct PanicObserver;
    impl RunTerminalObserver for PanicObserver {
        /// 注入回调异常，验证监督线程仍能结算终态。
        fn session_terminated(&self, _: Uuid, _: u64) {
            panic!("observer fixture panic");
        }
    }
    let session = RunSession::prepare(
        Uuid::nil(),
        9,
        Duration::ZERO,
        Some(Arc::new(PanicObserver)),
        Vec::new(),
    );
    session.finish(RunState::Exited(observer_test_exit(
        RunExitReason::GuestShutdown,
    )));
    assert!(matches!(
        session.wait_terminal(Duration::ZERO),
        TerminalWait::Exited(_)
    ));
}

/// 未确认回收仍须返回原有错误并丢弃旧句柄，不能因等待观察者变成成功退出。
#[test]
fn unverified_stop_keeps_its_error_and_forgets_old_session() {
    let engine = RuntimeEngine::new(PathBuf::new());
    let session = RunSession::prepare(Uuid::nil(), 9, Duration::ZERO, None, Vec::new());
    session.finish(RunState::Unverified);
    engine.sessions.lock().unwrap().insert(Uuid::nil(), session);
    let error = engine.stop(Uuid::nil(), 9).unwrap_err();
    assert_eq!(error.code(), ErrorCode::ProcessTimeout);
    assert!(engine.session_opt(Uuid::nil()).is_none());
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

/// 双显示夹具要求后台启动并严格匹配选择器。校验正常运行取的是 Reims 帧，关窗只结束观察。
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
    assert_eq!((frame.marker.width, frame.marker.height), (1920, 1080));
    assert_eq!(frame.pixels[0], 0x5A);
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
        port_forwards: Vec::new(),
        port_check_passed: false,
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
    let mut media_request = request(&fixture, 2);
    media_request.macos_tools = Some(crate::macos_tools_media::MacosToolsInput {
        archive: fixture.root.join("missing-archive"),
        archive_sha256: "0".repeat(64),
        installer: fixture.root.join("missing-installer"),
        installer_sha256: "0".repeat(64),
        machine_id: fixture.machine_id,
        host_fingerprint: "ab".repeat(32),
        tools_port: 43210,
    });
    let failure = engine
        .start(&media_request, InstallCancelToken::new())
        .expect_err("not installed with media");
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
        port_forwards: Vec::new(),
        port_check_passed: false,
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

/// 计划里出现安装器槽位时必须拒绝并通知本代次终态；installer 未退役不应
/// 阻碍正常运行，且失败不得包装成成功或产生重复通知。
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
    let observer = Arc::new(RecordingObserver::default());
    engine.set_terminal_observer(observer.clone());
    let failure = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect_err("installer argv");
    assert_eq!(
        *observer.events.lock().unwrap(),
        vec![(fixture.machine_id, 1)]
    );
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

/// 计划阶段取消不能创建进程，须保留取消错误与可对账记录，并通知本代次一次。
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
    let observer = Arc::new(RecordingObserver::default());
    engine.set_terminal_observer(observer.clone());
    let failure = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect_err("cancelled plan");
    assert_eq!(
        *observer.events.lock().unwrap(),
        vec![(fixture.machine_id, 1)]
    );
    assert_eq!(failure.error.code(), ErrorCode::Cancelled);
    assert!(!failure.may_have_started);
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    let stored = engine.session_record(fixture.machine_id).unwrap().unwrap();
    assert_eq!(stored.phase, RunSessionPhase::Exited);
    assert_eq!(stored.exit_reason, Some(RunExitReason::LaunchFailed));
    assert!(!engine.active_session(fixture.machine_id));
    fixture.cleanup();
}

/// 真实取消令牌在启动阶段被读取后，已创建的会话仍要通知一次；不能把取消
/// 包装成成功，也不能留下活动会话或启动真实进程。
#[test]
fn cancelled_token_notifies_the_created_session_once() {
    let fixture = ready_fixture("run-terminal-cancel-token");
    let engine = engine(&fixture);
    let observer = Arc::new(RecordingObserver::default());
    engine.set_terminal_observer(observer.clone());
    let cancel = InstallCancelToken::new();
    cancel.cancel();
    let failure = engine
        .start(&request(&fixture, 4), cancel)
        .expect_err("cancelled launch");
    assert_eq!(failure.error.code(), ErrorCode::Cancelled);
    assert!(!failure.may_have_started);
    assert_eq!(
        *observer.events.lock().unwrap(),
        vec![(fixture.machine_id, 4)]
    );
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
        port_forwards: Vec::new(),
        port_check_passed: false,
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

/// 带转发的 Ready 夹具：其余步骤与 [`ready_fixture`] 完全一致，只让 P04 投影
/// 多出用户显式配置的转发规则。端口由调用方给出，测试里通常是临时选出的空闲端口。
fn ready_fixture_forwards(prefix: &str, forwards: &[(u16, u16)]) -> Fixture {
    let fixture = Fixture::with_qmp_runtime_forwards(prefix, forwards);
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
    assert_eq!(drive.stage, Stage::Ready);
    drop(prepared);
    fixture
}

/// 可在测试中翻转的端口探测替身。
///
/// 为什么不直接用真实绑定：夹具 QEMU 不监听任何端口（也不允许真实监听）。
/// 报告逻辑关心的正是“绑定失败 = 有人在监听”这一事实本身，所以这里只替掉
/// 事实来源，引擎侧的判定链（pid、代次、规则、两项证据）保持生产实现。
#[derive(Debug)]
struct SwitchProbe {
    in_use: Arc<std::sync::atomic::AtomicBool>,
}

impl LoopbackPortProbe for SwitchProbe {
    fn probe(&self, _host_port: u16) -> PortAvailability {
        if self.in_use.load(std::sync::atomic::Ordering::SeqCst) {
            PortAvailability::InUse {
                detail: "synthetic listener".to_owned(),
            }
        } else {
            PortAvailability::Free
        }
    }
}

/// 只为“本用例真的 spawn 出来的 QEMU”回答存活；安装记录里的旧 PID 一律回答已退出。
///
/// 为什么必须区分：同一次 `start` 既要用进程事实证明“安装进程已结束”，又要证明
/// “刚启动的 QEMU 仍存活”。一个笼统的 Running/NotRunning 会让两条相反的门禁
/// 其中一条永远错误。
fn engine_with_forwards_probe(
    fixture: &Fixture,
    forwards: &[(u16, u16)],
    in_use: Arc<std::sync::atomic::AtomicBool>,
) -> RuntimeEngine {
    let record = taovm_restore::store::read_prepared_state(&fixture.machine_dir)
        .expect("state")
        .expect("prepared")
        .record;
    let mut install_pids = Vec::new();
    for process in [
        record.restore.as_ref().map(|restore| &restore.process),
        record
            .post_install
            .as_ref()
            .map(|post_install| &post_install.process),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(pid) = process.pid() {
            install_pids.push(pid);
        }
    }
    let _ = forwards;
    RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_stop_grace(Duration::from_millis(300))
        .with_process_scan(Arc::new(|_| {
            taovm_stambha::process::ImageProcessScan::Processes(Vec::new())
        }))
        .with_process_probe(Arc::new(move |pid: u32| {
            if install_pids.contains(&pid) {
                return ProcessProbe::NotRunning;
            }
            let identity = ProcessIdentity::capture(pid);
            if identity.start_time.is_some() {
                ProcessProbe::Running(identity)
            } else {
                ProcessProbe::NotRunning
            }
        }))
        .with_port_probe(Arc::new(SwitchProbe { in_use }))
        .with_launch_factory(Arc::new(FnFactory(|preflight: &RunPreflight| {
            Ok(RunLaunch {
                planner: Box::new(FakeBootPlanner::new()),
                driver: real_driver(preflight)?,
            })
        })))
}

/// 从系统临时端口拿一个此刻空闲的端口号：只做一次绑定后立即释放，不发起连接。
fn free_loopback_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("ephemeral bind");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);
    port
}

/// 读取当前运行许可（测试里用来取会话的真实 pid 与启动时间）。
fn current_permit(engine: &RuntimeEngine, machine: Uuid) -> RunSessionRecord {
    engine
        .session_record(machine)
        .expect("read permit")
        .expect("permit exists")
}

/// 没有配置转发时报告 `NotRequested`：不需要会话，也不能把“没有转发”说成“已建立”。
#[test]
fn forward_report_without_rules_is_not_requested() {
    let fixture = ready_fixture("run-forward-none");
    let engine = engine(&fixture);
    let report = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(report.state, ForwardReportState::NotRequested);
    assert!(report.rules.is_empty());
    assert!(!report.is_confirmed());
    fixture.cleanup();
}

/// 转发报告的完整判定链：只有“同一会话代次 + 进程身份 + 启动规则 + 端口被占用 +
/// QEMU 自己报告”才成立；撤掉任一事实都必须降级，不能沿用上一次结论。
#[test]
fn forward_report_requires_live_identity_listener_and_qemu_report() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-report", &[(port, 22)]);
    let in_use = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let engine = engine_with_forwards_probe(&fixture, &[(port, 22)], in_use.clone());
    let layout = RecoveryLayout::open(&fixture.machine_dir).expect("layout");
    let usernet = layout.recovery_dir().join("fixture-usernet.txt");

    let report = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start");
    assert_eq!(
        report.port_forwards,
        vec![LoopbackForward::new(port, 22).expect("forward")],
        "the launch report must carry the rules that were actually written into argv"
    );

    // 端口尚未被占用：不能把“计划已生成”当成“已在监听”。
    let pending = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(
        pending.state,
        ForwardReportState::Invalidated,
        "detail: {}",
        pending.detail
    );
    assert!(pending.rules.iter().all(|rule| !rule.listener_present));

    // 端口被占用，但 QEMU 的报告里没有这条规则：报告可读且缺规则 → 监听不是它建立的，
    // 报告直接失效，而不是“待确认”或“已确认”。
    in_use.store(true, std::sync::atomic::Ordering::SeqCst);
    std::fs::write(&usernet, "Hub -1 (stela-net):\r\n").expect("write usernet");
    let without_rule = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(without_rule.state, ForwardReportState::Invalidated);
    assert!(without_rule.rules.iter().all(|rule| rule.listener_present));

    // 端口被占用且 QEMU 报告了同一规则：这才成立。
    // 文本形状来自主控的真实验收证据（`forward-whpx-04.json`）：
    // “Hub -1”、十六进制 FD `4c8`、目的地址是来宾地址 `10.0.2.15`。
    std::fs::write(
        &usernet,
        format!(
            "Hub -1 (stela-net):\r\n  Protocol[State]    FD  Source Address  Port   Dest. Address  Port RecvQ SendQ\r\n  TCP[HOST_FORWARD] 4c8       127.0.0.1 {port}       10.0.2.15    22     0     0\r\n"
        ),
    )
    .expect("write usernet");
    let confirmed = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(confirmed.state, ForwardReportState::Confirmed);
    assert!(confirmed.rules.iter().all(|rule| rule.qemu_reported));
    assert_eq!(confirmed.generation, 1);
    assert_eq!(confirmed.pid, Some(report.pid));

    // QEMU 改报别的监听（例如端口被转发到别处）：结论必须立即失效。
    std::fs::write(
        &usernet,
        "VLAN 0 (stela-net):\n  TCP[HOST_FORWARD]  12  0.0.0.0  2200  0.0.0.0  22  0  0\n",
    )
    .expect("write usernet");
    let withdrawn = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_ne!(withdrawn.state, ForwardReportState::Confirmed);

    engine.stop(fixture.machine_id, 1).expect("stop");
    let stopped = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(stopped.state, ForwardReportState::Invalidated);
    fixture.cleanup();
}

/// 端口冲突必须在写启动许可之前阻断：这是“启动前真实独占绑定”的产品语义。
#[test]
fn a_busy_loopback_port_refuses_the_start_before_writing_a_permit() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-busy", &[(port, 22)]);
    let in_use = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let engine = engine_with_forwards_probe(&fixture, &[(port, 22)], in_use);
    let layout = RecoveryLayout::open(&fixture.machine_dir).expect("layout");

    let failure = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect_err("a busy port must block the start");
    assert_eq!(failure.error.code(), ErrorCode::PortUnavailable);
    assert!(!failure.may_have_started);
    assert!(
        !layout.recovery_dir().join(RUN_SESSION_FILE).exists(),
        "a refused start must not leave a launch permit"
    );
    assert!(!engine.active_session(fixture.machine_id));
    fixture.cleanup();
}

/// 本进程的端口预留账本必须挡住“两台机器抢同一宿主端口”。
///
/// 为什么不能只靠真实独占绑定：两个 `start` 可以先后探测到“空闲”，随后由各自的
/// QEMU 去抢同一个端口；那时启动许可已经写下，失败发生在 spawn 之后。账本把冲突
/// 提前到写许可之前，错误也变成用户能处理的 `port_unavailable`。
#[test]
fn a_port_reserved_by_another_session_blocks_the_second_start() {
    let port = free_loopback_port();
    let first = ready_fixture_forwards("run-forward-shared-a", &[(port, 22)]);
    let second = ready_fixture_forwards("run-forward-shared-b", &[(port, 22)]);
    let ledger = Arc::new(PortReservations::new());
    let probe_in_use = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let first_engine = engine_with_forwards_probe(&first, &[(port, 22)], probe_in_use.clone())
        .with_ports(ledger.clone());
    let second_engine =
        engine_with_forwards_probe(&second, &[(port, 22)], probe_in_use).with_ports(ledger.clone());

    first_engine
        .start(&request(&first, 1), InstallCancelToken::new())
        .expect("first machine owns the port");
    let failure = second_engine
        .start(&request(&second, 1), InstallCancelToken::new())
        .expect_err("the same host port cannot be forwarded twice");
    assert_eq!(failure.error.code(), ErrorCode::PortUnavailable);
    assert!(!failure.may_have_started);

    first_engine.stop(first.machine_id, 1).expect("stop");
    // 租约随监督线程结束而释放；线程收尾与 `stop` 返回之间有一个极短窗口，
    // 因此轮询而不是断言瞬时状态。
    wait_until("port lease release", || {
        if ledger.reserved_ports().contains(&port) {
            Err(blocked(
                ErrorCode::PortUnavailable,
                "lease still held",
                "wait",
            ))
        } else {
            Ok(())
        }
    });
    first.cleanup();
    second.cleanup();
}

/// 写一份“已 ACK 的正常运行许可”，模拟客户端重开后只剩持久化证据的现场。
///
/// 这里用测试进程自己的 pid 作为 QEMU pid：它确实存活、启动时间也确实可读，
/// 因此能覆盖“进程身份仍可核对但没有控制通道”这条路径，而不需要留下一个真实子进程。
fn write_running_permit(
    fixture: &Fixture,
    generation: u64,
    pid: u32,
    process_start_time: u64,
    rules: Vec<LoopbackForward>,
) {
    write_run_permit(
        fixture,
        generation,
        RunSessionPhase::Running,
        pid,
        Some(process_start_time),
        rules,
    );
}

/// 写一份任意阶段/身份的运行许可。
///
/// `process_start_time: None` 模拟旧客户端或中断写入留下的“只有 pid、没有启动
/// 时间”记录；`RunSessionPhase::Exited` 用来验证“记录退出”不能直接当成“进程已结束”。
fn write_run_permit(
    fixture: &Fixture,
    generation: u64,
    phase: RunSessionPhase,
    pid: u32,
    process_start_time: Option<u64>,
    rules: Vec<LoopbackForward>,
) {
    let layout = RecoveryLayout::open(&fixture.machine_dir).expect("layout");
    let record = RunSessionRecord {
        schema_version: RUN_SESSION_SCHEMA,
        machine_id: fixture.machine_id,
        generation,
        phase,
        permit_id: Uuid::new_v4(),
        pid: Some(pid),
        process_start_time,
        qemu_args_sha256: "a".repeat(64),
        runtime_manifest_sha256: "b".repeat(64),
        engine_sha256: "c".repeat(64),
        console_device: None,
        started_at: Timestamp::now(),
        updated_at: Timestamp::now(),
        exit_reason: None,
        exit_code: None,
        exit_success: None,
        note: None,
        port_forwards: rules,
        port_check_passed: true,
    };
    write_session_record(&layout, &record).expect("write run permit");
}

/// 进程身份探测：只把测试进程当作存活，其余（安装夹具 pid 等）都回答已退出。
fn own_process_only() -> Arc<dyn Fn(u32) -> ProcessProbe + Send + Sync> {
    let own = std::process::id();
    Arc::new(move |pid: u32| {
        if pid == own {
            ProcessProbe::Running(ProcessIdentity::capture(own))
        } else {
            ProcessProbe::NotRunning
        }
    })
}

/// 阻断 1 回归：保存一个“下次启动生效”的删除，不得让已经开着的监听从报告里消失。
///
/// 报告的规则必须来自启动记录；如果它去读当前投影，这里会退化成“本次启动未配置转发”。
#[test]
fn forward_report_keeps_the_launch_rule_after_a_pending_config_change() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-pending", &[(port, 22)]);
    let in_use = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let engine = engine_with_forwards_probe(&fixture, &[(port, 22)], in_use.clone());
    let layout = RecoveryLayout::open(&fixture.machine_dir).expect("layout");
    std::fs::write(
        layout.recovery_dir().join("fixture-usernet.txt"),
        format!(
            "Hub -1 (stela-net):\r\n  Protocol[State]    FD  Source Address  Port   Dest. Address  Port RecvQ SendQ\r\n  TCP[HOST_FORWARD] 4c8       127.0.0.1 {port}       10.0.2.15    22     0     0\r\n"
        ),
    )
    .expect("write usernet");
    let report = engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start");
    in_use.store(true, std::sync::atomic::Ordering::SeqCst);

    // 模拟“配置页删除该条并保存”：投影里不再有转发，但本次启动的 argv 不会变。
    let projection = fixture.machine_dir.join("machine.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&projection).expect("projection")).expect("json");
    value["machine"]["spec"]["port_forwards"] = serde_json::json!([]);
    value["machine"]["spec"]["network"] = serde_json::json!({ "mode": "nat" });
    std::fs::write(&projection, serde_json::to_vec(&value).expect("encode")).expect("write");

    let after = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(
        after.state,
        ForwardReportState::Confirmed,
        "detail: {} missing: {:?}",
        after.detail,
        after.missing
    );
    assert_eq!(after.rules.len(), 1);
    assert_eq!(after.rules[0].host_port, port);
    assert_eq!(after.pid, Some(report.pid));
    assert_eq!(
        after.source,
        Some(ForwardEvidenceSource::RunSession { generation: 1 })
    );

    engine.stop(fixture.machine_id, 1).expect("stop");
    fixture.cleanup();
}

/// 代次不一致（运行许可分支）不得声称进程存活或监听已建立。
///
/// 回归的是 `report_from_run_permit` 里曾经的 `process_alive: true`：它会把
/// “QEMU 仍存活”写进 facts，而实际上根本没有核对身份。现在只允许输出已知规则
/// （全部标为未取证）与“未核对”的原因。
#[test]
fn a_permit_generation_mismatch_does_not_claim_anything_unverified() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-permit-mismatch", &[(port, 22)]);
    let pid = std::process::id();
    let start = ProcessIdentity::capture(pid)
        .start_time
        .expect("the test process must expose a start time");
    write_running_permit(
        &fixture,
        3,
        pid,
        start,
        vec![LoopbackForward::new(port, 22).expect("forward")],
    );
    let engine = RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_process_scan(Arc::new(|_| {
            taovm_stambha::process::ImageProcessScan::Processes(Vec::new())
        }))
        .with_process_probe(own_process_only())
        .with_port_probe(Arc::new(SwitchProbe {
            in_use: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }));

    let report = engine
        .forward_report(fixture.machine_id, 4)
        .expect("report");
    assert_eq!(report.state, ForwardReportState::Unconfirmed);
    assert!(
        report
            .facts
            .iter()
            .all(|fact| !fact.contains("存活") && !fact.contains("已退出")),
        "facts must not claim liveness: {:?}",
        report.facts
    );
    assert!(
        report
            .rules
            .iter()
            .all(|rule| !rule.listener_present && !rule.qemu_reported),
        "rules must be marked as not inspected"
    );
    assert!(
        report.missing.iter().any(|item| item.contains("不一致")),
        "missing: {:?}",
        report.missing
    );
    assert!(
        report.missing.iter().any(|item| item.contains("未核对")),
        "missing: {:?}",
        report.missing
    );
    fixture.cleanup();
}

/// 代次不一致（受控会话分支）同样不得声称存活或探测端口。
#[test]
fn a_session_generation_mismatch_does_not_claim_anything_unverified() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-session-mismatch", &[(port, 22)]);
    let engine = engine_with_forwards_probe(
        &fixture,
        &[(port, 22)],
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start");

    let report = engine
        .forward_report(fixture.machine_id, 2)
        .expect("report");
    assert_eq!(report.state, ForwardReportState::Unconfirmed);
    assert!(
        report
            .facts
            .iter()
            .all(|fact| !fact.contains("存活") && !fact.contains("已退出")),
        "facts must not claim liveness: {:?}",
        report.facts
    );
    assert!(report.rules.iter().all(|rule| !rule.listener_present));
    assert!(
        report.missing.iter().any(|item| item.contains("代次")),
        "missing: {:?}",
        report.missing
    );

    engine.stop(fixture.machine_id, 1).expect("stop");
    fixture.cleanup();
}

/// 受控会话也必须核对“同一份运行许可”的身份：删掉许可后不能继续声称存活。
///
/// 回归的是 `session_evidence` 把会话 pid 与任意一份许可的启动时间直接拼接，
/// 以及 `forward_report` 对受控会话硬编码 `process_alive: true`。
#[test]
fn a_controlled_session_without_a_permit_is_not_claimed_alive() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-session-no-permit", &[(port, 22)]);
    let in_use = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let engine = engine_with_forwards_probe(&fixture, &[(port, 22)], in_use.clone());
    let layout = RecoveryLayout::open(&fixture.machine_dir).expect("layout");
    std::fs::write(
        layout.recovery_dir().join("fixture-usernet.txt"),
        format!(
            "Hub -1 (stela-net):\r\n  Protocol[State]    FD  Source Address  Port   Dest. Address  Port RecvQ SendQ\r\n  TCP[HOST_FORWARD] 4c8       127.0.0.1 {port}       10.0.2.15    22     0     0\r\n"
        ),
    )
    .expect("write usernet");
    engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start");
    // 启动后再把“端口被占用”的事实打开：启动前的真实绑定检查不能被绕过。
    in_use.store(true, std::sync::atomic::Ordering::SeqCst);
    let confirmed = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(
        confirmed.state,
        ForwardReportState::Confirmed,
        "detail: {}",
        confirmed.detail
    );

    std::fs::remove_file(layout.recovery_dir().join(RUN_SESSION_FILE)).expect("remove permit");
    let report = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(report.state, ForwardReportState::Unconfirmed);
    assert!(!report.is_confirmed());
    assert!(
        report.facts.iter().all(|fact| !fact.contains("仍存活")),
        "facts: {:?}",
        report.facts
    );
    assert!(
        report.missing.iter().any(|item| item.contains("运行许可")),
        "missing: {:?}",
        report.missing
    );

    engine.stop(fixture.machine_id, 1).expect("stop");
    fixture.cleanup();
}

/// 许可里的 pid 与会话 pid 不一致：不得把会话 pid 与那份许可的启动时间拼在一起。
#[test]
fn a_controlled_session_rejects_a_permit_for_another_pid() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-session-pid", &[(port, 22)]);
    let engine = engine_with_forwards_probe(
        &fixture,
        &[(port, 22)],
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start");
    let permit = current_permit(&engine, fixture.machine_id);
    let session_pid = permit.pid.expect("session pid");
    let own = std::process::id();
    assert_ne!(own, session_pid, "the fixture QEMU must be a child process");
    let own_start = ProcessIdentity::capture(own)
        .start_time
        .expect("the test process must expose a start time");
    write_run_permit(
        &fixture,
        1,
        RunSessionPhase::Running,
        own,
        Some(own_start),
        permit.port_forwards.clone(),
    );

    let report = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(report.state, ForwardReportState::Unconfirmed);
    assert_eq!(report.pid, Some(session_pid));
    assert_eq!(
        report.process_start_time, None,
        "must not stitch the session pid to another permit's start time"
    );
    assert!(
        report.facts.iter().all(|fact| !fact.contains("仍存活")),
        "facts: {:?}",
        report.facts
    );
    assert!(
        report.missing.iter().any(|item| item.contains("不一致")),
        "missing: {:?}",
        report.missing
    );

    engine.stop(fixture.machine_id, 1).expect("stop");
    fixture.cleanup();
}

/// 许可代次与会话代次不一致：不得借用另一代的启动时间，也不得声称存活。
#[test]
fn a_controlled_session_rejects_a_permit_from_another_generation() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-session-permit-gen", &[(port, 22)]);
    let engine = engine_with_forwards_probe(
        &fixture,
        &[(port, 22)],
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start");
    let permit = current_permit(&engine, fixture.machine_id);
    let session_pid = permit.pid.expect("session pid");
    let session_start = permit.process_start_time.expect("session start time");
    write_run_permit(
        &fixture,
        2,
        RunSessionPhase::Running,
        session_pid,
        Some(session_start),
        permit.port_forwards.clone(),
    );

    let report = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(report.state, ForwardReportState::Unconfirmed);
    assert_eq!(report.pid, Some(session_pid));
    assert_eq!(report.process_start_time, None);
    assert!(
        report.facts.iter().all(|fact| !fact.contains("仍存活")),
        "facts: {:?}",
        report.facts
    );
    assert!(
        report.missing.iter().any(|item| item.contains("代次")),
        "missing: {:?}",
        report.missing
    );

    engine.stop(fixture.machine_id, 1).expect("stop");
    fixture.cleanup();
}

/// 同一 pid 的启动时间不同：说明系统已复用该 pid，受控会话也不能声称“就是它”。
#[test]
fn a_controlled_session_rejects_a_reused_pid() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-session-reuse", &[(port, 22)]);
    let engine = engine_with_forwards_probe(
        &fixture,
        &[(port, 22)],
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start");
    let permit = current_permit(&engine, fixture.machine_id);
    let session_pid = permit.pid.expect("session pid");
    let session_start = permit.process_start_time.expect("session start time");
    write_run_permit(
        &fixture,
        1,
        RunSessionPhase::Running,
        session_pid,
        Some(session_start + 1),
        permit.port_forwards.clone(),
    );

    let report = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(report.state, ForwardReportState::Invalidated);
    assert!(
        report
            .facts
            .iter()
            .any(|fact| fact.contains("启动时间与记录不同")),
        "facts: {:?}",
        report.facts
    );

    engine.stop(fixture.machine_id, 1).expect("stop");
    fixture.cleanup();
}

/// 许可记录已退出、但 pid+启动时间仍证明该进程存活：受控会话也不能据此声称存活。
#[test]
fn a_controlled_session_rejects_an_exited_permit_for_a_live_process() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-session-exited-live", &[(port, 22)]);
    let engine = engine_with_forwards_probe(
        &fixture,
        &[(port, 22)],
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    engine
        .start(&request(&fixture, 1), InstallCancelToken::new())
        .expect("start");
    let permit = current_permit(&engine, fixture.machine_id);
    let session_pid = permit.pid.expect("session pid");
    let session_start = permit.process_start_time.expect("session start time");
    write_run_permit(
        &fixture,
        1,
        RunSessionPhase::Exited,
        session_pid,
        Some(session_start),
        permit.port_forwards.clone(),
    );

    let report = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(report.state, ForwardReportState::Unconfirmed);
    assert!(report.detail.contains("矛盾"), "detail: {}", report.detail);
    assert!(
        report.facts.iter().all(|fact| !fact.contains("仍存活")),
        "facts: {:?}",
        report.facts
    );

    engine.stop(fixture.machine_id, 1).expect("stop");
    fixture.cleanup();
}

/// 重开后的运行许可同样要核对启动时间：pid 被复用时不得报“已观察到监听”。
#[test]
fn a_persisted_permit_with_a_reused_pid_is_invalidated() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-permit-reuse", &[(port, 22)]);
    let own = std::process::id();
    let own_start = ProcessIdentity::capture(own)
        .start_time
        .expect("the test process must expose a start time");
    write_running_permit(
        &fixture,
        1,
        own,
        own_start + 1,
        vec![LoopbackForward::new(port, 22).expect("forward")],
    );
    let engine = RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_process_scan(Arc::new(|_| {
            taovm_stambha::process::ImageProcessScan::Processes(Vec::new())
        }))
        .with_process_probe(own_process_only())
        .with_port_probe(Arc::new(SwitchProbe {
            in_use: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }));

    let report = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(report.state, ForwardReportState::Invalidated);
    assert!(
        report
            .facts
            .iter()
            .any(|fact| fact.contains("启动时间与记录不同")),
        "facts: {:?}",
        report.facts
    );
    fixture.cleanup();
}

/// 重开后的许可缺少启动时间：不能证明还是当初的进程，只能报待确认。
#[test]
fn a_persisted_permit_without_a_start_time_is_unconfirmed() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-permit-no-start", &[(port, 22)]);
    let own = std::process::id();
    write_run_permit(
        &fixture,
        1,
        RunSessionPhase::Running,
        own,
        None,
        vec![LoopbackForward::new(port, 22).expect("forward")],
    );
    let engine = RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_process_scan(Arc::new(|_| {
            taovm_stambha::process::ImageProcessScan::Processes(Vec::new())
        }))
        .with_process_probe(own_process_only())
        .with_port_probe(Arc::new(SwitchProbe {
            in_use: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }));

    let report = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(report.state, ForwardReportState::Unconfirmed);
    assert!(
        report.facts.iter().all(|fact| !fact.contains("仍存活")),
        "facts: {:?}",
        report.facts
    );
    assert!(
        report
            .missing
            .iter()
            .any(|item| item.contains("启动时间") || item.contains("身份")),
        "missing: {:?}",
        report.missing
    );
    fixture.cleanup();
}

/// “记录退出”不是“进程已结束”的证据：pid + 启动时间仍证明存活时只能待确认。
///
/// 同时钉住代次检查的顺序：请求另一个代次时先报代次不一致，不把旧许可的
/// “已退出”当成对当前请求的结论。
#[test]
fn an_exited_permit_with_a_live_process_is_not_reported_as_released() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-exited-live", &[(port, 22)]);
    let own = std::process::id();
    let own_start = ProcessIdentity::capture(own)
        .start_time
        .expect("the test process must expose a start time");
    write_run_permit(
        &fixture,
        3,
        RunSessionPhase::Exited,
        own,
        Some(own_start),
        vec![LoopbackForward::new(port, 22).expect("forward")],
    );
    let engine = RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_process_scan(Arc::new(|_| {
            taovm_stambha::process::ImageProcessScan::Processes(Vec::new())
        }))
        .with_process_probe(own_process_only())
        .with_port_probe(Arc::new(SwitchProbe {
            in_use: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }));

    let mismatch = engine
        .forward_report(fixture.machine_id, 4)
        .expect("report");
    assert_eq!(mismatch.state, ForwardReportState::Unconfirmed);
    assert!(
        mismatch.missing.iter().any(|item| item.contains("不一致")),
        "missing: {:?}",
        mismatch.missing
    );
    assert!(
        mismatch
            .facts
            .iter()
            .all(|fact| !fact.contains("已退出") && !fact.contains("仍存活")),
        "facts: {:?}",
        mismatch.facts
    );

    let report = engine
        .forward_report(fixture.machine_id, 3)
        .expect("report");
    assert_eq!(report.state, ForwardReportState::Unconfirmed);
    assert!(
        report.detail.contains("已退出") && report.detail.contains("存活"),
        "detail: {}",
        report.detail
    );
    assert!(
        report
            .rules
            .iter()
            .all(|rule| rule.owner != ListenerOwner::Recorded),
        "rules: {:?}",
        report.rules
    );
    fixture.cleanup();
}

/// 安装阶段的转发同样要核对 pid + 启动时间：复用或缺失都不得报“已观察到监听”。
#[test]
fn an_install_phase_forward_needs_a_proven_identity() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-install-identity", &[(port, 22)]);
    let own = std::process::id();
    let own_start = ProcessIdentity::capture(own)
        .start_time
        .expect("the test process must expose a start time");
    let mutate = |start_time: Option<u64>| {
        let mut record = taovm_restore::store::read_prepared_state(&fixture.machine_dir)
            .expect("state")
            .expect("prepared")
            .record;
        let post = record.post_install.as_mut().expect("post install state");
        post.process = taovm_restore::state::ProcessState::Running {
            permit_id: Uuid::new_v4(),
            pid: own,
            started_at: Timestamp::now(),
            process_start_time: start_time,
        };
        let revision = record.revision;
        taovm_restore::store::StateStore::open(&fixture.machine_dir)
            .expect("store")
            .commit(&record, revision, Timestamp::now())
            .expect("commit install record");
    };

    mutate(Some(own_start + 1));
    let engine = RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_process_scan(Arc::new(|_| {
            taovm_stambha::process::ImageProcessScan::Processes(Vec::new())
        }))
        .with_process_probe(own_process_only())
        .with_port_probe(Arc::new(SwitchProbe {
            in_use: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }));
    let reused = engine
        .forward_report(fixture.machine_id, 0)
        .expect("report");
    assert_eq!(reused.state, ForwardReportState::Invalidated);
    assert!(
        reused
            .facts
            .iter()
            .any(|fact| fact.contains("启动时间与记录不同")),
        "facts: {:?}",
        reused.facts
    );

    mutate(None);
    let missing = engine
        .forward_report(fixture.machine_id, 0)
        .expect("report");
    assert_eq!(missing.state, ForwardReportState::Unconfirmed);
    assert!(
        missing.missing.iter().any(|item| item.contains("身份")),
        "missing: {:?}",
        missing.missing
    );
    fixture.cleanup();
}

/// 阻断 4 回归：重开后只剩运行许可，报告必须给出可证明的事实与缺失条件，
/// 而不是一句“来源未确认”。
#[test]
fn a_reopened_engine_reports_persisted_launch_evidence_as_observed() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-reopen", &[(port, 22)]);
    let pid = std::process::id();
    let start = ProcessIdentity::capture(pid)
        .start_time
        .expect("the test process must expose a start time");
    write_running_permit(
        &fixture,
        1,
        pid,
        start,
        vec![LoopbackForward::new(port, 22).expect("forward")],
    );
    let engine = RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_process_scan(Arc::new(|_| {
            taovm_stambha::process::ImageProcessScan::Processes(Vec::new())
        }))
        .with_process_probe(own_process_only())
        .with_port_probe(Arc::new(SwitchProbe {
            in_use: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }));

    let report = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(report.state, ForwardReportState::Observed);
    assert!(report.is_usable());
    assert_eq!(report.pid, Some(pid));
    assert_eq!(report.rules.len(), 1);
    assert_eq!(report.rules[0].host_port, port);
    assert_eq!(
        report.source,
        Some(ForwardEvidenceSource::PersistedRun { generation: 1 })
    );
    assert!(
        report.missing.iter().any(|item| item.contains("QMP")),
        "missing: {:?}",
        report.missing
    );
    assert!(
        report.missing.iter().any(|item| item.contains("监听归属")),
        "missing: {:?}",
        report.missing
    );
    assert!(
        report
            .facts
            .iter()
            .any(|item| item.contains("端口") && item.contains("被占用")),
        "facts: {:?}",
        report.facts
    );
    fixture.cleanup();
}

/// 归属查询可用且显示端口属于别的进程：必须直接失效，不能“已观察到监听”。
#[test]
fn a_foreign_owner_invalidates_the_persisted_report() {
    #[derive(Debug)]
    struct OtherOwner(u32);
    impl ListenerOwnership for OtherOwner {
        fn owner_of(&self, _host_port: u16) -> std::result::Result<u32, String> {
            Ok(self.0)
        }
    }

    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-foreign", &[(port, 22)]);
    let pid = std::process::id();
    let start = ProcessIdentity::capture(pid)
        .start_time
        .expect("the test process must expose a start time");
    write_running_permit(
        &fixture,
        1,
        pid,
        start,
        vec![LoopbackForward::new(port, 22).expect("forward")],
    );
    let engine = RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_process_scan(Arc::new(|_| {
            taovm_stambha::process::ImageProcessScan::Processes(Vec::new())
        }))
        .with_process_probe(own_process_only())
        .with_port_probe(Arc::new(SwitchProbe {
            in_use: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }))
        .with_listener_ownership(Arc::new(OtherOwner(pid.wrapping_add(4))));
    let report = engine
        .forward_report(fixture.machine_id, 1)
        .expect("report");
    assert_eq!(report.state, ForwardReportState::Invalidated);
    assert!(report.detail.contains("其它进程"));
    fixture.cleanup();
}

/// 安装/首次启动阶段的转发：规则从安装记录的 ACK 取证，来源标成安装阶段。
///
/// 这条路径此前没有任何消费方，导致“安装后首启”的真实监听无法在连接区域取证。
#[test]
fn a_live_install_phase_forward_is_reported_from_the_install_record() {
    let port = free_loopback_port();
    let fixture = ready_fixture_forwards("run-forward-install", &[(port, 22)]);
    let pid = std::process::id();
    let start = ProcessIdentity::capture(pid)
        .start_time
        .expect("the test process must expose a start time");
    let mut record = taovm_restore::store::read_prepared_state(&fixture.machine_dir)
        .expect("state")
        .expect("prepared")
        .record;
    assert_eq!(
        record.launched_forwards(),
        &[LoopbackForward::new(port, 22).expect("forward")],
        "the install ACK must persist the rules that were written into argv"
    );
    assert!(record.port_check_passed());
    let post = record.post_install.as_mut().expect("post install state");
    post.process = taovm_restore::state::ProcessState::Running {
        permit_id: Uuid::new_v4(),
        pid,
        started_at: Timestamp::now(),
        process_start_time: Some(start),
    };
    let revision = record.revision;
    taovm_restore::store::StateStore::open(&fixture.machine_dir)
        .expect("store")
        .commit(&record, revision, Timestamp::now())
        .expect("commit install record");

    let engine = RuntimeEngine::new(fixture.data_root.clone())
        .with_trust(fixture.trust())
        .with_process_scan(Arc::new(|_| {
            taovm_stambha::process::ImageProcessScan::Processes(Vec::new())
        }))
        .with_process_probe(own_process_only())
        .with_port_probe(Arc::new(SwitchProbe {
            in_use: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }));
    let report = engine
        .forward_report(fixture.machine_id, 0)
        .expect("report");
    assert_eq!(report.state, ForwardReportState::Observed);
    assert!(matches!(
        report.source,
        Some(ForwardEvidenceSource::InstallPhase { .. })
    ));
    assert_eq!(report.rules[0].host_port, port);
    assert!(
        report.missing.iter().any(|item| item.contains("QMP")),
        "missing: {:?}",
        report.missing
    );
    fixture.cleanup();
}
/// 阻断 3 回归：安装路径与正常运行路径必须抢同一本账。
///
/// 这里先由“正常运行”的持有者预留端口，再让安装监督走到首次启动（该阶段会建立
/// 转发）：安装路径必须在写许可之前就报端口冲突，而不是也探测成功、让两个 QEMU
/// 去抢同一端口。
#[test]
fn a_port_reserved_for_a_normal_run_blocks_the_install_phase_launch() {
    #[derive(Debug)]
    struct AlwaysFree;
    impl LoopbackPortProbe for AlwaysFree {
        fn probe(&self, _host_port: u16) -> PortAvailability {
            PortAvailability::Free
        }
    }

    let port = free_loopback_port();
    let fixture = Fixture::with_qmp_runtime_forwards("install-forward-shared", &[(port, 22)]);
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    crate::media::produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");

    // 模拟另一条路径（正常运行）已经预留同一端口。
    let plan = NetworkPlan::new(
        taovm_restore::network::Attachment::Nat,
        vec![LoopbackForward::new(port, 22).expect("forward")],
    )
    .expect("plan");
    let lease = PortReservations::shared()
        .reserve(
            Uuid::new_v4(),
            9,
            &plan,
            LaunchPhase::SetupAssistant,
            &AlwaysFree,
        )
        .expect("reserve for the other path");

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
    let error = crate::supervise::drive_until_settled(
        &mut prepared,
        None,
        &mut planner,
        &mut factory,
        &fixture.cancel,
        &mut |_| {},
        &settings,
    )
    .expect_err("the install phase must refuse the reserved port");
    assert_eq!(error.code(), ErrorCode::PortUnavailable);
    assert!(error.diagnostic.message.contains(&port.to_string()));
    // 被拒绝的阶段不得留下启动证据：首次启动没有 ACK，也没有转发记录。
    let record = taovm_restore::store::read_prepared_state(&fixture.machine_dir)
        .expect("state")
        .expect("prepared")
        .record;
    assert_eq!(record.stage, Stage::FirstBoot);
    let post = record.post_install.as_ref().expect("post install state");
    assert!(post.qemu_args_sha256.is_none());
    assert!(post.port_forwards.is_empty());

    drop(lease);
    drop(prepared);
    fixture.cleanup();
}

/// 运行时监督线程在 ConsoleHub 输入/刷新与 detach 时被及时唤醒；空闲提示、
/// 退出轮询上限与输入释放约束不被调度扩展破坏。
#[test]
fn runtime_supervisor_wakes_for_console_input_and_detach_release() {
    let session = RunSession::prepare(Uuid::nil(), 1, Duration::from_millis(10), None, Vec::new());
    session.set_state(RunState::Running);
    let (console_session, mut channel, _frame) = prime_scheduling_console(&session.console);

    // 空闲门面不产生额外唤醒：提示就是调用方 timeout。
    let idle_hub = ConsoleHub::new();
    assert_eq!(
        idle_hub.wait_timeout_hint(Duration::from_millis(100)),
        Duration::from_millis(100),
        "idle hub must not shorten the supervisor idle wait"
    );

    // 观察基线为 200 ms，但不能把进程退出轮询上限 25 ms 拉长。
    assert!(
        session
            .console
            .wait_frame(console_session, 1, Duration::ZERO)
            .expect("arm baseline")
            .is_none()
    );
    assert_eq!(
        session.console.wait_timeout_hint(Duration::from_millis(25)),
        Duration::from_millis(25),
        "baseline deadline must not starve exit/timeout polling"
    );

    // 清掉观察期限后等 2 s 的监督等待只可能被 Hub 输入钩子唤醒。
    assert!(
        session
            .console
            .serve(&mut channel, Instant::now() + Duration::from_secs(20))
    );
    assert_eq!(
        session.console.wait_timeout_hint(Duration::from_secs(2)),
        Duration::from_secs(2)
    );

    // 观察请求的到期时间在未来，也必须立即唤醒旧睡眠的监督线程重算期限。
    let quiet_seq = session.console.status().frame.expect("quiet frame").seq;
    let waiter = {
        let session = session.clone();
        std::thread::spawn(move || {
            let started = Instant::now();
            session.wait_for_work(Duration::from_secs(2));
            started.elapsed()
        })
    };
    assert!(
        session
            .console
            .wait_frame(console_session, quiet_seq, Duration::ZERO)
            .expect("arm future baseline")
            .is_none()
    );
    let elapsed = waiter.join().expect("observe waiter");
    assert!(
        elapsed < Duration::from_secs(1),
        "future observation request must wake supervisor to reschedule, took {elapsed:?}"
    );
    let hint = session.console.wait_timeout_hint(Duration::from_secs(2));
    assert!(
        hint > Duration::ZERO && hint <= Duration::from_millis(200),
        "future observation must recompute to the 200 ms baseline, got {hint:?}"
    );
    assert!(
        session
            .console
            .serve(&mut channel, Instant::now() + Duration::from_secs(25))
    );
    assert_eq!(
        session.console.wait_timeout_hint(Duration::from_secs(2)),
        Duration::from_secs(2)
    );
    let input_frame = session.console.status().frame.expect("quiet frame").id();

    // Hub 排入输入必须通过注册的钩子立即唤醒正在等 2 s 的监督线程。
    let waiter = {
        let session = session.clone();
        std::thread::spawn(move || {
            let started = Instant::now();
            session.wait_for_work(Duration::from_secs(2));
            started.elapsed()
        })
    };
    let input_session = session.clone();
    let input = std::thread::spawn(move || {
        input_session.console.submit(
            console_session,
            taovm_console::Control::NamedKey {
                frame: input_frame,
                key: taovm_console::NamedKey::Return,
            },
            Duration::from_secs(2),
        )
    });
    let elapsed = waiter.join().expect("input waiter");
    assert!(
        elapsed < Duration::from_secs(1),
        "ConsoleHub input must wake supervisor promptly, took {elapsed:?}"
    );
    while !input.is_finished() {
        session.console.serve(&mut channel, Instant::now());
        std::thread::yield_now();
    }
    input.join().expect("input thread").expect("input accepted");
    assert_eq!(
        session
            .console
            .wait_timeout_hint(Duration::from_millis(100)),
        Duration::from_millis(50),
        "applied input must schedule one 50 ms refresh instead of spinning"
    );

    submit_scheduling_control(
        &session.console,
        &mut channel,
        console_session,
        taovm_console::Control::PointerPress {
            frame: input_frame,
            at: taovm_console::ViewportPoint { x: 4.0, y: 4.0 },
            button: taovm_console::MouseButton::Left,
        },
    )
    .expect("press pointer");
    assert!(channel.events.iter().any(|event| {
        event.get("type").and_then(|value| value.as_str()) == Some("btn")
            && event.pointer("/data/down") == Some(&serde_json::Value::Bool(true))
    }));
    channel.events.clear();
    assert!(
        session
            .console
            .serve(&mut channel, Instant::now() + Duration::from_secs(30))
    );
    assert_eq!(
        session.console.wait_timeout_hint(Duration::from_secs(2)),
        Duration::from_secs(2)
    );

    let waiter = {
        let session = session.clone();
        std::thread::spawn(move || {
            let started = Instant::now();
            session.wait_for_work(Duration::from_secs(2));
            started.elapsed()
        })
    };
    session.console.detach(console_session);
    let elapsed = waiter.join().expect("detach waiter");
    assert!(
        elapsed < Duration::from_secs(1),
        "detach must wake supervisor promptly, took {elapsed:?}"
    );
    assert!(session.console.serve(&mut channel, Instant::now()));
    assert!(!session.console.status().watching);
    assert!(session.console.status().attached);
    assert!(
        channel.events.iter().any(|event| {
            event.get("type").and_then(|value| value.as_str()) == Some("btn")
                && event.get("data").is_some_and(|data| {
                    data.get("down") == Some(&serde_json::Value::Bool(false))
                        && data.get("button").and_then(|value| value.as_str()) == Some("left")
                })
        }),
        "detach cleanup must release held pointer input"
    );
}

/// 运行时监督等待会被暂停控制、转发取证、停止请求与终态结束及时唤醒；
/// 空闲等待实际阻塞（不忙等），且请求在唤醒后仍取到、不遗漏。
#[test]
fn runtime_supervisor_wakes_for_control_audit_stop_and_exit() {
    let session = RunSession::prepare(Uuid::nil(), 1, Duration::from_millis(10), None, Vec::new());
    session.set_state(RunState::Running);

    // 暂停控制：唤醒等待者并在唯一监督线程取走请求，回复后调用成功。
    let waiter = {
        let session = session.clone();
        std::thread::spawn(move || {
            let started = Instant::now();
            session.wait_for_work(Duration::from_secs(2));
            started.elapsed()
        })
    };
    let control = std::thread::spawn({
        let session = session.clone();
        move || session.control(RunCommandKind::Pause)
    });
    let elapsed = waiter.join().expect("pause waiter");
    assert!(
        elapsed < Duration::from_secs(1),
        "pause control must wake supervisor promptly, took {elapsed:?}"
    );
    let request = session.take_request().expect("pause request queued");
    assert_eq!(request.kind, RunCommandKind::Pause);
    request
        .reply
        .expect("pause reply")
        .send(Ok(()))
        .expect("reply pause");
    control
        .join()
        .expect("pause control thread")
        .expect("pause confirmed");

    // 转发取证 QMP 命令请求：唤醒后由监督线程取走并回复，不丢请求。
    let waiter = {
        let session = session.clone();
        std::thread::spawn(move || {
            let started = Instant::now();
            session.wait_for_work(Duration::from_secs(2));
            started.elapsed()
        })
    };
    let audit = std::thread::spawn({
        let session = session.clone();
        move || session.audit_forwards(Duration::from_secs(2))
    });
    let elapsed = waiter.join().expect("audit waiter");
    assert!(
        elapsed < Duration::from_secs(1),
        "audit QMP request must wake supervisor promptly, took {elapsed:?}"
    );
    let pending_audit = session.take_audit().expect("audit request queued");
    pending_audit
        .reply
        .send(Ok("slirp-report".to_owned()))
        .expect("reply audit");
    assert_eq!(
        audit
            .join()
            .expect("audit thread")
            .expect("audit confirmed"),
        "slirp-report"
    );

    // 停止请求（正常关机入口）立即唤醒且标志不丢。
    let waiter = {
        let session = session.clone();
        std::thread::spawn(move || {
            let started = Instant::now();
            session.wait_for_work(Duration::from_secs(2));
            started.elapsed()
        })
    };
    session.request_stop();
    let elapsed = waiter.join().expect("stop waiter");
    assert!(
        elapsed < Duration::from_secs(1),
        "stop request must wake supervisor promptly, took {elapsed:?}"
    );
    assert!(session.stop_requested());

    // 终态 finish 的通知同样唤醒等待；空闲等待实际阻塞，不忙轮询。
    let exiting = RunSession::prepare(Uuid::nil(), 2, Duration::from_millis(10), None, Vec::new());
    exiting.set_state(RunState::Running);
    let waiter = {
        let exiting = exiting.clone();
        std::thread::spawn(move || {
            let started = Instant::now();
            exiting.wait_for_work(Duration::from_secs(2));
            started.elapsed()
        })
    };
    exiting.finish(RunState::Exited(RunExit {
        code: Some(0),
        success: true,
        terminated: false,
        reason: RunExitReason::GuestShutdown,
        waited_ms: 0,
        reclaimed: true,
    }));
    let elapsed = waiter.join().expect("exit waiter");
    assert!(
        elapsed < Duration::from_secs(1),
        "session finish must wake supervisor promptly, took {elapsed:?}"
    );
    assert!(exiting.is_finished());

    let idle = RunSession::prepare(Uuid::nil(), 3, Duration::from_millis(10), None, Vec::new());
    idle.set_state(RunState::Running);
    let started = Instant::now();
    idle.wait_for_work(Duration::from_millis(40));
    let idle_elapsed = started.elapsed();
    assert!(
        idle_elapsed >= Duration::from_millis(10),
        "idle wait must block instead of busy-spin: {idle_elapsed:?}"
    );
    assert!(idle_elapsed < Duration::from_secs(1));
}
