// @author kongweiguang
//!
//! Ubuntu x64 安装/试用适配器的离线定向验证。
//!
//! 所有夹具都在隔离临时目录内合成：一个最小 ISO 字节串、一个替换运行时来源、
//! 以及项目内已有的 QMP 子进程夹具（`tests/qemu_fixture.rs`，不是真实 QEMU）。
//! 测试会真正 spawn 子进程并走真实 QMP 行协议与真实监督线程，但**不会**加载
//! 固件、磁盘或任何用户数据，也不访问网络。

use super::*;
use crate::cancel::InstallCancelToken;
use crate::tests::common::qemu_fixture_exe;
use crate::ubuntu::engine::{UbuntuEngine, UbuntuRuntimeSource};
use crate::ubuntu::verify::{UbuntuDiskSpec, UbuntuRuntime, verify_capacity};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use taovm_restore::ErrorCode;
use uuid::Uuid;

/// 隔离临时根；测试结束就删。
struct TempRoot(PathBuf);

impl TempRoot {
    /// 新建唯一临时目录，不复用其它测试的路径。
    fn new(prefix: &str) -> Self {
        let root = std::env::temp_dir().join(format!("taovm-wolf-{prefix}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).expect("temp root");
        Self(root)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    /// 创建一台机器目录（含机器标记文件），返回机器 id 与目录。
    fn machine(&self, id: Uuid) -> PathBuf {
        let dir = self.0.join("machines").join(id.hyphenated().to_string());
        std::fs::create_dir_all(&dir).expect("machine dir");
        dir
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// 合成一份“已校验”的 ISO 介质：内容很小，但摘要按真实字节计算。
fn synthetic_iso(root: &Path, bytes: &[u8]) -> UbuntuIsoMedium {
    let path = root.join("images").join("ubuntu-synthetic.iso");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, bytes).unwrap();
    UbuntuIsoMedium {
        path,
        sha256: taovm_restore::fsx::sha256_bytes(bytes),
        size_bytes: bytes.len() as u64,
    }
}

/// 运行时来源替身：返回指向 QMP 夹具的合成运行时，其余字段是明显的测试值。
struct FakeRuntime {
    runtime: UbuntuRuntime,
}

impl UbuntuRuntimeSource for FakeRuntime {
    fn resolve(
        &self,
        _data_root: &Path,
        _pin: &UbuntuRuntimePin,
    ) -> crate::error::Result<UbuntuRuntime> {
        Ok(self.runtime.clone())
    }
}

/// 在运行时解析期间取消，固定测试中“早期检查已通过、监督线程即将启动”的窗口。
struct CancelDuringResolution {
    runtime: UbuntuRuntime,
    cancel: InstallCancelToken,
}

impl UbuntuRuntimeSource for CancelDuringResolution {
    /// 测试替身只注入取消请求，仍把执行和回收交给真实监督线程。
    fn resolve(
        &self,
        _data_root: &Path,
        _pin: &UbuntuRuntimePin,
    ) -> crate::error::Result<UbuntuRuntime> {
        self.cancel.cancel();
        Ok(self.runtime.clone())
    }
}

/// 构造合成运行时：QEMU 指向夹具，固件文件是小型占位（沙盒不加载它们）。
fn fake_runtime(root: &Path, data_root: &Path) -> (UbuntuRuntime, UbuntuRuntimePin) {
    let runtime_root = data_root.join("runtimes").join("synthetic").join("p20c");
    std::fs::create_dir_all(runtime_root.join("firmware")).unwrap();
    let code = runtime_root.join("firmware").join("edk2-code.fd");
    let vars = runtime_root.join("firmware").join("edk2-vars.fd");
    std::fs::write(&code, b"code").unwrap();
    std::fs::write(&vars, b"vars").unwrap();
    let engine = qemu_fixture_exe();
    let _ = root;
    let runtime = UbuntuRuntime {
        root: runtime_root.clone(),
        manifest_sha256: "1".repeat(64),
        engine,
        engine_sha256: "2".repeat(64),
        code,
        code_sha256: "3".repeat(64),
        vars_template: vars.clone(),
        vars_sha256: taovm_restore::fsx::sha256_bytes(b"vars"),
        share: None,
        verified_files: 3,
        verified_bytes: 12,
    };
    let pin = UbuntuRuntimePin {
        root: runtime_root,
        manifest_sha256: "1".repeat(64),
        edk2_code: "3".repeat(64),
        edk2_vars: runtime.vars_sha256.clone(),
    };
    (runtime, pin)
}

/// 起一台引擎，返回引擎、机器 id 与目录。
fn engine_with_machine(root: &TempRoot, machine_id: Uuid) -> (UbuntuEngine, PathBuf) {
    let data_root = root.path();
    let machine_dir = root.machine(machine_id);
    let (runtime, _pin) = fake_runtime(root.path(), data_root);
    let engine = UbuntuEngine::new(data_root.to_path_buf()).with_test_runtime(
        Arc::new(FakeRuntime { runtime }),
        Duration::from_millis(600),
    );
    (engine, machine_dir)
}

/// Windows 的扩展长度前缀形式。真实验收夹具把 `fs::canonicalize` 得到的临时根
/// 直接交给 Manager，所以生产路径常以 `\\?\` 开头，而运行时复核返回的是去掉
/// 前缀的规范路径。
#[cfg(windows)]
fn extended_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if text.starts_with(r"\\?\") {
        path.to_path_buf()
    } else if let Some(rest) = text.strip_prefix(r"\\") {
        PathBuf::from(format!(r"\\?\UNC\{rest}"))
    } else {
        PathBuf::from(format!(r"\\?\{text}"))
    }
}

/// 一次只读试用：真实 spawn 夹具子进程，验证控制台、观测与停止。
#[test]
fn trial_session_starts_observes_and_stops() {
    let root = TempRoot::new("trial");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    let iso = synthetic_iso(root.path(), b"synthetic ubuntu iso");
    let (_, pin) = fake_runtime(root.path(), root.path());

    // 夹具工作目录里写一份“立即空闲”的剧本，避免进程在测试中途自行退出。
    std::fs::create_dir_all(machine_dir.join("ubuntu")).unwrap();
    std::fs::write(
        machine_dir.join("ubuntu").join("fixture-script.json"),
        b"{}",
    )
    .unwrap();

    let report = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Trial,
                cpus: 2,
                memory_mib: 4096,
                disk_gib: 8,
                iso: iso.clone(),
                runtime: pin,
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect("trial start");
    assert_eq!(report.mode, UbuntuMode::Trial);
    assert!(report.disk.is_none());
    assert!(report.pid > 0);
    assert!(report.evidence().contains("不挂任何磁盘"));

    let observation = engine.observe(machine_id).unwrap().expect("observation");
    assert!(matches!(observation.state, RunState::Running));
    assert_eq!(observation.generation, report.session);

    // 旧会话编号不能控制新会话；正确编号才能停止。
    let stale = engine
        .stop(machine_id, report.session + 100)
        .expect_err("stale session");
    assert_eq!(stale.code(), ErrorCode::StageTransitionInvalid);
    let exit = engine.stop(machine_id, report.session).expect("stop");
    assert!(exit.reclaimed);
    assert!(exit.reason.is_normal_stop());

    let snapshot = engine.snapshot(machine_id).unwrap();
    let record = snapshot.record.expect("record");
    assert_eq!(record.phase, UbuntuRunPhase::Exited);
    assert!(record.iso_sha256.is_some());
    assert_eq!(record.runtime_rel, "synthetic/p20c");
    assert!(snapshot.disk.is_none());
}

/// QMP `stop`/`cont` 已被引擎确认后，`observe()` 必须报告 Paused/Running；
/// 否则 manager 控制返回后的状态、界面按钮和资源监控 paused 会一直停在运行中。
#[test]
fn pause_and_resume_update_observed_session_state() {
    let root = TempRoot::new("pause-resume");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    let iso = synthetic_iso(root.path(), b"synthetic ubuntu iso");
    let (_, pin) = fake_runtime(root.path(), root.path());
    std::fs::create_dir_all(machine_dir.join("ubuntu")).unwrap();
    std::fs::write(
        machine_dir.join("ubuntu").join("fixture-script.json"),
        b"{}",
    )
    .unwrap();

    let report = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Trial,
                cpus: 2,
                memory_mib: 4096,
                disk_gib: 8,
                iso,
                runtime: pin,
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect("trial start");
    let running = engine.observe(machine_id).unwrap().expect("observation");
    assert!(matches!(running.state, RunState::Running));

    engine
        .pause(machine_id, report.session)
        .expect("pause confirmed by QMP");
    let paused = engine.observe(machine_id).unwrap().expect("observation");
    assert_eq!(paused.generation, report.session);
    assert!(
        matches!(paused.state, RunState::Paused),
        "pause must be observable immediately after control returns: {:?}",
        paused.state
    );

    engine
        .resume(machine_id, report.session)
        .expect("resume confirmed by QMP");
    let resumed = engine.observe(machine_id).unwrap().expect("observation");
    assert_eq!(resumed.generation, report.session);
    assert!(
        matches!(resumed.state, RunState::Running),
        "resume must be observable immediately after control returns: {:?}",
        resumed.state
    );

    let exit = engine.stop(machine_id, report.session).expect("stop");
    assert!(exit.reclaimed);
}

/// 验收根以 Windows verbatim 形式传入时，Install 仍必须算出运行时相对路径；
/// 状态页与启动面对的是同一份 `<data-root>/runtimes/...` 副本，不能一个成功一个拒绝。
#[cfg(windows)]
#[test]
fn verbatim_data_root_keeps_runtime_rel_for_install_and_reopen() {
    let root = TempRoot::new("verbatim");
    let machine_id = Uuid::new_v4();
    let machine_dir = root.machine(machine_id);
    let (runtime, pin) = fake_runtime(root.path(), root.path());
    let data_root = extended_path(root.path());
    let engine = UbuntuEngine::new(data_root.clone()).with_test_runtime(
        Arc::new(FakeRuntime {
            runtime: runtime.clone(),
        }),
        Duration::from_millis(600),
    );
    std::fs::create_dir_all(machine_dir.join("ubuntu")).unwrap();
    std::fs::write(
        machine_dir.join("ubuntu").join("fixture-script.json"),
        b"{}",
    )
    .unwrap();
    let report = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Install,
                cpus: 2,
                memory_mib: 4096,
                disk_gib: 8,
                iso: synthetic_iso(root.path(), b"verbatim install iso"),
                runtime: pin,
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect("install start with verbatim data root");
    assert_eq!(report.mode, UbuntuMode::Install);
    let snapshot = engine.snapshot(machine_id).unwrap();
    let record = snapshot.record.expect("record");
    assert_eq!(record.runtime_rel, "synthetic/p20c");
    assert_eq!(record.disk_rel.as_deref(), Some("disks/system.raw"));
    let exit = engine.stop(machine_id, report.session).expect("stop");
    assert!(exit.reclaimed);

    // 重开：同一个 verbatim 数据根构造新引擎，必须仍能读到同一条许可。
    let reopened = UbuntuEngine::new(data_root).with_test_runtime(
        Arc::new(FakeRuntime { runtime }),
        Duration::from_millis(600),
    );
    let snapshot = reopened.snapshot(machine_id).unwrap();
    let record = snapshot.record.expect("record after reopen");
    assert_eq!(record.phase, UbuntuRunPhase::Exited);
    assert_eq!(record.runtime_rel, "synthetic/p20c");
    assert!(snapshot.disk.is_some());
}

/// 路径规范化只解决同一目录的不同文本形式，不能把 runtimes/ 之外的目录
/// 当成合法副本。
#[test]
fn runtime_rel_still_rejects_a_directory_outside_runtimes() {
    let root = TempRoot::new("runtime-rel-outside");
    let outside = root.path().join("outside-runtime");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(root.path().join("runtimes")).unwrap();
    let error = crate::ubuntu::verify::runtime_rel_under(root.path(), &outside)
        .expect_err("outside runtimes must be rejected");
    assert_eq!(error.code(), ErrorCode::RuntimeManifestMissing);
}

/// 测试必须按当前 profile 的稳定 example 路径定位替身，而不是扫描 deps/ 里的
/// 旧哈希缓存；否则缓存中较旧的 `qemu_fixture-<hash>.exe` 会缺少新 QMP 命令。
#[test]
fn qemu_fixture_resolves_to_stable_profile_example_path() {
    let exe = qemu_fixture_exe();
    let expected = format!("qemu_fixture{}", std::env::consts::EXE_SUFFIX);
    assert_eq!(
        exe.file_name().and_then(|name| name.to_str()),
        Some(expected.as_str()),
        "unexpected fixture executable name: {exe:?}"
    );
    assert_eq!(
        exe.parent()
            .and_then(|parent| parent.file_name())
            .and_then(|name| name.to_str()),
        Some("examples"),
        "fixture must come from the profile examples directory: {exe:?}"
    );
    assert!(exe.is_file(), "fixture example must be built: {exe:?}");
}

/// 引擎 stderr 可能含 ANSI 控制符和未知宿主路径；展示摘要必须单行、限长、
/// 保留实际原因并隐藏路径。
#[test]
fn engine_failure_text_is_sanitized_and_keeps_the_reason() {
    let raw = "\u{1b}[31mqemu-system-x86_64: -device ide-hd,drive=disk0: Can't create IDE unit 1; file=C:\\Users\\alice\\secret.iso\u{1b}[0m\r\n";
    let text = crate::ubuntu::engine::sanitize_engine_text(raw, &[]).expect("sanitized text");
    assert!(text.contains("Can't create IDE unit 1"), "{text}");
    assert!(!text.contains("alice"), "path leaked: {text}");
    assert!(
        !text.contains('\n') && !text.contains('\r'),
        "not one line: {text:?}"
    );
    assert!(text.chars().count() <= 321);
}

/// 括号/冒号后的 Unix 路径、已知根目录替换后的残留路径段、重叠已知路径的
/// 最长优先替换与 320 字截断都必须成立。
#[test]
fn engine_failure_text_redacts_bracketed_paths_residuals_and_truncates() {
    let root = TempRoot::new("sanitize-paths");
    let machine = root.path().join("machines").join("m");
    let runtime = root.path().join("runtimes").join("rt");
    let qemu = runtime
        .join("qemu")
        .join("bin")
        .join("qemu-system-x86_64.exe");
    let raw = format!(
        "could not open disk image (/home/alice/a.raw) :(/var/lib/x) file={} exe={}",
        machine.join("disks").join("system.raw").display(),
        qemu.display()
    );
    let text = crate::ubuntu::engine::sanitize_engine_text(
        &raw,
        &[
            (runtime.as_path(), "<运行时>"),
            (qemu.as_path(), "<QEMU>"),
            (machine.as_path(), "<机器目录>"),
        ],
    )
    .expect("sanitized paths");
    assert!(text.contains("could not open disk image"), "{text}");
    assert!(
        text.contains("<QEMU>"),
        "longest known path must win: {text}"
    );
    assert!(!text.contains("alice"), "bracketed path leaked: {text}");
    assert!(!text.contains("/var/lib"), "colon path leaked: {text}");
    assert!(
        !text.contains("system.raw"),
        "known root residual leaked: {text}"
    );

    let long = format!(
        "qemu-system-x86_64: {} file=C:\\Users\\alice\\very\\long.iso",
        "x".repeat(500)
    );
    let truncated = crate::ubuntu::engine::sanitize_engine_text(&long, &[]).unwrap();
    assert!(
        truncated.chars().count() <= 321,
        "{}",
        truncated.chars().count()
    );
    assert!(!truncated.contains("alice"), "{truncated}");
}

/// 日志被外部截断/替换时 `offset > len` 必须返回空，不能把旧内容当成新原因。
#[test]
fn read_log_since_rejects_a_truncated_log() {
    let root = TempRoot::new("log-offset");
    let path = root.path().join("engine.stderr.log");
    std::fs::write(&path, b"new").unwrap();
    assert!(crate::ubuntu::engine::read_log_since(&path, 10).is_none());
}

/// 记录终态回调的观察者替身：验证显式代次只触发一次终止通知。
#[derive(Default)]
struct RecordingTerminalObserver {
    calls: std::sync::Mutex<Vec<(Uuid, u64, std::string::String)>>,
}

impl UbuntuTerminalObserver for RecordingTerminalObserver {
    /// 记录一次终态回调及代次，供测试断言“恰好通知一次”。
    fn session_terminated(&self, machine_id: Uuid, session: u64, state: &crate::runtime::RunState) {
        self.calls
            .lock()
            .unwrap()
            .push((machine_id, session, format!("{state:?}")));
    }
}

/// 显式代次与终态观察者：真实启动夹具子进程成功后编号等于预留代次，停止时
/// 恰好通知一次终态；不加载真实 QEMU、磁盘或网络。
#[test]
fn explicit_generation_and_terminal_observer_are_wired() {
    let root = TempRoot::new("explicit-generation");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    let observer = Arc::new(RecordingTerminalObserver::default());
    engine.set_terminal_observer(observer.clone());
    let iso = synthetic_iso(root.path(), b"explicit generation iso");
    let (_, pin) = fake_runtime(root.path(), root.path());
    std::fs::create_dir_all(machine_dir.join("ubuntu")).unwrap();
    std::fs::write(
        machine_dir.join("ubuntu").join("fixture-script.json"),
        b"{}",
    )
    .unwrap();

    let report = engine
        .start_with_generation(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Trial,
                cpus: 2,
                memory_mib: 4096,
                disk_gib: 0,
                iso,
                runtime: pin,
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            Some(9),
            &InstallCancelToken::new(),
        )
        .expect("explicit generation start");
    assert_eq!(report.session, 9);
    assert!(report.tools_host_port.is_none());
    let stale = engine
        .stop(machine_id, 1)
        .expect_err("old session id must be rejected");
    assert_eq!(stale.code(), ErrorCode::StageTransitionInvalid);
    engine.stop(machine_id, 9).expect("stop explicit session");
    let calls = observer.calls.lock().unwrap();
    assert_eq!(calls.len(), 1, "terminal observer runs exactly once");
    assert_eq!(calls[0].0, machine_id);
    assert_eq!(calls[0].1, 9);
    assert!(calls[0].2.contains("Exited"));

    let zero = engine.start_with_generation(
        UbuntuStartRequest {
            machine_id,
            mode: UbuntuMode::Trial,
            cpus: 2,
            memory_mib: 4096,
            disk_gib: 0,
            iso: synthetic_iso(root.path(), b"unused"),
            runtime: fake_runtime(root.path(), root.path()).1,
            whpx_ready: true,
            tools_host_port: None,
            tools_iso: None,
        },
        Some(0),
        &InstallCancelToken::new(),
    );
    assert!(zero.is_err());
}

/// 启动后 QMP 拒绝来宾运行时，失败返回前须按实际终态通知一次；重复停止
/// 不能重新通知，也不能把启动错误包装成成功。
#[test]
fn terminal_observer_reports_launch_failure_once() {
    let root = TempRoot::new("observer-launch-failure");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    let observer = Arc::new(RecordingTerminalObserver::default());
    engine.set_terminal_observer(observer.clone());
    std::fs::create_dir_all(machine_dir.join("ubuntu")).unwrap();
    std::fs::write(
        machine_dir.join("ubuntu").join("fixture-script.json"),
        r#"{"reject_cont":true}"#,
    )
    .unwrap();
    let failure = engine
        .start_with_generation(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Trial,
                cpus: 2,
                memory_mib: 4096,
                disk_gib: 0,
                iso: synthetic_iso(root.path(), b"observer failure iso"),
                runtime: fake_runtime(root.path(), root.path()).1,
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            Some(19),
            &InstallCancelToken::new(),
        )
        .expect_err("rejected cont must fail");
    assert!(failure.error.to_string().contains("fixture rejected cont"));
    let state = engine.observe(machine_id).unwrap().unwrap().state;
    assert!(matches!(state, RunState::Exited(_)), "{state:?}");
    assert_eq!(
        *observer.calls.lock().unwrap(),
        vec![(machine_id, 19, format!("{state:?}"))]
    );
    engine
        .stop(machine_id, 19)
        .expect("reclaimed failed session");
    assert_eq!(observer.calls.lock().unwrap().len(), 1);
}

/// 创建会话前取消不会产生虚假的终态回调；启动过程中取消会由监督线程回收
/// 夹具并在失败返回前通知一次，保留 Cancelled 错误码。
#[test]
fn terminal_observer_respects_cancellation_boundaries() {
    let root = TempRoot::new("observer-cancel");
    let machine_id = Uuid::new_v4();
    root.machine(machine_id);
    let (runtime, pin) = fake_runtime(root.path(), root.path());
    let cancel = InstallCancelToken::new();
    let engine = UbuntuEngine::new(root.path().to_path_buf()).with_test_runtime(
        Arc::new(CancelDuringResolution {
            runtime,
            cancel: cancel.clone(),
        }),
        Duration::from_millis(600),
    );
    let observer = Arc::new(RecordingTerminalObserver::default());
    engine.set_terminal_observer(observer.clone());
    let request = UbuntuStartRequest {
        machine_id,
        mode: UbuntuMode::Trial,
        cpus: 2,
        memory_mib: 4096,
        disk_gib: 0,
        iso: synthetic_iso(root.path(), b"observer cancellation iso"),
        runtime: pin,
        whpx_ready: true,
        tools_host_port: None,
        tools_iso: None,
    };
    let early = InstallCancelToken::new();
    early.cancel();
    let failure = engine
        .start_with_generation(request.clone(), Some(20), &early)
        .expect_err("pre-cancelled start must fail");
    assert_eq!(failure.error.code(), ErrorCode::Cancelled);
    assert!(!failure.may_have_started);
    assert!(observer.calls.lock().unwrap().is_empty());
    assert!(engine.observe(machine_id).unwrap().is_none());

    let failure = engine
        .start_with_generation(request, Some(21), &cancel)
        .expect_err("cancelled QMP handshake must fail");
    assert_eq!(failure.error.code(), ErrorCode::Cancelled);
    assert!(!failure.may_have_started);
    let observation = engine.observe(machine_id).unwrap().unwrap();
    assert_eq!(observation.generation, 21);
    assert!(matches!(observation.state, RunState::Exited(_)));
    assert_eq!(
        *observer.calls.lock().unwrap(),
        vec![(machine_id, 21, format!("{:?}", observation.state))]
    );
    engine
        .stop(machine_id, 21)
        .expect("cancelled session reclaimed");
    assert_eq!(observer.calls.lock().unwrap().len(), 1);
}

/// QMP 接受握手但拒绝 cont 时：句柄确认回收后仍须清掉历史 PID，避免 PID 被
/// 复用后 `assess_lease=Unknown` 造成永久死锁；同时保留 guest_started=true，
/// 系统盘按 Used 保守处理并允许“从系统盘启动”。
#[test]
fn cont_failure_clears_reclaimed_pid_and_keeps_disk_used() {
    let root = TempRoot::new("cont-failure");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    let iso = synthetic_iso(root.path(), b"cont failure iso");
    let (_, pin) = fake_runtime(root.path(), root.path());
    let script = machine_dir.join("ubuntu").join("fixture-script.json");
    std::fs::create_dir_all(machine_dir.join("ubuntu")).unwrap();
    std::fs::write(&script, r#"{"reject_cont":true}"#).unwrap();

    let failure = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Install,
                cpus: 2,
                memory_mib: 4096,
                disk_gib: 8,
                iso,
                runtime: pin.clone(),
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect_err("rejected cont must fail the launch");
    assert!(failure.may_have_started, "{failure:?}");
    assert!(
        failure.error.to_string().contains("fixture rejected cont"),
        "{failure:?}"
    );
    let snapshot = engine.snapshot(machine_id).unwrap();
    let record = snapshot.record.expect("failed record");
    assert_eq!(record.guest_started, Some(true));
    assert_eq!(
        record.pid, None,
        "reclaimed cont failure must clear stale PID"
    );
    assert_eq!(record.process_start_time, None);
    assert_eq!(
        record.disk_provenance("disks/system.raw"),
        crate::ubuntu::DiskProvenance::Used
    );

    // 去掉故障剧本后，同一块盘仍可走 Continue，不能被旧 PID 死锁。
    std::fs::remove_file(&script).unwrap();
    let report = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Continue,
                cpus: 2,
                memory_mib: 4096,
                disk_gib: 8,
                iso: synthetic_iso(root.path(), b"unused"),
                runtime: pin,
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect("continue after cont failure");
    assert_eq!(report.mode, UbuntuMode::Continue);
    assert!(report.tools_host_port.is_none());
    assert!(report.evidence().contains("无网络"));
    engine
        .stop(machine_id, report.session)
        .expect("stop after continue");

    // 同一块已使用盘继续启动并启用 Tools：仅固定受限 guestfwd 参数改变，
    // 报告记录宿主回环端口，证据不再声称无网络。
    let tools_report = engine
        .start_with_generation(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Continue,
                cpus: 2,
                memory_mib: 4096,
                disk_gib: 8,
                iso: synthetic_iso(root.path(), b"unused"),
                runtime: fake_runtime(root.path(), root.path()).1,
                whpx_ready: true,
                tools_host_port: Some(51_234),
                tools_iso: None,
            },
            Some(12),
            &InstallCancelToken::new(),
        )
        .expect("continue with tools");
    assert_eq!(tools_report.session, 12);
    assert_eq!(tools_report.tools_host_port, Some(51_234));
    let evidence = tools_report.evidence();
    assert!(evidence.contains("10.0.2.100:47823"), "{evidence}");
    assert!(evidence.contains("127.0.0.1:51234"), "{evidence}");
    assert!(!evidence.contains("无网络"));
    engine
        .stop(machine_id, tools_report.session)
        .expect("stop tools session");
}

/// QEMU 在 QMP greeting 前因设备创建失败时：记录 `guest_started=false`、保留
/// 脱敏后的实际 stderr 原因，并允许用同一块本机盘重试；盘不被清空或重建。
#[test]
fn failed_paused_start_keeps_disk_retryable_and_reports_sanitized_reason() {
    let root = TempRoot::new("paused-failure");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    let iso = synthetic_iso(root.path(), b"paused failure iso");
    let (_, pin) = fake_runtime(root.path(), root.path());
    let script = machine_dir.join("ubuntu").join("fixture-script.json");
    std::fs::create_dir_all(machine_dir.join("ubuntu")).unwrap();
    let reason = format!(
        "qemu-system-x86_64: -device ide-hd,bus=ide.0,unit=0,drive=disk0: Can't create IDE unit 1; file={}",
        iso.path.display()
    );
    std::fs::write(
        &script,
        serde_json::json!({
            "fatal_stderr": reason,
            "fatal_exit_code": 1
        })
        .to_string(),
    )
    .unwrap();
    // 旧运行留下的 stderr 不能被当成这次失败原因。
    let stale = "qemu-system-x86_64: stale failure from an older run; C:\\Users\\alice\\old.log\n";
    std::fs::write(machine_dir.join("ubuntu").join("engine.stderr.log"), stale).unwrap();

    let failure = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Install,
                cpus: 2,
                memory_mib: 4096,
                disk_gib: 8,
                iso: iso.clone(),
                runtime: pin.clone(),
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect_err("device failure must fail the launch");
    assert!(
        failure
            .error
            .to_string()
            .contains("Can't create IDE unit 1"),
        "actual engine reason must be visible: {failure:?}"
    );
    assert!(
        !failure
            .error
            .to_string()
            .contains(&iso.path.display().to_string()),
        "known ISO path must be redacted: {failure:?}"
    );
    assert!(
        !failure.may_have_started,
        "paused guest before cont cannot have started"
    );

    let snapshot = engine.snapshot(machine_id).unwrap();
    let record = snapshot.record.expect("failed record");
    assert_eq!(record.guest_started, Some(false));
    assert_eq!(record.pid, None, "reclaimed child leaves no stale PID");
    assert_eq!(
        record.disk_provenance("disks/system.raw"),
        crate::ubuntu::DiskProvenance::Unused
    );
    let detail = record.failure_detail.expect("failure detail");
    assert!(detail.contains("Can't create IDE unit 1"), "{detail}");
    assert!(
        !detail.contains(&iso.path.display().to_string()),
        "{detail}"
    );
    assert!(!detail.contains("stale failure"), "{detail}");

    let disk = machine_dir.join("disks").join("system.raw");
    let before = std::fs::metadata(&disk).unwrap();
    assert_eq!(before.len(), 8 * 1024 * 1024 * 1024);

    // 去掉故障剧本后，同一块盘必须被原样沿用而不是重建/清空。
    std::fs::remove_file(&script).unwrap();
    let report = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Install,
                cpus: 2,
                memory_mib: 4096,
                disk_gib: 8,
                iso,
                runtime: pin,
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect("retry after paused failure");
    let after = std::fs::metadata(&disk).unwrap();
    assert_eq!(after.len(), before.len());
    assert_eq!(after.modified().ok(), before.modified().ok());
    assert!(report.disk.is_some());
    engine
        .stop(machine_id, report.session)
        .expect("stop after retry");
}

/// 旧代次不能停止新会话；没有会话时也不能伪造成“已停止”。
#[test]
fn stale_generation_and_missing_handle_are_rejected() {
    let root = TempRoot::new("session");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    let iso = synthetic_iso(root.path(), b"iso");
    let (_, pin) = fake_runtime(root.path(), root.path());
    std::fs::create_dir_all(machine_dir.join("ubuntu")).unwrap();
    std::fs::write(
        machine_dir.join("ubuntu").join("fixture-script.json"),
        b"{}",
    )
    .unwrap();

    let report = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Trial,
                cpus: 1,
                memory_mib: 2048,
                disk_gib: 8,
                iso,
                runtime: pin,
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect("start");
    let session = report.session;
    let error = engine
        .stop(machine_id, session + 1)
        .expect_err("stale session");
    assert_eq!(error.code(), ErrorCode::StageTransitionInvalid);
    let exit = engine.stop(machine_id, session).expect("stop");
    assert!(exit.reclaimed);

    // 停止之后再停一次：会话已结束，必须返回事实而不是伪造再次停止。
    let again = engine.stop(machine_id, session).expect("exited fact");
    assert!(again.reclaimed);

    // 另一台从未启动的机器没有控制句柄，必须明确报错。
    let other = Uuid::new_v4();
    root.machine(other);
    let error = engine.stop(other, 1).expect_err("no handle");
    assert_eq!(error.code(), ErrorCode::LaunchNotReconciled);
}

/// 未确认 WHPX 时必须在任何副作用之前拒绝。
#[test]
fn missing_whpx_is_rejected_before_any_side_effect() {
    let root = TempRoot::new("whpx");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    let iso = synthetic_iso(root.path(), b"iso");
    let (_, pin) = fake_runtime(root.path(), root.path());
    let failure = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Install,
                cpus: 2,
                memory_mib: 4096,
                disk_gib: 8,
                iso,
                runtime: pin,
                whpx_ready: false,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect_err("whpx");
    assert_eq!(failure.error.code(), ErrorCode::WhpxUnavailable);
    assert!(!failure.may_have_started);
    assert!(!machine_dir.join("disks").join("system.raw").exists());
    assert!(engine.snapshot(machine_id).unwrap().record.is_none());
}

/// ISO 摘要不符时拒绝，并且不产生许可或磁盘。
#[test]
fn mismatched_iso_digest_is_rejected() {
    let root = TempRoot::new("iso-digest");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    let mut iso = synthetic_iso(root.path(), b"iso bytes");
    iso.sha256 = "0".repeat(64);
    let (_, pin) = fake_runtime(root.path(), root.path());
    let failure = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Install,
                cpus: 2,
                memory_mib: 4096,
                disk_gib: 8,
                iso,
                runtime: pin,
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect_err("digest");
    assert_eq!(failure.error.code(), ErrorCode::IpswHashMismatch);
    assert!(!failure.may_have_started);
    assert!(!machine_dir.join("disks").join("system.raw").exists());
}

/// 容量闸门是纯函数：不足时必须阻断，且错误码专用于空间。
#[test]
fn capacity_gate_reports_disk_space() {
    let reserve = 2 * 1024 * 1024 * 1024_u64;
    assert!(verify_capacity(8, 10 * 1024 * 1024 * 1024, reserve).is_ok());
    let error = verify_capacity(8, 9 * 1024 * 1024 * 1024, reserve).expect_err("space");
    assert_eq!(error.code(), ErrorCode::DiskSpaceInsufficient);
}

/// 已存在的磁盘绝不覆盖；这是“只创建隔离新盘”的硬约束。
#[test]
fn existing_disk_is_never_overwritten() {
    let root = TempRoot::new("disk-exists");
    let machine_id = Uuid::new_v4();
    let machine = root.machine(machine_id);
    std::fs::create_dir_all(machine.join("disks")).unwrap();
    let disk = machine.join("disks").join("system.raw");
    std::fs::write(&disk, b"existing user bytes").unwrap();
    let error = create_system_disk(
        &machine,
        UbuntuDiskSpec {
            disk_gib: test_disk_gib(),
        },
    )
    .expect_err("existing");
    assert_eq!(error.code(), ErrorCode::MachineExists);
    assert_eq!(std::fs::read(&disk).unwrap(), b"existing user bytes");
}

/// 测试用最小容量；与生产常量一致，避免测试与实现各写一个数字。
fn test_disk_gib() -> u32 {
    MIN_DISK_GIB
}

/// 从系统盘启动要求盘已存在；不会凭空创建一块盘冒充“已安装”。
#[test]
fn continue_requires_an_existing_disk() {
    let root = TempRoot::new("continue");
    let machine_id = Uuid::new_v4();
    let (engine, _machine_dir) = engine_with_machine(&root, machine_id);
    let (_, pin) = fake_runtime(root.path(), root.path());
    let failure = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Continue,
                cpus: 2,
                memory_mib: 4096,
                disk_gib: 8,
                iso: UbuntuIsoMedium {
                    path: root.path().join("unused.iso"),
                    sha256: "0".repeat(64),
                    size_bytes: 1,
                },
                runtime: pin,
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect_err("no disk");
    assert_eq!(failure.error.code(), ErrorCode::MediaFileMissing);
}

/// 引擎边界也强制 Tools 只读介质只在 Continue+Tools 出现，并在写许可/建盘前
/// 重新完整校验；缺失文件不等同于“未选择”。
#[test]
fn tools_iso_is_reverified_and_refused_outside_enabled_continue() {
    let root = TempRoot::new("tools-iso");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    let (_, pin) = fake_runtime(root.path(), root.path());
    let selection = UbuntuToolsMediaSelection {
        schema: UBUNTU_TOOLS_MEDIA_SCHEMA,
        path: root
            .path()
            .join("missing-tools.iso")
            .to_string_lossy()
            .into_owned(),
        size_bytes: 1,
        iso_sha256: "a".repeat(64),
        manifest_schema: taovm_linux_media::CURRENT_MANIFEST_SCHEMA,
        manifest_sha256: "b".repeat(64),
        version: "0.1.0".to_owned(),
        signature_status: "unsigned".to_owned(),
        signature_reason: "no-signing-certificate".to_owned(),
    };
    let failure = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Trial,
                cpus: 2,
                memory_mib: 4096,
                disk_gib: 8,
                iso: synthetic_iso(root.path(), b"unused"),
                runtime: pin.clone(),
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: Some(selection.clone()),
            },
            &InstallCancelToken::new(),
        )
        .expect_err("Trial must not attach tools iso");
    assert_eq!(failure.error.code(), ErrorCode::InvalidInput);
    assert!(!failure.may_have_started);
    assert!(!machine_dir.join("ubuntu").join("session.json").exists());

    let failure = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Continue,
                cpus: 2,
                memory_mib: 4096,
                disk_gib: 8,
                iso: synthetic_iso(root.path(), b"unused"),
                runtime: pin,
                whpx_ready: true,
                tools_host_port: Some(51_234),
                tools_iso: Some(selection),
            },
            &InstallCancelToken::new(),
        )
        .expect_err("missing tools iso must fail before launch");
    assert_eq!(failure.error.code(), ErrorCode::MediaReceiptMismatch);
    assert!(!failure.may_have_started);
    assert!(!machine_dir.join("ubuntu").join("session.json").exists());
    assert!(!machine_dir.join("disks").join("system.raw").exists());
}

/// 放弃入口要求显式确认；没有确认时不做任何写入。
#[test]
fn abandon_requires_explicit_confirmation() {
    let root = TempRoot::new("abandon");
    let machine_id = Uuid::new_v4();
    let (engine, _machine_dir) = engine_with_machine(&root, machine_id);
    let error = engine
        .abandon_unconfirmed(machine_id, 1, false)
        .expect_err("confirm");
    assert_eq!(error.code(), ErrorCode::MediaAuthorizationRequired);
}

/// 构造一份可写入的许可；`phase=Running`、`pid` 存在但启动时间缺失。
fn record_with_unknown_identity(machine_id: Uuid) -> UbuntuRunRecord {
    let mut record = UbuntuRunRecord::launch(
        "permit-unknown".to_owned(),
        machine_id.to_string(),
        UbuntuMode::Trial,
        UbuntuLaunchEvidence {
            args_sha256: "a".repeat(64),
            engine_sha256: "b".repeat(64),
            iso_sha256: Some("c".repeat(64)),
            tools_iso_sha256: None,
            tools_iso_manifest_sha256: None,
            tools_iso_version: None,
            vars_sha256: "d".repeat(64),
            runtime_manifest_sha256: "e".repeat(64),
            runtime_rel: "synthetic/p20c".to_owned(),
            disk_rel: None,
            disk_gib: None,
        },
    );
    record.phase = UbuntuRunPhase::Running;
    record.pid = Some(std::process::id());
    record.process_start_time = None;
    record
}

/// 审阅意见 1 的最小复现：许可有存活 PID 但缺启动时间，不得被当成已退出，
/// 也不得允许第二次启动。
#[test]
fn live_pid_without_start_time_blocks_second_start() {
    let root = TempRoot::new("identity-unknown");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    let mut record = record_with_unknown_identity(machine_id);
    write_session_record(&machine_dir, &record).expect("session");

    let observation = engine.observe(machine_id).unwrap().expect("observation");
    assert!(
        matches!(observation.state, RunState::Unverified),
        "unknown identity must stay unverified: {:?}",
        observation.state
    );
    // 许可不得被改写：仍是 Running，仍保留 PID。
    let read = read_session_record(&machine_dir).unwrap().unwrap();
    assert_eq!(read.phase, UbuntuRunPhase::Running);
    assert_eq!(read.pid, record.pid);

    // 第二次启动必须被身份不明拦住，而不是开第二个 QEMU。
    let (_, pin) = fake_runtime(root.path(), root.path());
    let failure = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Trial,
                cpus: 2,
                memory_mib: 2048,
                disk_gib: 8,
                iso: synthetic_iso(root.path(), b"iso bytes"),
                runtime: pin,
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect_err("second start");
    assert_eq!(failure.error.code(), ErrorCode::LaunchNotReconciled);
    // 中止是“可能已有进程”的保守结论：不能把未知状态说成“明确未执行”。
    assert!(failure.may_have_started);
    record.note = None;
    let read = read_session_record(&machine_dir).unwrap().unwrap();
    assert_eq!(read.phase, UbuntuRunPhase::Running);
}

/// 放弃入口同样保守：PID 存活但身份不明时拒绝，并提示准确原因。
#[test]
fn abandon_refuses_unknown_identity() {
    let root = TempRoot::new("abandon-unknown");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    let record = record_with_unknown_identity(machine_id);
    write_session_record(&machine_dir, &record).expect("session");

    let error = engine
        .abandon_unconfirmed(machine_id, 0, true)
        .expect_err("must refuse");
    assert_eq!(error.code(), ErrorCode::LaunchNotReconciled);
    let read = read_session_record(&machine_dir).unwrap().unwrap();
    assert_eq!(read.phase, UbuntuRunPhase::Running);
}

/// 审阅意见 3：spawn 前失败的空盘可以无损重试——但“从系统盘启动”必须被拒绝，
/// 且盘上一个字节都不会被改动。
#[test]
fn continue_on_a_proven_unused_disk_is_refused_and_disk_is_untouched() {
    let root = TempRoot::new("unused-disk");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    std::fs::create_dir_all(machine_dir.join("disks")).unwrap();
    let disk = machine_dir.join("disks").join("system.raw");
    std::fs::write(&disk, b"marker-bytes").unwrap();

    let mut record = record_with_unknown_identity(machine_id);
    record.phase = UbuntuRunPhase::Exited;
    record.pid = None;
    record.disk_rel = Some("disks/system.raw".to_owned());
    record.disk_gib = Some(8);
    record.disk_prior = Some(crate::ubuntu::DiskProvenance::Unused);
    record.exit_reason = Some(crate::runtime::RunExitReason::LaunchFailed);
    write_session_record(&machine_dir, &record).expect("session");

    let (_, pin) = fake_runtime(root.path(), root.path());
    let failure = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Continue,
                cpus: 2,
                memory_mib: 2048,
                disk_gib: 8,
                iso: UbuntuIsoMedium {
                    path: root.path().join("unused.iso"),
                    sha256: "0".repeat(64),
                    size_bytes: 1,
                },
                runtime: pin,
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect_err("continue on unused disk");
    assert_eq!(failure.error.code(), ErrorCode::MediaNotReady);
    assert!(!failure.may_have_started);
    assert_eq!(std::fs::read(&disk).unwrap(), b"marker-bytes");
}

/// 文件身份闸门：同一文件（含硬链接）不得同时充当 ISO 与系统盘；
/// 系统盘必须在 disks/，ISO 不得在机器目录内。
#[test]
fn media_identity_is_checked_by_real_file_identity() {
    let root = TempRoot::new("media-identity");
    let machine = root.machine(Uuid::new_v4());
    std::fs::create_dir_all(machine.join("disks")).unwrap();
    let iso_dir = root.path().join("images");
    std::fs::create_dir_all(&iso_dir).unwrap();
    let iso = iso_dir.join("ubuntu.iso");
    std::fs::write(&iso, b"iso").unwrap();
    let disk = machine.join("disks").join("system.raw");
    std::fs::write(&disk, b"disk").unwrap();

    // 正常：两个不同文件。
    crate::ubuntu::verify::verify_media_identity(&machine, Some(&iso), Some(&disk))
        .expect("distinct files");

    // 硬链接：让 ISO 路径实际指向系统盘（同一文件身份），路径不同也拒绝。
    let link = iso_dir.join("hardlink-iso.raw");
    std::fs::hard_link(&disk, &link).expect("hard link");
    let error = crate::ubuntu::verify::verify_media_identity(&machine, Some(&link), Some(&disk))
        .expect_err("same identity");
    assert_eq!(error.code(), ErrorCode::PathConflict);

    // ISO 与系统盘是同一个路径。
    let error = crate::ubuntu::verify::verify_media_identity(&machine, Some(&disk), Some(&disk))
        .expect_err("same path");
    assert_eq!(error.code(), ErrorCode::PathConflict);

    // ISO 位于机器目录内。
    let inside = machine.join("images").join("inside.iso");
    std::fs::create_dir_all(inside.parent().unwrap()).unwrap();
    std::fs::write(&inside, b"iso").unwrap();
    let error = crate::ubuntu::verify::verify_media_identity(&machine, Some(&inside), None)
        .expect_err("inside machine");
    assert_eq!(error.code(), ErrorCode::PathEscape);

    // 系统盘在 disks/ 之外。
    let outside = root.path().join("outside.raw");
    std::fs::write(&outside, b"x").unwrap();
    let error = crate::ubuntu::verify::verify_media_identity(&machine, None, Some(&outside))
        .expect_err("outside disks");
    assert_eq!(error.code(), ErrorCode::PathEscape);
}

/// 测试用进程身份（用于同映像扫描注入）。
fn candidate(pid: u32) -> taovm_stambha::process::ImageProcessCandidate {
    taovm_stambha::process::ImageProcessCandidate {
        identity: taovm_stambha::process::ProcessIdentity {
            pid,
            start_time: Some(1),
            image_path: Some("qemu-system-x86_64.exe".to_owned()),
        },
        same_image: true,
    }
}

/// 审阅 A：许可已退出但 PID 仍存活且身份不可比时，不得提供“必失败”的放弃入口。
#[test]
fn abandon_precheck_blocks_when_an_exited_record_has_a_live_pid() {
    let root = TempRoot::new("abandon-exited-live");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    let mut record = record_with_unknown_identity(machine_id);
    record.phase = UbuntuRunPhase::Exited;
    record.exit_reason = Some(crate::runtime::RunExitReason::LaunchFailed);
    write_session_record(&machine_dir, &record).expect("session");

    let precheck = engine.abandon_precheck(machine_id).expect("precheck");
    assert!(
        matches!(precheck, AbandonPrecheck::Blocked { .. }),
        "precheck: {precheck:?}"
    );
    let error = engine
        .abandon_unconfirmed(machine_id, 0, true)
        .expect_err("abandon");
    assert_eq!(error.code(), ErrorCode::LaunchNotReconciled);
    // 许可与盘都没有被改写。
    let read = read_session_record(&machine_dir).unwrap().unwrap();
    assert_eq!(read.phase, UbuntuRunPhase::Exited);
}

/// 审阅 B：许可写不进去（ubuntu/ 被普通文件占位）时，必须在创建任何盘之前失败。
#[test]
fn intent_failure_happens_before_any_disk_is_created() {
    let root = TempRoot::new("intent-before-disk");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    std::fs::write(machine_dir.join("ubuntu"), b"not a directory").unwrap();
    let (_, pin) = fake_runtime(root.path(), root.path());

    let failure = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Install,
                cpus: 2,
                memory_mib: 2048,
                disk_gib: 8,
                iso: synthetic_iso(root.path(), b"iso bytes"),
                runtime: pin,
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect_err("intent failure");
    assert_eq!(failure.error.code(), ErrorCode::PathConflict);
    assert!(!failure.may_have_started);
    assert!(!machine_dir.join("disks").join("system.raw").exists());
}

/// 审阅 D：跨进程机锁被持有期间不得启动；释放后可以正常开始。
#[test]
fn machine_lock_blocks_concurrent_start() {
    let root = TempRoot::new("machine-lock");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    std::fs::create_dir_all(machine_dir.join("ubuntu")).unwrap();
    let lock_path = machine_dir.join("ubuntu").join("session.lock");
    let held = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    fs2::FileExt::lock_exclusive(&held).unwrap();

    let (_, pin) = fake_runtime(root.path(), root.path());
    let iso = synthetic_iso(root.path(), b"iso bytes");
    let failure = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Trial,
                cpus: 2,
                memory_mib: 2048,
                disk_gib: 0,
                iso: iso.clone(),
                runtime: pin.clone(),
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect_err("lock held");
    assert_eq!(failure.error.code(), ErrorCode::MachineBusy);
    assert!(failure.may_have_started);

    fs2::FileExt::unlock(&held).unwrap();
    drop(held);

    // 锁释放后正常开始，证明没有留下需要手工清理的锁。
    std::fs::write(
        machine_dir.join("ubuntu").join("fixture-script.json"),
        b"{}",
    )
    .unwrap();
    let report = engine
        .start(
            UbuntuStartRequest {
                machine_id,
                mode: UbuntuMode::Trial,
                cpus: 2,
                memory_mib: 2048,
                disk_gib: 0,
                iso,
                runtime: pin,
                whpx_ready: true,
                tools_host_port: None,
                tools_iso: None,
            },
            &InstallCancelToken::new(),
        )
        .expect("lock released");
    let _ = engine.stop(machine_id, report.session);
}

/// 崩溃窗口恢复：停在“未写 spawn 意图”的 Launching 记录，在确认无进程后可以
/// 标记结束，并且系统盘仍可证明未使用（可无损重试）。
#[test]
fn crash_before_spawn_can_be_abandoned_and_the_disk_stays_reusable() {
    let root = TempRoot::new("crash-recovery");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    let engine = engine
        .with_process_scan(|_| taovm_stambha::process::ImageProcessScan::Processes(Vec::new()));
    std::fs::create_dir_all(machine_dir.join("disks")).unwrap();
    let disk = machine_dir.join("disks").join("system.raw");
    std::fs::write(&disk, b"marker-bytes").unwrap();

    let mut record = record_with_unknown_identity(machine_id);
    record.phase = UbuntuRunPhase::Launching;
    record.pid = None;
    record.spawn_intent = false;
    record.disk_rel = Some("disks/system.raw".to_owned());
    record.disk_gib = Some(8);
    record.disk_prior = Some(crate::ubuntu::DiskProvenance::Unused);
    write_session_record(&machine_dir, &record).expect("session");

    assert_eq!(
        engine.abandon_precheck(machine_id).expect("precheck"),
        AbandonPrecheck::Allowed
    );
    engine
        .abandon_unconfirmed(machine_id, 0, true)
        .expect("abandon");
    let read = read_session_record(&machine_dir).unwrap().unwrap();
    assert_eq!(read.phase, UbuntuRunPhase::Exited);
    assert_eq!(
        read.exit_reason,
        Some(crate::runtime::RunExitReason::ExplicitAbandon)
    );
    assert_eq!(
        read.disk_provenance("disks/system.raw"),
        crate::ubuntu::DiskProvenance::Unused
    );
    assert_eq!(std::fs::read(&disk).unwrap(), b"marker-bytes");
}

/// 无 PID 但有同映像进程时：预判拒绝并给出准确原因，不写放弃记录。
#[test]
fn abandon_without_pid_is_blocked_by_any_same_image_process() {
    let root = TempRoot::new("abandon-candidates");
    let machine_id = Uuid::new_v4();
    let (engine, machine_dir) = engine_with_machine(&root, machine_id);
    let engine = engine.with_process_scan(|_| {
        taovm_stambha::process::ImageProcessScan::Processes(vec![candidate(4242)])
    });
    let mut record = record_with_unknown_identity(machine_id);
    record.phase = UbuntuRunPhase::Launching;
    record.pid = None;
    record.spawn_intent = true;
    write_session_record(&machine_dir, &record).expect("session");

    let precheck = engine.abandon_precheck(machine_id).expect("precheck");
    match precheck {
        AbandonPrecheck::Blocked { reason } => {
            assert!(reason.contains("无法证明"), "reason: {reason}");
        }
        other => panic!("expected blocked: {other:?}"),
    }
    engine
        .abandon_unconfirmed(machine_id, 0, true)
        .expect_err("blocked abandon");
    let read = read_session_record(&machine_dir).unwrap().unwrap();
    assert_eq!(read.phase, UbuntuRunPhase::Launching);
}

/// 独立 vars 副本：首次从模板复制、之后保留来宾写入的内容。
#[test]
fn independent_vars_are_copied_once_and_kept() {
    let root = TempRoot::new("vars");
    let machine_id = Uuid::new_v4();
    let (_engine, machine_dir) = engine_with_machine(&root, machine_id);
    let (runtime, _pin) = fake_runtime(root.path(), root.path());
    let (path, digest) = ensure_independent_vars(&runtime, &machine_dir).expect("create");
    assert_eq!(std::fs::read(&path).unwrap(), b"vars");
    assert_eq!(digest, runtime.vars_sha256);

    // 来宾写 NVRAM 是正常行为：内容变化不应导致再也启动不了。
    std::fs::write(&path, b"guest nvram").unwrap();
    let (path2, digest2) = ensure_independent_vars(&runtime, &machine_dir).expect("reuse");
    assert_eq!(path, path2);
    assert_ne!(digest2, runtime.vars_sha256);
    assert_eq!(std::fs::read(&path2).unwrap(), b"guest nvram");
}
