// @author kongweiguang
//!
//! 真实 preview.3 boot-plan 形状回归：读取 crate 内自包含、已脱敏的
//! `fixtures/*.json`，把占位路径替换为隔离临时目录后，运行生产
//! `parse_boot_plan`/`finalize_boot_plan`。测试不访问任何外部证据目录。

use super::common::{FakeMedia, Fixture, assert_installed_whpx_plan, qemu_fixture_exe};
use crate::driver::{MachineDriver, RealMachineDriver};
use crate::plan::FinalBootPlan;
use crate::prepare::PreparedInstall;
use crate::{ErrorCode, finalize_boot_plan};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use taovm_console::{
    ConsoleCore, ConsoleOptions, Control, MouseButton, ScreendumpLimits, ViewportPoint,
};
use taovm_images::NoopProgress;
use taovm_restore::command::{
    BootPlan, BootPlanExpectation, LaunchPhase, ProcessCommand, QemuRequirements,
    RuntimeCommandPaths, parse_boot_plan,
};
use taovm_restore::state::{AcceleratorPolicy, LaunchPermit, LaunchSpec, Stage};
use taovm_restore::time::Timestamp;
use uuid::Uuid;

/// 读取 crate 自包含夹具，替换占位路径/介质名，再序列化回生产解析入口。
fn sanitized_boot_plan(fixture: &Fixture, prepared: &PreparedInstall, name: &str) -> BootPlan {
    let source = fixture_dir().join(name);
    let text = std::fs::read_to_string(&source).expect("read self-contained fixture");
    let mut value: Value = serde_json::from_str(&text).expect("fixture json");
    let recovery = prepared.layout().recovery_dir().display().to_string();
    let runtime = fixture.runtime_dir.display().to_string();
    let replace = |text: &str| {
        text.replace("__RUNTIME__", &runtime)
            .replace("__RECOVERY__", &recovery)
            .replace("__INSTALLER__", "installer.raw")
            .replace("__SYSTEM__", "system.raw")
            .replace("__BOOT__", "installed-boot")
            .replace("__SERIAL__", "serial.log")
    };

    value["exe_path"] = Value::String(replace(value["exe_path"].as_str().expect("exe_path")));
    value["work_dir"] = Value::String(replace(value["work_dir"].as_str().expect("work_dir")));
    value["serial_log"] = Value::String(replace(value["serial_log"].as_str().expect("serial_log")));
    if let Some(args) = value["args"].as_array_mut() {
        for arg in args {
            if let Some(text) = arg.as_str() {
                *arg = Value::String(replace(text));
            }
        }
    }
    let bytes = serde_json::to_vec(&value).expect("sanitized json");
    let expected = BootPlanExpectation::for_machine(
        prepared.layout(),
        &RuntimeCommandPaths::new(&fixture.runtime_dir),
    );
    parse_boot_plan(&bytes, &expected).expect("production parse")
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("tests")
        .join("fixtures")
}

fn args_contain(args: &[String], pair: (&str, &str)) -> bool {
    args.windows(2)
        .any(|window| window[0] == pair.0 && window[1] == pair.1)
}

fn args_any(args: &[String], needle: &str) -> bool {
    args.iter().any(|arg| arg.contains(needle))
}

/// The supplied preview.3 plan still passes the unmodified template gate;
/// only then can an internally created image add the fixed read-only USB disk.
#[test]
fn macos_tools_are_added_only_after_original_plan_validation() {
    let fixture = Fixture::new("evidence-macos-tools");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    crate::produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .unwrap();
    ensure_uefi_vars(&fixture);
    let raw = sanitized_boot_plan(&fixture, &prepared, "preview3-boot.json");
    let mut plan = finalize_boot_plan(
        prepared.layout(),
        prepared.record(),
        LaunchPhase::SetupAssistant,
        raw,
        &fixture.runtime_dir,
        true,
        None,
    )
    .expect("unchanged template");
    assert!(!args_any(plan.args(), "taovm-tools"));
    let directory = prepared.layout().temp_dir();
    let input = crate::macos_tools_media::fixture_input(&directory, fixture.machine_id, b"archive");
    let media = crate::macos_tools_media::TemporaryToolsMedia::create(
        &directory,
        &input,
        &crate::InstallCancelToken::new(),
    )
    .unwrap();
    let original_hash = plan.args_sha256().to_owned();
    plan.attach_macos_tools(&media).unwrap();
    assert!(args_any(plan.args(), "qemu-xhci,id=taovm-tools-xhci"));
    assert!(args_any(
        plan.args(),
        "id=taovm-tools,format=raw,readonly=on"
    ));
    assert!(args_any(
        plan.args(),
        "usb-storage,drive=taovm-tools,bus=taovm-tools-xhci.0"
    ));
    assert_ne!(original_hash, plan.args_sha256());
    drop(media);
    fixture.cleanup();
}

/// 恢复期真实形状：usb-storage/xhci/snapshot、chardev 串口、pflash vars、accel/cpu
/// 改写后使用 NVMe STELAMEDIA 与原恢复输入设备，并保留阶段的重启和显示约束。
#[test]
fn real_restore_plan_is_parsed_and_rebuilt() {
    let fixture = Fixture::new("evidence-restore");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    crate::produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    ensure_uefi_vars(&fixture);
    let raw = sanitized_boot_plan(&fixture, &prepared, "preview3-restore.json");
    let plan = finalize_boot_plan(
        prepared.layout(),
        prepared.record(),
        LaunchPhase::Restore,
        raw,
        &fixture.runtime_dir,
        true,
        None,
    )
    .expect("finalize restore");
    let args = plan.args();
    assert!(args_contain(args, ("-accel", "whpx,kernel-irqchip=off")));
    assert!(args_contain(args, ("-cpu", "host")));
    assert!(!args_any(args, "max-ram-below-4g"));
    assert!(!args_any(args, "memory-backend=ram"));
    assert!(args_any(args, "i8042=on"));
    assert!(!args_contain(args, ("-device", "virtio-tablet-pci")));
    assert!(!args_contain(args, ("-device", "virtio-keyboard-pci")));
    assert!(!plan.uses_hosted_reims());
    assert!(args_contain(args, ("-monitor", "none")));
    assert!(args_contain(args, ("-nic", "none")));
    assert!(args_contain(args, ("-display", "none")));
    assert!(args_contain(args, ("-serial", "chardev:uart")));
    assert!(args_contain(args, ("-qmp", "stdio")));
    assert!(args.iter().any(|arg| arg.starts_with("file,id=uart,path=")
        && arg.ends_with(",append=on")
        && arg.contains("serial.log")));
    assert!(args_any(
        args,
        "nvme,drive=volume,serial=STELAMEDIA,bootindex=0"
    ));
    assert!(args_any(args, "isa-debug-exit,iobase=0xf4,iosize=4"));
    assert!(!args_any(args, "usb-storage"));
    assert!(!args_any(args, "qemu-xhci"));
    assert!(args_any(args, "snapshot=on"));
    assert!(args_any(args, "if=pflash,format=raw,file="));
    assert!(args.iter().any(|arg| arg.contains("uefi-vars.fd")));
    assert!(args_any(args, "-no-reboot"));
    assert_eq!(plan.phase(), LaunchPhase::Restore);
    assert_eq!(
        prepared.record().accelerator_policy,
        AcceleratorPolicy::Whpx
    );
    assert_eq!(prepared.record().stage, Stage::MediaReady);
    fixture.cleanup();
}

/// 显式 TCG 兼容策略只接受上游真实 boot-plan 的固定模板，重建后逐字保持
/// `tcg,thread=multi` + `max,vendor=GenuineIntel`；模板变成其它 accel/cpu 时
/// 必须拒绝。安装接续仍保持 TCG 自己的原有内存布局和进程环境。
#[test]
fn tcg_compatibility_requires_reviewed_template_and_rebuilds_exact_pair() {
    let mut fixture = Fixture::new("tcg-template");
    fixture.options = fixture.options.clone().with_tcg_compatibility();
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare tcg");
    assert_eq!(
        prepared.record().accelerator_policy,
        AcceleratorPolicy::TcgCompatibility
    );
    crate::produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    ensure_uefi_vars(&fixture);
    let raw = sanitized_boot_plan(&fixture, &prepared, "preview3-restore.json");
    let plan = finalize_boot_plan(
        prepared.layout(),
        prepared.record(),
        LaunchPhase::Restore,
        raw.clone(),
        &fixture.runtime_dir,
        true,
        None,
    )
    .expect("finalize tcg");
    let args = plan.args();
    assert!(args_contain(args, ("-accel", "tcg,thread=multi")));
    assert!(args_contain(args, ("-cpu", "max,vendor=GenuineIntel")));
    assert!(!args_contain(args, ("-accel", "whpx,kernel-irqchip=off")));
    assert!(!args_contain(args, ("-cpu", "host")));

    let installed = finalize_boot_plan(
        prepared.layout(),
        prepared.record(),
        LaunchPhase::SetupAssistant,
        sanitized_boot_plan(&fixture, &prepared, "preview3-boot.json"),
        &fixture.runtime_dir,
        true,
        None,
    )
    .expect("finalize installed TCG");
    assert!(args_contain(
        installed.args(),
        ("-accel", "tcg,thread=multi")
    ));
    assert!(args_contain(
        installed.args(),
        ("-cpu", "max,vendor=GenuineIntel")
    ));
    assert!(args_any(installed.args(), "memory-backend=ram"));
    assert!(!args_any(installed.args(), "max-ram-below-4g"));
    assert!(installed.uses_hosted_reims());

    let mut with_host_cpu = raw.clone();
    let cpu = with_host_cpu
        .args
        .iter()
        .position(|value| value == "-cpu")
        .expect("-cpu slot");
    with_host_cpu.args[cpu + 1] = "host".to_owned();
    let error = finalize_boot_plan(
        prepared.layout(),
        prepared.record(),
        LaunchPhase::Restore,
        with_host_cpu,
        &fixture.runtime_dir,
        true,
        None,
    )
    .expect_err("TCG must reject non-reviewed CPU template");
    assert_eq!(error.code(), ErrorCode::InvalidInput);

    let mut with_whpx = raw;
    let accel = with_whpx
        .args
        .iter()
        .position(|value| value == "-accel")
        .expect("-accel slot");
    with_whpx.args[accel + 1] = "whpx,kernel-irqchip=off".to_owned();
    let error = finalize_boot_plan(
        prepared.layout(),
        prepared.record(),
        LaunchPhase::Restore,
        with_whpx,
        &fixture.runtime_dir,
        true,
        None,
    )
    .expect_err("TCG must reject mismatched accelerator template");
    assert_eq!(error.code(), ErrorCode::InvalidInput);
    fixture.cleanup();
}

/// 从旧形状的持久化 WHPX 记录重开后，两个安装接续阶段均须通过最终计划校验，
/// 沿用该机 UEFI 变量和现有介质路径。
#[test]
fn real_boot_plan_is_parsed_and_rebuilt_with_hosted_gpu() {
    let fixture = Fixture::new("evidence-boot");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    crate::produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    ensure_uefi_vars(&fixture);
    drop(prepared);
    let request = fixture.request();
    let (prepared, _) = PreparedInstall::open(
        &fixture.machine_dir,
        request.authorization,
        request.options,
        Some(request.host),
        request.catalog_trust,
    )
    .expect("reopen existing WHPX record");
    let legacy = serde_json::to_value(prepared.record()).expect("serialize WHPX record");
    assert!(legacy.get("accelerator_policy").is_none());
    assert_eq!(
        prepared.record().accelerator_policy,
        AcceleratorPolicy::Whpx
    );
    let raw = sanitized_boot_plan(&fixture, &prepared, "preview3-boot.json");
    for phase in [LaunchPhase::FirstBoot, LaunchPhase::SetupAssistant] {
        let plan = finalize_boot_plan(
            prepared.layout(),
            prepared.record(),
            phase,
            raw.clone(),
            &fixture.runtime_dir,
            true,
            None,
        )
        .expect("finalize installed WHPX");
        assert_installed_whpx_plan(&plan);
        assert_eq!(plan.phase(), phase);
        assert!(!args_any(plan.args(), "usb-storage"));
        assert!(args_any(plan.args(), "file=fat:"));
        let vars = prepared.layout().recovery_dir().join("uefi-vars.fd");
        let vars_arg = format!("if=pflash,format=raw,file={}", vars.display());
        assert!(args_contain(plan.args(), ("-drive", vars_arg.as_str())));
    }
    drop(prepared);
    fixture.cleanup();
}

/// 源模板只能带原版 accel/CPU 和机器槽位，固定低端内存选项由产品生成。
#[test]
fn installed_whpx_rejects_unreviewed_boot_templates() {
    let fixture = Fixture::new("whpx-template-reject");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    crate::produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    ensure_uefi_vars(&fixture);
    let raw = sanitized_boot_plan(&fixture, &prepared, "preview3-boot.json");
    let machine = &raw.args[raw.args.iter().position(|arg| arg == "-machine").unwrap() + 1];
    for (flag, wrong_value) in [
        ("-accel", "whpx,kernel-irqchip=off".to_owned()),
        ("-cpu", "host".to_owned()),
        ("-cpu", "max,vendor=AuthenticAMD".to_owned()),
        ("-cpu", "max,vendor=GenuineIntel,mtrr=off".to_owned()),
        ("-machine", format!("{machine},max-ram-below-4g=1G")),
        ("-machine", format!("{machine},max-ram-below-4g=2G")),
    ] {
        let mut modified = raw.clone();
        let index = modified.args.iter().position(|arg| arg == flag).unwrap() + 1;
        modified.args[index] = wrong_value;
        let error = finalize_boot_plan(
            prepared.layout(),
            prepared.record(),
            LaunchPhase::SetupAssistant,
            modified,
            &fixture.runtime_dir,
            true,
            None,
        )
        .expect_err(flag);
        assert_eq!(error.code(), ErrorCode::InvalidInput, "{flag}: {error}");
    }
    drop(prepared);
    fixture.cleanup();
}

/// 来源形状/参数集合不合法必须拒绝：未知 flag、宿主盘、错误串口、未知设备/键、
/// 资源不一致、错误阶段介质都不能进入最终 argv。
#[test]
fn malformed_or_escaping_plan_is_rejected() {
    let fixture = Fixture::new("evidence-reject");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    crate::produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    ensure_uefi_vars(&fixture);
    let base = sanitized_boot_plan(&fixture, &prepared, "preview3-restore.json");
    let cases: Vec<(&str, Vec<String>, ErrorCode)> = vec![
        (
            "blockdev",
            vec![
                "-blockdev".to_owned(),
                "driver=file,filename=C:\\Windows\\SAM".to_owned(),
            ],
            ErrorCode::PathEscape,
        ),
        (
            "hda",
            vec!["-hda".to_owned(), "D:outside.raw".to_owned()],
            ErrorCode::PathEscape,
        ),
        (
            "cdrom",
            vec!["-cdrom".to_owned(), "D:outside.iso".to_owned()],
            ErrorCode::PathEscape,
        ),
        (
            "serial-tcp",
            vec!["-serial".to_owned(), "tcp:127.0.0.1:4444".to_owned()],
            ErrorCode::InvalidInput,
        ),
        (
            "rtc",
            vec!["-rtc".to_owned(), "base=utc".to_owned()],
            ErrorCode::InvalidInput,
        ),
        (
            "memory",
            vec!["-m".to_owned(), "999M".to_owned()],
            ErrorCode::InvalidInput,
        ),
        (
            "device",
            vec!["-device".to_owned(), "virtio-scsi-pci,id=evil".to_owned()],
            ErrorCode::InvalidInput,
        ),
        (
            "drive-outside",
            vec![
                "-drive".to_owned(),
                "if=none,id=guest,format=raw,file=C:\\host\\outside\\outside.raw".to_owned(),
            ],
            ErrorCode::PathEscape,
        ),
        (
            "chardev-outside",
            vec![
                "-chardev".to_owned(),
                "file,id=uart,path=C:\\host\\outside\\serial.log,append=on".to_owned(),
            ],
            ErrorCode::PathEscape,
        ),
    ];
    for (name, extra, code) in cases {
        let mut raw = base.clone();
        if name == "chardev-outside" {
            for arg in &mut raw.args {
                if arg.starts_with("file,id=uart,path=") {
                    *arg = "file,id=uart,path=C:\\host\\outside\\serial.log,append=on".to_owned();
                }
            }
        } else {
            raw.args.extend(extra);
        }
        let error = finalize_boot_plan(
            prepared.layout(),
            prepared.record(),
            LaunchPhase::Restore,
            raw,
            &fixture.runtime_dir,
            true,
            None,
        )
        .expect_err(name);
        assert_eq!(error.code(), code, "case {name}: {error:?}");
    }
    fixture.cleanup();
}

/// 真实 `RealMachineDriver` 子进程/QMP 路径：用 harness=false 的本地 QMP fixture
/// 承载重建出的 preview.3 argv，验证状态与系统盘采样复用同一 QMP 会话。
/// fixture 不是 QEMU，不执行任何虚拟化；只验证驱动接线与按句柄回收。
#[test]
fn real_driver_uses_rebuilt_argv_and_qmp_child_fixture() {
    let fixture = Fixture::new("driver-qmp");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    crate::media::produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    ensure_uefi_vars(&fixture);
    let raw = sanitized_boot_plan(&fixture, &prepared, "preview3-restore.json");
    let rebuilt = finalize_boot_plan(
        prepared.layout(),
        prepared.record(),
        LaunchPhase::Restore,
        raw,
        &fixture.runtime_dir,
        true,
        None,
    )
    .expect("finalize");

    let fixture_exe = qemu_fixture_exe();
    let (runtime_root, qemu_path, expected_hash, expected_firmware_hash, trusted_manifest) =
        make_qmp_runtime(&fixture.root, &fixture_exe);

    let layout = prepared.layout().clone();
    let recovery = layout.recovery_dir().to_path_buf();
    let qmp_socket = layout.qmp_socket();
    let child_plan = FinalBootPlan::for_test_child(
        LaunchPhase::Restore,
        qemu_path.clone(),
        rebuilt.args().to_vec(),
        recovery.clone(),
        layout.serial_log(),
    );
    let spec = LaunchSpec {
        phase: LaunchPhase::Restore,
        attempt: 1,
        permit: LaunchPermit {
            id: Uuid::new_v4(),
            machine_id: fixture.machine_id,
            phase: LaunchPhase::Restore,
            attempt: 1,
            requested_at: Timestamp::now(),
        },
        boot_plan_command: ProcessCommand {
            program: fixture_exe.clone(),
            args: Vec::new(),
            cwd: recovery.clone(),
            path_prepend: Vec::new(),
            env: BTreeMap::new(),
            stdout_path: None,
            stderr_path: None,
            timeout_ms: 1000,
        },
        boot_plan_expectation: BootPlanExpectation {
            runtime_api: "0.1.0".to_owned(),
            qemu_exe: qemu_path.clone(),
            work_dir: recovery.clone(),
            serial_log: layout.serial_log(),
        },
        qemu: QemuRequirements::for_phase(LaunchPhase::Restore, &qmp_socket),
        serial_log: layout.serial_log(),
        qemu_stdout_log: recovery.join("qemu.log"),
        qemu_stderr_log: recovery.join("qemu.log"),
        timeout_ms: 1000,
    };
    let mut driver = RealMachineDriver::for_layout(
        &layout,
        runtime_root.clone(),
        expected_hash,
        expected_firmware_hash,
        trusted_manifest,
    )
    .expect("driver");
    let spawn = driver
        .spawn(&child_plan, &spec, &fixture.cancel)
        .expect("spawn QMP fixture");
    assert!(spawn.pid > 0);
    driver.handshake(&fixture.cancel).expect("QMP handshake");
    let status = driver.query_status().expect("query-status");
    assert_eq!(status.status, "running");
    assert!(status.running);
    assert_eq!(
        driver.query_guest_disk_written().expect("blockstats"),
        Some(2 * 1024 * 1024)
    );
    assert_eq!(
        driver.query_guest_disk_written().expect("blockstats again"),
        Some(4 * 1024 * 1024)
    );
    assert!(driver.query_status().expect("same QMP session").running);
    let stop = driver.request_stop(&fixture.cancel).expect("stop");
    let exit = stop.exit.expect("exit after quit");
    assert_eq!(exit.code, Some(0));
    assert!(!exit.terminated);
    assert!(
        driver
            .qmp_events()
            .iter()
            .any(|event| event.name == "SHUTDOWN"),
        "quit must be observed as SHUTDOWN"
    );
    fixture.cleanup();
}

/// P10：控制台借用 `RealMachineDriver` 的唯一 QMP 通道，完成截图/指针/键入/
/// 截图落盘后，同一会话仍能回应 P09 的 query-status。使用含 virtio-tablet 的
/// 首次启动计划，夹具只按 QMP 协议应答。
#[test]
fn real_driver_console_uses_the_same_qmp_channel() {
    let fixture = Fixture::new("driver-console");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    crate::media::produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    ensure_uefi_vars(&fixture);
    let phase = LaunchPhase::FirstBoot;
    let raw = sanitized_boot_plan(&fixture, &prepared, "preview3-boot.json");
    let rebuilt = finalize_boot_plan(
        prepared.layout(),
        prepared.record(),
        phase,
        raw,
        &fixture.runtime_dir,
        true,
        None,
    )
    .expect("finalize");

    let fixture_exe = qemu_fixture_exe();
    let (runtime_root, qemu_path, expected_hash, expected_firmware_hash, trusted_manifest) =
        make_qmp_runtime(&fixture.root, &fixture_exe);

    let layout = prepared.layout().clone();
    let recovery = layout.recovery_dir().to_path_buf();
    let qmp_socket = layout.qmp_socket();
    let child_plan = FinalBootPlan::for_test_child(
        phase,
        qemu_path.clone(),
        rebuilt.args().to_vec(),
        recovery.clone(),
        layout.serial_log(),
    );
    let spec = LaunchSpec {
        phase,
        attempt: 1,
        permit: LaunchPermit {
            id: Uuid::new_v4(),
            machine_id: fixture.machine_id,
            phase,
            attempt: 1,
            requested_at: Timestamp::now(),
        },
        boot_plan_command: ProcessCommand {
            program: fixture_exe.clone(),
            args: Vec::new(),
            cwd: recovery.clone(),
            path_prepend: Vec::new(),
            env: BTreeMap::new(),
            stdout_path: None,
            stderr_path: None,
            timeout_ms: 1000,
        },
        boot_plan_expectation: BootPlanExpectation {
            runtime_api: "0.1.0".to_owned(),
            qemu_exe: qemu_path.clone(),
            work_dir: recovery.clone(),
            serial_log: layout.serial_log(),
        },
        qemu: QemuRequirements::for_phase(phase, &qmp_socket),
        serial_log: layout.serial_log(),
        qemu_stdout_log: recovery.join("qemu.log"),
        qemu_stderr_log: recovery.join("qemu.log"),
        timeout_ms: 1000,
    };
    let mut driver = RealMachineDriver::for_layout(
        &layout,
        runtime_root.clone(),
        expected_hash,
        expected_firmware_hash,
        trusted_manifest,
    )
    .expect("driver");
    let spawn = driver
        .spawn(&child_plan, &spec, &fixture.cancel)
        .expect("spawn QMP fixture");
    assert!(spawn.pid > 0);
    driver.handshake(&fixture.cancel).expect("QMP handshake");

    let options = ConsoleOptions {
        limits: ScreendumpLimits::default(),
        frame_max_age: Duration::from_secs(5),
        screendump_root: layout.temp_dir().join("console"),
        screenshot_root: recovery.join("console").join("shots"),
        screendump_device: None,
    };
    {
        let channel = driver
            .console_channel()
            .expect("driver must expose the same QMP channel");
        let mut console = ConsoleCore::attach(1, options).expect("console core");
        let mice = console.query_pointer(channel).expect("query-mice");
        assert!(mice.absolute);
        assert_eq!(mice.current.as_deref(), Some("QEMU Virtio Tablet"));
        console.set_viewport(64.0, 48.0).expect("viewport");
        console.focus_gained();
        let marker = console.capture(channel).expect("capture");
        assert_eq!((marker.width, marker.height), (64, 48));
        assert_eq!(
            console.latest_frame().expect("frame").pixels.len(),
            64 * 48 * 3
        );
        assert!(
            !layout
                .temp_dir()
                .join("console")
                .join("frame-1-1.ppm")
                .exists()
        );

        let moved = console
            .apply(
                channel,
                Control::PointerMove {
                    frame: marker.id(),
                    at: ViewportPoint { x: 32.0, y: 24.0 },
                },
            )
            .expect("pointer move");
        assert!(moved.pointer.is_some());
        let typed = console
            .apply(
                channel,
                Control::Text {
                    frame: marker.id(),
                    text: "ls".to_owned(),
                },
            )
            .expect("type");
        assert_eq!(typed.typed.expect("typed report").strokes, 2);
        // 鼠标按下/抬起也走同一通道，证明不是只读截图。
        console
            .apply(
                channel,
                Control::PointerPress {
                    frame: marker.id(),
                    at: ViewportPoint { x: 32.0, y: 24.0 },
                    button: MouseButton::Left,
                },
            )
            .expect("pointer press");
        console
            .apply(
                channel,
                Control::PointerRelease {
                    button: MouseButton::Left,
                },
            )
            .expect("pointer release");

        let shot = console
            .apply(channel, Control::Screenshot)
            .expect("screenshot")
            .screenshot
            .expect("screenshot receipt");
        assert!(shot.path.exists(), "screenshot file must exist");
        assert!(
            std::fs::read(&shot.path)
                .expect("read screenshot")
                .starts_with(b"P6\n64 48\n255\n")
        );
    }

    // 同一个 QMP 会话仍必须回应 P09 的状态查询：控制台没有另开连接。
    let status = driver.query_status().expect("same QMP session");
    assert_eq!(status.status, "running");
    assert!(status.running);
    let stop = driver.request_stop(&fixture.cancel).expect("stop");
    assert!(stop.exit.is_some());
    fixture.cleanup();
}

/// 构造一个最小、完整、可通过执行前闸门的 QMP fixture runtime：QEMU 位置放
/// harness=false fixture，manifest 如实覆盖该文件和 firmware code；不包含真实
/// QEMU 或用户运行时。
fn make_qmp_runtime(
    root: &Path,
    fixture_exe: &Path,
) -> (
    PathBuf,
    PathBuf,
    String,
    String,
    taovm_stambha::manifest::Manifest,
) {
    let runtime = root.join("qmp-runtime");
    let qemu = runtime
        .join("qemu")
        .join("bin")
        .join("qemu-system-x86_64.exe");
    let code = runtime.join("firmware").join("edk2-code.fd");
    std::fs::create_dir_all(qemu.parent().expect("qemu parent")).expect("qemu dir");
    std::fs::create_dir_all(code.parent().expect("code parent")).expect("firmware dir");
    std::fs::copy(fixture_exe, &qemu).expect("copy QMP fixture");
    std::fs::write(&code, b"qmp-fixture-firmware-code").expect("fixture firmware");
    let (qemu_hash, _) =
        taovm_stambha::sha256::hash_file(&qemu, taovm_stambha::sha256::MAX_HASH_FILE_BYTES)
            .expect("hash qemu fixture");
    let (code_hash, _) =
        taovm_stambha::sha256::hash_file(&code, taovm_stambha::sha256::MAX_HASH_FILE_BYTES)
            .expect("hash code fixture");
    let manifest = serde_json::json!({
        "schema_version": 2,
        "name": "qmp-fixture-runtime",
        "kind": "stambha-hosted",
        "runtime_api": "0.1.0",
        "commit": "qmp-fixture",
        "file_count": 2,
        "sha256": {
            "qemu/bin/qemu-system-x86_64.exe": qemu_hash.clone(),
            "firmware/edk2-code.fd": code_hash.clone(),
        },
    });
    std::fs::write(
        runtime.join("manifest.json"),
        serde_json::to_vec(&manifest).expect("manifest json"),
    )
    .expect("write manifest");
    let trusted_manifest = taovm_stambha::manifest::Manifest::load(&runtime.join("manifest.json"))
        .expect("load fixture manifest");
    (runtime, qemu, qemu_hash, code_hash, trusted_manifest)
}

/// 让 vars 槽真实存在；生产 `ensure_uefi_vars` 在 run_phase 内做同样的事。
fn ensure_uefi_vars(fixture: &Fixture) {
    let recovery = fixture.machine_dir.join("recovery");
    let source = recovery.join("firmware").join("edk2-vars.fd");
    let dest = recovery.join("uefi-vars.fd");
    if !dest.exists() {
        std::fs::copy(source, dest).expect("copy vars");
    }
}
