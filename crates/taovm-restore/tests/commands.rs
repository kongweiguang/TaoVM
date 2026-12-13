// @author kongweiguang
//!
//! 命令描述与回执校验测试。断言的是 argv 元素，不执行任何进程；P08 契约要求
//! `vm_dir=recovery`，serial/qemu/qmp/firmware vars 都位于 recovery 下。

mod common;

use common::*;
use std::fs;
use std::path::PathBuf;
use taovm_restore::command::{
    BootPlanExpectation, LaunchPhase, RuntimeCommandPaths, build_media_prepare_command,
    parse_boot_plan,
};
use taovm_restore::error::ErrorCode;
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::state::MediaReceipt;
use taovm_restore::time::Timestamp;

/// 取 flag 后紧跟的 argv 值。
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

/// 介质命令的完整 argv、cwd、日志、超时与 recovery 输出。
#[test]
fn media_command_is_exact_argv_without_shell() {
    let dir = TestDir::new();
    let (orchestrator, request, _report) = prepared(dir.path());
    let command = media_command(&orchestrator, &request).expect("media command");
    assert!(command.program.ends_with("stela-dev.exe"));
    assert_eq!(command.args[0], "hosted-install");
    assert_eq!(
        arg_value(&command, "--ipsw"),
        Some(request.ipsw_path.to_str().unwrap())
    );
    assert_eq!(
        arg_value(&command, "--output"),
        Some(orchestrator.layout().install_dir().to_str().unwrap())
    );
    assert!(
        command
            .args
            .iter()
            .any(|arg| arg == "--development-restore")
    );
    assert_eq!(command.cwd, orchestrator.layout().recovery_dir());
    assert_eq!(
        command.stdout_path.as_deref(),
        Some(orchestrator.layout().media_stdout_log().as_path())
    );
    assert_eq!(command.timeout_ms, 60 * 60 * 1000);
}

/// 数据根含空格时 IPSW 仍是单个 argv。
#[test]
fn paths_with_spaces_remain_single_arguments() {
    let dir = TestDir::new();
    let (request, _runtime, _ipsw) = base_request(dir.path());
    let root = dir.path().join("data with spaces");
    let machine_dir = synthetic_p04_machine(&root, &"a".repeat(64), 1, "26B131");
    let layout = RecoveryLayout::open(&machine_dir).expect("layout");
    let command = build_media_prepare_command(
        &layout,
        &RuntimeCommandPaths::new(&request.runtime_dir),
        &request.ipsw_path,
        true,
    )
    .expect("command");
    assert_eq!(
        arg_value(&command, "--ipsw"),
        Some(request.ipsw_path.to_str().unwrap())
    );
}

/// 恢复阶段只挂 installer.raw，首次启动只挂 installed-boot；boot-plan 的 vm_dir
/// 与 serial 必须位于 recovery，firmware vars 使用 recovery 副本。
#[test]
fn boot_plan_media_selection_differs_by_phase() {
    let dir = TestDir::new();
    let (orchestrator, request, _report) = prepared(dir.path());
    let restore =
        boot_plan_command(&orchestrator, &request, LaunchPhase::Restore).expect("restore plan");
    assert_eq!(restore.args[0], "boot-plan");
    assert!(restore.args.iter().any(|arg| arg == "--usb-image"));
    assert!(!restore.args.iter().any(|arg| arg == "--boot-volume"));
    assert_eq!(
        arg_value(&restore, "--vm-dir"),
        Some(orchestrator.layout().recovery_dir().to_str().unwrap())
    );
    assert_eq!(
        arg_value(&restore, "--firmware-vars"),
        Some(orchestrator.layout().firmware_vars().to_str().unwrap())
    );
    assert!(
        restore.stdout_path.is_none(),
        "boot-plan stdout must be captured"
    );
    assert!(restore.stderr_path.is_some());

    let first =
        boot_plan_command(&orchestrator, &request, LaunchPhase::FirstBoot).expect("first plan");
    assert!(first.args.iter().any(|arg| arg == "--boot-volume"));
    assert!(!first.args.iter().any(|arg| arg == "--usb-image"));
}

/// boot-plan JSON 接受匹配 P08 路径，拒绝另一台机器的 serial 日志。
#[test]
fn boot_plan_rejects_foreign_serial_path() {
    let dir = TestDir::new();
    let (orchestrator, request, _report) = prepared(dir.path());
    let qemu = request
        .runtime_dir
        .join("qemu")
        .join("bin")
        .join("qemu-system-x86_64.exe");
    let work_dir = orchestrator.layout().recovery_dir().to_path_buf();
    let serial = orchestrator.layout().serial_log();
    let plan = serde_json::json!({
        "runtime_api": "0.1.0",
        "exe_path": qemu.to_str().unwrap(),
        "args": ["-display", "none"],
        "work_dir": work_dir.to_str().unwrap(),
        "serial_log": serial.to_str().unwrap()
    });
    let expected = BootPlanExpectation {
        runtime_api: "0.1.0".to_string(),
        qemu_exe: qemu.clone(),
        work_dir: work_dir.clone(),
        serial_log: serial.clone(),
    };
    let parsed = parse_boot_plan(
        &serde_json::to_vec(&plan).expect("serialize plan"),
        &expected,
    )
    .expect("valid plan");
    assert_eq!(parsed.args[0], "-display");

    let foreign = dir.path().join("foreign.serial.log");
    fs::write(&foreign, b"").expect("write foreign");
    let bad_plan = serde_json::json!({
        "runtime_api": "0.1.0",
        "exe_path": qemu.to_str().unwrap(),
        "args": ["-display", "none"],
        "work_dir": work_dir.to_str().unwrap(),
        "serial_log": foreign.to_str().unwrap()
    });
    let error = parse_boot_plan(
        &serde_json::to_vec(&bad_plan).expect("serialize plan"),
        &expected,
    )
    .expect_err("foreign serial");
    assert_eq!(error.code(), ErrorCode::InvalidInput);
}

/// 回执严格匹配 build/模式/固定产物名；篡改后拒绝。
#[test]
fn media_receipt_validation_is_strict() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let install = orchestrator.layout().install_dir();
    let receipt = MediaReceipt::load_and_validate(&install, "26B131", true, Timestamp::now())
        .expect("valid receipt");
    assert_eq!(receipt.build, "26B131");
    assert_eq!(receipt.files.len(), 3);
    let receipt_path = install.join("install.json");
    let mut raw: serde_json::Value =
        serde_json::from_slice(&fs::read(&receipt_path).expect("read receipt"))
            .expect("parse receipt");
    raw["development_restore"] = serde_json::json!(false);
    fs::write(
        &receipt_path,
        serde_json::to_vec_pretty(&raw).expect("serialize receipt"),
    )
    .expect("write tampered receipt");
    let error = MediaReceipt::load_and_validate(&install, "26B131", true, Timestamp::now())
        .expect_err("mode mismatch");
    assert_eq!(error.code(), ErrorCode::MediaReceiptMismatch);
}

/// 回执路径规范化，状态中不出现两种写法。
#[test]
fn receipt_paths_are_canonicalized() {
    let dir = TestDir::new();
    let (mut orchestrator, _request, _report) = prepared(dir.path());
    install_synthetic_media(&mut orchestrator);
    let receipt = orchestrator.record().media.as_ref().expect("media");
    assert!(receipt.install_dir.is_absolute());
    assert!(receipt.installer_path.is_absolute());
    assert!(receipt.system_path.is_absolute());
    assert!(receipt.boot_volume_path.is_absolute());
}

/// boot-plan 的 runtime/qemu/firmware 来自受控运行时根。
#[test]
fn boot_plan_paths_come_from_runtime_root() {
    let dir = TestDir::new();
    let (orchestrator, request, _report) = prepared(dir.path());
    let command =
        boot_plan_command(&orchestrator, &request, LaunchPhase::Restore).expect("command");
    let qemu = PathBuf::from(arg_value(&command, "--qemu").expect("qemu"));
    assert!(qemu.starts_with(&request.runtime_dir));
    let code = PathBuf::from(arg_value(&command, "--firmware-code").expect("code"));
    assert!(code.starts_with(&request.runtime_dir));
    let vars = PathBuf::from(arg_value(&command, "--firmware-vars").expect("vars"));
    assert_eq!(vars, orchestrator.layout().firmware_vars());
}
