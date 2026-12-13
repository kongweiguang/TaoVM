// @author kongweiguang
//!
//! 生产默认入口的真实进程/失败路径。真实 `stela-dev`/`stambha-engine` 不可用，
//! 合成占位文件会被操作系统拒绝启动；这里验证默认入口会安全失败、写回状态并
//! 清理，而不是把未执行的能力标成可用。

use super::common::{
    FakeMedia, Fixture, MutatingManifestPlanner, MutatingQemuPlanner, MutatingQemuSharePlanner,
    assert_code, missing,
};
use crate::driver::RealMachineDriver;
use crate::media::produce_media_with_default;
use crate::plan::BootPlanner;
use crate::prepare::PreparedInstall;
use crate::supervise::{
    SupervisorSettings, drive_with_defaults, run_phase, run_phase_with_defaults,
};
use std::time::Duration;
use taovm_images::NoopProgress;
use taovm_restore::ErrorCode;
use taovm_restore::command::LaunchPhase;
use taovm_restore::state::Stage;

fn settings() -> SupervisorSettings {
    SupervisorSettings {
        poll_interval: Duration::from_millis(1),
        qmp_status_every: 0,
    }
}

/// `produce_media_with_default` 必须使用受信副本内的 stela-dev；合成占位文件
/// 不是有效 PE，spawn 必须失败且不保留 install/。
#[test]
fn default_media_executor_fails_on_synthetic_binary_without_overwrite() {
    let fixture = Fixture::new("default-media");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    let install_dir = prepared.layout().install_dir().to_path_buf();
    let error = produce_media_with_default(&mut prepared, &fixture.cancel, &mut NoopProgress)
        .expect_err("synthetic stela-dev must not run");
    assert_code(&error, ErrorCode::ProcessFailed);
    assert!(missing(&install_dir), "failed spawn must not leave media");
    assert_eq!(prepared.record().stage, Stage::Prepared);
    fixture.cleanup();
}

/// `RealBootPlanner` 必须把程序钉到受信副本的 stambha-engine；伪造 program 或
/// 工作目录会在 spawn 之前被拒绝（不运行外部程序）。
#[test]
fn real_boot_planner_rejects_forged_program_and_cwd() {
    let fixture = Fixture::new("planner-pin");
    let (prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    let expected = taovm_restore::command::BootPlanExpectation::for_machine(
        prepared.layout(),
        &taovm_restore::command::RuntimeCommandPaths::new(&fixture.runtime_dir),
    );
    let mut planner =
        crate::plan::RealBootPlanner::new(fixture.runtime_dir.clone()).expect("planner");
    let engine = fixture.runtime_dir.join("bin/stambha-engine.exe");
    let forged = taovm_restore::command::ProcessCommand {
        program: fixture.ipsw_path.clone(),
        args: vec!["boot-plan".to_owned()],
        cwd: prepared.layout().recovery_dir().to_path_buf(),
        path_prepend: Vec::new(),
        env: std::collections::BTreeMap::new(),
        stdout_path: None,
        stderr_path: Some(
            prepared
                .layout()
                .recovery_dir()
                .join("boot-plan.stderr.log"),
        ),
        timeout_ms: 1000,
    };
    let error = planner
        .plan(&forged, &expected, &fixture.cancel)
        .expect_err("forged program");
    assert_code(&error, ErrorCode::PathEscape);

    let forged_cwd = taovm_restore::command::ProcessCommand {
        program: engine,
        cwd: fixture.root.clone(),
        ..forged
    };
    let error = planner
        .plan(&forged_cwd, &expected, &fixture.cancel)
        .expect_err("forged cwd");
    assert_code(&error, ErrorCode::PathEscape);
    fixture.cleanup();
}

/// `ensure_uefi_vars` 首次初始化前必须按 approved edk2-vars 哈希校验模板；
/// 模板在 prepare 后被替换时拒绝，且不创建 uefi-vars.fd。
#[test]
fn replaced_vars_template_is_rejected_before_initialization() {
    let fixture = Fixture::new("vars-template");
    let (prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    let template = prepared.layout().firmware_vars();
    std::fs::write(&template, b"replaced-template").expect("replace template");
    let error = crate::supervise::ensure_uefi_vars(&prepared).expect_err("template mismatch");
    assert_code(&error, ErrorCode::RuntimeHashMismatch);
    assert!(missing(
        &prepared.layout().recovery_dir().join("uefi-vars.fd")
    ));
    fixture.cleanup();
}

/// boot-plan 若已经按模板创建了 uefi-vars.fd，可以在内容仍等于 approved 模板时
/// 收养并建立硬链接身份。
#[test]
fn boot_plan_created_template_copy_is_adopted() {
    let fixture = Fixture::new("vars-adopt");
    let (prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    let template = prepared.layout().firmware_vars();
    let vars = prepared.layout().recovery_dir().join("uefi-vars.fd");
    std::fs::copy(template, &vars).expect("simulate boot-plan copy");
    crate::supervise::ensure_uefi_vars(&prepared).expect("adopt template copy");
    assert!(vars.with_file_name("uefi-vars.fd.taovm-id").is_file());
    fixture.cleanup();
}

/// 首次初始化后 QEMU 合法修改 uefi-vars 内容时，硬链接身份仍指向同一文件，
/// 后续不能按模板内容误拒；删除身份后修改内容则拒绝。
#[test]
fn writable_vars_identity_survives_legitimate_content_change() {
    let fixture = Fixture::new("vars-writable");
    let (prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    crate::supervise::ensure_uefi_vars(&prepared).expect("create vars");
    let vars = prepared.layout().recovery_dir().join("uefi-vars.fd");
    let identity = vars.with_file_name("uefi-vars.fd.taovm-id");
    std::fs::write(&vars, b"nvram-after-guest-writes").expect("simulate guest writes");
    crate::supervise::ensure_uefi_vars(&prepared).expect("writable vars must be accepted");
    assert_eq!(
        std::fs::read(&vars).expect("vars content"),
        b"nvram-after-guest-writes"
    );

    std::fs::remove_file(&identity).expect("remove identity");
    let error =
        crate::supervise::ensure_uefi_vars(&prepared).expect_err("modified vars without identity");
    assert_code(&error, ErrorCode::RuntimeHashMismatch);
    fixture.cleanup();
}

/// 在 boot-plan 运行期间向 `qemu/share` 新增文件：spawn 前完整执行闸门必须拒绝，
/// 且不创建子进程。
#[test]
fn qemu_share_added_after_gate_is_rejected_before_spawn() {
    let fixture = Fixture::new("qemu-share-toctou");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    crate::media::produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let trusted = prepared.trusted_runtime().clone();
    let layout = prepared.layout().clone();
    let mut driver = RealMachineDriver::for_layout(
        &layout,
        fixture.runtime_dir.clone(),
        trusted.engine_sha256,
        trusted.firmware.edk2_code,
        trusted.manifest,
    )
    .expect("driver");
    let mut planner = MutatingQemuSharePlanner {
        share: fixture.runtime_dir.join("qemu").join("share"),
    };
    let error = run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
    )
    .expect_err("qemu/share injection");
    assert_code(&error, ErrorCode::RuntimeHashMismatch);
    assert!(
        !driver.has_child(),
        "full gate rejection must not spawn QEMU"
    );
    assert_eq!(prepared.record().stage, Stage::MediaReady);
    fixture.cleanup();
}

/// boot-plan 期间修改非 QEMU 清单文件并同步重写 manifest.json：现场清单自洽也
/// 必须被最初受信 manifest 哈希/快照拒绝，且不创建子进程。
#[test]
fn synced_manifest_change_is_rejected_before_spawn() {
    let fixture = Fixture::new("manifest-toctou");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    crate::media::produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let trusted = prepared.trusted_runtime().clone();
    let layout = prepared.layout().clone();
    let mut driver = RealMachineDriver::for_layout(
        &layout,
        fixture.runtime_dir.clone(),
        trusted.engine_sha256,
        trusted.firmware.edk2_code,
        trusted.manifest,
    )
    .expect("driver");
    let mut planner = MutatingManifestPlanner {
        runtime_root: fixture.runtime_dir.clone(),
        relative: "qemu/bin/qemu-img.exe".to_owned(),
    };
    let error = run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
    )
    .expect_err("synced manifest change");
    assert_code(&error, ErrorCode::RuntimeHashMismatch);
    assert!(
        !driver.has_child(),
        "manifest re-adoption must not spawn QEMU"
    );
    assert_eq!(prepared.record().stage, Stage::MediaReady);
    fixture.cleanup();
}

/// `RealMachineDriver` 必须在 spawn 前重算 QEMU 哈希：boot-plan 运行期间替换
/// runtime QEMU 时拒绝启动，且不留下 Child。
#[test]
fn qemu_replaced_after_gate_is_rejected_before_spawn() {
    let fixture = Fixture::new("qemu-toctou");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    crate::media::produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let trusted_hash = prepared.trusted_runtime().engine_sha256.clone();
    let firmware_hash = prepared.trusted_runtime().firmware.edk2_code.clone();
    let qemu = fixture
        .runtime_dir
        .join("qemu")
        .join("bin")
        .join("qemu-system-x86_64.exe");
    let layout = prepared.layout().clone();
    let trusted_manifest = prepared.trusted_runtime().manifest.clone();
    let mut driver = RealMachineDriver::for_layout(
        &layout,
        fixture.runtime_dir.clone(),
        trusted_hash,
        firmware_hash,
        trusted_manifest,
    )
    .expect("driver");
    let mut planner = MutatingQemuPlanner { qemu };
    let error = run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut planner,
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
    )
    .expect_err("QEMU changed");
    assert_code(&error, ErrorCode::RuntimeHashMismatch);
    assert!(!driver.has_child(), "TOCTOU rejection must not spawn QEMU");
    assert_eq!(prepared.record().stage, Stage::MediaReady);
    fixture.cleanup();
}

/// `run_phase_with_defaults` 在 boot-plan 引擎无法启动时必须把 Launching 写回
/// MediaReady，而不是停在假运行态。
#[test]
fn default_phase_runner_fails_boot_plan_and_aborts_launch() {
    let fixture = Fixture::new("default-phase");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    crate::media::produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let error = run_phase_with_defaults(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
    )
    .expect_err("synthetic engine must not run");
    assert_code(&error, ErrorCode::ProcessFailed);
    assert_eq!(prepared.record().stage, Stage::MediaReady);
    assert!(
        prepared
            .record()
            .restore
            .as_ref()
            .is_none_or(|restore| !restore.process.is_active())
    );
    fixture.cleanup();
}

/// `drive_with_defaults` 同样必须在默认 boot-plan 失败时安全返回，不产生 Ready。
#[test]
fn default_drive_fails_boot_plan_without_claiming_success() {
    let fixture = Fixture::new("default-drive");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    crate::media::produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let error = drive_with_defaults(
        &mut prepared,
        None,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
    )
    .expect_err("synthetic engine must not run");
    assert_code(&error, ErrorCode::ProcessFailed);
    assert_ne!(prepared.record().stage, Stage::Ready);
    fixture.cleanup();
}
