// @author kongweiguang
//!
//! 只用合成介质验证旧机器修复和启动前信任边界，不启动真实进程。

use super::common::{DEV_COMPLETE, FRAME_READY, FakeBootPlanner, FakeDriver, FakeMedia, Fixture};
use crate::authorization::RetryAuthorization;
use crate::cancel::InstallCancelToken;
use crate::media::produce_media;
use crate::plan::BootPlanner;
use crate::prepare::PreparedInstall;
use crate::supervise::SupervisorSettings;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use taovm_images::NoopProgress;
use taovm_restore::command::{BootPlan, BootPlanExpectation, LaunchPhase, ProcessCommand};
use taovm_restore::state::{ExitDecision, Stage};
use taovm_restore::time::Timestamp;

/// 恢复完成后保留同一个状态和磁盘，模拟真实故障发生的交接点。
fn restored_fixture(name: &str) -> (Fixture, PreparedInstall, PathBuf) {
    let fixture = Fixture::new(name);
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    let media = produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let target = media.boot_volume.join("EFI/BOOT/BOOTX64.EFI");
    let outcome = crate::run_phase(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut FakeBootPlanner::new(),
        &mut FakeDriver::new(vec![DEV_COMPLETE]).lines_at_exit(),
        &fixture.cancel,
        &mut |_| {},
        &SupervisorSettings {
            poll_interval: Duration::from_millis(1),
            qmp_status_every: 0,
        },
    )
    .expect("restore");
    assert_eq!(outcome.decision, ExitDecision::LaunchFirstBoot);
    assert_eq!(prepared.record().stage, Stage::FirstBoot);
    (fixture, prepared, target)
}

/// 旧状态首次启动失败后，必须再次显式授权并保留原磁盘与介质回执。
#[test]
fn recovered_retry_repairs_missing_efi_without_rebuilding_media() {
    let (fixture, mut prepared, target) = restored_fixture("efi-old-retry");
    let media = prepared.media_receipt().unwrap().clone();
    let disk_before = std::fs::read(&media.system_path).unwrap();
    let cfg = media.boot_volume_path.join("EFI/stela/stela.cfg");
    let cfg_before = std::fs::read(&cfg).unwrap();
    let settings = SupervisorSettings {
        poll_interval: Duration::from_millis(1),
        qmp_status_every: 0,
    };
    let error = crate::run_phase(
        &mut prepared,
        LaunchPhase::FirstBoot,
        None,
        &mut FailPlanner,
        &mut FakeDriver::new(vec![]),
        &fixture.cancel,
        &mut |_| {},
        &settings,
    )
    .expect_err("simulated first boot-plan failure");
    assert_eq!(error.code(), taovm_restore::ErrorCode::ProcessFailed);
    std::fs::remove_file(&target).unwrap();
    drop(prepared);
    let request = fixture.request();
    let (mut prepared, _) = PreparedInstall::open(
        &fixture.machine_dir,
        request.authorization,
        request.options,
        Some(request.host),
        request.catalog_trust,
    )
    .expect("reopen old state");
    let rejected = crate::run_phase(
        &mut prepared,
        LaunchPhase::FirstBoot,
        None,
        &mut FakeBootPlanner::new(),
        &mut FakeDriver::new(vec![]),
        &fixture.cancel,
        &mut |_| {},
        &settings,
    );
    assert!(rejected.is_err());
    assert!(!target.exists(), "unauthorized retry must not repair media");
    let grant = RetryAuthorization::explicit(
        fixture.machine_id,
        LaunchPhase::FirstBoot,
        2,
        Timestamp::now(),
    )
    .unwrap();
    let outcome = crate::run_phase(
        &mut prepared,
        LaunchPhase::FirstBoot,
        Some(&grant),
        &mut RequireEfi(target.clone()),
        &mut FakeDriver::new(vec![FRAME_READY]).lines_at_exit(),
        &fixture.cancel,
        &mut |_| {},
        &settings,
    )
    .expect("authorized retry");
    assert_eq!(outcome.decision, ExitDecision::LaunchSetupAssistant);
    assert_eq!(
        std::fs::read(&target).unwrap(),
        std::fs::read(fixture.runtime_dir.join("firmware/stambha.efi")).unwrap()
    );
    assert_eq!(std::fs::read(&media.system_path).unwrap(), disk_before);
    assert_eq!(std::fs::read(cfg).unwrap(), cfg_before);
    assert_eq!(prepared.media_receipt().unwrap(), &media);
    drop(prepared);
    fixture.cleanup();
}

/// 已存在的未知固件不能被覆盖，也不能进入启动器。
#[test]
fn unknown_existing_efi_is_preserved_and_blocks_launch() {
    let (fixture, mut prepared, target) = restored_fixture("efi-unknown");
    std::fs::write(&target, b"unknown existing firmware").unwrap();
    let spawns = Arc::new(AtomicUsize::new(0));
    let error = crate::run_phase(
        &mut prepared,
        LaunchPhase::FirstBoot,
        None,
        &mut FakeBootPlanner::new(),
        &mut FakeDriver::new(vec![]).with_spawn_counter(spawns.clone()),
        &fixture.cancel,
        &mut |_| {},
        &SupervisorSettings {
            poll_interval: Duration::from_millis(1),
            qmp_status_every: 0,
        },
    )
    .expect_err("unknown EFI must block");
    assert_eq!(error.code(), taovm_restore::ErrorCode::RuntimeHashMismatch);
    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"unknown existing firmware"
    );
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    assert_eq!(prepared.record().stage, Stage::FirstBoot);
    drop(prepared);
    fixture.cleanup();
}

/// 旧回执的配置或系统盘身份受损时，即使 EFI 缺失也不能修复或重建身份。
#[test]
fn broken_media_identity_blocks_repair() {
    for case in ["configuration", "disk"] {
        let (fixture, prepared, target) = restored_fixture(case);
        let media = prepared.media_receipt().unwrap();
        std::fs::remove_file(&target).unwrap();
        if case == "configuration" {
            std::fs::write(
                media.boot_volume_path.join("EFI/stela/stela.cfg"),
                b"changed config",
            )
            .unwrap();
        } else {
            let disk = media.system_path.clone();
            std::fs::remove_file(&disk).unwrap();
            std::fs::write(
                &disk,
                vec![
                    0;
                    media
                        .files
                        .iter()
                        .find(|f| f.role == taovm_restore::state::MediaFileRole::SystemDisk)
                        .unwrap()
                        .bytes as usize
                ],
            )
            .unwrap();
        }
        assert!(
            crate::boot_efi::ensure_boot_efi(
                prepared.layout(),
                prepared.record(),
                media,
                prepared.trusted_runtime(),
                &fixture.cancel
            )
            .is_err()
        );
        assert!(!target.exists());
        drop(prepared);
        fixture.cleanup();
    }
}

/// 引导计划生成期间固件被篡改时，最后门禁必须在驱动 spawn 前发现。
#[test]
fn changed_efi_after_boot_plan_blocks_spawn() {
    let (fixture, mut prepared, target) = restored_fixture("efi-plan-race");
    let spawns = Arc::new(AtomicUsize::new(0));
    let error = crate::run_phase(
        &mut prepared,
        LaunchPhase::FirstBoot,
        None,
        &mut TamperPlanner(target.clone()),
        &mut FakeDriver::new(vec![]).with_spawn_counter(spawns.clone()),
        &fixture.cancel,
        &mut |_| {},
        &SupervisorSettings {
            poll_interval: Duration::from_millis(1),
            qmp_status_every: 0,
        },
    )
    .expect_err("changed EFI must block spawn");
    assert_eq!(error.code(), taovm_restore::ErrorCode::RuntimeHashMismatch);
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    assert_eq!(std::fs::read(target).unwrap(), b"changed during planning");
    drop(prepared);
    fixture.cleanup();
}

/// 上游先读取 choices.cfg，未知菜单不能绕过已登记的配置摘要。
#[test]
fn unverified_choices_are_preserved_and_block_repair() {
    let (fixture, prepared, target) = restored_fixture("efi-choices");
    std::fs::remove_file(&target).unwrap();
    let choices = prepared
        .media_receipt()
        .unwrap()
        .boot_volume_path
        .join("EFI/stela/Choices.cfg");
    std::fs::write(&choices, b"unknown boot choices").unwrap();
    let error = crate::boot_efi::ensure_boot_efi(
        prepared.layout(),
        prepared.record(),
        prepared.media_receipt().unwrap(),
        prepared.trusted_runtime(),
        &fixture.cancel,
    )
    .expect_err("unverified choices");
    assert_eq!(error.code(), taovm_restore::ErrorCode::PathConflict);
    assert_eq!(std::fs::read(choices).unwrap(), b"unknown boot choices");
    assert!(!target.exists());
    drop(prepared);
    fixture.cleanup();
}

/// 运行时固件或目标目录发生冲突时都必须保留现场，不生成启动文件。
#[test]
fn changed_source_and_conflicting_target_are_rejected() {
    for case in ["source", "target"] {
        let (fixture, prepared, target) = restored_fixture(case);
        std::fs::remove_file(&target).unwrap();
        if case == "source" {
            std::fs::write(
                fixture.runtime_dir.join("firmware/stambha.efi"),
                b"changed source",
            )
            .unwrap();
        } else {
            std::fs::create_dir(&target).unwrap();
            std::fs::write(target.join("unknown"), b"preserve").unwrap();
        }
        assert!(
            crate::boot_efi::ensure_boot_efi(
                prepared.layout(),
                prepared.record(),
                prepared.media_receipt().unwrap(),
                prepared.trusted_runtime(),
                &fixture.cancel
            )
            .is_err()
        );
        if case == "target" {
            assert_eq!(std::fs::read(target.join("unknown")).unwrap(), b"preserve");
        } else {
            assert!(!target.exists());
        }
        drop(prepared);
        fixture.cleanup();
    }
}

struct FailPlanner;

/// 恢复后启动必须把固定托管参数写到副本，原配置和回执保持逐字节不变。
#[test]
fn first_boot_stages_hosted_gpu_and_network_without_changing_source() {
    let (fixture, mut prepared, _) = restored_fixture("hosted-gpu-stage");
    let media = prepared.media_receipt().unwrap().clone();
    let original = std::fs::read(media.boot_volume_path.join("EFI/stela/stela.cfg")).unwrap();
    let result = crate::run_phase(
        &mut prepared,
        LaunchPhase::FirstBoot,
        None,
        &mut HostedPlanner(media.boot_volume_path.clone()),
        &mut FakeDriver::new(vec![FRAME_READY]).lines_at_exit(),
        &fixture.cancel,
        &mut |_| {},
        &SupervisorSettings {
            poll_interval: Duration::from_millis(1),
            qmp_status_every: 0,
        },
    )
    .expect("hosted first boot");
    assert_eq!(result.decision, ExitDecision::LaunchSetupAssistant);
    assert_eq!(
        std::fs::read(media.boot_volume_path.join("EFI/stela/stela.cfg")).unwrap(),
        original
    );
    assert_eq!(prepared.media_receipt().unwrap(), &media);
    drop(prepared);
    fixture.cleanup();
}

struct HostedPlanner(PathBuf);
impl BootPlanner for HostedPlanner {
    /// 在计划入口检查目标来自独立启动卷，不能通过改动源配置凑出正确参数。
    fn plan(
        &mut self,
        command: &ProcessCommand,
        expected: &BootPlanExpectation,
        cancel: &InstallCancelToken,
    ) -> crate::Result<BootPlan> {
        let target = command
            .args
            .windows(2)
            .find(|pair| pair[0] == "--boot-volume")
            .expect("boot volume");
        let staged = PathBuf::from(&target[1]);
        assert_ne!(staged, self.0);
        let cfg = std::fs::read_to_string(staged.join("EFI/stela/stela.cfg")).unwrap();
        for flag in [
            "--guest-network",
            "--hosted-reims-base 0x300000000",
            "--hosted-reims-irq auto",
            "--hosted-reims-irq-mode poll",
        ] {
            assert!(cfg.contains(flag), "missing hosted setting {flag}");
        }
        FakeBootPlanner::new().plan(command, expected, cancel)
    }
}

/// 计划器和最终 QEMU 必须使用同一个副本，并且显式携带显卡与网卡。
#[test]
fn staged_plan_keeps_reviewed_gpu_and_network_devices() {
    use taovm_restore::command::{
        BootPlanExpectation, RuntimeCommandPaths, build_boot_plan_command,
    };
    let (fixture, prepared, _) = restored_fixture("hosted-final-plan");
    let original = prepared.record();
    let stage = crate::boot_stage::BootStage::create(
        prepared.layout(),
        original,
        prepared.trusted_runtime(),
        &fixture.cancel,
    )
    .unwrap();
    let runtime = RuntimeCommandPaths::new(&prepared.trusted_runtime().root);
    let command = build_boot_plan_command(
        prepared.layout(),
        &runtime,
        original.resources.cpus,
        original.resources.memory_mib,
        LaunchPhase::FirstBoot,
        &original.media.as_ref().unwrap().paths(),
    )
    .unwrap();
    let command = stage.command(&command).unwrap();
    let expected = BootPlanExpectation::for_machine(prepared.layout(), &runtime);
    let raw = FakeBootPlanner::new()
        .plan(&command, &expected, &fixture.cancel)
        .unwrap();
    let view = stage.plan_record(original).unwrap();
    let final_plan = crate::plan::finalize_boot_plan(
        prepared.layout(),
        &view,
        LaunchPhase::FirstBoot,
        raw,
        &prepared.trusted_runtime().root,
        true,
        None,
    )
    .unwrap();
    let staged = &view.media.as_ref().unwrap().boot_volume_path;
    assert_ne!(staged, &original.media.as_ref().unwrap().boot_volume_path);
    assert!(
        final_plan
            .args()
            .iter()
            .any(|arg| arg.contains(&format!("file=fat:{}", staged.display())))
    );
    assert!(
        final_plan
            .args()
            .iter()
            .any(|arg| arg == "reims-graphics-pci,id=gfx,x-hosted-arm64=on")
    );
    assert!(
        final_plan
            .args()
            .iter()
            .any(|arg| arg == "virtio-net-pci,netdev=stela-net,romfile=")
    );
    assert!(
        final_plan
            .args()
            .iter()
            .any(|arg| arg == "user,id=stela-net")
    );
    let path = staged.clone();
    drop(stage);
    assert!(
        !path.exists(),
        "owned stage should be removed after safe completion"
    );
    drop(prepared);
    fixture.cleanup();
}

/// 修改暂存配置会被最后门禁发现，原配置不变且未知修改保留供检查。
#[test]
fn tampered_stage_blocks_spawn_and_preserves_original() {
    let (fixture, mut prepared, _) = restored_fixture("hosted-stage-tamper");
    let config = prepared
        .media_receipt()
        .unwrap()
        .boot_volume_path
        .join("EFI/stela/stela.cfg");
    let before = std::fs::read(&config).unwrap();
    let spawns = Arc::new(AtomicUsize::new(0));
    let changed = Arc::new(std::sync::Mutex::new(None));
    let error = crate::run_phase(
        &mut prepared,
        LaunchPhase::FirstBoot,
        None,
        &mut TamperStage(changed.clone()),
        &mut FakeDriver::new(vec![]).with_spawn_counter(spawns.clone()),
        &fixture.cancel,
        &mut |_| {},
        &SupervisorSettings {
            poll_interval: Duration::from_millis(1),
            qmp_status_every: 0,
        },
    )
    .expect_err("modified stage must be rejected");
    assert_eq!(error.code(), taovm_restore::ErrorCode::MediaReceiptMismatch);
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    assert_eq!(std::fs::read(&config).unwrap(), before);
    let staged_cfg = changed.lock().unwrap().clone().unwrap();
    assert_eq!(std::fs::read(staged_cfg).unwrap(), b"unexpected edit");
    drop(prepared);
    fixture.cleanup();
}

/// 同内容的新文件仍是替换对象，不能把重新计算的摘要当作暂存身份。
#[test]
fn staged_identical_replacement_is_rejected_and_preserved() {
    let (fixture, prepared, _) = restored_fixture("hosted-stage-replacement");
    let stage = crate::boot_stage::BootStage::create(
        prepared.layout(),
        prepared.record(),
        prepared.trusted_runtime(),
        &fixture.cancel,
    )
    .unwrap();
    let view = stage.plan_record(prepared.record()).unwrap();
    let path = view
        .media
        .unwrap()
        .boot_volume_path
        .join("EFI/stela/stela.cfg");
    let bytes = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    assert!(stage.verify(&fixture.cancel).is_err());
    drop(stage);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    drop(prepared);
    fixture.cleanup();
}

struct TamperStage(Arc<std::sync::Mutex<Option<PathBuf>>>);
impl BootPlanner for TamperStage {
    /// 模拟计划生成时暂存配置被更改，证明启动前校验可观察这次变化。
    fn plan(
        &mut self,
        command: &ProcessCommand,
        expected: &BootPlanExpectation,
        cancel: &InstallCancelToken,
    ) -> crate::Result<BootPlan> {
        let path = PathBuf::from(
            &command
                .args
                .windows(2)
                .find(|pair| pair[0] == "--boot-volume")
                .unwrap()[1],
        )
        .join("EFI/stela/stela.cfg");
        std::fs::write(&path, b"unexpected edit").unwrap();
        *self.0.lock().unwrap() = Some(path);
        FakeBootPlanner::new().plan(command, expected, cancel)
    }
}

impl BootPlanner for FailPlanner {
    /// 精确模拟生成计划失败，确保旧记录走可重试状态而不是伪造启动。
    fn plan(
        &mut self,
        _: &ProcessCommand,
        _: &BootPlanExpectation,
        _: &InstallCancelToken,
    ) -> crate::Result<BootPlan> {
        Err(taovm_restore::Error::new(
            taovm_restore::ErrorCode::ProcessFailed,
            "synthetic boot-plan failure",
        ))
    }
}

struct RequireEfi(PathBuf);
impl BootPlanner for RequireEfi {
    /// 替身在读取计划前要求文件存在，模拟 preview.3 的实际前置条件。
    fn plan(
        &mut self,
        command: &ProcessCommand,
        expected: &BootPlanExpectation,
        cancel: &InstallCancelToken,
    ) -> crate::Result<BootPlan> {
        assert!(self.0.is_file());
        FakeBootPlanner::new().plan(command, expected, cancel)
    }
}

struct TamperPlanner(PathBuf);
impl BootPlanner for TamperPlanner {
    /// 在计划返回前替换合成目标，检验最后一次校验是否真的参与启动路径。
    fn plan(
        &mut self,
        command: &ProcessCommand,
        expected: &BootPlanExpectation,
        cancel: &InstallCancelToken,
    ) -> crate::Result<BootPlan> {
        std::fs::write(&self.0, b"changed during planning").unwrap();
        FakeBootPlanner::new().plan(command, expected, cancel)
    }
}
