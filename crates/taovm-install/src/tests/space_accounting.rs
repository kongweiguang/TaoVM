// @author kongweiguang
//! P09 预算、身份与可取消介质核对的隔离回归；不启动真实进程或读取用户介质。

use super::common::{
    DESKTOP_READY, DEV_COMPLETE, FRAME_READY, FakeBootPlanner, FakeDriver, FakeMedia, Fixture,
    assert_code, missing,
};
use crate::driver::MachineDriver;
use crate::media::produce_media;
use crate::prepare::PreparedInstall;
use crate::supervise::{
    SupervisorSettings, drive_until_settled_console_and_media_progress,
    run_phase_with_console_and_media_progress,
};
use fs2::FileExt;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use taovm_images::{FnProgress, NoopProgress, Progress, ProgressPhase};
use taovm_restore::{ErrorCode, command::LaunchPhase, space::SpacePolicy, state::Stage};

const MIB: u64 = 1024 * 1024;

/// 使用缩小阈值观察边界，不能把覆盖值当作文件系统实测。
fn policy(free: u64) -> SpacePolicy {
    SpacePolicy {
        min_free_bytes: 2 * MIB,
        recommended_free_bytes: 4 * MIB,
        safety_margin_bytes: MIB,
        free_override: Some(free),
        total_override: Some(32 * MIB),
    }
}

/// 合成介质仍经过真实回执与摘要校验，避免测试绕过身份门禁。
fn make_media(fixture: &Fixture) -> PreparedInstall {
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    prepared
}

/// 合成驱动缩短轮询，阶段判据仍由真实状态机执行。
fn settings() -> SupervisorSettings {
    SupervisorSettings {
        poll_interval: Duration::from_millis(1),
        qmp_status_every: 0,
    }
}

/// 制作前必须满足全部硬线，失败不得创建安装目录。
#[test]
fn pre_media_requires_full_budget() {
    let fixture = Fixture::new("space3-pre-media");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    prepared.replace_space_policy(policy(2 * MIB - 1));
    let error = produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect_err("pre-media gate");
    assert_code(&error, ErrorCode::DiskSpaceInsufficient);
    assert!(missing(&prepared.layout().install_dir()));
    drop(prepared);
    fixture.cleanup();
}

/// 已登记角色的实占只计一次；同目录额外文件不能抵扣，三阶段不重复哈希安装盘。
#[test]
fn verified_allocation_drives_all_phases_without_rehashing_installer() {
    let fixture = Fixture::new("space3-phases");
    let mut prepared = make_media(&fixture);
    let install = prepared.layout().install_dir();
    let installer = install.join("installer.raw");
    let system = install.join("system.raw");
    let credit = std::fs::File::open(&installer)
        .unwrap()
        .allocated_size()
        .unwrap()
        .min(256)
        + std::fs::File::open(&system)
            .unwrap()
            .allocated_size()
            .unwrap();
    assert!(credit > 0 && credit < MIB);
    let original = std::fs::read(&installer).unwrap();
    let extra = install.join("unregistered.data");
    std::fs::write(&extra, vec![0x5a; MIB as usize]).unwrap();
    #[cfg(windows)]
    let held = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&extra)
            .unwrap()
    };

    prepared.replace_space_policy(policy(2 * MIB - credit - 1));
    let spawns = Arc::new(AtomicUsize::new(0));
    let mut driver = FakeDriver::new(vec![DEV_COMPLETE]).with_spawn_counter(spawns.clone());
    let error = run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect_err("extra file is not credit");
    assert_code(&error, ErrorCode::DiskSpaceInsufficient);
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    assert_eq!(prepared.record().stage, Stage::MediaReady);
    assert_eq!(std::fs::read(&installer).unwrap(), original);

    prepared.replace_space_policy(policy(2 * MIB - credit));
    let mut starts = Vec::new();
    let mut media_progress = FnProgress(|event: Progress| {
        if event.phase == ProgressPhase::Hashing && event.processed == 0 {
            starts.push(event.total);
        }
    });
    let mut factory = |phase: LaunchPhase| -> crate::Result<Box<dyn MachineDriver>> {
        let lines = match phase {
            LaunchPhase::Restore => vec![DEV_COMPLETE],
            LaunchPhase::FirstBoot => vec![FRAME_READY],
            LaunchPhase::SetupAssistant => vec![FRAME_READY, DESKTOP_READY],
        };
        Ok(Box::new(FakeDriver::new(lines).lines_at_exit()))
    };
    let result = drive_until_settled_console_and_media_progress(
        &mut prepared,
        None,
        &mut FakeBootPlanner::new(),
        &mut factory,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut media_progress,
    )
    .expect("three phases");
    assert_eq!(result.stage, Stage::Ready);
    assert_eq!(
        starts.iter().filter(|value| **value == Some(256)).count(),
        1,
        "installer must be hashed once by the existing restore check"
    );
    let receipt = prepared.media_receipt().unwrap();
    let link = receipt
        .installer_disk_link
        .as_ref()
        .expect("bound identity");
    assert!(same_file::is_same_file(link, &installer).unwrap());
    assert_eq!(std::fs::read(&installer).unwrap(), original);
    #[cfg(windows)]
    drop(held);
    drop(prepared);
    fixture.cleanup();
}

/// 摘要回调中取消必须在许可与进程创建之前返回，原介质可供下一次续作。
#[test]
fn cancellation_during_media_hash_preserves_retry() {
    let fixture = Fixture::new("space3-cancel");
    let mut prepared = make_media(&fixture);
    let install = prepared.layout().install_dir();
    let before = std::fs::read(install.join("installer.raw")).unwrap();
    let token = crate::InstallCancelToken::new();
    let callback_token = token.clone();
    let mut seen = 0;
    let mut progress = FnProgress(|event: Progress| {
        if event.phase == ProgressPhase::Hashing {
            seen += 1;
            callback_token.cancel();
        }
    });
    let spawns = Arc::new(AtomicUsize::new(0));
    let mut driver = FakeDriver::new(vec![DEV_COMPLETE]).with_spawn_counter(spawns.clone());
    let error = run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &token,
        &mut |_| {},
        &settings(),
        None,
        &mut progress,
    )
    .expect_err("cancel hash");
    assert_code(&error, ErrorCode::Cancelled);
    assert!(seen > 0);
    assert_eq!(prepared.record().stage, Stage::MediaReady);
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    assert_eq!(
        std::fs::read(install.join("installer.raw")).unwrap(),
        before
    );
    let mut driver = FakeDriver::new(vec![DEV_COMPLETE]).lines_at_exit();
    run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &crate::InstallCancelToken::new(),
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect("resume existing media");
    assert_eq!(
        std::fs::read(install.join("installer.raw")).unwrap(),
        before
    );
    drop(prepared);
    fixture.cleanup();
}

/// 后续阶段不能把同名替换文件当成之前通过摘要绑定的安装盘。
#[test]
fn replaced_installer_identity_blocks_later_phase() {
    let fixture = Fixture::new("space3-replaced");
    let mut prepared = make_media(&fixture);
    let mut driver = FakeDriver::new(vec![DEV_COMPLETE]).lines_at_exit();
    run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect("restore");
    let link = prepared
        .media_receipt()
        .unwrap()
        .installer_disk_link
        .clone()
        .unwrap();
    std::fs::remove_file(&link).unwrap();
    std::fs::write(&link, vec![7u8; 256]).unwrap();
    let spawns = Arc::new(AtomicUsize::new(0));
    let mut driver = FakeDriver::new(vec![FRAME_READY]).with_spawn_counter(spawns.clone());
    let error = run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::FirstBoot,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect_err("changed identity");
    assert_code(&error, ErrorCode::MediaReceiptMismatch);
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    drop(prepared);
    fixture.cleanup();
}

/// 显式退场必须同时释放经核对的身份别名，否则硬链接会继续占用原安装盘空间。
#[test]
fn retiring_bound_installer_removes_both_names() {
    let fixture = Fixture::new("space3-retire");
    let mut prepared = make_media(&fixture);
    let mut driver = FakeDriver::new(vec![DEV_COMPLETE]).lines_at_exit();
    run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect("restore");
    let installer = prepared.layout().install_dir().join("installer.raw");
    let identity = prepared
        .media_receipt()
        .unwrap()
        .installer_disk_link
        .clone()
        .unwrap();
    prepared
        .orchestrator_mut()
        .retire_installer_media(taovm_restore::time::Timestamp::now())
        .expect("retire");
    assert!(missing(&installer));
    assert!(missing(&identity));
    assert!(prepared.media_receipt().unwrap().installer_retired);
    assert!(
        prepared
            .media_receipt()
            .unwrap()
            .installer_disk_link
            .is_none()
    );
    let mut driver = FakeDriver::new(vec![FRAME_READY]).lines_at_exit();
    run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::FirstBoot,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect("first boot without retired installer");
    drop(prepared);
    fixture.cleanup();
}

/// 安装盘被原位改写后仍是同一对象；后续不使用它启动，也不能重复读取旧摘要。
#[test]
fn installer_in_place_write_preserves_identity_without_rehash() {
    let fixture = Fixture::new("space3-installer-write");
    let mut prepared = make_media(&fixture);
    let mut driver = FakeDriver::new(vec![DEV_COMPLETE]).lines_at_exit();
    run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect("restore");
    let installer = prepared.layout().install_dir().join("installer.raw");
    let identity = prepared
        .media_receipt()
        .unwrap()
        .installer_disk_link
        .clone()
        .unwrap();
    std::fs::write(&installer, vec![0x5a; 256]).unwrap();
    assert!(same_file::is_same_file(&installer, &identity).unwrap());
    let mut starts = Vec::new();
    let mut progress = FnProgress(|event: Progress| {
        if event.phase == ProgressPhase::Hashing && event.processed == 0 {
            starts.push(event.total);
        }
    });
    let mut driver = FakeDriver::new(vec![FRAME_READY]).lines_at_exit();
    run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::FirstBoot,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut progress,
    )
    .expect("first boot with same installer object");
    assert_eq!(
        starts.iter().filter(|total| **total == Some(256)).count(),
        0
    );
    drop(prepared);
    fixture.cleanup();
}

/// 相同文件对象在核验后增长，新增分配没有内容证据，不能抬高空间抵扣上限。
#[test]
fn installer_growth_after_verification_cannot_increase_credit() {
    use std::io::Write;
    let fixture = Fixture::new("space3-installer-growth");
    let mut prepared = make_media(&fixture);
    let mut driver = FakeDriver::new(vec![DEV_COMPLETE]).lines_at_exit();
    run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect("restore");
    let install = prepared.layout().install_dir();
    let installer = install.join("installer.raw");
    let cap = prepared
        .media_receipt()
        .unwrap()
        .installer_verified_allocation
        .unwrap();
    let system = std::fs::File::open(install.join("system.raw"))
        .unwrap()
        .allocated_size()
        .unwrap();
    let boot = std::fs::File::open(install.join("installed-boot/EFI/stela/stela.cfg"))
        .unwrap()
        .allocated_size()
        .unwrap();
    assert!(cap + system + boot < MIB);
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&installer)
        .unwrap();
    file.write_all(&vec![0x5a; MIB as usize]).unwrap();
    drop(file);
    assert!(
        std::fs::File::open(&installer)
            .unwrap()
            .allocated_size()
            .unwrap()
            > cap
    );
    prepared.replace_space_policy(policy(2 * MIB - cap - system - boot - 1));
    let spawns = Arc::new(AtomicUsize::new(0));
    let mut driver = FakeDriver::new(vec![FRAME_READY]).with_spawn_counter(spawns.clone());
    let error = run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::FirstBoot,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect_err("unverified growth cannot supply credit");
    assert_code(&error, ErrorCode::DiskSpaceInsufficient);
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    assert_eq!(prepared.record().stage, Stage::FirstBoot);
    drop(prepared);
    fixture.cleanup();
}

/// 退场后即使旧记录仍带身份字段，也不应读取同名遗留文件或把它计入额度。
#[test]
fn retired_installer_ignores_stale_identity_file() {
    let fixture = Fixture::new("space3-retired-stale");
    let mut prepared = make_media(&fixture);
    let mut driver = FakeDriver::new(vec![DEV_COMPLETE]).lines_at_exit();
    run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect("restore");
    let identity = prepared
        .layout()
        .install_dir()
        .join("installer.raw.taovm-id");
    prepared
        .orchestrator_mut()
        .retire_installer_media(taovm_restore::time::Timestamp::now())
        .expect("retire");
    std::fs::write(&identity, b"unrelated").unwrap();
    #[cfg(windows)]
    let held = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&identity)
            .unwrap()
    };
    let mut record = prepared.record().clone();
    record.media.as_mut().unwrap().installer_disk_link = Some(identity.clone());
    record
        .begin_launch_with_space(
            LaunchPhase::FirstBoot,
            taovm_restore::time::Timestamp::now(),
            0,
            prepared.layout(),
            &fixture.cancel.images(),
            &mut NoopProgress,
            &policy(3 * MIB),
        )
        .expect("retired identity ignored");
    #[cfg(windows)]
    drop(held);
    assert_eq!(std::fs::read(&identity).unwrap(), b"unrelated");
    drop(prepared);
    fixture.cleanup();
}

/// 模拟升级前已进入首次启动的旧回执：只有空间确实不足时才重验一次安装盘，
/// 写回身份后再次重开不得重复读取，避免把会话内缓存误当成持久绑定。
#[test]
fn old_receipt_binds_once_and_reopen_reuses_identity() {
    let fixture = Fixture::new("space3-legacy");
    let mut prepared = make_media(&fixture);
    let mut driver = FakeDriver::new(vec![DEV_COMPLETE]).lines_at_exit();
    run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect("restore");
    let install = prepared.layout().install_dir();
    let state_path = prepared.layout().state_path();
    let identity = install.join("installer.raw.taovm-id");
    let paths = [
        install.join("installer.raw"),
        install.join("system.raw"),
        install.join("installed-boot/EFI/stela/stela.cfg"),
    ];
    let credit: u64 = paths
        .iter()
        .enumerate()
        .map(|(index, path)| {
            let allocated = std::fs::File::open(path).unwrap().allocated_size().unwrap();
            if index == 0 {
                allocated.min(256)
            } else {
                allocated
            }
        })
        .sum();
    assert!(credit > 0 && credit < MIB);
    drop(prepared);

    std::fs::remove_file(&identity).unwrap();
    let mut state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
    state["media"]
        .as_object_mut()
        .unwrap()
        .remove("installer_disk_link");
    state["media"]
        .as_object_mut()
        .unwrap()
        .remove("installer_verified_allocation");
    std::fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
    let request = fixture.request();
    let (mut resumed, _) = PreparedInstall::open(
        &fixture.machine_dir,
        request.authorization,
        request.options,
        Some(request.host),
        request.catalog_trust,
    )
    .expect("open old receipt");
    resumed.replace_space_policy(policy(2 * MIB - credit));
    let mut starts = Vec::new();
    let mut progress = FnProgress(|event: Progress| {
        if event.phase == ProgressPhase::Hashing && event.processed == 0 {
            starts.push(event.total);
        }
    });
    let mut driver = FakeDriver::new(vec![FRAME_READY]).lines_at_exit();
    run_phase_with_console_and_media_progress(
        &mut resumed,
        LaunchPhase::FirstBoot,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut progress,
    )
    .expect("legacy boot");
    assert_eq!(
        starts.iter().filter(|total| **total == Some(256)).count(),
        1
    );
    assert!(
        resumed
            .media_receipt()
            .unwrap()
            .installer_disk_link
            .is_some()
    );
    drop(resumed);

    let request = fixture.request();
    let (mut reopened, _) = PreparedInstall::open(
        &fixture.machine_dir,
        request.authorization,
        request.options,
        Some(request.host),
        request.catalog_trust,
    )
    .expect("reopen bound receipt");
    reopened.replace_space_policy(policy(2 * MIB - credit));
    let mut starts = Vec::new();
    let mut progress = FnProgress(|event: Progress| {
        if event.phase == ProgressPhase::Hashing && event.processed == 0 {
            starts.push(event.total);
        }
    });
    let mut driver = FakeDriver::new(vec![FRAME_READY, DESKTOP_READY]).lines_at_exit();
    run_phase_with_console_and_media_progress(
        &mut reopened,
        LaunchPhase::SetupAssistant,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut progress,
    )
    .expect("setup after reopen");
    assert_eq!(
        starts.iter().filter(|total| **total == Some(256)).count(),
        0
    );
    assert_eq!(reopened.record().stage, Stage::Ready);
    drop(reopened);
    fixture.cleanup();
}

/// 旧回执缺少身份且安装盘已变更时，空间不足不能借其抵扣；空间充足时
/// 后续启动不消费安装盘，应继续使用原有阶段角色规则。
#[test]
fn old_changed_installer_cannot_supply_missing_space() {
    let fixture = Fixture::new("space3-legacy-changed");
    let mut prepared = make_media(&fixture);
    let mut driver = FakeDriver::new(vec![DEV_COMPLETE]).lines_at_exit();
    run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect("restore");
    let install = prepared.layout().install_dir();
    let state_path = prepared.layout().state_path();
    drop(prepared);
    std::fs::remove_file(install.join("installer.raw.taovm-id")).unwrap();
    std::fs::write(install.join("installer.raw"), vec![0x44u8; 256]).unwrap();
    let mut state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
    state["media"]
        .as_object_mut()
        .unwrap()
        .remove("installer_disk_link");
    state["media"]
        .as_object_mut()
        .unwrap()
        .remove("installer_verified_allocation");
    std::fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
    let request = fixture.request();
    let (mut resumed, _) = PreparedInstall::open(
        &fixture.machine_dir,
        request.authorization,
        request.options,
        Some(request.host),
        request.catalog_trust,
    )
    .expect("old receipt");
    resumed.replace_space_policy(policy(MIB));
    let spawns = Arc::new(AtomicUsize::new(0));
    let mut driver = FakeDriver::new(vec![FRAME_READY]).with_spawn_counter(spawns.clone());
    let error = run_phase_with_console_and_media_progress(
        &mut resumed,
        LaunchPhase::FirstBoot,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect_err("changed installer is not credit");
    assert_code(&error, ErrorCode::MediaReceiptMismatch);
    assert_eq!(spawns.load(Ordering::SeqCst), 0);
    assert_eq!(resumed.record().stage, Stage::FirstBoot);
    assert!(
        resumed
            .media_receipt()
            .unwrap()
            .installer_disk_link
            .is_none()
    );
    resumed.replace_space_policy(policy(3 * MIB));
    let mut driver = FakeDriver::new(vec![FRAME_READY]).lines_at_exit();
    run_phase_with_console_and_media_progress(
        &mut resumed,
        LaunchPhase::FirstBoot,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect("sufficient real space");
    drop(resumed);
    fixture.cleanup();
}

/// 退场中断可能只删了身份链接；可用空间足够时安全丢弃抵扣资格并继续，
/// 不应删除安装盘或把缺失链接包装成仍然可信。
#[test]
fn missing_identity_discards_credit_without_deleting_installer() {
    let fixture = Fixture::new("space3-missing-identity");
    let mut prepared = make_media(&fixture);
    let mut driver = FakeDriver::new(vec![DEV_COMPLETE]).lines_at_exit();
    run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::Restore,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect("restore");
    let install = prepared.layout().install_dir();
    let original = std::fs::read(install.join("installer.raw")).unwrap();
    std::fs::remove_file(install.join("installer.raw.taovm-id")).unwrap();
    prepared.replace_space_policy(policy(3 * MIB));
    let mut driver = FakeDriver::new(vec![FRAME_READY]).lines_at_exit();
    run_phase_with_console_and_media_progress(
        &mut prepared,
        LaunchPhase::FirstBoot,
        None,
        &mut FakeBootPlanner::new(),
        &mut driver,
        &fixture.cancel,
        &mut |_| {},
        &settings(),
        None,
        &mut NoopProgress,
    )
    .expect("full real space");
    assert!(
        prepared
            .media_receipt()
            .unwrap()
            .installer_disk_link
            .is_none()
    );
    assert_eq!(
        std::fs::read(install.join("installer.raw")).unwrap(),
        original
    );
    drop(prepared);
    fixture.cleanup();
}

/// 伪造回执目录或重复登记角色都不能把任意文件变成当前机器的空间额度。
#[test]
fn forged_receipt_directory_and_roles_are_rejected() {
    let fixture = Fixture::new("space3-forged");
    let prepared = make_media(&fixture);
    let foreign = prepared.layout().install_dir().join("foreign");
    std::fs::create_dir(&foreign).unwrap();
    let mut record = prepared.record().clone();
    record.media.as_mut().unwrap().install_dir = foreign;
    let error = record
        .begin_launch_with_space(
            LaunchPhase::Restore,
            taovm_restore::time::Timestamp::now(),
            0,
            prepared.layout(),
            &fixture.cancel.images(),
            &mut NoopProgress,
            &policy(3 * MIB),
        )
        .expect_err("foreign receipt directory");
    assert_code(&error, ErrorCode::MediaReceiptMismatch);
    assert_eq!(record.stage, Stage::MediaReady);

    let mut record = prepared.record().clone();
    let media = record.media.as_mut().unwrap();
    let mut extra = media
        .files
        .iter()
        .find(|file| file.role == taovm_restore::state::MediaFileRole::SystemDisk)
        .unwrap()
        .clone();
    extra.relative = "unrelated.raw".to_owned();
    media.files.push(extra);
    let error = record
        .begin_launch_with_space(
            LaunchPhase::Restore,
            taovm_restore::time::Timestamp::now(),
            0,
            prepared.layout(),
            &fixture.cancel.images(),
            &mut NoopProgress,
            &policy(3 * MIB),
        )
        .expect_err("duplicated system role");
    assert_code(&error, ErrorCode::MediaReceiptMismatch);
    assert_eq!(record.stage, Stage::MediaReady);
    drop(prepared);
    fixture.cleanup();
}
