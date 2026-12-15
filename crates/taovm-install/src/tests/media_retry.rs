// @author kongweiguang
//!
//! 介质失败隔离、无覆盖与安全重试。失败现场只重命名，不删除未知文件。

use super::common::{FakeMedia, Fixture, assert_code, missing};
use crate::media::produce_media;
use crate::prepare::PreparedInstall;
use taovm_images::NoopProgress;
use taovm_restore::ErrorCode;
use taovm_restore::state::Stage;

/// 真实 preview.3 的 installed-boot 只有配置，必须另补已绑定的固件才能首启。
#[test]
fn new_media_has_trusted_installed_boot_efi() {
    let fixture = Fixture::new("installed-boot-efi");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    let report = produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("media");
    let actual = std::fs::read(report.boot_volume.join("EFI/BOOT/BOOTX64.EFI"))
        .expect("installed boot EFI must be generated");
    let expected = std::fs::read(fixture.runtime_dir.join("firmware/stambha.efi"))
        .expect("synthetic trusted runtime EFI");
    assert_eq!(actual, expected);
    fixture.cleanup();
}

/// 第一次失败必须把整个 install/ 隔离到 media-failed-*，第二次尝试使用新的
/// install/ 并成功；失败现场仍然存在。
#[test]
fn failed_media_is_quarantined_and_retry_succeeds() {
    let fixture = Fixture::new("retry");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    let install_dir = prepared.layout().install_dir();

    let error = produce_media(
        &mut prepared,
        &mut FakeMedia::failing_once(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect_err("first media attempt must fail");
    assert_code(&error, ErrorCode::ProcessFailed);
    assert!(missing(&install_dir), "failed install/ must be moved away");
    let quarantine = std::fs::read_dir(prepared.layout().recovery_dir())
        .expect("recovery dir")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .find(|name| name.starts_with("media-failed-"))
        .expect("quarantine directory");
    assert!(
        prepared
            .layout()
            .recovery_dir()
            .join(&quarantine)
            .join("install.json")
            .is_file(),
        "failure site should be preserved"
    );
    assert_eq!(prepared.record().stage, Stage::Prepared);
    assert!(prepared.media_receipt().is_none());

    let report = produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect("retry must succeed");
    assert_eq!(report.stage, Stage::MediaReady);
    assert!(install_dir.join("install.json").is_file());
    assert_eq!(prepared.record().stage, Stage::MediaReady);

    fixture.cleanup();
}

/// 已存在的 install/ 绝不被覆盖；未知文件原样保留。
#[test]
fn existing_media_directory_is_never_overwritten() {
    let fixture = Fixture::new("no-overwrite");
    let (mut prepared, _) = PreparedInstall::prepare(fixture.request()).expect("prepare");
    let install_dir = prepared.layout().install_dir();
    std::fs::create_dir_all(&install_dir).expect("pre-existing install");
    let marker = install_dir.join("user-owned.txt");
    std::fs::write(&marker, b"do not delete").expect("marker");
    // `next_action` 会先因为输出目录存在而拒绝；两条路径都必须不覆盖。
    let error = produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect_err("existing media must block");
    assert_code(&error, ErrorCode::MediaExists);
    assert_eq!(
        std::fs::read(&marker).expect("marker still exists"),
        b"do not delete"
    );
    assert!(install_dir.is_dir());

    fixture.cleanup();
}
