// @author kongweiguang
//!
//! 授权/身份/摘要/运行时副本门禁。所有拒绝都发生在写入 recovery 之前或只读复核
//! 阶段，不覆盖已有目录。

use super::common::{FakeMedia, Fixture, assert_code, missing};
use crate::authorization::InstallAuthorization;
use crate::authorization::RestoreMode;
use crate::media::produce_media;
use crate::prepare::{PrepareOptions, PreparedInstall};
use taovm_images::NoopProgress;
use taovm_restore::ErrorCode;
use taovm_restore::preflight::MediaAuthorization;
use taovm_restore::time::Timestamp;
use uuid::Uuid;

/// 授权必须显式覆盖三项介质确认；缺一项就不能构造。
#[test]
fn partial_media_authorization_is_rejected() {
    let error = InstallAuthorization::explicit(
        Uuid::new_v4(),
        RestoreMode::Development,
        MediaAuthorization {
            user_confirmed_terms: true,
            network_confirmed: true,
            trusted_source_confirmed: false,
        },
        Timestamp::now(),
    )
    .expect_err("partial authorization");
    assert_code(&error, ErrorCode::MediaAuthorizationRequired);
}

/// 授权属于另一台机器时必须拒绝，并且不得创建 recovery。
#[test]
fn authorization_for_another_machine_is_rejected() {
    let fixture = Fixture::new("wrong-machine");
    let mut request = fixture.request();
    request.authorization = fixture.authorization_for(Uuid::new_v4(), RestoreMode::Development);
    let error = PreparedInstall::prepare(request).expect_err("wrong machine");
    assert_code(&error, ErrorCode::P04MachineMismatch);
    assert!(missing(&fixture.machine_dir.join("recovery")));

    fixture.cleanup();
}

/// 生产默认 `PrepareOptions` 必须使用内置 preview3 批准条目：合成运行时不能被
/// 默认策略批准，且不创建 recovery。调用方无法像测试夹具那样注入自定义 policy。
#[test]
fn default_options_reject_synthetic_runtime() {
    let fixture = Fixture::new("default-policy");
    let mut request = fixture.request();
    request.options = PrepareOptions::default();
    let error = PreparedInstall::prepare(request).expect_err("unapproved runtime");
    assert!(
        matches!(
            error.code(),
            ErrorCode::RuntimeHashMismatch | ErrorCode::RuntimeManifestMismatch
        ),
        "unexpected: {error:?}"
    );
    assert!(missing(&fixture.machine_dir.join("recovery")));
    fixture.cleanup();
}

/// IPSW 在准备后被改动，摘要/大小必须与 P04 绑定不符并拒绝；不创建 recovery。
#[test]
fn changed_ipsw_is_rejected_before_recovery_is_created() {
    let fixture = Fixture::new("changed-ipsw");
    let mut bytes = std::fs::read(&fixture.ipsw_path).expect("ipsw");
    bytes.push(0);
    std::fs::write(&fixture.ipsw_path, bytes).expect("append ipsw");
    let error = PreparedInstall::prepare(fixture.request()).expect_err("changed ipsw");
    assert_code(&error, ErrorCode::IpswHashMismatch);
    assert!(missing(&fixture.machine_dir.join("recovery")));

    fixture.cleanup();
}

/// 受信副本被追加清单外文件时，执行前闸门必须拒绝；即使摘要/批准看起来没变。
#[test]
fn extra_file_in_trusted_copy_is_rejected() {
    let fixture = Fixture::new("tampered-runtime");
    std::fs::write(
        fixture
            .runtime_dir
            .join("qemu")
            .join("bin")
            .join("injected.dll"),
        b"not approved",
    )
    .expect("inject");
    let error = PreparedInstall::prepare(fixture.request()).expect_err("injected runtime");
    assert_eq!(
        error.code(),
        ErrorCode::RuntimeHashMismatch,
        "unexpected: {error:?}"
    );
    assert!(missing(&fixture.machine_dir.join("recovery")));

    fixture.cleanup();
}

/// 运行时目录必须在数据根的 runtimes/ 下；带标记复制到别处也不能执行。
#[test]
fn runtime_outside_data_root_is_rejected() {
    let fixture = Fixture::new("outside-runtime");
    let outside = fixture.root.join("outside-runtime");
    copy_tree(&fixture.runtime_dir, &outside);
    let mut request = fixture.request();
    request.runtime_dir = outside;
    let error = PreparedInstall::prepare(request).expect_err("outside runtime");
    assert_code(&error, ErrorCode::PathEscape);
    assert!(missing(&fixture.machine_dir.join("recovery")));

    fixture.cleanup();
}

/// 准备目录可以成功，但制作介质前的实时来源门禁必须拒绝未命中官方参考
/// 记录的摘要/URL；失败不留下 install/，也不运行替身。
#[test]
fn media_execution_rejects_unreviewed_source_pair() {
    let fixture = Fixture::new("unreviewed-source");
    let mut request = fixture.request();
    request.catalog_trust.source_url = Some("https://unreviewed.invalid/image.ipsw".to_owned());
    let (mut prepared, report) = PreparedInstall::prepare(request).expect("prepare-only gate");
    assert!(report.gates.prepare_allowed);
    let error = produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect_err("unreviewed source");
    assert_code(&error, ErrorCode::MediaAuthorizationRequired);
    assert!(missing(&prepared.layout().install_dir()));

    fixture.cleanup();
}

/// 媒体执行前的动态 WHPX 门禁必须重新检查本次会话事实；准备通过不代表
/// 临时分区自检失败后仍可制作介质。
#[test]
fn media_execution_requires_released_partition() {
    let fixture = Fixture::new("partition-gate");
    let mut request = fixture.request();
    request.host.whpx_partition_passed = Some(false);
    request.host.whpx_partition_released = false;
    let (mut prepared, report) = PreparedInstall::prepare(request).expect("prepare-only gate");
    assert!(report.gates.prepare_allowed);
    let error = produce_media(
        &mut prepared,
        &mut FakeMedia::ok(),
        &fixture.cancel,
        &mut NoopProgress,
    )
    .expect_err("failed partition evidence");
    assert_code(&error, ErrorCode::WhpxUnavailable);
    assert!(missing(&prepared.layout().install_dir()));

    fixture.cleanup();
}

/// 递归复制合成运行时；只用于测试“同内容换位置”的拒绝。
fn copy_tree(source: &std::path::Path, destination: &std::path::Path) {
    std::fs::create_dir_all(destination).expect("dest");
    for entry in std::fs::read_dir(source).expect("read source") {
        let entry = entry.expect("entry");
        let target = destination.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).expect("copy");
        }
    }
}
