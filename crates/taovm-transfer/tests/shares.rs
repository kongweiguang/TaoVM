// @author kongweiguang
//! 受限共享目录的集成用例：真实临时目录、真实目录身份与双向文件状态机。
//!
//! 不访问用户目录、网络、系统剪贴板或真实虚拟机；所有目录都在 crate 目录下
//! 的 `tempfile` 隔离区，析构时删除。

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::path::Path;

use support::{Pair, add_mount, all_capabilities, write_file};
use taovm_transfer::{
    CAPABILITY_SHARED_FOLDERS, Destination, FileName, MountAccess, RelativePath, ShareConfirmation,
    ShareEntryKind, ShareLedger, ShareRecord, TransferError,
};

/// 构造宿主共享：默认只读；写权限只在显式参数为真时授予。
fn share(
    pair: &mut Pair,
    root: &Path,
    label: &str,
    allow_write: bool,
) -> (ShareRecord, taovm_transfer::MountId) {
    // 共享记录绑定来宾机器 UUID；宿主通道的 peer 就是这台来宾。
    let mut ledger = ShareLedger::new(pair.guest_machine, pair.host_staging.clone()).unwrap();
    let preview = ledger.request(root, label).unwrap();
    let record = ledger
        .confirm(ShareConfirmation::approve(
            preview.request_id(),
            allow_write,
        ))
        .unwrap();
    let mount = pair.host.install_share(&record).unwrap();
    (record, mount)
}

/// 共享能力需要双方显式协商。
fn pair_with_shares() -> Pair {
    let mut capabilities = all_capabilities();
    capabilities.push(CAPABILITY_SHARED_FOLDERS);
    Pair::build(
        Default::default(),
        Default::default(),
        Default::default(),
        capabilities.clone(),
        capabilities,
    )
}

/// 列举根与子目录，中文名称保持原样，线上结果不含宿主路径。
#[test]
fn lists_root_and_subdirectory_without_host_paths() {
    let mut pair = pair_with_shares();
    let root = pair.base.path().join("共享根");
    std::fs::create_dir_all(root.join("子目录")).unwrap();
    write_file(&root.join("说明 🚀.txt"), b"hello");
    write_file(&root.join("子目录").join("深层.txt"), b"nested");
    let (_, mount) = share(&mut pair, &root, "文档", false);

    let listing = pair
        .host
        .list_share(pair.host_session, mount, None)
        .unwrap();
    assert_eq!(listing.path, "");
    assert!(listing.entries.iter().any(|entry| {
        entry.name == "说明 🚀.txt" && entry.kind == ShareEntryKind::File && entry.size == 5
    }));
    assert!(
        listing
            .entries
            .iter()
            .any(|entry| { entry.name == "子目录" && entry.kind == ShareEntryKind::Directory })
    );
    let json = serde_json::to_string(&listing).unwrap();
    assert!(
        !json.contains(&root.display().to_string()),
        "listing must not carry the host path"
    );

    let sub = RelativePath::parse("子目录").unwrap();
    let listing = pair
        .host
        .list_share(pair.host_session, mount, Some(&sub))
        .unwrap();
    assert_eq!(listing.path, "子目录");
    assert_eq!(listing.entries.len(), 1);
    assert_eq!(listing.entries[0].name, "深层.txt");
}

/// 目录被同名目录替换后，安装旧记录必须失败，不能沿用授权。
#[test]
fn replaced_directory_cannot_be_installed_again() {
    let mut pair = pair_with_shares();
    let root = pair.base.path().join("shared");
    std::fs::create_dir(&root).unwrap();
    let (record, mount) = share(&mut pair, &root, "docs", false);

    std::fs::rename(&root, pair.base.path().join("moved")).unwrap();
    std::fs::create_dir(&root).unwrap();

    let error = pair.host.install_share(&record).unwrap_err();
    assert!(matches!(error, TransferError::PathRejected { .. }));
    // 旧挂载仍在表中，但身份复核会拒绝访问；不会因为路径同名而继续可用。
    assert!(matches!(
        pair.host.list_share(pair.host_session, mount, None),
        Err(TransferError::PathRejected { .. })
    ));
}

/// 撤销共享会取消在途发送、接收与恢复记录，并停止公布挂载。
#[test]
fn revoke_cancels_in_flight_and_recovery() {
    let mut pair = pair_with_shares();
    let host_root = pair.base.path().join("host-share");
    std::fs::create_dir(&host_root).unwrap();
    write_file(&host_root.join("from-host.bin"), &vec![7u8; 80_000]);
    let (record, host_mount) = share(&mut pair, &host_root, "docs", true);

    // 来宾自己的落点，用于接收宿主发起的文件。
    let guest_root = pair.base.path().join("guest-drop");
    std::fs::create_dir(&guest_root).unwrap();
    let guest_mount = add_mount(
        &mut pair.guest,
        &guest_root,
        pair.host_machine,
        MountAccess::ReadWrite,
    );

    // 宿主发送一半后断线，形成恢复记录。
    let offer = pair
        .host
        .begin_send(
            pair.host_session,
            host_mount,
            RelativePath::parse("from-host.bin").unwrap(),
            Destination::Mount {
                mount_id: guest_mount,
                path: RelativePath::parse("from-host.bin").unwrap(),
            },
            FileName::parse("from-host.bin").unwrap(),
        )
        .unwrap();
    pair.guest
        .accept_file(pair.guest_session, offer.clone())
        .unwrap();
    for _ in 0..2 {
        let chunk = pair
            .host
            .next_chunk(pair.host_session, offer.transfer_id)
            .unwrap()
            .unwrap();
        pair.guest.receive_chunk(pair.guest_session, chunk).unwrap();
    }
    // 宿主会话关闭后，部分发送进入恢复区；撤销共享必须同时清掉它。
    pair.host.close_session(pair.host_session).unwrap();
    assert!(pair.host.recoverable_total() > 0);

    let report = pair.host.revoke_share(record.share_id).unwrap();
    assert!(report.aborted_transfers >= 1);
    assert_eq!(pair.host.recoverable_total(), 0);
    assert!(pair.host.mounts().next().is_none());
    assert!(pair.host.mount(host_mount).is_none());
}

/// 只读共享拒收上传；读写共享也不覆盖同名文件。
#[test]
fn read_only_rejects_upload_and_existing_target_is_never_overwritten() {
    let mut pair = pair_with_shares();
    let root = pair.base.path().join("shared");
    std::fs::create_dir(&root).unwrap();
    write_file(&root.join("keep.txt"), b"original");
    let (record, mount) = share(&mut pair, &root, "docs", false);

    let guest_source = pair.base.path().join("guest-src");
    std::fs::create_dir(&guest_source).unwrap();
    write_file(&guest_source.join("upload.txt"), b"new");
    let source_mount = add_mount(
        &mut pair.guest,
        &guest_source,
        pair.host_machine,
        MountAccess::ReadOnly,
    );
    let offer = pair
        .guest
        .begin_send(
            pair.guest_session,
            source_mount,
            RelativePath::parse("upload.txt").unwrap(),
            Destination::Mount {
                mount_id: mount,
                path: RelativePath::parse("upload.txt").unwrap(),
            },
            FileName::parse("upload.txt").unwrap(),
        )
        .unwrap();
    assert!(matches!(
        pair.host.accept_file(pair.host_session, offer),
        Err(TransferError::AccessDenied { .. })
    ));

    // 改成读写后，同名目标仍然拒绝，原内容不变。
    pair.host.revoke_share(record.share_id).unwrap();
    let (_record, mount) = share(&mut pair, &root, "docs", true);
    let offer = pair
        .guest
        .begin_send(
            pair.guest_session,
            source_mount,
            RelativePath::parse("upload.txt").unwrap(),
            Destination::Mount {
                mount_id: mount,
                path: RelativePath::parse("keep.txt").unwrap(),
            },
            FileName::parse("keep.txt").unwrap(),
        )
        .unwrap();
    assert!(matches!(
        pair.host.accept_file(pair.host_session, offer),
        Err(TransferError::AlreadyExists)
    ));
    assert_eq!(std::fs::read(root.join("keep.txt")).unwrap(), b"original");
}

/// 128 条、每段 255 字节的列举结果必须仍放进 P12 的 48 KiB 应用帧。
#[test]
fn maximum_listing_fits_the_p12_application_frame() {
    let name = "a".repeat(255);
    let entries = (0..taovm_transfer::MAX_DIRECTORY_ENTRIES)
        .map(|_| taovm_transfer::ShareEntry {
            name: name.clone(),
            kind: ShareEntryKind::File,
            size: u64::MAX,
        })
        .collect();
    let listing = taovm_transfer::ShareListing {
        path: String::new(),
        entries,
        truncated: false,
        skipped: 0,
    };
    let encoded = serde_json::to_vec(&listing).unwrap();
    assert!(
        encoded.len() < 48 * 1024,
        "listing encoded to {} bytes, over the P12 application limit",
        encoded.len()
    );
}

/// 多硬链接文件不得从共享目录读出，避免借链接访问目录外内容。
#[test]
fn hard_linked_file_is_rejected() {
    let mut pair = pair_with_shares();
    let root = pair.base.path().join("shared");
    std::fs::create_dir(&root).unwrap();
    let outside = pair.base.path().join("outside.bin");
    write_file(&outside, b"secret");
    let link = root.join("linked.bin");
    if std::fs::hard_link(&outside, &link).is_err() {
        eprintln!("hard link fixture unavailable; assertion skipped");
        return;
    }
    let (_, mount) = share(&mut pair, &root, "docs", false);
    let error = pair
        .host
        .begin_send(
            pair.host_session,
            mount,
            RelativePath::parse("linked.bin").unwrap(),
            Destination::Clipboard {
                attachment: taovm_transfer::AttachmentKind::Files,
            },
            FileName::parse("linked.bin").unwrap(),
        )
        .unwrap_err();
    assert!(matches!(error, TransferError::PathRejected { .. }));
}

/// 链接条目只报告类型，不跟随；普通访问拒绝。
#[test]
fn symlink_entry_is_reported_but_not_followed() {
    let mut pair = pair_with_shares();
    let root = pair.base.path().join("shared");
    std::fs::create_dir(&root).unwrap();
    let outside = pair.base.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    write_file(&outside.join("secret.txt"), b"secret");
    let link = root.join("linked-dir");
    #[cfg(windows)]
    let created = std::os::windows::fs::symlink_dir(&outside, &link);
    #[cfg(not(windows))]
    let created = std::os::unix::fs::symlink(&outside, &link);
    if created.is_err() {
        eprintln!("symlink fixture unavailable; assertion skipped");
        return;
    }
    let (_, mount) = share(&mut pair, &root, "docs", false);
    let listing = pair
        .host
        .list_share(pair.host_session, mount, None)
        .unwrap();
    assert!(
        listing
            .entries
            .iter()
            .any(|entry| entry.name == "linked-dir" && entry.kind == ShareEntryKind::Link)
    );
    let error = pair
        .host
        .list_share(
            pair.host_session,
            mount,
            Some(&RelativePath::parse("linked-dir").unwrap()),
        )
        .unwrap_err();
    assert!(matches!(error, TransferError::PathRejected { .. }));
}

/// 超过 260 字符的嵌套路径仍可列举与读取；Windows 使用规范化长路径前缀。
#[test]
fn long_nested_paths_are_supported() {
    let mut pair = pair_with_shares();
    let root = pair.base.path().join("shared-long");
    std::fs::create_dir(&root).unwrap();
    let mut current = root.clone();
    for index in 0..14 {
        current = current.join(format!("目录段{index:02}-很长的说明-{index}"));
        std::fs::create_dir(&current).unwrap();
    }
    write_file(&current.join("long.txt"), b"long");
    assert!(current.to_string_lossy().chars().count() > 260);

    let (_, mount) = share(&mut pair, &root, "long", false);
    let mut relative = String::new();
    let mut walk = root.clone();
    for index in 0..14 {
        let name = format!("目录段{index:02}-很长的说明-{index}");
        if !relative.is_empty() {
            relative.push('/');
        }
        relative.push_str(&name);
        walk = walk.join(&name);
    }
    let relative = RelativePath::parse(&relative).unwrap();
    let listing = pair
        .host
        .list_share(pair.host_session, mount, Some(&relative))
        .unwrap();
    assert_eq!(listing.entries.len(), 1);
    assert_eq!(listing.entries[0].name, "long.txt");
    assert_eq!(listing.entries[0].kind, ShareEntryKind::File);
}
