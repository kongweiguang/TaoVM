// @author kongweiguang
// 跨连接恢复验收：同机器/代次/授权可恢复，其他一律清理。
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::path::PathBuf;

use support::{Pair, add_mount, all_capabilities, count_files, write_file};
use taovm_transfer::{
    Destination, FileName, Generation, MountAccess, MountId, RelativePath, Role, SessionOptions,
    TransferError, TransferLimits,
};
use uuid::Uuid;

struct Shares {
    pair: Pair,
    host_share: PathBuf,
    guest_share: PathBuf,
    host_mount: MountId,
    guest_mount: MountId,
}

/// 创建宿主只读源目录与来宾读写目标目录。
fn shares_from(mut pair: Pair) -> Shares {
    let base = pair.base.path().to_path_buf();
    let host_share = base.join("host-share");
    let guest_share = base.join("guest-share");
    std::fs::create_dir_all(&host_share).unwrap();
    std::fs::create_dir_all(&guest_share).unwrap();
    let host_mount = add_mount(
        &mut pair.host,
        &host_share,
        pair.guest_machine,
        MountAccess::ReadOnly,
    );
    let guest_mount = add_mount(
        &mut pair.guest,
        &guest_share,
        pair.host_machine,
        MountAccess::ReadWrite,
    );
    Shares {
        pair,
        host_share,
        guest_share,
        host_mount,
        guest_mount,
    }
}

fn shares() -> Shares {
    shares_from(Pair::new())
}

fn begin_download(shares: &mut Shares, source: &str, target: &str) -> taovm_transfer::FileOffer {
    let source_rel = RelativePath::parse(source).unwrap();
    let target_rel = RelativePath::parse(target).unwrap();
    let name = FileName::parse(
        source_rel
            .components()
            .last()
            .expect("source must have a file name"),
    )
    .unwrap();
    shares
        .pair
        .host
        .begin_send(
            shares.pair.host_session,
            shares.host_mount,
            source_rel,
            Destination::Mount {
                mount_id: shares.guest_mount,
                path: target_rel,
            },
            name,
        )
        .unwrap()
}

/// 发送两个分块后断线，关闭两个会话，再用新会话恢复并完成。
#[test]
fn cross_connection_resume_revalidates_and_completes() {
    let limits = TransferLimits {
        chunk_bytes: 4096,
        ..TransferLimits::default()
    };
    let mut shares = shares_from(Pair::build(
        SessionOptions::default(),
        SessionOptions::default(),
        limits,
        all_capabilities(),
        all_capabilities(),
    ));
    let body = vec![9u8; 10_000];
    write_file(&shares.host_share.join("recover.bin"), &body);
    let offer = begin_download(&mut shares, "recover.bin", "recover.bin");
    shares
        .pair
        .guest
        .accept_file(shares.pair.guest_session, offer.clone())
        .unwrap();
    for _ in 0..2 {
        let chunk = shares
            .pair
            .host
            .next_chunk(shares.pair.host_session, offer.transfer_id)
            .unwrap()
            .unwrap();
        shares
            .pair
            .guest
            .receive_chunk(shares.pair.guest_session, chunk)
            .unwrap();
    }

    let host_report = shares
        .pair
        .host
        .close_session(shares.pair.host_session)
        .unwrap();
    let guest_report = shares
        .pair
        .guest
        .close_session(shares.pair.guest_session)
        .unwrap();
    assert_eq!(host_report.retained_recoverable_transfers, 1);
    assert_eq!(guest_report.retained_recoverable_transfers, 1);
    assert_eq!(count_files(&shares.pair.host_staging), 0);
    assert_eq!(count_files(&shares.pair.guest_staging.join("sessions")), 0);
    // 恢复目录含 part 与服务写入的所有权标记，两个普通文件。
    assert_eq!(
        count_files(&shares.pair.guest_staging.join("recoverable")),
        2
    );
    assert!(!shares.guest_share.join("recover.bin").exists());

    let new_session = Uuid::from_u128(0xabc0_0001);
    let new_host = shares
        .pair
        .host
        .open_session(
            support::grant(
                new_session,
                shares.pair.host_machine,
                shares.pair.guest_machine,
                Role::Host,
                all_capabilities(),
            ),
            SessionOptions::default(),
        )
        .unwrap();
    let new_guest = shares
        .pair
        .guest
        .open_session(
            support::grant(
                new_session,
                shares.pair.guest_machine,
                shares.pair.host_machine,
                Role::Guest,
                all_capabilities(),
            ),
            SessionOptions::default(),
        )
        .unwrap();
    shares.pair.host.bind_focus(new_host).unwrap();

    let summaries = shares
        .pair
        .guest
        .recoverable_for_session(new_guest)
        .unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].transfer_id, offer.transfer_id);
    assert_eq!(summaries[0].transferred_bytes, 8192);
    assert_eq!(
        summaries[0].direction,
        taovm_transfer::RecoveryDirection::Receive
    );
    let host_summaries = shares.pair.host.recoverable_for_session(new_host).unwrap();
    assert_eq!(host_summaries.len(), 1);
    assert_eq!(host_summaries[0].mount_id, shares.host_mount);
    assert_eq!(
        host_summaries[0].direction,
        taovm_transfer::RecoveryDirection::Send
    );
    assert_eq!(host_summaries[0].transferred_bytes, 8192);

    let point = shares
        .pair
        .guest
        .resume_recoverable_receive(new_guest, offer.transfer_id)
        .unwrap();
    assert_eq!(point.session_id, new_session);
    assert_eq!(point.received_bytes, 8192);
    shares
        .pair
        .host
        .resume_recoverable_send(new_host, offer.transfer_id, point)
        .unwrap();

    loop {
        let chunk = shares
            .pair
            .host
            .next_chunk(new_host, offer.transfer_id)
            .unwrap();
        let Some(chunk) = chunk else {
            break;
        };
        shares.pair.guest.receive_chunk(new_guest, chunk).unwrap();
    }
    shares
        .pair
        .host
        .finish_send(new_host, offer.transfer_id)
        .unwrap();
    let receipt = shares
        .pair
        .guest
        .finish_file(new_guest, offer.transfer_id)
        .unwrap();
    shares.pair.host.confirm_commit(new_host, receipt).unwrap();
    assert_eq!(
        std::fs::read(shares.guest_share.join("recover.bin")).unwrap(),
        body
    );
    assert!(
        shares
            .pair
            .guest
            .recoverable_for_session(new_guest)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        count_files(&shares.pair.guest_staging.join("recoverable")),
        0
    );
}

/// 旧代次不能恢复；失败时删除恢复暂存，目标不产生。
#[test]
fn cross_connection_resume_rejects_old_generation() {
    let mut shares = shares();
    write_file(&shares.host_share.join("stale.bin"), &vec![3u8; 5000]);
    let offer = begin_download(&mut shares, "stale.bin", "stale.bin");
    shares
        .pair
        .guest
        .accept_file(shares.pair.guest_session, offer.clone())
        .unwrap();
    let chunk = shares
        .pair
        .host
        .next_chunk(shares.pair.host_session, offer.transfer_id)
        .unwrap()
        .unwrap();
    shares
        .pair
        .guest
        .receive_chunk(shares.pair.guest_session, chunk)
        .unwrap();
    shares
        .pair
        .guest
        .close_session(shares.pair.guest_session)
        .unwrap();

    let new_session = Uuid::from_u128(0xabc0_0002);
    let mut grant = support::grant(
        new_session,
        shares.pair.guest_machine,
        shares.pair.host_machine,
        Role::Guest,
        all_capabilities(),
    );
    grant.local.generation = Generation::new(2).unwrap();
    let new_guest = shares
        .pair
        .guest
        .open_session(grant, SessionOptions::default())
        .unwrap();
    assert!(matches!(
        shares
            .pair
            .guest
            .resume_recoverable_receive(new_guest, offer.transfer_id),
        Err(TransferError::GenerationMismatch)
    ));
    assert_eq!(count_files(&shares.pair.guest_staging), 0);
    assert!(!shares.guest_share.join("stale.bin").exists());
    assert!(matches!(
        shares.pair.guest.cancel_recoverable(offer.transfer_id),
        Err(TransferError::TransferNotFound { .. })
    ));
}

/// 恢复时目标已被占用：失败并删除暂存，原目标内容不变。
#[test]
fn cross_connection_resume_rejects_existing_target() {
    let mut shares = shares();
    write_file(&shares.host_share.join("blocked.bin"), &vec![4u8; 5000]);
    let offer = begin_download(&mut shares, "blocked.bin", "blocked.bin");
    shares
        .pair
        .guest
        .accept_file(shares.pair.guest_session, offer.clone())
        .unwrap();
    let chunk = shares
        .pair
        .host
        .next_chunk(shares.pair.host_session, offer.transfer_id)
        .unwrap()
        .unwrap();
    shares
        .pair
        .guest
        .receive_chunk(shares.pair.guest_session, chunk)
        .unwrap();
    shares
        .pair
        .guest
        .close_session(shares.pair.guest_session)
        .unwrap();

    write_file(&shares.guest_share.join("blocked.bin"), b"intruder");
    let new_session = Uuid::from_u128(0xabc0_0003);
    let new_guest = shares
        .pair
        .guest
        .open_session(
            support::grant(
                new_session,
                shares.pair.guest_machine,
                shares.pair.host_machine,
                Role::Guest,
                all_capabilities(),
            ),
            SessionOptions::default(),
        )
        .unwrap();
    assert!(matches!(
        shares
            .pair
            .guest
            .resume_recoverable_receive(new_guest, offer.transfer_id),
        Err(TransferError::AlreadyExists)
    ));
    assert_eq!(
        std::fs::read(shares.guest_share.join("blocked.bin")).unwrap(),
        b"intruder"
    );
    assert_eq!(count_files(&shares.pair.guest_staging), 0);
}

/// 恢复时重新核对源文件摘要；内容变化必须拒绝，目标不产生。
#[test]
fn cross_connection_resume_rejects_changed_source() {
    let mut shares = shares();
    write_file(&shares.host_share.join("changed.bin"), &vec![7u8; 5000]);
    let offer = begin_download(&mut shares, "changed.bin", "changed.bin");
    shares
        .pair
        .guest
        .accept_file(shares.pair.guest_session, offer.clone())
        .unwrap();
    let chunk = shares
        .pair
        .host
        .next_chunk(shares.pair.host_session, offer.transfer_id)
        .unwrap()
        .unwrap();
    shares
        .pair
        .guest
        .receive_chunk(shares.pair.guest_session, chunk)
        .unwrap();
    shares
        .pair
        .host
        .close_session(shares.pair.host_session)
        .unwrap();
    shares
        .pair
        .guest
        .close_session(shares.pair.guest_session)
        .unwrap();

    // 同尺寸、不同内容：尺寸检查通过，摘要必须失败。
    write_file(&shares.host_share.join("changed.bin"), &vec![8u8; 5000]);
    let new_session = Uuid::from_u128(0xabc0_0004);
    let new_host = shares
        .pair
        .host
        .open_session(
            support::grant(
                new_session,
                shares.pair.host_machine,
                shares.pair.guest_machine,
                Role::Host,
                all_capabilities(),
            ),
            SessionOptions::default(),
        )
        .unwrap();
    let new_guest = shares
        .pair
        .guest
        .open_session(
            support::grant(
                new_session,
                shares.pair.guest_machine,
                shares.pair.host_machine,
                Role::Guest,
                all_capabilities(),
            ),
            SessionOptions::default(),
        )
        .unwrap();
    shares.pair.host.bind_focus(new_host).unwrap();
    let point = shares
        .pair
        .guest
        .resume_recoverable_receive(new_guest, offer.transfer_id)
        .unwrap();
    assert!(matches!(
        shares
            .pair
            .host
            .resume_recoverable_send(new_host, offer.transfer_id, point),
        Err(TransferError::DigestMismatch)
    ));
    assert_eq!(
        shares
            .pair
            .guest
            .cancel_file(new_guest, offer.transfer_id)
            .unwrap()
            .removed_staging,
        1
    );
    assert!(!shares.guest_share.join("changed.bin").exists());
}

/// 恢复时重新核对源文件尺寸；长度变化必须拒绝。
#[test]
fn cross_connection_resume_rejects_changed_size() {
    let mut shares = shares();
    write_file(&shares.host_share.join("size.bin"), &vec![7u8; 5000]);
    let offer = begin_download(&mut shares, "size.bin", "size.bin");
    shares
        .pair
        .guest
        .accept_file(shares.pair.guest_session, offer.clone())
        .unwrap();
    let chunk = shares
        .pair
        .host
        .next_chunk(shares.pair.host_session, offer.transfer_id)
        .unwrap()
        .unwrap();
    shares
        .pair
        .guest
        .receive_chunk(shares.pair.guest_session, chunk)
        .unwrap();
    shares
        .pair
        .host
        .close_session(shares.pair.host_session)
        .unwrap();
    shares
        .pair
        .guest
        .close_session(shares.pair.guest_session)
        .unwrap();

    write_file(&shares.host_share.join("size.bin"), &vec![7u8; 4000]);
    let new_session = Uuid::from_u128(0xabc0_0005);
    let new_host = shares
        .pair
        .host
        .open_session(
            support::grant(
                new_session,
                shares.pair.host_machine,
                shares.pair.guest_machine,
                Role::Host,
                all_capabilities(),
            ),
            SessionOptions::default(),
        )
        .unwrap();
    let new_guest = shares
        .pair
        .guest
        .open_session(
            support::grant(
                new_session,
                shares.pair.guest_machine,
                shares.pair.host_machine,
                Role::Guest,
                all_capabilities(),
            ),
            SessionOptions::default(),
        )
        .unwrap();
    shares.pair.host.bind_focus(new_host).unwrap();
    let point = shares
        .pair
        .guest
        .resume_recoverable_receive(new_guest, offer.transfer_id)
        .unwrap();
    assert!(matches!(
        shares
            .pair
            .host
            .resume_recoverable_send(new_host, offer.transfer_id, point),
        Err(TransferError::InvalidState {
            reason: "source file size changed"
        })
    ));
    shares
        .pair
        .guest
        .cancel_file(new_guest, offer.transfer_id)
        .unwrap();
    assert!(!shares.guest_share.join("size.bin").exists());
}

/// 恢复条目配额有界：超出后放弃后续暂存，不让恢复区无限增长。
#[test]
fn recovery_quota_is_bounded() {
    let limits = TransferLimits {
        max_recoverable_transfers: 1,
        chunk_bytes: 4096,
        ..TransferLimits::default()
    };
    let mut shares = shares_from(Pair::build(
        SessionOptions::default(),
        SessionOptions::default(),
        limits,
        all_capabilities(),
        all_capabilities(),
    ));
    write_file(&shares.host_share.join("quota-a.bin"), &vec![1u8; 5000]);
    write_file(&shares.host_share.join("quota-b.bin"), &vec![2u8; 5000]);
    let a = begin_download(&mut shares, "quota-a.bin", "quota-a.bin");
    let b = begin_download(&mut shares, "quota-b.bin", "quota-b.bin");
    for offer in [&a, &b] {
        shares
            .pair
            .guest
            .accept_file(shares.pair.guest_session, offer.clone())
            .unwrap();
        let chunk = shares
            .pair
            .host
            .next_chunk(shares.pair.host_session, offer.transfer_id)
            .unwrap()
            .unwrap();
        shares
            .pair
            .guest
            .receive_chunk(shares.pair.guest_session, chunk)
            .unwrap();
    }
    let report = shares
        .pair
        .guest
        .close_session(shares.pair.guest_session)
        .unwrap();
    assert_eq!(report.retained_recoverable_transfers, 1);
    assert_eq!(report.aborted_transfers, 1);
    assert!(report.removed_staging_files >= 1);
    // 恢复目录含 part 与服务写入的所有权标记，两个普通文件。
    assert_eq!(
        count_files(&shares.pair.guest_staging.join("recoverable")),
        2
    );
    let _ = shares.pair.guest.shutdown();
}

/// 撤销某台机器会删除其恢复暂存；恢复条目不再可用。
#[test]
fn revoke_clears_recoverable_staging() {
    let mut shares = shares();
    write_file(&shares.host_share.join("revoke.bin"), &vec![5u8; 5000]);
    let offer = begin_download(&mut shares, "revoke.bin", "revoke.bin");
    shares
        .pair
        .guest
        .accept_file(shares.pair.guest_session, offer.clone())
        .unwrap();
    let chunk = shares
        .pair
        .host
        .next_chunk(shares.pair.host_session, offer.transfer_id)
        .unwrap()
        .unwrap();
    shares
        .pair
        .guest
        .receive_chunk(shares.pair.guest_session, chunk)
        .unwrap();
    shares
        .pair
        .guest
        .close_session(shares.pair.guest_session)
        .unwrap();
    let report = shares
        .pair
        .guest
        .revoke_machine(shares.pair.host_machine)
        .unwrap();
    assert!(report.aborted_transfers >= 1);
    assert!(report.removed_staging_files >= 1);
    assert_eq!(count_files(&shares.pair.guest_staging), 0);
    assert!(!shares.guest_share.join("revoke.bin").exists());
}

/// 退出路径 `shutdown` 清空会话与恢复暂存，目标不产生。
#[test]
fn shutdown_clears_own_staging() {
    let mut shares = shares();
    write_file(&shares.host_share.join("shutdown.bin"), &vec![6u8; 5000]);
    let offer = begin_download(&mut shares, "shutdown.bin", "shutdown.bin");
    shares
        .pair
        .guest
        .accept_file(shares.pair.guest_session, offer.clone())
        .unwrap();
    let chunk = shares
        .pair
        .host
        .next_chunk(shares.pair.host_session, offer.transfer_id)
        .unwrap()
        .unwrap();
    shares
        .pair
        .guest
        .receive_chunk(shares.pair.guest_session, chunk)
        .unwrap();
    shares
        .pair
        .guest
        .close_session(shares.pair.guest_session)
        .unwrap();
    let report = shares.pair.guest.shutdown();
    assert!(report.removed_staging_files >= 1);
    assert_eq!(count_files(&shares.pair.guest_staging), 0);
    assert!(!shares.guest_share.join("shutdown.bin").exists());
}

/// 启动只清理带本服务所有权标记的恢复目录；无标记目录必须保留。
#[test]
fn startup_cleans_only_owned_recovery_directories() {
    let base = tempfile::Builder::new()
        .prefix("taovm-recovery-owner-")
        .tempdir_in(env!("CARGO_MANIFEST_DIR"))
        .unwrap();
    let staging = base.path().join("staging");
    std::fs::create_dir(&staging).unwrap();
    let recoverable = staging.join("recoverable");
    std::fs::create_dir(&recoverable).unwrap();

    let owned = recoverable.join(Uuid::new_v4().to_string());
    std::fs::create_dir(&owned).unwrap();
    std::fs::write(
        owned.join(".taovm-owned"),
        format!(
            "taovm-transfer-recovery-v1\n{}\n",
            owned.file_name().unwrap().to_string_lossy()
        ),
    )
    .unwrap();
    std::fs::write(owned.join("part"), b"partial").unwrap();

    let unmarked = recoverable.join(Uuid::new_v4().to_string());
    std::fs::create_dir(&unmarked).unwrap();
    std::fs::write(unmarked.join("user-content.txt"), b"keep me").unwrap();

    let service = taovm_transfer::TransferService::new(taovm_transfer::ServiceConfig {
        staging_root: staging,
        limits: TransferLimits::default(),
    })
    .unwrap();
    assert!(
        !owned.exists(),
        "owned recovery directory must be reclaimed"
    );
    assert!(
        unmarked.join("user-content.txt").exists(),
        "unmarked content must never be cleaned"
    );
    drop(service);
}
