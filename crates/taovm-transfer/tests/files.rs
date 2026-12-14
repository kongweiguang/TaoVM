// @author kongweiguang
// 文件传输验收：真实双目录读写、只读、排他提交、路径、取消、续传与隔离。
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::path::{Path, PathBuf};

use support::{Pair, add_mount, all_capabilities, count_files, drive_transfer, write_file};
use taovm_transfer::{
    ChunkData, Destination, FileName, Generation, MountAccess, MountId, MountRequest, RelativePath,
    Role, SessionOptions, TransferError, TransferLimits, TransferService, UserConfirmation,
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

/// 把 `/` 分隔的相对路径映射到测试目录。
fn local_path(root: &Path, relative: &RelativePath) -> PathBuf {
    let mut path = root.to_path_buf();
    for component in relative.components() {
        path.push(component);
    }
    path
}

/// 宿主从只读挂载读取文件，写入来宾读写挂载。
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

/// 真实文件双向传输：中文名、中文/emoji 内容和摘要都必须一致。
#[test]
fn host_to_guest_real_file_roundtrip() {
    let mut shares = shares();
    let content = "第一行 🚀\n第二行 with ascii".as_bytes().to_vec();
    write_file(
        &local_path(
            &shares.host_share,
            &RelativePath::parse("报告 2026.txt").unwrap(),
        ),
        &content,
    );
    std::fs::create_dir_all(shares.guest_share.join("inbox")).unwrap();
    let offer = begin_download(&mut shares, "报告 2026.txt", "inbox/报告 2026.txt");
    let accept = shares
        .pair
        .guest
        .accept_file(shares.pair.guest_session, offer.clone())
        .unwrap();
    assert_eq!(accept.transfer_id, offer.transfer_id);
    assert_eq!(accept.received_bytes, 0);
    let receipt = drive_transfer(
        &mut shares.pair.host,
        shares.pair.host_session,
        &mut shares.pair.guest,
        shares.pair.guest_session,
        offer.transfer_id,
    );
    assert_eq!(receipt.byte_len, offer.byte_len);
    assert_eq!(receipt.digest, offer.digest);
    let target = local_path(
        &shares.guest_share,
        &RelativePath::parse("inbox/报告 2026.txt").unwrap(),
    );
    assert_eq!(std::fs::read(&target).unwrap(), content);
    assert_eq!(
        std::fs::read(local_path(
            &shares.host_share,
            &RelativePath::parse("报告 2026.txt").unwrap()
        ))
        .unwrap(),
        content
    );
}

/// 只读挂载可作源，不能作上传目标；读写需要另一个显式批准。
#[test]
fn read_only_mount_rejects_upload_until_explicit_rw_approval() {
    let mut shares = shares_from(Pair::new());
    let base = shares.pair.base.path().to_path_buf();
    write_file(&shares.guest_share.join("upload.txt"), b"upload-body");
    let source = RelativePath::parse("upload.txt").unwrap();
    let name = FileName::parse("upload.txt").unwrap();

    let offer = shares
        .pair
        .guest
        .begin_send(
            shares.pair.guest_session,
            shares.guest_mount,
            source.clone(),
            Destination::Mount {
                mount_id: shares.host_mount,
                path: RelativePath::parse("upload.txt").unwrap(),
            },
            name.clone(),
        )
        .unwrap();
    assert!(matches!(
        shares
            .pair
            .host
            .accept_file(shares.pair.host_session, offer),
        Err(TransferError::AccessDenied { .. })
    ));

    let host_upload = base.join("host-upload");
    std::fs::create_dir(&host_upload).unwrap();
    let upload_mount = add_mount(
        &mut shares.pair.host,
        &host_upload,
        shares.pair.guest_machine,
        MountAccess::ReadWrite,
    );
    let offer = shares
        .pair
        .guest
        .begin_send(
            shares.pair.guest_session,
            shares.guest_mount,
            source,
            Destination::Mount {
                mount_id: upload_mount,
                path: RelativePath::parse("incoming.txt").unwrap(),
            },
            name,
        )
        .unwrap();
    shares
        .pair
        .host
        .accept_file(shares.pair.host_session, offer.clone())
        .unwrap();
    drive_transfer(
        &mut shares.pair.guest,
        shares.pair.guest_session,
        &mut shares.pair.host,
        shares.pair.host_session,
        offer.transfer_id,
    );
    assert_eq!(
        std::fs::read(host_upload.join("incoming.txt")).unwrap(),
        b"upload-body"
    );
}

/// 同名文件永不覆盖；接受阶段和提交阶段各检查一次。
#[test]
fn same_name_is_never_overwritten() {
    let mut shares = shares();
    write_file(&shares.host_share.join("same.txt"), b"source");
    write_file(&shares.guest_share.join("same.txt"), b"existing");
    let offer = begin_download(&mut shares, "same.txt", "same.txt");
    assert!(matches!(
        shares
            .pair
            .guest
            .accept_file(shares.pair.guest_session, offer),
        Err(TransferError::AlreadyExists)
    ));
    assert_eq!(
        std::fs::read(shares.guest_share.join("same.txt")).unwrap(),
        b"existing"
    );

    // 接受时不存在，提交前被第三方占用：仍必须失败且保留占用者内容。
    write_file(&shares.host_share.join("race.txt"), b"race-source");
    let offer = begin_download(&mut shares, "race.txt", "race.txt");
    shares
        .pair
        .guest
        .accept_file(shares.pair.guest_session, offer.clone())
        .unwrap();
    loop {
        let chunk = shares
            .pair
            .host
            .next_chunk(shares.pair.host_session, offer.transfer_id)
            .unwrap();
        let Some(chunk) = chunk else {
            break;
        };
        shares
            .pair
            .guest
            .receive_chunk(shares.pair.guest_session, chunk)
            .unwrap();
    }
    shares
        .pair
        .host
        .finish_send(shares.pair.host_session, offer.transfer_id)
        .unwrap();
    write_file(&shares.guest_share.join("race.txt"), b"intruder");
    assert!(matches!(
        shares
            .pair
            .guest
            .finish_file(shares.pair.guest_session, offer.transfer_id),
        Err(TransferError::AlreadyExists)
    ));
    assert_eq!(
        std::fs::read(shares.guest_share.join("race.txt")).unwrap(),
        b"intruder"
    );
    assert_eq!(count_files(&shares.pair.guest_staging), 0);
}

/// 路径越界、目录目标与非常规文件必须拒绝；链接夹具不可用时明确记录。
#[test]
fn path_escapes_and_non_regular_targets_are_rejected() {
    let mut shares = shares();
    assert!(RelativePath::parse("../escape.txt").is_err());
    assert!(RelativePath::parse("C:/Windows/evil.txt").is_err());
    assert!(RelativePath::parse("a/../../evil.txt").is_err());

    std::fs::create_dir_all(shares.host_share.join("dir")).unwrap();
    write_file(&shares.host_share.join("plain.txt"), b"plain");
    let source = RelativePath::parse("dir").unwrap();
    let name = FileName::parse("dir").unwrap();
    assert!(matches!(
        shares.pair.host.begin_send(
            shares.pair.host_session,
            shares.host_mount,
            source,
            Destination::Mount {
                mount_id: shares.guest_mount,
                path: RelativePath::parse("dir").unwrap(),
            },
            name
        ),
        Err(TransferError::PathRejected { .. })
    ));
    assert!(matches!(
        shares.pair.host.begin_send(
            shares.pair.host_session,
            shares.host_mount,
            RelativePath::parse("plain.txt/child.txt").unwrap(),
            Destination::Mount {
                mount_id: shares.guest_mount,
                path: RelativePath::parse("child.txt").unwrap(),
            },
            FileName::parse("child.txt").unwrap()
        ),
        Err(TransferError::PathRejected { .. })
    ));

    std::fs::create_dir_all(shares.guest_share.join("existing-dir")).unwrap();
    write_file(&shares.host_share.join("target.txt"), b"target");
    let offer = begin_download(&mut shares, "target.txt", "existing-dir");
    assert!(matches!(
        shares
            .pair
            .guest
            .accept_file(shares.pair.guest_session, offer),
        Err(TransferError::PathRejected { .. })
    ));

    let outside = shares.pair.base.path().join("outside-secret.txt");
    write_file(&outside, b"secret");
    let link = shares.host_share.join("link.txt");
    #[cfg(windows)]
    let created = std::os::windows::fs::symlink_file(&outside, &link);
    #[cfg(not(windows))]
    let created = std::os::unix::fs::symlink(&outside, &link);
    if created.is_ok() {
        assert!(matches!(
            shares.pair.host.begin_send(
                shares.pair.host_session,
                shares.host_mount,
                RelativePath::parse("link.txt").unwrap(),
                Destination::Mount {
                    mount_id: shares.guest_mount,
                    path: RelativePath::parse("link.txt").unwrap(),
                },
                FileName::parse("link.txt").unwrap()
            ),
            Err(TransferError::PathRejected { .. })
        ));
    } else {
        eprintln!(
            "symlink fixture unavailable (no privilege); OS link rejection covered by path unit test"
        );
    }
}

/// 乱序与长度错误立即中止，且不会留下目标文件。
#[test]
fn invalid_chunks_abort_without_commit() {
    let mut shares = shares();
    write_file(&shares.host_share.join("chunk.txt"), b"0123456789");
    let offer = begin_download(&mut shares, "chunk.txt", "chunk.txt");
    shares
        .pair
        .guest
        .accept_file(shares.pair.guest_session, offer.clone())
        .unwrap();
    let mut chunk = shares
        .pair
        .host
        .next_chunk(shares.pair.host_session, offer.transfer_id)
        .unwrap()
        .unwrap();
    chunk.seq = 1;
    assert!(matches!(
        shares
            .pair
            .guest
            .receive_chunk(shares.pair.guest_session, chunk),
        Err(TransferError::InvalidState { .. })
    ));
    assert!(matches!(
        shares
            .pair
            .guest
            .finish_file(shares.pair.guest_session, offer.transfer_id),
        Err(TransferError::TransferNotFound { .. })
    ));
    assert!(!shares.guest_share.join("chunk.txt").exists());

    write_file(&shares.host_share.join("bad-len.txt"), b"abcdef");
    let offer = begin_download(&mut shares, "bad-len.txt", "bad-len.txt");
    shares
        .pair
        .guest
        .accept_file(shares.pair.guest_session, offer.clone())
        .unwrap();
    let mut chunk = shares
        .pair
        .host
        .next_chunk(shares.pair.host_session, offer.transfer_id)
        .unwrap()
        .unwrap();
    let oversized = chunk.data.len() + 1;
    chunk.data = ChunkData::new(vec![0u8; oversized]);
    assert!(matches!(
        shares
            .pair
            .guest
            .receive_chunk(shares.pair.guest_session, chunk),
        Err(TransferError::InvalidInput { .. })
    ));
    assert!(!shares.guest_share.join("bad-len.txt").exists());
}

/// 摘要不符时删除暂存，不提交，也不保留失败传输。
#[test]
fn digest_mismatch_does_not_commit() {
    let mut shares = shares();
    write_file(&shares.host_share.join("digest.txt"), b"digest-content");
    let offer = begin_download(&mut shares, "digest.txt", "digest.txt");
    shares
        .pair
        .guest
        .accept_file(shares.pair.guest_session, offer.clone())
        .unwrap();
    let mut chunk = shares
        .pair
        .host
        .next_chunk(shares.pair.host_session, offer.transfer_id)
        .unwrap()
        .unwrap();
    let mut bytes = chunk.data.as_slice().to_vec();
    bytes[0] ^= 0xff;
    chunk.data = ChunkData::new(bytes);
    shares
        .pair
        .guest
        .receive_chunk(shares.pair.guest_session, chunk)
        .unwrap();
    shares
        .pair
        .host
        .finish_send(shares.pair.host_session, offer.transfer_id)
        .unwrap();
    assert!(matches!(
        shares
            .pair
            .guest
            .finish_file(shares.pair.guest_session, offer.transfer_id),
        Err(TransferError::DigestMismatch)
    ));
    assert!(!shares.guest_share.join("digest.txt").exists());
    assert_eq!(count_files(&shares.pair.guest_staging), 0);
    assert!(matches!(
        shares
            .pair
            .guest
            .finish_file(shares.pair.guest_session, offer.transfer_id),
        Err(TransferError::TransferNotFound { .. })
    ));
}

/// 取消删除暂存且不提交；之后用新传输重试可以成功。
#[test]
fn cancel_discards_partial_and_retry_succeeds() {
    let mut shares = shares();
    write_file(&shares.host_share.join("cancel.txt"), b"cancel-content");
    let offer = begin_download(&mut shares, "cancel.txt", "cancel.txt");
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
    let report = shares
        .pair
        .guest
        .cancel_file(shares.pair.guest_session, offer.transfer_id)
        .unwrap();
    assert!(report.cancelled);
    assert_eq!(report.removed_staging, 1);
    assert!(!shares.guest_share.join("cancel.txt").exists());
    assert!(matches!(
        shares
            .pair
            .guest
            .finish_file(shares.pair.guest_session, offer.transfer_id),
        Err(TransferError::TransferNotFound { .. })
    ));

    let retry = begin_download(&mut shares, "cancel.txt", "cancel.txt");
    shares
        .pair
        .guest
        .accept_file(shares.pair.guest_session, retry.clone())
        .unwrap();
    drive_transfer(
        &mut shares.pair.host,
        shares.pair.host_session,
        &mut shares.pair.guest,
        shares.pair.guest_session,
        retry.transfer_id,
    );
    assert_eq!(
        std::fs::read(shares.guest_share.join("cancel.txt")).unwrap(),
        b"cancel-content"
    );
}

/// 传输中断保留暂存，续传点一致后继续，最终摘要正确。
#[test]
fn interruption_resumes_from_a_matching_point() {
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
    let body = vec![7u8; 10_000];
    write_file(&shares.host_share.join("resume.bin"), &body);
    let offer = begin_download(&mut shares, "resume.bin", "resume.bin");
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
    let point = shares
        .pair
        .guest
        .suspend_file(shares.pair.guest_session, offer.transfer_id)
        .unwrap();
    assert_eq!(point.received_bytes, 8192);
    assert_eq!(point.next_seq, 2);
    shares
        .pair
        .host
        .resume_send(shares.pair.host_session, offer.transfer_id, point)
        .unwrap();
    let resumed = shares
        .pair
        .guest
        .resume_file(shares.pair.guest_session, offer.transfer_id)
        .unwrap();
    assert_eq!(resumed, point);
    assert!(matches!(
        shares
            .pair
            .guest
            .resume_file(shares.pair.guest_session, offer.transfer_id),
        Err(TransferError::InvalidState { .. })
    ));
    loop {
        let chunk = shares
            .pair
            .host
            .next_chunk(shares.pair.host_session, offer.transfer_id)
            .unwrap();
        let Some(chunk) = chunk else {
            break;
        };
        shares
            .pair
            .guest
            .receive_chunk(shares.pair.guest_session, chunk)
            .unwrap();
    }
    shares
        .pair
        .host
        .finish_send(shares.pair.host_session, offer.transfer_id)
        .unwrap();
    let receipt = shares
        .pair
        .guest
        .finish_file(shares.pair.guest_session, offer.transfer_id)
        .unwrap();
    shares
        .pair
        .host
        .confirm_commit(shares.pair.host_session, receipt)
        .unwrap();
    assert_eq!(
        std::fs::read(shares.guest_share.join("resume.bin")).unwrap(),
        body
    );
}

/// 空文件也是合法传输：没有分块，提交后长度为 0。
#[test]
fn empty_file_is_transferred_and_committed() {
    let mut shares = shares();
    write_file(&shares.host_share.join("empty.txt"), b"");
    let offer = begin_download(&mut shares, "empty.txt", "empty.txt");
    shares
        .pair
        .guest
        .accept_file(shares.pair.guest_session, offer.clone())
        .unwrap();
    assert!(
        shares
            .pair
            .host
            .next_chunk(shares.pair.host_session, offer.transfer_id)
            .unwrap()
            .is_none()
    );
    shares
        .pair
        .host
        .finish_send(shares.pair.host_session, offer.transfer_id)
        .unwrap();
    let receipt = shares
        .pair
        .guest
        .finish_file(shares.pair.guest_session, offer.transfer_id)
        .unwrap();
    assert_eq!(receipt.byte_len, 0);
    shares
        .pair
        .host
        .confirm_commit(shares.pair.host_session, receipt)
        .unwrap();
    assert_eq!(
        std::fs::read(shares.guest_share.join("empty.txt")).unwrap(),
        b""
    );
}

/// 跨机器、旧代次和来源挂载越权必须拒绝。
#[test]
fn machine_generation_and_source_mount_are_bound() {
    let mut shares = shares();
    write_file(&shares.host_share.join("bound.txt"), b"bound");
    let offer = begin_download(&mut shares, "bound.txt", "bound.txt");

    let mut wrong_machine = offer.clone();
    wrong_machine.target.machine = Uuid::from_u128(0xcccc_cccc);
    assert!(matches!(
        shares
            .pair
            .guest
            .accept_file(shares.pair.guest_session, wrong_machine),
        Err(TransferError::MachineMismatch)
    ));

    let mut stale = offer.clone();
    stale.origin.generation = Generation::new(2).unwrap();
    assert!(matches!(
        shares
            .pair
            .guest
            .accept_file(shares.pair.guest_session, stale),
        Err(TransferError::GenerationMismatch)
    ));

    let mut wrong_session = offer.clone();
    wrong_session.session_id = Uuid::from_u128(0xdddd_dddd);
    assert!(matches!(
        shares
            .pair
            .guest
            .accept_file(shares.pair.guest_session, wrong_session),
        Err(TransferError::SessionMismatch)
    ));

    let guest_b = Uuid::from_u128(0xeeee_eeee);
    let host_b_session = shares
        .pair
        .host
        .open_session(
            support::grant(
                Uuid::from_u128(0xffff_ffff),
                shares.pair.host_machine,
                guest_b,
                Role::Host,
                all_capabilities(),
            ),
            SessionOptions::default(),
        )
        .unwrap();
    assert!(matches!(
        shares.pair.host.begin_send(
            host_b_session,
            shares.host_mount,
            RelativePath::parse("bound.txt").unwrap(),
            Destination::Mount {
                mount_id: shares.guest_mount,
                path: RelativePath::parse("bound.txt").unwrap(),
            },
            FileName::parse("bound.txt").unwrap()
        ),
        Err(TransferError::AccessDenied { .. })
    ));
}

/// 批准不可跨服务复用，确认请求只能消费一次，重复挂载被拒。
#[test]
fn mount_approvals_are_single_use_and_service_bound() {
    let mut shares = shares();
    let another_root = shares.pair.base.path().join("another-share");
    std::fs::create_dir(&another_root).unwrap();
    let request = shares
        .pair
        .host
        .request_mount(MountRequest::new(&another_root, shares.pair.guest_machine))
        .unwrap();
    let approval = shares
        .pair
        .host
        .confirm_mount(request, UserConfirmation::approve(request))
        .unwrap();
    assert!(matches!(
        shares
            .pair
            .host
            .confirm_mount(request, UserConfirmation::approve(request)),
        Err(TransferError::ApprovalInvalid { .. })
    ));

    let other_staging = shares.pair.base.path().join("other-staging");
    std::fs::create_dir(&other_staging).unwrap();
    let mut other = TransferService::new(taovm_transfer::ServiceConfig {
        staging_root: other_staging,
        limits: TransferLimits::default(),
    })
    .unwrap();
    assert!(matches!(
        other.add_mount(approval),
        Err(TransferError::ApprovalInvalid { .. })
    ));

    let request = shares
        .pair
        .host
        .request_mount(MountRequest::new(&another_root, shares.pair.guest_machine))
        .unwrap();
    let approval = shares
        .pair
        .host
        .confirm_mount(request, UserConfirmation::approve(request))
        .unwrap();
    shares.pair.host.add_mount(approval).unwrap();
    let request = shares
        .pair
        .host
        .request_mount(MountRequest::new(&another_root, shares.pair.guest_machine))
        .unwrap();
    let approval = shares
        .pair
        .host
        .confirm_mount(request, UserConfirmation::approve(request))
        .unwrap();
    assert!(matches!(
        shares.pair.host.add_mount(approval),
        Err(TransferError::AlreadyExists)
    ));
}

/// 断线保留共享挂载传输到恢复区；取消恢复会删除暂存且不产生目标文件。
#[test]
fn disconnect_retains_mount_transfer_until_cancelled() {
    let mut shares = shares();
    write_file(
        &shares.host_share.join("disconnect.txt"),
        b"disconnect-body",
    );
    let offer = begin_download(&mut shares, "disconnect.txt", "disconnect.txt");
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
    let report = shares
        .pair
        .guest
        .close_session(shares.pair.guest_session)
        .unwrap();
    assert_eq!(report.retained_recoverable_transfers, 1);
    assert_eq!(report.aborted_transfers, 0);
    assert_eq!(count_files(&shares.pair.guest_staging.join("sessions")), 0);
    // 恢复目录含 part 与服务写入的所有权标记，两个普通文件。
    assert_eq!(
        count_files(&shares.pair.guest_staging.join("recoverable")),
        2
    );
    assert!(!shares.guest_share.join("disconnect.txt").exists());

    let cancelled = shares
        .pair
        .guest
        .cancel_recoverable(offer.transfer_id)
        .unwrap();
    assert!(cancelled.cancelled);
    assert!(cancelled.removed_staging >= 1);
    assert_eq!(count_files(&shares.pair.guest_staging), 0);
    assert!(!shares.guest_share.join("disconnect.txt").exists());
}
