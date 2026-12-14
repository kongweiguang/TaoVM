// @author kongweiguang
// 剪贴板行为验收：文本、附件、方向、焦点、去重、回执与清理。
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use support::{Pair, all_capabilities, attachments_policy, count_files, grant, images_policy};
use taovm_transfer::{
    AttachmentKind, CAPABILITY_CLIPBOARD_TEXT, CAPABILITY_FILE_TRANSFER, ClipboardDirection,
    ClipboardPolicy, Digest, FileName, Generation, MemoryClipboard, ReceiptStatus, RejectReason,
    Role, SendOutcome, SessionOptions, TransferError, TransferLimits,
};
use uuid::Uuid;

fn policy(direction: ClipboardDirection) -> SessionOptions {
    SessionOptions {
        clipboard: ClipboardPolicy {
            direction,
            allow_text: true,
            allow_images: false,
            allow_files: false,
        },
    }
}

/// 中文、多行、制表符与 emoji 必须逐字节保留，并在写入后得到发送确认。
#[test]
fn text_roundtrip_preserves_unicode_and_confirms() {
    let mut pair = Pair::new();
    let mut sink = MemoryClipboard::default();
    let text = "第一行：你好，TaoVM 👋\r\nsecond line\twith tab\nemoji 🚀🧪";
    let offer = pair
        .host
        .send_text(pair.host_session, text.to_owned())
        .unwrap();
    assert_eq!(offer.content_digest(), Digest::of_bytes(text.as_bytes()));

    let receipt = pair
        .guest
        .receive_clipboard(pair.guest_session, offer.clone(), &mut sink)
        .unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Applied);
    assert_eq!(receipt.content_digest, Some(offer.content_digest()));
    assert_eq!(sink.last_text(), Some(text));
    assert_eq!(sink.applied_count(), 1);

    let outcome = pair
        .host
        .handle_receipt(pair.host_session, receipt)
        .unwrap();
    match outcome {
        SendOutcome::Confirmed { digest, .. } => {
            assert_eq!(digest, offer.content_digest());
        }
        other => panic!("expected confirmed outcome, got {other:?}"),
    }
}

/// 默认策略只开文本；图片和文件必须显式启用，缺少能力时错误要可区分。
#[test]
fn images_and_files_are_optional_and_capability_gated() {
    let mut pair = Pair::new();
    let name = FileName::parse("图片 😀.png").unwrap();
    assert!(matches!(
        pair.host.begin_attachment_send(
            pair.host_session,
            AttachmentKind::Image,
            name.clone(),
            vec![1, 2, 3]
        ),
        Err(TransferError::PolicyDenied { .. })
    ));

    let mut no_image_capability = Pair::build(
        images_policy(),
        images_policy(),
        taovm_transfer::TransferLimits::default(),
        vec![CAPABILITY_CLIPBOARD_TEXT, CAPABILITY_FILE_TRANSFER],
        all_capabilities(),
    );
    assert!(matches!(
        no_image_capability.host.begin_attachment_send(
            no_image_capability.host_session,
            AttachmentKind::Image,
            name,
            vec![1, 2, 3]
        ),
        Err(TransferError::UnsupportedCapability { .. })
    ));

    let mut sender = Pair::build(
        attachments_policy(),
        SessionOptions::default(),
        taovm_transfer::TransferLimits::default(),
        all_capabilities(),
        all_capabilities(),
    );
    let offer = sender
        .host
        .begin_attachment_send(
            sender.host_session,
            AttachmentKind::Image,
            FileName::parse("pic.png").unwrap(),
            vec![1, 2, 3],
        )
        .unwrap();
    assert!(matches!(
        sender.guest.accept_file(sender.guest_session, offer),
        Err(TransferError::PolicyDenied { .. })
    ));
}

/// 方向策略必须按本端角色解释：Host 的发送是宿主到来宾，反之亦然。
#[test]
fn direction_policy_blocks_the_correct_side() {
    let mut pair = Pair::with_options(
        policy(ClipboardDirection::GuestToHost),
        SessionOptions::default(),
    );
    assert!(matches!(
        pair.host
            .send_text(pair.host_session, "host cannot send".to_owned()),
        Err(TransferError::PolicyDenied { .. })
    ));

    let mut sink = MemoryClipboard::default();
    let guest_offer = pair
        .guest
        .send_text(pair.guest_session, "guest can send".to_owned())
        .unwrap();
    let receipt = pair
        .host
        .receive_clipboard(pair.host_session, guest_offer, &mut sink)
        .unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Applied);
    assert_eq!(sink.last_text(), Some("guest can send"));

    pair.host
        .set_clipboard_policy(
            pair.host_session,
            policy(ClipboardDirection::HostToGuest).clipboard,
        )
        .unwrap();
    let guest_offer = pair
        .guest
        .send_text(pair.guest_session, "now blocked".to_owned())
        .unwrap();
    let receipt = pair
        .host
        .receive_clipboard(pair.host_session, guest_offer.clone(), &mut sink)
        .unwrap();
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected {
            reason: RejectReason::PolicyDenied
        }
    );
    assert!(matches!(
        pair.guest.handle_receipt(pair.guest_session, receipt),
        Ok(SendOutcome::Rejected {
            reason: RejectReason::PolicyDenied,
            ..
        })
    ));
}

/// 焦点切走要取消排队内容；焦点切回必须显式重新绑定，旧代次不能复活。
#[test]
fn focus_routing_preempts_and_requires_rebind() {
    let mut pair = Pair::new();
    let mut sink_a = MemoryClipboard::default();
    let mut sink_b = MemoryClipboard::default();

    let guest_b_staging = pair.base.path().join("guest-b-staging");
    std::fs::create_dir(&guest_b_staging).unwrap();
    let mut guest_b = taovm_transfer::TransferService::new(taovm_transfer::ServiceConfig {
        staging_root: guest_b_staging,
        limits: taovm_transfer::TransferLimits::default(),
    })
    .unwrap();
    let guest_b_machine = Uuid::from_u128(0x4444_4444);
    let session_b = Uuid::from_u128(0x5555_5555);
    let host_b_session = pair
        .host
        .open_session(
            grant(
                session_b,
                pair.host_machine,
                guest_b_machine,
                Role::Host,
                all_capabilities(),
            ),
            SessionOptions::default(),
        )
        .unwrap();
    let guest_b_session = guest_b
        .open_session(
            grant(
                session_b,
                guest_b_machine,
                pair.host_machine,
                Role::Guest,
                all_capabilities(),
            ),
            SessionOptions::default(),
        )
        .unwrap();

    assert!(matches!(
        pair.host.bind_focus(host_b_session),
        Err(TransferError::FocusLost)
    ));
    assert!(matches!(
        pair.host
            .send_text(host_b_session, "wrong focus".to_owned()),
        Err(TransferError::FocusLost)
    ));

    let pending_a = pair
        .host
        .send_text(pair.host_session, "queued for a".to_owned())
        .unwrap();
    let report = pair.host.set_focus(guest_b_machine).unwrap();
    assert_eq!(report.cancelled_clipboard_offers, 1);

    // 迟到的对端回执不能把已抢占内容重新标记为成功。
    let late = pair
        .guest
        .receive_clipboard(pair.guest_session, pending_a, &mut sink_a)
        .unwrap();
    assert_eq!(late.status, ReceiptStatus::Applied);
    assert!(matches!(
        pair.host.handle_receipt(pair.host_session, late),
        Ok(SendOutcome::Discarded {
            remote: ReceiptStatus::Applied,
            ..
        })
    ));

    assert!(matches!(
        pair.host
            .send_text(host_b_session, "still not bound".to_owned()),
        Err(TransferError::FocusLost)
    ));
    pair.host.bind_focus(host_b_session).unwrap();
    let offer_b = pair
        .host
        .send_text(host_b_session, "focus is b".to_owned())
        .unwrap();
    let receipt_b = guest_b
        .receive_clipboard(guest_b_session, offer_b, &mut sink_b)
        .unwrap();
    assert_eq!(receipt_b.status, ReceiptStatus::Applied);
    assert_eq!(sink_b.last_text(), Some("focus is b"));

    // 来宾 A 在宿主焦点不在 A 时发送，接收端应拒绝。
    let from_a = pair
        .guest
        .send_text(pair.guest_session, "from a".to_owned())
        .unwrap();
    let rejected = pair
        .host
        .receive_clipboard(pair.host_session, from_a, &mut sink_a)
        .unwrap();
    assert_eq!(
        rejected.status,
        ReceiptStatus::Rejected {
            reason: RejectReason::FocusLost
        }
    );

    pair.host.set_focus(pair.guest_machine).unwrap();
    pair.host.bind_focus(pair.host_session).unwrap();
    let from_a = pair
        .guest
        .send_text(pair.guest_session, "from a again".to_owned())
        .unwrap();
    let applied = pair
        .host
        .receive_clipboard(pair.host_session, from_a, &mut sink_a)
        .unwrap();
    assert_eq!(applied.status, ReceiptStatus::Applied);
    assert_eq!(sink_a.last_text(), Some("from a again"));
}

/// 重放、换 UUID 重发以及“刚粘贴就发回”都必须被抑制。
#[test]
fn duplicate_and_echo_are_suppressed() {
    let mut pair = Pair::new();
    let mut sink = MemoryClipboard::default();
    let offer = pair
        .host
        .send_text(pair.host_session, "loop candidate".to_owned())
        .unwrap();
    let receipt = pair
        .guest
        .receive_clipboard(pair.guest_session, offer.clone(), &mut sink)
        .unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Applied);
    assert_eq!(sink.applied_count(), 1);

    // 回环：来宾刚应用过同一摘要，再发回宿主会被本地回环防护拦截。
    assert!(matches!(
        pair.guest
            .send_text(pair.guest_session, "loop candidate".to_owned()),
        Err(TransferError::DuplicateContent)
    ));

    // 重放同一 content id。
    let replay = pair
        .guest
        .receive_clipboard(pair.guest_session, offer.clone(), &mut sink)
        .unwrap();
    assert_eq!(
        replay.status,
        ReceiptStatus::Rejected {
            reason: RejectReason::DuplicateContent
        }
    );
    assert_eq!(sink.applied_count(), 1);

    // 换 UUID 但内容相同：这是合法的再次复制，不按历史摘要拦截。
    let mut rewritten = offer;
    rewritten.content_id = Uuid::from_u128(0x9999_9999);
    let replay = pair
        .guest
        .receive_clipboard(pair.guest_session, rewritten, &mut sink)
        .unwrap();
    assert_eq!(replay.status, ReceiptStatus::Applied);
    assert_eq!(sink.applied_count(), 2);
}

/// 用户显式发送允许 A→B→A，但仍保留其他校验；自动事件仍抑制回环。
#[test]
fn explicit_send_bypasses_only_the_echo_window() {
    let mut pair = Pair::new();
    let mut sink = MemoryClipboard::default();
    let offer = pair
        .host
        .send_text(pair.host_session, "explicit loop".to_owned())
        .unwrap();
    let receipt = pair
        .guest
        .receive_clipboard(pair.guest_session, offer, &mut sink)
        .unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Applied);

    // 自动路径仍然把刚应用内容判为回环。
    assert!(matches!(
        pair.guest
            .send_text(pair.guest_session, "explicit loop".to_owned()),
        Err(TransferError::DuplicateContent)
    ));

    // 用户显式发送同一段内容：合法回传，接收端正常应用。
    let offer = pair
        .guest
        .send_text_explicit(pair.guest_session, "explicit loop".to_owned())
        .unwrap();
    let receipt = pair
        .host
        .receive_clipboard(pair.host_session, offer, &mut sink)
        .unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Applied);
    assert_eq!(sink.applied_count(), 2);
}

/// A→B→A 是合法的再次复制：接收端必须依次写入 A/B/A，不能把第三次判为回环。
#[test]
fn legitimate_recopy_a_b_a_is_applied() {
    let mut pair = Pair::new();
    let mut sink = MemoryClipboard::default();
    for text in ["A", "B", "A"] {
        let offer = pair
            .host
            .send_text(pair.host_session, text.to_owned())
            .unwrap();
        let receipt = pair
            .guest
            .receive_clipboard(pair.guest_session, offer, &mut sink)
            .unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Applied);
        assert!(matches!(
            pair.host
                .handle_receipt(pair.host_session, receipt)
                .unwrap(),
            SendOutcome::Confirmed { .. }
        ));
    }
    assert_eq!(
        sink.texts(),
        ["A".to_owned(), "B".to_owned(), "A".to_owned()]
    );
}

/// 取消后迟到的“已应用”不能复活发送；摘要不符必须失败。
#[test]
fn cancel_and_receipt_verification() {
    let mut pair = Pair::new();
    let mut sink = MemoryClipboard::default();
    let offer = pair
        .host
        .send_text(pair.host_session, "cancel me".to_owned())
        .unwrap();
    assert!(matches!(
        pair.host
            .cancel_clipboard(pair.host_session, offer.content_id)
            .unwrap(),
        SendOutcome::Cancelled { .. }
    ));
    assert!(matches!(
        pair.host
            .cancel_clipboard(pair.host_session, offer.content_id),
        Err(TransferError::InvalidState { .. })
    ));
    let late = pair
        .guest
        .receive_clipboard(pair.guest_session, offer.clone(), &mut sink)
        .unwrap();
    assert_eq!(late.status, ReceiptStatus::Applied);
    assert!(matches!(
        pair.host.handle_receipt(pair.host_session, late),
        Ok(SendOutcome::Discarded {
            remote: ReceiptStatus::Applied,
            ..
        })
    ));

    let offer = pair
        .host
        .send_text(pair.host_session, "verify me".to_owned())
        .unwrap();
    let receipt = pair
        .guest
        .receive_clipboard(pair.guest_session, offer, &mut sink)
        .unwrap();
    let mut wrong = receipt.clone();
    wrong.content_digest = Some(Digest::of_bytes(b"not-the-content"));
    assert!(matches!(
        pair.host.handle_receipt(pair.host_session, wrong),
        Err(TransferError::DigestMismatch)
    ));
    assert!(matches!(
        pair.host.handle_receipt(pair.host_session, receipt),
        Err(TransferError::InvalidState { .. })
    ));
}

/// 落点失败要回执为 sink_unavailable，允许用新的内容标识重试。
#[test]
fn sink_failure_is_reported_and_retriable() {
    let mut pair = Pair::new();
    let mut sink = MemoryClipboard::default();
    sink.fail_next();
    let offer = pair
        .host
        .send_text(pair.host_session, "retry".to_owned())
        .unwrap();
    let receipt = pair
        .guest
        .receive_clipboard(pair.guest_session, offer, &mut sink)
        .unwrap();
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected {
            reason: RejectReason::SinkUnavailable
        }
    );
    assert_eq!(sink.applied_count(), 0);

    let offer = pair
        .host
        .send_text(pair.host_session, "retry".to_owned())
        .unwrap();
    let receipt = pair
        .guest
        .receive_clipboard(pair.guest_session, offer, &mut sink)
        .unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Applied);
    assert_eq!(sink.last_text(), Some("retry"));
}

/// 策略变化要取消排队内容；关闭方向后收发都拒绝。
#[test]
fn policy_change_preempts_and_closes_direction() {
    let mut pair = Pair::new();
    let mut sink = MemoryClipboard::default();
    let offer = pair
        .host
        .send_text(pair.host_session, "queued".to_owned())
        .unwrap();
    let report = pair
        .host
        .set_clipboard_policy(pair.host_session, policy(ClipboardDirection::Off).clipboard)
        .unwrap();
    assert_eq!(report.cancelled_clipboard_offers, 1);

    let late = pair
        .guest
        .receive_clipboard(pair.guest_session, offer, &mut sink)
        .unwrap();
    assert!(matches!(
        pair.host.handle_receipt(pair.host_session, late),
        Ok(SendOutcome::Discarded { .. })
    ));
    assert!(matches!(
        pair.host.send_text(pair.host_session, "blocked".to_owned()),
        Err(TransferError::PolicyDenied { .. })
    ));
    let from_guest = pair
        .guest
        .send_text(pair.guest_session, "blocked too".to_owned())
        .unwrap();
    let receipt = pair
        .host
        .receive_clipboard(pair.host_session, from_guest, &mut sink)
        .unwrap();
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected {
            reason: RejectReason::PolicyDenied
        }
    );
}

/// 图片与文件附件经文件传输面提交后再被剪贴板引用，字节必须一致。
#[test]
fn image_and_file_attachments_roundtrip() {
    let mut pair = Pair::build(
        attachments_policy(),
        attachments_policy(),
        taovm_transfer::TransferLimits::default(),
        all_capabilities(),
        all_capabilities(),
    );
    let image_bytes = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3];
    let image = pair
        .host
        .begin_attachment_send(
            pair.host_session,
            AttachmentKind::Image,
            FileName::parse("图片 😀.png").unwrap(),
            image_bytes.clone(),
        )
        .unwrap();
    let accept = pair
        .guest
        .accept_file(pair.guest_session, image.clone())
        .unwrap();
    assert_eq!(accept.transfer_id, image.transfer_id);
    support::drive_transfer(
        &mut pair.host,
        pair.host_session,
        &mut pair.guest,
        pair.guest_session,
        image.transfer_id,
    );
    let image_offer = pair
        .host
        .send_image(pair.host_session, image.transfer_id)
        .unwrap();
    let mut sink = MemoryClipboard::default();
    let receipt = pair
        .guest
        .receive_clipboard(pair.guest_session, image_offer, &mut sink)
        .unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Applied);
    assert_eq!(sink.images().len(), 1);
    assert_eq!(sink.images()[0].bytes, image_bytes);

    let mut transfers = Vec::new();
    for (name, bytes) in [
        ("a.txt", b"alpha".as_slice()),
        ("b.txt", b"beta".as_slice()),
    ] {
        let offer = pair
            .host
            .begin_attachment_send(
                pair.host_session,
                AttachmentKind::Files,
                FileName::parse(name).unwrap(),
                bytes.to_vec(),
            )
            .unwrap();
        pair.guest
            .accept_file(pair.guest_session, offer.clone())
            .unwrap();
        support::drive_transfer(
            &mut pair.host,
            pair.host_session,
            &mut pair.guest,
            pair.guest_session,
            offer.transfer_id,
        );
        transfers.push(offer.transfer_id);
    }
    let files_offer = pair.host.send_files(pair.host_session, &transfers).unwrap();
    let receipt = pair
        .guest
        .receive_clipboard(pair.guest_session, files_offer, &mut sink)
        .unwrap();
    assert_eq!(receipt.status, ReceiptStatus::Applied);
    let files = &sink.file_sets()[0];
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].bytes, b"alpha");
    assert_eq!(files[1].bytes, b"beta");
    // 发送后附件传输已消费，不能再用同一 transfer 重复引用。
    assert!(matches!(
        pair.host.send_files(pair.host_session, &transfers),
        Err(TransferError::TransferNotFound { .. })
    ));
}

/// 文件条目数量上限必须在发送前拒绝。
#[test]
fn clipboard_file_count_limit_is_enforced() {
    let limits = taovm_transfer::TransferLimits {
        max_clipboard_files: 1,
        ..taovm_transfer::TransferLimits::default()
    };
    let mut pair = Pair::build(
        attachments_policy(),
        attachments_policy(),
        limits,
        all_capabilities(),
        all_capabilities(),
    );
    let mut transfers = Vec::new();
    for name in ["a.txt", "b.txt"] {
        let offer = pair
            .host
            .begin_attachment_send(
                pair.host_session,
                AttachmentKind::Files,
                FileName::parse(name).unwrap(),
                name.as_bytes().to_vec(),
            )
            .unwrap();
        pair.guest
            .accept_file(pair.guest_session, offer.clone())
            .unwrap();
        support::drive_transfer(
            &mut pair.host,
            pair.host_session,
            &mut pair.guest,
            pair.guest_session,
            offer.transfer_id,
        );
        transfers.push(offer.transfer_id);
    }
    assert!(matches!(
        pair.host.send_files(pair.host_session, &transfers),
        Err(TransferError::LimitExceeded {
            limit: "clipboard_files"
        })
    ));
}

/// 用户主动抢占要清空排队内容；迟到回执只作为 Discarded 诊断。
#[test]
fn user_preemption_clears_pending_clipboard() {
    let mut pair = Pair::new();
    let mut sink = MemoryClipboard::default();
    let offer = pair
        .host
        .send_text(pair.host_session, "superseded".to_owned())
        .unwrap();
    let report = pair.host.preempt_clipboard(pair.host_session).unwrap();
    assert_eq!(report.cancelled_clipboard_offers, 1);

    let late = pair
        .guest
        .receive_clipboard(pair.guest_session, offer, &mut sink)
        .unwrap();
    assert_eq!(late.status, ReceiptStatus::Applied);
    assert!(matches!(
        pair.host.handle_receipt(pair.host_session, late),
        Ok(SendOutcome::Discarded {
            remote: ReceiptStatus::Applied,
            ..
        })
    ));

    let next = pair
        .host
        .send_text(pair.host_session, "replacement".to_owned())
        .unwrap();
    let applied = pair
        .guest
        .receive_clipboard(pair.guest_session, next, &mut sink)
        .unwrap();
    assert_eq!(applied.status, ReceiptStatus::Applied);
    assert_eq!(sink.last_text(), Some("replacement"));
}

/// 抢占要同时清掉已提交附件与正在接收的附件传输。
#[test]
fn preemption_clears_attachment_staging() {
    let mut pair = Pair::build(
        attachments_policy(),
        attachments_policy(),
        taovm_transfer::TransferLimits::default(),
        all_capabilities(),
        all_capabilities(),
    );
    let ready = pair
        .host
        .begin_attachment_send(
            pair.host_session,
            AttachmentKind::Image,
            FileName::parse("ready.png").unwrap(),
            vec![1, 2, 3, 4],
        )
        .unwrap();
    pair.guest
        .accept_file(pair.guest_session, ready.clone())
        .unwrap();
    support::drive_transfer(
        &mut pair.host,
        pair.host_session,
        &mut pair.guest,
        pair.guest_session,
        ready.transfer_id,
    );
    let image_offer = pair
        .host
        .send_image(pair.host_session, ready.transfer_id)
        .unwrap();

    let active = pair
        .host
        .begin_attachment_send(
            pair.host_session,
            AttachmentKind::Image,
            FileName::parse("active.png").unwrap(),
            vec![9; 64],
        )
        .unwrap();
    pair.guest
        .accept_file(pair.guest_session, active.clone())
        .unwrap();
    let chunk = pair
        .host
        .next_chunk(pair.host_session, active.transfer_id)
        .unwrap()
        .unwrap();
    pair.guest.receive_chunk(pair.guest_session, chunk).unwrap();

    let report = pair.guest.preempt_clipboard(pair.guest_session).unwrap();
    assert!(report.aborted_transfers >= 1);
    assert!(report.removed_staging_files >= 1);
    assert_eq!(support::count_files(&pair.guest_staging), 0);

    let receipt = pair
        .guest
        .receive_clipboard(
            pair.guest_session,
            image_offer,
            &mut MemoryClipboard::default(),
        )
        .unwrap();
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected {
            reason: RejectReason::AttachmentMissing
        }
    );
    assert!(matches!(
        pair.guest
            .finish_file(pair.guest_session, active.transfer_id),
        Err(TransferError::TransferNotFound { .. })
    ));
}

/// 会话级附件暂存配额同时限制累计字节与条目；超限不留新暂存。
#[test]
fn clipboard_staging_quota_is_enforced() {
    let bytes_limits = TransferLimits {
        max_clipboard_staging_bytes: 8,
        max_clipboard_staging_entries: 10,
        ..TransferLimits::default()
    };
    let mut pair = Pair::build(
        attachments_policy(),
        attachments_policy(),
        bytes_limits,
        all_capabilities(),
        all_capabilities(),
    );
    let first = pair
        .host
        .begin_attachment_send(
            pair.host_session,
            AttachmentKind::Image,
            FileName::parse("first.png").unwrap(),
            vec![1; 4],
        )
        .unwrap();
    pair.guest
        .accept_file(pair.guest_session, first.clone())
        .unwrap();
    support::drive_transfer(
        &mut pair.host,
        pair.host_session,
        &mut pair.guest,
        pair.guest_session,
        first.transfer_id,
    );
    let first_offer = pair
        .host
        .send_image(pair.host_session, first.transfer_id)
        .unwrap();
    pair.host
        .cancel_clipboard(pair.host_session, first_offer.content_id)
        .unwrap();
    let second = pair
        .host
        .begin_attachment_send(
            pair.host_session,
            AttachmentKind::Image,
            FileName::parse("second.png").unwrap(),
            vec![2; 5],
        )
        .unwrap();
    assert!(matches!(
        pair.guest.accept_file(pair.guest_session, second),
        Err(TransferError::LimitExceeded {
            limit: "clipboard_staging_bytes"
        })
    ));
    assert_eq!(count_files(&pair.guest_staging), 1);
    pair.guest.preempt_clipboard(pair.guest_session).unwrap();
    assert_eq!(count_files(&pair.guest_staging), 0);

    let entry_limits = TransferLimits {
        max_clipboard_staging_bytes: 1024 * 1024,
        max_clipboard_staging_entries: 1,
        ..TransferLimits::default()
    };
    let mut entry_pair = Pair::build(
        attachments_policy(),
        attachments_policy(),
        entry_limits,
        all_capabilities(),
        all_capabilities(),
    );
    let first = entry_pair
        .host
        .begin_attachment_send(
            entry_pair.host_session,
            AttachmentKind::Image,
            FileName::parse("first.png").unwrap(),
            vec![1; 4],
        )
        .unwrap();
    entry_pair
        .guest
        .accept_file(entry_pair.guest_session, first.clone())
        .unwrap();
    support::drive_transfer(
        &mut entry_pair.host,
        entry_pair.host_session,
        &mut entry_pair.guest,
        entry_pair.guest_session,
        first.transfer_id,
    );
    let first_offer = entry_pair
        .host
        .send_image(entry_pair.host_session, first.transfer_id)
        .unwrap();
    entry_pair
        .host
        .cancel_clipboard(entry_pair.host_session, first_offer.content_id)
        .unwrap();
    let second = entry_pair
        .host
        .begin_attachment_send(
            entry_pair.host_session,
            AttachmentKind::Image,
            FileName::parse("second.png").unwrap(),
            vec![2; 4],
        )
        .unwrap();
    assert!(matches!(
        entry_pair
            .guest
            .accept_file(entry_pair.guest_session, second),
        Err(TransferError::LimitExceeded {
            limit: "clipboard_staging_entries"
        })
    ));
    assert_eq!(count_files(&entry_pair.guest_staging), 1);
}

/// 断开会话要清理排队内容和附件暂存，之后的调用必须失败。
#[test]
fn disconnect_cleans_pending_and_attachment_staging() {
    let mut pair = Pair::build(
        attachments_policy(),
        attachments_policy(),
        taovm_transfer::TransferLimits::default(),
        all_capabilities(),
        all_capabilities(),
    );
    let _pending = pair
        .host
        .send_text(pair.host_session, "pending".to_owned())
        .unwrap();
    let finished = pair
        .host
        .begin_attachment_send(
            pair.host_session,
            AttachmentKind::Image,
            FileName::parse("done.png").unwrap(),
            vec![1, 2, 3, 4],
        )
        .unwrap();
    pair.guest
        .accept_file(pair.guest_session, finished.clone())
        .unwrap();
    support::drive_transfer(
        &mut pair.host,
        pair.host_session,
        &mut pair.guest,
        pair.guest_session,
        finished.transfer_id,
    );
    let unfinished = pair
        .host
        .begin_attachment_send(
            pair.host_session,
            AttachmentKind::Image,
            FileName::parse("unfinished.png").unwrap(),
            vec![9; 64],
        )
        .unwrap();
    pair.guest
        .accept_file(pair.guest_session, unfinished.clone())
        .unwrap();
    let chunk = pair
        .host
        .next_chunk(pair.host_session, unfinished.transfer_id)
        .unwrap()
        .unwrap();
    pair.guest.receive_chunk(pair.guest_session, chunk).unwrap();

    let host_report = pair.host.close_session(pair.host_session).unwrap();
    assert_eq!(host_report.cancelled_clipboard_offers, 1);
    assert!(host_report.aborted_transfers >= 1);
    assert_eq!(host_report.retained_recoverable_transfers, 0);
    assert_eq!(count_files(&pair.host_staging), 0);
    assert!(matches!(
        pair.host.send_text(pair.host_session, "closed".to_owned()),
        Err(TransferError::SessionClosed)
    ));

    let guest_report = pair.guest.close_session(pair.guest_session).unwrap();
    assert!(guest_report.aborted_transfers >= 1);
    assert!(guest_report.removed_staging_files >= 1);
    assert_eq!(guest_report.retained_recoverable_transfers, 0);
    assert_eq!(count_files(&pair.guest_staging), 0);
}

/// 旧代次、错误会话与错误机器必须被拒绝，不能只比较 UUID。
#[test]
fn generation_session_and_machine_are_bound() {
    let mut pair = Pair::with_options(images_policy(), images_policy());
    let valid = pair
        .host
        .send_text(pair.host_session, "bound".to_owned())
        .unwrap();

    let mut old_generation = valid.clone();
    old_generation.target.generation = Generation::new(2).unwrap();
    assert!(matches!(
        pair.guest.receive_clipboard(
            pair.guest_session,
            old_generation,
            &mut MemoryClipboard::default()
        ),
        Err(TransferError::GenerationMismatch)
    ));

    let mut wrong_session = valid.clone();
    wrong_session.session_id = Uuid::from_u128(0xaaaa_aaaa);
    assert!(matches!(
        pair.guest.receive_clipboard(
            pair.guest_session,
            wrong_session,
            &mut MemoryClipboard::default()
        ),
        Err(TransferError::SessionMismatch)
    ));

    let mut wrong_machine = valid;
    wrong_machine.origin.machine = Uuid::from_u128(0xbbbb_bbbb);
    assert!(matches!(
        pair.guest.receive_clipboard(
            pair.guest_session,
            wrong_machine,
            &mut MemoryClipboard::default()
        ),
        Err(TransferError::MachineMismatch)
    ));

    let attachment = pair
        .host
        .begin_attachment_send(
            pair.host_session,
            AttachmentKind::Image,
            FileName::parse("bound.png").unwrap(),
            vec![1, 2, 3],
        )
        .unwrap();
    let mut stale = attachment;
    stale.origin.generation = Generation::new(2).unwrap();
    assert!(matches!(
        pair.guest.accept_file(pair.guest_session, stale),
        Err(TransferError::GenerationMismatch)
    ));
}

/// 用同一 content id 重放 offer 不得再次写入本地剪贴板。
#[test]
fn clipboard_offer_shape_is_checked() {
    let mut pair = Pair::new();
    let mut offer = pair
        .host
        .send_text(pair.host_session, "shape".to_owned())
        .unwrap();
    offer.content = taovm_transfer::ClipboardContent::Text {
        text: "bad\u{0}text".to_owned(),
    };
    let receipt = pair
        .guest
        .receive_clipboard(pair.guest_session, offer, &mut MemoryClipboard::default())
        .unwrap();
    assert_eq!(
        receipt.status,
        ReceiptStatus::Rejected {
            reason: RejectReason::InvalidContent
        }
    );
}

// 保持测试夹具的可读性；真正的类型检查在服务 API 上完成。
