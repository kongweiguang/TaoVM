// @author kongweiguang
// 会话事实、线格式与帧上限验收。
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use serde_json::json;
use support::{Pair, all_capabilities, grant, images_policy};
use taovm_transfer::{
    AttachmentKind, ChunkAck, ChunkData, ClipboardContent, ClipboardOffer, Destination, FileChunk,
    FileName, FileOffer, Generation, MAX_CHUNK_BYTES, RelativePath, Role, SUPPORTED_PROTOCOL_MAJOR,
    SessionId, SessionOptions, TransferError,
};
use uuid::Uuid;

/// 会话事实必须拒绝 nil、同机、旧协议和非法能力名。
#[test]
fn session_grant_validation_is_strict() {
    let mut grant = support::grant(
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        Uuid::from_u128(3),
        Role::Host,
        all_capabilities(),
    );
    assert!(grant.validate().is_ok());

    grant.session_id = Uuid::nil();
    assert!(grant.validate().is_err());

    let same_machine = support::grant(
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        Uuid::from_u128(2),
        Role::Host,
        all_capabilities(),
    );
    assert!(same_machine.validate().is_err());

    let mut old_protocol = support::grant(
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        Uuid::from_u128(3),
        Role::Host,
        all_capabilities(),
    );
    old_protocol.protocol_major = 1;
    assert!(matches!(
        old_protocol.validate(),
        Err(TransferError::UnsupportedProtocol { .. })
    ));
    assert_eq!(SUPPORTED_PROTOCOL_MAJOR, 3);

    let mut bad_capability = support::grant(
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        Uuid::from_u128(3),
        Role::Host,
        vec!["Bad Name"],
    );
    assert!(bad_capability.validate().is_err());
    bad_capability.capabilities = vec!["pairing".to_owned(), "pairing".to_owned()];
    assert!(bad_capability.validate().is_err());
}

/// 重复打开同一会话必须失败；旧协议在建立会话前就被拒绝。
#[test]
fn duplicate_and_invalid_sessions_are_rejected() {
    let mut pair = Pair::new();
    let duplicate = support::grant(
        pair.session_uuid,
        pair.host_machine,
        pair.guest_machine,
        Role::Host,
        all_capabilities(),
    );
    assert!(matches!(
        pair.host.open_session(duplicate, SessionOptions::default()),
        Err(TransferError::GrantRejected { .. })
    ));

    let mut old = grant(
        Uuid::from_u128(0x9999),
        pair.host_machine,
        pair.guest_machine,
        Role::Host,
        all_capabilities(),
    );
    old.protocol_major = 1;
    assert!(matches!(
        pair.host.open_session(old, SessionOptions::default()),
        Err(TransferError::UnsupportedProtocol { .. })
    ));
}

/// 代次 0 与 nil 会话标识在反序列化阶段就拒绝，避免进入状态机。
#[test]
fn zero_generation_and_nil_session_are_rejected_on_wire() {
    assert!(serde_json::from_str::<Generation>("0").is_err());
    assert_eq!(serde_json::from_str::<Generation>("1").unwrap().get(), 1);
    assert!(serde_json::from_str::<SessionId>("\"00000000-0000-0000-0000-000000000000\"").is_err());
    assert!(serde_json::from_str::<SessionId>("\"11111111-1111-1111-1111-111111111111\"").is_ok());
}

/// 最大文本（含大量引号转义）必须仍能放进通道单帧，超限提前拒绝。
#[test]
fn maximum_text_offer_fits_the_frame() {
    let mut pair = Pair::new();
    let text = "\"".repeat(24 * 1024);
    let expected = taovm_transfer::Digest::of_bytes(text.as_bytes());
    let offer = pair
        .host
        .send_text(pair.host_session, text)
        .expect("maximum text should fit");
    let encoded = serde_json::to_vec(&offer).unwrap();
    assert!(
        encoded.len() <= 60 * 1024,
        "frame was {} bytes",
        encoded.len()
    );
    assert_eq!(offer.content_digest(), expected);

    let too_long = "a".repeat(24 * 1024 + 1);
    assert!(matches!(
        pair.host.send_text(pair.host_session, too_long),
        Err(TransferError::LimitExceeded {
            limit: "clipboard_text_bytes"
        })
    ));
}

/// 最大分块经 Base64 编码后仍小于 64 KiB，给 P12 传输层留出余量。
#[test]
fn maximum_chunk_frame_fits() {
    let chunk = FileChunk {
        session_id: Uuid::from_u128(1),
        transfer_id: Uuid::from_u128(2),
        seq: 0,
        data: ChunkData::new(vec![0u8; MAX_CHUNK_BYTES]),
    };
    let encoded = serde_json::to_vec(&chunk).unwrap();
    assert!(
        encoded.len() < 64 * 1024,
        "chunk frame was {} bytes",
        encoded.len()
    );
}

/// 线格式标签稳定，未知字段必须拒绝，防止旧端静默忽略新语义。
#[test]
fn wire_tags_and_unknown_fields_are_strict() {
    let destination = serde_json::to_value(Destination::Clipboard {
        attachment: AttachmentKind::Image,
    })
    .unwrap();
    assert_eq!(destination["type"], "clipboard");
    assert_eq!(destination["attachment"], "image");

    let unknown = json!({
        "session_id": "11111111-1111-1111-1111-111111111111",
        "transfer_id": "22222222-2222-2222-2222-222222222222",
        "seq": 0,
        "received_bytes": 1,
        "extra": true
    });
    assert!(serde_json::from_value::<ChunkAck>(unknown).is_err());

    let mut pair = Pair::build(
        images_policy(),
        images_policy(),
        taovm_transfer::TransferLimits::default(),
        all_capabilities(),
        all_capabilities(),
    );
    let offer = pair
        .host
        .begin_attachment_send(
            pair.host_session,
            AttachmentKind::Image,
            FileName::parse("pic.png").unwrap(),
            vec![1, 2, 3],
        )
        .unwrap();
    let mut value = serde_json::to_value(&offer).unwrap();
    value["extra"] = json!(1);
    assert!(serde_json::from_value::<FileOffer>(value).is_err());
}

/// 相对路径在反序列化时同样拒绝越界，不能绕过构造器。
#[test]
fn path_wire_validation_is_enforced() {
    assert!(serde_json::from_str::<RelativePath>("\"../evil\"").is_err());
    assert!(serde_json::from_str::<RelativePath>("\"a/../../evil\"").is_err());
    assert!(serde_json::from_str::<RelativePath>("\"a\\\\b\"").is_err());
    let path: RelativePath = serde_json::from_str("\"收件/报告.txt\"").unwrap();
    assert_eq!(path.as_str(), "收件/报告.txt");
    assert!(serde_json::from_str::<FileName>("\"a/b\"").is_err());
}

/// 内部标签枚举必须拒绝未知字段，版本升级不能被旧端静默忽略。
#[test]
fn internally_tagged_enums_reject_unknown_fields() {
    let digest = "00".repeat(32);
    let attachment = json!({
        "transfer_id": "22222222-2222-2222-2222-222222222222",
        "name": "a.txt",
        "byte_len": 1,
        "digest": digest,
    });
    for value in [
        json!({"kind": "text", "text": "x", "extra": 1}),
        json!({"kind": "image", "mime": "png", "attachment": attachment.clone(), "extra": 1}),
        json!({"kind": "files", "entries": [attachment], "extra": 1}),
    ] {
        assert!(serde_json::from_value::<ClipboardContent>(value).is_err());
    }
    for value in [
        json!({
            "type": "mount",
            "mount_id": "33333333-3333-3333-3333-333333333333",
            "path": "a.txt",
            "extra": 1
        }),
        json!({"type": "clipboard", "attachment": "image", "extra": 1}),
    ] {
        assert!(serde_json::from_value::<Destination>(value).is_err());
    }
    // 合法形状仍能往返，避免严格化误伤正常帧。
    let text = ClipboardContent::Text {
        text: "ok".to_owned(),
    };
    let value = serde_json::to_value(&text).unwrap();
    assert_eq!(
        serde_json::from_value::<ClipboardContent>(value).unwrap(),
        text
    );
    let destination = Destination::Clipboard {
        attachment: AttachmentKind::Image,
    };
    let value = serde_json::to_value(&destination).unwrap();
    assert_eq!(
        serde_json::from_value::<Destination>(value).unwrap(),
        destination
    );
}

/// 文本 offer 的 serde 形状保持稳定，供 P13 通道对接。
#[test]
fn clipboard_offer_shape_is_stable() {
    let mut pair = Pair::new();
    let offer: ClipboardOffer = pair
        .host
        .send_text(pair.host_session, "shape".to_owned())
        .unwrap();
    let value = serde_json::to_value(&offer).unwrap();
    assert_eq!(value["content"]["kind"], "text");
    assert_eq!(value["content"]["text"], "shape");
    assert!(value["origin"]["machine"].is_string());
    assert!(value["target"]["generation"].is_number());
}
