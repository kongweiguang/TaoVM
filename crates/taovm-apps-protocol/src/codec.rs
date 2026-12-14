// @author kongweiguang

//! Length-prefixed envelopes over a byte stream.
//!
//! Both channels share one envelope so a single reader can separate control
//! JSON from binary frames without a second connection: one kind byte, a
//! big-endian `u32` length, then the payload. The length is checked against the
//! kind's ceiling *before* allocation. This is what makes a hostile or buggy
//! helper unable to force unbounded memory, and it is why the frame path never
//! relies on the JSON control channel.
//!
//! The reader is synchronous and std-only: the helper and the host adapter can
//! drive it from their own threads, and unit tests can exercise truncation and
//! oversized lengths with an in-memory cursor.

use crate::budget::MAX_FRAME_BYTES;
use crate::error::{ProtocolErrorCode, ProtocolResult, invalid};
use crate::frame::{FRAME_HEADER_LEN, Frame, parse_frame};
use crate::message::{HelperRequest, HelperResponse, MAX_LIST_APPS, PROTOCOL_VERSION};
use std::io::{self, Read};

/// Envelope kind for a JSON control message.
pub const KIND_CONTROL: u8 = 0x01;
/// Envelope kind for a frame: 64-byte header plus pixels.
pub const KIND_FRAME: u8 = 0x02;
/// Bytes before the payload: kind plus a big-endian length.
pub const ENVELOPE_PREFIX_LEN: usize = 5;
/// Hard ceiling for one control payload.
pub const MAX_CONTROL_PAYLOAD: usize = 256 * 1024;
/// Hard ceiling for one frame payload, header included.
pub const MAX_FRAME_PAYLOAD: usize = MAX_FRAME_BYTES + FRAME_HEADER_LEN;

/// Which payload follows the envelope prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeKind {
    Control,
    Frame,
}

impl EnvelopeKind {
    /// 线上首字节；未知值直接拒绝，不尝试猜测后续消息类型。
    pub const fn code(self) -> u8 {
        match self {
            Self::Control => KIND_CONTROL,
            Self::Frame => KIND_FRAME,
        }
    }

    /// 从首字节恢复类型。
    pub fn from_code(code: u8) -> ProtocolResult<Self> {
        match code {
            KIND_CONTROL => Ok(Self::Control),
            KIND_FRAME => Ok(Self::Frame),
            _ => Err(invalid(
                ProtocolErrorCode::UnknownMessageKind,
                format!("未知信封类型 {code}"),
            )),
        }
    }

    /// 该类型允许的最大负载，读取端据此在分配前拒绝。
    pub const fn max_payload(self) -> usize {
        match self {
            Self::Control => MAX_CONTROL_PAYLOAD,
            Self::Frame => MAX_FRAME_PAYLOAD,
        }
    }
}

/// Borrowed view over one complete envelope already held in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    pub kind: EnvelopeKind,
    pub payload: &'a [u8],
}

/// Parse exactly one envelope from a buffer.
///
/// Trailing bytes are rejected instead of ignored: a stream parser that skips
/// them would silently desynchronize and could feed a later frame the wrong
/// header.
pub fn parse_envelope(buffer: &[u8]) -> ProtocolResult<Envelope<'_>> {
    if buffer.len() < ENVELOPE_PREFIX_LEN {
        return Err(invalid(
            ProtocolErrorCode::MalformedEnvelope,
            format!("信封不足 5 字节，实际 {}", buffer.len()),
        ));
    }
    let kind = EnvelopeKind::from_code(buffer[0])?;
    let declared = u32::from_be_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]) as usize;
    let available = buffer.len() - ENVELOPE_PREFIX_LEN;
    if declared != available {
        return Err(invalid(
            ProtocolErrorCode::TruncatedPayload,
            format!("声明 {declared} 字节，实际 {available} 字节"),
        ));
    }
    if declared > kind.max_payload() {
        return Err(invalid(
            ProtocolErrorCode::PayloadTooLarge,
            format!("负载 {declared} 字节超过上限 {}", kind.max_payload()),
        ));
    }
    Ok(Envelope {
        kind,
        payload: &buffer[ENVELOPE_PREFIX_LEN..],
    })
}

/// Build one envelope around an already bounded payload.
fn encode_envelope(kind: EnvelopeKind, payload: &[u8]) -> ProtocolResult<Vec<u8>> {
    if payload.len() > kind.max_payload() {
        return Err(invalid(
            ProtocolErrorCode::PayloadTooLarge,
            format!("负载 {} 字节超过上限", payload.len()),
        ));
    }
    let length = u32::try_from(payload.len()).map_err(|_| {
        invalid(
            ProtocolErrorCode::PayloadTooLarge,
            "负载长度超出 u32 表达范围",
        )
    })?;
    let mut buffer = Vec::with_capacity(ENVELOPE_PREFIX_LEN + payload.len());
    buffer.push(kind.code());
    buffer.extend_from_slice(&length.to_be_bytes());
    buffer.extend_from_slice(payload);
    Ok(buffer)
}

/// Encode a request with its control envelope.
pub fn encode_request(request: &HelperRequest) -> ProtocolResult<Vec<u8>> {
    request.validate()?;
    let json = serde_json::to_vec(request).map_err(|error| {
        invalid(
            ProtocolErrorCode::InvalidJson,
            format!("序列化失败: {error}"),
        )
    })?;
    encode_envelope(EnvelopeKind::Control, &json)
}

/// Encode a response with its control envelope.
pub fn encode_response(response: &HelperResponse) -> ProtocolResult<Vec<u8>> {
    response.validate()?;
    let json = serde_json::to_vec(response).map_err(|error| {
        invalid(
            ProtocolErrorCode::InvalidJson,
            format!("序列化失败: {error}"),
        )
    })?;
    encode_envelope(EnvelopeKind::Control, &json)
}

/// Decode a request body and re-validate its numeric ranges.
pub fn decode_request(payload: &[u8]) -> ProtocolResult<HelperRequest> {
    let request: HelperRequest = serde_json::from_slice(payload).map_err(|error| {
        invalid(
            ProtocolErrorCode::InvalidJson,
            format!("请求 JSON 无效: {error}"),
        )
    })?;
    request.validate()?;
    Ok(request)
}

/// Decode a response body and re-validate its bounds.
pub fn decode_response(payload: &[u8]) -> ProtocolResult<HelperResponse> {
    let response: HelperResponse = serde_json::from_slice(payload).map_err(|error| {
        invalid(
            ProtocolErrorCode::InvalidJson,
            format!("响应 JSON 无效: {error}"),
        )
    })?;
    response.validate()?;
    Ok(response)
}

/// Encode a frame message, including the 64-byte header and pixels.
pub fn encode_frame(frame: &Frame) -> ProtocolResult<Vec<u8>> {
    let payload = frame.payload();
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err(invalid(
            ProtocolErrorCode::FrameTooLarge,
            "帧负载超过协议上限",
        ));
    }
    encode_envelope(EnvelopeKind::Frame, &payload)
}

/// Decode one complete frame message buffer into a borrow.
pub fn decode_frame<'a>(
    envelope: Envelope<'a>,
    budget: &crate::budget::FrameBudget,
) -> ProtocolResult<crate::frame::FrameRef<'a>> {
    if envelope.kind != EnvelopeKind::Frame {
        return Err(invalid(ProtocolErrorCode::MalformedEnvelope, "期望帧信封"));
    }
    parse_frame(envelope.payload, budget)
}

/// Ceilings applied by the incremental reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadLimits {
    pub max_control: usize,
    pub max_frame: usize,
}

impl ReadLimits {
    /// 默认与控制协议硬上限一致；帧上限可按会话预算收紧。
    pub const fn protocol() -> Self {
        Self {
            max_control: MAX_CONTROL_PAYLOAD,
            max_frame: MAX_FRAME_PAYLOAD,
        }
    }

    /// 为一次会话生成更小的读取上限：帧不能超过预算加帧头。
    pub const fn for_budget(budget: &crate::budget::FrameBudget) -> Self {
        let frame = budget.max_bytes_per_frame as usize + FRAME_HEADER_LEN;
        Self {
            max_control: MAX_CONTROL_PAYLOAD,
            max_frame: if frame < MAX_FRAME_PAYLOAD {
                frame
            } else {
                MAX_FRAME_PAYLOAD
            },
        }
    }

    /// 读取前统一校验，防止预算被构造成越过协议上限。
    fn limit_for(self, kind: EnvelopeKind) -> usize {
        let configured = match kind {
            EnvelopeKind::Control => self.max_control,
            EnvelopeKind::Frame => self.max_frame,
        };
        configured.min(kind.max_payload())
    }
}

impl Default for ReadLimits {
    /// 默认采用协议上限；调用方应在会话建立后用 `for_budget` 收紧。
    fn default() -> Self {
        Self::protocol()
    }
}

/// One raw envelope read from a stream, payload owned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEnvelope {
    pub kind: EnvelopeKind,
    pub payload: Vec<u8>,
}

/// Read one envelope from `reader`, allocating only after the declared length
/// has been checked against `limits`.
///
/// Returns `Ok(None)` on a clean EOF at the envelope boundary. A partial prefix
/// or a short payload is an error, never a silently completed message.
pub fn read_envelope<R: Read>(
    reader: &mut R,
    limits: ReadLimits,
) -> io::Result<Option<RawEnvelope>> {
    let mut prefix = [0_u8; ENVELOPE_PREFIX_LEN];
    let mut read = 0_usize;
    while read < ENVELOPE_PREFIX_LEN {
        match reader.read(&mut prefix[read..]) {
            Ok(0) => {
                if read == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "信封前缀不完整",
                ));
            }
            Ok(count) => read += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    let kind = EnvelopeKind::from_code(prefix[0])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let declared = u32::from_be_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
    let limit = limits.limit_for(kind);
    if declared > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("负载 {declared} 字节超过读取上限 {limit}"),
        ));
    }
    let mut payload = vec![0_u8; declared];
    reader.read_exact(&mut payload)?;
    Ok(Some(RawEnvelope { kind, payload }))
}

/// Decode a raw control envelope as a request.
pub fn raw_request(raw: RawEnvelope) -> ProtocolResult<HelperRequest> {
    if raw.kind != EnvelopeKind::Control {
        return Err(invalid(
            ProtocolErrorCode::MalformedEnvelope,
            "期望控制信封",
        ));
    }
    decode_request(&raw.payload)
}

/// Decode a raw control envelope as a response.
pub fn raw_response(raw: RawEnvelope) -> ProtocolResult<HelperResponse> {
    if raw.kind != EnvelopeKind::Control {
        return Err(invalid(
            ProtocolErrorCode::MalformedEnvelope,
            "期望控制信封",
        ));
    }
    decode_response(&raw.payload)
}

/// Sanity check used by tests and integration adapters: the protocol version in
/// a welcome must match the host's version.
pub fn versions_compatible(helper: u16) -> bool {
    helper == PROTOCOL_VERSION
}

// A small compile-time assertion that the list ceiling fits the control
// envelope even for the largest realistic names. This keeps a future constant
// change from silently producing a response that can never be encoded.
const _: () = assert!(MAX_LIST_APPS as usize * 160 < MAX_CONTROL_PAYLOAD);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::FrameBudget;
    use crate::bundle::{AppDisplayName, BundleId};
    use crate::frame::FrameHeader;
    use crate::ids::{Generation, RequestId, StreamId};
    use crate::message::{HelperCapabilities, HelperErrorCode, HelperStage, HelperVersion};
    use crate::window::WindowRef;
    use std::io::Cursor;

    /// Allocates a non-zero request id for round-trip tests.
    fn request_id() -> RequestId {
        RequestId::new(1).unwrap()
    }

    /// Builds a synthetic window identity for capture messages.
    fn window() -> WindowRef {
        WindowRef::new(11, 22, BundleId::parse("com.apple.Safari").unwrap()).unwrap()
    }

    /// Every request variant must survive encode/decode. A single missing
    /// variant would break the real helper at the least convenient moment.
    #[test]
    fn every_request_round_trips() {
        let requests = vec![
            HelperRequest::Hello {
                protocol_version: PROTOCOL_VERSION,
                request_id: request_id(),
            },
            HelperRequest::ListApps {
                request_id: request_id(),
                limit: 64,
            },
            HelperRequest::ListWindows {
                request_id: request_id(),
                bundle_id: BundleId::parse("com.apple.Safari").unwrap(),
            },
            HelperRequest::Icon {
                request_id: request_id(),
                bundle_id: BundleId::parse("com.apple.finder").unwrap(),
                size: 64,
            },
            HelperRequest::Permissions {
                request_id: request_id(),
            },
            HelperRequest::OpenApp {
                request_id: request_id(),
                bundle_id: BundleId::parse("com.apple.TextEdit").unwrap(),
                mode: crate::message::OpenMode::DetachedWindow,
                focus_existing: true,
            },
            HelperRequest::StartCapture {
                request_id: request_id(),
                stream_id: StreamId::new(2).unwrap(),
                generation: Generation::new(1).unwrap(),
                window: window(),
                budget: FrameBudget::single_app(),
            },
            HelperRequest::StopCapture {
                request_id: request_id(),
                stream_id: StreamId::new(2).unwrap(),
            },
            HelperRequest::FocusWindow {
                request_id: request_id(),
                stream_id: StreamId::new(1).unwrap(),
                window: window(),
            },
            HelperRequest::Ping {
                request_id: request_id(),
            },
            HelperRequest::Shutdown {
                request_id: request_id(),
            },
        ];
        for request in requests {
            let bytes = encode_request(&request).unwrap();
            let envelope = parse_envelope(&bytes).unwrap();
            assert_eq!(envelope.kind, EnvelopeKind::Control);
            assert_eq!(decode_request(envelope.payload).unwrap(), request);
        }
    }

    /// Responses are the other half of the contract; the welcome and permission
    /// shapes are what the status component consumes first.
    #[test]
    fn core_responses_round_trip() {
        let responses = vec![
            HelperResponse::Welcome {
                request_id: request_id(),
                protocol_version: PROTOCOL_VERSION,
                helper_version: HelperVersion::parse("0.1.0-p17a").unwrap(),
                capabilities: HelperCapabilities::p17a(),
            },
            HelperResponse::Apps {
                request_id: request_id(),
                apps: vec![
                    crate::message::AppListEntry::new(
                        BundleId::parse("com.apple.finder").unwrap(),
                        AppDisplayName::parse("Finder").unwrap(),
                        true,
                        1,
                    )
                    .unwrap(),
                ],
                truncated: false,
            },
            HelperResponse::PermissionReport {
                request_id: request_id(),
                screen_recording: crate::permission::PermissionStatus::Granted,
                accessibility: crate::permission::PermissionStatus::NotDetermined,
            },
            HelperResponse::Windows {
                request_id: request_id(),
                bundle_id: BundleId::parse("com.apple.Safari").unwrap(),
                windows: vec![window()],
            },
            HelperResponse::Error {
                request_id: Some(request_id()),
                stream_id: None,
                code: HelperErrorCode::WindowIdentityMismatch,
                stage: HelperStage::Capture,
            },
        ];
        for response in responses {
            let bytes = encode_response(&response).unwrap();
            let envelope = parse_envelope(&bytes).unwrap();
            assert_eq!(decode_response(envelope.payload).unwrap(), response);
        }
    }

    /// A declared length larger than the kind's ceiling must be rejected by the
    /// reader before it allocates; this is the main memory-safety property.
    #[test]
    fn reader_rejects_oversized_length_before_allocating() {
        let mut bytes = vec![KIND_CONTROL, 0, 0, 0, 0];
        let oversized = (MAX_CONTROL_PAYLOAD + 1) as u32;
        bytes[1..5].copy_from_slice(&oversized.to_be_bytes());
        let error = read_envelope(&mut Cursor::new(bytes), ReadLimits::default()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    /// A truncated payload is an error. Returning a short buffer would let the
    /// JSON decoder see a different, attacker-chosen message.
    #[test]
    fn reader_rejects_truncated_payload() {
        let mut bytes = vec![KIND_CONTROL, 0, 0, 0, 10];
        bytes.extend_from_slice(b"{\"a\":1}");
        let error = read_envelope(&mut Cursor::new(bytes), ReadLimits::default()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    /// A clean EOF between messages ends the loop; a partial prefix is not EOF.
    #[test]
    fn reader_distinguishes_clean_eof_from_partial_prefix() {
        let mut empty = Cursor::new(Vec::new());
        assert!(
            read_envelope(&mut empty, ReadLimits::default())
                .unwrap()
                .is_none()
        );
        let mut partial = Cursor::new(vec![KIND_CONTROL, 0]);
        assert!(
            read_envelope(&mut partial, ReadLimits::default())
                .unwrap_err()
                .kind()
                == io::ErrorKind::UnexpectedEof
        );
    }

    /// Two envelopes on one stream must be read in order with no leakage
    /// between them; this is the core of multiplexing control and frames.
    #[test]
    fn reader_reads_consecutive_envelopes_in_order() {
        let first = encode_request(&HelperRequest::Ping {
            request_id: RequestId::new(1).unwrap(),
        })
        .unwrap();
        let second = encode_request(&HelperRequest::ListApps {
            request_id: RequestId::new(2).unwrap(),
            limit: 8,
        })
        .unwrap();
        let mut stream = Cursor::new([first, second].concat());
        let one = read_envelope(&mut stream, ReadLimits::default())
            .unwrap()
            .unwrap();
        let two = read_envelope(&mut stream, ReadLimits::default())
            .unwrap()
            .unwrap();
        assert_eq!(
            raw_request(one).unwrap(),
            HelperRequest::Ping {
                request_id: RequestId::new(1).unwrap()
            }
        );
        assert_eq!(
            raw_request(two).unwrap(),
            HelperRequest::ListApps {
                request_id: RequestId::new(2).unwrap(),
                limit: 8
            }
        );
    }

    /// A frame can share the same stream; its envelope kind tells the reader to
    /// hand the payload to the frame parser instead of JSON.
    #[test]
    fn frame_envelope_is_separate_from_control() {
        let header = FrameHeader {
            generation: Generation::new(1).unwrap(),
            stream_id: StreamId::new(1).unwrap(),
            sequence: 0,
            window_id: 5,
            owner_pid: 6,
            width: 4,
            height: 4,
            stride: 16,
            timestamp_micros: 1,
        };
        let frame = Frame::new(header, vec![0_u8; 64]).unwrap();
        let bytes = encode_frame(&frame).unwrap();
        let envelope = parse_envelope(&bytes).unwrap();
        assert_eq!(envelope.kind, EnvelopeKind::Frame);
        let parsed = decode_frame(envelope, &FrameBudget::single_app()).unwrap();
        assert_eq!(parsed.header, frame.header);

        let mut stream = Cursor::new(bytes);
        let raw = read_envelope(&mut stream, ReadLimits::default())
            .unwrap()
            .unwrap();
        assert_eq!(raw.kind, EnvelopeKind::Frame);
        assert!(raw_response(raw).is_err());
    }

    /// Unknown JSON message types must be rejected rather than becoming a
    /// default request; the protocol has no "best effort" branch.
    #[test]
    fn decode_rejects_unknown_message_type() {
        let bytes = br#"{"type":"run_shell","request_id":1}"#;
        assert!(decode_request(bytes).is_err());
    }

    /// Trailing bytes after a declared envelope indicate desynchronization and
    /// must fail instead of being dropped.
    #[test]
    fn parse_rejects_trailing_bytes() {
        let mut bytes = encode_request(&HelperRequest::Ping {
            request_id: RequestId::new(1).unwrap(),
        })
        .unwrap();
        bytes.push(0);
        assert_eq!(
            parse_envelope(&bytes).unwrap_err().code(),
            ProtocolErrorCode::TruncatedPayload
        );
    }

    /// Read limits can be narrowed to the negotiated frame budget, which keeps a
    /// 64 MiB protocol ceiling from being allocated for an 8 MiB session.
    #[test]
    fn budget_narrows_frame_read_limit() {
        let budget = FrameBudget::single_app();
        let limits = ReadLimits::for_budget(&budget);
        assert_eq!(
            limits.max_frame,
            budget.max_bytes_per_frame as usize + FRAME_HEADER_LEN
        );
        assert!(limits.max_frame < MAX_FRAME_PAYLOAD);
    }

    /// Version handling is explicit: a helper speaking another version is a
    /// mismatch to report, not a reason to reinterpret bytes.
    #[test]
    fn version_compatibility_is_exact() {
        assert!(versions_compatible(PROTOCOL_VERSION));
        assert!(!versions_compatible(PROTOCOL_VERSION + 1));
    }
}
