// @author kongweiguang

//! Frame envelope: a fixed 64-byte header followed by tightly packed BGRA8.
//!
//! The header repeats the window identity and generation on every frame. The
//! control channel already bound a stream to a window, but repeating the facts
//! lets the host reject a frame whose sender drifted (recycled window number,
//! restarted helper, stale generation) without trusting the connection alone.
//! Parsing is zero-copy and validates every length before a caller can copy.

use crate::budget::{FrameBudget, MAX_FRAME_BYTES, MAX_PIXELS};
use crate::error::{ProtocolErrorCode, ProtocolResult, invalid};
use crate::ids::{Generation, StreamId};

/// Version of this frame envelope. Bumped only together with the control
/// protocol, because both channels are negotiated as one helper contract.
pub const FRAME_VERSION: u16 = 1;
/// Exact size of the header preceding pixel bytes.
pub const FRAME_HEADER_LEN: usize = 64;
/// Only BGRA8 is accepted in v1; adding a format requires a version bump.
pub const PIXEL_FORMAT_BGRA8: u8 = 1;
/// Bytes per pixel for the only supported format.
pub const BYTES_PER_PIXEL: u32 = 4;

/// Pixel layout of the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    Bgra8,
}

impl PixelFormat {
    /// 线上格式码；未知值一律拒绝，不做“按默认格式猜”的兼容。
    pub const fn code(self) -> u8 {
        match self {
            Self::Bgra8 => PIXEL_FORMAT_BGRA8,
        }
    }

    /// 从线上格式码恢复；未知格式返回错误。
    pub fn from_code(code: u8) -> ProtocolResult<Self> {
        match code {
            PIXEL_FORMAT_BGRA8 => Ok(Self::Bgra8),
            _ => Err(invalid(
                ProtocolErrorCode::UnsupportedPixelFormat,
                "只支持 BGRA8 帧",
            )),
        }
    }
}

/// Validated frame metadata. `Copy` lets a borrow travel with its header without
/// cloning the pixel slice or duplicating the validation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub generation: Generation,
    pub stream_id: StreamId,
    pub sequence: u64,
    pub window_id: u64,
    pub owner_pid: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub timestamp_micros: u64,
}

impl FrameHeader {
    /// 编码为固定长度头。所有字段按大端写入，两个平台不依赖本机字节序。
    pub fn encode(&self) -> [u8; FRAME_HEADER_LEN] {
        let mut bytes = [0_u8; FRAME_HEADER_LEN];
        bytes[0..2].copy_from_slice(&FRAME_VERSION.to_be_bytes());
        bytes[2] = PIXEL_FORMAT_BGRA8;
        bytes[3] = 0; // flags 保留，必须为 0
        bytes[4..12].copy_from_slice(&self.generation.get().to_be_bytes());
        bytes[12..20].copy_from_slice(&self.stream_id.get().to_be_bytes());
        bytes[20..28].copy_from_slice(&self.sequence.to_be_bytes());
        bytes[28..36].copy_from_slice(&self.window_id.to_be_bytes());
        bytes[36..40].copy_from_slice(&self.owner_pid.to_be_bytes());
        bytes[40..44].copy_from_slice(&self.width.to_be_bytes());
        bytes[44..48].copy_from_slice(&self.height.to_be_bytes());
        bytes[48..52].copy_from_slice(&self.stride.to_be_bytes());
        // 52..56 保留为 0
        bytes[56..64].copy_from_slice(&self.timestamp_micros.to_be_bytes());
        bytes
    }

    /// 解析并校验头部骨架。像素长度校验在 `parse_frame` 中完成，
    /// 因为只有那里知道预算上限。
    pub fn decode(bytes: &[u8]) -> ProtocolResult<Self> {
        if bytes.len() < FRAME_HEADER_LEN {
            return Err(invalid(
                ProtocolErrorCode::TruncatedPayload,
                format!("帧头不足 64 字节，实际 {}", bytes.len()),
            ));
        }
        let version = u16::from_be_bytes([bytes[0], bytes[1]]);
        if version != FRAME_VERSION {
            return Err(invalid(
                ProtocolErrorCode::UnsupportedVersion,
                format!("帧版本 {version}，期望 {FRAME_VERSION}"),
            ));
        }
        PixelFormat::from_code(bytes[2])?;
        if bytes[3] != 0 {
            return Err(invalid(
                ProtocolErrorCode::ReservedNotZero,
                "帧 flags 必须为 0",
            ));
        }
        let generation = Generation::new(be_u64(&bytes[4..12]))?;
        let stream_id = StreamId::new(be_u64(&bytes[12..20]))?;
        let sequence = be_u64(&bytes[20..28]);
        let window_id = be_u64(&bytes[28..36]);
        let owner_pid = be_u32(&bytes[36..40]);
        let width = be_u32(&bytes[40..44]);
        let height = be_u32(&bytes[44..48]);
        let stride = be_u32(&bytes[48..52]);
        let reserved = be_u32(&bytes[52..56]);
        if reserved != 0 {
            return Err(invalid(
                ProtocolErrorCode::ReservedNotZero,
                "帧头保留字段必须为 0",
            ));
        }
        let timestamp_micros = be_u64(&bytes[56..64]);
        if window_id == 0 || owner_pid == 0 {
            return Err(invalid(
                ProtocolErrorCode::InvalidWindow,
                "帧头窗口号与进程号必须大于 0",
            ));
        }
        if width == 0 || height == 0 {
            return Err(invalid(
                ProtocolErrorCode::FrameLengthMismatch,
                "帧宽高必须大于 0",
            ));
        }
        let expected_stride = width
            .checked_mul(BYTES_PER_PIXEL)
            .ok_or_else(|| invalid(ProtocolErrorCode::StrideMismatch, "行字节数乘法溢出"))?;
        if stride != expected_stride {
            return Err(invalid(
                ProtocolErrorCode::StrideMismatch,
                format!("stride {stride} 与宽度 {width} 不匹配"),
            ));
        }
        Ok(Self {
            generation,
            stream_id,
            sequence,
            window_id,
            owner_pid,
            width,
            height,
            stride,
            timestamp_micros,
        })
    }

    /// 像素字节数；调用前头部已通过长度与溢出检查。
    pub fn pixel_bytes(&self) -> usize {
        self.stride as usize * self.height as usize
    }

    /// 校验尺寸是否落在本次会话预算内。
    pub fn validate_within(&self, budget: &FrameBudget) -> ProtocolResult<()> {
        if self.width > budget.max_width || self.height > budget.max_height {
            return Err(invalid(
                ProtocolErrorCode::FrameTooLarge,
                format!(
                    "帧 {}×{} 超出预算 {}×{}",
                    self.width, self.height, budget.max_width, budget.max_height
                ),
            ));
        }
        let pixels = u64::from(self.width) * u64::from(self.height);
        if pixels > u64::from(MAX_PIXELS) {
            return Err(invalid(
                ProtocolErrorCode::FrameTooLarge,
                "帧像素数超过协议上限",
            ));
        }
        if self.pixel_bytes() > budget.max_bytes_per_frame as usize {
            return Err(invalid(
                ProtocolErrorCode::FrameTooLarge,
                format!(
                    "帧 {} 字节超出每帧预算 {}",
                    self.pixel_bytes(),
                    budget.max_bytes_per_frame
                ),
            ));
        }
        Ok(())
    }
}

/// Borrowed frame payload; copying is the caller's explicit choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameRef<'a> {
    pub header: FrameHeader,
    pub pixels: &'a [u8],
}

impl FrameRef<'_> {
    /// 复制为独立帧。仅在调用方确实要排队或上传时使用；
    /// 正常路径直接使用借用视图以避免一次大拷贝。
    pub fn to_owned(self) -> Frame {
        Frame {
            header: self.header,
            pixels: self.pixels.to_vec(),
        }
    }
}

/// Owned frame used by the host surface and by tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub header: FrameHeader,
    pub pixels: Vec<u8>,
}

impl Frame {
    /// 构造拥有型帧时再次检查长度，防止手工拼装的帧进入渲染路径。
    pub fn new(header: FrameHeader, pixels: Vec<u8>) -> ProtocolResult<Self> {
        if pixels.len() != header.pixel_bytes() {
            return Err(invalid(
                ProtocolErrorCode::FrameLengthMismatch,
                "像素长度与头部不一致",
            ));
        }
        Ok(Self { header, pixels })
    }

    /// 编码为完整帧消息负载（头部加像素），不做信封。
    pub fn payload(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(FRAME_HEADER_LEN + self.pixels.len());
        payload.extend_from_slice(&self.header.encode());
        payload.extend_from_slice(&self.pixels);
        payload
    }
}

/// Parse a complete frame payload with an explicit budget.
///
/// All checks run before returning a borrow, so a malformed length can never be
/// turned into an out-of-bounds slice or an unbounded allocation later.
pub fn parse_frame<'a>(payload: &'a [u8], budget: &FrameBudget) -> ProtocolResult<FrameRef<'a>> {
    let header = FrameHeader::decode(payload)?;
    header.validate_within(budget)?;
    let pixel_bytes = header.pixel_bytes();
    if pixel_bytes > MAX_FRAME_BYTES {
        return Err(invalid(
            ProtocolErrorCode::FrameTooLarge,
            "帧超过协议字节上限",
        ));
    }
    let expected = FRAME_HEADER_LEN
        .checked_add(pixel_bytes)
        .ok_or_else(|| invalid(ProtocolErrorCode::FrameLengthMismatch, "帧长度加法溢出"))?;
    if payload.len() != expected {
        return Err(invalid(
            ProtocolErrorCode::FrameLengthMismatch,
            format!("帧负载 {} 字节，期望 {expected}", payload.len()),
        ));
    }
    Ok(FrameRef {
        header,
        pixels: &payload[FRAME_HEADER_LEN..],
    })
}

/// Read a big-endian `u64` from a checked, exactly eight-byte slice.
fn be_u64(bytes: &[u8]) -> u64 {
    let mut raw = [0_u8; 8];
    raw.copy_from_slice(bytes);
    u64::from_be_bytes(raw)
}

/// Read a big-endian `u32` from a checked, exactly four-byte slice.
fn be_u32(bytes: &[u8]) -> u32 {
    let mut raw = [0_u8; 4];
    raw.copy_from_slice(bytes);
    u32::from_be_bytes(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a small valid header; tests vary one field at a time.
    fn header() -> FrameHeader {
        FrameHeader {
            generation: Generation::new(3).unwrap(),
            stream_id: StreamId::new(9).unwrap(),
            sequence: 1,
            window_id: 4242,
            owner_pid: 777,
            width: 8,
            height: 4,
            stride: 32,
            timestamp_micros: 1_000,
        }
    }

    /// A frame built at the boundary must round-trip header fields exactly;
    /// otherwise window identity would drift between capture and display.
    #[test]
    fn header_round_trips_identity_and_size() {
        let original = header();
        let decoded = FrameHeader::decode(&original.encode()).unwrap();
        assert_eq!(decoded, original);
    }

    /// The full payload length must equal header plus pixels. A shorter buffer
    /// is the classic way to make a renderer read past the end.
    #[test]
    fn parse_rejects_truncated_pixels() {
        let original = header();
        let mut payload = original.encode().to_vec();
        payload.extend_from_slice(&vec![0_u8; original.pixel_bytes() - 1]);
        let error = parse_frame(&payload, &FrameBudget::single_app()).unwrap_err();
        assert_eq!(error.code(), ProtocolErrorCode::FrameLengthMismatch);
    }

    /// A stride that disagrees with width×4 would make row copies shear the
    /// image; only tightly packed BGRA8 is accepted in v1.
    #[test]
    fn parse_rejects_unexpected_stride() {
        let original = header();
        let mut bytes = original.encode();
        bytes[48..52].copy_from_slice(&40_u32.to_be_bytes());
        assert_eq!(
            FrameHeader::decode(&bytes).unwrap_err().code(),
            ProtocolErrorCode::StrideMismatch
        );
    }

    /// Unknown versions and formats must fail instead of being interpreted with
    /// the v1 layout, which could expose uninitialized-looking pixels.
    #[test]
    fn parse_rejects_unknown_version_and_format() {
        let mut bytes = header().encode();
        bytes[0..2].copy_from_slice(&2_u16.to_be_bytes());
        assert_eq!(
            FrameHeader::decode(&bytes).unwrap_err().code(),
            ProtocolErrorCode::UnsupportedVersion
        );

        let mut bytes = header().encode();
        bytes[2] = 2;
        assert_eq!(
            FrameHeader::decode(&bytes).unwrap_err().code(),
            ProtocolErrorCode::UnsupportedPixelFormat
        );
    }

    /// Reserved bytes are a forward-compatibility hook, not free storage.
    /// Treating them as ignorable would let a future sender change meaning
    /// silently, so a non-zero value is rejected.
    #[test]
    fn parse_rejects_reserved_bits() {
        let mut bytes = header().encode();
        bytes[3] = 1;
        assert_eq!(
            FrameHeader::decode(&bytes).unwrap_err().code(),
            ProtocolErrorCode::ReservedNotZero
        );

        let mut bytes = header().encode();
        bytes[52] = 1;
        assert_eq!(
            FrameHeader::decode(&bytes).unwrap_err().code(),
            ProtocolErrorCode::ReservedNotZero
        );
    }

    /// A frame larger than the negotiated budget is rejected before any copy,
    /// even though it is internally consistent.
    #[test]
    fn parse_rejects_frame_above_budget() {
        let mut original = header();
        original.width = 8;
        original.height = 4;
        original.stride = 32;
        let mut payload = vec![0_u8; FRAME_HEADER_LEN + original.pixel_bytes()];
        payload[..FRAME_HEADER_LEN].copy_from_slice(&original.encode());
        let small_budget = FrameBudget {
            max_width: 4,
            ..FrameBudget::single_app()
        };
        let error = parse_frame(&payload, &small_budget).unwrap_err();
        assert_eq!(error.code(), ProtocolErrorCode::FrameTooLarge);
    }

    /// A frame that claims zero width must fail rather than produce an empty
    /// surface that the UI could mistake for a black window.
    #[test]
    fn parse_rejects_zero_dimensions() {
        let mut bytes = header().encode();
        bytes[44..48].copy_from_slice(&0_u32.to_be_bytes());
        assert_eq!(
            FrameHeader::decode(&bytes).unwrap_err().code(),
            ProtocolErrorCode::FrameLengthMismatch
        );
    }

    /// Owned construction repeats the length check; a caller cannot attach
    /// mismatched pixels to a valid header.
    #[test]
    fn owned_frame_requires_matching_pixels() {
        let original = header();
        assert!(Frame::new(original, vec![0; original.pixel_bytes()]).is_ok());
        assert!(Frame::new(original, vec![0; 3]).is_err());
    }

    /// A parsed borrow must expose exactly the pixels, with no extra bytes from
    /// the envelope; this guards the slice arithmetic.
    #[test]
    fn parsed_pixels_are_exactly_the_payload_tail() {
        let original = header();
        let pixels = vec![7_u8; original.pixel_bytes()];
        let mut payload = original.encode().to_vec();
        payload.extend_from_slice(&pixels);
        let parsed = parse_frame(&payload, &FrameBudget::single_app()).unwrap();
        assert_eq!(parsed.pixels, pixels.as_slice());
    }
}
