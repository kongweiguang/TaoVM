// @author kongweiguang

//! Protocol-level failures.
//!
//! Every variant is deliberately structural: messages carry stable reason codes
//! and bounded numbers, never guest file paths, window titles or free-form
//! strings. The host UI maps them to fixed user text, so an untrusted guest
//! cannot smuggle content into diagnostics through an error.

use std::fmt;

/// Stable machine-readable reason used by diagnostics and UI mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolErrorCode {
    UnsupportedVersion,
    MalformedEnvelope,
    UnknownMessageKind,
    PayloadTooLarge,
    TruncatedPayload,
    InvalidJson,
    InvalidBundleId,
    InvalidDisplayName,
    InvalidIdentifier,
    InvalidWindow,
    InvalidBudget,
    InvalidIcon,
    /// A bounded input event failed its range or character validation. It is a
    /// separate code so diagnostics can distinguish a bad gesture from a bad
    /// frame or icon without parsing free-form text.
    InvalidInputEvent,
    UnsupportedPixelFormat,
    FrameLengthMismatch,
    StrideMismatch,
    FrameTooLarge,
    ReservedNotZero,
    UnsupportedMessage,
}

impl ProtocolErrorCode {
    /// 稳定文本用于日志与 UI 映射；不随展示语言变化。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedVersion => "unsupported_version",
            Self::MalformedEnvelope => "malformed_envelope",
            Self::UnknownMessageKind => "unknown_message_kind",
            Self::PayloadTooLarge => "payload_too_large",
            Self::TruncatedPayload => "truncated_payload",
            Self::InvalidJson => "invalid_json",
            Self::InvalidBundleId => "invalid_bundle_id",
            Self::InvalidDisplayName => "invalid_display_name",
            Self::InvalidIdentifier => "invalid_identifier",
            Self::InvalidWindow => "invalid_window",
            Self::InvalidBudget => "invalid_budget",
            Self::InvalidIcon => "invalid_icon",
            Self::InvalidInputEvent => "invalid_input_event",
            Self::UnsupportedPixelFormat => "unsupported_pixel_format",
            Self::FrameLengthMismatch => "frame_length_mismatch",
            Self::StrideMismatch => "stride_mismatch",
            Self::FrameTooLarge => "frame_too_large",
            Self::ReservedNotZero => "reserved_not_zero",
            Self::UnsupportedMessage => "unsupported_message",
        }
    }
}

/// Protocol failure with a stable code and a bounded explanation.
///
/// The explanation never embeds the rejected payload; only lengths and numbers
/// are quoted. That keeps malformed guest input out of logs by construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError {
    code: ProtocolErrorCode,
    detail: String,
}

impl ProtocolError {
    /// 统一构造入口，保证每个错误都有可映射的稳定代码。
    pub fn new(code: ProtocolErrorCode, detail: impl Into<String>) -> Self {
        let detail = detail.into();
        // Defensive bound: callers pass constants, but a future call site must
        // not be able to turn an error into an unbounded log line.
        let detail = if detail.chars().count() > 160 {
            detail.chars().take(160).collect()
        } else {
            detail
        };
        Self { code, detail }
    }

    /// 只读错误码，供诊断与测试断言使用。
    pub const fn code(&self) -> ProtocolErrorCode {
        self.code
    }

    /// 错误详情只含结构信息；UI 不应直接展示给最终用户。
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for ProtocolError {
    /// 以「代码: 结构说明」输出，便于日志检索且不泄露来宾内容。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code.as_str(), self.detail)
    }
}

impl std::error::Error for ProtocolError {}

/// Crate-wide result alias; protocol APIs never panic on bad input.
pub type ProtocolResult<T> = std::result::Result<T, ProtocolError>;

/// Convenience constructor used across validation sites.
pub fn invalid(code: ProtocolErrorCode, detail: impl Into<String>) -> ProtocolError {
    ProtocolError::new(code, detail)
}
