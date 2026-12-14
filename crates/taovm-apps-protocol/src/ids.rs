// @author kongweiguang

//! Scalar identifiers shared by the control channel and frame channel.
//!
//! These are newtypes on purpose. A stream id, a generation and a request id are
//! all `u64` on the wire but mean different things; mixing them up would let a
//! stale frame or a retried request address the wrong window. Zero is never a
//! valid identity, so a default-initialized value cannot silently match.

use crate::error::{ProtocolErrorCode, ProtocolResult, invalid};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Client-chosen correlation id for one request/response pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(u64);

impl RequestId {
    /// 拒绝 0，使“未设置”的状态无法被当作有效请求。
    pub fn new(value: u64) -> ProtocolResult<Self> {
        if value == 0 {
            return Err(invalid(
                ProtocolErrorCode::InvalidIdentifier,
                "request_id 必须大于 0",
            ));
        }
        Ok(Self(value))
    }

    /// 原始数值，用于日志与测试。
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// One proxy stream owned by the host window for a single guest window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(u64);

impl StreamId {
    /// 流标识由宿主分配；0 留给“没有流”，必须在边界处拒绝。
    pub fn new(value: u64) -> ProtocolResult<Self> {
        if value == 0 {
            return Err(invalid(
                ProtocolErrorCode::InvalidIdentifier,
                "stream_id 必须大于 0",
            ));
        }
        Ok(Self(value))
    }

    /// 原始数值。
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// One engine/guest-helper start. Frames from an older generation are stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Generation(u64);

impl Generation {
    /// 代次从 1 开始；0 表示尚未建立会话，不能携带任何帧。
    pub fn new(value: u64) -> ProtocolResult<Self> {
        if value == 0 {
            return Err(invalid(
                ProtocolErrorCode::InvalidIdentifier,
                "generation 必须大于 0",
            ));
        }
        Ok(Self(value))
    }

    /// 会话重连时递增；溢出按错误处理而不是回绕，回绕会让旧帧重新变“新”。
    pub fn next(self) -> ProtocolResult<Self> {
        let next = self.0.checked_add(1).ok_or_else(|| {
            invalid(
                ProtocolErrorCode::InvalidIdentifier,
                "generation 已耗尽，必须重建会话",
            )
        })?;
        Self::new(next)
    }

    /// 原始数值。
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for Generation {
    /// 诊断文本需要同时看到代次与前缀，避免与 stream id 混淆。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "gen-{}", self.0)
    }
}

/// Strictly decodes a non-zero raw number; shared by all three newtypes so the
/// "zero is absent" rule cannot drift between them.
fn deserialize_nonzero<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    let value = u64::deserialize(deserializer)?;
    if value == 0 {
        return Err(serde::de::Error::custom(
            "identifier must be greater than zero",
        ));
    }
    Ok(value)
}

impl Serialize for RequestId {
    /// 线上是裸数字，避免多一层对象。
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.0)
    }
}

impl Serialize for StreamId {
    /// 线上是裸数字。
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.0)
    }
}

impl Serialize for Generation {
    /// 线上是裸数字。
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.0)
    }
}

impl<'de> Deserialize<'de> for RequestId {
    /// 反序列化复用非零校验。
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_nonzero(deserializer).map(Self)
    }
}

impl<'de> Deserialize<'de> for StreamId {
    /// 反序列化复用非零校验。
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_nonzero(deserializer).map(Self)
    }
}

impl<'de> Deserialize<'de> for Generation {
    /// 反序列化复用非零校验。
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_nonzero(deserializer).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Zero is the only value that means "absent"; accepting it would make a
    /// missing generation look like a valid one and let stale frames through.
    #[test]
    fn zero_is_never_a_valid_identifier() {
        assert!(RequestId::new(0).is_err());
        assert!(StreamId::new(0).is_err());
        assert!(Generation::new(0).is_err());
        assert!(RequestId::new(1).is_ok());
        assert!(StreamId::new(1).is_ok());
        assert!(Generation::new(1).is_ok());
    }

    /// The generation is the only counter that may advance, and it must fail
    /// closed at the numeric limit instead of wrapping back to an old value.
    #[test]
    fn generation_advances_and_refuses_to_wrap() {
        let first = Generation::new(1).unwrap();
        assert_eq!(first.next().unwrap().get(), 2);
        assert!(Generation::new(u64::MAX).unwrap().next().is_err());
    }

    /// JSON decoding must enforce the same non-zero rule as the constructors.
    #[test]
    fn json_decoding_rejects_zero() {
        assert!(serde_json::from_str::<StreamId>("0").is_err());
        assert!(serde_json::from_str::<StreamId>("7").is_ok());
        assert!(serde_json::from_str::<Generation>("0").is_err());
    }
}
