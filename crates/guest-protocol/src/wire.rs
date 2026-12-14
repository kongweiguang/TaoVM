// @author kongweiguang
//! 线上消息与帧上限。
//!
//! 所有消息都是定长字段 + 有界列表，最大长度由 [`MAX_FRAME_BYTES`] 限制；
//! 消息不包含凭证、私钥或任意用户文本。字段名与原因码属于对外契约，
//! 变更需同步 `.updeng/docs/integrations` 中的对接说明。
//!
//! 协议 3.0 的关键变化：
//! - 来宾不再上报运行代次；宿主在挑战/接受中提供权威代次；
//! - 每个 Hello 携带当前运行绑定证明，秘密由宿主本次运行提供且不持久化；
//! - 机器 UUID 由宿主配置的目标约束，不接受客户端自选身份。

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::capability::CapabilityOffer;
use crate::crypto::from_hex;
use crate::error::{CloseReason, DenialReason, ProtocolError, ProtocolResult};
use crate::identity::{Fingerprint, PeerIdentity};
use crate::version::ProtocolRange;

/// TLS ALPN 标识；协议主版本变化必须同步升级，防止旧端误读新字段语义。
pub const ALPN_PROTOCOL: &[u8] = b"taovm-guest/3";

/// 单帧上限 64 KiB。配对与状态消息很小，上限主要防御恶意长度字段。
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

/// 应用数据负载上限（序列化后字节数）。
///
/// 给外层 JSON 帧头、转义与未来字段留出余量；传输层分块默认 16 KiB，
/// Base64 后仍远低于该值。超过上限在发送前拒绝，不依赖读端截断。
pub const MAX_APPLICATION_BYTES: usize = 48 * 1024;

/// 认证会话内的应用数据帧。
///
/// P12 只负责认证、大小上限与转发；具体 JSON 语义由数据面（剪贴板/文件）
/// 解释。未知字段仍被拒绝，避免不同实现静默忽略安全相关字段。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct DataFrame {
    /// 应用层 JSON 负载。
    pub payload: serde_json::Value,
}

/// 会话建立意图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Intent {
    /// 使用一次性凭证完成配对。
    Pair,
    /// 使用已固定的身份建立会话。
    Connect,
}

/// 校验宿主运行代次至少为 1。
///
/// 该值只由宿主配置/挑战/接受提供，不再接受来宾上报；0 表示宿主配置漏填。
pub fn validate_generation(generation: u64) -> ProtocolResult<()> {
    if generation == 0 {
        return Err(ProtocolError::InvalidInput {
            reason: "host runtime generation must be at least 1",
        });
    }
    Ok(())
}

/// 运行绑定证明的转录。
///
/// 由双方用同一字段顺序序列化；与 TLS exporter、运行秘密一起计算 HMAC。
/// 不包含运行秘密本身，也不包含任何持久身份私钥。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RunProofTranscript {
    /// 本次连接意图。
    pub intent: Intent,
    /// 来宾持久机器 UUID。
    pub machine_uuid: Uuid,
    /// 来宾随机数（64 位十六进制）。
    pub client_nonce: String,
}

impl RunProofTranscript {
    /// 序列化为确定性字节。
    pub fn to_bytes(&self) -> ProtocolResult<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| ProtocolError::Crypto {
            reason: "run proof transcript serialization failed",
        })
    }
}

/// 来宾首帧。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct Hello {
    /// 配对或连接。
    pub intent: Intent,
    /// 来宾支持的版本区间。
    pub versions: ProtocolRange,
    /// 来宾能力声明。
    pub capabilities: CapabilityOffer,
    /// 持久机器 UUID（必须等于宿主配置的目标）。
    pub machine_uuid: Uuid,
    /// 来宾证书指纹（必须与 TLS 客户端证书一致）。
    pub fingerprint: Fingerprint,
    /// 来宾随机数（64 位十六进制）。
    pub client_nonce: String,
    /// 当前运行绑定证明（64 位十六进制）。
    pub run_proof: String,
}

impl Hello {
    /// 校验不可信字段的结构与语义。
    ///
    /// 来宾不上报代次；旧客户端若携带 `generation` 字段会被未知字段拒绝。
    pub fn validate(&self) -> ProtocolResult<()> {
        self.versions.validate()?;
        if self.machine_uuid.is_nil() {
            return Err(ProtocolError::InvalidInput {
                reason: "machine uuid must not be nil",
            });
        }
        let nonce = from_hex(&self.client_nonce)?;
        if nonce.len() != 32 {
            return Err(ProtocolError::InvalidInput {
                reason: "client nonce must be 32 bytes",
            });
        }
        let proof = from_hex(&self.run_proof)?;
        if proof.len() != 32 {
            return Err(ProtocolError::InvalidInput {
                reason: "run proof must be 32 bytes",
            });
        }
        Ok(())
    }
}

/// 宿主配对挑战。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PairingChallenge {
    /// TLS 会话标识。
    pub session_id: Uuid,
    /// 配对标识，成功后写入双方记录。
    pub pairing_id: Uuid,
    /// 宿主持久身份声明。
    pub host: PeerIdentity,
    /// 宿主本次运行代次（权威值）。
    pub host_generation: u64,
    /// 宿主随机数（64 位十六进制）。
    pub host_nonce: String,
    /// 协商后的协议版本。
    pub protocol: crate::version::ProtocolVersion,
    /// 协商后的能力名，已排序。
    pub capabilities: Vec<String>,
    /// 距离窗口过期的毫秒数。
    pub expires_in_ms: u64,
}

impl PairingChallenge {
    /// 校验挑战字段，尤其是宿主代次、指纹与随机数长度。
    pub fn validate(&self) -> ProtocolResult<()> {
        if self.host.machine_uuid.is_nil() {
            return Err(ProtocolError::InvalidInput {
                reason: "host machine uuid must not be nil",
            });
        }
        validate_generation(self.host_generation)?;
        let nonce = from_hex(&self.host_nonce)?;
        if nonce.len() != 32 {
            return Err(ProtocolError::InvalidInput {
                reason: "host nonce must be 32 bytes",
            });
        }
        Ok(())
    }
}

/// 来宾令牌证明。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PairingProof {
    /// HMAC 证明（64 位十六进制）。
    pub guest_proof: String,
}

/// 宿主确认与配对记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PairingGrant {
    /// 与挑战一致的配对标识。
    pub pairing_id: Uuid,
    /// 宿主方向证明（64 位十六进制）。
    pub host_proof: String,
    /// 配对完成时间（Unix 毫秒），仅用于显示与记录，不参与信任判断。
    pub paired_at_unix_ms: u64,
    /// 宿主本次运行代次。
    pub host_generation: u64,
}

/// 来宾请求建立会话。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct SessionOpen {
    /// 已配对记录中的配对标识。
    pub pairing_id: Uuid,
    /// 持久机器 UUID，必须与证书及宿主目标一致。
    pub machine_uuid: Uuid,
    /// 来宾证书指纹，必须与证书一致。
    pub fingerprint: Fingerprint,
}

/// 宿主接受会话。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct SessionAccept {
    /// 会话标识。
    pub session_id: Uuid,
    /// 协商版本。
    pub protocol: crate::version::ProtocolVersion,
    /// 协商能力。
    pub capabilities: Vec<String>,
    /// 宿主持久身份声明。
    pub peer: PeerIdentity,
    /// 宿主本次运行代次（权威值）。
    pub host_generation: u64,
    /// 心跳间隔。
    pub heartbeat_interval_ms: u64,
    /// 静默超时。
    pub heartbeat_timeout_ms: u64,
}

impl SessionAccept {
    /// 校验心跳参数、代次与对端身份。
    pub fn validate(&self) -> ProtocolResult<()> {
        if self.peer.machine_uuid.is_nil() {
            return Err(ProtocolError::InvalidInput {
                reason: "host machine uuid must not be nil",
            });
        }
        validate_generation(self.host_generation)?;
        if !(50..=60_000).contains(&self.heartbeat_interval_ms) {
            return Err(ProtocolError::InvalidInput {
                reason: "heartbeat interval out of range",
            });
        }
        if self.heartbeat_timeout_ms <= self.heartbeat_interval_ms
            || self.heartbeat_timeout_ms > 300_000
        {
            return Err(ProtocolError::InvalidInput {
                reason: "heartbeat timeout out of range",
            });
        }
        Ok(())
    }
}

/// 宿主拒绝。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct SessionDenied {
    /// 稳定拒绝原因。
    pub reason: DenialReason,
    /// 建议的重试等待毫秒数；仅为提示，客户端仍需限制重试次数。
    pub retry_after_ms: Option<u64>,
}

/// 心跳请求。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct Ping {
    /// 单调序号，用于匹配响应。
    pub seq: u64,
}

/// 心跳响应。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct Pong {
    /// 对应请求序号。
    pub seq: u64,
}

/// 显式关闭。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct Close {
    /// 关闭原因。
    pub reason: CloseReason,
}

/// 来宾 → 宿主帧。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuestFrame {
    /// 首帧。
    Hello(Hello),
    /// 配对证明。
    PairingProof(PairingProof),
    /// 会话请求。
    SessionOpen(SessionOpen),
    /// 心跳。
    Ping(Ping),
    /// 关闭。
    Close(Close),
    /// 认证会话内的应用数据。
    Data(DataFrame),
}

/// 宿主 → 来宾帧。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostFrame {
    /// 配对挑战。
    PairingChallenge(PairingChallenge),
    /// 配对完成。
    PairingGrant(PairingGrant),
    /// 会话接受。
    SessionAccept(SessionAccept),
    /// 拒绝。
    SessionDenied(SessionDenied),
    /// 心跳响应。
    Pong(Pong),
    /// 关闭。
    Close(Close),
    /// 认证会话内的应用数据。
    Data(DataFrame),
}

/// 当前 Unix 毫秒时间戳；系统时间早于纪元时退化为 0，不 panic。
pub fn unix_ms_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 帧的 JSON 形状保持稳定，供对接文档与旧端解析。
    #[test]
    fn heartbeat_frame_shape_is_stable() {
        let frame = GuestFrame::Ping(Ping { seq: 7 });
        let json = serde_json::to_value(&frame).unwrap();
        assert_eq!(json["type"], "ping");
        assert_eq!(json["seq"], 7);
        let decoded: GuestFrame = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, frame);
    }

    /// 拒绝原因未知时由 `serde(other)` 兜底，旧端不会因新原因解析失败。
    #[test]
    fn unknown_denial_reason_is_tolerated() {
        let json = serde_json::json!({
            "type": "session_denied",
            "reason": "future_reason",
            "retry_after_ms": null
        });
        let frame: HostFrame = serde_json::from_value(json).unwrap();
        match frame {
            HostFrame::SessionDenied(denied) => {
                assert_eq!(denied.reason, DenialReason::Unknown);
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    /// 宿主代次 0 属于配置漏填，必须拒绝。
    #[test]
    fn host_generation_zero_is_rejected() {
        assert!(validate_generation(0).is_err());
        assert!(validate_generation(1).is_ok());
    }

    /// 旧客户端若试图上报代次，会被未知字段拒绝；来宾没有代次输入面。
    #[test]
    fn client_reported_generation_is_rejected() {
        let json = serde_json::json!({
            "type": "hello",
            "intent": "connect",
            "versions": {"min": {"major": 3, "minor": 0}, "max": {"major": 3, "minor": 0}},
            "capabilities": {"advertised": [], "required": []},
            "machine_uuid": "11111111-1111-4111-8111-111111111111",
            "generation": 18446744073709551615u64,
            "fingerprint": "aa".repeat(32),
            "client_nonce": "bb".repeat(32),
            "run_proof": "cc".repeat(32)
        });
        assert!(serde_json::from_value::<GuestFrame>(json).is_err());
    }

    /// 运行证明转录字段稳定，双方可独立重建。
    #[test]
    fn run_proof_transcript_is_stable() {
        let transcript = RunProofTranscript {
            intent: Intent::Connect,
            machine_uuid: Uuid::from_u128(1),
            client_nonce: "11".repeat(32),
        };
        let bytes = transcript.to_bytes().unwrap();
        let decoded: RunProofTranscript = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded, transcript);
    }
}
