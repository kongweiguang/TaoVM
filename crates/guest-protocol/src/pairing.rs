// @author kongweiguang
//! 一次性配对窗口、转录与证明校验。
//!
//! 安全语义：
//! - 凭证是短时、单次、内存持有的高熵令牌，持久层只出现配对记录；
//! - 每次配对尝试都消耗一次额度，成功即消费凭证；失败、过期与重放分别
//!   有稳定原因，便于界面提示而不暴露「凭证是否存在」；
//! - 证明同时绑定 TLS 通道与转录，跨会话、跨通道、跨机器都无法重放；
//! - 配对成功后立即关闭「允许未知证书握手」的宽限，避免授权后仍对外开放
//!   TLS 接受面；过期窗口只保留很短的诊断宽限，用于返回明确原因。

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use crate::crypto::PairingToken;
use crate::crypto::{
    GUEST_PROOF_DOMAIN, HOST_PROOF_DOMAIN, RunCredentialKey, TokenHash, pairing_proof,
    verify_pairing_proof,
};
use crate::error::{DenialReason, ProtocolError, ProtocolResult};
use crate::identity::PeerIdentity;
use crate::version::ProtocolVersion;

/// 配对策略：有效期与失败额度。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingPolicy {
    /// 窗口有效期，默认 3 分钟。
    pub ttl: Duration,
    /// 窗口内允许的失败次数，默认 5 次。
    pub max_attempts: u32,
}

impl Default for PairingPolicy {
    /// 默认值兼顾用户可读时间与在线猜测成本：3 分钟内最多 5 次失败。
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(180),
            max_attempts: 5,
        }
    }
}

/// 配对窗口对外的状态摘要，不含凭证本体。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PairingWindowInfo {
    /// 距离过期的毫秒数。
    pub expires_in_ms: u64,
    /// 剩余失败额度。
    pub attempts_left: u32,
}

/// 窗口关闭后仍接受未知证书的宽限期。
///
/// 只在窗口过期但尚未消费时使用，目的仅是让「凭证已过期」以明确原因返回；
/// 配对成功或失败额度用尽后立即清除，不再让未知证书进入握手。
const PAIRING_GRACE: Duration = Duration::from_secs(10);

/// 宿主侧内存中的配对窗口。
#[derive(Debug)]
struct PairingWindow {
    token: Option<PairingToken>,
    hash: TokenHash,
    target_machine_uuid: Uuid,
    expires_at: Instant,
    attempts_left: u32,
}

/// 宿主侧配对状态机。
#[derive(Debug, Default)]
pub struct PairingBook {
    window: Option<PairingWindow>,
    grace_until: Option<Instant>,
    consumed: bool,
    disarmed: bool,
}

impl PairingBook {
    /// 创建空配对状态。
    pub fn new() -> Self {
        Self::default()
    }

    /// 开启新窗口。
    ///
    /// 重新开启会立即作废旧凭证：用户点「重新生成」时旧码不能再被使用，
    /// 否则撤销动作只是表面生效。
    pub fn arm(
        &mut self,
        token: PairingToken,
        target_machine_uuid: Uuid,
        policy: PairingPolicy,
        now: Instant,
    ) -> ProtocolResult<PairingWindowInfo> {
        if target_machine_uuid.is_nil() {
            return Err(ProtocolError::InvalidInput {
                reason: "pairing target machine uuid must not be nil",
            });
        }
        if policy.ttl.is_zero() {
            return Err(ProtocolError::InvalidInput {
                reason: "pairing ttl must be positive",
            });
        }
        if policy.max_attempts == 0 {
            return Err(ProtocolError::InvalidInput {
                reason: "pairing attempts must be positive",
            });
        }
        let hash = token.hash();
        self.window = Some(PairingWindow {
            token: Some(token),
            hash,
            target_machine_uuid,
            expires_at: now + policy.ttl,
            attempts_left: policy.max_attempts,
        });
        self.grace_until = Some(now + policy.ttl + PAIRING_GRACE);
        self.consumed = false;
        self.disarmed = false;
        Ok(PairingWindowInfo {
            expires_in_ms: duration_ms(policy.ttl),
            attempts_left: policy.max_attempts,
        })
    }

    /// 关闭配对窗口，并丢弃内存中的凭证。
    pub fn disarm(&mut self) {
        self.window = None;
        self.grace_until = None;
        self.disarmed = true;
    }

    /// 判断当前是否允许按「配对模式」接受对端证书。
    ///
    /// 只看窗口是否存在、未消费、未过期且仍有额度；任何一项不满足都不应
    /// 让未知证书进入握手，避免把拒绝原因拖到应用层才暴露。
    pub fn is_open(&self, now: Instant) -> bool {
        self.window.as_ref().is_some_and(|window| {
            !self.consumed
                && window.attempts_left > 0
                && now < window.expires_at
                && window.token.is_some()
        })
    }

    /// 是否仍处于「允许未知证书完成握手」的诊断宽限期。
    ///
    /// 配对成功后必须为 false；过期窗口保留 10 秒，用于把 `pairing_expired`
    /// 明确返回给发起配对的来宾。
    pub(crate) fn allows_unknown_peer(&self, now: Instant) -> bool {
        !self.disarmed
            && !self.consumed
            && self.window.is_some()
            && self.grace_until.is_some_and(|until| now < until)
    }

    /// 窗口不可用时给出可区分的原因；窗口可用时返回 `None`。
    pub fn unavailable_reason(&self, now: Instant) -> Option<DenialReason> {
        if self.is_open(now) {
            return None;
        }
        if self.consumed {
            return Some(DenialReason::PairingAlreadyUsed);
        }
        let window = self.window.as_ref()?;
        if window.attempts_left == 0 {
            return Some(DenialReason::PairingAttemptsExhausted);
        }
        if now >= window.expires_at {
            return Some(DenialReason::PairingExpired);
        }
        Some(DenialReason::PairingNotArmed)
    }

    /// 返回窗口摘要，供宿主界面显示倒计时与剩余次数。
    pub fn info(&self, now: Instant) -> Option<PairingWindowInfo> {
        let window = self.window.as_ref()?;
        if self.consumed {
            return None;
        }
        let remaining = window.expires_at.saturating_duration_since(now);
        if remaining.is_zero() {
            return None;
        }
        Some(PairingWindowInfo {
            expires_in_ms: duration_ms(remaining),
            attempts_left: window.attempts_left,
        })
    }

    /// 消耗一次失败额度，供格式错误或超长证明等前置校验失败使用。
    ///
    /// 以前只有 HMAC 不匹配才扣额度，畸形证明可以无限重试并反复占用宿主
    /// 解析资源。这里把“格式错误”也计入预算；额度用尽后立即清除宽限，
    /// 不再接受未知证书握手。
    pub fn consume_attempt(&mut self) -> u32 {
        let Some(window) = self.window.as_mut() else {
            return 0;
        };
        if self.consumed || window.attempts_left == 0 {
            return window.attempts_left;
        }
        window.attempts_left = window.attempts_left.saturating_sub(1);
        if window.attempts_left == 0 {
            self.grace_until = None;
            window.token = None;
        }
        window.attempts_left
    }
}

/// 配对成功后的双向确认与运行凭据包装密钥。
///
/// 包装密钥紧接在本窗口内由「凭证 + TLS exporter」派生，宿主只能在同一
/// 已认证通道上把本次运行秘密交给来宾；配对窗口一旦被消费就再也不能生成它，
/// 因此运行凭据不会变成一条可反复使用的旁路。
pub struct PairingConfirmation {
    /// 宿主方向证明，来宾用它反向确认对端持有同一凭证。
    pub host_proof: [u8; 32],
    /// 仅用于本通道密封运行秘密的包装密钥。
    pub credential_key: RunCredentialKey,
}

impl std::fmt::Debug for PairingConfirmation {
    /// 只显示「已确认」，不打印证明或包装密钥。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PairingConfirmation(«confirmed»)")
    }
}

impl PairingBook {
    /// 校验来宾证明并生成宿主确认。
    ///
    /// 返回的宿主证明让来宾反向确认「对端确实持有同一凭证」，从而完成
    /// 双向身份校验；失败时按固定原因拒绝，不区分令牌错误与证明错误。
    /// 运行凭据包装密钥只在成功时返回，保证失败尝试无法拿到任何开启运行密码的钥匙。
    pub fn verify_and_prove(
        &mut self,
        now: Instant,
        exporter: &[u8; 32],
        transcript: &[u8],
        machine_uuid: Uuid,
        received_guest_proof: &[u8],
    ) -> Result<PairingConfirmation, ProtocolError> {
        let window = self
            .window
            .as_mut()
            .ok_or(ProtocolError::Denied(DenialReason::PairingNotArmed))?;
        if window.target_machine_uuid != machine_uuid {
            return Err(ProtocolError::Denied(DenialReason::MachineIdentityMismatch));
        }
        if self.consumed {
            return Err(ProtocolError::Denied(DenialReason::PairingAlreadyUsed));
        }
        if now >= window.expires_at {
            return Err(ProtocolError::Denied(DenialReason::PairingExpired));
        }
        if window.attempts_left == 0 {
            return Err(ProtocolError::Denied(
                DenialReason::PairingAttemptsExhausted,
            ));
        }
        let Some(token) = window.token.as_ref() else {
            return Err(ProtocolError::Denied(DenialReason::PairingNotArmed));
        };

        let expected = pairing_proof(token, exporter, GUEST_PROOF_DOMAIN, transcript)?;
        if !verify_pairing_proof(&expected, received_guest_proof) {
            window.attempts_left = window.attempts_left.saturating_sub(1);
            if window.attempts_left == 0 {
                self.grace_until = None;
                window.token = None;
            }
            return Err(ProtocolError::Denied(DenialReason::PairingTokenMismatch));
        }

        let host_proof = pairing_proof(token, exporter, HOST_PROOF_DOMAIN, transcript)?;
        // 包装密钥必须在清除凭证之前派生：它是一道「仅本窗口、仅本通道」的
        // 限时钥匙，凭证被丢弃后不再可由宿主重建。
        let credential_key = RunCredentialKey::derive(token, exporter)?;
        window.token = None;
        window.attempts_left = 0;
        self.consumed = true;
        // 配对成功后立刻关闭未知证书接受面；后续连接只认已固定指纹。
        self.grace_until = None;
        Ok(PairingConfirmation {
            host_proof,
            credential_key,
        })
    }

    /// 校验令牌哈希是否仍与当前窗口一致（用于宿主自检，不参与线上判断）。
    pub fn token_hash_matches(&self, hash: &TokenHash) -> bool {
        self.window
            .as_ref()
            .is_some_and(|window| window.hash.matches(hash))
    }
}

/// 配对转录构造输入。
///
/// 字段与转录一一对应，使用结构体是为了让新增字段时两端编译期都能发现
/// 漏填，而不是依赖位置参数。
pub struct PairingTranscriptInput<'a> {
    /// 协商后的协议版本。
    pub protocol: ProtocolVersion,
    /// 本次配对的稳定标识。
    pub pairing_id: Uuid,
    /// 本次 TLS 会话标识。
    pub session_id: Uuid,
    /// 宿主身份声明。
    pub host: &'a PeerIdentity,
    /// 来宾身份声明。
    pub guest: &'a PeerIdentity,
    /// 宿主本次运行代次。
    pub host_generation: u64,
    /// 宿主随机数（十六进制）。
    pub host_nonce: &'a str,
    /// 来宾随机数（十六进制）。
    pub guest_nonce: &'a str,
    /// 协商后的能力名。
    pub capabilities: &'a [String],
}

/// 配对转录：双方必须构建出完全相同的字节序列。
///
/// 所有字段都是定长或有序集合，避免 JSON 对象顺序差异导致两端转录不一致；
/// 能力名在序列化前排序。转录不包含凭证、私钥或任意用户文本。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PairingTranscript {
    /// 协商后的协议版本。
    pub protocol: ProtocolVersion,
    /// 本次配对的稳定标识。
    pub pairing_id: Uuid,
    /// 本次 TLS 会话标识。
    pub session_id: Uuid,
    /// 宿主身份声明。
    pub host: PeerIdentity,
    /// 来宾身份声明。
    pub guest: PeerIdentity,
    /// 宿主本次运行代次。
    pub host_generation: u64,
    /// 宿主随机数（十六进制）。
    pub host_nonce: String,
    /// 来宾随机数（十六进制）。
    pub guest_nonce: String,
    /// 协商后的能力名，已排序。
    pub capabilities: Vec<String>,
}

impl PairingTranscript {
    /// 构造转录并排序能力名。
    pub fn new(input: PairingTranscriptInput<'_>) -> Self {
        let mut capabilities = input.capabilities.to_vec();
        capabilities.sort();
        capabilities.dedup();
        Self {
            protocol: input.protocol,
            pairing_id: input.pairing_id,
            session_id: input.session_id,
            host: input.host.clone(),
            guest: input.guest.clone(),
            host_generation: input.host_generation,
            host_nonce: input.host_nonce.to_owned(),
            guest_nonce: input.guest_nonce.to_owned(),
            capabilities,
        }
    }

    /// 序列化为确定性字节；序列化失败属于内部错误，不退回部分字节。
    pub fn to_bytes(&self) -> ProtocolResult<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| ProtocolError::Crypto {
            reason: "pairing transcript serialization failed",
        })
    }
}

/// 把时长转成毫秒并饱和，避免界面出现回绕的大数。
pub(crate) fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::Fingerprint;

    /// 构造最小转录，供窗口状态测试使用。
    fn transcript() -> Vec<u8> {
        let peer = PeerIdentity {
            machine_uuid: Uuid::from_u128(9),
            fingerprint: Fingerprint::from_hex(&"aa".repeat(32)).unwrap(),
        };
        PairingTranscript::new(PairingTranscriptInput {
            protocol: ProtocolVersion::new(3, 0),
            pairing_id: Uuid::from_u128(1),
            session_id: Uuid::from_u128(2),
            host: &peer,
            guest: &peer,
            host_generation: 3,
            host_nonce: &"11".repeat(32),
            guest_nonce: &"22".repeat(32),
            capabilities: &["pairing".to_owned()],
        })
        .to_bytes()
        .unwrap()
    }

    /// 成功配对必须消费凭证、关闭宽限，并拒绝重放。
    #[test]
    fn success_consumes_token_and_closes_grace() {
        let token = PairingToken::from_hex(&"33".repeat(32)).unwrap();
        let exporter = [0x44u8; 32];
        let bytes = transcript();
        let proof = pairing_proof(&token, &exporter, GUEST_PROOF_DOMAIN, &bytes).unwrap();
        let mut book = PairingBook::new();
        let now = Instant::now();
        book.arm(token, Uuid::from_u128(9), PairingPolicy::default(), now)
            .unwrap();
        assert!(book.allows_unknown_peer(now));
        assert!(
            book.verify_and_prove(now, &exporter, &bytes, Uuid::from_u128(9), &proof)
                .is_ok()
        );
        assert!(!book.allows_unknown_peer(now));
        assert!(matches!(
            book.verify_and_prove(now, &exporter, &bytes, Uuid::from_u128(9), &proof),
            Err(ProtocolError::Denied(DenialReason::PairingAlreadyUsed))
        ));
        assert!(!book.is_open(now));
    }

    /// 连续错误证明按额度拒绝，额度耗尽后即使凭证正确也不能再配对。
    #[test]
    fn failed_attempts_exhaust_window() {
        let token = PairingToken::from_hex(&"55".repeat(32)).unwrap();
        let exporter = [0x66u8; 32];
        let bytes = transcript();
        let good = pairing_proof(&token, &exporter, GUEST_PROOF_DOMAIN, &bytes).unwrap();
        let mut book = PairingBook::new();
        let now = Instant::now();
        book.arm(
            token,
            Uuid::from_u128(9),
            PairingPolicy {
                ttl: Duration::from_secs(60),
                max_attempts: 2,
            },
            now,
        )
        .unwrap();
        assert!(matches!(
            book.verify_and_prove(now, &exporter, &bytes, Uuid::from_u128(9), &[0u8; 32]),
            Err(ProtocolError::Denied(DenialReason::PairingTokenMismatch))
        ));
        assert!(matches!(
            book.verify_and_prove(now, &exporter, &bytes, Uuid::from_u128(9), &[1u8; 32]),
            Err(ProtocolError::Denied(DenialReason::PairingTokenMismatch))
        ));
        assert!(!book.allows_unknown_peer(now));
        assert!(matches!(
            book.verify_and_prove(now, &exporter, &bytes, Uuid::from_u128(9), &good),
            Err(ProtocolError::Denied(
                DenialReason::PairingAttemptsExhausted
            ))
        ));
    }

    /// 畸形证明也必须消耗额度，不能无限重试。
    #[test]
    fn malformed_proof_consumes_budget() {
        let token = PairingToken::from_hex(&"77".repeat(32)).unwrap();
        let mut book = PairingBook::new();
        let now = Instant::now();
        book.arm(
            token,
            Uuid::from_u128(9),
            PairingPolicy {
                ttl: Duration::from_secs(60),
                max_attempts: 2,
            },
            now,
        )
        .unwrap();
        assert_eq!(book.consume_attempt(), 1);
        assert!(book.is_open(now));
        assert_eq!(book.consume_attempt(), 0);
        assert!(!book.is_open(now));
        assert!(!book.allows_unknown_peer(now));
        assert!(matches!(
            book.unavailable_reason(now),
            Some(DenialReason::PairingAttemptsExhausted)
        ));
    }

    /// 过期后必须拒绝；诊断宽限只保留给“过期原因”返回。
    #[test]
    fn expired_window_is_rejected() {
        let token = PairingToken::from_hex(&"88".repeat(32)).unwrap();
        let exporter = [0x99u8; 32];
        let bytes = transcript();
        let proof = pairing_proof(&token, &exporter, GUEST_PROOF_DOMAIN, &bytes).unwrap();
        let mut book = PairingBook::new();
        let now = Instant::now();
        book.arm(
            token,
            Uuid::from_u128(9),
            PairingPolicy {
                ttl: Duration::from_millis(10),
                max_attempts: 3,
            },
            now,
        )
        .unwrap();
        let later = now + Duration::from_millis(20);
        assert!(!book.is_open(later));
        assert!(book.allows_unknown_peer(later));
        assert!(matches!(
            book.verify_and_prove(later, &exporter, &bytes, Uuid::from_u128(9), &proof),
            Err(ProtocolError::Denied(DenialReason::PairingExpired))
        ));
        let after_grace = now + Duration::from_secs(30);
        assert!(!book.allows_unknown_peer(after_grace));
    }

    /// 配对窗口必须绑定目标机器；不同 UUID 即使持有令牌也不能消费窗口。
    #[test]
    fn pairing_window_is_bound_to_target_machine() {
        let token = PairingToken::from_hex(&"ab".repeat(32)).unwrap();
        let exporter = [0xcd_u8; 32];
        let bytes = transcript();
        let proof = pairing_proof(&token, &exporter, GUEST_PROOF_DOMAIN, &bytes).unwrap();
        let mut book = PairingBook::new();
        let now = Instant::now();
        book.arm(token, Uuid::from_u128(9), PairingPolicy::default(), now)
            .unwrap();
        assert!(matches!(
            book.verify_and_prove(now, &exporter, &bytes, Uuid::from_u128(10), &proof),
            Err(ProtocolError::Denied(DenialReason::MachineIdentityMismatch))
        ));
        // 错误目标不消耗额度，目标机器仍可完成配对。
        assert!(book.is_open(now));
        assert!(
            book.verify_and_prove(now, &exporter, &bytes, Uuid::from_u128(9), &proof)
                .is_ok()
        );
    }

    /// 没开窗口时必须明确拒绝，而不是默认信任。
    #[test]
    fn unarmed_window_is_rejected() {
        let mut book = PairingBook::new();
        assert!(!book.allows_unknown_peer(Instant::now()));
        assert!(matches!(
            book.verify_and_prove(
                Instant::now(),
                &[0u8; 32],
                b"t",
                Uuid::from_u128(9),
                &[0u8; 32]
            ),
            Err(ProtocolError::Denied(DenialReason::PairingNotArmed))
        ));
    }
}
