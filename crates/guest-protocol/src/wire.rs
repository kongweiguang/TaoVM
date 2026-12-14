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
//!
//! 协议 3.2 的变化（无 SSH、无共享剪贴板的首次配对）：
//! - 首次配对的 Hello 可以**不带**运行证明：来宾此时还没有运行秘密；
//! - 配对确认帧携带一份用「一次性凭证 + TLS exporter」密封的运行秘密，
//!   来宾解出后只保存在内存，用于同一次运行内的重连；
//! - 登记是两阶段的：宿主先发确认帧，收到 `pairing_receipt` 并校验后才写入
//!   注册表并回 `pairing_committed`；3.1 端不认识这两个帧，已在协商阶段拒绝；
//! - `Connect` 仍然必须提交运行证明，配对本身不打开任何会话或数据面。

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
    ///
    /// 首次配对时来宾还没有运行秘密，因此可以为 `None`；宿主只在配对窗口内、
    /// 用一次性凭证证明代替它。`Connect` 意图必须携带它，或者携带 `refresh`
    /// 二选一：旧凭据已随宿主换代失效时，已配对设备用刷新证明换取**当前**
    /// 代次的运行凭据（P12i）。
    #[serde(default)]
    pub run_proof: Option<String>,
    /// 已配对设备的运行凭据刷新证明（仅在旧凭据失效时使用）。
    ///
    /// 刷新证明绑定本连接的 TLS exporter、客户端随机数与一次性尝试随机数：
    /// 旧进程或旧快照不能重放一份已经用过的证明。它本身不授权，宿主还必须
    /// 在本连接上收到单次确认回执并得到本机用户显式批准。它与 `run_proof` 互斥，
    /// 且只允许出现在 `Connect`。
    #[serde(default)]
    pub refresh: Option<RefreshProof>,
}

impl Hello {
    /// 校验不可信字段的结构与语义。
    ///
    /// 来宾不上报代次；旧客户端若携带 `generation` 字段会被未知字段拒绝。
    /// 运行证明与刷新证明是两条互斥的路径，但两者都只在应用层按意图校验；
    /// 这里只做形状检查，避免把“缺字段”与“证明错误”混成一个拒绝原因。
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
        if let Some(proof) = &self.run_proof {
            let proof = from_hex(proof)?;
            if proof.len() != 32 {
                return Err(ProtocolError::InvalidInput {
                    reason: "run proof must be 32 bytes",
                });
            }
        }
        if let Some(refresh) = &self.refresh {
            refresh.validate()?;
            if self.intent != Intent::Connect || self.run_proof.is_some() {
                return Err(ProtocolError::InvalidInput {
                    reason: "refresh proof is only valid for connect without a run proof",
                });
            }
        }
        if self.intent == Intent::Connect && self.run_proof.is_none() && self.refresh.is_none() {
            return Err(ProtocolError::InvalidInput {
                reason: "connect requires a run proof or a refresh proof",
            });
        }
        if self.intent == Intent::Pair && self.refresh.is_some() {
            return Err(ProtocolError::InvalidInput {
                reason: "pairing must not carry a refresh proof",
            });
        }
        Ok(())
    }
}

/// 已配对设备的运行凭据续接证明。
///
/// 签名覆盖领域前缀、连接意图、机器 UUID、客户端随机数、TLS exporter、
/// 一次性尝试随机数与（可选）宿主批准请求标识。抄走一份旧证明到另一条连接、
/// 另一个进程或回滚的快照上都验不过去；它 **不** 单独构成授权，
/// 宿主还要有用户对本请求的批准。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RefreshProof {
    /// 本次续接尝试的随机标识（64 位十六进制，32 字节）。
    ///
    /// 不用持久自增计数：计数只能拒绝“未前进”的旧状态，却挡不住持钥副本
    /// 把水位推高造成锁死，也不能代替用户授权。
    pub attempt_nonce: String,
    /// 宿主上一次返回的批准请求标识；首次请求为省略。
    #[serde(default)]
    pub request_id: Option<Uuid>,
    /// 身份私钥签名（ASN.1 DER 十六进制，约 70 字节）。
    pub signature: String,
}

impl RefreshProof {
    /// 一次性尝试随机数必须是 32 字节；签名长度限定在 DER ECDSA P-256 范围。
    pub fn validate(&self) -> ProtocolResult<()> {
        if from_hex(&self.attempt_nonce)?.len() != 32 {
            return Err(ProtocolError::InvalidInput {
                reason: "refresh attempt nonce must be 32 bytes",
            });
        }
        let signature = from_hex(&self.signature)?;
        if !(64..=80).contains(&signature.len()) {
            return Err(ProtocolError::InvalidInput {
                reason: "refresh signature must be 64..=80 bytes",
            });
        }
        Ok(())
    }
}

/// 宿主提示：本次续接需要本机用户批准。
///
/// `confirmation_code` 是给**来宾与宿主用户相互核对**的临时值（6 位数字），
/// 不是授权凭证：它只帮助用户分辨“请求是不是来自眼前这台来宾”，不能代替
/// 身份、签名或批准。它不得进入事件、日志或自动化证据；`Debug` 固定打码。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RefreshPending {
    /// 待批准的请求标识。
    pub request_id: Uuid,
    /// 自本帧发出起的剩余有效期。
    pub expires_in_ms: u64,
    /// 来宾与宿主对照用的临时确认码（6 位数字）。
    pub confirmation_code: String,
}

impl std::fmt::Debug for RefreshPending {
    /// 确认码只给用户目视对照，不进入调试输出。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RefreshPending")
            .field("request_id", &self.request_id)
            .field("expires_in_ms", &self.expires_in_ms)
            .field("confirmation_code", &"«redacted»")
            .finish()
    }
}

/// 来宾在发起请求的同一条会话连接上回执单次确认码。
///
/// 为什么需要它：宿主把批准绑定到**单次活跃会话**而不是一个可被后续连接
/// 复用的槽位。只有收到 `RefreshPending` 的那个来宾进程持有这份一次性挑战；
/// 它在同一连接上回执后才允许本机用户批准，避免另一个持钥进程在新连接里
/// 冒领批准。确认值只在进程内存与用户可见的交互终端/系统界面出现，不写
/// 文件、日志或事件；`Debug` 固定打码。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RefreshConfirm {
    /// 正在确认的请求标识。
    pub request_id: Uuid,
    /// 与宿主界面核对的 6 位单次确认码。
    pub confirmation_code: String,
}

impl std::fmt::Debug for RefreshConfirm {
    /// 单次确认码不进入调试输出。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RefreshConfirm")
            .field("request_id", &self.request_id)
            .field("confirmation_code", &"«redacted»")
            .finish()
    }
}

impl RefreshConfirm {
    /// 确认码必须是 6 位十进制数字，其它形状在比对之前就拒绝。
    pub fn validate(&self) -> ProtocolResult<()> {
        if self.confirmation_code.len() != 6
            || !self
                .confirmation_code
                .bytes()
                .all(|byte| byte.is_ascii_digit())
        {
            return Err(ProtocolError::InvalidInput {
                reason: "refresh confirmation code must be six digits",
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

/// 来宾确认「已解出本次运行秘密」的回执。
///
/// 只在收到 `pairing_grant` 并成功解封后发送；宿主收到并校验它才会把身份
/// 写入注册表。断线失败时不会有任何持久变更，也不会把已配对的旧记录撤销。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PairingReceipt {
    /// 回执 MAC（64 位十六进制）。
    pub receipt_proof: String,
}

impl PairingReceipt {
    /// 校验长度与字符集；不做隐式截断。
    pub fn validate(&self) -> ProtocolResult<()> {
        let proof = from_hex(&self.receipt_proof)?;
        if proof.len() != 32 {
            return Err(ProtocolError::InvalidInput {
                reason: "pairing receipt must be 32 bytes",
            });
        }
        Ok(())
    }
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
    /// 用一次性凭证与 TLS exporter 密封的本次运行秘密。
    ///
    /// 只在配对成功后出现，且绑定到本通道、本配对转录与宿主代次；
    /// 它不能被重放到另一条连接，也不能用旧凭证解封。
    pub run_credential: RunCredential,
}

/// 密封后的运行凭据字段。
///
/// 线上只出现密文与 nonce，不出现运行秘密；长度固定，避免把畸形字段当成
/// 可解析的认证材料。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RunCredential {
    /// 密封数据所属的宿主运行代次，必须与 `host_generation` 一致。
    pub host_generation: u64,
    /// XChaCha20-Poly1305 nonce（48 位十六进制）。
    pub nonce: String,
    /// 密文与认证标签（96 位十六进制）。
    pub ciphertext: String,
}

impl std::fmt::Debug for RunCredential {
    /// 只输出代次与长度：密文本身不能用于授权，但不应该进入日志样本。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RunCredential")
            .field("host_generation", &self.host_generation)
            .field("nonce_len", &self.nonce.len())
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

impl RunCredential {
    /// 校验字段长度与代次；任何不符都拒绝，不做截断。
    pub fn validate(&self) -> ProtocolResult<()> {
        validate_generation(self.host_generation)?;
        crate::crypto::SealedRunCredential::from_hex(&self.nonce, &self.ciphertext)?;
        Ok(())
    }
}

/// 宿主确认「配对已写入持久注册表」。
///
/// 来宾只有收到这一帧才保存本地配对记录：它在宿主登记之后才发出，丢失时
/// 来宾不会有“已配对”的本地状态，可以重新配对；反向（宿主已登记、来宾没
/// 拿到）则不会发生，因为登记以回执为前提。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PairingCommitted {
    /// 与挑战一致的配对标识。
    pub pairing_id: Uuid,
    /// 宿主本次运行代次，必须与挑战一致。
    pub host_generation: u64,
    /// 登记完成时间（Unix 毫秒），仅用于显示与记录。
    pub committed_at_unix_ms: u64,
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
    /// 仅当本次连接使用刷新证明时携带：为**当前**代次重新密封的运行秘密。
    ///
    /// 它不改变旧的“配对交付”路径；普通 `Connect` 的接受帧该字段为 `None`。
    #[serde(default)]
    pub run_credential: Option<RunCredential>,
}

impl SessionAccept {
    /// 校验心跳参数、代次、对端身份与可选的刷新凭据。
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
        if let Some(credential) = &self.run_credential {
            credential.validate()?;
            if credential.host_generation != self.host_generation {
                return Err(ProtocolError::InvalidInput {
                    reason: "refresh credential generation does not match accept",
                });
            }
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
    /// 配对回执：已解出运行秘密。
    PairingReceipt(PairingReceipt),
    /// 续接请求的单次会话确认：在同一连接上回执收到的一次性确认码。
    RefreshConfirm(RefreshConfirm),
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
    /// 配对已登记（回执校验通过并落盘后）。
    PairingCommitted(PairingCommitted),
    /// 续接需要本机用户批准：只给请求标识与有效期，不发凭据。
    RefreshPending(RefreshPending),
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

/// 设备刷新证明的签名转录。
///
/// 所有字段在发送 Hello 前双方已经知道（exporter 来自 TLS 握手），因此签名
/// 不需要先看到接受帧。它不含宿主代次：宿主代次由宿主在签发凭据时写入 AAD，
/// 避免来宾自报或抬高代次。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RefreshProofTranscript {
    /// 本次连接意图（只能是 `Connect`）。
    pub intent: Intent,
    /// 来宾持久机器 UUID。
    pub machine_uuid: Uuid,
    /// 来宾随机数（64 位十六进制）。
    pub client_nonce: String,
    /// TLS exporter（64 位十六进制）；每连接唯一。
    pub exporter: String,
    /// 本次续接尝试的随机标识（64 位十六进制）。
    pub attempt_nonce: String,
    /// 宿主上一次返回的批准请求标识；首次请求为省略。
    pub request_id: Option<Uuid>,
}

impl RefreshProofTranscript {
    /// 序列化为确定性字节；失败不退回部分字节。
    pub fn to_bytes(&self) -> ProtocolResult<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| ProtocolError::Crypto {
            reason: "refresh proof transcript serialization failed",
        })
    }
}

/// 刷新凭据的密封附加认证数据转录。
///
/// 由双方用接受帧里的已认证事实重建：会话标识、双方身份、宿主代次、客户端
/// 随机数、引导计数与排序后的能力。密文不能跨连接、跨代次、跨机器重放。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RefreshGrantTranscript {
    /// 本次连接意图。
    pub intent: Intent,
    /// 会话标识。
    pub session_id: Uuid,
    /// 宿主持久身份。
    pub host: PeerIdentity,
    /// 来宾持久身份。
    pub guest: PeerIdentity,
    /// 宿主当前运行代次。
    pub host_generation: u64,
    /// 来宾随机数（64 位十六进制）。
    pub client_nonce: String,
    /// 本次续接尝试的随机标识。
    pub attempt_nonce: String,
    /// 宿主批准的请求标识；只有获批准的请求才会签发凭据。
    pub request_id: Uuid,
    /// 协商后的能力名，已排序去重。
    pub capabilities: Vec<String>,
}

impl RefreshGrantTranscript {
    /// 构造并规范化能力列表：顺序不同不能导致两端 AAD 不同。
    ///
    /// 参数即转录字段；两端必须用同一份已认证事实构造，拆成 builder 只会
    /// 增加漏填字段的风险。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_id: Uuid,
        host: PeerIdentity,
        guest: PeerIdentity,
        host_generation: u64,
        client_nonce: &str,
        attempt_nonce: &str,
        request_id: Uuid,
        capabilities: &[String],
    ) -> Self {
        let mut capabilities = capabilities.to_vec();
        capabilities.sort();
        capabilities.dedup();
        Self {
            intent: Intent::Connect,
            session_id,
            host,
            guest,
            host_generation,
            client_nonce: client_nonce.to_owned(),
            attempt_nonce: attempt_nonce.to_owned(),
            request_id,
            capabilities,
        }
    }

    /// 序列化为确定性字节。
    pub fn to_bytes(&self) -> ProtocolResult<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| ProtocolError::Crypto {
            reason: "refresh grant transcript serialization failed",
        })
    }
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

    /// 首次配对可以不带运行证明；已配对会话必须带，否则本地就拒绝。
    ///
    /// 该规则是凭据交接的前提：来宾在配对前根本没有运行秘密。它不降低
    /// 会话门槛，因为 `Connect` 仍然无条件要求证明。
    #[test]
    fn first_pairing_hello_may_omit_the_run_proof() {
        let mut hello = Hello {
            intent: Intent::Pair,
            versions: ProtocolRange::CURRENT,
            capabilities: CapabilityOffer::implemented(),
            machine_uuid: Uuid::from_u128(1),
            fingerprint: Fingerprint::from_hex(&"aa".repeat(32)).unwrap(),
            client_nonce: "bb".repeat(32),
            run_proof: None,
            refresh: None,
        };
        assert!(hello.validate().is_ok());
        hello.intent = Intent::Connect;
        assert!(hello.validate().is_err());
        hello.run_proof = Some("cc".repeat(32));
        assert!(hello.validate().is_ok());
        hello.run_proof = Some("cc".repeat(31));
        assert!(hello.validate().is_err());
    }

    /// 配对确认里的运行凭据长度固定，畸形字段在解密前就被拒绝。
    #[test]
    fn pairing_grant_validates_the_sealed_credential() {
        let valid = RunCredential {
            host_generation: 2,
            nonce: "00".repeat(24),
            ciphertext: "11".repeat(48),
        };
        assert!(valid.validate().is_ok());

        let short_ciphertext = RunCredential {
            ciphertext: "11".repeat(32),
            ..valid.clone()
        };
        assert!(short_ciphertext.validate().is_err());

        let zero_generation = RunCredential {
            host_generation: 0,
            ..valid
        };
        assert!(zero_generation.validate().is_err());
    }

    /// 心跳帧的 JSON 形状保持稳定，供对接文档与旧端解析。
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

    /// 单次会话确认帧只在同一条连接上回执，Debug/JSON 形状可核对且
    /// 调试输出不泄露确认码。
    #[test]
    fn refresh_confirm_round_trips_and_redacts_debug() {
        let confirm = RefreshConfirm {
            request_id: Uuid::from_u128(7),
            confirmation_code: "042731".to_owned(),
        };
        confirm.validate().unwrap();
        let frame = GuestFrame::RefreshConfirm(confirm.clone());
        let json = serde_json::to_string(&frame).unwrap();
        let decoded: GuestFrame = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, frame);
        let debug = format!("{confirm:?}");
        assert!(!debug.contains("042731"));
        assert!(debug.contains("redacted"));
        let invalid = RefreshConfirm {
            confirmation_code: "12345x".to_owned(),
            ..confirm
        };
        assert!(invalid.validate().is_err());
    }
}
