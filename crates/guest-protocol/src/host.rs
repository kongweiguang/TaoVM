// @author kongweiguang
//! 宿主侧配对权威与会话服务。
//!
//! 职责边界：只管理配对窗口、来宾注册表、撤销、宿主权威目标与运行绑定，
//! 不执行来宾请求，不提供文件、剪贴板或命令接口。
//!
//! 授权模型（协议 3.3）：
//! - 目标机器 UUID 由宿主配置，配对凭证只对这台机器有效；客户端自选 UUID
//!   不会被登记。
//! - 已持有运行秘密的连接必须证明它（Hello.run_proof）；首次配对的来宾还没有
//!   这份秘密，因此配对阶段由一次性凭证的通道绑定证明承担授权，配对成功后
//!   宿主在**同一条已认证通道**上把运行秘密密封交付给来宾。配对本身不开会话、
//!   不传数据，仍受目标 UUID、无代次上报与注册表约束。
//! - 3.3 起，已配对设备可以在旧运行秘密失效（宿主受控重启/换代）后，用
//!   **持久身份签名的刷新证明**请求当前代次的运行秘密；没有持久计数/水位，
//!   授权必须由本机用户对**单次活跃会话**显式批准（P12l），批准只在发起请求
//!   的同一条连接上、来宾回执单次确认码后签发并被一次消费。
//! - 运行代次只由宿主挑战/接受提供，来宾不上报；宿主不保存由客户端声明的
//!   代次下界，因此不存在“上报 u64::MAX 永久锁死”的路径。
//! - 持久注册表只保存持久机器身份；同机轮换写撤销表，注册表加载失败关闭。
//! - 所有注册表变更先落盘成功再提交内存。
//! - 同一机器只保留一个当前会话，新会话取代旧会话；并发超限返回 busy。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::application::{
    DataHandler, ObserverHandler, SessionDataContext, SessionObserver, validate_application_payload,
};
use crate::capability::{CapabilityOffer, CapabilitySet};
use crate::crypto::{
    RefreshCredentialKey, RunSecret, from_hex, random_nonce, run_proof, to_hex, verify_run_proof,
};
use crate::error::{CloseReason, DenialReason, ProtocolError, ProtocolResult};
use crate::identity::{
    CertificateFacts, Fingerprint, Identity, IdentityRole, MachineIdentity, PeerIdentity,
    load_or_create_identity, verify_refresh_proof,
};
use crate::pairing::{
    PairingBook, PairingToken, PairingTranscript, PairingTranscriptInput, PairingWindowInfo,
    duration_ms,
};
use crate::secure_store::SecureStore;
use crate::session::{ChannelPolicy, Phase, PhaseTracker};
use crate::tls::{self, PeerResolver, ServerPeerPolicy};
use crate::transport::{PersistentServerStream, TlsChannel};
use crate::version::{ProtocolRange, ProtocolVersion};
use crate::wire::{
    Close, DataFrame, GuestFrame, Hello, HostFrame, Intent, PairingProof, PairingReceipt, Pong,
    RefreshGrantTranscript, RefreshPending, RefreshProofTranscript, RunCredential,
    RunProofTranscript, SessionAccept, SessionDenied, unix_ms_now, validate_generation,
};

/// 宿主注册表在安全存储中的槽位。
const HOST_REGISTRY_SLOT: &str = "pairing.host.v1";

/// 已配对来宾记录。只保存持久机器身份；不保存客户端声明的代次。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PairedGuestRecord {
    /// 来宾持久身份（目标机器 UUID + 指纹）。
    pub guest: PeerIdentity,
    /// 配对标识。
    pub pairing_id: Uuid,
    /// 配对时间（Unix 毫秒）。
    pub paired_at_unix_ms: u64,
    /// 配对时协商的版本。
    pub protocol: ProtocolVersion,
    /// 配对时协商的能力。
    pub capabilities: Vec<String>,
}

/// 撤销记录。保留机器 UUID，便于轮换后继续按目标隔离。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RevocationRecord {
    /// 被撤销的机器 UUID。
    pub machine_uuid: Uuid,
    /// 被撤销的证书指纹。
    pub fingerprint: Fingerprint,
    /// 撤销时间（Unix 毫秒）。
    pub revoked_at_unix_ms: u64,
}

/// 撤销操作结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct RevokeReport {
    /// 是否确实移除了配对记录。
    pub was_paired: bool,
    /// 之前是否已经撤销过。
    pub already_revoked: bool,
}

/// 已持久化的配对注册表（离线管理入口）。
///
/// 宿主界面需要在通道未启动、甚至虚拟机未运行时仍能列出已配对来宾并撤销，
/// 因此注册表必须能单独于 `HostAuthority` 打开：它只需要平台安全存储与
/// 目标机器 UUID，不需要运行秘密、运行代次或宿主证书。
///
/// 并发约束：本类型不做互斥。适配器必须在同一台机器的 owner 锁内使用它，
/// 与通道启动互斥，避免“关闭的注册表”覆盖正在运行通道的内存状态。
#[derive(Debug, Clone)]
pub struct HostRegistryFile {
    registry: HostRegistry,
}

impl HostRegistryFile {
    /// 从安全存储加载；注册表缺失时为空，内容损坏或包含其他机器时失败关闭。
    pub fn open(store: &mut dyn SecureStore, target_machine_uuid: Uuid) -> ProtocolResult<Self> {
        Ok(Self {
            registry: HostRegistry::load(store, target_machine_uuid)?,
        })
    }

    /// 已配对来宾（含配对时间、协议与能力）。
    pub fn guests(&self) -> Vec<PairedGuestRecord> {
        self.registry.peers.clone()
    }

    /// 撤销一个指纹；先落盘后提交，失败时注册表保持原样。
    pub fn revoke(
        &mut self,
        store: &mut dyn SecureStore,
        fingerprint: &Fingerprint,
    ) -> ProtocolResult<RevokeReport> {
        let Some((candidate, report)) = self.registry.revoke_candidate(fingerprint) else {
            return Err(ProtocolError::IdentityUnknown);
        };
        candidate.persist(store)?;
        self.registry = candidate;
        Ok(report)
    }

    /// 指纹是否已在撤销表中。
    pub fn is_revoked(&self, fingerprint: &Fingerprint) -> bool {
        self.registry
            .revoked
            .iter()
            .any(|entry| &entry.fingerprint == fingerprint)
    }

    /// 清空持久注册表（用户确认后的重置），返回空视图。
    ///
    /// 只删除注册表槽位；宿主身份由调用方决定是否一并删除。重置不降低认证：
    /// 新的来宾仍需一次性凭证才能重新配对。
    pub fn reset(store: &mut dyn SecureStore) -> ProtocolResult<Self> {
        store
            .remove(HOST_REGISTRY_SLOT)
            .map_err(|error| ProtocolError::Store {
                reason: error.code(),
            })?;
        Ok(Self {
            registry: HostRegistry::default(),
        })
    }

    /// 交给 `HostAuthority` 的注册表值；不对外暴露内部结构。
    pub(crate) fn into_registry(self) -> HostRegistry {
        self.registry
    }
}

/// 配对登记前必须保持不变的“撤销证据”。
///
/// 不能只比较撤销条目数：撤销一个身份后，若同一身份在交换期间又被重新登记，
/// 该条撤销会被清除，计数回到原值，但“交换期间确实发生过撤销”这件事不能
/// 被抹掉。因此同时比较：
/// - `epoch`：每次真实撤销后递增的内存事件计数（通道独占注册表，离线撤销
///   与运行中的通道由 owner 锁互斥）；
/// - `revocations`：按指纹与撤销时间记录的完整快照，捕获其他登记导致的撤销
///   清除或新增。
///
/// 两项都在注册表锁内读取，与撤销/登记使用同一把锁，没有检查与提交之间的
/// 缝隙。
#[derive(Debug, Clone, PartialEq, Eq)]
struct RegistrationEvidence {
    epoch: u64,
    revocations: BTreeMap<Fingerprint, u64>,
}

impl HostRegistry {
    /// 撤销证据快照：`指纹 -> 撤销时间（Unix 毫秒）`。
    fn revocation_evidence(&self) -> BTreeMap<Fingerprint, u64> {
        self.revoked
            .iter()
            .map(|record| (record.fingerprint.clone(), record.revoked_at_unix_ms))
            .collect()
    }
}

/// 宿主持久注册表（crate 内部；外部只能用 [`HostRegistryFile`]）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub(crate) struct HostRegistry {
    /// 已配对来宾。
    peers: Vec<PairedGuestRecord>,
    /// 已撤销指纹。
    revoked: Vec<RevocationRecord>,
}

impl HostRegistry {
    /// 从存储加载并校验；存储缺失时返回空注册表。
    ///
    /// 失败关闭：同机多记录、指纹跨机器、非法指纹都拒绝；撤销优先于配对。
    fn load(store: &mut dyn SecureStore, target_machine_uuid: Uuid) -> ProtocolResult<Self> {
        let mut registry =
            match store
                .get(HOST_REGISTRY_SLOT)
                .map_err(|error| ProtocolError::Store {
                    reason: error.code(),
                })? {
                Some(bytes) => {
                    serde_json::from_slice(&bytes).map_err(|_| ProtocolError::Store {
                        reason: "host registry is not valid JSON",
                    })?
                }
                None => Self::default(),
            };
        registry.normalize()?;
        registry.validate_target(target_machine_uuid)?;
        Ok(registry)
    }

    /// 序列化并写入存储；调用方必须先完成内存候选校验。
    fn persist(&self, store: &mut dyn SecureStore) -> ProtocolResult<()> {
        let bytes = serde_json::to_vec(self).map_err(|_| ProtocolError::Store {
            reason: "host registry serialization failed",
        })?;
        store
            .put(HOST_REGISTRY_SLOT, &bytes)
            .map_err(|error| ProtocolError::Store {
                reason: error.code(),
            })
    }

    /// 计算撤销后的候选注册表；不变更任何状态。
    ///
    /// 先候选后落盘的顺序由调用方保持：只有 `persist` 成功才能替换内存/
    /// 返回成功。未知指纹返回 `None`，由调用方映射为稳定错误。
    fn revoke_candidate(&self, fingerprint: &Fingerprint) -> Option<(Self, RevokeReport)> {
        let mut candidate = self.clone();
        let was_paired = candidate
            .peers
            .iter()
            .any(|peer| &peer.guest.fingerprint == fingerprint);
        let already_revoked = candidate
            .revoked
            .iter()
            .any(|entry| &entry.fingerprint == fingerprint);
        if !was_paired && !already_revoked {
            return None;
        }
        if let Some(peer) = candidate
            .peers
            .iter()
            .find(|peer| &peer.guest.fingerprint == fingerprint)
            .cloned()
        {
            candidate
                .peers
                .retain(|peer| &peer.guest.fingerprint != fingerprint);
            candidate.revoked.push(RevocationRecord {
                machine_uuid: peer.guest.machine_uuid,
                fingerprint: fingerprint.clone(),
                revoked_at_unix_ms: unix_ms_now(),
            });
        }
        Some((
            candidate,
            RevokeReport {
                was_paired,
                already_revoked,
            },
        ))
    }
    /// 校验并规范化加载内容。
    ///
    /// 失败关闭：同机多记录、指纹跨机器、非法指纹都拒绝；撤销优先于配对。
    fn normalize(&mut self) -> ProtocolResult<()> {
        let mut machines = BTreeSet::new();
        let mut fingerprints = BTreeMap::new();
        for peer in &self.peers {
            if peer.guest.machine_uuid.is_nil() {
                return Err(ProtocolError::Store {
                    reason: "host registry peer machine uuid is nil",
                });
            }
            if peer.pairing_id.is_nil() {
                return Err(ProtocolError::Store {
                    reason: "host registry contains nil pairing id",
                });
            }
            if Fingerprint::from_hex(peer.guest.fingerprint.as_str()).is_err() {
                return Err(ProtocolError::Store {
                    reason: "host registry peer fingerprint invalid",
                });
            }
            if !machines.insert(peer.guest.machine_uuid) {
                return Err(ProtocolError::Store {
                    reason: "host registry has multiple identities for one machine",
                });
            }
            if let Some(previous) =
                fingerprints.insert(peer.guest.fingerprint.clone(), peer.guest.machine_uuid)
                && previous != peer.guest.machine_uuid
            {
                return Err(ProtocolError::Store {
                    reason: "host registry fingerprint bound to multiple machines",
                });
            }
        }

        let mut revoked_owners = BTreeMap::new();
        for revocation in &self.revoked {
            if revocation.machine_uuid.is_nil()
                || Fingerprint::from_hex(revocation.fingerprint.as_str()).is_err()
            {
                return Err(ProtocolError::Store {
                    reason: "host registry revocation invalid",
                });
            }
            if let Some(previous) =
                revoked_owners.insert(revocation.fingerprint.clone(), revocation.machine_uuid)
                && previous != revocation.machine_uuid
            {
                return Err(ProtocolError::Store {
                    reason: "host registry revocation fingerprint bound to multiple machines",
                });
            }
        }

        let revoked: BTreeMap<Fingerprint, RevocationRecord> = self
            .revoked
            .iter()
            .cloned()
            .map(|record| (record.fingerprint.clone(), record))
            .collect();
        self.peers
            .retain(|peer| !revoked.contains_key(&peer.guest.fingerprint));
        self.revoked = revoked.into_values().collect();
        Ok(())
    }

    /// 校验注册表只包含宿主配置的目标机器。
    ///
    /// 配对令牌属于一台 VM 的通道；若持久表里出现其他机器身份，说明配置或
    /// 数据被误用，必须失败关闭，不能继续信任多台机器。
    fn validate_target(&self, target_machine_uuid: Uuid) -> ProtocolResult<()> {
        for peer in &self.peers {
            if peer.guest.machine_uuid != target_machine_uuid {
                return Err(ProtocolError::Store {
                    reason: "host registry peer does not match target machine",
                });
            }
        }
        for revocation in &self.revoked {
            if revocation.machine_uuid != target_machine_uuid {
                return Err(ProtocolError::Store {
                    reason: "host registry revocation does not match target machine",
                });
            }
        }
        Ok(())
    }
}

/// 锁 poisoning 恢复。
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 宿主注册表解析器，用于 TLS 阶段判断指纹是否已知。
struct HostPeerResolver {
    shared: Arc<HostShared>,
}

impl fmt::Debug for HostPeerResolver {
    /// 不打印注册表内容，避免调试日志泄漏身份指纹集合。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("HostPeerResolver(«registry»)")
    }
}

impl PeerResolver for HostPeerResolver {
    /// 已配对或已撤销都算「已知」：撤销身份需要完成握手后由应用层明确告知。
    fn is_known(&self, fingerprint: &Fingerprint) -> bool {
        let registry = lock(&self.shared.registry);
        registry
            .revoked
            .iter()
            .any(|entry| &entry.fingerprint == fingerprint)
            || registry
                .peers
                .iter()
                .any(|peer| &peer.guest.fingerprint == fingerprint)
    }
}

/// 续接请求的展示视图（不含任何凭据）。
///
/// 互通页用它让用户看清“哪台已配对设备、请求接入哪一次运行”，并与来宾
/// 屏幕上的临时确认码对照；`approved` 表示已经允许、正在等待设备重试接入。
#[derive(Clone, PartialEq, Eq)]
pub struct RefreshRequestView {
    /// 请求标识（批准/拒绝时回传）。
    pub request_id: Uuid,
    /// 请求接入的已配对设备。
    pub guest: PeerIdentity,
    /// 当前受控运行代次。
    pub host_generation: u64,
    /// 请求时间（Unix 毫秒）。
    pub requested_at_unix_ms: u64,
    /// 当前阶段（待批或已批准）的绝对到期时间（Unix 毫秒）。
    ///
    /// 界面用它与当前时间相减得到真实倒计时，而不是展示一份快照常量。
    pub expires_at_unix_ms: u64,
    /// 本机用户是否已经批准（等待设备重试接入）。
    pub approved: bool,
    /// 发起请求的来宾进程是否已在**同一条活跃会话**上回执本次单次确认码。
    ///
    /// 只有为 `true` 时才允许本机用户批准；界面必须如实显示等待确认，
    /// 不能把“持有长期密钥”当成足以自动放行。
    pub confirmed: bool,
    /// 本次续接握手协商出的能力交集（来自已认证的 Hello 协商结果，不接受对端
    /// 自报之外的事实）。
    ///
    /// 续接批准沿用本次连接协商结果；界面必须在批准前展示其中是否包含
    /// `guest_exec` 及其风险，否则用户可能在不知情时授权命令执行。
    pub capabilities: Vec<String>,
    /// 来宾与宿主对照用的临时单次会话确认码（6 位数字）。
    ///
    /// 只存在于发起请求的来宾进程内存、宿主内存与用户可见界面/交互终端；
    /// 不是授权凭证，不得进入文件、事件、日志或自动化证据。
    pub confirmation_code: String,
}

impl std::fmt::Debug for RefreshRequestView {
    /// 确认码固定打码，避免调试输出把它带进日志。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RefreshRequestView")
            .field("request_id", &self.request_id)
            .field("guest", &self.guest)
            .field("host_generation", &self.host_generation)
            .field("requested_at_unix_ms", &self.requested_at_unix_ms)
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .field("approved", &self.approved)
            .field("confirmed", &self.confirmed)
            .field("capabilities", &self.capabilities)
            .field("confirmation_code", &"«redacted»")
            .finish()
    }
}

/// 续接批准操作失败：请求不存在、已过期、已被消费或已批准（不能重新请求）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshApprovalError {
    /// 没有匹配的待批请求，或该请求已经批准。
    Unknown,
}

impl std::fmt::Display for RefreshApprovalError {
    /// 只输出固定原因，不包含请求内容。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("refresh request is unknown, expired, or already approved")
    }
}

impl std::error::Error for RefreshApprovalError {}

/// 待批请求的有效期（用户需要在这个时间内看到并操作）。
///
/// 公开为毫秒常量：代理轮询间隔与界面倒计时必须有可测上界，配置校验直接
/// 引用这个常量，避免轮询间隔被配到与有效期相等导致批准永远来不及兑换。
pub const REFRESH_PENDING_TTL_MS: u64 = 180_000;
/// 批准后的独立有效期；与待批窗口解耦，批准不会因为待批到期而消失。
pub const REFRESH_APPROVAL_TTL_MS: u64 = 60_000;
/// 单个续接会话从发起到硬清理的总上界：待批 + 两段批准窗口。
///
/// 无论用户重复批准或设备断线重连，单条请求都不会超过这个单调时间上界；
/// 到期后 `prune` 必然删除请求，挂起连接也随之关闭。
pub const REFRESH_SESSION_MAX_MS: u64 = REFRESH_PENDING_TTL_MS + 2 * REFRESH_APPROVAL_TTL_MS;
/// 等待来宾在同一连接上回执确认码的上限。
const REFRESH_CONFIRM_TIMEOUT: Duration = Duration::from_secs(5);
/// 等待批准/拒绝期间检查停止、撤销与批准状态的轮询切片。
///
/// 100ms 让停止、撤销与界面决定都能在一个可测的短上界内生效，同时不会
/// 把等待批准变成忙轮询。
const REFRESH_WAIT_SLICE: Duration = Duration::from_millis(100);
const REFRESH_PENDING_TTL: Duration = Duration::from_millis(REFRESH_PENDING_TTL_MS);
const REFRESH_APPROVAL_TTL: Duration = Duration::from_millis(REFRESH_APPROVAL_TTL_MS);
/// 拒绝后向同一请求回送终局原因的有效期。
const REFRESH_REJECTED_TTL: Duration = Duration::from_secs(60);

/// 一条待批或已批准的续接请求。
#[derive(Debug, Clone)]
struct RefreshRequest {
    request_id: Uuid,
    guest: PeerIdentity,
    host_generation: u64,
    /// 发起这条请求的连接实例；批准与确认只属于这条活跃会话。
    ///
    /// 另一个进程/新连接即使拿到同一身份与尝试随机数，也只能得到冲突，
    /// 不能冒领为这条会话给出的批准。
    owner: Uuid,
    /// 本次尝试的随机标识；防止把一个批准用给另一份证明。
    attempt_nonce: String,
    /// 来宾与宿主用户对照的单次会话确认码；不写文件、日志或事件。
    confirmation_code: String,
    /// 发起请求的来宾进程是否已在同一连接上回执确认码。
    confirmed: bool,
    /// 创建请求时两端协商出的能力交集；批准界面据此披露命令能力与风险。
    capabilities: Vec<String>,
    requested_at_unix_ms: u64,
    /// 当前阶段（待批/已批准）的截止时间；批准时延长到批准结束。
    expires_at: Instant,
    approved_until: Option<Instant>,
    /// 单条请求的绝对硬上界；任何批准都不能把会话等待延长超过它。
    hard_deadline: Instant,
}

/// 被拒绝的请求：只保留固定窗口，用来给同一请求回送终局原因。
#[derive(Debug, Clone)]
struct RejectedRefresh {
    request_id: Uuid,
    fingerprint: Fingerprint,
    until: Instant,
}

/// 一次续接请求的判定结果。
#[derive(Clone, PartialEq, Eq)]
enum RefreshResolution {
    /// 用户已批准且请求被本次消费。
    Approved { request_id: Uuid },
    /// 等待用户批准（或批准已过期，可重新批准）。
    Pending {
        request_id: Uuid,
        expires_in_ms: u64,
        confirmation_code: String,
    },
    /// 另一条请求正占用这台来宾；不覆盖已有批准。
    Conflict { retry_after_ms: u64 },
    /// 用户拒绝了这条请求。
    Rejected,
}

impl fmt::Debug for RefreshResolution {
    /// 确认码不进入调试输出。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Approved { request_id } => formatter
                .debug_struct("Approved")
                .field("request_id", request_id)
                .finish(),
            Self::Pending {
                request_id,
                expires_in_ms,
                ..
            } => formatter
                .debug_struct("Pending")
                .field("request_id", request_id)
                .field("expires_in_ms", expires_in_ms)
                .field("confirmation_code", &"«redacted»")
                .finish(),
            Self::Conflict { retry_after_ms } => formatter
                .debug_struct("Conflict")
                .field("retry_after_ms", retry_after_ms)
                .finish(),
            Self::Rejected => formatter.write_str("Rejected"),
        }
    }
}

/// 生成 6 位临时确认码。
///
/// 用系统随机源并按十进制取模，只用于人工对照；它不是授权材料，也不保存。
fn fresh_confirmation_code() -> ProtocolResult<String> {
    let nonce = random_nonce()?;
    let value = u32::from_be_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]) % 1_000_000;
    Ok(format!("{value:06}"))
}

/// 宿主内存中的续接批准状态。
///
/// 为什么是内存而不是持久水位：授权决定必须由本机用户对**这一条请求**做出，
/// 不能靠来宾自行递增的计数器；内存状态随通道停止/代次终止一起消失，正好
/// 满足“离线/接管/超时后作废”。
#[derive(Debug)]
struct RefreshBook {
    request: Option<RefreshRequest>,
    rejected: Option<RejectedRefresh>,
    pending_ttl: Duration,
    approval_ttl: Duration,
}

impl RefreshBook {
    /// 用默认有效期创建。
    fn new(pending_ttl: Duration, approval_ttl: Duration) -> Self {
        Self {
            request: None,
            rejected: None,
            pending_ttl,
            approval_ttl,
        }
    }

    /// 清理过期条目。
    ///
    /// 批准到期不等于请求到期：批准失效后回到“待批”，并给用户一个新的待批
    /// 窗口，但任何阶段都不越过 `hard_deadline`；到达硬上界必然删除请求，
    /// 使单条请求的清理时间有可测上界。
    fn prune(&mut self, now: Instant) {
        if let Some(request) = self.request.as_mut() {
            if now >= request.hard_deadline {
                self.request = None;
            } else {
                if request.approved_until.is_some_and(|until| now >= until) {
                    request.approved_until = None;
                    request.expires_at = (now + self.pending_ttl).min(request.hard_deadline);
                }
                if now >= request.expires_at {
                    self.request = None;
                }
            }
        }
        if self
            .rejected
            .as_ref()
            .is_some_and(|rejected| now >= rejected.until)
        {
            self.rejected = None;
        }
    }

    /// 当前展示视图；已批准时给出批准剩余时间。
    fn view(&mut self, now: Instant) -> Option<RefreshRequestView> {
        self.prune(now);
        let request = self.request.as_ref()?;
        let (expires_at, approved) = match request.approved_until {
            Some(until) if now < until => (until, true),
            _ => (request.expires_at, false),
        };
        Some(RefreshRequestView {
            request_id: request.request_id,
            guest: request.guest.clone(),
            host_generation: request.host_generation,
            requested_at_unix_ms: request.requested_at_unix_ms,
            expires_at_unix_ms: unix_ms_now()
                .saturating_add(duration_ms(expires_at.saturating_duration_since(now))),
            approved,
            confirmed: request.confirmed,
            capabilities: request.capabilities.clone(),
            confirmation_code: request.confirmation_code.clone(),
        })
    }

    /// 批准指定请求；只对当前这一条有效，并延长请求寿命到批准结束。
    ///
    /// 只有发起请求的来宾进程已在同一连接回执确认码（`confirmed`）后才允许
    /// 批准：长期密钥只能证明设备身份，不能单独构成本次接入的授权。
    fn approve(&mut self, now: Instant, request_id: Uuid) -> Result<(), RefreshApprovalError> {
        self.prune(now);
        let Some(request) = self.request.as_mut() else {
            return Err(RefreshApprovalError::Unknown);
        };
        if request.request_id != request_id || !request.confirmed {
            return Err(RefreshApprovalError::Unknown);
        }
        let until = (now + self.approval_ttl).min(request.hard_deadline);
        if until <= now {
            return Err(RefreshApprovalError::Unknown);
        }
        request.approved_until = Some(until);
        request.expires_at = request.expires_at.max(until);
        Ok(())
    }

    /// 清除当前**未批准**的请求（界面的“重新请求”）。
    ///
    /// 已批准的请求不能被清除：它正在被设备兑换，清除会制造“界面说允许、
    /// 设备却拿不到”的竞态。此时返回 `Unknown`，由界面如实显示。
    fn restart(&mut self, now: Instant, request_id: Uuid) -> Result<(), RefreshApprovalError> {
        self.prune(now);
        let Some(request) = self.request.as_ref() else {
            return Err(RefreshApprovalError::Unknown);
        };
        if request.request_id != request_id || request.approved_until.is_some() {
            return Err(RefreshApprovalError::Unknown);
        }
        self.request = None;
        Ok(())
    }

    /// 拒绝指定请求；对该请求终局，设备需要重新发起。
    fn reject(&mut self, now: Instant, request_id: Uuid) -> Result<(), RefreshApprovalError> {
        self.prune(now);
        let Some(request) = self.request.as_ref() else {
            return Err(RefreshApprovalError::Unknown);
        };
        if request.request_id != request_id {
            return Err(RefreshApprovalError::Unknown);
        }
        let rejected = RejectedRefresh {
            request_id,
            fingerprint: request.guest.fingerprint.clone(),
            until: now + REFRESH_REJECTED_TTL,
        };
        self.request = None;
        self.rejected = Some(rejected);
        Ok(())
    }

    /// 判定一次续接证明，并在批准时原子消费批准。
    ///
    /// 关键约束：只要有一条**未被撤销**的请求在，任何不匹配的尝试（其他实例、
    /// 旧请求、无请求标识）都得到 `Conflict`，而不是替换请求。否则同密钥克隆
    /// 每次连接都会覆盖真机已获得的批准。
    ///
    /// `capabilities` 必须来自本次握手已完成的能力协商结果；它会随待批请求保存
    /// 并展示给用户，使批准界面能明确披露是否包含 `guest_exec` 命令能力。
    #[allow(clippy::too_many_arguments)]
    fn resolve_with_capabilities(
        &mut self,
        now: Instant,
        guest: &PeerIdentity,
        host_generation: u64,
        attempt_nonce: &str,
        request_id: Option<Uuid>,
        owner: Uuid,
        capabilities: &[String],
    ) -> ProtocolResult<RefreshResolution> {
        self.prune(now);
        if let (Some(rejected), Some(requested)) = (&self.rejected, request_id)
            && rejected.request_id == requested
            && rejected.fingerprint == guest.fingerprint
            && now < rejected.until
        {
            return Ok(RefreshResolution::Rejected);
        }
        if let Some(request) = self.request.as_mut() {
            if request.owner == owner
                && request_id == Some(request.request_id)
                && request.guest == *guest
                && request.host_generation == host_generation
                && request.attempt_nonce == attempt_nonce
            {
                if let Some(until) = request.approved_until
                    && now < until
                {
                    let request_id = request.request_id;
                    // 消费批准：同一个批准只能用一次。
                    self.request = None;
                    return Ok(RefreshResolution::Approved { request_id });
                }
                return Ok(RefreshResolution::Pending {
                    request_id: request.request_id,
                    expires_in_ms: duration_ms(request.expires_at.saturating_duration_since(now)),
                    confirmation_code: request.confirmation_code.clone(),
                });
            }
            // 其他连接/进程（即使持有同一长期密钥）只能得到冲突，不能覆盖
            // 当前活跃会话的待批请求或已获批请求。
            return Ok(RefreshResolution::Conflict {
                retry_after_ms: duration_ms(request.expires_at.saturating_duration_since(now)),
            });
        }
        // 没有活动请求：为这条连接新建一条待批请求。
        let request_id = Uuid::new_v4();
        let confirmation_code = fresh_confirmation_code()?;
        self.request = Some(RefreshRequest {
            request_id,
            guest: guest.clone(),
            host_generation,
            owner,
            attempt_nonce: attempt_nonce.to_owned(),
            confirmation_code: confirmation_code.clone(),
            confirmed: false,
            capabilities: capabilities.to_vec(),
            requested_at_unix_ms: unix_ms_now(),
            expires_at: now + self.pending_ttl,
            approved_until: None,
            hard_deadline: now + self.pending_ttl + self.approval_ttl * 2,
        });
        Ok(RefreshResolution::Pending {
            request_id,
            expires_in_ms: duration_ms(self.pending_ttl),
            confirmation_code,
        })
    }

    /// 单元测试兼容入口：未显式声明能力时按空交集创建请求。生产路径必须走
    /// [`Self::resolve_with_capabilities`] 以携带本次握手的真实协商结果。
    #[cfg(test)]
    fn resolve(
        &mut self,
        now: Instant,
        guest: &PeerIdentity,
        host_generation: u64,
        attempt_nonce: &str,
        request_id: Option<Uuid>,
        owner: Uuid,
    ) -> ProtocolResult<RefreshResolution> {
        self.resolve_with_capabilities(
            now,
            guest,
            host_generation,
            attempt_nonce,
            request_id,
            owner,
            &[],
        )
    }

    /// 一次等待循环看到的状态；确认与批准都只对当前连接实例有效。
    fn decision(&mut self, now: Instant, request_id: Uuid, owner: Uuid) -> RefreshWait {
        self.prune(now);
        if let Some(rejected) = &self.rejected
            && rejected.request_id == request_id
            && now < rejected.until
        {
            return RefreshWait::Rejected;
        }
        let Some(request) = self.request.as_ref() else {
            return RefreshWait::Gone;
        };
        if request.request_id != request_id || request.owner != owner {
            return RefreshWait::Gone;
        }
        if request.approved_until.is_some_and(|until| now < until) {
            return RefreshWait::Approved;
        }
        if request.confirmed {
            RefreshWait::Waiting
        } else {
            RefreshWait::Gone
        }
    }

    /// 原子取走并消费已经生效的批准；返回 `true` 表示本次连接可以签发凭据。
    fn take_approved(&mut self, now: Instant, request_id: Uuid, owner: Uuid) -> bool {
        self.prune(now);
        let Some(request) = self.request.as_ref() else {
            return false;
        };
        if request.request_id != request_id
            || request.owner != owner
            || !request.confirmed
            || request.approved_until.is_none_or(|until| now >= until)
        {
            return false;
        }
        self.request = None;
        true
    }

    /// 来宾在当前活跃连接上回执单次确认码；只接受与请求完全匹配的一次。
    #[allow(clippy::too_many_arguments)]
    fn confirm(
        &mut self,
        now: Instant,
        request_id: Uuid,
        owner: Uuid,
        guest: &PeerIdentity,
        host_generation: u64,
        attempt_nonce: &str,
        code: &str,
    ) -> Result<(), RefreshApprovalError> {
        self.prune(now);
        let Some(request) = self.request.as_mut() else {
            return Err(RefreshApprovalError::Unknown);
        };
        if request.request_id != request_id
            || request.owner != owner
            || request.guest != *guest
            || request.host_generation != host_generation
            || request.attempt_nonce != attempt_nonce
            || !constant_time_code_eq(&request.confirmation_code, code)
        {
            return Err(RefreshApprovalError::Unknown);
        }
        request.confirmed = true;
        Ok(())
    }

    /// 连接结束时释放它名下的待批/已批请求：审批不能留给后续连接冒领。
    fn release_owner(&mut self, owner: Uuid) {
        if self
            .request
            .as_ref()
            .is_some_and(|request| request.owner == owner)
        {
            self.request = None;
        }
    }

    /// 清除某台来宾的待批/已批/拒绝记录。
    fn clear_for(&mut self, fingerprint: &Fingerprint) {
        if self
            .request
            .as_ref()
            .is_some_and(|request| &request.guest.fingerprint == fingerprint)
        {
            self.request = None;
        }
        if self
            .rejected
            .as_ref()
            .is_some_and(|rejected| &rejected.fingerprint == fingerprint)
        {
            self.rejected = None;
        }
    }
}

/// 等待循环中观察到的决定状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshWait {
    /// 已确认但用户尚未允许/拒绝。
    Waiting,
    /// 用户已允许且仍在有效期内。
    Approved,
    /// 用户已拒绝。
    Rejected,
    /// 过期、被清除或不再属于当前连接。
    Gone,
}

/// 常量时间比较 6 位单次确认码，避免把逐字节提前返回带进验证路径。
fn constant_time_code_eq(expected: &str, received: &str) -> bool {
    let expected = expected.as_bytes();
    let received = received.as_bytes();
    if expected.len() != received.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in expected.iter().zip(received) {
        diff |= left ^ right;
    }
    diff == 0
}

/// 连接持有的续接会话守卫：任何退出路径都会释放该连接名下的请求。
///
/// 放弃未消费的批准是刻意的：批准绑定单次活跃会话，连接结束后不能由
/// 另一个进程/新连接接手。
struct RefreshSessionGuard {
    shared: Arc<HostShared>,
    owner: Uuid,
}

impl Drop for RefreshSessionGuard {
    /// 连接结束即按 owner 清理，不留下无主批准。
    fn drop(&mut self) {
        lock(&self.shared.refresh).release_owner(self.owner);
    }
}
/// 宿主内部共享状态。
struct HostShared {
    registry: Mutex<HostRegistry>,
    pairing: Mutex<PairingBook>,
    /// 待批/已批的续接请求；只存内存，随通道停止一起消失。
    refresh: Mutex<RefreshBook>,
    store: Mutex<Box<dyn SecureStore>>,
    policy: ChannelPolicy,
    active_connections: AtomicUsize,
    /// 真实撤销事件计数；只用于判断“交换期间是否发生过撤销”，与条目数解耦。
    revocation_epoch: AtomicU64,
    sessions: Mutex<BTreeMap<Uuid, Uuid>>,
}

impl fmt::Debug for HostShared {
    /// 只输出策略，不输出注册表、会话或存储内容。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostShared")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// 连接计数守卫：任何返回路径都递减。
struct ActiveConnectionGuard(Arc<HostShared>);

impl Drop for ActiveConnectionGuard {
    /// 连接结束时释放并发额度。
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::SeqCst);
    }
}

/// 会话占位守卫：同一机器只保留最新会话。
struct SessionSlotGuard {
    shared: Arc<HostShared>,
    machine_uuid: Uuid,
    session_id: Uuid,
}

impl Drop for SessionSlotGuard {
    /// 只删除仍属于自己的会话占位。
    fn drop(&mut self) {
        let mut sessions = lock(&self.shared.sessions);
        if sessions.get(&self.machine_uuid) == Some(&self.session_id) {
            sessions.remove(&self.machine_uuid);
        }
    }
}

/// 数据面处理器守卫：每条数据连接都恰好触发一次 `on_close`。
struct HandlerGuard<'a> {
    handler: Option<&'a mut dyn DataHandler>,
}

impl Drop for HandlerGuard<'_> {
    /// 正常关闭、撤销、取代、超时或错误返回都走同一清理入口。
    fn drop(&mut self) {
        if let Some(handler) = self.handler.as_deref_mut() {
            handler.on_close();
        }
    }
}

/// 会话结束报告。
///
/// 协商结果（协议、能力、会话标识）随报告返回，而不是只留在宿主内部日志里：
/// 宿主界面必须按「这一条真实连接」展示协商能力与最后错误，不能靠推断或
/// 把最新一次协商当成所有连接的事实。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeReport {
    /// 已知对端身份。
    pub peer: Option<PeerIdentity>,
    /// 宿主本次运行代次（权威值）。
    pub host_generation: u64,
    /// 协商后的协议版本；TLS 之前失败时为 `None`。
    pub protocol: Option<ProtocolVersion>,
    /// 本会话的能力交集；TLS 之前失败时为空。
    pub capabilities: Vec<String>,
    /// 本次会话标识；配对会话是配对转录里的会话标识。
    pub session_id: Option<Uuid>,
    /// 本次会话收到的心跳数。
    pub heartbeats: u64,
    /// 结束方式。
    pub outcome: ServeOutcome,
}

/// 会话结束方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeOutcome {
    /// 配对成功。
    Paired {
        /// 配对标识。
        pairing_id: Uuid,
    },
    /// 会话按原因关闭。
    SessionClosed {
        /// 关闭原因。
        reason: CloseReason,
    },
}

/// 宿主监听接受的原始 TCP 字节流。
///
/// QEMU 的 guestfwd chardev 在虚拟机启动时就提前连接宿主，并在来宾每次新建
/// 逻辑 TCP 时复用同一条宿主 TCP；来宾关闭自己的 TCP 也不会转发 FIN。因此
/// 适配器必须保有一条 `HostConnection`，由 [`HostAuthority::serve_next`] 或
/// [`HostAuthority::serve_with_data_next`] 在同一字节流上串行处理多次 TLS 会话。
/// `HostConnection` 不提供认证或跳过 TLS 的入口；每次会话仍执行完整证书校验、
/// ALPN、Hello 与运行证明/配对证明。
#[derive(Clone)]
pub struct HostConnection {
    stream: Arc<PersistentServerStream>,
}

impl HostConnection {
    /// 包装一条已接受的 TCP 连接；保持阻塞模式并建立按 TLS 记录边界读取的缓冲。
    pub fn new(tcp: std::net::TcpStream) -> ProtocolResult<Self> {
        let stream = PersistentServerStream::new(tcp).map_err(ProtocolError::from)?;
        Ok(Self {
            stream: Arc::new(stream),
        })
    }

    /// 等待下一次会话的 ClientHello，空闲期间用切片轮询停止标志。
    ///
    /// 真正等待发生在 `HostAuthority::serve*_next` 内部，避免允许调用方跳过
    /// 首记录检查直接创建 TLS 状态机；返回的 `Instant` 是从首字节/已有缓冲
    /// 起算的握手总 deadline，供持久 TLS 握手沿用。
    fn wait_for_client_hello(
        &self,
        stop: &AtomicBool,
        handshake_timeout: Duration,
    ) -> ProtocolResult<Option<Instant>> {
        self.stream.wait_for_client_hello(stop, handshake_timeout)
    }

    /// 上一次会话错误后，当前字节流是否仍停在完整 TLS 记录边界。
    ///
    /// 只有返回 `true` 时才能继续在同一连接上等待下一次会话；读到半条记录
    /// 说明流已无法可靠重同步，调用方应关闭底层 TCP，让 QEMU chardev 重连。
    pub fn can_continue_after_error(&self) -> bool {
        !self.stream.has_partial_record()
    }
}

/// 一次 `HostAuthority` 服务调用的底层传输来源。
///
/// Direct 保留单连接单会话的既有语义（如测试/直接调用）；Persistent 复用一条
/// `HostConnection` 并在会话之间保留原始未读 TLS 记录，供 QEMU guestfwd chardev
/// 这类提前连接、串行重开 TLS 的字节流使用。两种路径共用同一套认证、配对与
/// 会话状态机，不新增绕过授权的入口。
enum ServerTransport<'a> {
    Direct(std::net::TcpStream),
    Persistent {
        connection: &'a HostConnection,
        handshake_deadline: Instant,
    },
}

/// 宿主配对与连接权威。
pub struct HostAuthority {
    identity: Arc<Identity>,
    machine: MachineIdentity,
    target_machine_uuid: Uuid,
    run_generation: u64,
    run_secret: RunSecret,
    capabilities: CapabilityOffer,
    shared: Arc<HostShared>,
}

impl fmt::Debug for HostAuthority {
    /// 只暴露角色、机器 UUID 与代次，不暴露运行秘密或私钥。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostAuthority")
            .field("role", &self.identity.role())
            .field("machine_uuid", &self.machine.machine_uuid)
            .field("target_machine_uuid", &self.target_machine_uuid)
            .field("run_generation", &self.run_generation)
            .finish_non_exhaustive()
    }
}

impl HostAuthority {
    /// 打开宿主权威：宿主身份、目标来宾 UUID、运行代次/秘密与注册表。
    ///
    /// 目标 UUID 与运行秘密都由宿主侧配置，不接受来宾声明。运行秘密不持久化；
    /// 旧运行实例无法证明它。
    pub fn open(
        machine_uuid: Uuid,
        target_machine_uuid: Uuid,
        run_generation: u64,
        run_secret: RunSecret,
        mut store: Box<dyn SecureStore>,
        policy: ChannelPolicy,
    ) -> ProtocolResult<Self> {
        policy.validate()?;
        validate_generation(run_generation)?;
        let machine = MachineIdentity::new(machine_uuid)?;
        let target = MachineIdentity::new(target_machine_uuid)?;
        let identity = load_or_create_identity(&mut *store, IdentityRole::Host, machine_uuid)?;
        // 与离线管理入口共用同一加载/校验路径，避免两套规则分歧。
        let registry = HostRegistryFile::open(&mut *store, target.machine_uuid)?.into_registry();
        let shared = Arc::new(HostShared {
            registry: Mutex::new(registry),
            pairing: Mutex::new(PairingBook::new()),
            refresh: Mutex::new(RefreshBook::new(REFRESH_PENDING_TTL, REFRESH_APPROVAL_TTL)),
            store: Mutex::new(store),
            policy,
            active_connections: AtomicUsize::new(0),
            revocation_epoch: AtomicU64::new(0),
            sessions: Mutex::new(BTreeMap::new()),
        });
        Ok(Self {
            identity: Arc::new(identity),
            machine,
            target_machine_uuid: target.machine_uuid,
            run_generation,
            run_secret,
            capabilities: CapabilityOffer::implemented(),
            shared,
        })
    }

    /// 设置宿主愿意协商的可选能力。
    ///
    /// 基础能力仍保持必需；传输能力只进入可选声明，只有对端也声明后才
    /// 进入交集。未启用时数据面操作会得到能力缺失，而不是默认放开。
    pub fn with_capabilities(mut self, capabilities: CapabilityOffer) -> ProtocolResult<Self> {
        capabilities.validate_shape()?;
        self.capabilities = capabilities;
        Ok(self)
    }

    /// 只给测试使用：缩短续接待批/批准的有效期，避免用例等待分钟级窗口。
    ///
    /// 生产路径不暴露该入口，避免把“长窗口批准”变成可配置项。
    #[doc(hidden)]
    pub fn with_refresh_ttls(self, pending: Duration, approval: Duration) -> Self {
        {
            let mut book = lock(&self.shared.refresh);
            book.pending_ttl = pending;
            book.approval_ttl = approval;
        }
        self
    }

    /// 宿主身份。
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// 宿主持久机器身份。
    pub fn machine_identity(&self) -> MachineIdentity {
        self.machine
    }

    /// 宿主配置的目标来宾机器 UUID。
    pub fn target_machine_uuid(&self) -> Uuid {
        self.target_machine_uuid
    }

    /// 宿主本次运行代次。
    pub fn run_generation(&self) -> u64 {
        self.run_generation
    }

    /// 通道策略。
    pub fn policy(&self) -> ChannelPolicy {
        self.shared.policy
    }

    /// 开启一次性配对窗口。令牌只对宿主配置的目标机器有效。
    pub fn arm_pairing(&self, token: PairingToken) -> ProtocolResult<PairingWindowInfo> {
        lock(&self.shared.pairing).arm(
            token,
            self.target_machine_uuid,
            self.shared.policy.pairing,
            Instant::now(),
        )
    }

    /// 关闭配对窗口。
    pub fn disarm_pairing(&self) {
        lock(&self.shared.pairing).disarm();
    }

    /// 当前配对窗口摘要。
    pub fn pairing_info(&self) -> Option<PairingWindowInfo> {
        lock(&self.shared.pairing).info(Instant::now())
    }

    /// 判断当前是否处于配对模式；宿主接受连接前取一次快照。
    pub fn pairing_open(&self) -> bool {
        lock(&self.shared.pairing).is_open(Instant::now())
    }

    /// 是否仍允许未知证书完成握手。
    pub fn pairing_accepts_unknown_peer(&self) -> bool {
        lock(&self.shared.pairing).allows_unknown_peer(Instant::now())
    }

    /// 撤销已配对来宾。先落盘候选注册表，成功后才替换内存。
    ///
    /// 真正移除记录的撤销会递增撤销事件计数（在注册表锁内），供在途配对
    /// 判断“交换期间发生过撤销”；重复撤销 no-op 不算。
    pub fn revoke(&self, fingerprint: &Fingerprint) -> ProtocolResult<RevokeReport> {
        let mut guard = lock(&self.shared.registry);
        let Some((candidate, report)) = guard.revoke_candidate(fingerprint) else {
            return Err(ProtocolError::IdentityUnknown);
        };
        candidate.persist(&mut **lock(&self.shared.store))?;
        *guard = candidate;
        if report.was_paired {
            self.shared.revocation_epoch.fetch_add(1, Ordering::SeqCst);
        }
        drop(guard);
        // 撤销后待批/已批的续接立即作废：旧请求不能在被撤销的身份上复活。
        self.clear_refresh_requests(fingerprint);
        Ok(report)
    }

    /// 返回已配对来宾身份，供宿主界面与验收读取。
    pub fn paired_guests(&self) -> Vec<PeerIdentity> {
        lock(&self.shared.registry)
            .peers
            .iter()
            .map(|peer| peer.guest.clone())
            .collect()
    }

    /// 返回已配对记录（含配对时间、协议与能力），供宿主界面展示。
    ///
    /// 只返回值副本：调用方不能借此写入注册表，撤销必须走 [`Self::revoke`]。
    /// 配对记录里不包含任何秘密，只有对端机器身份与当时协商的结果。
    pub fn paired_guest_records(&self) -> Vec<PairedGuestRecord> {
        lock(&self.shared.registry).peers.clone()
    }

    /// 判断指纹是否已撤销。
    pub fn is_revoked(&self, fingerprint: &Fingerprint) -> bool {
        lock(&self.shared.registry)
            .revoked
            .iter()
            .any(|entry| &entry.fingerprint == fingerprint)
    }

    /// 持久化注册表；调用方必须已经持有注册表锁。
    fn persist(&self, registry: &HostRegistry) -> ProtocolResult<()> {
        registry.persist(&mut **lock(&self.shared.store))
    }

    /// 注册或更新目标机器的配对记录（测试夹具入口）。
    ///
    /// 生产路径必须走 [`Self::register_guest_confirmed`]：它以“来宾已回执收到
    /// 运行秘密”为前提，并且在交换期间发生撤销时拒绝登记。
    #[cfg(test)]
    fn register_guest(&self, record: PairedGuestRecord) -> ProtocolResult<()> {
        let evidence = self.registration_evidence();
        self.register_guest_confirmed(record, &evidence)
    }

    /// 当前撤销证据快照；只在注册表锁外取一次，用于测试与配对开始。
    fn registration_evidence(&self) -> RegistrationEvidence {
        let registry = lock(&self.shared.registry);
        self.registration_evidence_locked(&registry)
    }

    /// 在注册表锁内读取撤销证据。
    ///
    /// 撤销与登记都持同一把注册表锁，所以“读取证据”与“落盘登记”之间没有
    /// 可插入的窗口；epoch 也在同一把锁内递增。
    fn registration_evidence_locked(&self, registry: &HostRegistry) -> RegistrationEvidence {
        RegistrationEvidence {
            epoch: self.shared.revocation_epoch.load(Ordering::SeqCst),
            revocations: registry.revocation_evidence(),
        }
    }

    /// 回执验证通过后登记或更新目标机器的配对记录。
    ///
    /// 失败关闭：
    /// - 交换期间发生真实撤销（epoch 变化）或撤销表被其他登记改变（按身份快照
    ///   不等）时拒绝：用户要求撤销，不能靠一条晚到的回执把授权恢复；
    /// - 两项证据与落盘在同一把锁内比较/提交，没有检查与提交的竞态；
    /// - 目标 UUID、指纹仍按原规则校验；先落盘后替换内存。
    ///
    /// 同一机器的旧指纹在新指纹登记时才被撤销，所以“重配在回执前失败”不会
    /// 丢掉既有授权：这条路径根本没写入任何状态。
    fn register_guest_confirmed(
        &self,
        record: PairedGuestRecord,
        expected: &RegistrationEvidence,
    ) -> ProtocolResult<()> {
        if record.guest.machine_uuid != self.target_machine_uuid {
            return Err(ProtocolError::MachineIdentityMismatch {
                context: "pairing target",
            });
        }
        if Fingerprint::from_hex(record.guest.fingerprint.as_str()).is_err() {
            return Err(ProtocolError::InvalidInput {
                reason: "pairing fingerprint invalid",
            });
        }
        let mut guard = lock(&self.shared.registry);
        // 撤销优先：交换期间用户撤销了来宾（或任何相关身份）时，回执不能使其复活。
        if self.registration_evidence_locked(&guard) != *expected {
            return Err(ProtocolError::Denied(DenialReason::IdentityRevoked));
        }
        let mut candidate = guard.clone();
        let machine_uuid = record.guest.machine_uuid;

        if let Some(position) = candidate
            .peers
            .iter()
            .position(|peer| peer.guest.machine_uuid == machine_uuid)
        {
            let previous = candidate.peers[position].clone();
            if previous.guest.fingerprint != record.guest.fingerprint {
                candidate
                    .revoked
                    .retain(|entry| entry.fingerprint != previous.guest.fingerprint);
                candidate.revoked.push(RevocationRecord {
                    machine_uuid,
                    fingerprint: previous.guest.fingerprint.clone(),
                    revoked_at_unix_ms: unix_ms_now(),
                });
            }
            candidate.peers.remove(position);
        }

        // 同一密钥重新配对：清除该指纹的撤销标记，但旧密钥撤销记录保留。
        candidate
            .revoked
            .retain(|entry| entry.fingerprint != record.guest.fingerprint);
        candidate.peers.push(record);
        self.persist(&candidate)?;
        *guard = candidate;
        Ok(())
    }

    /// 按证书事实授权会话，返回存储的配对记录。
    fn authorize(&self, facts: &CertificateFacts) -> Result<PairedGuestRecord, DenialReason> {
        if facts.machine_uuid != self.target_machine_uuid {
            return Err(DenialReason::MachineIdentityMismatch);
        }
        let registry = lock(&self.shared.registry);
        if registry
            .revoked
            .iter()
            .any(|entry| entry.fingerprint == facts.fingerprint)
        {
            return Err(DenialReason::IdentityRevoked);
        }
        let record = registry
            .peers
            .iter()
            .find(|peer| peer.guest.machine_uuid == self.target_machine_uuid)
            .cloned()
            .ok_or(DenialReason::IdentityUnknown)?;
        if record.guest.fingerprint != facts.fingerprint {
            return Err(DenialReason::MachineIdentityMismatch);
        }
        Ok(record)
    }

    /// 当前待批/已批的续接请求（供互通页展示）。
    ///
    /// 只暴露请求标识、已配对设备身份与有效期；不含任何凭据或转录材料。
    pub fn pending_refresh(&self) -> Option<RefreshRequestView> {
        lock(&self.shared.refresh).view(Instant::now())
    }

    /// 批准当前一条续接请求（只能由本机用户在互通页显式操作）。
    ///
    /// 批准只对目标机器、已配对身份、当前受控代次与这条已由来宾当前连接
    /// 回执确认码的活跃请求有效；有效期短，且只能被一次续接消费。控制面/CLI
    /// 不暴露该入口，避免隐式代批。
    pub fn approve_refresh(&self, request_id: Uuid) -> Result<(), RefreshApprovalError> {
        lock(&self.shared.refresh).approve(Instant::now(), request_id)
    }

    /// 拒绝当前一条续接请求。拒绝对该请求是终局的，设备需重新发起新的请求。
    pub fn reject_refresh(&self, request_id: Uuid) -> Result<(), RefreshApprovalError> {
        lock(&self.shared.refresh).reject(Instant::now(), request_id)
    }

    /// 清除当前**未批准**的请求，让设备按自己的退避重新发起（界面的“重新请求”）。
    ///
    /// 已批准的请求不能被清除：它正在被设备兑换，清除会制造“界面说允许、
    /// 设备却拿不到”的竞态。
    pub fn restart_refresh_request(&self, request_id: Uuid) -> Result<(), RefreshApprovalError> {
        lock(&self.shared.refresh).restart(Instant::now(), request_id)
    }

    /// 清掉某台来宾的续接请求与拒绝记录（正常连接/配对/撤销后调用）。
    fn clear_refresh_requests(&self, fingerprint: &Fingerprint) {
        lock(&self.shared.refresh).clear_for(fingerprint);
    }

    /// 交付一次已批准的续接：密封**当前**代次的运行秘密。
    ///
    /// 批准已在 `resolve` 中原子消费；这里只做密封。传入的会话事实全部来自
    /// 本次已认证连接，不接受请求方自报。参数即密封转录的字段，拆结构体只会
    /// 在唯一调用点增加中转；局部放行参数数量检查。
    #[allow(clippy::too_many_arguments)]
    fn seal_refresh_credential(
        &self,
        session_id: Uuid,
        peer: &PeerIdentity,
        exporter: &[u8; 32],
        client_nonce: &str,
        attempt_nonce: &str,
        request_id: Uuid,
        capabilities: &[String],
    ) -> ProtocolResult<RunCredential> {
        let key = RefreshCredentialKey::derive(exporter)?;
        let grant = RefreshGrantTranscript::new(
            session_id,
            self.identity.peer_identity(),
            peer.clone(),
            self.run_generation,
            client_nonce,
            attempt_nonce,
            request_id,
            capabilities,
        );
        let sealed = key.seal(&grant.to_bytes()?, &self.run_secret)?;
        Ok(RunCredential {
            host_generation: self.run_generation,
            nonce: sealed.nonce_hex(),
            ciphertext: sealed.ciphertext_hex(),
        })
    }

    /// 处理一条已接受的 TCP 连接。
    pub fn serve(
        &self,
        tcp: std::net::TcpStream,
        stop: Arc<AtomicBool>,
    ) -> ProtocolResult<ServeReport> {
        self.serve_inner(tcp, stop, None)
    }

    /// 在可跨会话复用的宿主连接上等待并处理下一次会话。
    ///
    /// 返回 `Ok(None)` 表示停止标志已置位或底层 TCP 干净关闭，尚未进入新的
    /// TLS 会话；`Ok(Some(report))` 表示完成了一次配对或会话。空闲等待不计入
    /// 握手超时，但每次真正握手仍受原 `handshake_timeout` 与 `frame_timeout`
    /// 约束，且配对窗口在会话开始时重新读取，避免把启动时旧策略沿用到配对。
    pub fn serve_next(
        &self,
        connection: &HostConnection,
        stop: Arc<AtomicBool>,
    ) -> ProtocolResult<Option<ServeReport>> {
        let Some(handshake_deadline) =
            connection.wait_for_client_hello(&stop, self.shared.policy.handshake_timeout)?
        else {
            return Ok(None);
        };
        self.serve_inner_transport(
            ServerTransport::Persistent {
                connection,
                handshake_deadline,
            },
            stop,
            None,
        )
        .map(Some)
    }

    /// 接受一条已配对会话，并把认证后的应用数据交给处理器。
    ///
    /// 处理器只看到 P12 已认证事实与协商能力；数据面不能通过 Hello 自称
    /// 机器/代次/能力。处理器在 SessionAccept 前建立会话，失败不发送接受。
    pub fn serve_with_data(
        &self,
        tcp: std::net::TcpStream,
        stop: Arc<AtomicBool>,
        handler: &mut dyn DataHandler,
    ) -> ProtocolResult<ServeReport> {
        self.serve_inner(tcp, stop, Some(handler))
    }

    /// 在持久宿主连接上完成下一次会话，并把认证后的数据交给同一处理器。
    ///
    /// 处理器只在整个底层 TCP 关闭或停止后释放；单次会话的 `on_open`/`on_close`
    /// 仍由本次会话边界成对调用。会话失败时调用方按
    /// [`HostConnection::can_continue_after_error`] 决定继续等待还是关闭 TCP。
    pub fn serve_with_data_next(
        &self,
        connection: &HostConnection,
        stop: Arc<AtomicBool>,
        handler: &mut dyn DataHandler,
    ) -> ProtocolResult<Option<ServeReport>> {
        let Some(handshake_deadline) =
            connection.wait_for_client_hello(&stop, self.shared.policy.handshake_timeout)?
        else {
            return Ok(None);
        };
        self.serve_inner_transport(
            ServerTransport::Persistent {
                connection,
                handshake_deadline,
            },
            stop,
            Some(handler),
        )
        .map(Some)
    }

    /// 接受一条已配对会话，只把已认证事实告知观察者。
    ///
    /// 用于宿主界面显示当前连接的协商能力：观察者拿不到发送数据的入口，
    /// 也改变不了协商结果，因此它不能把「显示」变成隱式的数据面授权。
    pub fn serve_with_observer(
        &self,
        tcp: std::net::TcpStream,
        stop: Arc<AtomicBool>,
        observer: &mut dyn SessionObserver,
    ) -> ProtocolResult<ServeReport> {
        let mut handler = ObserverHandler::new(observer);
        self.serve_inner(tcp, stop, Some(&mut handler))
    }

    fn serve_inner(
        &self,
        tcp: std::net::TcpStream,
        stop: Arc<AtomicBool>,
        handler: Option<&mut dyn DataHandler>,
    ) -> ProtocolResult<ServeReport> {
        self.serve_inner_transport(ServerTransport::Direct(tcp), stop, handler)
    }

    /// 在一次传输上执行完整会话状态机。
    ///
    /// Direct 与 Persistent 只在 TLS 接收端和收尾方式不同，认证、Hello/运行证明、
    /// 配对窗口快照、数据面回调与并发计数完全共用，避免两条路径产生安全语义分叉。
    fn serve_inner_transport(
        &self,
        transport: ServerTransport<'_>,
        stop: Arc<AtomicBool>,
        mut handler: Option<&mut dyn DataHandler>,
    ) -> ProtocolResult<ServeReport> {
        let active = self
            .shared
            .active_connections
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        let _active_guard = ActiveConnectionGuard(Arc::clone(&self.shared));

        let accepts_unknown = lock(&self.shared.pairing).allows_unknown_peer(Instant::now());
        let policy = if accepts_unknown {
            ServerPeerPolicy::AnyValidSelfSigned
        } else {
            ServerPeerPolicy::Known(Arc::new(HostPeerResolver {
                shared: Arc::clone(&self.shared),
            }))
        };
        let config = tls::server_config(&self.identity, policy)?;
        let mut tracker = PhaseTracker::new();
        let mut channel = match transport {
            ServerTransport::Direct(tcp) => TlsChannel::accept(
                tcp,
                config,
                self.shared.policy.handshake_timeout,
                self.shared.policy.frame_timeout,
            )?,
            ServerTransport::Persistent {
                connection,
                handshake_deadline,
            } => TlsChannel::accept_persistent(
                Arc::clone(&connection.stream),
                config,
                stop.as_ref(),
                handshake_deadline,
                self.shared.policy.frame_timeout,
            )?,
        };
        tracker.transition(Phase::TcpConnected)?;

        let facts = channel.peer_facts()?;
        tracker.transition(Phase::SecureChannel)?;
        if active > self.shared.policy.max_concurrent_connections {
            return self.deny(&mut channel, DenialReason::Busy);
        }

        let first: GuestFrame = recv_guest_until_stop(
            &mut channel,
            stop.as_ref(),
            self.shared.policy.frame_timeout,
        )?;
        let GuestFrame::Hello(hello) = first else {
            return self.deny(&mut channel, DenialReason::MalformedRequest);
        };
        if hello.validate().is_err() {
            return self.deny(&mut channel, DenialReason::MalformedRequest);
        }
        if hello.fingerprint != facts.fingerprint || hello.machine_uuid != facts.machine_uuid {
            return self.deny(&mut channel, DenialReason::MachineIdentityMismatch);
        }
        if hello.machine_uuid != self.target_machine_uuid {
            return self.deny(&mut channel, DenialReason::MachineIdentityMismatch);
        }

        // 运行绑定：已持有运行秘密的来宾必须证明它；首次配对的来宾还没有
        // 这份秘密，由一次性凭证的配对证明承担本阶段授权。Connect 永远
        // 不接受缺失的证明，因此“配对不打开会话”这一约束没有被放宽。
        let exporter = channel.exporter()?;
        if let Some(received) = &hello.run_proof {
            let transcript = RunProofTranscript {
                intent: hello.intent,
                machine_uuid: hello.machine_uuid,
                client_nonce: hello.client_nonce.clone(),
            };
            let expected = run_proof(&self.run_secret, &exporter, &transcript.to_bytes()?)?;
            let received = from_hex(received)?;
            if !verify_run_proof(&expected, &received) {
                return self.deny(&mut channel, DenialReason::RunBindingMismatch);
            }
        } else if hello.intent == Intent::Connect && hello.refresh.is_none() {
            // `Hello::validate` 已拒绝这种组合；保留这道分支，避免将来
            // 放宽输入校验时静默接受一个没有任何证明的会话。
            return self.deny(&mut channel, DenialReason::RunBindingMismatch);
        }

        let protocol = match hello.versions.negotiate(&ProtocolRange::CURRENT) {
            Ok(protocol) => protocol,
            Err(error) => {
                return self.deny(&mut channel, error.denial_reason());
            }
        };
        let capabilities = match self.capabilities.negotiate(&hello.capabilities) {
            Ok(capabilities) => capabilities,
            Err(error) => {
                return self.deny(&mut channel, error.denial_reason());
            }
        };
        tracker.transition(Phase::Negotiated)?;
        let peer = PeerIdentity {
            machine_uuid: facts.machine_uuid,
            fingerprint: facts.fingerprint.clone(),
        };

        match hello.intent {
            crate::wire::Intent::Pair => self.handle_pair(
                &mut channel,
                &mut tracker,
                hello,
                peer,
                protocol,
                capabilities,
                stop.as_ref(),
            ),
            crate::wire::Intent::Connect => self.handle_connect(
                &mut channel,
                &mut tracker,
                &hello,
                &facts,
                &exporter,
                protocol,
                capabilities,
                Arc::clone(&stop),
                handler.take(),
            ),
        }
    }

    /// 发送拒绝帧并返回统一错误。对端只收到稳定原因码。
    ///
    /// 收尾必须走 `close_after_rejection` 而不是直接关套接字：`busy` 在读取
    /// 来宾首帧之前就判定，接收队列里通常还有对端已经发出的 Hello/SessionOpen，
    /// 带着未读数据关闭会被系统变成 RST，连刚写出的拒绝帧一起作废。
    fn deny<T>(&self, channel: &mut TlsChannel, reason: DenialReason) -> ProtocolResult<T> {
        let _ = channel.send(&HostFrame::SessionDenied(SessionDenied {
            reason,
            retry_after_ms: None,
        }));
        channel.close_after_rejection();
        Err(ProtocolError::Denied(reason))
    }

    /// 配对交换的停止闸门：服务停止后立即中止，不再等待下一帧或写入登记。
    fn stop_requested(stop: &AtomicBool) -> ProtocolResult<()> {
        if stop.load(Ordering::Relaxed) {
            Err(ProtocolError::Closed(CloseReason::ServerShutdown))
        } else {
            Ok(())
        }
    }

    /// 等发起续接请求的同一连接回执单次确认码，并等待本机用户批准/拒绝。
    ///
    /// 批准只绑定这条活跃会话：连接一结束（超时、关闭、被替换、重新请求）
    /// 请求就由守卫释放，后续连接不能接手未消费的批准。确认值只在来宾进程
    /// 内存与用户可见终端/界面上出现；这里只做常量时间比对，不把它写进日志。
    /// 等待分 100ms 切片，既能及时响应停止/撤销/用户操作，又使等待有明确
    /// 上界：确认最多 5 秒，之后到待批/批准的硬上界（`REFRESH_SESSION_MAX_MS`）。
    #[allow(clippy::too_many_arguments)]
    fn await_refresh_session(
        &self,
        channel: &mut TlsChannel,
        record: &PairedGuestRecord,
        request_id: Uuid,
        owner: Uuid,
        confirmation_code: &str,
        attempt_nonce: &str,
        stop: &AtomicBool,
    ) -> ProtocolResult<()> {
        let confirm_deadline = Instant::now() + REFRESH_CONFIRM_TIMEOUT;
        // 首次检查 stop/撤销前就收紧写超时，避免拒绝/关闭帧在异常慢连接上
        // 沿用握手期的大超时，拖住停止或撤销流程。
        channel.set_io_timeout(REFRESH_WAIT_SLICE)?;
        loop {
            self.refresh_wait_check(channel, record, stop)?;
            if Instant::now() >= confirm_deadline {
                channel.shutdown();
                return Err(ProtocolError::Timeout {
                    stage: "refresh_confirm",
                });
            }
            channel.set_io_timeout(REFRESH_WAIT_SLICE)?;
            let wait = confirm_deadline
                .saturating_duration_since(Instant::now())
                .min(REFRESH_WAIT_SLICE)
                .max(Duration::from_millis(1));
            match channel.recv_step::<GuestFrame>(wait) {
                Ok(Some(GuestFrame::RefreshConfirm(confirm))) => {
                    if Instant::now() >= confirm_deadline {
                        channel.shutdown();
                        return Err(ProtocolError::Timeout {
                            stage: "refresh_confirm",
                        });
                    }
                    if confirm.validate().is_err()
                        || !constant_time_code_eq(confirmation_code, &confirm.confirmation_code)
                    {
                        return self.deny(channel, DenialReason::MalformedRequest);
                    }
                    let now = Instant::now();
                    let accepted = {
                        lock(&self.shared.refresh).confirm(
                            now,
                            request_id,
                            owner,
                            &record.guest,
                            self.run_generation,
                            attempt_nonce,
                            &confirm.confirmation_code,
                        )
                    };
                    match accepted {
                        Ok(()) => break,
                        Err(_) => {
                            // 确认码不匹配或请求已不存在：不泄露内部状态；若恰好是
                            // 已撤销/已停止/用户已拒绝，明确回送对应终局原因。
                            self.refresh_wait_check(channel, record, stop)?;
                            let wait = lock(&self.shared.refresh).decision(
                                Instant::now(),
                                request_id,
                                owner,
                            );
                            if wait == RefreshWait::Rejected {
                                let _ = channel.send(&HostFrame::SessionDenied(SessionDenied {
                                    reason: DenialReason::RefreshRejected,
                                    retry_after_ms: None,
                                }));
                                channel.close_after_rejection();
                                return Err(ProtocolError::Denied(DenialReason::RefreshRejected));
                            }
                            return self.deny(channel, DenialReason::MalformedRequest);
                        }
                    }
                }
                Ok(Some(_)) => return self.deny(channel, DenialReason::MalformedRequest),
                Ok(None) | Err(ProtocolError::Timeout { .. }) => continue,
                Err(error) => {
                    channel.shutdown();
                    return Err(error);
                }
            }
        }

        // 确认已回执：等待本机用户决定。切片读取同时发现来宾提前关闭或发送
        // 意外帧，避免一个失联连接长时间占着请求。批准生效后不主动提前写
        // 接受帧，而是等来宾下一次同连接回执（轮询）到达时立即返回，让接受帧
        // 落在来宾正读取的短窗口内，不受代理睡眠时长影响。
        loop {
            self.refresh_wait_check(channel, record, stop)?;
            let now = Instant::now();
            let decision = { lock(&self.shared.refresh).decision(now, request_id, owner) };
            match decision {
                RefreshWait::Waiting | RefreshWait::Approved => {}
                RefreshWait::Rejected => {
                    let _ = channel.send(&HostFrame::SessionDenied(SessionDenied {
                        reason: DenialReason::RefreshRejected,
                        retry_after_ms: None,
                    }));
                    channel.close_after_rejection();
                    return Err(ProtocolError::Denied(DenialReason::RefreshRejected));
                }
                RefreshWait::Gone => {
                    // 过期、重新请求、撤销或硬上界：关闭连接，不签发凭据。
                    channel.shutdown();
                    return Err(ProtocolError::Timeout {
                        stage: "refresh_decision",
                    });
                }
            }
            channel.set_io_timeout(REFRESH_WAIT_SLICE)?;
            match channel.recv_step::<GuestFrame>(REFRESH_WAIT_SLICE) {
                Ok(Some(GuestFrame::RefreshConfirm(confirm))) => {
                    if confirm.validate().is_err()
                        || !constant_time_code_eq(confirmation_code, &confirm.confirmation_code)
                    {
                        return self.deny(channel, DenialReason::MalformedRequest);
                    }
                    let now = Instant::now();
                    let confirmed = {
                        lock(&self.shared.refresh).confirm(
                            now,
                            request_id,
                            owner,
                            &record.guest,
                            self.run_generation,
                            attempt_nonce,
                            &confirm.confirmation_code,
                        )
                    };
                    if confirmed.is_err() {
                        // 请求已被拒绝/过期/撤销：回到循环顶部按真实决定处理；
                        // 不把已拒绝的请求误报为协议损坏。
                        continue;
                    }
                    let decision = lock(&self.shared.refresh).decision(now, request_id, owner);
                    match decision {
                        RefreshWait::Approved => {
                            let taken = lock(&self.shared.refresh).take_approved(
                                Instant::now(),
                                request_id,
                                owner,
                            );
                            if taken {
                                return Ok(());
                            }
                            channel.shutdown();
                            return Err(ProtocolError::Timeout {
                                stage: "refresh_decision",
                            });
                        }
                        RefreshWait::Rejected => {
                            let _ = channel.send(&HostFrame::SessionDenied(SessionDenied {
                                reason: DenialReason::RefreshRejected,
                                retry_after_ms: None,
                            }));
                            channel.close_after_rejection();
                            return Err(ProtocolError::Denied(DenialReason::RefreshRejected));
                        }
                        RefreshWait::Gone => {
                            channel.shutdown();
                            return Err(ProtocolError::Timeout {
                                stage: "refresh_decision",
                            });
                        }
                        RefreshWait::Waiting => {}
                    }
                }
                Ok(Some(GuestFrame::Close(close))) => {
                    let _ = channel.send(&HostFrame::Close(Close {
                        reason: close.reason,
                    }));
                    channel.shutdown();
                    return Err(ProtocolError::Closed(close.reason));
                }
                Ok(Some(_)) => return self.deny(channel, DenialReason::MalformedRequest),
                Ok(None) | Err(ProtocolError::Timeout { .. }) => {}
                Err(error) => {
                    channel.shutdown();
                    return Err(error);
                }
            }
        }
    }

    /// 等待续接决定期间的停止/撤销检查：与活动会话使用同一套判据。
    fn refresh_wait_check(
        &self,
        channel: &mut TlsChannel,
        record: &PairedGuestRecord,
        stop: &AtomicBool,
    ) -> ProtocolResult<()> {
        if stop.load(Ordering::Relaxed) {
            let _ = channel.send(&HostFrame::Close(Close {
                reason: CloseReason::ServerShutdown,
            }));
            channel.shutdown();
            return Err(ProtocolError::Closed(CloseReason::ServerShutdown));
        }
        if self.is_revoked(&record.guest.fingerprint) {
            let _ = channel.send(&HostFrame::SessionDenied(SessionDenied {
                reason: DenialReason::IdentityRevoked,
                retry_after_ms: None,
            }));
            channel.close_after_rejection();
            return Err(ProtocolError::Denied(DenialReason::IdentityRevoked));
        }
        Ok(())
    }

    /// 完成配对握手。
    #[allow(clippy::too_many_arguments)]
    fn handle_pair(
        &self,
        channel: &mut TlsChannel,
        tracker: &mut PhaseTracker,
        hello: Hello,
        peer: PeerIdentity,
        protocol: ProtocolVersion,
        capabilities: CapabilitySet,
        stop: &AtomicBool,
    ) -> ProtocolResult<ServeReport> {
        Self::stop_requested(stop)?;
        let now = Instant::now();
        let (info, unavailable) = {
            let book = lock(&self.shared.pairing);
            (book.info(now), book.unavailable_reason(now))
        };
        if let Some(reason) = unavailable {
            return self.deny(channel, reason);
        }
        let Some(window) = info else {
            return self.deny(channel, DenialReason::PairingNotArmed);
        };
        // 在交换开始前快照撤销证据（事件计数 + 按身份的撤销表）：交换期间发生
        // 的任何真实撤销/撤销清除都必须阻止本次登记，即使来宾随后交回了合法回执。
        let revocations_before = self.registration_evidence();

        let session_id = Uuid::new_v4();
        let pairing_id = Uuid::new_v4();
        let host_nonce = random_nonce()?;
        let host_nonce_hex = to_hex(&host_nonce);
        let transcript = PairingTranscript::new(PairingTranscriptInput {
            protocol,
            pairing_id,
            session_id,
            host: &self.identity.peer_identity(),
            guest: &peer,
            host_generation: self.run_generation,
            host_nonce: &host_nonce_hex,
            guest_nonce: &hello.client_nonce,
            capabilities: &capabilities.names(),
        });
        let transcript_bytes = transcript.to_bytes()?;

        channel.send(&HostFrame::PairingChallenge(
            crate::wire::PairingChallenge {
                session_id,
                pairing_id,
                host: self.identity.peer_identity(),
                host_generation: self.run_generation,
                host_nonce: host_nonce_hex,
                protocol,
                capabilities: capabilities.names(),
                expires_in_ms: window.expires_in_ms,
            },
        ))?;

        let proof: GuestFrame =
            match recv_guest_until_stop(channel, stop, self.shared.policy.frame_timeout) {
                Ok(proof) => proof,
                Err(error)
                    if matches!(&error, ProtocolError::Closed(CloseReason::ServerShutdown)) =>
                {
                    return Err(error);
                }
                Err(error) => {
                    lock(&self.shared.pairing).consume_attempt();
                    return Err(error);
                }
            };
        let GuestFrame::PairingProof(PairingProof { guest_proof }) = proof else {
            lock(&self.shared.pairing).consume_attempt();
            return self.deny(channel, DenialReason::MalformedRequest);
        };
        let guest_proof = match from_hex(&guest_proof) {
            Ok(proof) if proof.len() == 32 => proof,
            _ => {
                lock(&self.shared.pairing).consume_attempt();
                return self.deny(channel, DenialReason::MalformedRequest);
            }
        };

        Self::stop_requested(stop)?;
        let exporter = channel.exporter()?;
        let confirmation = {
            let mut pairing = lock(&self.shared.pairing);
            match pairing.verify_and_prove(
                Instant::now(),
                &exporter,
                &transcript_bytes,
                peer.machine_uuid,
                &guest_proof,
            ) {
                Ok(confirmation) => confirmation,
                Err(error) => {
                    let reason = error.denial_reason();
                    return self.deny(channel, reason);
                }
            }
        };
        let host_proof = confirmation.host_proof;
        // 运行凭据只能在凭证刚被消费的这条通道上产生：先在内存里密封好，
        // 等配对登记落盘成功后再随确认帧发出，避免登记失败却已经交出了秘密。
        let sealed_credential = match confirmation
            .credential_key
            .seal(&transcript_bytes, &self.run_secret)
        {
            Ok(sealed) => sealed,
            Err(error) => {
                let reason = error.denial_reason();
                return self.deny(channel, reason);
            }
        };

        let record = PairedGuestRecord {
            guest: peer.clone(),
            pairing_id,
            paired_at_unix_ms: unix_ms_now(),
            protocol,
            capabilities: capabilities.names(),
        };
        // 先交付密封凭据，再等来宾回执，**最后**写入注册表：
        // - 断线/崩溃发生在回执前时，宿主持久层没有任何变更，界面不会误显示
        //   “已配对”，也不会把我方旧指纹误撤销；
        // - 来宾只有在收到 `pairing_committed` 后才保存本地记录。
        Self::stop_requested(stop)?;
        channel.send(&HostFrame::PairingGrant(crate::wire::PairingGrant {
            pairing_id,
            host_proof: to_hex(&host_proof),
            paired_at_unix_ms: unix_ms_now(),
            host_generation: self.run_generation,
            run_credential: RunCredential {
                host_generation: self.run_generation,
                nonce: sealed_credential.nonce_hex(),
                ciphertext: sealed_credential.ciphertext_hex(),
            },
        }))?;

        Self::stop_requested(stop)?;
        let receipt: GuestFrame =
            match recv_guest_until_stop(channel, stop, self.shared.policy.frame_timeout) {
                Ok(receipt) => receipt,
                Err(ProtocolError::Closed(CloseReason::ServerShutdown)) => {
                    return Err(ProtocolError::Closed(CloseReason::ServerShutdown));
                }
                Err(_) => {
                    // 包括帧超时与对端断开：都不能登记。
                    return self.deny(channel, DenialReason::PairingNotConfirmed);
                }
            };
        let GuestFrame::PairingReceipt(PairingReceipt { receipt_proof }) = receipt else {
            return self.deny(channel, DenialReason::PairingNotConfirmed);
        };
        let received = match from_hex(&receipt_proof) {
            Ok(proof) if proof.len() == 32 => proof,
            _ => return self.deny(channel, DenialReason::PairingNotConfirmed),
        };
        if !confirmation.credential_key.verify_receipt(
            &transcript_bytes,
            &self.run_secret,
            &received,
        ) {
            return self.deny(channel, DenialReason::PairingNotConfirmed);
        }

        Self::stop_requested(stop)?;
        if let Err(error) = self.register_guest_confirmed(record, &revocations_before) {
            let reason = error.denial_reason();
            return self.deny(channel, reason);
        }

        // 登记已落盘：告诉来宾可以保存本地记录。丢失这一帧时来宾会重新配对，
        // 宿主重复登记同一身份是幂等的，不会丢掉旧授权。
        channel.send(&HostFrame::PairingCommitted(
            crate::wire::PairingCommitted {
                pairing_id,
                host_generation: self.run_generation,
                committed_at_unix_ms: unix_ms_now(),
            },
        ))?;
        // 新配对已完成旧请求不再有意义；同一身份重新配对应从干净状态开始。
        self.clear_refresh_requests(&peer.fingerprint);
        tracker.transition(Phase::Closing)?;
        tracker.transition(Phase::Closed)?;
        channel.shutdown();
        Ok(ServeReport {
            peer: Some(peer),
            host_generation: self.run_generation,
            protocol: Some(protocol),
            capabilities: capabilities.names(),
            session_id: Some(session_id),
            heartbeats: 0,
            outcome: ServeOutcome::Paired { pairing_id },
        })
    }

    /// 建立已配对会话并进入心跳循环。
    /// 建立已配对会话并进入心跳循环。
    ///
    /// 参数包含通道、状态机、证书事实、协商结果、停止标志与可选数据面
    /// 处理器；拆结构体会让唯一调用点更绕，局部放行参数数量检查。
    #[allow(clippy::too_many_arguments)]
    fn handle_connect(
        &self,
        channel: &mut TlsChannel,
        tracker: &mut PhaseTracker,
        hello: &Hello,
        facts: &CertificateFacts,
        exporter: &[u8; 32],
        protocol: ProtocolVersion,
        capabilities: CapabilitySet,
        stop: Arc<AtomicBool>,
        mut handler: Option<&mut dyn DataHandler>,
    ) -> ProtocolResult<ServeReport> {
        let peer = PeerIdentity {
            machine_uuid: facts.machine_uuid,
            fingerprint: facts.fingerprint.clone(),
        };
        let record = match self.authorize(facts) {
            Ok(record) => record,
            Err(reason) => return self.deny(channel, reason),
        };

        let open = match recv_guest_until_stop(
            channel,
            stop.as_ref(),
            self.shared.policy.frame_timeout,
        )? {
            GuestFrame::SessionOpen(open) => open,
            _ => {
                return self.deny(channel, DenialReason::MalformedRequest);
            }
        };
        if open.pairing_id != record.pairing_id
            || open.machine_uuid != facts.machine_uuid
            || open.fingerprint != record.guest.fingerprint
        {
            return self.deny(channel, DenialReason::MachineIdentityMismatch);
        }

        let session_id = Uuid::new_v4();
        // 续接路径（P12j）：先验证持久身份签名与一次性尝试随机数，再交给
        // **本机用户批准**。没有批准时只返回请求标识并关闭，绝不签发凭据；
        // 批准被原子消费后才密封当前代次的运行秘密。普通 Connect 的
        // 同代次运行证明仍直接放行，不需要批准。
        let approved = match &hello.refresh {
            None => None,
            Some(proof) => {
                let certificate = channel.peer_certificate()?;
                let transcript = RefreshProofTranscript {
                    intent: Intent::Connect,
                    machine_uuid: facts.machine_uuid,
                    client_nonce: hello.client_nonce.clone(),
                    exporter: to_hex(exporter),
                    attempt_nonce: proof.attempt_nonce.clone(),
                    request_id: proof.request_id,
                };
                let signature = from_hex(&proof.signature)?;
                if !verify_refresh_proof(&certificate, &transcript.to_bytes()?, &signature) {
                    return self.deny(channel, DenialReason::RefreshProofInvalid);
                }
                let decision = {
                    let mut book = lock(&self.shared.refresh);
                    let owner = Uuid::new_v4();
                    let resolved = book.resolve_with_capabilities(
                        Instant::now(),
                        &record.guest,
                        self.run_generation,
                        &proof.attempt_nonce,
                        proof.request_id,
                        owner,
                        &capabilities.names(),
                    )?;
                    (owner, resolved)
                };
                let (owner, decision) = decision;
                match decision {
                    RefreshResolution::Rejected => {
                        return self.deny(channel, DenialReason::RefreshRejected);
                    }
                    RefreshResolution::Conflict { retry_after_ms } => {
                        // 另一条活跃会话正占用这台来宾：不覆盖、不发凭据；
                        // 告诉调用方按退避重试，而不是让它以为身份失败。
                        let _ = channel.send(&HostFrame::SessionDenied(SessionDenied {
                            reason: DenialReason::RefreshConflict,
                            retry_after_ms: Some(retry_after_ms),
                        }));
                        channel.close_after_rejection();
                        return Err(ProtocolError::Denied(DenialReason::RefreshConflict));
                    }
                    RefreshResolution::Pending {
                        request_id,
                        expires_in_ms,
                        confirmation_code,
                    } => {
                        // 守住这条连接名下的请求：任何退出路径都会释放它，
                        // 防止批准留给后续连接冒领。
                        let _guard = RefreshSessionGuard {
                            shared: Arc::clone(&self.shared),
                            owner,
                        };
                        channel.send(&HostFrame::RefreshPending(RefreshPending {
                            request_id,
                            expires_in_ms,
                            confirmation_code: confirmation_code.clone(),
                        }))?;
                        self.await_refresh_session(
                            channel,
                            &record,
                            request_id,
                            owner,
                            &confirmation_code,
                            &proof.attempt_nonce,
                            stop.as_ref(),
                        )?;
                        Some((request_id, proof.attempt_nonce.clone()))
                    }
                    RefreshResolution::Approved { request_id } => {
                        Some((request_id, proof.attempt_nonce.clone()))
                    }
                }
            }
        };
        let run_credential = match approved {
            None => None,
            Some((request_id, attempt_nonce)) => Some(self.seal_refresh_credential(
                session_id,
                &peer,
                exporter,
                &hello.client_nonce,
                &attempt_nonce,
                request_id,
                &capabilities.names(),
            )?),
        };

        if let Some(handler) = handler.as_deref_mut() {
            let context = SessionDataContext {
                session_id,
                local_machine_uuid: self.machine.machine_uuid,
                peer: peer.clone(),
                host_generation: self.run_generation,
                protocol,
                capabilities: capabilities.names(),
            };
            if handler.on_open(&context).is_err() {
                handler.on_close();
                return self.deny(channel, DenialReason::Internal);
            }
        }
        let mut handler_guard = HandlerGuard { handler };
        channel.send(&HostFrame::SessionAccept(SessionAccept {
            session_id,
            protocol,
            capabilities: capabilities.names(),
            peer: self.identity.peer_identity(),
            host_generation: self.run_generation,
            heartbeat_interval_ms: duration_ms(self.shared.policy.heartbeat.interval),
            heartbeat_timeout_ms: duration_ms(self.shared.policy.heartbeat.timeout),
            run_credential,
        }))?;
        // 该设备已经接入（运行证明或一次已消费的批准）；任何残留的待批请求
        // 都作废，避免旧请求在新会话期间被误批准。
        self.clear_refresh_requests(&record.guest.fingerprint);
        {
            let mut sessions = lock(&self.shared.sessions);
            sessions.insert(facts.machine_uuid, session_id);
        }
        let _session_guard = SessionSlotGuard {
            shared: Arc::clone(&self.shared),
            machine_uuid: facts.machine_uuid,
            session_id,
        };
        tracker.transition(Phase::Active)?;

        let slice = self.shared.policy.heartbeat.poll_slice();
        channel.set_io_timeout(slice)?;
        let mut last_activity = Instant::now();
        let mut heartbeats = 0u64;
        // 会话报告需要本次连接自己的协商事实；把它固定成本地值，避免从
        // 共享状态读取后被并发会话覆盖。
        macro_rules! finish {
            ($reason:expr) => {
                self.finish_session(
                    tracker,
                    &peer,
                    heartbeats,
                    $reason,
                    protocol,
                    &capabilities,
                    session_id,
                )
            };
        }
        loop {
            if stop.load(Ordering::Relaxed) {
                close_gracefully(channel, CloseReason::ServerShutdown);
                return finish!(CloseReason::ServerShutdown);
            }
            if self.is_revoked(&record.guest.fingerprint) {
                close_gracefully(channel, CloseReason::Revoked);
                return finish!(CloseReason::Revoked);
            }
            if !self.is_current_session(facts.machine_uuid, session_id) {
                close_gracefully(channel, CloseReason::Superseded);
                return finish!(CloseReason::Superseded);
            }
            let now = Instant::now();
            let heartbeat_deadline = last_activity + self.shared.policy.heartbeat.timeout;
            if now >= heartbeat_deadline {
                close_gracefully(channel, CloseReason::HeartbeatTimeout);
                return finish!(CloseReason::HeartbeatTimeout);
            }
            let wait = heartbeat_deadline
                .saturating_duration_since(now)
                .min(slice)
                .max(Duration::from_millis(1));

            match channel.recv_step::<GuestFrame>(wait) {
                Ok(Some(frame)) => {
                    // 完整帧也必须在总心跳期限内到达；滴灌补齐的迟到帧不能
                    // 被当作有效活动继续延长会话。
                    if Instant::now() >= last_activity + self.shared.policy.heartbeat.timeout {
                        close_gracefully(channel, CloseReason::HeartbeatTimeout);
                        return finish!(CloseReason::HeartbeatTimeout);
                    }
                    if stop.load(Ordering::Relaxed) {
                        close_gracefully(channel, CloseReason::ServerShutdown);
                        return finish!(CloseReason::ServerShutdown);
                    }
                    if self.is_revoked(&record.guest.fingerprint) {
                        close_gracefully(channel, CloseReason::Revoked);
                        return finish!(CloseReason::Revoked);
                    }
                    if !self.is_current_session(facts.machine_uuid, session_id) {
                        close_gracefully(channel, CloseReason::Superseded);
                        return finish!(CloseReason::Superseded);
                    }
                    match frame {
                        GuestFrame::Ping(ping) => {
                            // 活跃会话默认 io_timeout 只是读轮询切片；整帧回复
                            // 必须用协商的心跳总期限，且写阻塞期间仍要能响应
                            // stop/撤销/会话取代，不能停在阻塞写里直到总期限。
                            if let Err(error) = self.send_active_reply(
                                channel,
                                stop.as_ref(),
                                &record,
                                facts.machine_uuid,
                                session_id,
                                &HostFrame::Pong(Pong { seq: ping.seq }),
                            ) {
                                if let ProtocolError::Closed(reason) = error {
                                    close_gracefully(channel, reason);
                                    return finish!(reason);
                                }
                                return Err(error);
                            }
                            last_activity = Instant::now();
                            heartbeats = heartbeats.saturating_add(1);
                        }
                        GuestFrame::Close(close) => {
                            close_gracefully(channel, close.reason);
                            return finish!(close.reason);
                        }
                        GuestFrame::Data(frame) => {
                            let Some(handler) = handler_guard.handler.as_deref_mut() else {
                                let _ = channel.send(&HostFrame::Close(Close {
                                    reason: CloseReason::ProtocolError,
                                }));
                                channel.shutdown();
                                tracker.transition(Phase::Failed)?;
                                return Err(ProtocolError::ProtocolViolation {
                                    reason: "application data without a handler",
                                });
                            };
                            if let Err(error) = validate_application_payload(&frame.payload) {
                                let _ = channel.send(&HostFrame::Close(Close {
                                    reason: CloseReason::ProtocolError,
                                }));
                                channel.shutdown();
                                tracker.transition(Phase::Failed)?;
                                return Err(error);
                            }
                            match handler.on_data(&frame.payload) {
                                Ok(Some(response)) => {
                                    if let Err(error) = validate_application_payload(&response) {
                                        let _ = channel.send(&HostFrame::Close(Close {
                                            reason: CloseReason::ProtocolError,
                                        }));
                                        channel.shutdown();
                                        tracker.transition(Phase::Failed)?;
                                        return Err(error);
                                    }
                                    if let Err(error) = self.send_active_reply(
                                        channel,
                                        stop.as_ref(),
                                        &record,
                                        facts.machine_uuid,
                                        session_id,
                                        &HostFrame::Data(DataFrame { payload: response }),
                                    ) {
                                        if let ProtocolError::Closed(reason) = error {
                                            close_gracefully(channel, reason);
                                            return finish!(reason);
                                        }
                                        return Err(error);
                                    }
                                }
                                Ok(None) => {}
                                Err(error) => {
                                    let _ = channel.send(&HostFrame::Close(Close {
                                        reason: CloseReason::ProtocolError,
                                    }));
                                    channel.shutdown();
                                    tracker.transition(Phase::Failed)?;
                                    return Err(error);
                                }
                            }
                            last_activity = Instant::now();
                        }
                        _ => {
                            let _ = channel.send(&HostFrame::Close(Close {
                                reason: CloseReason::ProtocolError,
                            }));
                            channel.shutdown();
                            tracker.transition(Phase::Failed)?;
                            return Err(ProtocolError::ProtocolViolation {
                                reason: "unexpected frame in active session",
                            });
                        }
                    }
                }
                Ok(None) => continue,
                Err(ProtocolError::Timeout { .. }) => continue,
                Err(error) => {
                    channel.shutdown();
                    tracker.transition(Phase::Failed)?;
                    return Err(error);
                }
            }
        }
    }

    /// 判断指定会话是否仍是该机器的最新会话。
    fn is_current_session(&self, machine_uuid: Uuid, session_id: Uuid) -> bool {
        lock(&self.shared.sessions).get(&machine_uuid) == Some(&session_id)
    }

    /// 活跃会话写回复期间的取消判据。
    ///
    /// 返回正常关闭原因而不是传输错误：stop、撤销、会话取代都是权威终止条件，
    /// 即使发生在半帧回复发送中，也应以对应原因结束会话并尽快通知调用方；
    /// 传输层会丢弃不确定的部分帧，不允许后续复用或 flush。
    fn active_send_cancel_reason(
        &self,
        stop: &AtomicBool,
        record: &PairedGuestRecord,
        machine_uuid: Uuid,
        session_id: Uuid,
    ) -> Option<CloseReason> {
        if stop.load(Ordering::Relaxed) {
            Some(CloseReason::ServerShutdown)
        } else if self.is_revoked(&record.guest.fingerprint) {
            Some(CloseReason::Revoked)
        } else if !self.is_current_session(machine_uuid, session_id) {
            Some(CloseReason::Superseded)
        } else {
            None
        }
    }

    /// 发送宿主活动会话的回复帧。
    ///
    /// 使用协商心跳总期限作为整帧写期限（不能用 poll_slice 截断），同时通过
    /// 非阻塞等待短切片检查 stop/撤销/会话取代，使宿主 stop 与撤销不被慢读
    /// 或不读回复的来宾拖到心跳超时；取消或真实写错误由传输层统一 poison。
    #[allow(clippy::too_many_arguments)]
    fn send_active_reply<T: Serialize>(
        &self,
        channel: &mut TlsChannel,
        stop: &AtomicBool,
        record: &PairedGuestRecord,
        machine_uuid: Uuid,
        session_id: Uuid,
        frame: &T,
    ) -> ProtocolResult<()> {
        let deadline = Instant::now() + self.shared.policy.heartbeat.timeout;
        channel.send_until_cancellable(frame, deadline, || {
            self.active_send_cancel_reason(stop, record, machine_uuid, session_id)
        })
    }

    /// 结束会话并生成报告。
    /// 结束会话并生成报告。
    ///
    /// 协商事实由调用方沿同一条会话路径传入，避免从这里再读共享状态；
    /// 否则并发会话会把另一条连接的能力写进本报告。
    #[allow(clippy::too_many_arguments)]
    fn finish_session(
        &self,
        tracker: &mut PhaseTracker,
        peer: &PeerIdentity,
        heartbeats: u64,
        reason: CloseReason,
        protocol: ProtocolVersion,
        capabilities: &CapabilitySet,
        session_id: Uuid,
    ) -> ProtocolResult<ServeReport> {
        tracker.transition(Phase::Closing)?;
        tracker.transition(Phase::Closed)?;
        Ok(ServeReport {
            peer: Some(peer.clone()),
            host_generation: self.run_generation,
            protocol: Some(protocol),
            capabilities: capabilities.names(),
            session_id: Some(session_id),
            heartbeats,
            outcome: ServeOutcome::SessionClosed { reason },
        })
    }
}

/// 发送关闭帧并短暂等待对端读完。
///
/// 收尾等待也受总期限约束；慢速滴灌字节不能拖住停止/撤销后的关闭流程。
fn close_gracefully(channel: &mut TlsChannel, reason: CloseReason) {
    // 发送 Close 与等待对端读完都限制在 100ms，避免对端不读/慢读时收尾
    // 沿用会话默认的大写超时而阻塞停止或撤销流程。
    let deadline = Instant::now() + Duration::from_millis(100);
    let _ = channel.set_io_timeout(Duration::from_millis(100));
    let _ = channel.send_until(&HostFrame::Close(Close { reason }), deadline);
    let _ = channel.recv_until::<GuestFrame>(Instant::now() + Duration::from_millis(100));
    channel.shutdown();
}

/// 带停止轮询的来宾帧读取：总等待不超过 `timeout`，每 100ms 切片检查停止。
///
/// 配对交换与连接打开阶段可能等待对端帧；固定一次 `frame_timeout` 读取会让
/// 服务停止被拖到 10 秒，且对端滴灌半帧时无法及时退出。这里保持原总超时语义，
/// 每次只做一次有界缓冲读取尝试，使 stop 与总 deadline 在每次读后都可检查；
/// 半帧缓冲仍由 `TlsChannel` 保留。
fn recv_guest_until_stop(
    channel: &mut TlsChannel,
    stop: &AtomicBool,
    timeout: Duration,
) -> ProtocolResult<GuestFrame> {
    let deadline = Instant::now() + timeout;
    loop {
        if stop.load(Ordering::Relaxed) {
            let _ = channel.set_io_timeout(timeout);
            return Err(ProtocolError::Closed(CloseReason::ServerShutdown));
        }
        let now = Instant::now();
        if now >= deadline {
            let _ = channel.set_io_timeout(timeout);
            return Err(ProtocolError::Timeout { stage: "frame" });
        }
        let slice = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(100))
            .max(Duration::from_millis(1));
        match channel.recv_step::<GuestFrame>(slice) {
            Ok(Some(frame)) => {
                if Instant::now() >= deadline {
                    let _ = channel.set_io_timeout(timeout);
                    return Err(ProtocolError::Timeout { stage: "frame" });
                }
                channel.set_io_timeout(timeout)?;
                return Ok(frame);
            }
            Ok(None) => continue,
            Err(ProtocolError::Timeout { stage: "frame" }) => continue,
            Err(error) => {
                let _ = channel.set_io_timeout(timeout);
                return Err(error);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::crypto::{
        EXPORTER_LABEL, GUEST_PROOF_DOMAIN, HOST_PROOF_DOMAIN, PairingToken, RunCredentialKey,
        SealedRunCredential, pairing_proof, verify_pairing_proof,
    };
    use crate::pairing::{PairingTranscript, PairingTranscriptInput};
    use crate::secure_store::{MemorySecureStore, StoreError};
    use crate::session::HeartbeatPolicy;
    use crate::tls::{self, ClientPeerPolicy};
    use crate::transport::{TlsChannel, read_frame_buffered, write_frame};
    use crate::wire::{Close, PairingGrant, PairingProof, PairingReceipt, Ping, Pong, SessionOpen};
    use rustls::pki_types::ServerName;
    use rustls::{ClientConnection, StreamOwned};
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    #[derive(Clone)]
    struct FlakyStore {
        inner: Arc<Mutex<MemorySecureStore>>,
        fail_put: Arc<AtomicBool>,
    }

    impl FlakyStore {
        fn new() -> Self {
            Self {
                inner: Arc::new(Mutex::new(MemorySecureStore::new())),
                fail_put: Arc::new(AtomicBool::new(false)),
            }
        }

        fn fail_puts(&self, fail: bool) {
            self.fail_put.store(fail, Ordering::SeqCst);
        }
    }

    impl SecureStore for FlakyStore {
        fn get(&mut self, slot: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, StoreError> {
            self.inner.lock().unwrap().get(slot)
        }

        fn put(&mut self, slot: &str, value: &[u8]) -> Result<(), StoreError> {
            if self.fail_put.load(Ordering::SeqCst) {
                return Err(StoreError::Io {
                    kind: std::io::ErrorKind::Other,
                });
            }
            self.inner.lock().unwrap().put(slot, value)
        }

        fn remove(&mut self, slot: &str) -> Result<(), StoreError> {
            self.inner.lock().unwrap().remove(slot)
        }
    }

    fn policy() -> ChannelPolicy {
        ChannelPolicy {
            heartbeat: HeartbeatPolicy::from_millis(100, 400).unwrap(),
            handshake_timeout: Duration::from_secs(3),
            frame_timeout: Duration::from_secs(3),
            pairing: crate::pairing::PairingPolicy {
                ttl: Duration::from_secs(60),
                max_attempts: 3,
            },
            max_concurrent_connections: 2,
        }
    }

    fn record(guest: &Identity, target: Uuid) -> PairedGuestRecord {
        PairedGuestRecord {
            guest: PeerIdentity {
                machine_uuid: target,
                fingerprint: guest.fingerprint().clone(),
            },
            pairing_id: Uuid::new_v4(),
            paired_at_unix_ms: unix_ms_now(),
            protocol: ProtocolVersion::new(3, 0),
            capabilities: CapabilityOffer::implemented().advertised,
        }
    }

    fn open_authority(store: FlakyStore, target: Uuid, secret: RunSecret) -> HostAuthority {
        HostAuthority::open(
            Uuid::from_u128(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835),
            target,
            3,
            secret,
            Box::new(store),
            policy(),
        )
        .unwrap()
    }

    #[test]
    fn failed_revoke_keeps_paired_state() {
        let target = Uuid::new_v4();
        let store = FlakyStore::new();
        let authority = open_authority(store.clone(), target, RunSecret::generate().unwrap());
        let guest = Identity::generate(IdentityRole::Guest, target).unwrap();
        let fingerprint = guest.fingerprint().clone();
        authority.register_guest(record(&guest, target)).unwrap();

        store.fail_puts(true);
        assert_eq!(
            authority.revoke(&fingerprint).unwrap_err().code(),
            "secure_store_failure"
        );
        assert_eq!(authority.paired_guests().len(), 1);
        assert!(!authority.is_revoked(&fingerprint));

        store.fail_puts(false);
        let reopened = open_authority(store, target, RunSecret::generate().unwrap());
        assert_eq!(reopened.paired_guests().len(), 1);
        assert!(!reopened.is_revoked(&fingerprint));
    }

    #[test]
    fn failed_registration_keeps_registry_empty() {
        let target = Uuid::new_v4();
        let store = FlakyStore::new();
        let authority = open_authority(store.clone(), target, RunSecret::generate().unwrap());
        let guest = Identity::generate(IdentityRole::Guest, target).unwrap();
        store.fail_puts(true);
        assert!(authority.register_guest(record(&guest, target)).is_err());
        assert!(authority.paired_guests().is_empty());

        store.fail_puts(false);
        let reopened = open_authority(store, target, RunSecret::generate().unwrap());
        assert!(reopened.paired_guests().is_empty());
    }

    #[test]
    fn identity_rotation_revokes_old_fingerprint() {
        let target = Uuid::new_v4();
        let store = FlakyStore::new();
        let authority = open_authority(store, target, RunSecret::generate().unwrap());
        let first = Identity::generate(IdentityRole::Guest, target).unwrap();
        let old = first.fingerprint().clone();
        authority.register_guest(record(&first, target)).unwrap();

        let rotated = Identity::generate(IdentityRole::Guest, target).unwrap();
        authority.register_guest(record(&rotated, target)).unwrap();
        assert!(authority.is_revoked(&old));
        assert_eq!(authority.paired_guests().len(), 1);
        assert_eq!(
            authority.paired_guests()[0].fingerprint,
            *rotated.fingerprint()
        );
    }

    #[test]
    fn pairing_rejects_other_target_machine() {
        let target = Uuid::new_v4();
        let store = FlakyStore::new();
        let authority = open_authority(store, target, RunSecret::generate().unwrap());
        let other = Identity::generate(IdentityRole::Guest, Uuid::new_v4()).unwrap();
        assert!(matches!(
            authority.register_guest(record(&other, other.machine_uuid())),
            Err(ProtocolError::MachineIdentityMismatch { .. })
        ));
        assert!(authority.paired_guests().is_empty());
    }

    #[test]
    fn duplicate_machine_records_fail_closed() {
        let host_uuid = Uuid::new_v4();
        let target = Uuid::new_v4();
        let first = Identity::generate(IdentityRole::Guest, target).unwrap();
        let second = Identity::generate(IdentityRole::Guest, target).unwrap();
        let registry = HostRegistry {
            peers: vec![record(&first, target), record(&second, target)],
            revoked: Vec::new(),
        };
        let mut store = MemorySecureStore::new();
        store
            .put(HOST_REGISTRY_SLOT, &serde_json::to_vec(&registry).unwrap())
            .unwrap();
        let error = HostAuthority::open(
            host_uuid,
            target,
            1,
            RunSecret::generate().unwrap(),
            Box::new(store),
            policy(),
        )
        .unwrap_err();
        assert_eq!(error.code(), "secure_store_failure");
    }

    #[test]
    fn registry_with_other_machine_fails_closed() {
        let target = Uuid::new_v4();
        let other = Uuid::new_v4();
        let guest = Identity::generate(IdentityRole::Guest, other).unwrap();
        let registry = HostRegistry {
            peers: vec![record(&guest, other)],
            revoked: Vec::new(),
        };
        let mut store = MemorySecureStore::new();
        store
            .put(HOST_REGISTRY_SLOT, &serde_json::to_vec(&registry).unwrap())
            .unwrap();
        let error = HostAuthority::open(
            Uuid::new_v4(),
            target,
            1,
            RunSecret::generate().unwrap(),
            Box::new(store),
            policy(),
        )
        .unwrap_err();
        assert_eq!(error.code(), "secure_store_failure");
    }

    #[test]
    fn unknown_peer_is_not_accepted_without_window() {
        let authority = open_authority(
            FlakyStore::new(),
            Uuid::new_v4(),
            RunSecret::generate().unwrap(),
        );
        assert!(!authority.pairing_accepts_unknown_peer());
        assert!(!authority.pairing_open());
    }

    /// 离线视图辅助：用与权威相同的存储实例打开注册表。
    fn offline(store: &FlakyStore, target: Uuid) -> ProtocolResult<HostRegistryFile> {
        let mut handle = store.clone();
        HostRegistryFile::open(&mut handle, target)
    }

    /// 注册表必须能在没有运行秘密/运行代次的条件下读取与撤销。
    ///
    /// 产品重启后内存通道消失，界面仍需要列出已配对来宾并允许撤销；
    /// 这条用例断言离线入口与权威使用同一份持久数据。
    #[test]
    fn offline_registry_lists_and_revokes_without_a_running_authority() {
        let target = Uuid::new_v4();
        let store = FlakyStore::new();
        let guest = Identity::generate(IdentityRole::Guest, target).unwrap();
        let fingerprint = guest.fingerprint().clone();
        {
            let authority = open_authority(store.clone(), target, RunSecret::generate().unwrap());
            authority.register_guest(record(&guest, target)).unwrap();
        }

        let mut registry = offline(&store, target).unwrap();
        assert_eq!(registry.guests().len(), 1);
        assert_eq!(registry.guests()[0].guest.fingerprint, fingerprint);

        let mut handle = store.clone();
        let report = registry.revoke(&mut handle, &fingerprint).unwrap();
        assert!(report.was_paired);
        assert!(registry.is_revoked(&fingerprint));
        assert!(registry.guests().is_empty());

        // 再次打开仍是撤销状态，不能“重启后复活”。
        let reopened = offline(&store, target).unwrap();
        assert!(reopened.guests().is_empty());
        assert!(reopened.is_revoked(&fingerprint));

        // 已撤销身份即使重开权威也不能恢复为已配对。
        let authority = open_authority(store, target, RunSecret::generate().unwrap());
        assert!(authority.paired_guests().is_empty());
        assert!(authority.is_revoked(&fingerprint));
    }

    /// 离线撤销未知指纹必须报稳定错误，而不是静默成功。
    #[test]
    fn offline_registry_rejects_unknown_fingerprint() {
        let target = Uuid::new_v4();
        let store = FlakyStore::new();
        let mut registry = offline(&store, target).unwrap();
        let mut handle = store.clone();
        let unknown = Identity::generate(IdentityRole::Guest, target)
            .unwrap()
            .fingerprint()
            .clone();
        assert_eq!(
            registry.revoke(&mut handle, &unknown).unwrap_err().code(),
            "identity_unknown"
        );
    }

    /// 注册表包含其他机器身份时必须失败关闭，离线入口不能“挑着读”。
    #[test]
    fn offline_registry_validates_target_machine() {
        let target = Uuid::new_v4();
        let other = Uuid::new_v4();
        let guest = Identity::generate(IdentityRole::Guest, other).unwrap();
        let registry = HostRegistry {
            peers: vec![record(&guest, other)],
            revoked: Vec::new(),
        };
        let mut store = MemorySecureStore::new();
        store
            .put(HOST_REGISTRY_SLOT, &serde_json::to_vec(&registry).unwrap())
            .unwrap();
        assert!(HostRegistryFile::open(&mut store, target).is_err());
    }

    /// 原始配对客户端：只走到「收到 pairing_grant」为止。
    ///
    /// 用它模拟来宾在拿到运行秘密后断线、或在交换途中被撤销；GuestClient 的
    /// 公开路径不会停在中途，所以这里直接用同一套 crate 内 TLS/帧实现。
    struct RawPairingClient {
        channel: TlsChannel,
        token: PairingToken,
        exporter: [u8; 32],
        transcript: Vec<u8>,
        grant: PairingGrant,
    }

    impl RawPairingClient {
        /// 按来宾侧规则解开凭据并计算回执；失败直接 panic（测试装置）。
        fn receipt_proof(&self, secret: &RunSecret) -> String {
            let key = RunCredentialKey::derive(&self.token, &self.exporter).unwrap();
            let sealed = SealedRunCredential::from_hex(
                &self.grant.run_credential.nonce,
                &self.grant.run_credential.ciphertext,
            )
            .unwrap();
            let decrypted = key.open(&self.transcript, &sealed).unwrap();
            assert_eq!(decrypted.as_bytes(), secret.as_bytes());
            to_hex(&key.receipt(&self.transcript, secret).unwrap())
        }

        /// 解开凭据（用于断言宿主交付的就是本次运行秘密）。
        fn decrypted_secret(&self) -> RunSecret {
            let key = RunCredentialKey::derive(&self.token, &self.exporter).unwrap();
            let sealed = SealedRunCredential::from_hex(
                &self.grant.run_credential.nonce,
                &self.grant.run_credential.ciphertext,
            )
            .unwrap();
            key.open(&self.transcript, &sealed).unwrap()
        }
    }

    /// 创建一条不在握手失败时 panic 的原始客户端 TLS 状态机。
    ///
    /// 与 `open_raw_tls` 相同借用 `&TcpStream`，供“首次未开配对窗口被拒、同一
    /// 原始 TCP 第二次重试成功”的回归消费 Tls alert 而不断开底层连接。
    fn raw_tls_stream<'a>(
        tcp: &'a TcpStream,
        guest: &Identity,
    ) -> StreamOwned<ClientConnection, &'a TcpStream> {
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        let config = tls::client_config(guest, ClientPeerPolicy::AnyValidSelfSigned).unwrap();
        let server_name = ServerName::try_from("taovm-guest-test").unwrap();
        let connection = ClientConnection::new(config, server_name).unwrap();
        StreamOwned::new(connection, tcp)
    }

    /// 在一条保持打开的客户端 TCP 上开启一次独立 TLS 会话。
    ///
    /// 与 `TlsChannel::connect` 不同，这里借用 `&TcpStream` 且不关闭它，用来模拟
    /// QEMU guestfwd chardev 在来宾每次新建逻辑 TCP 后复用同一条宿主流。
    fn open_raw_tls<'a>(
        tcp: &'a TcpStream,
        guest: &Identity,
    ) -> StreamOwned<ClientConnection, &'a TcpStream> {
        let mut stream = raw_tls_stream(tcp, guest);
        stream.flush().unwrap();
        stream
    }

    /// 在原始 TLS 流上发送一帧，用于同一条 TCP 上的多会话回归。
    fn raw_send<T: serde::Serialize>(
        stream: &mut StreamOwned<ClientConnection, &TcpStream>,
        frame: &T,
    ) {
        write_frame(stream, frame).unwrap();
    }

    /// 从原始 TLS 流接收一帧，保留与生产端相同的长度上限与错误分类。
    fn raw_recv<T: serde::de::DeserializeOwned>(
        stream: &mut StreamOwned<ClientConnection, &TcpStream>,
    ) -> T {
        read_frame_buffered(stream, &mut Vec::new()).unwrap()
    }

    /// 导出当前原始客户端 TLS 会话的通道绑定材料。
    fn raw_exporter(stream: &mut StreamOwned<ClientConnection, &TcpStream>) -> [u8; 32] {
        let mut output = [0u8; 32];
        stream
            .conn
            .export_keying_material(&mut output, EXPORTER_LABEL, None)
            .unwrap();
        output
    }

    /// 回归：QEMU guestfwd chardev 提前连接、合法冷启超过 10 秒、首次 TLS
    /// 被拒后第二次重试、拒绝后重试、配对后立即建立会话都在同一 TCP 上完成。
    ///
    /// 旧实现把每次 accept 当成一次 TLS：空闲按握手超时断开，配对结束关闭 TCP
    /// 或写出 close_notify，下一个来宾逻辑连接会落进重连窗口或读到旧记录。这里
    /// 用真实回环 TCP + 真实 rustls 在一条连接上依次走：
    /// 1. 连接空置超过默认 10 秒握手超时（模拟冷启时 chardev 已提前连入）；
    /// 2. 未开配对窗口尝试 TLS，主机以 secure_channel_failed/peer_rejected 拒绝，
    ///    流仍保持可重试；
    /// 3. 开窗后用错误配对码得到协议拒绝，流仍可继续；
    /// 4. 正确配对码完成配对，宿主不关闭 TCP；
    /// 5. 同一流上新的 TLS 会话带运行证明与配对标识成功建立会话并完成心跳/关闭。
    #[test]
    fn persistent_host_connection_survives_idle_rejection_pair_and_session() {
        let target = Uuid::new_v4();
        let secret = RunSecret::generate().unwrap();
        let policy = ChannelPolicy {
            heartbeat: HeartbeatPolicy::from_millis(100, 400).unwrap(),
            handshake_timeout: Duration::from_secs(10),
            frame_timeout: Duration::from_secs(2),
            pairing: crate::pairing::PairingPolicy {
                ttl: Duration::from_secs(60),
                max_attempts: 3,
            },
            max_concurrent_connections: 2,
        };
        let authority = Arc::new(
            HostAuthority::open(
                Uuid::from_u128(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c836),
                target,
                7,
                secret.clone(),
                Box::new(FlakyStore::new()),
                policy,
            )
            .unwrap(),
        );
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (rejected_tx, rejected_rx) = std::sync::mpsc::channel();
        let server_authority = Arc::clone(&authority);
        let server_stop = Arc::clone(&stop);
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let connection = HostConnection::new(tcp).unwrap();
            let unpaired = server_authority.serve_next(&connection, Arc::clone(&server_stop));
            assert!(matches!(
                unpaired,
                Err(ProtocolError::Tls {
                    stage: "handshake",
                    ..
                })
            ));
            assert!(connection.can_continue_after_error());
            rejected_tx.send(()).unwrap();
            let rejected = server_authority.serve_next(&connection, Arc::clone(&server_stop));
            assert!(matches!(
                rejected,
                Err(ProtocolError::Denied(DenialReason::PairingTokenMismatch))
            ));
            assert!(connection.can_continue_after_error());
            let paired = server_authority
                .serve_next(&connection, Arc::clone(&server_stop))
                .unwrap()
                .expect("pair session");
            assert!(matches!(paired.outcome, ServeOutcome::Paired { .. }));
            let session = server_authority
                .serve_next(&connection, Arc::clone(&server_stop))
                .unwrap()
                .expect("connect session");
            assert!(matches!(
                session.outcome,
                ServeOutcome::SessionClosed {
                    reason: CloseReason::ClientClosed
                }
            ));
            server_authority.paired_guests().len()
        });

        let tcp = TcpStream::connect(addr).unwrap();
        let guest = Identity::generate(IdentityRole::Guest, target).unwrap();
        // 比默认 10 秒握手超时更长：模拟 QEMU 在来宾冷启前就预连接 chardev。
        thread::sleep(Duration::from_millis(10_300));

        // 首次 TLS 尝试发生在配对窗口未开启时：主机以 secure_channel_failed 拒绝，
        // 来宾侧表现为 peer_rejected_channel；消费完 Tls alert 后保持同一 TCP。
        let mut stream = raw_tls_stream(&tcp, &guest);
        let handshake = stream.flush();
        rejected_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        if handshake.is_ok() {
            let mut rx = Vec::new();
            let _ = read_frame_buffered::<_, HostFrame>(&mut stream, &mut rx);
        }
        drop(stream);

        let wrong = PairingToken::generate().unwrap();
        let token = PairingToken::generate().unwrap();
        authority.arm_pairing(token.clone()).unwrap();

        // 二次重试：错误配对码 → SessionDenied；发送 close_notify 模拟旧来宾逻辑
        // TCP 关闭，但 QEMU chardev 不向宿主转发 FIN。
        let mut stream = open_raw_tls(&tcp, &guest);
        let exporter = raw_exporter(&mut stream);
        let nonce = to_hex(&random_nonce().unwrap());
        raw_send(
            &mut stream,
            &GuestFrame::Hello(Hello {
                intent: Intent::Pair,
                versions: ProtocolRange::CURRENT,
                capabilities: CapabilityOffer::implemented(),
                machine_uuid: guest.machine_uuid(),
                fingerprint: guest.fingerprint().clone(),
                client_nonce: nonce.clone(),
                run_proof: None,
                refresh: None,
            }),
        );
        let challenge = match raw_recv::<HostFrame>(&mut stream) {
            HostFrame::PairingChallenge(challenge) => challenge,
            other => panic!("expected pairing challenge, got {other:?}"),
        };
        let transcript = PairingTranscript::new(PairingTranscriptInput {
            protocol: challenge.protocol,
            pairing_id: challenge.pairing_id,
            session_id: challenge.session_id,
            host: &challenge.host,
            guest: &guest.peer_identity(),
            host_generation: challenge.host_generation,
            host_nonce: &challenge.host_nonce,
            guest_nonce: &nonce,
            capabilities: &challenge.capabilities,
        });
        let transcript_bytes = transcript.to_bytes().unwrap();
        let bad_proof =
            pairing_proof(&wrong, &exporter, GUEST_PROOF_DOMAIN, &transcript_bytes).unwrap();
        raw_send(
            &mut stream,
            &GuestFrame::PairingProof(PairingProof {
                guest_proof: to_hex(&bad_proof),
            }),
        );
        match raw_recv::<HostFrame>(&mut stream) {
            HostFrame::SessionDenied(denied) => {
                assert_eq!(denied.reason, DenialReason::PairingTokenMismatch);
            }
            other => panic!("expected pairing denial, got {other:?}"),
        }
        stream.conn.send_close_notify();
        let _ = stream.flush();
        drop(stream);

        // 会话 2：同一配对窗口内正确码配对成功；随后发送协议 Close + close_notify，
        // 与 `taovm-tools` 配对结束后的行为一致，但不关闭底层 TCP。
        let mut stream = open_raw_tls(&tcp, &guest);
        let exporter = raw_exporter(&mut stream);
        let nonce = to_hex(&random_nonce().unwrap());
        raw_send(
            &mut stream,
            &GuestFrame::Hello(Hello {
                intent: Intent::Pair,
                versions: ProtocolRange::CURRENT,
                capabilities: CapabilityOffer::implemented(),
                machine_uuid: guest.machine_uuid(),
                fingerprint: guest.fingerprint().clone(),
                client_nonce: nonce.clone(),
                run_proof: None,
                refresh: None,
            }),
        );
        let challenge = match raw_recv::<HostFrame>(&mut stream) {
            HostFrame::PairingChallenge(challenge) => challenge,
            other => panic!("expected pairing challenge, got {other:?}"),
        };
        let transcript = PairingTranscript::new(PairingTranscriptInput {
            protocol: challenge.protocol,
            pairing_id: challenge.pairing_id,
            session_id: challenge.session_id,
            host: &challenge.host,
            guest: &guest.peer_identity(),
            host_generation: challenge.host_generation,
            host_nonce: &challenge.host_nonce,
            guest_nonce: &nonce,
            capabilities: &challenge.capabilities,
        });
        let transcript_bytes = transcript.to_bytes().unwrap();
        let proof =
            pairing_proof(&token, &exporter, GUEST_PROOF_DOMAIN, &transcript_bytes).unwrap();
        raw_send(
            &mut stream,
            &GuestFrame::PairingProof(PairingProof {
                guest_proof: to_hex(&proof),
            }),
        );
        let grant: PairingGrant = match raw_recv::<HostFrame>(&mut stream) {
            HostFrame::PairingGrant(grant) => grant,
            other => panic!("expected pairing grant, got {other:?}"),
        };
        let expected_host =
            pairing_proof(&token, &exporter, HOST_PROOF_DOMAIN, &transcript_bytes).unwrap();
        assert!(verify_pairing_proof(
            &expected_host,
            &from_hex(&grant.host_proof).unwrap()
        ));
        let key = RunCredentialKey::derive(&token, &exporter).unwrap();
        let sealed = SealedRunCredential::from_hex(
            &grant.run_credential.nonce,
            &grant.run_credential.ciphertext,
        )
        .unwrap();
        let decrypted = key.open(&transcript_bytes, &sealed).unwrap();
        assert_eq!(decrypted.as_bytes(), secret.as_bytes());
        let receipt = key.receipt(&transcript_bytes, &secret).unwrap();
        raw_send(
            &mut stream,
            &GuestFrame::PairingReceipt(PairingReceipt {
                receipt_proof: to_hex(&receipt),
            }),
        );
        let committed = match raw_recv::<HostFrame>(&mut stream) {
            HostFrame::PairingCommitted(committed) => committed,
            other => panic!("expected pairing committed, got {other:?}"),
        };
        assert_eq!(committed.pairing_id, challenge.pairing_id);
        raw_send(
            &mut stream,
            &GuestFrame::Close(Close {
                reason: CloseReason::ClientClosed,
            }),
        );
        stream.conn.send_close_notify();
        let _ = stream.flush();
        drop(stream);

        // 会话 3：同一原始 TCP 上立即建立运行会话，提交运行证明与配对标识。
        let mut stream = open_raw_tls(&tcp, &guest);
        let exporter = raw_exporter(&mut stream);
        let nonce = to_hex(&random_nonce().unwrap());
        let transcript = RunProofTranscript {
            intent: Intent::Connect,
            machine_uuid: guest.machine_uuid(),
            client_nonce: nonce.clone(),
        };
        let proof = run_proof(&secret, &exporter, &transcript.to_bytes().unwrap()).unwrap();
        raw_send(
            &mut stream,
            &GuestFrame::Hello(Hello {
                intent: Intent::Connect,
                versions: ProtocolRange::CURRENT,
                capabilities: CapabilityOffer::implemented(),
                machine_uuid: guest.machine_uuid(),
                fingerprint: guest.fingerprint().clone(),
                client_nonce: nonce,
                run_proof: Some(to_hex(&proof)),
                refresh: None,
            }),
        );
        raw_send(
            &mut stream,
            &GuestFrame::SessionOpen(SessionOpen {
                pairing_id: committed.pairing_id,
                machine_uuid: guest.machine_uuid(),
                fingerprint: guest.fingerprint().clone(),
            }),
        );
        match raw_recv::<HostFrame>(&mut stream) {
            HostFrame::SessionAccept(_) => {}
            other => panic!("expected session accept, got {other:?}"),
        }
        raw_send(&mut stream, &GuestFrame::Ping(Ping { seq: 7 }));
        match raw_recv::<HostFrame>(&mut stream) {
            HostFrame::Pong(Pong { seq }) => assert_eq!(seq, 7),
            other => panic!("expected pong, got {other:?}"),
        }
        raw_send(
            &mut stream,
            &GuestFrame::Close(Close {
                reason: CloseReason::ClientClosed,
            }),
        );
        match raw_recv::<HostFrame>(&mut stream) {
            HostFrame::Close(Close { reason }) => assert_eq!(reason, CloseReason::ClientClosed),
            other => panic!("expected host close, got {other:?}"),
        }
        stream.conn.send_close_notify();
        let _ = stream.flush();
        drop(stream);
        drop(tcp);
        assert_eq!(server.join().unwrap(), 1);
        assert_eq!(authority.paired_guests().len(), 1);
    }

    /// 回归：配对交换中置位 `stop` 必须在一个 IO 切片内中止且不得写入注册表。
    ///
    /// 旧实现在等待回执时阻塞完整 `frame_timeout`，停止后仍可能完成登记；
    /// 这里在收到 `pairing_grant` 后不送回执并立即停止，验证服务在短切片内
    /// 返回停止错误、未产生已配对记录，且未放宽 TLS/令牌认证。
    #[test]
    fn persistent_pairing_stop_aborts_before_registration_and_is_bounded() {
        let target = Uuid::new_v4();
        let secret = RunSecret::generate().unwrap();
        let policy = ChannelPolicy {
            heartbeat: HeartbeatPolicy::from_millis(100, 400).unwrap(),
            handshake_timeout: Duration::from_secs(2),
            frame_timeout: Duration::from_secs(5),
            pairing: crate::pairing::PairingPolicy {
                ttl: Duration::from_secs(60),
                max_attempts: 3,
            },
            max_concurrent_connections: 2,
        };
        let authority = Arc::new(
            HostAuthority::open(
                Uuid::from_u128(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c837),
                target,
                7,
                secret.clone(),
                Box::new(FlakyStore::new()),
                policy,
            )
            .unwrap(),
        );
        let token = PairingToken::generate().unwrap();
        authority.arm_pairing(token.clone()).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let server_authority = Arc::clone(&authority);
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let connection = HostConnection::new(tcp).unwrap();
            let outcome = server_authority.serve_next(&connection, server_stop);
            result_tx.send(outcome).unwrap();
        });

        let tcp = TcpStream::connect(addr).unwrap();
        let guest = Identity::generate(IdentityRole::Guest, target).unwrap();
        let mut stream = open_raw_tls(&tcp, &guest);
        let exporter = raw_exporter(&mut stream);
        let nonce = to_hex(&random_nonce().unwrap());
        raw_send(
            &mut stream,
            &GuestFrame::Hello(Hello {
                intent: Intent::Pair,
                versions: ProtocolRange::CURRENT,
                capabilities: CapabilityOffer::implemented(),
                machine_uuid: guest.machine_uuid(),
                fingerprint: guest.fingerprint().clone(),
                client_nonce: nonce.clone(),
                run_proof: None,
                refresh: None,
            }),
        );
        let challenge = match raw_recv::<HostFrame>(&mut stream) {
            HostFrame::PairingChallenge(challenge) => challenge,
            other => panic!("expected pairing challenge, got {other:?}"),
        };
        let transcript = PairingTranscript::new(PairingTranscriptInput {
            protocol: challenge.protocol,
            pairing_id: challenge.pairing_id,
            session_id: challenge.session_id,
            host: &challenge.host,
            guest: &guest.peer_identity(),
            host_generation: challenge.host_generation,
            host_nonce: &challenge.host_nonce,
            guest_nonce: &nonce,
            capabilities: &challenge.capabilities,
        });
        let transcript_bytes = transcript.to_bytes().unwrap();
        let proof =
            pairing_proof(&token, &exporter, GUEST_PROOF_DOMAIN, &transcript_bytes).unwrap();
        raw_send(
            &mut stream,
            &GuestFrame::PairingProof(PairingProof {
                guest_proof: to_hex(&proof),
            }),
        );
        match raw_recv::<HostFrame>(&mut stream) {
            HostFrame::PairingGrant(_) => {}
            other => panic!("expected pairing grant before stop, got {other:?}"),
        }
        let started = Instant::now();
        stop.store(true, Ordering::SeqCst);
        let outcome = result_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("pairing stop was not bounded");
        assert!(matches!(
            outcome,
            Err(ProtocolError::Closed(CloseReason::ServerShutdown))
        ));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "pairing stop took {:?}",
            started.elapsed()
        );
        assert!(authority.paired_guests().is_empty());
        server.join().unwrap();
        drop(stream);
        drop(tcp);
    }

    /// 启动一条真实 TLS 连接并完成到 pairing_grant 的握手。
    fn start_raw_pairing(
        authority: Arc<HostAuthority>,
        guest: Identity,
    ) -> (
        RawPairingClient,
        thread::JoinHandle<ProtocolResult<ServeReport>>,
    ) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let server_authority = Arc::clone(&authority);
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            server_authority.serve(tcp, stop)
        });

        let token = PairingToken::generate().unwrap();
        authority.arm_pairing(token.clone()).unwrap();

        let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
        let config = tls::client_config(&guest, ClientPeerPolicy::AnyValidSelfSigned).unwrap();
        let server_name = ServerName::try_from("taovm-host.invalid").unwrap();
        let mut channel = TlsChannel::connect(
            tcp,
            config,
            server_name,
            Duration::from_secs(3),
            Duration::from_secs(3),
        )
        .unwrap();
        let exporter = channel.exporter().unwrap();
        let client_nonce = to_hex(&random_nonce().unwrap());
        channel
            .send(&GuestFrame::Hello(Hello {
                intent: Intent::Pair,
                versions: ProtocolRange::CURRENT,
                capabilities: CapabilityOffer::implemented(),
                machine_uuid: guest.machine_uuid(),
                fingerprint: guest.fingerprint().clone(),
                client_nonce: client_nonce.clone(),
                run_proof: None,
                refresh: None,
            }))
            .unwrap();

        let challenge = match channel.recv::<HostFrame>().unwrap() {
            HostFrame::PairingChallenge(challenge) => challenge,
            other => panic!("expected a pairing challenge, got {other:?}"),
        };
        let transcript = PairingTranscript::new(PairingTranscriptInput {
            protocol: challenge.protocol,
            pairing_id: challenge.pairing_id,
            session_id: challenge.session_id,
            host: &challenge.host,
            guest: &guest.peer_identity(),
            host_generation: challenge.host_generation,
            host_nonce: &challenge.host_nonce,
            guest_nonce: &client_nonce,
            capabilities: &challenge.capabilities,
        })
        .to_bytes()
        .unwrap();
        let proof = pairing_proof(&token, &exporter, GUEST_PROOF_DOMAIN, &transcript).unwrap();
        channel
            .send(&GuestFrame::PairingProof(PairingProof {
                guest_proof: to_hex(&proof),
            }))
            .unwrap();
        let grant = match channel.recv::<HostFrame>().unwrap() {
            HostFrame::PairingGrant(grant) => grant,
            other => panic!("expected a pairing grant, got {other:?}"),
        };
        (
            RawPairingClient {
                channel,
                token,
                exporter,
                transcript,
                grant,
            },
            server,
        )
    }

    /// 回归：来宾拿到 grant 后断线（未回执）时，宿主不能登记为已配对。
    ///
    /// 旧实现的顺序是先持久化再发 grant；这里模拟“发了 grant 但没收到回执”，
    /// 宿主持久层必须保持原样。
    #[test]
    fn pairing_is_not_registered_when_the_guest_never_confirms() {
        let target = Uuid::new_v4();
        let authority = Arc::new(open_authority(
            FlakyStore::new(),
            target,
            RunSecret::generate().unwrap(),
        ));
        let guest = Identity::generate(IdentityRole::Guest, target).unwrap();
        let (client, server) = start_raw_pairing(Arc::clone(&authority), guest);

        // 宿主确实交付了本次运行秘密；但来宾没有回执就离开。
        let secret = client.decrypted_secret();
        assert_eq!(secret.as_bytes().len(), 32);
        drop(client);

        let report = server.join().unwrap();
        assert!(matches!(
            report,
            Err(ProtocolError::Denied(DenialReason::PairingNotConfirmed))
        ));
        assert!(
            authority.paired_guests().is_empty(),
            "a pairing without the guest receipt must not be persisted"
        );
    }

    /// 回归：交换途中被撤销时，即使回执合法也不能重新登记。
    #[test]
    fn revoke_during_the_exchange_blocks_registration() {
        let target = Uuid::new_v4();
        let authority = Arc::new(open_authority(
            FlakyStore::new(),
            target,
            RunSecret::generate().unwrap(),
        ));
        let guest = Identity::generate(IdentityRole::Guest, target).unwrap();
        let fingerprint = guest.fingerprint().clone();
        authority.register_guest(record(&guest, target)).unwrap();

        let (mut client, server) = start_raw_pairing(Arc::clone(&authority), guest);
        // 用户在交换途中撤销：撤销表多了一条记录。
        let revoked = authority.revoke(&fingerprint).unwrap();
        assert!(revoked.was_paired);

        let receipt = client.receipt_proof(&client.decrypted_secret());
        client
            .channel
            .send(&GuestFrame::PairingReceipt(PairingReceipt {
                receipt_proof: receipt,
            }))
            .unwrap();
        let report = server.join().unwrap();
        assert!(matches!(
            report,
            Err(ProtocolError::Denied(DenialReason::IdentityRevoked))
        ));
        assert!(authority.paired_guests().is_empty());
        assert!(
            authority.is_revoked(&fingerprint),
            "a late receipt must not undo the revocation"
        );
    }

    /// 回归：撤销后又清除条目时，计数会回到原值，但晚到的回执仍必须被拒。
    ///
    /// 场景：交换期间用户撤销 F1（条目 0→1），随后另一个已授权动作把 F1 重新
    /// 登记并清除该条撤销（1→0）。只比较条目数会误判“什么都没发生”，让当前
    /// 回执把 F2 写进去；按身份撤销证据 + 撤销事件计数则仍然拒绝。
    #[test]
    fn cleared_revocation_entries_still_block_a_late_receipt() {
        let target = Uuid::new_v4();
        let authority = Arc::new(open_authority(
            FlakyStore::new(),
            target,
            RunSecret::generate().unwrap(),
        ));
        let first = Identity::generate(IdentityRole::Guest, target).unwrap();
        let first_fingerprint = first.fingerprint().clone();
        authority.register_guest(record(&first, target)).unwrap();

        let second = Identity::generate(IdentityRole::Guest, target).unwrap();
        let (mut client, server) = start_raw_pairing(Arc::clone(&authority), second);

        // 撤销 F1：条目数 0 → 1，并推进撤销事件计数。
        assert!(authority.revoke(&first_fingerprint).unwrap().was_paired);
        // 重新登记 F1：撤销表被清空，条目数回到 0（旧计数比较会误判）。
        authority.register_guest(record(&first, target)).unwrap();

        let receipt = client.receipt_proof(&client.decrypted_secret());
        client
            .channel
            .send(&GuestFrame::PairingReceipt(PairingReceipt {
                receipt_proof: receipt,
            }))
            .unwrap();
        let report = server.join().unwrap();
        assert!(matches!(
            report,
            Err(ProtocolError::Denied(DenialReason::IdentityRevoked))
        ));
        let guests = authority.paired_guests();
        assert_eq!(
            guests.len(),
            1,
            "the in-flight identity must not be registered"
        );
        assert_eq!(guests[0].fingerprint, first_fingerprint);
    }

    /// 回归：新身份重配在回执前失败时，旧的已配对记录必须原样保留。
    #[test]
    fn failed_re_pairing_keeps_the_existing_authorization() {
        let target = Uuid::new_v4();
        let authority = Arc::new(open_authority(
            FlakyStore::new(),
            target,
            RunSecret::generate().unwrap(),
        ));
        let first = Identity::generate(IdentityRole::Guest, target).unwrap();
        let first_fingerprint = first.fingerprint().clone();
        authority.register_guest(record(&first, target)).unwrap();

        let second = Identity::generate(IdentityRole::Guest, target).unwrap();
        let second_fingerprint = second.fingerprint().clone();
        let (client, server) = start_raw_pairing(Arc::clone(&authority), second);
        // 新身份拿到了 grant，但未回执就断线。
        drop(client);
        let _ = server.join().unwrap();

        let guests = authority.paired_guests();
        assert_eq!(guests.len(), 1, "the old pairing must survive");
        assert_eq!(guests[0].fingerprint, first_fingerprint);
        assert!(!authority.is_revoked(&first_fingerprint));
        assert!(
            guests
                .iter()
                .all(|peer| peer.fingerprint != second_fingerprint)
        );
    }

    /// 续接状态机：确认码回执后才能批准；批准只对同一条请求/活跃连接有效、
    /// 只消费一次；竞争者不能覆盖批准。
    #[test]
    fn refresh_book_rejects_competitors_and_keeps_approvals() {
        let mut book = RefreshBook::new(Duration::from_secs(60), Duration::from_secs(10));
        let guest = PeerIdentity {
            machine_uuid: Uuid::new_v4(),
            fingerprint: Fingerprint::from_hex(&"ab".repeat(32)).unwrap(),
        };
        let now = Instant::now();
        let nonce = "11".repeat(32);
        let owner = Uuid::new_v4();
        let (request_id, code) = match book.resolve(now, &guest, 3, &nonce, None, owner).unwrap() {
            RefreshResolution::Pending {
                request_id,
                confirmation_code,
                ..
            } => (request_id, confirmation_code),
            other => panic!("expected pending, got {other:?}"),
        };
        // 未回执单次确认码前不允许批准：长期密钥本身不足以放行。
        assert!(book.approve(now, request_id).is_err());
        // 错误确认码/其他连接不能确认这条请求。
        assert!(
            book.confirm(now, request_id, owner, &guest, 3, &nonce, "000000")
                .is_err()
        );
        assert!(
            book.confirm(now, request_id, Uuid::new_v4(), &guest, 3, &nonce, &code)
                .is_err()
        );
        book.confirm(now, request_id, owner, &guest, 3, &nonce, &code)
            .unwrap();
        // 竞争者（不同随机数或无请求标识）得到 Conflict，不覆盖待批请求。
        match book
            .resolve(now, &guest, 3, &"22".repeat(32), None, Uuid::new_v4())
            .unwrap()
        {
            RefreshResolution::Conflict { .. } => {}
            other => panic!("expected conflict, got {other:?}"),
        }
        // 原请求可批准。
        book.approve(now, request_id).unwrap();
        // 已批准时竞争对手（即使拿着同一请求标识/随机数）也不能顶掉批准。
        match book
            .resolve(now, &guest, 3, &nonce, Some(request_id), Uuid::new_v4())
            .unwrap()
        {
            RefreshResolution::Conflict { .. } => {}
            other => panic!("a competitor must not replace an approval, got {other:?}"),
        }
        // 本机同一活跃连接兑换，批准被原子消费。
        match book
            .resolve(now, &guest, 3, &nonce, Some(request_id), owner)
            .unwrap()
        {
            RefreshResolution::Approved { request_id: id } => assert_eq!(id, request_id),
            other => panic!("expected approved, got {other:?}"),
        }
        assert!(book.approve(now, request_id).is_err());
    }

    /// 待批与已批准视图都必须带出本次握手协商出的能力集合，供批准界面区分
    /// 是否协商了 `guest_exec` 及其风险；能力不落盘、不从旧配对记录推断。
    #[test]
    fn refresh_view_reports_negotiated_capabilities_for_approval_ui() {
        let mut book = RefreshBook::new(Duration::from_secs(60), Duration::from_secs(10));
        let guest = PeerIdentity {
            machine_uuid: Uuid::new_v4(),
            fingerprint: Fingerprint::from_hex(&"ef".repeat(32)).unwrap(),
        };
        let now = Instant::now();
        let nonce = "44".repeat(32);
        let owner = Uuid::new_v4();
        let capabilities = vec![
            "pairing".to_owned(),
            "heartbeat".to_owned(),
            "guest_exec".to_owned(),
        ];
        let (request_id, code) = match book
            .resolve_with_capabilities(now, &guest, 7, &nonce, None, owner, &capabilities)
            .unwrap()
        {
            RefreshResolution::Pending {
                request_id,
                confirmation_code,
                ..
            } => (request_id, confirmation_code),
            other => panic!("expected pending, got {other:?}"),
        };
        let pending = book.view(now).expect("pending view");
        assert_eq!(pending.capabilities, capabilities);
        book.confirm(now, request_id, owner, &guest, 7, &nonce, &code)
            .unwrap();
        book.approve(now, request_id).unwrap();
        let approved = book.view(now).expect("approved view");
        assert!(approved.approved);
        assert_eq!(approved.capabilities, capabilities);
    }

    /// 批准有效期独立于待批有效期：待批到期不会删除批准；批准到期回到待批。
    #[test]
    fn refresh_approval_outlives_the_pending_window() {
        let mut book = RefreshBook::new(Duration::from_secs(60), Duration::from_secs(10));
        let guest = PeerIdentity {
            machine_uuid: Uuid::new_v4(),
            fingerprint: Fingerprint::from_hex(&"cd".repeat(32)).unwrap(),
        };
        let now = Instant::now();
        let nonce = "33".repeat(32);
        let owner = Uuid::new_v4();
        let (request_id, code) = match book.resolve(now, &guest, 3, &nonce, None, owner).unwrap() {
            RefreshResolution::Pending {
                request_id,
                confirmation_code,
                ..
            } => (request_id, confirmation_code),
            other => panic!("expected pending, got {other:?}"),
        };
        book.confirm(now, request_id, owner, &guest, 3, &nonce, &code)
            .unwrap();
        // 在待批窗口即将结束时批准。
        let near = now + Duration::from_secs(59);
        book.approve(near, request_id).unwrap();
        // 原本的待批到期时间已过：批准必须仍在。
        let after_pending = now + Duration::from_secs(61);
        let view = book
            .view(after_pending)
            .expect("an approval must outlive the pending window");
        assert!(view.approved);
        assert!(view.confirmed);
        assert!(!view.confirmation_code.is_empty());
        // 批准本身到期后回到待批，而不是消失。
        let after_approval = near + Duration::from_secs(11);
        let view = book
            .view(after_approval)
            .expect("request returns to pending");
        assert!(!view.approved);
        assert_eq!(view.request_id, request_id);
        // 仍可用同一请求重新批准并兑换。
        book.approve(after_approval, request_id).unwrap();
        match book
            .resolve(after_approval, &guest, 3, &nonce, Some(request_id), owner)
            .unwrap()
        {
            RefreshResolution::Approved { request_id: id } => assert_eq!(id, request_id),
            other => panic!("expected approved, got {other:?}"),
        }
    }

    /// 拒绝是终局；拒绝窗口过后才允许新请求，且新请求有不同的确认码。
    #[test]
    fn refresh_book_expires_rejection_and_rotates_confirmation() {
        let mut book = RefreshBook::new(Duration::from_secs(60), Duration::from_secs(5));
        let guest = PeerIdentity {
            machine_uuid: Uuid::new_v4(),
            fingerprint: Fingerprint::from_hex(&"ef".repeat(32)).unwrap(),
        };
        let now = Instant::now();
        let nonce = "44".repeat(32);
        let owner = Uuid::new_v4();
        let (request_id, code) = match book.resolve(now, &guest, 3, &nonce, None, owner).unwrap() {
            RefreshResolution::Pending {
                request_id,
                confirmation_code,
                ..
            } => (request_id, confirmation_code),
            other => panic!("expected pending, got {other:?}"),
        };
        book.reject(now, request_id).unwrap();
        assert!(matches!(
            book.resolve(now, &guest, 3, &nonce, Some(request_id), Uuid::new_v4())
                .unwrap(),
            RefreshResolution::Rejected
        ));
        let after = now + REFRESH_REJECTED_TTL + Duration::from_millis(1);
        let (new_id, new_code) = match book
            .resolve(after, &guest, 3, &nonce, Some(request_id), Uuid::new_v4())
            .unwrap()
        {
            RefreshResolution::Pending {
                request_id,
                confirmation_code,
                ..
            } => (request_id, confirmation_code),
            other => panic!("expected a fresh request, got {other:?}"),
        };
        assert_ne!(new_id, request_id);
        assert_ne!(new_code, code, "a new request must carry a new code");
    }

    /// 界面“重新请求”只能清除未批准的请求；已批准的请求不能被清除。
    #[test]
    fn refresh_restart_only_clears_unapproved_requests() {
        let mut book = RefreshBook::new(Duration::from_secs(60), Duration::from_secs(10));
        let guest = PeerIdentity {
            machine_uuid: Uuid::new_v4(),
            fingerprint: Fingerprint::from_hex(&"aa".repeat(32)).unwrap(),
        };
        let now = Instant::now();
        let nonce = "55".repeat(32);
        let owner = Uuid::new_v4();
        let (request_id, code) = match book.resolve(now, &guest, 3, &nonce, None, owner).unwrap() {
            RefreshResolution::Pending {
                request_id,
                confirmation_code,
                ..
            } => (request_id, confirmation_code),
            other => panic!("expected pending, got {other:?}"),
        };
        book.confirm(now, request_id, owner, &guest, 3, &nonce, &code)
            .unwrap();
        book.approve(now, request_id).unwrap();
        assert!(book.restart(now, request_id).is_err());
        // 已批准期间竞争者仍得到 Conflict，不能顶掉批准。
        match book
            .resolve(now, &guest, 3, &"66".repeat(32), None, Uuid::new_v4())
            .unwrap()
        {
            RefreshResolution::Conflict { .. } => {}
            other => panic!("expected conflict, got {other:?}"),
        }
        // 批准到期后请求回到待批（同一请求）；用户可选择“重新请求”。
        let later = now + Duration::from_secs(71);
        let view = book.view(later).expect("request returns to pending");
        assert!(!view.approved);
        assert_eq!(view.request_id, request_id);
        book.restart(later, request_id).unwrap();
        let fresh = match book
            .resolve(later, &guest, 3, &"66".repeat(32), None, Uuid::new_v4())
            .unwrap()
        {
            RefreshResolution::Pending { request_id, .. } => request_id,
            other => panic!("expected pending, got {other:?}"),
        };
        assert_ne!(fresh, request_id);
        book.restart(later, fresh).unwrap();
        assert!(book.view(later).is_none());
    }

    /// 撤销/正常接入清掉该设备的待批与拒绝记录。
    #[test]
    fn refresh_book_clears_for_the_guest() {
        let mut book = RefreshBook::new(Duration::from_secs(60), Duration::from_secs(5));
        let guest = PeerIdentity {
            machine_uuid: Uuid::new_v4(),
            fingerprint: Fingerprint::from_hex(&"ee".repeat(32)).unwrap(),
        };
        let now = Instant::now();
        let nonce = "77".repeat(32);
        let owner = Uuid::new_v4();
        let (request_id, code) = match book.resolve(now, &guest, 3, &nonce, None, owner).unwrap() {
            RefreshResolution::Pending {
                request_id,
                confirmation_code,
                ..
            } => (request_id, confirmation_code),
            other => panic!("expected pending, got {other:?}"),
        };
        book.confirm(now, request_id, owner, &guest, 3, &nonce, &code)
            .unwrap();
        assert!(book.view(now).is_some());
        book.clear_for(&guest.fingerprint);
        assert!(book.view(now).is_none());
        assert!(book.approve(now, request_id).is_err());
    }

    /// 单次活跃会话约束：连接结束释放未消费批准，新连接只能得到新请求/新码；
    /// 且单条请求在硬上界到达后必然清理，重复批准不能无限拖长。
    #[test]
    fn refresh_session_is_bound_to_one_owner_and_hard_bounded() {
        let mut book = RefreshBook::new(Duration::from_secs(30), Duration::from_secs(10));
        let guest = PeerIdentity {
            machine_uuid: Uuid::new_v4(),
            fingerprint: Fingerprint::from_hex(&"12".repeat(32)).unwrap(),
        };
        let now = Instant::now();
        let nonce = "88".repeat(32);
        let owner = Uuid::new_v4();
        let (request_id, code) = match book.resolve(now, &guest, 3, &nonce, None, owner).unwrap() {
            RefreshResolution::Pending {
                request_id,
                confirmation_code,
                ..
            } => (request_id, confirmation_code),
            other => panic!("expected pending, got {other:?}"),
        };
        book.confirm(now, request_id, owner, &guest, 3, &nonce, &code)
            .unwrap();
        book.approve(now, request_id).unwrap();
        // 已批准但连接结束：请求与批准一起释放，后来连接不能接手。
        book.release_owner(owner);
        assert!(book.view(now).is_none());
        assert!(book.approve(now, request_id).is_err());
        let (fresh, _) = match book
            .resolve(now, &guest, 3, &nonce, Some(request_id), Uuid::new_v4())
            .unwrap()
        {
            RefreshResolution::Pending {
                request_id,
                confirmation_code,
                ..
            } => (request_id, confirmation_code),
            other => panic!("expected a new pending request, got {other:?}"),
        };
        assert_ne!(fresh, request_id);
        // 硬上界 = 待批 + 2 * 批准；不断重批也只能走到硬上界。
        let hard = now + book.pending_ttl + book.approval_ttl * 2;
        assert!(book.view(hard).is_none());
    }

    /// 建立一对真实 TLS 通道：返回（宿主侧通道，来宾侧通道）。
    ///
    /// 直接使用 TlsChannel 握手而不经过业务配对，用于精确模拟慢速滴灌字节
    /// 与 stop 时序；测试结束后由两侧 Drop 关闭套接字。
    fn tls_channel_pair(io_timeout: Duration) -> (TlsChannel, TlsChannel) {
        let host_identity = Identity::generate(IdentityRole::Host, Uuid::new_v4()).unwrap();
        let guest_identity = Identity::generate(IdentityRole::Guest, Uuid::new_v4()).unwrap();
        let server_config =
            tls::server_config(&host_identity, ServerPeerPolicy::AnyValidSelfSigned).unwrap();
        let client_config =
            tls::client_config(&guest_identity, ClientPeerPolicy::AnyValidSelfSigned).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            TlsChannel::accept(tcp, server_config, Duration::from_secs(2), io_timeout).unwrap()
        });
        let tcp = TcpStream::connect(addr).unwrap();
        let client = TlsChannel::connect(
            tcp,
            client_config,
            ServerName::try_from("taovm-guest-test").unwrap(),
            Duration::from_secs(2),
            io_timeout,
        )
        .unwrap();
        let server_channel = server.join().unwrap();
        (server_channel, client)
    }

    /// 真实 TLS 通道经由单连接 TCP 代理，测试可在握手完成后按方向
    /// 逐字节延迟转发，用于验证 TLS 记录内部的慢速拆片不会绕过期限。
    fn tls_channel_pair_via_proxy(
        io_timeout: Duration,
    ) -> (
        TlsChannel,
        TlsChannel,
        crate::transport::test_net::DripProxy,
    ) {
        let host_identity = Identity::generate(IdentityRole::Host, Uuid::new_v4()).unwrap();
        let guest_identity = Identity::generate(IdentityRole::Guest, Uuid::new_v4()).unwrap();
        let server_config =
            tls::server_config(&host_identity, ServerPeerPolicy::AnyValidSelfSigned).unwrap();
        let client_config =
            tls::client_config(&guest_identity, ClientPeerPolicy::AnyValidSelfSigned).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            TlsChannel::accept(tcp, server_config, Duration::from_secs(2), io_timeout).unwrap()
        });
        let proxy = crate::transport::test_net::DripProxy::start(addr);
        let tcp = TcpStream::connect(proxy.addr).unwrap();
        let client = TlsChannel::connect(
            tcp,
            client_config,
            ServerName::try_from("taovm-guest-test").unwrap(),
            Duration::from_secs(2),
            io_timeout,
        )
        .unwrap();
        let server_channel = server.join().unwrap();
        (server_channel, client, proxy)
    }

    /// 回归：单个 TLS 记录的 TCP 字节被持续慢速送达时，宿主读取的总期限
    /// 仍必须按端到端 timeout 生效，不能被 rustls 内部完整记录循环拖长。
    #[test]
    fn tls_record_fragmentation_cannot_extend_host_frame_deadline() {
        let (mut server_channel, mut client_channel, proxy) =
            tls_channel_pair_via_proxy(Duration::from_millis(100));
        proxy.set_drip(true, false);
        let stop = Arc::new(AtomicBool::new(false));
        let client = thread::spawn(move || {
            let mut frame = Vec::new();
            write_frame(
                &mut frame,
                &GuestFrame::Data(DataFrame {
                    payload: serde_json::json!({"pad": "x".repeat(256)}),
                }),
            )
            .unwrap();
            client_channel.write_plaintext_for_test(&frame).unwrap();
        });
        let started = Instant::now();
        let error = recv_guest_until_stop(&mut server_channel, &stop, Duration::from_millis(500))
            .unwrap_err();
        let elapsed = started.elapsed();
        client.join().unwrap();
        assert!(
            matches!(error, ProtocolError::Timeout { stage: "frame" }),
            "expected bounded frame timeout, got {error:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(400),
            "returned before the configured host deadline: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(1_000),
            "slow TLS-record bytes extended the host deadline: {elapsed:?}"
        );
    }

    /// 回归：慢速 TLS 记录拆片期间也必须保持停止轮询，宿主不能在
    /// 单个记录未读完时把 stop 拖到记录结束之后。
    #[test]
    fn tls_record_fragmentation_does_not_delay_host_stop() {
        let (mut server_channel, mut client_channel, proxy) =
            tls_channel_pair_via_proxy(Duration::from_millis(100));
        proxy.set_drip(true, false);
        let stop = Arc::new(AtomicBool::new(false));
        let client = thread::spawn(move || {
            let mut frame = Vec::new();
            write_frame(
                &mut frame,
                &GuestFrame::Data(DataFrame {
                    payload: serde_json::json!({"pad": "y".repeat(256)}),
                }),
            )
            .unwrap();
            client_channel.write_plaintext_for_test(&frame).unwrap();
        });
        let stop_setter = Arc::clone(&stop);
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            stop_setter.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let error =
            recv_guest_until_stop(&mut server_channel, &stop, Duration::from_secs(2)).unwrap_err();
        let elapsed = started.elapsed();
        client.join().unwrap();
        stopper.join().unwrap();
        assert!(
            matches!(error, ProtocolError::Closed(CloseReason::ServerShutdown)),
            "expected shutdown after stop, got {error:?}"
        );
        assert!(
            elapsed < Duration::from_millis(800),
            "slow TLS-record bytes delayed host stop handling: {elapsed:?}"
        );
    }

    /// 回归：续接确认等待期间，来宾只发送半个慢速 TLS 记录时，停止信号
    /// 仍须在 100ms 切片内生效，不能卡在无界 channel.recv() 中。
    #[test]
    fn refresh_confirm_wait_remains_stoppable_during_slow_tls_record() {
        let target = Uuid::new_v4();
        let authority = open_authority(FlakyStore::new(), target, RunSecret::generate().unwrap());
        let guest_identity = Identity::generate(IdentityRole::Guest, target).unwrap();
        let paired = record(&guest_identity, target);
        let (mut server_channel, mut client_channel, proxy) =
            tls_channel_pair_via_proxy(REFRESH_WAIT_SLICE);
        proxy.set_drip(true, false);
        let stop = Arc::new(AtomicBool::new(false));
        let client = thread::spawn(move || {
            let mut frame = Vec::new();
            write_frame(
                &mut frame,
                &GuestFrame::Data(DataFrame {
                    payload: serde_json::json!({"pad": "q".repeat(256)}),
                }),
            )
            .unwrap();
            client_channel.write_plaintext_for_test(&frame).unwrap();
        });
        let stop_setter = Arc::clone(&stop);
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            stop_setter.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let error = authority
            .await_refresh_session(
                &mut server_channel,
                &paired,
                Uuid::new_v4(),
                Uuid::new_v4(),
                "000000",
                &"11".repeat(32),
                &stop,
            )
            .unwrap_err();
        let elapsed = started.elapsed();
        client.join().unwrap();
        stopper.join().unwrap();
        assert!(
            matches!(error, ProtocolError::Closed(CloseReason::ServerShutdown)),
            "expected shutdown after stop, got {error:?}"
        );
        assert!(
            elapsed < Duration::from_millis(800),
            "slow TLS-record bytes delayed refresh wait stop handling: {elapsed:?}"
        );
    }

    /// 回归：对端在每个切片内持续滴灌字节也不能延长 recv_guest_until_stop
    /// 的总期限；宿主必须按端到端 timeout 返回 timeout at frame。
    #[test]
    fn slow_drip_cannot_extend_host_frame_deadline() {
        let (mut server_channel, mut client_channel) = tls_channel_pair(Duration::from_millis(100));
        let stop = Arc::new(AtomicBool::new(false));
        let client_stop = Arc::clone(&stop);
        let client = thread::spawn(move || {
            let mut frame = Vec::new();
            write_frame(
                &mut frame,
                &GuestFrame::Data(DataFrame {
                    payload: serde_json::json!({"pad": "x".repeat(256)}),
                }),
            )
            .unwrap();
            let mut index = 0usize;
            while !client_stop.load(Ordering::Relaxed) && index < frame.len() {
                thread::sleep(Duration::from_millis(20));
                if client_channel
                    .write_plaintext_for_test(&frame[index..index + 1])
                    .is_err()
                {
                    break;
                }
                index += 1;
            }
        });
        let started = Instant::now();
        let error = recv_guest_until_stop(&mut server_channel, &stop, Duration::from_millis(500))
            .unwrap_err();
        let elapsed = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        client.join().unwrap();
        assert!(
            matches!(error, ProtocolError::Timeout { stage: "frame" }),
            "expected frame timeout, got {error:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(400),
            "host deadline fired too early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(1000),
            "slow drip bypassed host deadline: {elapsed:?}"
        );
    }

    /// 回归：慢速滴灌半帧期间置位 stop 必须在短切片内中止等待并返回关闭错误，
    /// 不能等到整帧补齐或总静默超时。
    #[test]
    fn slow_drip_does_not_delay_host_stop() {
        let (mut server_channel, mut client_channel) = tls_channel_pair(Duration::from_millis(100));
        let client_stop = Arc::new(AtomicBool::new(false));
        let client_flag = Arc::clone(&client_stop);
        let client = thread::spawn(move || {
            let mut frame = Vec::new();
            write_frame(
                &mut frame,
                &GuestFrame::Data(DataFrame {
                    payload: serde_json::json!({"pad": "y".repeat(512)}),
                }),
            )
            .unwrap();
            let mut index = 0usize;
            while !client_flag.load(Ordering::Relaxed) && index < frame.len() {
                thread::sleep(Duration::from_millis(20));
                if client_channel
                    .write_plaintext_for_test(&frame[index..index + 1])
                    .is_err()
                {
                    break;
                }
                index += 1;
            }
        });
        let stop = Arc::new(AtomicBool::new(false));
        let setter_stop = Arc::clone(&stop);
        let setter = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            setter_stop.store(true, Ordering::Relaxed);
        });
        let started = Instant::now();
        let error =
            recv_guest_until_stop(&mut server_channel, &stop, Duration::from_secs(2)).unwrap_err();
        let elapsed = started.elapsed();
        client_stop.store(true, Ordering::Relaxed);
        setter.join().unwrap();
        client.join().unwrap();
        assert!(
            matches!(error, ProtocolError::Closed(CloseReason::ServerShutdown)),
            "expected shutdown stop, got {error:?}"
        );
        assert!(
            elapsed < Duration::from_millis(800),
            "slow drip delayed host stop: {elapsed:?}"
        );
    }
}
