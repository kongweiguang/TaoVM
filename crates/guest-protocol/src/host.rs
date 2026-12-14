// @author kongweiguang
//! 宿主侧配对权威与会话服务。
//!
//! 职责边界：只管理配对窗口、来宾注册表、撤销、宿主权威目标与运行绑定，
//! 不执行来宾请求，不提供文件、剪贴板或命令接口。
//!
//! 授权模型（协议 3.0）：
//! - 目标机器 UUID 由宿主配置，配对凭证只对这台机器有效；客户端自选 UUID
//!   不会被登记。
//! - 每个连接必须证明持有宿主本次运行秘密（Hello.run_proof）；秘密不持久化，
//!   旧快照即使篡改任何数字字段也无法获得当前权限。
//! - 运行代次只由宿主挑战/接受提供，来宾不上报；宿主不保存由客户端声明的
//!   代次下界，因此不存在“上报 u64::MAX 永久锁死”的路径。
//! - 持久注册表只保存持久机器身份；同机轮换写撤销表，注册表加载失败关闭。
//! - 所有注册表变更先落盘成功再提交内存。
//! - 同一机器只保留一个当前会话，新会话取代旧会话；并发超限返回 busy。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::application::{
    DataHandler, ObserverHandler, SessionDataContext, SessionObserver, validate_application_payload,
};
use crate::capability::{CapabilityOffer, CapabilitySet};
use crate::crypto::{RunSecret, from_hex, random_nonce, run_proof, to_hex, verify_run_proof};
use crate::error::{CloseReason, DenialReason, ProtocolError, ProtocolResult};
use crate::identity::{
    CertificateFacts, Fingerprint, Identity, IdentityRole, MachineIdentity, PeerIdentity,
    load_or_create_identity,
};
use crate::pairing::{
    PairingBook, PairingToken, PairingTranscript, PairingTranscriptInput, PairingWindowInfo,
    duration_ms,
};
use crate::secure_store::SecureStore;
use crate::session::{ChannelPolicy, Phase, PhaseTracker};
use crate::tls::{self, PeerResolver, ServerPeerPolicy};
use crate::transport::TlsChannel;
use crate::version::{ProtocolRange, ProtocolVersion};
use crate::wire::{
    Close, DataFrame, GuestFrame, Hello, HostFrame, PairingProof, Pong, RunProofTranscript,
    SessionAccept, SessionDenied, unix_ms_now, validate_generation,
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

/// 宿主内部共享状态。
struct HostShared {
    registry: Mutex<HostRegistry>,
    pairing: Mutex<PairingBook>,
    store: Mutex<Box<dyn SecureStore>>,
    policy: ChannelPolicy,
    active_connections: AtomicUsize,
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
            store: Mutex::new(store),
            policy,
            active_connections: AtomicUsize::new(0),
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
    pub fn revoke(&self, fingerprint: &Fingerprint) -> ProtocolResult<RevokeReport> {
        let mut guard = lock(&self.shared.registry);
        let Some((candidate, report)) = guard.revoke_candidate(fingerprint) else {
            return Err(ProtocolError::IdentityUnknown);
        };
        candidate.persist(&mut **lock(&self.shared.store))?;
        *guard = candidate;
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

    /// 注册或更新目标机器的配对记录。
    ///
    /// 目标 UUID 必须等于宿主配置；同机新指纹会立即撤销旧指纹。先落盘后提交。
    fn register_guest(&self, record: PairedGuestRecord) -> ProtocolResult<()> {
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

    /// 处理一条已接受的 TCP 连接。
    pub fn serve(
        &self,
        tcp: std::net::TcpStream,
        stop: Arc<AtomicBool>,
    ) -> ProtocolResult<ServeReport> {
        self.serve_inner(tcp, stop, None)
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
        let mut channel = TlsChannel::accept(
            tcp,
            config,
            self.shared.policy.handshake_timeout,
            self.shared.policy.frame_timeout,
        )?;
        tracker.transition(Phase::TcpConnected)?;

        let facts = channel.peer_facts()?;
        tracker.transition(Phase::SecureChannel)?;
        if active > self.shared.policy.max_concurrent_connections {
            return self.deny(&mut channel, DenialReason::Busy);
        }

        let first: GuestFrame = channel.recv()?;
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

        // 运行绑定：必须是宿主本次运行秘密，不能由客户端代次或旧快照替代。
        let exporter = channel.exporter()?;
        let transcript = RunProofTranscript {
            intent: hello.intent,
            machine_uuid: hello.machine_uuid,
            client_nonce: hello.client_nonce.clone(),
        };
        let expected = run_proof(&self.run_secret, &exporter, &transcript.to_bytes()?)?;
        let received = from_hex(&hello.run_proof)?;
        if !verify_run_proof(&expected, &received) {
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
            ),
            crate::wire::Intent::Connect => self.handle_connect(
                &mut channel,
                &mut tracker,
                &facts,
                protocol,
                capabilities,
                stop,
                handler.take(),
            ),
        }
    }

    /// 发送拒绝帧并返回统一错误。对端只收到稳定原因码。
    fn deny<T>(&self, channel: &mut TlsChannel, reason: DenialReason) -> ProtocolResult<T> {
        let _ = channel.send(&HostFrame::SessionDenied(SessionDenied {
            reason,
            retry_after_ms: None,
        }));
        channel.shutdown();
        Err(ProtocolError::Denied(reason))
    }

    /// 完成配对握手。
    fn handle_pair(
        &self,
        channel: &mut TlsChannel,
        tracker: &mut PhaseTracker,
        hello: Hello,
        peer: PeerIdentity,
        protocol: ProtocolVersion,
        capabilities: CapabilitySet,
    ) -> ProtocolResult<ServeReport> {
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

        let proof: GuestFrame = match channel.recv() {
            Ok(proof) => proof,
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

        let exporter = channel.exporter()?;
        let host_proof = {
            let mut pairing = lock(&self.shared.pairing);
            match pairing.verify_and_prove(
                Instant::now(),
                &exporter,
                &transcript_bytes,
                peer.machine_uuid,
                &guest_proof,
            ) {
                Ok(proof) => proof,
                Err(error) => {
                    let reason = error.denial_reason();
                    return self.deny(channel, reason);
                }
            }
        };

        let record = PairedGuestRecord {
            guest: peer.clone(),
            pairing_id,
            paired_at_unix_ms: unix_ms_now(),
            protocol,
            capabilities: capabilities.names(),
        };
        if let Err(error) = self.register_guest(record) {
            let reason = error.denial_reason();
            return self.deny(channel, reason);
        }

        channel.send(&HostFrame::PairingGrant(crate::wire::PairingGrant {
            pairing_id,
            host_proof: to_hex(&host_proof),
            paired_at_unix_ms: unix_ms_now(),
            host_generation: self.run_generation,
        }))?;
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
        facts: &CertificateFacts,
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

        let open = match channel.recv::<GuestFrame>()? {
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
        }))?;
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

            match channel.recv::<GuestFrame>() {
                Ok(frame) => {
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
                            channel.send(&HostFrame::Pong(Pong { seq: ping.seq }))?;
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
                                    channel
                                        .send(&HostFrame::Data(DataFrame { payload: response }))?;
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
                Err(ProtocolError::Timeout { .. }) => {
                    if last_activity.elapsed() >= self.shared.policy.heartbeat.timeout {
                        close_gracefully(channel, CloseReason::HeartbeatTimeout);
                        return finish!(CloseReason::HeartbeatTimeout);
                    }
                }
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
fn close_gracefully(channel: &mut TlsChannel, reason: CloseReason) {
    let _ = channel.send(&HostFrame::Close(Close { reason }));
    let _ = channel.set_io_timeout(Duration::from_millis(100));
    let _ = channel.recv::<GuestFrame>();
    channel.shutdown();
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::secure_store::{MemorySecureStore, StoreError};
    use crate::session::HeartbeatPolicy;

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
}
