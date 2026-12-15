// @author kongweiguang
//! 来宾侧配对与连接客户端。
//!
//! 只使用宿主配置的目标机器身份、已配对记录中的宿主指纹与本次运行秘密；
//! 未配对、宿主身份变化、撤销、运行绑定不符与版本/能力不匹配都返回明确错误。
//! 会话层只提供心跳与关闭，不向上层暴露任意请求执行入口。
//!
//! 代次模型（协议 3.2）：来宾不上报代次；宿主在挑战/接受中提供权威代次。
//! 来宾只记录宿主代次下界，用于拒绝宿主回滚。
//!
//! 运行秘密不再要求“受保护启动路径”：首次配对时宿主把本次运行秘密密封在
//! 配对确认帧里，来宾用一次性凭证与当前 TLS exporter 解出，只留在内存中，
//! 并且只用于**同一个宿主代次**的重连。旧运行秘密在宿主拒绝后立即丢弃，
//! 不能静默留到下一次连接；新进程 / 新运行仍需要一份新的配对码。

use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use zeroize::{Zeroize, Zeroizing};

use crate::application::validate_application_payload;
use crate::capability::{Capability, CapabilityOffer};
use crate::crypto::{
    GUEST_PROOF_DOMAIN, HOST_PROOF_DOMAIN, PairingToken, RefreshCredentialKey, RunCredentialKey,
    RunSecret, SealedRunCredential, from_hex, pairing_proof, random_nonce, run_proof, to_hex,
    verify_pairing_proof,
};
use crate::error::{CloseReason, DenialReason, ProtocolError, ProtocolResult};
use crate::identity::{Fingerprint, Identity, IdentityRole, PeerIdentity};
use crate::pairing::{PairingTranscript, PairingTranscriptInput};
use crate::secure_store::SecureStore;
use crate::session::{ChannelPolicy, HeartbeatPolicy, Phase, PhaseTracker, RetryPolicy};
use crate::tls::{self, ClientPeerPolicy};
use crate::transport::{HANDSHAKE_PEER_CLOSED_DETAIL, TlsChannel};
use crate::version::{ProtocolRange, ProtocolVersion};
use crate::wire::{
    Close, DataFrame, GuestFrame, Hello, HostFrame, Intent, PairingChallenge, PairingGrant,
    PairingProof, PairingReceipt, Ping, RefreshConfirm, RefreshGrantTranscript, RefreshProof,
    RefreshProofTranscript, RunProofTranscript, SessionAccept, SessionDenied, SessionOpen,
};

/// 来宾配对记录槽位。
const GUEST_REGISTRY_SLOT: &str = "pairing.guest.v1";

/// 对外暴露的来宾配对槽位名，供诊断与测试预置记录使用。
pub const GUEST_PAIRING_SLOT: &str = GUEST_REGISTRY_SLOT;

/// 来宾侧持久运行凭据槽位。
///
/// 与配对记录分开存放：配对记录是长期授权事实，运行凭据只对宿主当前一次
/// 运行有效。分开后，宿主换代时清掉失效凭据不会连带删除“已配对”事实，
/// 诊断与界面仍能区分“需要新配对码”和“从未配对”。
const GUEST_RUN_CREDENTIAL_SLOT: &str = "credential.guest.v1";

/// 对外暴露的持久运行凭据槽位名，供诊断与测试预置、断言使用。
pub const GUEST_RUN_CREDENTIAL_SLOT_NAME: &str = GUEST_RUN_CREDENTIAL_SLOT;

/// 持久运行凭据的记录版本；不认识的版本按损坏拒绝，不猜测字段。
const RUN_CREDENTIAL_VERSION: u16 = 1;

/// 固定 TLS 服务器名；信任来自证书指纹，主机名不参与判断。
const TLS_SERVER_NAME: &str = "taovm-host.invalid";

/// 显式 Ubuntu guestfwd 配对在发出任何配对协议帧前，最多两次 TCP/TLS 握手尝试。
///
/// 为什么只在握手前恢复且必须显式开启：宿主对 QEMU guestfwd 提前连接最多等待
/// 120 秒，超时后关闭旧 TCP，由 chardev 按 `reconnect-ms=1000` 重连；来宾恰在
/// 重连空窗发起 TLS 时 ClientHello 可能丢失并以 `timeout at handshake` 结束，
/// 此时宿主没有会话失败记录。普通直连没有该空窗，默认重试会改变其超时/拒绝
/// 语义。只有显式选择 Ubuntu guestfwd 的客户端才开启恢复；配对码在 TLS 握手
/// 完成前不会进入 Hello/PairingProof，因此最多一次传输重建不会重复消耗或提交
/// 码；进入配对交换后绝不自动重试。
const PRE_HANDSHAKE_MAX_ATTEMPTS: u32 = 2;

/// 两次预握手尝试之间的固定退避。
///
/// 取值覆盖 Ubuntu guestfwd chardev 的 1000ms 重连间隔，避免首次断开后立即
/// 撞进同一空窗；总耗时仍有固定上界：尝试次数 × handshake_timeout + 退避。
const PRE_HANDSHAKE_RECOVERY_DELAY: Duration = Duration::from_millis(1_100);

/// 已配对宿主记录。只保存宿主暴露的权威代次下界，不保存来宾代次。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PairedHostRecord {
    /// 宿主持久身份。
    pub host: PeerIdentity,
    /// 配对标识。
    pub pairing_id: Uuid,
    /// 配对时间（Unix 毫秒）。
    pub paired_at_unix_ms: u64,
    /// 配对时协商的版本。
    pub protocol: ProtocolVersion,
    /// 配对时协商的能力。
    pub capabilities: Vec<String>,
    /// 已见过的宿主运行代次下界；低于它的宿主实例被拒绝。
    pub host_generation_floor: u64,
}

/// 来宾侧持久运行凭据。
///
/// 为什么需要它：`taovm-tools --agent` 由 launchd 启动，没有控制终端，不能
/// 输入一次性配对码。用户手动完成首次配对后，代理只能在**同一个宿主运行代次**
/// 内恢复连接；跨代次必须重新配对，不提供自动续期，也不把凭据变成长期通行证。
///
/// 保护与约束：
/// - 记录只经 [`SecureStore`] 读写（产品实现是 Windows DPAPI / macOS Keychain），
///   本类型不负责落盘，也不出现在命令行、环境变量、日志或普通文件里；
/// - 记录把来宾机器 UUID、宿主身份（UUID + 指纹）、配对标识、宿主代次与秘密
///   绑在一起，加载时逐项比对；任何一项不符都拒绝，不做“尽量兼容”；
/// - `Debug` 固定打码，`Drop` 清零秘密文本。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct StoredRunCredential {
    /// 记录格式版本。
    pub version: u16,
    /// 本来宾身份的机器 UUID；必须等于当前持久身份。
    pub guest_machine_uuid: Uuid,
    /// 凭据所属宿主的持久身份。
    pub host: PeerIdentity,
    /// 配对标识；必须等于当前配对记录，防止把上一次配对的秘密用于新记录。
    pub pairing_id: Uuid,
    /// 宿主本次运行代次；只在同代次内有效。
    pub host_generation: u64,
    /// 写入时间（Unix 毫秒）；只用于诊断，不参与认证。
    pub stored_at_unix_ms: u64,
    /// 32 字节运行秘密的十六进制文本；由平台安全存储密封。
    pub run_secret_hex: String,
}

impl std::fmt::Debug for StoredRunCredential {
    /// 只输出绑定事实，绝不输出秘密文本：记录会被打印进诊断或测试日志。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoredRunCredential")
            .field("version", &self.version)
            .field("guest_machine_uuid", &self.guest_machine_uuid)
            .field("host", &self.host)
            .field("pairing_id", &self.pairing_id)
            .field("host_generation", &self.host_generation)
            .field("run_secret", &"«redacted»")
            .finish_non_exhaustive()
    }
}

impl Drop for StoredRunCredential {
    /// 记录一旦离开作用域就清零秘密文本，避免它残留在堆缓冲或转储里。
    fn drop(&mut self) {
        self.run_secret_hex.zeroize();
    }
}

impl StoredRunCredential {
    /// 用配对交付的秘密构造记录。
    ///
    /// 拒绝 nil 机器 UUID 与 0 代次：域里代次从 1 开始，0 只可能来自手工构造或
    /// 损坏输入；把它写进持久层会让后续校验失去意义。
    fn new(identity_machine_uuid: Uuid, record: &PairedHostRecord, secret: &RunSecret) -> Self {
        Self {
            version: RUN_CREDENTIAL_VERSION,
            guest_machine_uuid: identity_machine_uuid,
            host: record.host.clone(),
            pairing_id: record.pairing_id,
            host_generation: record.host_generation_floor,
            stored_at_unix_ms: crate::wire::unix_ms_now(),
            run_secret_hex: secret.to_hex(),
        }
    }

    /// 把记录解出为可用的运行秘密，或给出稳定的拒绝原因。
    ///
    /// 校验顺序固定为“格式 → 本机身份 → 配对记录 → 代次下界”：拒绝原因因此
    /// 稳定可测，也不会在身份不符时先去解释一个无意义的代次差异。
    fn open_for(
        &self,
        identity_machine_uuid: Uuid,
        record: &PairedHostRecord,
    ) -> Result<RunSecret, &'static str> {
        if self.version != RUN_CREDENTIAL_VERSION {
            return Err("credential_version_unsupported");
        }
        if self.guest_machine_uuid.is_nil() || self.guest_machine_uuid != identity_machine_uuid {
            return Err("credential_identity_mismatch");
        }
        if self.host.machine_uuid.is_nil()
            || self.pairing_id.is_nil()
            || self.host_generation == 0
            || Fingerprint::from_hex(self.host.fingerprint.as_str()).is_err()
        {
            return Err("credential_corrupt");
        }
        // 配对记录是唯一授权事实：凭据必须属于同一次配对与同一台宿主。
        // 否则一份旧配对（或攻击者植入的“同机不同宿主”）记录会被当成可用凭据。
        if self.host != record.host || self.pairing_id != record.pairing_id {
            return Err("credential_pairing_mismatch");
        }
        if self.host_generation < record.host_generation_floor {
            return Err("credential_stale_generation");
        }
        let mut bytes =
            Zeroizing::new(from_hex(&self.run_secret_hex).map_err(|_| "credential_corrupt")?);
        let mut array: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| "credential_corrupt")?;
        bytes.zeroize();
        let secret = RunSecret::from_bytes(array);
        array.zeroize();
        Ok(secret)
    }
}

/// 持久运行凭据的加载结果。
///
/// 不携带秘密本体：调用方只需要知道“能不能用、为什么不能用”，秘密留在客户端
/// 内存里，不经过事件、日志或界面。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredRunCredentialState {
    /// 没有记录：从未配对，或凭据已被丢弃。
    Missing,
    /// 已装入内存，只对 `host_generation` 有效。
    Loaded {
        /// 凭据绑定的宿主运行代次。
        host_generation: u64,
    },
    /// 有记录但不适用于当前身份、配对或代次；调用方必须要求重新配对。
    Rejected {
        /// 稳定原因码。
        reason: &'static str,
    },
}

/// 配对成功报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingReport {
    /// 宿主身份。
    pub host: PeerIdentity,
    /// 配对标识。
    pub pairing_id: Uuid,
    /// 协商版本。
    pub protocol: ProtocolVersion,
    /// 协商能力。
    pub capabilities: Vec<String>,
    /// 宿主本次运行代次（权威值）。
    pub host_generation: u64,
}

/// 单次轮询待批连接时等待宿主响应的切片上界。
///
/// 切片必须短：代理在两次 `retry_refresh` 之间需要能检查停止标志、按退避
/// 睡眠并重新读取界面状态；同时连接本身保持打开，批准只绑定这条会话。
const REFRESH_POLL_SLICE: Duration = Duration::from_millis(120);

/// 待批连接在来宾进程内的最长保留上界。
///
/// 比宿主硬上界多留关闭余量；即使对端不发送 FIN，客户端也不会无限占用
/// 连接或内存。超过后关闭连接并按同一尝试重新发起新请求（新确认码）。
const REFRESH_PENDING_LOCAL_MAX: Duration =
    Duration::from_millis(crate::host::REFRESH_SESSION_MAX_MS + 10_000);

/// 已建立但仍等待本机用户批准的续接会话。
///
/// 连接与一次性确认码只留在当前进程内存：确认码不进持久槽、错误或事件，
/// 由调用方通过 [`GuestClient::take_pending_confirmation`] 取走后只展示在
/// 交互终端或系统界面；连接本身使批准绑定到这一个活跃会话。
struct PendingRefresh {
    channel: TlsChannel,
    tracker: PhaseTracker,
    record: PairedHostRecord,
    request_id: Uuid,
    /// 宿主告知的剩余待批时间；用于本地硬上界判断与状态回报。
    expires_in_ms: u64,
    received_at: Instant,
    exporter: [u8; 32],
    client_nonce_hex: String,
    attempt_nonce: String,
    /// 当前活跃会话的一次性确认码；只用于在同一条连接上回执/轮询，
    /// 不落盘、不进日志，会话结束后随结构体一起清零。
    confirmation_code: Zeroizing<String>,
}

impl PendingRefresh {
    /// 按宿主给出的待批窗口与本地上界计算当前剩余毫秒数。
    fn remaining_ms(&self, now: Instant) -> u64 {
        let elapsed = now.saturating_duration_since(self.received_at).as_millis() as u64;
        let advertised = self.expires_in_ms.saturating_sub(elapsed);
        let hard = REFRESH_PENDING_LOCAL_MAX
            .saturating_sub(now.saturating_duration_since(self.received_at))
            .as_millis() as u64;
        advertised.min(hard)
    }
}

/// 轮询待批连接的结果；用于区分继续等待、会话就绪、连接丢失与终局。
enum PendingPoll {
    /// 会话已建立（凭据已解开并持久化）。
    Session(Box<GuestSession>),
    /// 仍在等待用户决定。
    Pending {
        request_id: Uuid,
        expires_in_ms: u64,
    },
    /// 连接被宿主关闭/超时；需要释放旧会话并发起新请求（新确认码）。
    Lost,
    /// 终局错误（拒绝、撤销、协议违规等）。
    Terminal(ProtocolError),
}

/// 来宾配对与连接客户端。
pub struct GuestClient {
    identity: Identity,
    store: Box<dyn SecureStore>,
    peer_addr: SocketAddr,
    /// 本次运行的秘密；由配对通道交付或测试/引擎种子提供。
    ///
    /// `None` 表示尚未获得本次运行凭据：此时只能配对，不能建立会话。
    run_secret: Option<RunSecret>,
    /// 运行秘密所属的宿主代次。
    ///
    /// 只有在配对确认里解出的凭据才带代次；种子路径不写代次，由运行证明
    /// 自身绑定代次。同代次比较是防御纵深，不是唯一认证手段。
    credential_generation: Option<u64>,
    /// 用户在配对前提供的宿主证书指纹（由宿主记录/管理员提供）。
    ///
    /// 给出后在 TLS 握手完成后、提交任何凭证之前就比对：不一致则连配对证明
    /// 都不发，防止用户看着一台机器的记录却把一次性码交给了另一台。
    expected_host: Option<Fingerprint>,
    policy: ChannelPolicy,
    record: Option<PairedHostRecord>,
    versions: ProtocolRange,
    capabilities: CapabilityOffer,
    retry: RetryPolicy,
    /// 是否允许仅针对显式 Ubuntu guestfwd 的配对前有界握手恢复。
    ///
    /// 默认关闭以保留普通直连/回环与既有准入回归的单次握手错误语义；只有
    /// 产品配置显式选择 `peer_transport=ubuntu_guestfwd` 时才由工具打开。
    pre_handshake_recovery: bool,
    /// 本次续接尝试的随机标识；同一尝试在短暂网络失败后重试时保持不变。
    ///
    /// 它只用于让宿主的批准绑定到“这一份证明”，不持久化、不前进，因此
    /// 不会被持钥副本推高水位锁死。成功或终局拒绝后清空。
    refresh_attempt: Option<String>,
    /// 宿主返回的临时单次会话确认码；只用于在当前进程内经交互终端或
    /// 系统界面展示给用户。
    ///
    /// 不进入文件、错误、事件或日志：错误类型不携带它，调用方通过
    /// [`Self::take_pending_confirmation`] 显式取走后只在用户可见渠道展示。
    pending_confirmation: Option<Zeroizing<String>>,
    /// 正在等待本机用户批准的活跃连接。
    ///
    /// 与确认码分开：确认码取走后连接仍保留，以便批准到达时在同一条会话上
    /// 收到接受帧；连接断开即释放，不允许后续连接接手批准。
    pending_refresh: Option<PendingRefresh>,
}

impl std::fmt::Debug for GuestClient {
    /// 不输出存储、运行秘密与配对记录内容。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuestClient")
            .field("peer", &self.peer_addr)
            .field("machine_uuid", &self.identity.machine_uuid())
            .field("paired", &self.record.is_some())
            .finish_non_exhaustive()
    }
}

impl GuestClient {
    /// 创建客户端并加载已有配对记录。
    ///
    /// 不在构造时要求运行秘密：首次配对（无 SSH、无共享通道）时来宾根本
    /// 还没有它，必须由配对通道交付。没有凭据时 [`Self::open_session`] 返回
    /// `run_credential_missing`，而不是先开 TCP 再失败。
    pub fn new(
        identity: Identity,
        mut store: Box<dyn SecureStore>,
        peer_addr: SocketAddr,
        policy: ChannelPolicy,
    ) -> ProtocolResult<Self> {
        if identity.role() != IdentityRole::Guest {
            return Err(ProtocolError::InvalidInput {
                reason: "guest client requires guest identity",
            });
        }
        policy.validate()?;
        let record = match store
            .get(GUEST_REGISTRY_SLOT)
            .map_err(|error| ProtocolError::Store {
                reason: error.code(),
            })? {
            Some(bytes) => {
                let record: PairedHostRecord =
                    serde_json::from_slice(&bytes).map_err(|_| ProtocolError::Store {
                        reason: "guest pairing record is not valid JSON",
                    })?;
                if record.host.machine_uuid.is_nil()
                    || record.host_generation_floor == 0
                    || Fingerprint::from_hex(record.host.fingerprint.as_str()).is_err()
                {
                    return Err(ProtocolError::Store {
                        reason: "guest pairing record has invalid host identity or generation",
                    });
                }
                Some(record)
            }
            None => None,
        };
        Ok(Self {
            identity,
            store,
            peer_addr,
            run_secret: None,
            credential_generation: None,
            expected_host: None,
            policy,
            record,
            versions: ProtocolRange::CURRENT,
            capabilities: CapabilityOffer::implemented(),
            retry: RetryPolicy::DEFAULT,
            pre_handshake_recovery: false,
            refresh_attempt: None,
            pending_confirmation: None,
            pending_refresh: None,
        })
    }

    /// 装入由受保护启动路径提供的运行秘密（测试/引擎种子路径）。
    ///
    /// 产品里的 TaoVM Tools **不使用**这条路径：它的运行秘密只能由配对通道
    /// 交付，以免把秘密写进配置、参数、环境或日志。本方法保留给后续经过
    /// 验证的 Virtio Serial/引擎投递，以及进程内测试。
    pub fn with_run_secret(mut self, run_secret: RunSecret) -> Self {
        self.run_secret = Some(run_secret);
        self
    }

    /// 固定宿主证书指纹（可选）。
    ///
    /// 只在配对路径生效；已配对会话本来就只接受记录里的指纹。它不能替代
    /// 一次性凭证：指纹只回答“是不是这台机器”，凭证才回答“是否经过用户授权”。
    pub fn expect_host_fingerprint(&mut self, fingerprint: Fingerprint) {
        self.expected_host = Some(fingerprint);
    }

    /// 仅在显式 Ubuntu guestfwd 传输上启用配对前的有界握手恢复。
    ///
    /// 为什么需要显式开关：QEMU guestfwd 在 120 秒预连接空闲关闭后存在 chardev
    /// 重连空窗，需要跨空窗重建 TLS 握手；普通直连/回环没有该空窗，默认重试会
    /// 改变原有超时与拒绝分类（例如准入满时首握手必须仍返回 `timeout`）。本方法
    /// 不改变认证、撤销、配对码或停止条件，也不授权任何后续会话操作。
    pub fn enable_ubuntu_guestfwd_pre_handshake_recovery(&mut self) {
        self.pre_handshake_recovery = true;
    }

    /// 当前是否持有本次运行凭据（不暴露秘密本体）。
    pub fn has_run_credential(&self) -> bool {
        self.run_secret.is_some()
    }

    /// 当前运行凭据所属的宿主代次；种子路径为 `None`。
    pub fn run_credential_generation(&self) -> Option<u64> {
        self.credential_generation
    }

    /// 丢弃内存中的运行凭据。
    ///
    /// 宿主拒绝运行绑定、代次已换或调用方显式重置时使用：旧秘密不能继续
    /// 用于下一次连接，必须重新配对。持久槽由 [`Self::forget_run_credential`]
    /// 显式删除；认证失败路径使用内部 `discard_run_credential` 一并清理。
    pub fn clear_run_credential(&mut self) {
        self.run_secret = None;
        self.credential_generation = None;
    }

    /// 加载并验证持久运行凭据。
    ///
    /// 只做本地校验：不连接网络，也不抬高任何授权。`Loaded` 只说明这份秘密
    /// 属于当前身份、当前配对与当前代次下界；宿主仍会用运行证明重新认证，
    /// 宿主拒绝时凭据随即作废。
    pub fn load_stored_run_credential(&mut self) -> ProtocolResult<StoredRunCredentialState> {
        let stored = match self.store.get(GUEST_RUN_CREDENTIAL_SLOT).map_err(|error| {
            ProtocolError::Store {
                reason: error.code(),
            }
        })? {
            Some(bytes) => bytes,
            None => return Ok(StoredRunCredentialState::Missing),
        };
        let stored: StoredRunCredential = match serde_json::from_slice(&stored) {
            Ok(stored) => stored,
            Err(_) => {
                return Ok(StoredRunCredentialState::Rejected {
                    reason: "credential_corrupt",
                });
            }
        };
        // 没有配对记录时凭据无法证明属于哪次授权：不能仅凭记录里的字段放行。
        let Some(record) = self.record.as_ref() else {
            return Ok(StoredRunCredentialState::Rejected {
                reason: "credential_without_pairing",
            });
        };
        match stored.open_for(self.identity.machine_uuid(), record) {
            Ok(secret) => {
                self.run_secret = Some(secret);
                self.credential_generation = Some(stored.host_generation);
                Ok(StoredRunCredentialState::Loaded {
                    host_generation: stored.host_generation,
                })
            }
            Err(reason) => Ok(StoredRunCredentialState::Rejected { reason }),
        }
    }

    /// 把当前内存中的运行凭据写入平台安全存储。
    ///
    /// 只在用户完成配对后由工具显式调用：协议层不擅自持久化，测试与嵌入方可以
    /// 继续使用纯内存凭据。写入的是带本机身份、宿主身份、配对标识与代次绑定的
    /// 记录；失败即返回存储错误，绝不退回普通文件。
    pub fn persist_run_credential(&mut self) -> ProtocolResult<()> {
        let record = self.record.clone().ok_or(ProtocolError::NotPaired)?;
        let secret = self
            .run_secret
            .as_ref()
            .ok_or(ProtocolError::RunCredentialMissing)?;
        let generation = self
            .credential_generation
            .ok_or(ProtocolError::RunCredentialMissing)?;
        if generation != record.host_generation_floor {
            // 内存凭据与配对记录不属于同一次运行：写下去只会让下次加载失败。
            return Err(ProtocolError::StaleGeneration);
        }
        let stored = StoredRunCredential::new(self.identity.machine_uuid(), &record, secret);
        let mut bytes =
            Zeroizing::new(
                serde_json::to_vec(&stored).map_err(|_| ProtocolError::Store {
                    reason: "run credential serialization failed",
                })?,
            );
        let result = self
            .store
            .put(GUEST_RUN_CREDENTIAL_SLOT, &bytes)
            .map_err(|error| ProtocolError::Store {
                reason: error.code(),
            });
        bytes.zeroize();
        result
    }

    /// 删除持久运行凭据并清空内存（显式动作）。
    ///
    /// 用于“凭据已被宿主明确拒绝”“用户重新配对”这类确定不可复用的场景；
    /// 删除失败会返回错误，调用方必须如实显示，不能悄悄继续使用旧秘密。
    pub fn forget_run_credential(&mut self) -> ProtocolResult<()> {
        self.clear_run_credential();
        self.store
            .remove(GUEST_RUN_CREDENTIAL_SLOT)
            .map_err(|error| ProtocolError::Store {
                reason: error.code(),
            })
    }

    /// 作废凭据：内存与持久槽一起清理，删除失败不影响已得到的认证错误。
    ///
    /// 为什么吞掉存储错误：调用点正在返回“宿主明确拒绝”这一权威结论；把它
    /// 换成存储错误会让用户以为是本地故障。残留的陈旧槽不会变得可用——加载
    /// 时会按代次下界与配对记录重新拒绝。
    fn discard_run_credential(&mut self) {
        self.clear_run_credential();
        let _ = self.store.remove(GUEST_RUN_CREDENTIAL_SLOT);
    }

    /// 来宾身份。
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// 连接目标。
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// 更新连接目标。
    ///
    /// 宿主每次启动都在回环上随机取端口，重启后地址会变；上层（Tools 或界面）
    /// 必须显式给出新地址，不能假设“地址不变”。本方法只改目标，不改变信任模型：
    /// 已配对会话仍只接受记录里的宿主指纹，地址策略由调用方（Tools 的传输模式）
    /// 在调用前完成。
    pub fn set_peer_addr(&mut self, peer_addr: SocketAddr) {
        self.peer_addr = peer_addr;
    }

    /// 当前配对记录。
    pub fn paired_host(&self) -> Option<&PairedHostRecord> {
        self.record.as_ref()
    }

    /// 覆盖协议版本区间。
    pub fn set_protocol_range(&mut self, range: ProtocolRange) -> ProtocolResult<()> {
        range.validate()?;
        self.versions = range;
        Ok(())
    }

    /// 覆盖能力声明。
    pub fn set_capabilities(&mut self, capabilities: CapabilityOffer) -> ProtocolResult<()> {
        capabilities.validate_shape()?;
        self.capabilities = capabilities;
        Ok(())
    }

    /// 设置重试策略。
    pub fn set_retry_policy(&mut self, retry: RetryPolicy) {
        self.retry = retry;
    }

    /// 清除本地配对记录。
    pub fn forget_host(&mut self) -> ProtocolResult<()> {
        self.store
            .remove(GUEST_REGISTRY_SLOT)
            .map_err(|error| ProtocolError::Store {
                reason: error.code(),
            })?;
        self.record = None;
        Ok(())
    }

    /// 使用一次性凭证完成配对，并在同一已认证通道上取得本次运行凭据。
    ///
    /// 配对 Hello **不**提交运行证明：首次配对时来宾根本没有本次运行的秘密，
    /// 而它若拿着上一次运行的旧秘密提交证明，只会让宿主在授权前拒绝一次。
    /// 授权完全来自用户输入的一次性凭证（单次、短时、带预算），配对本身
    /// 不打开会话；会话仍然必须提交运行证明。
    pub fn pair(&mut self, token: &PairingToken) -> ProtocolResult<PairingReport> {
        map_first_response(self.pair_inner(token))
    }

    /// 打开已配对会话。
    ///
    /// 宿主明确拒绝运行绑定时，旧秘密立即作废；否则下一次调用会拿着已经
    /// 无效的秘密反复试探同一通道，把“需要重新配对”拖成一场重试风暴。
    pub fn open_session(&mut self) -> ProtocolResult<GuestSession> {
        let result = self.open_session_inner();
        if let Err(error) = &result
            && revokes_run_credential(error)
        {
            self.discard_run_credential();
        }
        map_first_response(result)
    }

    /// 建立配对使用的 TCP + TLS 通道；只有显式 Ubuntu guestfwd 才有限恢复。
    ///
    /// 为什么把恢复限制在这里并要求显式 opt-in：失败发生在 `TlsChannel::connect`
    /// 内时，一次性配对码还没有参与 Hello/PairingProof，宿主也尚未消费任何配对
    /// 阶段状态；重建 TCP/TLS 只是跨过 chardev 重连空窗。返回已建立通道后，配对
    /// 交换的所有错误直接上浮，绝不重试、不重放码，也不执行任何会话操作。未开启
    /// opt-in 的普通直连始终只尝试一次，保持原有错误分类。
    fn connect_pairing_channel(&self) -> ProtocolResult<TlsChannel> {
        let max_attempts = if self.pre_handshake_recovery {
            PRE_HANDSHAKE_MAX_ATTEMPTS
        } else {
            1
        };
        let mut attempt = 1u32;
        loop {
            let result = (|| -> ProtocolResult<TlsChannel> {
                let tcp =
                    TcpStream::connect_timeout(&self.peer_addr, self.policy.handshake_timeout)?;
                let _ = tcp.set_nodelay(true);
                let config =
                    tls::client_config(&self.identity, ClientPeerPolicy::AnyValidSelfSigned)?;
                let server_name = ServerName::try_from(TLS_SERVER_NAME).map_err(|_| {
                    ProtocolError::InvalidInput {
                        reason: "tls server name rejected",
                    }
                })?;
                TlsChannel::connect(
                    tcp,
                    config,
                    server_name,
                    self.policy.handshake_timeout,
                    self.policy.frame_timeout,
                )
            })();
            match result {
                Ok(channel) => return Ok(channel),
                Err(error) if attempt < max_attempts && pre_handshake_recoverable(&error) => {
                    attempt += 1;
                    std::thread::sleep(PRE_HANDSHAKE_RECOVERY_DELAY);
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// 配对主体：显式 Ubuntu guestfwd 可先做有界预握手恢复，再在唯一一条通道上
    /// 提交配对证明；默认直连保持单次尝试。
    ///
    /// 进入 Hello/PairingProof 之后任何失败都直接返回，不自动重试配对；已送到
    /// 配对阶段的码即使对端已消费或连接中断也不会被第二次发送。
    fn pair_inner(&mut self, token: &PairingToken) -> ProtocolResult<PairingReport> {
        let mut channel = self.connect_pairing_channel()?;
        let facts = channel.peer_facts()?;
        if let Some(expected) = &self.expected_host
            && &facts.fingerprint != expected
        {
            // 用户给的指纹与证书不一致：不发 Hello、不提交证明。
            channel.shutdown();
            return Err(ProtocolError::HostIdentityMismatch);
        }
        let host = PeerIdentity {
            machine_uuid: facts.machine_uuid,
            fingerprint: facts.fingerprint.clone(),
        };
        let exporter = channel.exporter()?;
        let client_nonce = random_nonce()?;
        let client_nonce_hex = to_hex(&client_nonce);
        channel.send(&GuestFrame::Hello(Hello {
            intent: Intent::Pair,
            versions: self.versions,
            capabilities: self.capabilities.clone(),
            machine_uuid: self.identity.machine_uuid(),
            fingerprint: self.identity.fingerprint().clone(),
            client_nonce: client_nonce_hex.clone(),
            // 配对不提交运行证明：本次运行的秘密可能还没有（首次配对），
            // 旧秘密也不该成为授权的先决条件。
            run_proof: None,
            refresh: None,
        }))?;

        let challenge = self.read_challenge(&mut channel)?;
        if challenge.host != host {
            channel.shutdown();
            return Err(ProtocolError::HostIdentityMismatch);
        }
        if challenge.protocol < self.versions.min || challenge.protocol > self.versions.max {
            channel.shutdown();
            return Err(ProtocolError::VersionUnsupported {
                local: self.versions,
                peer: ProtocolRange {
                    min: challenge.protocol,
                    max: challenge.protocol,
                },
            });
        }
        if let Some(record) = &self.record
            && challenge.host_generation < record.host_generation_floor
        {
            channel.shutdown();
            return Err(ProtocolError::StaleGeneration);
        }
        validate_capabilities(&self.capabilities, &challenge.capabilities)?;

        let transcript = PairingTranscript::new(PairingTranscriptInput {
            protocol: challenge.protocol,
            pairing_id: challenge.pairing_id,
            session_id: challenge.session_id,
            host: &host,
            guest: &self.identity.peer_identity(),
            host_generation: challenge.host_generation,
            host_nonce: &challenge.host_nonce,
            guest_nonce: &client_nonce_hex,
            capabilities: &challenge.capabilities,
        });
        let transcript_bytes = transcript.to_bytes()?;
        let guest_proof = pairing_proof(token, &exporter, GUEST_PROOF_DOMAIN, &transcript_bytes)?;
        channel.send(&GuestFrame::PairingProof(PairingProof {
            guest_proof: to_hex(&guest_proof),
        }))?;

        let grant = self.read_grant(&mut channel)?;
        if grant.pairing_id != challenge.pairing_id
            || grant.host_generation != challenge.host_generation
        {
            channel.shutdown();
            return Err(ProtocolError::ProtocolViolation {
                reason: "pairing grant does not match challenge",
            });
        }
        let expected_host = pairing_proof(token, &exporter, HOST_PROOF_DOMAIN, &transcript_bytes)?;
        let received_host = from_hex(&grant.host_proof)?;
        if !verify_pairing_proof(&expected_host, &received_host) {
            channel.shutdown();
            return Err(ProtocolError::PairingConfirmationFailed);
        }

        // 宿主证明通过后才解封运行凭据：凭证错误、通道不同或转录不一致时
        // 已经返回了固定原因，不会把任何“看起来能用”的秘密写进内存。
        let credential_key = match RunCredentialKey::derive(token, &exporter) {
            Ok(key) => key,
            Err(error) => {
                channel.shutdown();
                return Err(error);
            }
        };
        let credential = match open_run_credential(&credential_key, &transcript_bytes, &grant) {
            Ok(credential) => credential,
            Err(error) => {
                channel.shutdown();
                return Err(error);
            }
        };

        // 回执证明“已解出秘密”；宿主收到它才会登记。宿主登记后回 `pairing_committed`，
        // 只有收到它才保存本地记录：断线时不会出现“一方已配对、另一方没有”的静默偏差。
        let receipt = match credential_key.receipt(&transcript_bytes, &credential) {
            Ok(receipt) => receipt,
            Err(error) => {
                channel.shutdown();
                return Err(error);
            }
        };
        channel.send(&GuestFrame::PairingReceipt(PairingReceipt {
            receipt_proof: to_hex(&receipt),
        }))?;
        let committed = match channel.recv::<HostFrame>() {
            Ok(HostFrame::PairingCommitted(committed)) => committed,
            Ok(HostFrame::SessionDenied(SessionDenied { reason, .. })) => {
                channel.shutdown();
                return Err(ProtocolError::Denied(reason));
            }
            Ok(_) => {
                channel.shutdown();
                return Err(ProtocolError::ProtocolViolation {
                    reason: "unexpected frame before pairing commit",
                });
            }
            Err(error) => {
                channel.shutdown();
                return Err(error);
            }
        };
        if committed.pairing_id != challenge.pairing_id
            || committed.host_generation != challenge.host_generation
        {
            channel.shutdown();
            return Err(ProtocolError::ProtocolViolation {
                reason: "pairing commit does not match challenge",
            });
        }

        let host_floor = self
            .record
            .as_ref()
            .map(|record| record.host_generation_floor)
            .unwrap_or(0)
            .max(challenge.host_generation);
        let record = PairedHostRecord {
            host: host.clone(),
            pairing_id: challenge.pairing_id,
            paired_at_unix_ms: grant.paired_at_unix_ms,
            protocol: challenge.protocol,
            capabilities: challenge.capabilities.clone(),
            host_generation_floor: host_floor,
        };
        save_record(&mut *self.store, &record)?;
        self.record = Some(record);
        // 只在配对记录落盘成功后才把凭据留在内存：否则一个失败的配对
        // 会让进程看起来“已配对且有运行凭据”，而重启后又什么都没有。
        self.run_secret = Some(credential);
        self.credential_generation = Some(challenge.host_generation);

        let _ = channel.send(&GuestFrame::Close(Close {
            reason: CloseReason::ClientClosed,
        }));
        channel.shutdown();
        Ok(PairingReport {
            host,
            pairing_id: challenge.pairing_id,
            protocol: challenge.protocol,
            capabilities: challenge.capabilities,
            host_generation: challenge.host_generation,
        })
    }

    /// 读取配对挑战。
    fn read_challenge(&self, channel: &mut TlsChannel) -> ProtocolResult<PairingChallenge> {
        match channel.recv::<HostFrame>()? {
            HostFrame::PairingChallenge(challenge) => {
                challenge.validate()?;
                Ok(challenge)
            }
            HostFrame::SessionDenied(SessionDenied { reason, .. }) => {
                Err(ProtocolError::Denied(reason))
            }
            other => Err(ProtocolError::ProtocolViolation {
                reason: match other {
                    HostFrame::Pong(_) => "unexpected heartbeat response",
                    HostFrame::Close(_) => "host closed before pairing challenge",
                    _ => "unexpected frame during pairing",
                },
            }),
        }
    }

    /// 读取配对确认。
    fn read_grant(&self, channel: &mut TlsChannel) -> ProtocolResult<PairingGrant> {
        match channel.recv::<HostFrame>()? {
            HostFrame::PairingGrant(grant) => Ok(grant),
            HostFrame::SessionDenied(SessionDenied { reason, .. }) => {
                Err(ProtocolError::Denied(reason))
            }
            other => Err(ProtocolError::ProtocolViolation {
                reason: match other {
                    HostFrame::Close(_) => "host closed before pairing grant",
                    _ => "unexpected frame during pairing confirmation",
                },
            }),
        }
    }

    /// 会话建立主体。
    fn open_session_inner(&mut self) -> ProtocolResult<GuestSession> {
        let record = self.record.clone().ok_or(ProtocolError::NotPaired)?;
        // 先看本地凭据，再碰网络：没有凭据时直接给出“需要一次性配对”的
        // 明确原因，不把失败伪装成宿主拒绝或网络问题。
        let run_secret = self
            .run_secret
            .clone()
            .ok_or(ProtocolError::RunCredentialMissing)?;
        let (mut channel, tracker) = self.connect_channel(&record)?;
        let exporter = channel.exporter()?;
        let client_nonce_hex = to_hex(&random_nonce()?);
        let run_transcript = RunProofTranscript {
            intent: Intent::Connect,
            machine_uuid: self.identity.machine_uuid(),
            client_nonce: client_nonce_hex.clone(),
        };
        let run_binding = run_proof(&run_secret, &exporter, &run_transcript.to_bytes()?)?;
        channel.send(&GuestFrame::Hello(Hello {
            intent: Intent::Connect,
            versions: self.versions,
            capabilities: self.capabilities.clone(),
            machine_uuid: self.identity.machine_uuid(),
            fingerprint: self.identity.fingerprint().clone(),
            client_nonce: client_nonce_hex,
            run_proof: Some(to_hex(&run_binding)),
            refresh: None,
        }))?;
        channel.send(&GuestFrame::SessionOpen(SessionOpen {
            pairing_id: record.pairing_id,
            machine_uuid: self.identity.machine_uuid(),
            fingerprint: self.identity.fingerprint().clone(),
        }))?;

        let accept = read_accept(&mut channel, &mut self.pending_confirmation)?;
        self.finish_session(channel, tracker, record, accept, None)
    }

    /// 用持久身份发起一次续接请求（协议 3.3）。
    ///
    /// 只在旧运行秘密被宿主拒绝（宿主受控重启/换代）后调用。证明绑定本连接的
    /// TLS exporter 与一次性尝试随机数；**它本身不授权**：宿主会在这条连接上
    /// 下发单次会话确认码，等本机用户在互通页显式批准后才在同一条连接上交付
    /// 新凭据。连接在等待期间保持打开，因此批准只绑定这一条活跃会话。
    pub fn refresh_session(&mut self) -> ProtocolResult<GuestSession> {
        if let Some(pending) = &self.pending_refresh {
            return Err(ProtocolError::RefreshApprovalPending {
                request_id: pending.request_id,
                expires_in_ms: pending.remaining_ms(Instant::now()),
            });
        }
        if self.refresh_attempt.is_none() {
            self.refresh_attempt = Some(to_hex(&random_nonce()?));
        }
        self.run_refresh_attempt(None)
    }

    /// 带着宿主返回的请求标识重试续接。
    ///
    /// 有活跃待批连接时在同一条连接上限定等待一个短切片（有界）并读取用户
    /// 决定；连接丢失时关闭旧会话并重新发起新请求（新确认码）。批准由本机
    /// 用户在宿主完成；工具不代批、不从控制面绕过。
    pub fn retry_refresh(&mut self, request_id: Uuid) -> ProtocolResult<GuestSession> {
        self.run_refresh_attempt(Some(request_id))
    }

    /// 是否有进行中的续接尝试（用于在等待批准期间保留同一随机数）。
    pub fn has_refresh_attempt(&self) -> bool {
        self.refresh_attempt.is_some()
    }

    /// 取走宿主下发的临时单次会话确认码。
    ///
    /// 调用方只能在当前进程内经**交互终端或系统界面**展示给用户，不得写入
    /// 文件、事件、日志或自动化证据；取走后客户端不再保留。
    pub fn take_pending_confirmation(&mut self) -> Option<Zeroizing<String>> {
        self.pending_confirmation.take()
    }

    /// 关闭并丢弃尚未完成的待批连接。
    ///
    /// 释放连接会让宿主守卫释放该连接名下的请求；未消费的批准不能留给
    /// 后续连接冒领。
    fn drop_pending_refresh(&mut self) {
        if let Some(mut pending) = self.pending_refresh.take() {
            pending.channel.shutdown();
        }
    }

    /// 执行一次续接连接或轮询，并按错误类别清理尝试状态。
    fn run_refresh_attempt(&mut self, request_id: Option<Uuid>) -> ProtocolResult<GuestSession> {
        let record = self.record.clone().ok_or(ProtocolError::NotPaired)?;
        let attempt_nonce = self
            .refresh_attempt
            .clone()
            .ok_or(ProtocolError::InvalidInput {
                reason: "no device refresh attempt in progress",
            })?;
        let result = if let Some(id) = request_id
            && self
                .pending_refresh
                .as_ref()
                .is_some_and(|pending| pending.request_id == id)
        {
            match self.poll_pending_refresh() {
                PendingPoll::Session(session) => Ok(*session),
                PendingPoll::Pending {
                    request_id,
                    expires_in_ms,
                } => Err(ProtocolError::RefreshApprovalPending {
                    request_id,
                    expires_in_ms,
                }),
                PendingPoll::Lost => {
                    // 连接被关闭/过期/重新请求：释放旧会话并立即发起新请求，
                    // 让调用方看到新请求的新确认码，而不是无限重试旧连接。
                    self.drop_pending_refresh();
                    map_first_response(self.refresh_attempt_inner(
                        &record,
                        &attempt_nonce,
                        Some(id),
                    ))
                }
                PendingPoll::Terminal(error) => {
                    self.drop_pending_refresh();
                    Err(error)
                }
            }
        } else {
            self.drop_pending_refresh();
            map_first_response(self.refresh_attempt_inner(&record, &attempt_nonce, request_id))
        };
        match &result {
            // 终局：成功或明确拒绝后不再用同一尝试重试；网络/超时保留尝试。
            Ok(_) => {
                self.refresh_attempt = None;
                self.pending_confirmation = None;
            }
            Err(error) if refresh_attempt_is_terminal(error) => {
                self.refresh_attempt = None;
                self.pending_confirmation = None;
                self.drop_pending_refresh();
            }
            // 竞争者占用：保留尝试随机数，但旧确认码与旧连接不再有效；
            // 下一次重试会重新发起请求（需要新的用户批准与确认码）。
            Err(ProtocolError::Denied(DenialReason::RefreshConflict)) => {
                self.pending_confirmation = None;
                self.drop_pending_refresh();
            }
            Err(_) => {}
        }
        result
    }

    /// 续接主体：签名一次尝试并建立连接；收到 `RefreshPending` 时在同一
    /// 连接上回执确认码，然后保留连接等待用户决定。
    fn refresh_attempt_inner(
        &mut self,
        record: &PairedHostRecord,
        attempt_nonce: &str,
        request_id: Option<Uuid>,
    ) -> ProtocolResult<GuestSession> {
        let record = record.clone();
        let (mut channel, tracker) = self.connect_channel(&record)?;
        let exporter = match channel.exporter() {
            Ok(exporter) => exporter,
            Err(error) => {
                channel.shutdown();
                return Err(error);
            }
        };
        let client_nonce_hex = match random_nonce() {
            Ok(nonce) => to_hex(&nonce),
            Err(error) => {
                channel.shutdown();
                return Err(error);
            }
        };
        let transcript = RefreshProofTranscript {
            intent: Intent::Connect,
            machine_uuid: self.identity.machine_uuid(),
            client_nonce: client_nonce_hex.clone(),
            exporter: to_hex(&exporter),
            attempt_nonce: attempt_nonce.to_owned(),
            request_id,
        };
        let signature = match self.identity.sign_refresh_proof(&transcript.to_bytes()?) {
            Ok(signature) => signature,
            Err(error) => {
                channel.shutdown();
                return Err(error);
            }
        };
        let send = (|| -> ProtocolResult<()> {
            channel.send(&GuestFrame::Hello(Hello {
                intent: Intent::Connect,
                versions: self.versions,
                capabilities: self.capabilities.clone(),
                machine_uuid: self.identity.machine_uuid(),
                fingerprint: self.identity.fingerprint().clone(),
                client_nonce: client_nonce_hex.clone(),
                run_proof: None,
                refresh: Some(RefreshProof {
                    attempt_nonce: attempt_nonce.to_owned(),
                    request_id,
                    signature: to_hex(&signature),
                }),
            }))?;
            channel.send(&GuestFrame::SessionOpen(SessionOpen {
                pairing_id: record.pairing_id,
                machine_uuid: self.identity.machine_uuid(),
                fingerprint: self.identity.fingerprint().clone(),
            }))
        })();
        if let Err(error) = send {
            channel.shutdown();
            return Err(error);
        }

        let response = match channel.recv::<HostFrame>() {
            Ok(response) => response,
            Err(error) => {
                channel.shutdown();
                return Err(error);
            }
        };
        match response {
            HostFrame::SessionAccept(accept) => {
                // 没有请求标识却收到凭据：宿主越过了用户批准，必须拒绝。
                let Some(request_id) = request_id else {
                    channel.shutdown();
                    return Err(ProtocolError::ProtocolViolation {
                        reason: "host issued a refresh credential without an approved request",
                    });
                };
                self.finish_refresh_accept(
                    channel,
                    tracker,
                    record,
                    accept,
                    exporter,
                    &client_nonce_hex,
                    attempt_nonce,
                    request_id,
                )
            }
            HostFrame::RefreshPending(pending) => {
                let code = Zeroizing::new(pending.confirmation_code.clone());
                let confirm = RefreshConfirm {
                    request_id: pending.request_id,
                    confirmation_code: pending.confirmation_code,
                };
                if confirm.validate().is_err() {
                    channel.shutdown();
                    return Err(ProtocolError::ProtocolViolation {
                        reason: "host sent a malformed refresh confirmation code",
                    });
                }
                if let Err(error) = channel.send(&GuestFrame::RefreshConfirm(confirm)) {
                    channel.shutdown();
                    return Err(error);
                }
                self.pending_confirmation = Some(code.clone());
                self.pending_refresh = Some(PendingRefresh {
                    channel,
                    tracker,
                    record,
                    request_id: pending.request_id,
                    expires_in_ms: pending.expires_in_ms,
                    received_at: Instant::now(),
                    exporter,
                    client_nonce_hex,
                    attempt_nonce: attempt_nonce.to_owned(),
                    confirmation_code: code,
                });
                Err(ProtocolError::RefreshApprovalPending {
                    request_id: pending.request_id,
                    expires_in_ms: pending.expires_in_ms,
                })
            }
            HostFrame::SessionDenied(SessionDenied { reason, .. }) => {
                let _ = channel.send(&GuestFrame::Close(Close {
                    reason: CloseReason::ClientClosed,
                }));
                channel.shutdown();
                Err(ProtocolError::Denied(reason))
            }
            HostFrame::Close(close) => {
                channel.shutdown();
                Err(ProtocolError::Closed(close.reason))
            }
            _ => {
                channel.shutdown();
                Err(ProtocolError::ProtocolViolation {
                    reason: "unexpected host frame during refresh request",
                })
            }
        }
    }

    /// 在已建立的待批连接上等待一个短切片，读取批准/拒绝/新请求状态。
    ///
    /// 每次最多等待 `REFRESH_POLL_SLICE`，并有本地硬上界；因此轮询与清理
    /// 都有可测上界，不会让一个失联连接无限占用客户端资源。
    fn poll_pending_refresh(&mut self) -> PendingPoll {
        let poll_result = {
            let Some(pending) = self.pending_refresh.as_mut() else {
                return PendingPoll::Lost;
            };
            if pending.received_at.elapsed() >= REFRESH_PENDING_LOCAL_MAX {
                return PendingPoll::Lost;
            }
            if pending.channel.set_io_timeout(REFRESH_POLL_SLICE).is_err() {
                return PendingPoll::Lost;
            }
            // 每次轮询先在同一条连接上重发同一确认回执：宿主收到后才会把
            // 已生效的批准转成接受帧，因此接受帧总是在来宾正读取时到达，
            // 不会因代理睡眠时长超过心跳窗口而被宿主提前关闭。
            let poll = RefreshConfirm {
                request_id: pending.request_id,
                confirmation_code: pending.confirmation_code.as_str().to_owned(),
            };
            if pending
                .channel
                .send(&GuestFrame::RefreshConfirm(poll))
                .is_err()
            {
                return PendingPoll::Lost;
            }
            pending
                .channel
                .recv_until::<HostFrame>(Instant::now() + REFRESH_POLL_SLICE)
        };
        match poll_result {
            Ok(HostFrame::SessionAccept(accept)) => {
                let Some(pending) = self.pending_refresh.take() else {
                    return PendingPoll::Lost;
                };
                let PendingRefresh {
                    channel,
                    tracker,
                    record,
                    request_id,
                    exporter,
                    client_nonce_hex,
                    attempt_nonce,
                    ..
                } = pending;
                match self.finish_refresh_accept(
                    channel,
                    tracker,
                    record,
                    accept,
                    exporter,
                    &client_nonce_hex,
                    &attempt_nonce,
                    request_id,
                ) {
                    Ok(session) => PendingPoll::Session(Box::new(session)),
                    Err(error) => PendingPoll::Terminal(error),
                }
            }
            Ok(HostFrame::SessionDenied(SessionDenied { reason, .. })) => {
                self.drop_pending_refresh();
                PendingPoll::Terminal(ProtocolError::Denied(reason))
            }
            Ok(HostFrame::Close(close)) => {
                self.drop_pending_refresh();
                match close.reason {
                    CloseReason::ServerShutdown | CloseReason::Revoked => {
                        PendingPoll::Terminal(ProtocolError::Closed(close.reason))
                    }
                    _ => PendingPoll::Lost,
                }
            }
            Ok(_) => {
                self.drop_pending_refresh();
                PendingPoll::Terminal(ProtocolError::ProtocolViolation {
                    reason: "unexpected host frame while waiting for approval",
                })
            }
            Err(ProtocolError::Timeout { .. }) => {
                let Some(pending) = self.pending_refresh.as_ref() else {
                    return PendingPoll::Lost;
                };
                PendingPoll::Pending {
                    request_id: pending.request_id,
                    expires_in_ms: pending.remaining_ms(Instant::now()),
                }
            }
            Err(ProtocolError::Closed(reason)) => {
                self.drop_pending_refresh();
                match reason {
                    CloseReason::ServerShutdown | CloseReason::Revoked => {
                        PendingPoll::Terminal(ProtocolError::Closed(reason))
                    }
                    _ => PendingPoll::Lost,
                }
            }
            Err(ProtocolError::PeerClosed)
            | Err(ProtocolError::Tls { .. })
            | Err(ProtocolError::Io { .. }) => PendingPoll::Lost,
            Err(error) => {
                self.drop_pending_refresh();
                PendingPoll::Terminal(error)
            }
        }
    }

    /// 解开来宾凭据并在接受帧校验后建立刷新会话；失败时关闭同一条连接。
    ///
    /// 凭据密封转录绑定会话标识、双方身份、宿主代次、客户端随机数、尝试
    /// 随机数与请求标识；这些事实全部来自这条活跃连接的已认证交换。
    #[allow(clippy::too_many_arguments)]
    fn finish_refresh_accept(
        &mut self,
        mut channel: TlsChannel,
        tracker: PhaseTracker,
        record: PairedHostRecord,
        accept: SessionAccept,
        exporter: [u8; 32],
        client_nonce_hex: &str,
        attempt_nonce: &str,
        request_id: Uuid,
    ) -> ProtocolResult<GuestSession> {
        let Some(credential) = accept.run_credential.clone() else {
            channel.shutdown();
            return Err(ProtocolError::ProtocolViolation {
                reason: "host did not return an approved refresh credential",
            });
        };
        let secret = match (|| -> ProtocolResult<RunSecret> {
            let key = RefreshCredentialKey::derive(&exporter)?;
            let grant = RefreshGrantTranscript::new(
                accept.session_id,
                accept.peer.clone(),
                self.identity.peer_identity(),
                accept.host_generation,
                client_nonce_hex,
                attempt_nonce,
                request_id,
                &accept.capabilities,
            );
            let sealed = SealedRunCredential::from_hex(&credential.nonce, &credential.ciphertext)?;
            key.open(&grant.to_bytes()?, &sealed)
        })() {
            Ok(secret) => secret,
            Err(error) => {
                channel.shutdown();
                return Err(error);
            }
        };
        self.finish_session(channel, tracker, record, accept, Some(secret))
    }

    /// 建立到已配对宿主的 TCP + TLS 通道，并核对固定宿主身份。
    ///
    /// 连接与握手错误沿原有分类折叠：只有“服务端证书未通过本机固定指纹”
    /// 才是宿主身份变化，其他中断不能伪装成身份变更。两条会话路径（运行
    /// 证明与设备刷新）共用这一段，避免刷新路径出现一套更宽松的对端校验。
    fn connect_channel(
        &self,
        record: &PairedHostRecord,
    ) -> ProtocolResult<(TlsChannel, PhaseTracker)> {
        let tcp = TcpStream::connect_timeout(&self.peer_addr, self.policy.handshake_timeout)?;
        let _ = tcp.set_nodelay(true);
        let config = tls::client_config(
            &self.identity,
            ClientPeerPolicy::Pinned(record.host.clone()),
        )?;
        let server_name =
            ServerName::try_from(TLS_SERVER_NAME).map_err(|_| ProtocolError::InvalidInput {
                reason: "tls server name rejected",
            })?;
        let mut tracker = PhaseTracker::new();
        let mut channel = TlsChannel::connect(
            tcp,
            config,
            server_name,
            self.policy.handshake_timeout,
            self.policy.frame_timeout,
        )
        .map_err(|error| match error {
            ProtocolError::Tls { detail, .. } if server_certificate_rejected(&detail) => {
                ProtocolError::HostIdentityMismatch
            }
            other => other,
        })?;
        tracker.transition(Phase::TcpConnected)?;
        let facts = channel.peer_facts()?;
        if facts.fingerprint != record.host.fingerprint
            || facts.machine_uuid != record.host.machine_uuid
        {
            channel.shutdown();
            return Err(ProtocolError::HostIdentityMismatch);
        }
        tracker.transition(Phase::SecureChannel)?;
        Ok((channel, tracker))
    }

    /// 校验接受帧并建立会话；`refreshed` 为 Some 时是设备刷新路径。
    ///
    /// 两条路径共用全部接受帧检查（对端身份、版本、代次下界、能力）；差别
    /// 只在凭据来源：刷新路径把本连接密封交付的新秘密写入内存与平台安全
    /// 存储，写入失败就关掉连接，不留下“本次能用、下次又没有”的假状态。
    fn finish_session(
        &mut self,
        mut channel: TlsChannel,
        mut tracker: PhaseTracker,
        mut record: PairedHostRecord,
        accept: SessionAccept,
        refreshed: Option<RunSecret>,
    ) -> ProtocolResult<GuestSession> {
        accept.validate()?;
        if accept.peer != record.host {
            channel.shutdown();
            return Err(ProtocolError::HostIdentityMismatch);
        }
        if accept.protocol < self.versions.min || accept.protocol > self.versions.max {
            channel.shutdown();
            return Err(ProtocolError::VersionUnsupported {
                local: self.versions,
                peer: ProtocolRange {
                    min: accept.protocol,
                    max: accept.protocol,
                },
            });
        }
        if accept.host_generation < record.host_generation_floor {
            channel.shutdown();
            return Err(ProtocolError::StaleGeneration);
        }
        // 配对交付/刷新得到的凭据只对同一代次有效：宿主换代后即使碰巧
        // 复用秘密，也不能把旧凭据当成新运行的授权。刷新路径刚拿到的新
        // 秘密正是当前代次的，不需要再比旧代次。
        if refreshed.is_none()
            && let Some(expected) = self.credential_generation
            && accept.host_generation != expected
        {
            channel.shutdown();
            return Err(ProtocolError::StaleGeneration);
        }
        validate_capabilities(&self.capabilities, &accept.capabilities)?;

        let host_floor = record.host_generation_floor.max(accept.host_generation);
        if host_floor != record.host_generation_floor {
            record.host_generation_floor = host_floor;
            if let Err(error) = save_record(&mut *self.store, &record) {
                channel.shutdown();
                return Err(error);
            }
            self.record = Some(record.clone());
        }

        if let Some(secret) = refreshed {
            // 先落盘再返回会话：持久化失败时用户仍可以用旧路径配对，但不会
            // 出现“界面显示已续期、重启后又回到旧凭据”的隐形状态。
            self.run_secret = Some(secret);
            self.credential_generation = Some(accept.host_generation);
            if let Err(error) = self.persist_run_credential() {
                channel.shutdown();
                self.clear_run_credential();
                return Err(error);
            }
        }

        let heartbeat = HeartbeatPolicy::from_millis(
            accept.heartbeat_interval_ms,
            accept.heartbeat_timeout_ms,
        )?;
        channel.set_io_timeout(heartbeat.poll_slice())?;
        tracker.transition(Phase::Negotiated)?;
        tracker.transition(Phase::Active)?;
        Ok(GuestSession {
            channel,
            tracker,
            session_id: accept.session_id,
            host_generation: accept.host_generation,
            local_machine_uuid: self.identity.machine_uuid(),
            peer: record.host.clone(),
            protocol: accept.protocol,
            capabilities: accept.capabilities,
            heartbeat,
        })
    }

    /// 带退避的连接重试；认证/代次/撤销错误立即返回。
    pub fn connect_with_retry(&mut self) -> ProtocolResult<GuestSession> {
        let mut attempt = 0u32;
        loop {
            attempt = attempt.saturating_add(1);
            match self.open_session() {
                Ok(session) => return Ok(session),
                Err(error) => {
                    if !error.retryable() || !self.retry.allows(attempt) {
                        return Err(error);
                    }
                    std::thread::sleep(self.retry.delay(attempt));
                }
            }
        }
    }
}

/// 校验宿主确认的能力列表。
fn validate_capabilities(offer: &CapabilityOffer, confirmed: &[String]) -> ProtocolResult<()> {
    if confirmed.len() > 32 {
        return Err(ProtocolError::ProtocolViolation {
            reason: "capability list too long",
        });
    }
    for name in confirmed {
        if Capability::from_name(name).is_none() {
            return Err(ProtocolError::ProtocolViolation {
                reason: "host confirmed an unsupported capability",
            });
        }
    }
    let mut missing = Vec::new();
    for required in &offer.required {
        if !confirmed.iter().any(|name| name == required) {
            missing.push(required.clone());
        }
    }
    if !missing.is_empty() {
        return Err(ProtocolError::CapabilityRequiredUnsupported { missing });
    }
    Ok(())
}

/// 从配对确认中解出本次运行凭据。
///
/// 这里做三道检查而不是直接解密：代次一致性（不能拿另一代的密文）、
/// 字段长度（畸形输入不能进入 AEAD）、以及解密本身（凭证/通道/转录绑定）。
/// 任何一项失败都返回稳定错误，调用方据此要求用户重新生成配对码。
fn open_run_credential(
    key: &RunCredentialKey,
    transcript: &[u8],
    grant: &PairingGrant,
) -> ProtocolResult<RunSecret> {
    if grant.run_credential.host_generation != grant.host_generation {
        return Err(ProtocolError::ProtocolViolation {
            reason: "run credential generation does not match grant",
        });
    }
    grant.run_credential.validate()?;
    let sealed = SealedRunCredential::from_hex(
        &grant.run_credential.nonce,
        &grant.run_credential.ciphertext,
    )?;
    key.open(transcript, &sealed)
}

/// 哪些错误必须立即作废内存中的运行凭据。
///
/// 只有“宿主明确表示这次运行不认这份秘密”与“宿主已换代”两类：其余错误
/// （撤销、身份不符、超时）不改变秘密本身的有效性，保留它可以让用户在修复
/// 原因后于同一次运行内重连，而不必重新输入配对码。
fn revokes_run_credential(error: &ProtocolError) -> bool {
    matches!(
        error,
        ProtocolError::Denied(DenialReason::RunBindingMismatch)
            | ProtocolError::RunBindingMismatch
            | ProtocolError::Denied(DenialReason::StaleGeneration)
            | ProtocolError::StaleGeneration
    )
}

/// 持久化配对记录。
fn save_record(store: &mut dyn SecureStore, record: &PairedHostRecord) -> ProtocolResult<()> {
    let bytes = serde_json::to_vec(record).map_err(|_| ProtocolError::Store {
        reason: "pairing record serialization failed",
    })?;
    store
        .put(GUEST_REGISTRY_SLOT, &bytes)
        .map_err(|error| ProtocolError::Store {
            reason: error.code(),
        })
}

/// 把「首个响应前被关闭」折叠成可操作的拒绝原因。
/// 判断握手失败是否来自“服务端证书未通过本机验证”。
///
/// rustls 把证书校验失败统一显示为 `invalid peer certificate: ...`；
/// 其他握手错误（对端收到我们的证书后发 alert、TCP 中断）不带该前缀。
/// 这里只用来选错误分类，不参与信任判断——真正的信任仍由固定指纹完成。
fn server_certificate_rejected(detail: &str) -> bool {
    detail.contains("invalid peer certificate")
}

/// 读取接受或拒绝帧。
///
/// 拒绝原因原样上浮（调用方需要区分撤销/冲突/拒绝与瞬时错误）；其他帧按
/// 协议违规折叠。`RefreshPending` 的确认码只能存进调用方的临时槽位，
/// **不进入错误**，避免它被日志或自动化证据带走。
fn read_accept(
    channel: &mut TlsChannel,
    pending_confirmation: &mut Option<Zeroizing<String>>,
) -> ProtocolResult<SessionAccept> {
    match channel.recv::<HostFrame>()? {
        HostFrame::SessionAccept(accept) => Ok(accept),
        HostFrame::SessionDenied(SessionDenied { reason, .. }) => {
            channel.shutdown();
            Err(ProtocolError::Denied(reason))
        }
        HostFrame::RefreshPending(pending) => {
            *pending_confirmation = Some(Zeroizing::new(pending.confirmation_code));
            channel.shutdown();
            Err(ProtocolError::RefreshApprovalPending {
                request_id: pending.request_id,
                expires_in_ms: pending.expires_in_ms,
            })
        }
        other => {
            channel.shutdown();
            Err(ProtocolError::ProtocolViolation {
                reason: match other {
                    HostFrame::Close(_) => "host closed before session accept",
                    _ => "unexpected frame during session open",
                },
            })
        }
    }
}

/// 续接尝试的终局错误：清掉一次性随机数，避免拿已作废的请求继续重试。
///
/// 网络错误、超时与 `busy` 不在此列：它们不改变批准，保留同一尝试随机数
/// 才能在短暂断线后继续使用同一条用户批准。
fn refresh_attempt_is_terminal(error: &ProtocolError) -> bool {
    matches!(
        error,
        ProtocolError::Denied(DenialReason::RefreshRejected)
            | ProtocolError::Denied(DenialReason::RefreshProofInvalid)
            | ProtocolError::Denied(DenialReason::IdentityRevoked)
            | ProtocolError::Denied(DenialReason::IdentityUnknown)
            | ProtocolError::Denied(DenialReason::MachineIdentityMismatch)
            | ProtocolError::Denied(DenialReason::StaleGeneration)
            | ProtocolError::HostIdentityMismatch
            | ProtocolError::MachineIdentityMismatch { .. }
            | ProtocolError::IdentityUnknown
            | ProtocolError::IdentityRevoked
            | ProtocolError::StaleGeneration
            | ProtocolError::NotPaired
            | ProtocolError::GuestIdentityResetRequired { .. }
            | ProtocolError::HostIdentityResetRequired { .. }
    )
}

/// 把“首帧阶段的关闭/拒绝”折叠为稳定原因，便于工具区分可重试与需重新配对。
fn map_first_response<T>(result: ProtocolResult<T>) -> ProtocolResult<T> {
    result.map_err(|error| match error {
        ProtocolError::PeerClosed | ProtocolError::Tls { .. } => ProtocolError::PeerRejectedChannel,
        ProtocolError::Io {
            kind:
                std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::UnexpectedEof,
        } => ProtocolError::PeerRejectedChannel,
        ProtocolError::Io { kind }
            if !matches!(
                kind,
                std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::Interrupted
                    // 连接层“暂时不可达”保留原始种类：上层据此重连；
                    // 折叠成对端拒绝会让用户去做一次多余的重新配对。
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::NetworkUnreachable
                    | std::io::ErrorKind::NetworkDown
            ) =>
        {
            ProtocolError::PeerRejectedChannel
        }
        other => other,
    })
}

/// 已建立的来宾会话。
pub struct GuestSession {
    channel: TlsChannel,
    tracker: PhaseTracker,
    session_id: Uuid,
    host_generation: u64,
    local_machine_uuid: Uuid,
    peer: PeerIdentity,
    protocol: ProtocolVersion,
    capabilities: Vec<String>,
    heartbeat: HeartbeatPolicy,
}

impl std::fmt::Debug for GuestSession {
    /// 只输出协议与阶段。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuestSession")
            .field("protocol", &self.protocol)
            .field("phase", &self.tracker.phase())
            .finish_non_exhaustive()
    }
}

impl GuestSession {
    /// 对端宿主身份。
    pub fn peer(&self) -> &PeerIdentity {
        &self.peer
    }

    /// 协商版本。
    pub fn protocol(&self) -> ProtocolVersion {
        self.protocol
    }

    /// 协商能力。
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    /// 心跳策略。
    pub fn heartbeat(&self) -> HeartbeatPolicy {
        self.heartbeat
    }

    /// 当前阶段。
    pub fn phase(&self) -> Phase {
        self.tracker.phase()
    }

    /// P12 会话标识；数据面必须用它绑定自己的会话，旧连接不能复用。
    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    /// 宿主本次运行代次（P12 权威值）。
    pub fn host_generation(&self) -> u64 {
        self.host_generation
    }

    /// 本端持久机器 UUID。
    pub fn local_machine_uuid(&self) -> Uuid {
        self.local_machine_uuid
    }

    /// 检查会话是否仍可收发；接收/发送失败后已标记失败的会话只能重连。
    ///
    /// 为什么必须显式失败：P12 应用数据帧没有请求关联号；一旦某个请求在超时
    /// 后仍有旧响应在途或残留半帧，继续发送新请求会把旧响应当成新响应。任何
    /// 使传输状态不确定的错误都必须把整个会话置为不可用，而不是允许复用。
    fn ensure_active(&self) -> ProtocolResult<()> {
        if self.tracker.phase() == Phase::Active {
            Ok(())
        } else {
            Err(ProtocolError::ProtocolViolation {
                reason: "session is not active; reconnect required",
            })
        }
    }

    /// 在接收到期或真实发送失败后终止会话并关闭底层连接。
    ///
    /// 接收到期时丢弃未解析的旧响应/半帧缓冲；发送失败时通道已在传输层
    /// poison，`shutdown` 只硬中止套接字、不 flush 旧请求密文。此后所有
    /// `send_data`/`request_data`/`ping`/`recv_data` 都被 `ensure_active` 拒绝，
    /// 不会误取旧响应、复用旧请求或自动重放。
    fn fail_transport(&mut self) {
        if !matches!(self.tracker.phase(), Phase::Closed | Phase::Failed) {
            let _ = self.tracker.transition(Phase::Failed);
        }
        self.channel.shutdown();
    }

    /// 通过活跃会话发送一帧，并统一处理真实发送故障。
    ///
    /// 本地序列化/帧大小预检错误发生在传输层写流之前，通道不会 poison，
    /// 会话保持 Active 并原样返回错误；只要本次错误来自真实写流失败（或通道
    /// 已被 poison），就立刻将会话置为 Failed，禁止后续复用与重放。
    fn send_active_frame<T: Serialize>(
        &mut self,
        frame: &T,
        deadline: Instant,
    ) -> ProtocolResult<()> {
        self.ensure_active()?;
        let outcome = self.channel.send_until(frame, deadline);
        if outcome.is_err() && self.channel.is_transport_failed() {
            self.fail_transport();
        }
        outcome
    }

    /// 发送一个应用数据帧。
    ///
    /// 整帧写期限使用协商的 `heartbeat.timeout`，不能用活跃会话的心跳轮询
    /// 切片截断；仅做大小上限与通道转交，语义由数据面解释。应用数据与心跳
    /// 共用同一认证连接，但必须处于 Active 阶段；真实发送失败后会话置为
    /// Failed，不得再发送请求。
    pub fn send_data(&mut self, payload: &serde_json::Value) -> ProtocolResult<()> {
        let deadline = Instant::now() + self.heartbeat.timeout;
        self.send_data_until(payload, deadline)
    }

    /// 在显式端到端 deadline 内发送应用数据帧，供请求把发送与响应纳入同一
    /// 总期限；本地校验仍先于任何写流操作，不改变单纯预检错误语义。
    fn send_data_until(
        &mut self,
        payload: &serde_json::Value,
        deadline: Instant,
    ) -> ProtocolResult<()> {
        self.ensure_active()?;
        validate_application_payload(payload)?;
        self.send_active_frame(
            &GuestFrame::Data(DataFrame {
                payload: payload.clone(),
            }),
            deadline,
        )
    }

    /// 在已认证会话的端到端 deadline 内接收一个完整 HostFrame。
    ///
    /// 使用带缓冲读取的 `recv_until`：每次读后重新检查剩余期限，慢速连续字节
    /// 不能绕过总期限；半帧字节在有效等待期内保留。待重到期后立即将会话置为
    /// Failed 并关闭通道，因为无请求关联号的旧响应/半帧不能在后续请求中复用。
    /// 纯空闲到期返回 `HeartbeatTimeout`，已收到半帧（或未解析字节）到期返回
    /// `Timeout{stage:"frame"}`；Close、断连、TLS/帧错误立即原样返回。
    fn recv_host_frame_until(&mut self, deadline: Instant) -> ProtocolResult<HostFrame> {
        self.ensure_active()?;
        self.channel.set_io_timeout(self.heartbeat.poll_slice())?;
        match self.channel.recv_until::<HostFrame>(deadline) {
            Ok(frame) => Ok(frame),
            Err(ProtocolError::Timeout { stage: "frame" }) => {
                let partial = self.channel.has_partial_frame();
                self.fail_transport();
                if partial {
                    Err(ProtocolError::Timeout { stage: "frame" })
                } else {
                    Err(ProtocolError::HeartbeatTimeout)
                }
            }
            Err(error) => Err(error),
        }
    }

    /// 在显式端到端 deadline 内等待一个应用数据帧。
    ///
    /// 心跳 Pong 被跳过但不重置总期限；Close 映射为稳定关闭错误并立即返回；
    /// 其它控制帧仍按协议违规拒绝；不重发请求、不忽略半帧。
    fn recv_data_until(&mut self, deadline: Instant) -> ProtocolResult<Option<serde_json::Value>> {
        loop {
            match self.recv_host_frame_until(deadline)? {
                HostFrame::Data(frame) => {
                    validate_application_payload(&frame.payload)?;
                    return Ok(Some(frame.payload));
                }
                HostFrame::Pong(_) => {}
                HostFrame::Close(close) => return Err(map_close(close.reason)),
                other => {
                    return Err(ProtocolError::ProtocolViolation {
                        reason: match other {
                            HostFrame::SessionAccept(_) => "duplicate session accept",
                            HostFrame::SessionDenied(_) => "unexpected session denial",
                            HostFrame::PairingChallenge(_) | HostFrame::PairingGrant(_) => {
                                "unexpected pairing frame"
                            }
                            _ => "unexpected frame while waiting for application data",
                        },
                    });
                }
            }
        }
    }

    /// 接收一个应用数据帧。
    ///
    /// 等待上限是协商的心跳超时（端到端期限），而不是单个 500ms 内的 IO
    /// 轮询切片；期间切片超时继续等待并保留半帧，心跳 Pong 跳过，对端关闭
    /// 转换为稳定错误，其它控制帧属于协议违规。返回 `Some` 表示收到数据，
    /// `None` 仅为将来无数据路径保留。
    pub fn recv_data(&mut self) -> ProtocolResult<Option<serde_json::Value>> {
        let deadline = Instant::now() + self.heartbeat.timeout;
        self.recv_data_until(deadline)
    }

    /// 发送一个请求并等待单个应用响应。
    ///
    /// 发送与响应共用同一个 `heartbeat.timeout` 端到端期限（发送同样不能被
    /// 轮询切片截断）；请求只发送一次，响应跨过 IO 轮询切片继续读，不因
    /// 切片超时重发非幂等请求。真实发送失败立即使会话失败并返回错误；本地
    /// 序列化/预检错误保持原错误码且不终止会话。收到 Close/断连立即返回。
    pub fn request_data(
        &mut self,
        payload: &serde_json::Value,
    ) -> ProtocolResult<serde_json::Value> {
        let deadline = Instant::now() + self.heartbeat.timeout;
        self.send_data_until(payload, deadline)?;
        self.recv_data_until(deadline)?
            .ok_or(ProtocolError::ProtocolViolation {
                reason: "application response missing",
            })
    }

    /// 发送心跳；整帧写期限与接收相同，使用协商的心跳总期限而非轮询切片。
    pub fn ping(&mut self, seq: u64) -> ProtocolResult<()> {
        let deadline = Instant::now() + self.heartbeat.timeout;
        self.send_active_frame(&GuestFrame::Ping(Ping { seq }), deadline)
    }

    /// 等待指定序号的心跳响应。
    ///
    /// 与数据请求共用同一端到端期限与切片重读逻辑：轮询切片超时只唤醒检查，
    /// 纯空闲到期返回 HeartbeatTimeout，半帧到期返回 frame timeout，不会把
    /// 半帧当作新帧或吞掉；Close/断连/协议违规仍立即返回。
    pub fn wait_pong(&mut self, seq: u64) -> ProtocolResult<()> {
        let deadline = Instant::now() + self.heartbeat.timeout;
        match self.recv_host_frame_until(deadline)? {
            HostFrame::Pong(pong) if pong.seq == seq => Ok(()),
            HostFrame::Pong(_) => Err(ProtocolError::ProtocolViolation {
                reason: "unexpected pong sequence",
            }),
            HostFrame::Close(close) => Err(map_close(close.reason)),
            _ => Err(ProtocolError::ProtocolViolation {
                reason: "unexpected frame while waiting for pong",
            }),
        }
    }

    /// 运行固定次数心跳后正常关闭。
    pub fn run_heartbeats(&mut self, count: u32) -> ProtocolResult<()> {
        if count == 0 || count > 10_000 {
            return Err(ProtocolError::InvalidInput {
                reason: "heartbeat count out of range",
            });
        }
        for seq in 1..=u64::from(count) {
            self.ping(seq)?;
            self.wait_pong(seq)?;
            if seq < u64::from(count) {
                std::thread::sleep(self.heartbeat.interval);
            }
        }
        self.close()
    }

    /// 正常关闭会话。
    pub fn close(&mut self) -> ProtocolResult<()> {
        if matches!(self.tracker.phase(), Phase::Closed | Phase::Failed) {
            self.channel.shutdown();
            return Ok(());
        }
        if self.tracker.phase() == Phase::Active {
            self.tracker.transition(Phase::Closing)?;
        }
        let close_deadline = Instant::now() + Duration::from_millis(200);
        if self
            .channel
            .send_until(
                &GuestFrame::Close(Close {
                    reason: CloseReason::ClientClosed,
                }),
                close_deadline,
            )
            .is_err()
            && self.channel.is_transport_failed()
        {
            self.fail_transport();
            return Ok(());
        }
        let _ = self.channel.set_io_timeout(Duration::from_millis(200));
        let _ = self.channel.recv::<HostFrame>();
        self.channel.shutdown();
        self.tracker.transition(Phase::Closed)?;
        Ok(())
    }
}

impl Drop for GuestSession {
    /// 异常丢弃时也关闭套接字。
    fn drop(&mut self) {
        self.channel.shutdown();
    }
}

/// 判断预握手错误是否只是可重建的传输超时/断开。
///
/// 为什么不用 `ProtocolError::retryable()` 直接放行：这里只允许尚未进入配对协议
/// 的 TCP/TLS 握手失败；证书、ALPN、协议与本地配置错误必须原样失败，不能被恢复
/// 循环吞掉或放大。`PeerClosed` 与固定握手断开说明只对应连接层中断，不携带授权。
fn pre_handshake_recoverable(error: &ProtocolError) -> bool {
    match error {
        ProtocolError::Timeout { stage: "handshake" } => true,
        ProtocolError::PeerClosed => true,
        ProtocolError::Tls {
            stage: "handshake",
            detail,
        } => detail == HANDSHAKE_PEER_CLOSED_DETAIL,
        ProtocolError::Io { kind } => matches!(
            kind,
            std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::HostUnreachable
                | std::io::ErrorKind::NetworkUnreachable
                | std::io::ErrorKind::NetworkDown
        ),
        _ => false,
    }
}

/// 把宿主关闭原因映射为来宾错误。
fn map_close(reason: CloseReason) -> ProtocolError {
    match reason {
        CloseReason::Revoked => ProtocolError::Denied(DenialReason::IdentityRevoked),
        CloseReason::HeartbeatTimeout => ProtocolError::HeartbeatTimeout,
        CloseReason::ProtocolError => ProtocolError::ProtocolViolation {
            reason: "host reported protocol error",
        },
        CloseReason::ServerShutdown => ProtocolError::Closed(reason),
        CloseReason::ClientClosed
        | CloseReason::HostClosed
        | CloseReason::Superseded
        | CloseReason::Unknown => ProtocolError::Closed(reason),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::tls::ServerPeerPolicy;
    use crate::wire::Pong;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::thread;

    /// 在非阻塞回环监听上等待连接，超时直接失败，避免回归时测试永久挂起。
    fn accept_with_deadline(listener: &TcpListener, timeout: Duration) -> TcpStream {
        let deadline = Instant::now() + timeout;
        loop {
            match listener.accept() {
                Ok((stream, _peer)) => return stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for loopback connection"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("listener accept failed: {error}"),
            }
        }
    }

    /// 回归：预握手恢复只允许在 TLS 建立前发生；一旦 PairingProof（已使用
    /// 一次性配对码）发出，后续断线直接失败，绝不自动重连或重放码。
    #[test]
    fn pre_handshake_recovery_never_retries_after_pairing_proof_sent() {
        let target = Uuid::new_v4();
        let host_identity = Identity::generate(IdentityRole::Host, Uuid::new_v4()).unwrap();
        let server_config =
            tls::server_config(&host_identity, ServerPeerPolicy::AnyValidSelfSigned).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let (proof_tx, proof_rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let first = accept_with_deadline(&listener, Duration::from_secs(2));
            let mut channel = TlsChannel::accept(
                first,
                server_config,
                Duration::from_secs(2),
                Duration::from_secs(2),
            )
            .unwrap();
            let hello: GuestFrame = channel.recv().unwrap();
            assert!(matches!(
                hello,
                GuestFrame::Hello(Hello {
                    intent: Intent::Pair,
                    ..
                })
            ));
            channel
                .send(&HostFrame::PairingChallenge(PairingChallenge {
                    session_id: Uuid::new_v4(),
                    pairing_id: Uuid::new_v4(),
                    host: host_identity.peer_identity(),
                    host_generation: 1,
                    host_nonce: to_hex(&random_nonce().unwrap()),
                    protocol: crate::version::CURRENT_VERSION,
                    capabilities: CapabilityOffer::implemented().advertised,
                    expires_in_ms: 10_000,
                }))
                .unwrap();
            let proof: GuestFrame = channel.recv().unwrap();
            assert!(matches!(proof, GuestFrame::PairingProof(_)));
            proof_tx.send(()).unwrap();
            // 码已送到配对阶段：断开连接并观察是否出现自动重试的新连接。
            channel.shutdown();
            let deadline = Instant::now() + Duration::from_millis(1_500);
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((_second, _peer)) => return false,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("listener accept failed: {error}"),
                }
            }
            true
        });
        let policy = ChannelPolicy {
            heartbeat: HeartbeatPolicy::from_millis(100, 400).unwrap(),
            handshake_timeout: Duration::from_millis(300),
            frame_timeout: Duration::from_millis(500),
            pairing: crate::pairing::PairingPolicy {
                ttl: Duration::from_secs(5),
                max_attempts: 3,
            },
            max_concurrent_connections: 2,
        };
        let identity = Identity::generate(IdentityRole::Guest, target).unwrap();
        let mut client = GuestClient::new(
            identity,
            Box::new(crate::secure_store::MemorySecureStore::new()),
            addr,
            policy,
        )
        .unwrap();
        client.enable_ubuntu_guestfwd_pre_handshake_recovery();
        let token = PairingToken::generate().unwrap();
        let error = client.pair(&token).unwrap_err();
        proof_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            server.join().unwrap(),
            "client must not retry after PairingProof was sent: {error}"
        );
        assert!(client.paired_host().is_none());
    }

    /// 预握手恢复只接受传输超时/断开；证书、ALPN 与会话阶段错误绝不能
    /// 被当作可重试，避免恢复流程放宽认证或重复进入配对阶段。
    #[test]
    fn pre_handshake_recovery_rejects_non_transport_errors() {
        assert!(pre_handshake_recoverable(&ProtocolError::Timeout {
            stage: "handshake",
        }));
        assert!(pre_handshake_recoverable(&ProtocolError::PeerClosed));
        assert!(pre_handshake_recoverable(&ProtocolError::Tls {
            stage: "handshake",
            detail: HANDSHAKE_PEER_CLOSED_DETAIL.to_owned(),
        }));
        assert!(pre_handshake_recoverable(&ProtocolError::Io {
            kind: std::io::ErrorKind::ConnectionReset,
        }));
        assert!(!pre_handshake_recoverable(&ProtocolError::Timeout {
            stage: "frame",
        }));
        assert!(!pre_handshake_recoverable(&ProtocolError::Tls {
            stage: "alpn",
            detail: "unexpected application protocol".to_owned(),
        }));
        assert!(!pre_handshake_recoverable(&ProtocolError::Tls {
            stage: "handshake",
            detail: "invalid peer certificate".to_owned(),
        }));
        assert!(!pre_handshake_recoverable(&ProtocolError::Denied(
            DenialReason::IdentityRevoked,
        )));
    }

    /// 构造轮询切片明显短于总心跳期限的活动会话策略。
    ///
    /// 用于让测试在窄时限内区分“500ms 内的 IO 轮询切片”与协商的端到端
    /// 心跳期限，同时保持认证/握手/帧上限参数正常。
    fn poll_timeout_policy(interval_ms: u64, timeout_ms: u64) -> ChannelPolicy {
        ChannelPolicy {
            heartbeat: HeartbeatPolicy::from_millis(interval_ms, timeout_ms).unwrap(),
            handshake_timeout: Duration::from_secs(2),
            frame_timeout: Duration::from_secs(2),
            pairing: crate::pairing::PairingPolicy {
                ttl: Duration::from_secs(5),
                max_attempts: 3,
            },
            max_concurrent_connections: 2,
        }
    }

    /// 在真实 TLS 回环上建立一对活动会话通道与 GuestSession。
    ///
    /// 只完成 TLS 与阶段机初始化，不经过业务配对状态机；用于精确控制响应
    /// 延迟、半帧、断连与关闭帧时序，直接验证 GuestSession 的期限语义。
    fn active_tls_session_pair(policy: &ChannelPolicy) -> (GuestSession, TlsChannel) {
        let host_uuid = Uuid::new_v4();
        let guest_uuid = Uuid::new_v4();
        let host_identity = Identity::generate(IdentityRole::Host, host_uuid).unwrap();
        let guest_identity = Identity::generate(IdentityRole::Guest, guest_uuid).unwrap();
        let server_config =
            tls::server_config(&host_identity, ServerPeerPolicy::AnyValidSelfSigned).unwrap();
        let client_config =
            tls::client_config(&guest_identity, ClientPeerPolicy::AnyValidSelfSigned).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let io_timeout = policy.heartbeat.poll_slice();
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            TlsChannel::accept(tcp, server_config, Duration::from_secs(2), io_timeout).unwrap()
        });
        let tcp = TcpStream::connect(addr).unwrap();
        let channel = TlsChannel::connect(
            tcp,
            client_config,
            ServerName::try_from(TLS_SERVER_NAME).unwrap(),
            Duration::from_secs(2),
            io_timeout,
        )
        .unwrap();
        let server_channel = server.join().unwrap();
        let mut tracker = PhaseTracker::new();
        tracker.transition(Phase::TcpConnected).unwrap();
        tracker.transition(Phase::SecureChannel).unwrap();
        tracker.transition(Phase::Negotiated).unwrap();
        tracker.transition(Phase::Active).unwrap();
        let session = GuestSession {
            channel,
            tracker,
            session_id: Uuid::new_v4(),
            host_generation: 1,
            local_machine_uuid: guest_uuid,
            peer: host_identity.peer_identity(),
            protocol: crate::version::CURRENT_VERSION,
            capabilities: CapabilityOffer::implemented().advertised,
            heartbeat: policy.heartbeat,
        };
        (session, server_channel)
    }

    /// 与 `active_tls_session_pair` 相同，但客户端与服务器之间经过一条 TCP
    /// 代理，便于在真实 TLS 之外把单个记录逐字节延迟送达而不改动产品路径。
    fn active_tls_session_pair_via_proxy(
        policy: &ChannelPolicy,
    ) -> (
        GuestSession,
        TlsChannel,
        crate::transport::test_net::DripProxy,
    ) {
        let host_uuid = Uuid::new_v4();
        let guest_uuid = Uuid::new_v4();
        let host_identity = Identity::generate(IdentityRole::Host, host_uuid).unwrap();
        let guest_identity = Identity::generate(IdentityRole::Guest, guest_uuid).unwrap();
        let server_config =
            tls::server_config(&host_identity, ServerPeerPolicy::AnyValidSelfSigned).unwrap();
        let client_config =
            tls::client_config(&guest_identity, ClientPeerPolicy::AnyValidSelfSigned).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let io_timeout = policy.heartbeat.poll_slice();
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            TlsChannel::accept(tcp, server_config, Duration::from_secs(2), io_timeout).unwrap()
        });
        let proxy = crate::transport::test_net::DripProxy::start(addr);
        let tcp = TcpStream::connect(proxy.addr).unwrap();
        let channel = TlsChannel::connect(
            tcp,
            client_config,
            ServerName::try_from(TLS_SERVER_NAME).unwrap(),
            Duration::from_secs(2),
            io_timeout,
        )
        .unwrap();
        let server_channel = server.join().unwrap();
        let mut tracker = PhaseTracker::new();
        tracker.transition(Phase::TcpConnected).unwrap();
        tracker.transition(Phase::SecureChannel).unwrap();
        tracker.transition(Phase::Negotiated).unwrap();
        tracker.transition(Phase::Active).unwrap();
        let session = GuestSession {
            channel,
            tracker,
            session_id: Uuid::new_v4(),
            host_generation: 1,
            local_machine_uuid: guest_uuid,
            peer: host_identity.peer_identity(),
            protocol: crate::version::CURRENT_VERSION,
            capabilities: CapabilityOffer::implemented().advertised,
            heartbeat: policy.heartbeat,
        };
        (session, server_channel, proxy)
    }

    /// 把响应帧编码成原始线上字节，供服务器夹具切分半帧。
    fn encoded_data_frame(payload: serde_json::Value) -> Vec<u8> {
        let mut wire = Vec::new();
        crate::transport::write_frame(&mut wire, &HostFrame::Data(DataFrame { payload })).unwrap();
        wire
    }

    /// 回归：单个 TLS 记录的 TCP 字节被持续慢速送达时，rustls 内部的
    /// `prepare_read`/`complete_io` 不能绕过请求总期限；否则总期限会被
    /// 任意长记录累加延长，调用方永久无法按超时返回。
    #[test]
    fn tls_record_tcp_fragmentation_cannot_extend_request_deadline() {
        let policy = poll_timeout_policy(50, 600);
        let (mut session, mut server_channel, proxy) = active_tls_session_pair_via_proxy(&policy);
        let request = serde_json::json!({"op":"tls_record_drip"});
        let server_request = request.clone();
        let response = serde_json::json!({"pad":"z".repeat(256)});
        let server_response = response.clone();
        let server = thread::spawn(move || {
            server_channel
                .set_io_timeout(Duration::from_secs(2))
                .unwrap();
            let GuestFrame::Data(frame) = server_channel.recv::<GuestFrame>().unwrap() else {
                panic!("expected data request");
            };
            assert_eq!(frame.payload, server_request);
            // 单次写入完整帧字节，尽量形成一个完整 TLS 记录；代理在 TCP 层
            // 逐字节延迟，使 rustls 只能逐字节读完整个记录。
            let wire = encoded_data_frame(server_response);
            server_channel.write_plaintext_for_test(&wire).unwrap();
        });
        proxy.set_drip(false, true);
        let started = Instant::now();
        let error = session.request_data(&request).unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            matches!(
                error,
                ProtocolError::HeartbeatTimeout | ProtocolError::Timeout { stage: "frame" }
            ),
            "expected deadline timeout, got {error:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(450),
            "returned before the configured request deadline: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(1_100),
            "slow TLS-record bytes extended the request deadline: {elapsed:?}"
        );
        server.join().unwrap();
    }

    /// 回归：真实响应延迟超过 IO 轮询切片但未达协商心跳总期限时必须成功，
    /// 且同一个非幂等请求只发送一次，不能因切片超时重发。
    #[test]
    fn request_data_waits_past_poll_slice_without_resending() {
        let policy = poll_timeout_policy(50, 900);
        let poll_slice = policy.heartbeat.poll_slice();
        let delay = Duration::from_millis(400);
        assert!(delay > poll_slice, "fixture delay must exceed poll slice");
        let (mut session, mut server_channel) = active_tls_session_pair(&policy);
        let request = serde_json::json!({"op":"non_idempotent","seq":1});
        let server_request = request.clone();
        let response = serde_json::json!({"ok":true});
        let server_response = response.clone();
        let server = thread::spawn(move || {
            server_channel
                .set_io_timeout(Duration::from_secs(2))
                .unwrap();
            let GuestFrame::Data(frame) = server_channel.recv::<GuestFrame>().unwrap() else {
                panic!("expected data request");
            };
            assert_eq!(frame.payload, server_request);
            thread::sleep(delay);
            server_channel
                .send(&HostFrame::Data(DataFrame {
                    payload: server_response,
                }))
                .unwrap();
            server_channel
                .set_io_timeout(Duration::from_millis(150))
                .unwrap();
            match server_channel.recv::<GuestFrame>() {
                Err(ProtocolError::Timeout { stage: "frame" }) => {}
                other => panic!("request was resent or unexpected frame: {other:?}"),
            }
        });
        let started = Instant::now();
        let reply = session.request_data(&request).unwrap();
        let elapsed = started.elapsed();
        assert_eq!(reply, response);
        assert!(
            elapsed >= Duration::from_millis(350),
            "delayed response returned before fixture delay: {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(3));
        server.join().unwrap();
    }

    /// 回归：无响应时等待到协商心跳总期限才过期，不能在单个轮询切片就
    /// 失败；过期后不重发请求。
    #[test]
    fn request_data_idle_timeout_uses_end_to_end_deadline() {
        let policy = poll_timeout_policy(50, 800);
        let poll_slice = policy.heartbeat.poll_slice();
        assert!(policy.heartbeat.timeout > poll_slice * 2);
        let (mut session, mut server_channel) = active_tls_session_pair(&policy);
        let request = serde_json::json!({"op":"no_response"});
        let server_request = request.clone();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let server = thread::spawn(move || {
            server_channel
                .set_io_timeout(Duration::from_secs(2))
                .unwrap();
            let GuestFrame::Data(frame) = server_channel.recv::<GuestFrame>().unwrap() else {
                panic!("expected data request");
            };
            assert_eq!(frame.payload, server_request);
            release_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            server_channel
                .set_io_timeout(Duration::from_millis(150))
                .unwrap();
            match server_channel.recv::<GuestFrame>() {
                Err(_) => {}
                Ok(frame) => panic!("request was resent after idle timeout: {frame:?}"),
            }
        });
        let started = Instant::now();
        let error = session.request_data(&request).unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            matches!(error, ProtocolError::HeartbeatTimeout),
            "expected heartbeat timeout, got {error:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(550),
            "idle timeout fired at poll slice: {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(3));
        let reuse_error = session
            .request_data(&serde_json::json!({"op":"after_timeout"}))
            .unwrap_err();
        assert!(
            matches!(reuse_error, ProtocolError::ProtocolViolation { .. }),
            "expected failed-session rejection, got {reuse_error:?}"
        );
        release_tx.send(()).unwrap();
        server.join().unwrap();
    }

    /// 回归：半帧跨过多个 IO 轮询切片到达时，已读部分必须保留并继续
    /// 补齐为同一帧，不能被当成新长度或丢弃。
    #[test]
    fn recv_data_reassembles_half_frame_across_poll_slices() {
        let policy = poll_timeout_policy(50, 1000);
        let poll_slice = policy.heartbeat.poll_slice();
        let delay = Duration::from_millis(350);
        assert!(delay > poll_slice);
        let (mut session, mut server_channel) = active_tls_session_pair(&policy);
        let request = serde_json::json!({"op":"half_frame"});
        let response = serde_json::json!({"part":[1,2,3]});
        let server_response = response.clone();
        let server = thread::spawn(move || {
            server_channel
                .set_io_timeout(Duration::from_secs(2))
                .unwrap();
            let GuestFrame::Data(_) = server_channel.recv::<GuestFrame>().unwrap() else {
                panic!("expected data request");
            };
            let wire = encoded_data_frame(server_response);
            server_channel.write_plaintext_for_test(&wire[..2]).unwrap();
            thread::sleep(delay);
            server_channel.write_plaintext_for_test(&wire[2..]).unwrap();
            server_channel
                .set_io_timeout(Duration::from_millis(150))
                .unwrap();
            match server_channel.recv::<GuestFrame>() {
                Err(ProtocolError::Timeout { stage: "frame" }) => {}
                other => panic!("request was resent or unexpected frame: {other:?}"),
            }
        });
        let started = Instant::now();
        let reply = session.request_data(&request).unwrap();
        let elapsed = started.elapsed();
        assert_eq!(reply, response);
        assert!(
            elapsed >= Duration::from_millis(300),
            "half-frame response returned too early: {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(3));
        server.join().unwrap();
    }

    /// 回归：已收到半帧但总期限到期返回 frame timeout（与纯空闲的
    /// HeartbeatTimeout 区分），随后会话置为 Failed/关闭；旧响应不能被后续
    /// 请求误取，也不得再向同一会话发送新请求或自动重放。
    #[test]
    fn partial_frame_timeout_fails_session_without_stale_response_reuse() {
        let policy = poll_timeout_policy(50, 700);
        let (mut session, mut server_channel) = active_tls_session_pair(&policy);
        let request = serde_json::json!({"op":"partial_timeout"});
        let response = serde_json::json!({"after_timeout":true});
        let server_response = response.clone();
        let (continue_tx, continue_rx) = mpsc::channel::<()>();
        let server = thread::spawn(move || {
            server_channel
                .set_io_timeout(Duration::from_secs(2))
                .unwrap();
            let GuestFrame::Data(_) = server_channel.recv::<GuestFrame>().unwrap() else {
                panic!("expected data request");
            };
            let wire = encoded_data_frame(server_response);
            server_channel.write_plaintext_for_test(&wire[..2]).unwrap();
            continue_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            let _ = server_channel.write_plaintext_for_test(&wire[2..]);
            server_channel
                .set_io_timeout(Duration::from_millis(150))
                .unwrap();
            match server_channel.recv::<GuestFrame>() {
                Err(_) => {}
                Ok(frame) => panic!("new request sent on poisoned session: {frame:?}"),
            }
        });
        let started = Instant::now();
        let error = session.request_data(&request).unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            matches!(error, ProtocolError::Timeout { stage: "frame" }),
            "expected frame timeout for partial frame, got {error:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(500),
            "partial frame timeout fired at poll slice: {elapsed:?}"
        );
        let stale = session.recv_data().unwrap_err();
        assert!(matches!(stale, ProtocolError::ProtocolViolation { .. }));
        let replay = session
            .request_data(&serde_json::json!({"op":"must_not_send"}))
            .unwrap_err();
        assert!(
            matches!(replay, ProtocolError::ProtocolViolation { .. }),
            "expected poisoned session rejection, got {replay:?}"
        );
        continue_tx.send(()).unwrap();
        server.join().unwrap();
    }

    /// 回归：对端在每个轮询切片内持续滴灌半帧字节也不能绕过端到端期限；
    /// 请求必须在总期限附近失败而不是拖到完整帧或对端停止写入。
    #[test]
    fn slow_continuous_bytes_cannot_extend_request_deadline() {
        let policy = poll_timeout_policy(50, 600);
        let (mut session, mut server_channel) = active_tls_session_pair(&policy);
        let request = serde_json::json!({"op":"slow_drip"});
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let server = thread::spawn(move || {
            server_channel
                .set_io_timeout(Duration::from_secs(2))
                .unwrap();
            let GuestFrame::Data(_) = server_channel.recv::<GuestFrame>().unwrap() else {
                panic!("expected data request");
            };
            let wire = encoded_data_frame(serde_json::json!({
                "pad": "x".repeat(256)
            }));
            let mut index = 0usize;
            while !server_stop.load(Ordering::Relaxed) && index < wire.len() {
                thread::sleep(Duration::from_millis(20));
                if server_channel
                    .write_plaintext_for_test(&wire[index..index + 1])
                    .is_err()
                {
                    break;
                }
                index += 1;
            }
            if index < wire.len() && !server_stop.load(Ordering::Relaxed) {
                let _ = server_channel.write_plaintext_for_test(&wire[index..]);
            }
            server_channel
                .set_io_timeout(Duration::from_millis(150))
                .unwrap();
            let _ = server_channel.recv::<GuestFrame>();
        });
        let started = Instant::now();
        let error = session.request_data(&request).unwrap_err();
        let elapsed = started.elapsed();
        stop.store(true, Ordering::Relaxed);
        server.join().unwrap();
        assert!(
            matches!(error, ProtocolError::Timeout { stage: "frame" }),
            "expected frame timeout, got {error:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(450),
            "slow drip timeout fired too early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(1000),
            "slow drip bypassed end-to-end deadline: {elapsed:?}"
        );
    }

    /// 回归：等待响应期间对端断开必须立即传播断连错误，不能误报为轮询
    /// 超时或等到总期限；断连前半帧也不能被解释成新帧。
    #[test]
    fn disconnect_during_wait_propagates_peer_closed() {
        let policy = poll_timeout_policy(50, 1000);
        let poll_slice = policy.heartbeat.poll_slice();
        let (mut session, mut server_channel) = active_tls_session_pair(&policy);
        let request = serde_json::json!({"op":"disconnect"});
        let server = thread::spawn(move || {
            server_channel
                .set_io_timeout(Duration::from_secs(2))
                .unwrap();
            let GuestFrame::Data(_) = server_channel.recv::<GuestFrame>().unwrap() else {
                panic!("expected data request");
            };
            let wire = encoded_data_frame(serde_json::json!({"never":true}));
            server_channel.write_plaintext_for_test(&wire[..2]).unwrap();
            thread::sleep(poll_slice + Duration::from_millis(80));
            drop(server_channel);
        });
        let started = Instant::now();
        let error = session.request_data(&request).unwrap_err();
        let elapsed = started.elapsed();
        server.join().unwrap();
        assert!(
            matches!(error, ProtocolError::PeerClosed),
            "expected peer closed, got {error:?}"
        );
        assert!(
            elapsed >= poll_slice,
            "disconnect should occur after one partial-frame poll slice: {elapsed:?}"
        );
        assert!(elapsed < Duration::from_millis(900));
    }

    /// 回归：等待响应期间宿主发来 Close 必须立即按关闭原因返回，不能
    /// 继续等到响应期限或重发请求。
    #[test]
    fn close_frame_during_wait_returns_close_reason_without_retry() {
        let policy = poll_timeout_policy(50, 1200);
        let (mut session, mut server_channel) = active_tls_session_pair(&policy);
        let request = serde_json::json!({"op":"close"});
        let server_request = request.clone();
        let server = thread::spawn(move || {
            server_channel
                .set_io_timeout(Duration::from_secs(2))
                .unwrap();
            let GuestFrame::Data(frame) = server_channel.recv::<GuestFrame>().unwrap() else {
                panic!("expected data request");
            };
            assert_eq!(frame.payload, server_request);
            server_channel
                .send(&HostFrame::Close(Close {
                    reason: CloseReason::ServerShutdown,
                }))
                .unwrap();
            server_channel
                .set_io_timeout(Duration::from_millis(150))
                .unwrap();
            match server_channel.recv::<GuestFrame>() {
                Err(ProtocolError::Timeout { stage: "frame" }) => {}
                other => panic!("request was resent after close: {other:?}"),
            }
        });
        let started = Instant::now();
        let error = session.request_data(&request).unwrap_err();
        let elapsed = started.elapsed();
        server.join().unwrap();
        assert!(
            matches!(error, ProtocolError::Closed(CloseReason::ServerShutdown)),
            "expected host close reason, got {error:?}"
        );
        assert!(elapsed < Duration::from_millis(800));
    }

    /// 同源回归：wait_pong 也必须跨过轮询切片等待延迟 Pong，不能把
    /// 切片超时当成心跳超时。
    #[test]
    fn wait_pong_waits_past_poll_slice_for_delayed_pong() {
        let policy = poll_timeout_policy(50, 900);
        let poll_slice = policy.heartbeat.poll_slice();
        let delay = Duration::from_millis(350);
        assert!(delay > poll_slice);
        let (mut session, mut server_channel) = active_tls_session_pair(&policy);
        let server = thread::spawn(move || {
            server_channel
                .set_io_timeout(Duration::from_secs(2))
                .unwrap();
            let GuestFrame::Ping(ping) = server_channel.recv::<GuestFrame>().unwrap() else {
                panic!("expected ping");
            };
            thread::sleep(delay);
            server_channel
                .send(&HostFrame::Pong(Pong { seq: ping.seq }))
                .unwrap();
        });
        session.ping(7).unwrap();
        let started = Instant::now();
        session.wait_pong(7).unwrap();
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(300));
        assert!(elapsed < Duration::from_secs(3));
        server.join().unwrap();
    }

    /// 回归：本地应用负载/序列化预检错误必须保持原错误码且不能结束会话。
    /// 只有真实进入写流后的失败才使传输状态不确定；预检失败后同一会话仍可
    /// 正常完成后续请求。
    #[test]
    fn local_precheck_error_does_not_poison_active_session() {
        let policy = poll_timeout_policy(50, 900);
        let (mut session, mut server_channel) = active_tls_session_pair(&policy);
        let oversized = serde_json::json!({
            "op": "oversized",
            "pad": "x".repeat(crate::wire::MAX_APPLICATION_BYTES),
        });
        let send_error = session.send_data(&oversized).unwrap_err();
        assert!(
            matches!(send_error, ProtocolError::FrameTooLarge { .. }),
            "expected local frame size rejection, got {send_error:?}"
        );
        let request_error = session.request_data(&oversized).unwrap_err();
        assert!(
            matches!(request_error, ProtocolError::FrameTooLarge { .. }),
            "expected local request precheck rejection, got {request_error:?}"
        );

        let request = serde_json::json!({"op":"after_precheck"});
        let response = serde_json::json!({"ok":true});
        let server_response = response.clone();
        let server = thread::spawn(move || {
            server_channel
                .set_io_timeout(Duration::from_secs(2))
                .unwrap();
            let GuestFrame::Data(frame) = server_channel.recv::<GuestFrame>().unwrap() else {
                panic!("expected data request");
            };
            assert_eq!(frame.payload["op"], "after_precheck");
            server_channel
                .send(&HostFrame::Data(DataFrame {
                    payload: server_response,
                }))
                .unwrap();
        });
        let reply = session.request_data(&request).unwrap();
        assert_eq!(reply, response);
        server.join().unwrap();
    }

    /// 回归：真实对端暂停读取使单次发送阻塞超过心跳轮询切片但未达心跳总期限，
    /// 对端恢复读取后发送必须成功；发送整帧的总期限不能用 poll_slice 截断。
    #[test]
    fn send_deadline_uses_end_to_end_timeout_not_poll_slice() {
        let policy = poll_timeout_policy(50, 1_200);
        let poll_slice = policy.heartbeat.poll_slice();
        let threshold = poll_slice + Duration::from_millis(100);
        assert!(policy.heartbeat.timeout > threshold * 2);
        let (mut session, mut server_channel) = active_tls_session_pair(&policy);
        let (drain_tx, drain_rx) = mpsc::channel::<()>();
        let server = thread::spawn(move || {
            drain_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            server_channel
                .set_io_timeout(Duration::from_millis(100))
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut data_frames = 0usize;
            let mut answered_ping = None;
            while Instant::now() < deadline {
                match server_channel
                    .recv_until::<GuestFrame>(Instant::now() + Duration::from_millis(200))
                {
                    Ok(GuestFrame::Data(_)) => data_frames += 1,
                    Ok(GuestFrame::Ping(ping)) => {
                        answered_ping = Some(ping.seq);
                        let deadline = Instant::now() + Duration::from_secs(1);
                        server_channel
                            .send_until(&HostFrame::Pong(Pong { seq: ping.seq }), deadline)
                            .unwrap();
                    }
                    Ok(GuestFrame::Close(close)) => {
                        let deadline = Instant::now() + Duration::from_secs(1);
                        let _ = server_channel.send_until(&HostFrame::Close(close), deadline);
                        break;
                    }
                    Ok(_) => {}
                    Err(ProtocolError::Timeout { stage: "frame" }) => continue,
                    Err(_) => break,
                }
            }
            (data_frames, answered_ping)
        });

        let watch = Arc::new(Mutex::new((false, Instant::now())));
        let done = Arc::new(AtomicBool::new(false));
        let watcher_watch = Arc::clone(&watch);
        let watcher_done = Arc::clone(&done);
        let watcher_drain = drain_tx.clone();
        let watcher = thread::spawn(move || {
            while !watcher_done.load(Ordering::Relaxed) {
                let should_drain = {
                    let state = watcher_watch.lock().unwrap();
                    state.0 && state.1.elapsed() >= threshold
                };
                if should_drain {
                    let _ = watcher_drain.send(());
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
        });

        let pad = "x".repeat(crate::wire::MAX_APPLICATION_BYTES.saturating_sub(1024));
        let mut slow_send_elapsed = None;
        let mut send_error = None;
        for seq in 0..384u64 {
            let payload = serde_json::json!({"op":"fill","seq":seq,"pad":pad});
            let started = Instant::now();
            {
                let mut state = watch.lock().unwrap();
                state.0 = true;
                state.1 = started;
            }
            let result = session.send_data(&payload);
            let elapsed = started.elapsed();
            watch.lock().unwrap().0 = false;
            match result {
                Ok(()) if elapsed >= threshold => {
                    slow_send_elapsed = Some(elapsed);
                    break;
                }
                Ok(()) => {}
                Err(error) => {
                    send_error = Some((error, elapsed));
                    break;
                }
            }
        }
        done.store(true, Ordering::SeqCst);
        // 即使发送提前失败也要释放服务端线程，避免测试收尾悬空。
        let _ = drain_tx.send(());
        watcher.join().unwrap();

        if let Some((error, elapsed)) = send_error {
            drop(session);
            let _ = server.join();
            panic!("send failed instead of waiting past poll slice: {error:?} after {elapsed:?}");
        }
        let slow_elapsed =
            slow_send_elapsed.expect("fixture never produced a send slower than poll slice");
        assert!(
            slow_elapsed >= threshold,
            "slow send unblocked before poll slice threshold: {slow_elapsed:?}"
        );
        assert!(
            slow_elapsed < policy.heartbeat.timeout,
            "slow send exceeded end-to-end heartbeat deadline: {slow_elapsed:?}"
        );

        session.ping(42).unwrap();
        session.wait_pong(42).unwrap();
        session.close().unwrap();
        let (data_frames, answered_ping) = server.join().unwrap();
        assert!(data_frames >= 1, "server did not receive drained frames");
        assert_eq!(answered_ping, Some(42));
    }

    /// 回归：真实对端完全不读取时，发送必须按心跳总期限超时（不是轮询切片），
    /// 并立即把会话置为 Failed、中止底层传输：后续收发均被拒绝，析构也不能
    /// 把已超时的旧请求从 TLS 缓冲补发出去或交给下一次请求复用。
    #[test]
    fn send_timeout_poisons_session_and_drop_does_not_flush_half_frame() {
        let policy = poll_timeout_policy(50, 700);
        let (mut session, mut server_channel) = active_tls_session_pair(&policy);
        let (drain_tx, drain_rx) = mpsc::channel::<usize>();
        let (ready_tx, ready_rx) = mpsc::channel::<()>();
        let server = thread::spawn(move || {
            // 收到排空信号前不读取任何客户端字节，制造真实发送阻塞。
            let expected_frames = drain_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            server_channel
                .set_io_timeout(Duration::from_millis(100))
                .unwrap();
            let mut seen_seqs = Vec::new();
            let mut saw_after_timeout = false;
            // 等先前成功写入的完整帧被读完后通知主线程开始析构；旧实现此时
            // 若在析构中 flush 残留 TLS 缓冲，超时帧会在这里被补发出来。
            let drain_deadline = Instant::now() + Duration::from_secs(3);
            while seen_seqs.len() < expected_frames && Instant::now() < drain_deadline {
                match server_channel
                    .recv_until::<GuestFrame>(Instant::now() + Duration::from_millis(250))
                {
                    Ok(GuestFrame::Data(frame)) => {
                        let op = frame.payload.get("op").and_then(|v| v.as_str());
                        if op == Some("fill") {
                            if let Some(seq) = frame.payload.get("seq").and_then(|v| v.as_u64()) {
                                seen_seqs.push(seq);
                            }
                        } else if op == Some("after_timeout") {
                            saw_after_timeout = true;
                        }
                    }
                    Ok(_) => {}
                    Err(ProtocolError::Timeout { stage: "frame" }) => continue,
                    Err(_) => break,
                }
            }
            ready_tx.send(()).unwrap();
            let drain_deadline = Instant::now() + Duration::from_millis(700);
            while Instant::now() < drain_deadline {
                match server_channel
                    .recv_until::<GuestFrame>(Instant::now() + Duration::from_millis(150))
                {
                    Ok(GuestFrame::Data(frame)) => {
                        let op = frame.payload.get("op").and_then(|v| v.as_str());
                        if op == Some("fill") {
                            if let Some(seq) = frame.payload.get("seq").and_then(|v| v.as_u64()) {
                                seen_seqs.push(seq);
                            }
                        } else if op == Some("after_timeout") {
                            saw_after_timeout = true;
                        }
                    }
                    Ok(_) => {}
                    Err(ProtocolError::Timeout { stage: "frame" }) => continue,
                    Err(_) => break,
                }
            }
            (seen_seqs, saw_after_timeout)
        });

        let pad = "x".repeat(crate::wire::MAX_APPLICATION_BYTES.saturating_sub(1024));
        let mut timeout_info = None;
        for seq in 0..384u64 {
            let payload = serde_json::json!({"op":"fill","seq":seq,"pad":pad});
            let started = Instant::now();
            match session.send_data(&payload) {
                Ok(()) => {}
                Err(error) => {
                    timeout_info = Some((seq, error, started.elapsed()));
                    break;
                }
            }
        }
        let Some((timed_out_seq, error, elapsed)) = timeout_info else {
            let _ = drain_tx.send(0);
            drop(session);
            let _ = server.join();
            panic!("real peer not reading never caused a send timeout");
        };
        assert!(
            matches!(error, ProtocolError::Timeout { stage: "frame" }),
            "expected send frame timeout, got {error:?}"
        );
        assert!(
            elapsed >= policy.heartbeat.timeout - Duration::from_millis(150),
            "send timeout used poll slice instead of heartbeat timeout: {elapsed:?}"
        );
        assert!(
            elapsed < policy.heartbeat.timeout + Duration::from_secs(1),
            "send timeout exceeded bounded heartbeat deadline: {elapsed:?}"
        );

        let reuse_send = session
            .send_data(&serde_json::json!({"op":"after_timeout"}))
            .unwrap_err();
        assert!(matches!(
            reuse_send,
            ProtocolError::ProtocolViolation { .. }
        ));
        let reuse_request = session
            .request_data(&serde_json::json!({"op":"after_timeout"}))
            .unwrap_err();
        assert!(matches!(
            reuse_request,
            ProtocolError::ProtocolViolation { .. }
        ));
        let reuse_ping = session.ping(1).unwrap_err();
        assert!(matches!(
            reuse_ping,
            ProtocolError::ProtocolViolation { .. }
        ));
        let reuse_recv = session.recv_data().unwrap_err();
        assert!(matches!(
            reuse_recv,
            ProtocolError::ProtocolViolation { .. }
        ));

        drain_tx.send(timed_out_seq as usize).unwrap();
        ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        drop(session);
        let (seen_seqs, saw_after_timeout) = server.join().unwrap();
        assert!(
            !saw_after_timeout,
            "new request was sent on poisoned session"
        );
        assert!(
            !seen_seqs.contains(&timed_out_seq),
            "timed-out request {timed_out_seq} was flushed on drop or replayed; seen={seen_seqs:?}"
        );
        assert!(
            seen_seqs.iter().all(|seq| *seq < timed_out_seq),
            "unexpected frame order after timeout: {seen_seqs:?}"
        );
    }
}
