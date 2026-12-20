// @author kongweiguang

//! 产品宿主配对服务（P12c）。
//!
//! 这个 crate 是产品里**唯一**会绑定监听的来宾协作适配器，负责把
//! [`guest_protocol::host::HostAuthority`] 接到真实运行会话与平台安全存储上。
//!
//! 授权模型（不可放宽的约束）：
//!
//! 1. **只在回环监听。** `127.0.0.1` 是写死的，没有"允许局域网/桥接地址"的
//!    开关。来宾要通过 NAT 端口转发或宿主的受限转发访问回环端口，不能直接
//!    从局域网打到宿主。
//! 2. **运行秘密只来自真实运行会话。** 服务不生成、不缓存、不持久化
//!    `run_secret`；调用方每次启动都必须从 application 端口拿到它。没有真实
//!    后端会话时，上层根本拿不到凭据，配对保持"未就绪"，而不是伪造一个绑定。
//! 3. **持久身份只进平台安全存储。** Windows 使用 DPAPI 用户范围；没有平台
//!    安全存储时服务直接报"不可用"，不退回明文文件。
//! 4. **目标机器就是这台虚拟机的 UUID。** 配对注册表只接受该 UUID 的身份，
//!    其他机器即使在窗口期内也无法被登记。
//! 5. **只暴露配对/连接状态。** 剪贴板与文件数据面（P13）尚未接入，因此这里
//!    不声明任何传输能力；工具端即使启用也会因能力交集缺失而被拒绝，不会
//!    出现"界面上写了可传输、实际收到数据帧就断线"的状态。
//!
//! 线程模型：一个每机器一个的 accept 线程 + 每连接一个 serve 线程。停止时置
//! 停止标志并 join；单次会话会在心跳轮询切片（≤500ms）内退出。握手阶段的
//! 等待受 `handshake_timeout` 限制，所以 `stop` 的最坏耗时以该超时为上限，
//! 调用方应放在后台执行器上。
//!
//! 注册表一致性：已配对来宾的列表与撤销**不依赖**运行中的通道。适配器在
//! 通道未启动时直接从平台安全存储读取注册表（离线视图），并用每台机器的
//! owner 锁与 `start` 互斥；运行中的通道则通过 `HostAuthority` 的内存状态
//! 撤销。这样应用重启后仍能看见并撤销既有配对，而不会把陈旧内存当成事实。

pub use taovm_secure_store::{HOST_UUID_SLOT, PlatformSecretStore, is_platform_unsupported};

/// 待批准的续接请求视图（互通页展示用）。
pub use guest_protocol::host::RefreshRequestView;

/// 通道数据根的目录名；每台虚拟机在 `<数据根>/guest/<uuid>/` 下拥有独立身份。
pub const CHANNEL_DIR: &str = "guest";

/// 固定回环端口的槽位（P12i）。
///
/// 端口本身不是秘密；放在平台安全存储里，是为了让“这台机器的端点”与身份、
/// 配对记录同生命周期：数据根被复制到另一台机器时，端口不会被静默当成
/// “已配置”，且重置身份时能一并清理。
pub const LISTENER_PORT_SLOT: &str = "channel.listener.v1";

/// Stambha 用户态 NAT 中映射到宿主回环的来宾侧固定别名。
///
/// 与 `taovm-tools` 的对端策略必须保持一致；这里只用于**展示候选端点**，
/// 不代表该转发已经存在或可用。
pub const STAMBHA_GUEST_HOST_ALIAS: &str = "10.0.2.2";

/// 来宾可见的候选端点；没有实测证据前调用方必须同时看 `verified=false`。
pub fn guest_endpoint(port: u16) -> String {
    format!("{STAMBHA_GUEST_HOST_ALIAS}:{port}")
}

/// 持久化的监听端口（大端 2 字节）。
///
/// 不用 JSON：端口是固定宽度的单一值，用最小字节表示减少解析面，也不需要
/// 为此给适配层引入新的序列化依赖。端口 0 与长度不符都按损坏拒绝。
fn read_listener_port(store: &mut dyn SecureStore) -> Result<Option<u16>, GuestHostError> {
    let bytes = match store.get(LISTENER_PORT_SLOT).map_err(store_error)? {
        Some(bytes) => bytes,
        None => return Ok(None),
    };
    let bytes: [u8; 2] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| GuestHostError::listener_port_corrupt())?;
    let port = u16::from_be_bytes(bytes);
    if port == 0 {
        return Err(GuestHostError::listener_port_corrupt());
    }
    Ok(Some(port))
}

/// 写入固定端口；只在监听成功绑定之后调用。
fn write_listener_port(store: &mut dyn SecureStore, port: u16) -> Result<(), GuestHostError> {
    if port == 0 {
        return Err(GuestHostError::listener_port_corrupt());
    }
    store
        .put(LISTENER_PORT_SLOT, &port.to_be_bytes())
        .map_err(store_error)
}

/// 用系统 CSPRNG 生成 32 字节运行秘密。
///
/// 放在适配器里是因为它已经拥有协议库的随机源与 `RunBinding`；应用层只经
/// `RunSecretSource` 端口取用，不引入加密库。失败即错误，不透化为弱随机；
/// 调用方（发放器）在失败时保持配对阻断。
pub fn generate_run_secret() -> Result<[u8; 32], GuestHostError> {
    guest_protocol::crypto::random_nonce().map_err(|_| {
        GuestHostError::new("secret_generation_failed", "系统随机源不可用")
            .with_hint("检查系统熵源后重试；TaoVM 不会生成弱随机运行秘密")
    })
}

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;
#[cfg(test)]
use std::time::Instant;

use fs2::FileExt;
use guest_protocol::capability::{Capability, CapabilityOffer};
use guest_protocol::crypto::RunSecret;
use guest_protocol::error::{CloseReason, ProtocolError};
use guest_protocol::host::{
    HostAuthority, HostConnection, HostRegistryFile, PairedGuestRecord, ServeOutcome, ServeReport,
};
use guest_protocol::identity::{Fingerprint, IdentityRole, identity_slot, load_or_create_identity};
use guest_protocol::pairing::PairingToken;
use guest_protocol::secure_store::{SecureStore, StoreError};
use guest_protocol::session::ChannelPolicy;
use guest_protocol::wire::unix_ms_now;
use guest_protocol::{DataHandler, SessionDataContext, SessionObserver};
use taovm_apps_host::{AppsRelayHub, AppsRelaySession};
use taovm_apps_protocol::AppsRelayGuest;
use taovm_transfer::{
    ClipboardPolicy, ServiceConfig, ShareRecord, TransferLimits, TransferService,
};
use taovm_transfer_session::{
    ClipboardReadiness, HostDataHandler, HostTransferState, ImageSync, ImageSyncStatus,
    SessionLockProbe, SharedTextClipboard, TextSync, TextSyncBlocker, TextSyncStatus,
};
use uuid::Uuid;

pub use taovm_guest_exec::{
    AuditEntry, ExecMode, ExecPolicy, ExecRequest, OutputChunk, OutputPage, OutputStream,
    TerminalPhase, TerminalView,
};

mod exec;
mod files;

pub use exec::{ExecFailureView, ExecSettings, ExecStatusView, HostExecPlane, is_exec_payload};
pub use files::{
    FileFailureView, FileSettings, FileStatusView, FileWaitTicket, HostFilePlane, is_file_payload,
};
pub use taovm_guest_files::{
    FileAck, FileAction, FileActionKind, FileDirective, FileEntry, FileEntryKind, FileEvent,
    FileFence, FileOperationState, FileOperationView, FilePoll, FileRequest,
    FileResult as FileOutcome,
};
pub use taovm_transfer_session::{
    DROP_DIRECTORY_LABEL, HostDropFile, HostDropPhase, HostDropPreview, HostDropProgress,
    HostDropRejected,
};

/// 监听准入：限制 TLS 完成前的并发连接数与线程数。
///
/// 设计取舍：
/// - 只有 accept 线程递增、worker 线程递减，所以“先检查再 accept”不会超限；
/// - 达到上限时**不 accept**：新连接留在内核 backlog，来宾的 TLS 握手会超时
///   （`timeout` 可重试），而不是创建无界线程，也不会在未认证阶段返回一个
///   看上去像身份/授权失败的错误；
/// - backlog 满后由操作系统拒绝连入，仍然有界。
struct Admission {
    limit: usize,
    in_flight: AtomicUsize,
}

impl Admission {
    /// 以上限构造共享准入器；上限来自协议策略，产品里不会另设更大值。
    fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit: limit.max(1),
            in_flight: AtomicUsize::new(0),
        })
    }

    /// 尝试占用一个槽位；达到上限时返回 `None`，由 accept 线程稍后重试。
    fn try_acquire(self: &Arc<Self>) -> Option<AdmissionGuard> {
        if self.in_flight.load(Ordering::SeqCst) >= self.limit {
            return None;
        }
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        Some(AdmissionGuard(Arc::clone(self)))
    }

    /// 当前占用数（诊断与回归测试用）。
    #[cfg(test)]
    fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }
}

/// 槽位守卫：worker 结束（包括线程创建失败、握手超时、会话关闭）时释放。
struct AdmissionGuard(Arc<Admission>);

impl Drop for AdmissionGuard {
    /// 递减占用数；这是唯一把槽位归还给 accept 线程的路径。
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// 锁中毒恢复：一个持有者的 panic 不应让整个通道永久不可用。
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 打开平台安全存储的工厂端口。
///
/// 端口存在的原因：应用层用例必须能在没有安全存储的平台上返回明确阻断原因，
/// 而不是直接得到一个文件路径实现；测试也只注入内存工厂，不触碰真实系统。
pub trait SecretStoreFactory: Send + Sync {
    /// 为某台虚拟机打开（必要时创建）专属存储。同一机器的多次调用必须
    /// 指向同一目录，否则重启后身份会"丢失"。
    fn open(&self, machine: Uuid) -> Result<Box<dyn SecureStore>, StoreError>;
}

/// 产品工厂：每台虚拟机一个平台安全存储目录。
#[derive(Debug, Clone)]
pub struct PlatformStoreFactory {
    channel_root: PathBuf,
}

impl PlatformStoreFactory {
    /// 以数据根下的 `guest/` 目录作为通道根。
    pub fn new(channel_root: impl Into<PathBuf>) -> Self {
        Self {
            channel_root: channel_root.into(),
        }
    }
}

impl SecretStoreFactory for PlatformStoreFactory {
    /// 机器 UUID 只以规范形式作为目录名，避免调用方传路径片段。
    fn open(&self, machine: Uuid) -> Result<Box<dyn SecureStore>, StoreError> {
        let root = self.channel_root.join(machine.hyphenated().to_string());
        Ok(Box::new(PlatformSecretStore::open(root)?))
    }
}

/// 每台机器一份的通道 owner 锁。
///
/// 持有者代表"这台机器的通道与注册表内存状态"；`start` 与离线撤销都必须在
/// 该锁内进行，否则关闭的注册表可能覆盖运行中通道的配对变更。锁是 OS 文件锁，
/// 进程崩溃时由操作系统释放，不需要超时或 PID 清理。
struct ChannelOwnerLock {
    _file: std::fs::File,
}

impl ChannelOwnerLock {
    /// 尝试获取独占锁；已被另一个通道/实例持有时返回可重试错误。
    fn try_acquire(root: &Path) -> Result<Self, GuestHostError> {
        std::fs::create_dir_all(root).map_err(|_| GuestHostError::store_failed())?;
        let path = root.join("channel.owner.lock");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|_| GuestHostError::store_failed())?;
        file.try_lock_exclusive()
            .map_err(|_| GuestHostError::channel_busy())?;
        Ok(Self { _file: file })
    }
}

/// 通道设置。
#[derive(Debug, Clone)]
pub struct GuestChannelSettings {
    /// 通道根目录，通常是 `<数据根>/guest`；每台机器在其中拥有自己的子目录。
    pub channel_root: PathBuf,
    /// 协议策略（心跳、握手/帧超时、配对窗口与并发上限）。
    pub policy: ChannelPolicy,
    /// 可选的文本同步配置；缺省表示宿主不声明剪贴板能力。
    pub text_sync: Option<TextSyncSettings>,
    /// 可选的共享目录文件服务配置。
    ///
    /// 只启用规则与数据面；具体哪个宿主目录可访问仍由调用方传入的
    /// [`ShareRecord`] 决定，缺省不共享任何目录。
    pub shares: Option<ShareServiceSettings>,
    /// 可选的来宾命令配置；缺省表示宿主不声明 `guest_exec`，也不接受执行帧。
    pub exec: Option<ExecSettings>,
    /// 可选的来宾文件配置；缺省表示不声明 `guest_files`，也不接受文件帧。
    ///
    /// 这里没有任何来宾根路径：根由来宾显式授权，宿主仅按根标识与相对路径请求。
    pub files: Option<FileSettings>,
}

/// 共享目录数据面的本地设置。
#[derive(Debug, Clone)]
pub struct ShareServiceSettings {
    /// 数据面暂存根；每台机器再分自己的子目录。
    pub staging_root: PathBuf,
    /// 数据面上限；只能收紧默认值。
    pub limits: TransferLimits,
}

/// 宿主文本同步配置。
///
/// 系统剪贴板只能通过 `clipboard` 这个窄句柄进入数据面；没有真实适配器时
/// 不要构造这个配置，否则产品会声称具备文本能力却无法写入系统。
#[derive(Clone)]
pub struct TextSyncSettings {
    /// P13 暂存根；文本本身不落盘，但数据面仍需一个隔离暂存目录。
    pub staging_root: PathBuf,
    /// 系统文本剪贴板适配器（或验收用内存适配器）。
    pub clipboard: SharedTextClipboard,
    /// 方向与类型策略；必须允许文本。
    pub policy: ClipboardPolicy,
    /// 资源上限；只能收紧数据面默认值。
    pub limits: TransferLimits,
    /// 系统锁屏查询；每次读写前由协调器调用，不能只靠定时器。
    pub lock_probe: Option<Arc<dyn SessionLockProbe>>,
    /// 没有平台探测时是否允许嵌入方自己报告锁屏状态。
    ///
    /// 默认 `false`：没有 WTS/CGSession 证据就永不解锁，文本同步保持不可用。
    /// 只有“本进程就是会话权威”的装配（来宾工具内部会话服务、离线验收的
    /// 内存适配器）才显式设为 `true`；产品宿主不得用它绕过平台证据。
    pub caller_lock_evidence: bool,
}

impl fmt::Debug for TextSyncSettings {
    /// 不输出适配器内容或路径细节；只说明是否配置与方向。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TextSyncSettings")
            .field("staging_root_configured", &true)
            .field("direction", &self.policy.direction)
            .field("allow_text", &self.policy.allow_text)
            .field("allow_images", &self.policy.allow_images)
            .finish()
    }
}

impl TextSyncSettings {
    /// 当前系统适配器是否具备写入能力。
    pub fn readiness(&self) -> ClipboardReadiness {
        self.clipboard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .readiness()
    }

    /// 图片路径是否就绪；与文本分开查询，未验证平台不会被文本就绪掩盖。
    pub fn image_readiness(&self) -> ClipboardReadiness {
        self.clipboard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .image_readiness()
    }
}

impl GuestChannelSettings {
    /// 在数据根下建立默认设置。策略使用协议库审核过的默认值，不在产品里
    /// 另设一套"更宽松"的时间参数。文本同步默认关闭。
    pub fn in_data_root(data_root: impl AsRef<std::path::Path>) -> Self {
        Self {
            channel_root: data_root.as_ref().join(CHANNEL_DIR),
            policy: ChannelPolicy::DEFAULT,
            text_sync: None,
            shares: None,
            exec: None,
            files: None,
        }
    }

    /// 显式启用文本同步；只有真实适配器就绪时才建议调用。
    pub fn with_text_sync(mut self, text_sync: TextSyncSettings) -> Self {
        self.text_sync = Some(text_sync);
        self
    }

    /// 显式启用来宾命令；允许列表就是这里给的策略，空列表等于拒绝一切。
    ///
    /// 不提供“默认允许常用程序”的便利方法：来宾命令能在用户账户下读写文件，
    /// 允许哪些程序必须由用户/装配层明确列出。
    pub fn with_exec(mut self, exec: ExecSettings) -> Self {
        self.exec = Some(exec);
        self
    }

    /// 显式启用共享目录文件服务。
    ///
    /// 启用本身不共享任何目录；调用方在启动通道时传入已由本地用户确认的
    /// [`ShareRecord`]。未启用时既不协商能力，也不创建共享数据面。
    pub fn with_shares(mut self, shares: ShareServiceSettings) -> Self {
        self.shares = Some(shares);
        self
    }

    /// 显式启用来宾端受控根文件数据面。
    ///
    /// 不提供默认根，也不接受宿主路径；来宾必须在自己的 Tools 配置里授权根。
    pub fn with_files(mut self, files: FileSettings) -> Self {
        self.files = Some(files);
        self
    }
}

/// 本次运行的绑定参数：宿主权威代次与运行秘密。
///
/// 秘密不实现 `Clone`，`Debug` 固定打码，离开作用域即清零。它不写入磁盘，
/// 也不出现在错误、日志或界面文本中。
pub struct RunBinding {
    generation: u64,
    secret: [u8; 32],
}

impl RunBinding {
    /// 构造绑定参数；代次 0 没有语义（域里运行代次从 1 开始）。
    pub fn new(generation: u64, secret: [u8; 32]) -> Result<Self, GuestHostError> {
        if generation == 0 {
            return Err(GuestHostError::invalid_input(
                "运行代次必须大于 0",
                "运行代次来自真实运行会话；不要自行构造",
            ));
        }
        Ok(Self { generation, secret })
    }

    /// 宿主权威运行代次。
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// 交给协议库的运行秘密副本；原缓冲区随 `self` 一起清零。
    fn secret_bytes(&self) -> [u8; 32] {
        self.secret
    }

    /// 运行绑定摘要：`SHA-256(domain || generation || secret)`。
    ///
    /// 适配器只保留摘要，不保留秘密；用它判断“同代次是否仍是同一次运行”。
    /// 域分隔前缀避免与其他 SHA-256 用途互换。
    fn digest(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"taovm-run-binding-v1");
        hasher.update(self.generation.to_be_bytes());
        hasher.update(self.secret);
        hasher.finalize().into()
    }
}

impl fmt::Debug for RunBinding {
    /// 只输出代次，绝不输出秘密。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RunBinding")
            .field("generation", &self.generation)
            .field("secret", &"«redacted»")
            .finish()
    }
}

impl Drop for RunBinding {
    /// 绑定参数只在启动通道的瞬间存在，用完立即清零。
    fn drop(&mut self) {
        self.secret.fill(0);
    }
}

/// 监听状态。`Failed` 保留原因，界面必须显示它而不是回到"未启动"。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerState {
    /// 尚未为这台机器启动通道。
    Stopped,
    /// 正在回环地址上监听。
    Listening(SocketAddr),
    /// 绑定失败或 accept 线程因错误退出。
    Failed(String),
}

/// 配对窗口摘要（不含凭证）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingWindowView {
    /// 距离过期的毫秒数。
    pub expires_in_ms: u64,
    /// 剩余失败额度。
    pub attempts_left: u32,
}

/// 一次性配对码。
///
/// `code_hex` 是 64 位十六进制凭证；`grouped()` 只用于显示可读性。
/// `Debug` 固定打码：它仍然是能完成配对的秘密，只是必须让用户看到一次。
#[derive(Clone, PartialEq, Eq)]
pub struct PairingOffer {
    /// 规范十六进制形式（无分隔符）。
    pub code_hex: String,
    /// 窗口剩余毫秒。
    pub expires_in_ms: u64,
    /// 剩余失败额度。
    pub attempts_left: u32,
}

impl PairingOffer {
    /// 四位一组、`-` 分隔的展示形式；用户输入时需去掉分隔符。
    pub fn grouped(&self) -> String {
        let mut grouped = String::with_capacity(self.code_hex.len() + self.code_hex.len() / 4);
        for (index, chunk) in self.code_hex.as_bytes().chunks(4).enumerate() {
            if index > 0 {
                grouped.push('-');
            }
            grouped.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        }
        grouped
    }
}

impl fmt::Debug for PairingOffer {
    /// 只显示窗口信息，避免配对码被调试输出或日志记录。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PairingOffer")
            .field("code", &"«redacted»")
            .field("expires_in_ms", &self.expires_in_ms)
            .field("attempts_left", &self.attempts_left)
            .finish()
    }
}

/// 已配对来宾（持久记录视图）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedGuestView {
    /// 来宾机器 UUID，等于本虚拟机 UUID。
    pub machine_uuid: Uuid,
    /// 来宾证书指纹（SPKI SHA-256，小写十六进制）。
    pub fingerprint: String,
    /// 配对标识。
    pub pairing_id: Uuid,
    /// 配对时间（Unix 毫秒）。
    pub paired_at_unix_ms: u64,
    /// 配对时协商的协议主/次版本。
    pub protocol_major: u16,
    /// 配对时协商的协议次版本。
    pub protocol_minor: u16,
    /// 配对时协商的能力名。
    pub capabilities: Vec<String>,
}

/// 一条连接（进行中或最近结束）的已认证事实。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelSessionView {
    /// P12 会话标识。
    pub session_id: Uuid,
    /// 对端机器 UUID。
    pub peer_machine_uuid: Uuid,
    /// 对端证书指纹。
    pub peer_fingerprint: String,
    /// 协商后协议主版本。
    pub protocol_major: u16,
    /// 协商后协议次版本。
    pub protocol_minor: u16,
    /// 协商后的能力交集。
    pub capabilities: Vec<String>,
    /// 宿主本次运行代次。
    pub host_generation: u64,
    /// 会话建立时间（Unix 毫秒）。
    pub opened_at_unix_ms: u64,
    /// 会话结束时间；仍在进行时为 `None`。
    pub closed_at_unix_ms: Option<u64>,
    /// 关闭原因码；仍在进行时为 `None`。
    pub close_reason: Option<&'static str>,
    /// 本次会话收到的心跳数；进行中为 0。
    pub heartbeats: u64,
}

impl ChannelSessionView {
    /// 是否仍在进行。
    pub fn is_open(&self) -> bool {
        self.closed_at_unix_ms.is_none()
    }
}

/// 最近一次失败：稳定码 + 用户下一步动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelFailureView {
    /// 协议或适配器稳定错误码（例如 `run_binding_mismatch`）。
    pub code: String,
    /// 给用户的下一步动作。
    pub action: String,
    /// 发生时间（Unix 毫秒）。
    pub at_unix_ms: u64,
}

/// 宿主通道的传输模式。
///
/// 为什么把传输模式作为显式输入而不是从预绑定标记或上一次通道状态推断：
/// 停止通道后重新连接必须仍按当前受控运行代次恢复 guestfwd；但停机、启动失败、
/// 新代次、普通直连以及其它机器又绝不能沿用旧模式。调用方每次启动/重连都要
/// 从权威运行事实重新判定后传入，服务不在机器上保留模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestChannelTransport {
    /// 普通直连：一次 accept 只服务一次 TLS 会话，宿主发送 close_notify 并释放 TCP。
    Direct,
    /// Ubuntu Continue guestfwd：同一条原始 TCP 上按 TLS 记录边界串行复用会话。
    Guestfwd,
}

/// 一台机器的通道状态快照。所有字段都是"已经发生的事实"，没有推断值。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestHostStatus {
    /// 监听状态。
    pub listener: ListenerState,
    /// 本通道宿主身份 UUID。
    pub host_uuid: Option<Uuid>,
    /// 本通道宿主证书指纹（SPKI SHA-256，小写十六进制）。
    ///
    /// 只在宿主权威已加载（通道运行中）时存在。互通页用它给用户核对指纹，
    /// 来宾可在配对前用 `host_fingerprint` 预固定；离线状态不推断。
    pub host_fingerprint: Option<String>,
    /// 宿主权威运行代次。
    pub run_generation: Option<u64>,
    /// 当前待批/已批的续接请求（需要本机用户批准）；无请求时为 `None`。
    pub pending_refresh: Option<RefreshRequestView>,
    /// 本机固定回环端口（首次开始配对时选取并持久化）。
    ///
    /// 与 `listener` 不同：通道未启动时也能读到它，互通页与后台入口据此
    /// 给出稳定端点。没有端口表示这台机器从未启动过通道。
    pub listener_port: Option<u16>,
    /// 来宾可见的候选端点（Stambha 固定别名 + 本机端口）。
    ///
    /// 只是候选值：没有 NAT 固定转发的实测证据前 `guest_endpoint_verified`
    /// 恒为 false，界面必须标注“未验证”。
    pub guest_endpoint: Option<String>,
    /// 候选端点是否经过实测验证（当前实现没有任何证据，恒为 false）。
    pub guest_endpoint_verified: bool,
    /// 当前配对窗口。
    pub pairing: Option<PairingWindowView>,
    /// 已配对来宾；通道未启动时来自平台安全存储的离线视图。
    pub paired_guests: Vec<PairedGuestView>,
    /// 进行中或最近结束的会话。
    pub session: Option<ChannelSessionView>,
    /// 最近一次失败。
    pub last_failure: Option<ChannelFailureView>,
    /// 当前运行通道的传输模式；未启动/离线快照为 `None`。
    pub transport: Option<GuestChannelTransport>,
    /// 离线读取注册表失败的原因（安全存储不可用/记录损坏）；
    /// 有值时 `paired_guests` 不能当成"没有配对"来展示。
    pub registry_error: Option<String>,
}

impl GuestHostStatus {
    /// 未启动时的状态：不包含任何"已配对/已连接"的推断。
    pub fn stopped() -> Self {
        Self {
            listener: ListenerState::Stopped,
            host_uuid: None,
            host_fingerprint: None,
            run_generation: None,
            pending_refresh: None,
            listener_port: None,
            guest_endpoint: None,
            guest_endpoint_verified: false,
            pairing: None,
            paired_guests: Vec::new(),
            session: None,
            last_failure: None,
            transport: None,
            registry_error: None,
        }
    }

    /// 判断是否在监听（供适配器内部与测试使用）。
    pub fn is_listening(&self) -> bool {
        matches!(self.listener, ListenerState::Listening(_))
    }
}

/// 适配器错误。`code` 稳定，`message`/`hint` 面向用户且不含秘密。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestHostError {
    code: &'static str,
    message: String,
    hint: Option<String>,
}

impl GuestHostError {
    /// 构造带稳定码的错误。
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
        }
    }

    /// 附加下一步动作。
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// 该机器还没有启动通道。
    pub fn not_started() -> Self {
        Self::new("channel_not_started", "来宾通道尚未在这台虚拟机上启动")
            .with_hint("先让虚拟机处于已观测的运行状态，再由用户发起配对")
    }

    /// 通道存在但没有可用的监听地址。
    pub fn not_listening() -> Self {
        Self::new("channel_not_listening", "来宾通道当前没有监听地址")
            .with_hint("查看通道错误后重试启动；不会回退到非回环监听")
    }

    /// 文本同步没有配置或没有已认证的数据会话。
    pub fn text_sync_not_ready(code: &'static str) -> Self {
        Self::new("text_sync_not_ready", format!("文本同步未就绪：{code}"))
            .with_hint("确认虚拟机已聚焦、未锁屏、已授权系统剪贴板并已建立数据会话")
    }

    /// 图片剪贴板没有开启、未协商或当前不可用。
    pub fn image_sync_not_ready(code: &'static str) -> Self {
        Self::new("image_sync_not_ready", format!("图片剪贴板未就绪：{code}"))
            .with_hint("确认该机器已开启图片剪贴板、来宾已协商能力、焦点与系统权限均就绪")
    }

    /// 图片数据面初始化失败（暂存目录、配额或适配器配置）。
    pub fn image_sync_failed(code: &'static str) -> Self {
        Self::new(
            "image_sync_failed",
            format!("图片剪贴板数据面无法启动：{code}"),
        )
        .with_hint("检查隔离暂存目录与图片适配器；未就绪时不会声明图片剪贴板能力")
    }

    /// 执行面拒绝或失败。
    ///
    /// 原因码保持命令规则层的稳定值（`exec_*`），但这里统一归类为 `exec_rejected`：
    /// 界面/CLI 用同一类错误就能把用户的注意力导向“哪一条命令被拒”，
    /// 具体原因从消息与 `hint` 里看。
    pub fn exec_rejected(code: &str) -> Self {
        Self::new("exec_rejected", format!("来宾命令被拒绝：{code}"))
    }

    /// 执行面未启用。
    pub fn exec_not_enabled() -> Self {
        Self::new("exec_not_enabled", "来宾命令未启用")
            .with_hint("在互通设置中为本机启用命令执行，并明确列出允许的程序")
    }

    /// 执行面存在，但没有已认证会话绑定。
    pub fn exec_not_connected() -> Self {
        Self::new("exec_not_connected", "来宾命令需要一条已建立的 Tools 会话")
            .with_hint("等 Tools 连接完成后再试；配对本身不建立执行面")
    }

    /// 来宾文件面拒绝或失败；消息保留 `file_*` 稳定码。
    pub fn file_rejected(code: &str) -> Self {
        Self::new("file_rejected", format!("来宾文件操作被拒绝：{code}"))
    }

    /// 文件面未启用。
    pub fn file_not_enabled() -> Self {
        Self::new("file_not_enabled", "来宾文件接口未启用")
            .with_hint("在互通通道配置里启用 guest_files，并由来宾 Tools 显式授权根")
    }

    /// 文件面存在但没有已认证会话绑定。
    pub fn file_not_connected() -> Self {
        Self::new(
            "file_not_connected",
            "来宾文件操作需要一条已建立的 Tools 会话",
        )
        .with_hint("等 Tools 连接完成后再发起文件操作")
    }

    /// 文本数据面初始化失败（暂存目录、配额或适配器配置）。
    /// 共享目录数据面失败：身份失效、暂存不可写或授权集合冲突。
    pub fn share_service_failed(code: &'static str) -> Self {
        Self::new(
            "share_service_failed",
            format!("共享目录数据面未就绪：{code}"),
        )
        .with_hint("重新选择目录并由本地用户确认；不要直接复制旧配置或快照中的路径")
    }

    pub fn text_sync_failed(code: &'static str) -> Self {
        Self::new(
            "text_sync_failed",
            format!("文本同步数据面无法启动：{code}"),
        )
        .with_hint("检查隔离暂存目录与系统适配器；未就绪时不会声明剪贴板能力")
    }

    /// 平台没有安全存储实现。
    pub fn store_unavailable() -> Self {
        Self::new(
            "secure_store_unavailable",
            "当前平台没有可用的系统安全存储适配",
        )
        .with_hint("Windows 使用 DPAPI；macOS 使用登录 Keychain（未在真实 Mac 验证）；Linux 使用内核用户 keyring 专用槽位（未在真实 Linux 验证）；安全存储不可用时配对保持未就绪，不落明文")
    }

    /// 安全存储读写出错（文件损坏、权限或解封失败）。
    pub fn store_failed() -> Self {
        Self::new("secure_store_failed", "持久身份或配对记录无法读写")
            .with_hint("检查数据目录权限；损坏的身份需要重新配对，不会被静默覆盖")
    }

    /// 本机通道 UUID 槽无法读取（跨机/跨用户复制数据根后 DPAPI 无法解密）。
    pub fn host_uuid_corrupt() -> Self {
        Self::new(
            "host_uuid_corrupt",
            "本机通道 UUID 槽无法解密或格式无效",
        )
        .with_hint("常见于数据根来自另一台机器或另一个 Windows 用户；确认后重置本机通道身份（会删除宿主身份与配对记录），再重新配对")
    }

    /// 离线读取/修改配对注册表失败。
    pub fn registry_failed(code: &str) -> Self {
        Self::new("registry_failed", format!("配对注册表不可用：{code}"))
            .with_hint("检查数据目录与安全存储；损坏时可在确认后重置本机通道身份")
    }

    /// 打开宿主权威失败（证书或注册表不满足约束）。
    pub fn open_failed(detail: &'static str) -> Self {
        Self::new("channel_open_failed", format!("无法建立宿主权威：{detail}"))
            .with_hint("删除损坏的本机通道身份后重新配对；不要手工编辑密封文件")
    }

    /// 宿主身份槽不见了，但已配对记录仍在。
    ///
    /// 这种情况下不能新建身份：旧来宾钉住的是旧指纹，新身份会让它们全部
    /// 无法连接，而界面却看不到任何变化。只能由用户确认后显式重置。
    pub fn identity_missing() -> Self {
        Self::new(
            "host_identity_missing",
            "本机宿主身份缺失，但仍有已配对来宾记录",
        )
        .with_hint(
            "确认后重置本机通道身份（会删除宿主身份与全部配对记录），再用新配对码重新配对；TaoVM 不会自动生成新身份",
        )
    }

    /// 绑定回环端口失败。
    pub fn bind_failed() -> Self {
        Self::new("listener_bind_failed", "无法在回环地址上监听")
            .with_hint("检查本机端口资源与安全软件；TaoVM 不会改为对局域网监听")
    }

    /// 本机固定端口被其他进程占用。
    ///
    /// 不换端口、不连接占用者、不把端口开放给局域网：用户必须显式停止
    /// 占用程序或选择重置端口，因为来宾配置里的端点也随之变化。
    pub fn listener_port_in_use(port: u16) -> Self {
        Self::new(
            "listener_port_in_use",
            format!("本机固定回环端口 {port} 已被其他进程占用"),
        )
        .with_hint("停止占用该端口的程序后重试；必须换端口时用“重置通道端口”（来宾需要在配置里更新端口）。TaoVM 不会随机改绑或信任占用者")
    }

    /// 本机固定端口记录损坏。
    pub fn listener_port_corrupt() -> Self {
        Self::new("listener_port_corrupt", "本机监听端口记录损坏")
            .with_hint("用“重置通道端口”重新选取端口；这会改变来宾配置里的端点")
    }

    /// 本机固定端口与已配置的宿主端口转发冲突。
    pub fn listener_port_conflicts_with_forward(port: u16) -> Self {
        Self::new(
            "listener_port_conflicts_with_forward",
            format!("本机固定回环端口 {port} 与这台虚拟机已配置的端口转发冲突"),
        )
        .with_hint("修改或删除相同宿主端口的转发，或“重置通道端口”重新选取；不会自动换端口，也不会擅自改动你的转发")
    }

    /// 连续选取的临时端口都与已配置的转发冲突。
    pub fn listener_port_selection_conflicts() -> Self {
        Self::new(
            "listener_port_conflicts_with_forward",
            "连续选取的回环端口都与已配置的端口转发冲突",
        )
        .with_hint("减少相同范围的端口转发，或先停止这些转发再开始配对")
    }

    /// 续接批准/拒绝的请求已不存在、已过期或被后续请求取代。
    pub fn refresh_request_unknown() -> Self {
        Self::new(
            "refresh_request_unknown",
            "这条续接请求已不存在、已过期或被新的请求取代",
        )
        .with_hint("刷新互通页查看当前请求；只能批准页面上当前显示的那一条")
    }

    /// 通道或注册表正被另一个通道/实例占用。
    pub fn channel_busy() -> Self {
        Self::new(
            "channel_busy",
            "这台虚拟机的通道或注册表正被另一个运行中的通道占用",
        )
        .with_hint("先停止那个通道，或等当前操作结束后重试")
    }

    /// 重置本机通道身份前必须先停止通道。
    pub fn reset_requires_stop() -> Self {
        Self::new(
            "reset_requires_stop",
            "通道仍在运行，不能在此刻重置本机身份",
        )
        .with_hint("先停止通道；重置会让所有已配对来宾需要重新配对")
    }

    /// 重置本机通道身份失败。
    pub fn reset_failed(code: &str) -> Self {
        Self::new("reset_failed", format!("无法重置本机通道身份：{code}"))
            .with_hint("检查数据目录权限与安全存储状态后重试")
    }

    /// 配对窗口无法开启。
    pub fn pairing_failed(code: &str) -> Self {
        Self::new("pairing_failed", format!("配对窗口无法开启：{code}"))
            .with_hint("重新生成配对码；协议错误码见通道最后错误")
    }

    /// 撤销失败。
    pub fn revoke_failed(code: &str) -> Self {
        Self::new("revoke_failed", format!("撤销来宾失败：{code}"))
            .with_hint("刷新状态；只能撤销本机已登记的来宾指纹")
    }

    /// 入参不合法。
    pub fn invalid_input(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::new("invalid_input", message).with_hint(hint)
    }

    /// 稳定错误码。
    pub fn code(&self) -> &'static str {
        self.code
    }

    /// 面向用户的说明。
    pub fn message(&self) -> &str {
        &self.message
    }

    /// 可执行的下一步。
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    /// 从协议错误折叠为适配器错误；保留协议码，供界面显示"最后错误"。
    fn from_protocol(error: &ProtocolError) -> Self {
        Self::new(
            "protocol_rejected",
            format!("协议层拒绝了本次请求：{}", error.code()),
        )
        .with_hint(error.user_action())
    }
}

impl fmt::Display for GuestHostError {
    /// 稳定码 + 用户文本，便于日志与界面复用同一形式。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)?;
        if let Some(hint) = &self.hint {
            write!(formatter, "（{hint}）")?;
        }
        Ok(())
    }
}

impl std::error::Error for GuestHostError {}

/// 进行中的会话（尚未结束）。
struct LiveSession {
    view: ChannelSessionView,
}

/// 每台机器的会话监视：只记录已认证事实。
#[derive(Default)]
struct Monitor {
    live: Option<LiveSession>,
    last_session: Option<ChannelSessionView>,
    last_failure: Option<ChannelFailureView>,
}

/// 会话观察者：先记录"连接已建立"，再把关闭原因补进报告记录的同一行。
struct ChannelObserver {
    monitor: Arc<Mutex<Monitor>>,
}

impl SessionObserver for ChannelObserver {
    /// 记录协商结果；这些字段都来自 P12 认证与协商，不来自对端自报。
    fn on_open(&mut self, context: &SessionDataContext) {
        let mut monitor = lock(&self.monitor);
        monitor.live = Some(LiveSession {
            view: ChannelSessionView {
                session_id: context.session_id,
                peer_machine_uuid: context.peer.machine_uuid,
                peer_fingerprint: context.peer.fingerprint.as_str().to_owned(),
                protocol_major: context.protocol.major,
                protocol_minor: context.protocol.minor,
                capabilities: context.capabilities.clone(),
                host_generation: context.host_generation,
                opened_at_unix_ms: unix_ms_now(),
                closed_at_unix_ms: None,
                close_reason: None,
                heartbeats: 0,
            },
        });
    }

    /// 会话结束时先释放"进行中"状态；关闭原因由随后的 `ServeReport` 补上，
    /// 因为协议层在 `on_close` 时不提供原因。
    fn on_close(&mut self) {
        let mut monitor = lock(&self.monitor);
        if let Some(mut live) = monitor.live.take() {
            live.view.closed_at_unix_ms = Some(unix_ms_now());
            monitor.last_session = Some(live.view);
        }
    }
}

/// 组合观察者与数据面的连接处理器。
///
/// 没有数据面时等价于原观察者：只记录已认证事实，收到应用数据仍按协议错误
/// 关闭；有数据面时先建立 P13 会话，失败则不发送 SessionAccept。
///
/// 应用助手中继是第三条数据面：它只在能力交集包含 `apps` 时创建，复用同一
/// 条已认证连接，不新增监听，也不让宿主直接执行来宾命令。
struct ChannelHandler<'a> {
    observer: &'a mut ChannelObserver,
    data: Option<HostDataHandler>,
    exec: Option<exec::HostExecHandler>,
    files: Option<files::HostFileHandler>,
    apps: Option<AppsRelayBridge>,
    apps_hub: Option<AppsRelayHub>,
}

/// 应用助手中继的协议交界。
///
/// 它只解析有界的中继消息并交给 `AppsRelaySession`；帧像素、命令和等待都由
/// 会话状态机处理。没有中继能力时，`apps_*` 消息按协议错误处理，而不是被
/// 静默忽略成“没有数据”。
struct AppsRelayBridge {
    hub: AppsRelayHub,
    session: Arc<AppsRelaySession>,
    machine: Uuid,
    session_id: Uuid,
}

impl AppsRelayBridge {
    /// 绑定一个已认证会话；注册由 `AppsRelayHub` 完成。
    fn new(hub: AppsRelayHub, session: Arc<AppsRelaySession>) -> Self {
        Self {
            machine: session.machine(),
            session_id: session.session_id(),
            hub,
            session,
        }
    }

    /// 解析并处理一条中继消息；只有 `apps_poll` 会得到回复。
    fn on_data(
        &self,
        payload: &serde_json::Value,
    ) -> guest_protocol::error::ProtocolResult<Option<serde_json::Value>> {
        let message: AppsRelayGuest = serde_json::from_value(payload.clone()).map_err(|_| {
            ProtocolError::ProtocolViolation {
                reason: "malformed app relay message",
            }
        })?;
        let reply =
            self.session
                .observe(message)
                .map_err(|_| ProtocolError::ProtocolViolation {
                    reason: "app relay message rejected",
                })?;
        reply
            .map(|reply| {
                serde_json::to_value(reply).map_err(|_| ProtocolError::FrameInvalid {
                    reason: "app relay reply serialization failed",
                })
            })
            .transpose()
    }

    /// 会话关闭时注销；只移除仍属于本连接的会话。
    fn close(self) {
        self.hub.close(self.machine, self.session_id);
    }
}

impl DataHandler for ChannelHandler<'_> {
    /// 先建立各个数据面，再记录连接；任一数据面失败都不留下“已打开”的假状态。
    fn on_open(
        &mut self,
        context: &SessionDataContext,
    ) -> guest_protocol::error::ProtocolResult<()> {
        if let Some(data) = self.data.as_mut() {
            data.on_open(context)?;
        }
        if let Some(exec) = self.exec.as_mut() {
            exec.on_open(context)?;
        }
        if let Some(files) = self.files.as_mut() {
            files.on_open(context)?;
        }
        if let Some(hub) = &self.apps_hub
            && context
                .capabilities
                .iter()
                .any(|name| name == Capability::Apps.as_str())
        {
            let session = hub.open(
                context.peer.machine_uuid,
                context.host_generation,
                context.session_id,
            );
            self.apps = Some(AppsRelayBridge::new(hub.clone(), session));
        }
        self.observer.on_open(context);
        Ok(())
    }

    /// 按载荷类型分发到应用中继、执行面或文本/共享数据面。
    ///
    /// 先看 `type` 前缀而不是“先试某面再试另一面”：各数据面都拒绝未知字段，
    /// 试错式解析会把真实请求误报成另一面的错误，而且让“哪个面该处理它”
    /// 取决于解析顺序而不是契约。
    fn on_data(
        &mut self,
        payload: &serde_json::Value,
    ) -> guest_protocol::error::ProtocolResult<Option<serde_json::Value>> {
        if is_apps_relay_payload(payload) {
            return match self.apps.as_ref() {
                Some(apps) => apps.on_data(payload),
                None => Err(ProtocolError::ProtocolViolation {
                    reason: "app relay is not enabled on this channel",
                }),
            };
        }
        if is_exec_payload(payload) {
            return match self.exec.as_mut() {
                Some(exec) => exec.on_data(payload),
                None => Err(ProtocolError::ProtocolViolation {
                    reason: "guest exec is not enabled on this channel",
                }),
            };
        }
        if is_file_payload(payload) {
            return match self.files.as_mut() {
                Some(files) => files.on_data(payload),
                None => Err(ProtocolError::ProtocolViolation {
                    reason: "guest files are not enabled on this channel",
                }),
            };
        }
        match self.data.as_mut() {
            Some(data) => data.on_data(payload),
            None => Err(ProtocolError::ProtocolViolation {
                reason: "application data is not enabled on this channel",
            }),
        }
    }

    /// 会话结束先清数据面与中继，再更新观察者；所有清理都必须幂等。
    fn on_close(&mut self) {
        if let Some(apps) = self.apps.take() {
            apps.close();
        }
        if let Some(data) = self.data.as_mut() {
            data.on_close();
        }
        if let Some(exec) = self.exec.as_mut() {
            exec.on_close();
        }
        if let Some(files) = self.files.as_mut() {
            files.on_close();
        }
        self.observer.on_close();
    }
}

/// 应用中继消息是否属于 `apps_*` 前缀。所有应用消息共用同一检查，避免分派与
/// 协议枚举漂移（例如漏掉 `apps_control_chunk` 会把大响应当作文本数据）。
fn is_apps_relay_payload(payload: &serde_json::Value) -> bool {
    matches!(
        payload.get("type").and_then(serde_json::Value::as_str),
        Some("apps_state" | "apps_control" | "apps_control_chunk" | "apps_frame" | "apps_poll")
    )
}

/// 一条通道可用的数据面集合。
///
/// 把数据面收进一个值，而不是继续给 accept/serve 加参数：新增一个数据面时
/// 只改这里，两个函数签名不变，也不会在克隆时漏掉某个面。
#[derive(Clone, Default)]
struct DataPlanes {
    /// 文本/文件数据面。
    text: Option<Arc<Mutex<HostTransferState>>>,
    /// 命令与终端数据面。
    exec: Option<HostExecPlane>,
    /// 来宾端受控根文件数据面。
    files: Option<HostFilePlane>,
    /// 应用助手中继注册表。
    apps: Option<AppsRelayHub>,
}

/// 已预绑定但尚未授权的固定端口监听。
///
/// 为什么单独存在：QEMU 的 guestfwd chardev 在启动时就会连接宿主回环端口，
/// 而运行秘密必须在引擎真实启动后才能签发。先在启动前绑定端口并持有 owner
/// 锁，可以保证 QEMU 连接有确定的 127.0.0.1:<port> 目标且端口不会被别的进程
/// 抢走；此时没有 HostAuthority、没有配对窗口，任何连接都只能排队，不能被
/// 当作已授权会话。`start` 接管同一个 TcpListener 后才开始 TLS/配对。
struct PreparedListener {
    listener: TcpListener,
    addr: SocketAddr,
    owner: ChannelOwnerLock,
}

/// 一台机器的通道。
struct Channel {
    host_uuid: Uuid,
    /// 宿主身份指纹；与宿主证书同一份身份，供界面展示给用户核对。
    host_fingerprint: String,
    run_generation: u64,
    /// 本次通道显式选择的传输模式；模式变化时必须重建而不是复用旧通道。
    transport: GuestChannelTransport,
    /// 运行绑定的摘要（`SHA-256(domain || generation || secret)`）。
    ///
    /// 不存秘密本体：只用来判断“同代次是否仍是同一次运行”。代次相同但秘密
    /// 不同（旧库恢复/引擎复用代次）必须重建通道，否则会静默保留旧绑定，
    /// 让来宾把运行绑定错误当成身份/权限问题。
    binding_digest: [u8; 32],
    /// 持有到通道结束；与离线撤销/另一实例的启动互斥。
    _owner: ChannelOwnerLock,
    authority: Arc<HostAuthority>,
    stop: Arc<AtomicBool>,
    listener_addr: Option<SocketAddr>,
    listener_error: Arc<Mutex<Option<String>>>,
    /// 监听准入；只在 TLS 完成前限制线程数，状态快照不暴露内部计数。
    ///
    /// 生产路径不需要从 Channel 读它（accept 线程自己持有 `Arc`），只有回归
    /// 测试通过服务查询占用数，所以这里按测试构建存在。
    #[cfg(test)]
    admission: Arc<Admission>,
    accept: Option<JoinHandle<()>>,
    monitor: Arc<Mutex<Monitor>>,
    /// 宿主文本同步配置；始终保留，用于在未绑定/未授权时报告真实状态。
    text_settings: Option<TextSyncSettings>,
    /// 该通道使用的执行策略；变化需要重建通道。
    exec_policy: Option<ExecPolicy>,
    /// 来宾命令执行面；只有显式配置时才存在。
    exec: Option<HostExecPlane>,
    /// 来宾文件操作面；只有显式配置时才存在。
    files: Option<HostFilePlane>,
    /// 该通道的文件面设置；变化需要重建通道。
    files_settings: Option<FileSettings>,
    /// 应用助手中继注册表；与能力声明同源。
    apps_relay: Option<AppsRelayHub>,
    /// 文本数据面；只有启动时系统适配器已就绪才会创建。
    data: Option<Arc<Mutex<HostTransferState>>>,
    /// 本次通道使用的文本方向策略；变化需要重建通道。
    text_policy: Option<ClipboardPolicy>,
}

impl Channel {
    /// 把内部状态折叠成界面可用的快照。
    fn status(&self) -> GuestHostStatus {
        let listener_error = lock(&self.listener_error).clone();
        let listener = match (listener_error, self.listener_addr) {
            (Some(error), _) => ListenerState::Failed(error),
            (None, Some(addr)) => ListenerState::Listening(addr),
            (None, None) => ListenerState::Failed("监听地址不可用".to_owned()),
        };
        let monitor = lock(&self.monitor);
        let session = monitor
            .live
            .as_ref()
            .map(|live| live.view.clone())
            .or_else(|| monitor.last_session.clone());
        GuestHostStatus {
            listener,
            host_uuid: Some(self.host_uuid),
            host_fingerprint: Some(self.host_fingerprint.clone()),
            run_generation: Some(self.run_generation),
            pending_refresh: self.authority.pending_refresh(),
            listener_port: self.listener_addr.map(|addr| addr.port()),
            guest_endpoint: self.listener_addr.map(|addr| guest_endpoint(addr.port())),
            // 没有 NAT 固定转发的实测证据：只能标记为未验证，不能把
            // “策略允许 10.0.2.2”说成“来宾已经可达”。
            guest_endpoint_verified: false,
            pairing: self.authority.pairing_info().map(|info| PairingWindowView {
                expires_in_ms: info.expires_in_ms,
                attempts_left: info.attempts_left,
            }),
            paired_guests: self
                .authority
                .paired_guest_records()
                .into_iter()
                .map(paired_guest_view)
                .collect(),
            session,
            last_failure: monitor.last_failure.clone(),
            transport: Some(self.transport),
            registry_error: None,
        }
    }

    /// 纯只读文本同步状态；不触发 refresh/取消/基线读取，也不探测平台剪贴板。
    ///
    /// 无可信数据面或未注入文本协调器时返回明确的只读未探测原因，而不是
    /// 调用 `TextSyncSettings::readiness`（Windows 上会打开剪贴板）。
    fn text_status_read_only(&self) -> TextSyncStatus {
        if let Some(data) = &self.data {
            let state = lock(data);
            if let Some(status) = state.text_status_read_only() {
                return status;
            }
        }
        let Some(settings) = &self.text_settings else {
            return TextSyncStatus::unavailable(TextSyncBlocker::AdapterUnavailable);
        };
        let mut status = TextSyncStatus::unavailable(TextSyncBlocker::ReadOnlySnapshot);
        status.direction = settings.policy.direction;
        status
    }

    /// 图片同步纯只读状态；不调用 refresh/取消/基线读取或平台就绪探测。
    fn image_status_read_only(&self) -> ImageSyncStatus {
        let data_image_missing = if let Some(data) = &self.data {
            let state = lock(data);
            if let Some(status) = state.image_status_read_only() {
                return status;
            }
            !state.has_image_sync()
        } else {
            false
        };
        let Some(settings) = &self.text_settings else {
            return ImageSyncStatus::unavailable(TextSyncBlocker::AdapterUnavailable);
        };
        if !settings.policy.allow_images {
            let mut status = ImageSyncStatus::unavailable(TextSyncBlocker::ImagesDisabled);
            status.direction = settings.policy.direction;
            return status;
        }
        let live_missing_capability = data_image_missing && {
            let monitor = lock(&self.monitor);
            monitor.live.as_ref().is_some_and(|live| {
                !live
                    .view
                    .capabilities
                    .iter()
                    .any(|name| name == "clipboard_image")
            })
        };
        let blocker = if live_missing_capability {
            TextSyncBlocker::CapabilityMissing
        } else {
            TextSyncBlocker::ReadOnlySnapshot
        };
        let mut status = ImageSyncStatus::unavailable(blocker);
        status.direction = settings.policy.direction;
        status
    }

    /// 文本同步状态；没有配置/未授权时也必须返回明确原因，不能显示就绪。
    fn text_status(&self) -> TextSyncStatus {
        if let Some(data) = &self.data {
            let mut state = lock(data);
            if let Some(status) = state.text_status() {
                return status;
            }
        }
        let Some(settings) = &self.text_settings else {
            return TextSyncStatus::unavailable(TextSyncBlocker::AdapterUnavailable);
        };
        let blocker = match settings.readiness() {
            ClipboardReadiness::Ready => TextSyncBlocker::NotBound,
            ClipboardReadiness::PermissionRequired => TextSyncBlocker::PermissionRequired,
            ClipboardReadiness::Busy => TextSyncBlocker::Busy,
            ClipboardReadiness::AdapterUnavailable => TextSyncBlocker::AdapterUnavailable,
        };
        let mut status = TextSyncStatus::unavailable(blocker);
        status.direction = settings.policy.direction;
        status
    }

    /// 图片同步状态；未配置/未授权/未开启时给出独立原因，不冒用文本就绪。
    fn image_status(&self) -> ImageSyncStatus {
        let data_image_missing = if let Some(data) = &self.data {
            let mut state = lock(data);
            if let Some(status) = state.image_status() {
                return status;
            }
            !state.has_image_sync()
        } else {
            false
        };
        let Some(settings) = &self.text_settings else {
            return ImageSyncStatus::unavailable(TextSyncBlocker::AdapterUnavailable);
        };
        if !settings.policy.allow_images {
            let mut status = ImageSyncStatus::unavailable(TextSyncBlocker::ImagesDisabled);
            status.direction = settings.policy.direction;
            return status;
        }
        // 运行中打开图片但当前会话未协商 clipboard_image（启动时关闭或
        // 适配器当时不可用）：不能报“等待连接”，应明确指出能力缺失。
        let live_missing_capability = data_image_missing && {
            let monitor = lock(&self.monitor);
            monitor.live.as_ref().is_some_and(|live| {
                !live
                    .view
                    .capabilities
                    .iter()
                    .any(|name| name == "clipboard_image")
            })
        };
        let blocker = match settings.image_readiness() {
            ClipboardReadiness::Ready if live_missing_capability => {
                TextSyncBlocker::CapabilityMissing
            }
            ClipboardReadiness::Ready => TextSyncBlocker::NotBound,
            ClipboardReadiness::PermissionRequired => TextSyncBlocker::PermissionRequired,
            ClipboardReadiness::Busy => TextSyncBlocker::Busy,
            ClipboardReadiness::AdapterUnavailable => TextSyncBlocker::AdapterUnavailable,
        };
        let mut status = ImageSyncStatus::unavailable(blocker);
        status.direction = settings.policy.direction;
        status
    }

    /// 停止监听并等待线程退出。
    ///
    /// `stop` 的代价有上界：accept 线程每 10ms 检查标志，会话线程在每个心跳
    /// 轮询切片（≤500ms）检查标志，握手阶段受 `handshake_timeout` 限制。
    /// 通道一拆除，owner 锁与内存注册表一起释放；之后的状态必须重新从
    /// 安全存储读取。
    fn shutdown(self) {
        self.stop.store(true, Ordering::SeqCst);
        self.authority.disarm_pairing();
        if let Some(handle) = self.accept {
            let _ = handle.join();
        }
    }
}

/// 配对注册记录 → 视图。
fn paired_guest_view(record: PairedGuestRecord) -> PairedGuestView {
    PairedGuestView {
        machine_uuid: record.guest.machine_uuid,
        fingerprint: record.guest.fingerprint.as_str().to_owned(),
        pairing_id: record.pairing_id,
        paired_at_unix_ms: record.paired_at_unix_ms,
        protocol_major: record.protocol.major,
        protocol_minor: record.protocol.minor,
        capabilities: record.capabilities,
    }
}

/// 会话报告 → 结束态视图。
///
/// 成功配对不是数据会话，不产生连接行；否则界面会把"刚配对"显示成
/// "有一条连接已结束"。
fn session_from_report(report: &ServeReport, opened_at_unix_ms: u64) -> Option<ChannelSessionView> {
    let peer = report.peer.as_ref()?;
    let session_id = report.session_id?;
    let protocol = report.protocol?;
    let reason = match report.outcome {
        ServeOutcome::SessionClosed { reason } => reason.code(),
        ServeOutcome::Paired { .. } => return None,
    };
    Some(ChannelSessionView {
        session_id,
        peer_machine_uuid: peer.machine_uuid,
        peer_fingerprint: peer.fingerprint.as_str().to_owned(),
        protocol_major: protocol.major,
        protocol_minor: protocol.minor,
        capabilities: report.capabilities.clone(),
        host_generation: report.host_generation,
        opened_at_unix_ms,
        closed_at_unix_ms: Some(unix_ms_now()),
        close_reason: Some(reason),
        heartbeats: report.heartbeats,
    })
}

/// 按传输模式分派连接处理：只有 Ubuntu guestfwd 预绑定通道使用持久流。
///
/// 普通直连（含既有 macOS/Linux 非 guestfwd 回环通道）保持一次 accept 一次
/// TLS 会话与宿主关闭连接的原语义；不能因为 guestfwd 需要跨会话复用就改变
/// 其它通道的收尾、准入或重试行为。
fn serve_connection(
    authority: Arc<HostAuthority>,
    tcp: TcpStream,
    stop: Arc<AtomicBool>,
    monitor: Arc<Mutex<Monitor>>,
    planes: DataPlanes,
    guestfwd: bool,
) {
    if guestfwd {
        serve_connection_guestfwd(authority, tcp, stop, monitor, planes);
    } else {
        serve_connection_direct(authority, tcp, stop, monitor, planes);
    }
}

/// 直连路径保持原实现：单次 TLS 会话结束后由宿主关闭 TCP 并释放准入槽位。
fn serve_connection_direct(
    authority: Arc<HostAuthority>,
    tcp: TcpStream,
    stop: Arc<AtomicBool>,
    monitor: Arc<Mutex<Monitor>>,
    planes: DataPlanes,
) {
    let mut observer = ChannelObserver {
        monitor: Arc::clone(&monitor),
    };
    // 数据面只在显式启用文本同步且系统适配器就绪时存在；否则处理器仍只
    // 观察事实，应用帧按协议错误关闭。
    let mut handler = ChannelHandler {
        observer: &mut observer,
        data: planes.text.clone().map(HostDataHandler::new),
        exec: planes.exec.clone().map(exec::HostExecHandler::new),
        files: planes.files.clone().map(files::HostFileHandler::new),
        apps: None,
        apps_hub: planes.apps.clone(),
    };
    let result = authority.serve_with_data(tcp, stop, &mut handler);
    match result {
        Ok(report) => {
            let mut guard = lock(&monitor);
            guard.last_failure = None;
            // 打开时间由 `on_open` 记录；这里只拿同一会话的那一行进行补全，
            // 不能用"此刻"覆盖，否则界面上的连接时长会偏差一次会话。
            let opened_at = guard
                .last_session
                .as_ref()
                .filter(|session| report.session_id == Some(session.session_id))
                .map(|session| session.opened_at_unix_ms)
                .unwrap_or_else(unix_ms_now);
            if let Some(view) = session_from_report(&report, opened_at) {
                guard.last_session = Some(view);
            }
        }
        Err(error) => {
            let mut guard = lock(&monitor);
            // 认证失败但会话已建立（例如撤销）时，保留结束态会话行。
            if let Some(mut live) = guard.live.take() {
                live.view.closed_at_unix_ms = Some(unix_ms_now());
                guard.last_session = Some(live.view);
            }
            guard.last_failure = Some(ChannelFailureView {
                code: error.code().to_owned(),
                action: error.user_action().to_owned(),
                at_unix_ms: unix_ms_now(),
            });
        }
    }
}

/// 在 Ubuntu guestfwd 的单条原始 TCP 上串行服务多次 TLS 会话。
///
/// QEMU guestfwd chardev 会在虚拟机启动时提前连接，并在来宾完成一次配对后
/// 立刻用新的来宾逻辑 TCP 发起会话，而 guestfwd 不把来宾 TCP FIN 转发给宿主。
/// 因此这条固定预绑定通道把一次 accept 当作持久 byte stream：空闲等待与
/// 首字节后的握手都有总 deadline，配对成功或 `ClientClosed` 结束后保留同一
/// 字节流等待下一次 ClientHello；协议级拒绝、正常 TLS 关闭以及 TLS 握手期
/// 的证书/策略拒绝（如第二次重试前首次未开配对窗口）在流仍对齐时保持可复用，
/// 不让 QEMU chardev 落入重连窗口；其它错误或超时关闭底层 TCP 清场。
fn serve_connection_guestfwd(
    authority: Arc<HostAuthority>,
    tcp: TcpStream,
    stop: Arc<AtomicBool>,
    monitor: Arc<Mutex<Monitor>>,
    planes: DataPlanes,
) {
    let connection = match HostConnection::new(tcp) {
        Ok(connection) => connection,
        Err(error) => {
            let mut guard = lock(&monitor);
            guard.last_failure = Some(ChannelFailureView {
                code: error.code().to_owned(),
                action: error.user_action().to_owned(),
                at_unix_ms: unix_ms_now(),
            });
            return;
        }
    };
    let mut observer = ChannelObserver {
        monitor: Arc::clone(&monitor),
    };
    // 数据面只在显式启用文本同步且系统适配器就绪时存在；否则处理器仍只
    // 观察事实，应用帧按协议错误关闭。
    let mut handler = ChannelHandler {
        observer: &mut observer,
        data: planes.text.clone().map(HostDataHandler::new),
        exec: planes.exec.clone().map(exec::HostExecHandler::new),
        files: planes.files.clone().map(files::HostFileHandler::new),
        apps: None,
        apps_hub: planes.apps.clone(),
    };
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let result = authority.serve_with_data_next(&connection, Arc::clone(&stop), &mut handler);
        let stream_aligned = connection.can_continue_after_error();
        match result {
            Ok(Some(report)) => {
                let keep_transport = matches!(
                    report.outcome,
                    ServeOutcome::Paired { .. }
                        | ServeOutcome::SessionClosed {
                            reason: CloseReason::ClientClosed
                        }
                );
                let mut guard = lock(&monitor);
                guard.last_failure = None;
                // 打开时间由 `on_open` 记录；这里只拿同一会话的那一行进行补全，
                // 不能用"此刻"覆盖，否则界面上的连接时长会偏差一次会话。
                let opened_at = guard
                    .last_session
                    .as_ref()
                    .filter(|session| report.session_id == Some(session.session_id))
                    .map(|session| session.opened_at_unix_ms)
                    .unwrap_or_else(unix_ms_now);
                if let Some(view) = session_from_report(&report, opened_at) {
                    guard.last_session = Some(view);
                }
                drop(guard);
                if !keep_transport {
                    break;
                }
            }
            Ok(None) => break,
            Err(error) => {
                let stopping = stop.load(Ordering::Relaxed);
                let shutdown_by_stop = stopping
                    && matches!(&error, ProtocolError::Closed(CloseReason::ServerShutdown));
                // 直连/协议拒绝/TLS 握手期拒绝只要流仍停在记录边界就可继续
                // 复用；超时、半包或其它 IO/TLS 记录错误关闭 TCP 由 QEMU 重连。
                let keep_transport = !stopping
                    && stream_aligned
                    && matches!(
                        &error,
                        ProtocolError::Denied(_)
                            | ProtocolError::PeerClosed
                            | ProtocolError::Tls {
                                stage: "handshake",
                                ..
                            }
                    );
                if !shutdown_by_stop {
                    let mut guard = lock(&monitor);
                    // 认证失败但会话已建立（例如撤销）时，保留结束态会话行。
                    if let Some(mut live) = guard.live.take() {
                        live.view.closed_at_unix_ms = Some(unix_ms_now());
                        guard.last_session = Some(live.view);
                    }
                    guard.last_failure = Some(ChannelFailureView {
                        code: error.code().to_owned(),
                        action: error.user_action().to_owned(),
                        at_unix_ms: unix_ms_now(),
                    });
                }
                if shutdown_by_stop || !keep_transport {
                    break;
                }
            }
        }
    }
}

/// 每台机器一个的绝对路径读取：宿主 UUID 只在这里生成一次。
/// 身份槽缺失时是否必须中止启动。
///
/// 只有“已有配对记录、但宿主身份槽不见了”才报错：
/// - 身份已在：交由 `HostAuthority::open` 做完整校验（角色、机器 UUID、证书、
///   密钥一致性）；损坏或过期都是显式失败，不会走新建分支。
/// - 身份缺失且没有任何配对：首次启动，可以安全地建立新身份。
/// - 身份缺失但仍有已配对来宾：新建身份会换掉宿主指纹，所有旧来宾都连不上，
///   而用户看不到任何提示。必须显式重置，不能静默重建。
///
/// 注册表本身读不出来时由 `HostRegistryFile::open` 返回明确错误，同样不新建。
fn ensure_identity_recoverable(
    store: &mut dyn SecureStore,
    machine: Uuid,
) -> Result<(), GuestHostError> {
    let identity_present = store
        .get(identity_slot(IdentityRole::Host))
        .map_err(store_error)?
        .is_some();
    if identity_present {
        return Ok(());
    }
    let registry = HostRegistryFile::open(store, machine)
        .map_err(|error| GuestHostError::registry_failed(error.code()))?;
    if registry.guests().is_empty() {
        return Ok(());
    }
    Err(GuestHostError::identity_missing())
}

fn load_or_create_host_uuid(store: &mut dyn SecureStore) -> Result<Uuid, GuestHostError> {
    match store.get(HOST_UUID_SLOT) {
        Ok(Some(bytes)) => {
            // 槽位内容存在但格式不对：也是“本机通道 UUID 不可用”，
            // 必须指向重置入口，而不是笼统的存储错误。
            let bytes: [u8; 16] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| GuestHostError::host_uuid_corrupt())?;
            let uuid = Uuid::from_bytes(bytes);
            if uuid.is_nil() {
                return Err(GuestHostError::host_uuid_corrupt());
            }
            Ok(uuid)
        }
        Ok(None) => {
            let uuid = Uuid::new_v4();
            store
                .put(HOST_UUID_SLOT, uuid.as_bytes())
                .map_err(|_| GuestHostError::store_failed())?;
            Ok(uuid)
        }
        // DPAPI 密封数据随数据根换机/换用户后无法解密。不能把它折叠成
        // `secure_store_failed`：用户需要的是“重置本机通道身份”这一条路径。
        Err(guest_protocol::secure_store::StoreError::Decrypt) => {
            Err(GuestHostError::host_uuid_corrupt())
        }
        Err(error) => Err(store_error(error)),
    }
}

/// 启动前指纹必须与运行授权使用同一持久身份；损坏的目标注册表不能被忽略。
fn bootstrap_host_fingerprint(
    store: &mut dyn SecureStore,
    machine: Uuid,
) -> Result<String, GuestHostError> {
    ensure_identity_recoverable(store, machine)?;
    HostRegistryFile::open(store, machine)
        .map_err(|error| GuestHostError::registry_failed(error.code()))?;
    let host_uuid = load_or_create_host_uuid(store)?;
    let identity = load_or_create_identity(store, IdentityRole::Host, host_uuid)
        .map_err(|error| GuestHostError::open_failed(error.code()))?;
    Ok(identity.fingerprint().as_str().to_owned())
}

/// 存储错误 → 适配器错误，区分"平台未适配"与"记录损坏"。
fn store_error(error: guest_protocol::secure_store::StoreError) -> GuestHostError {
    if is_platform_unsupported(&error) {
        GuestHostError::store_unavailable()
    } else {
        GuestHostError::store_failed()
    }
}

/// 兼容旧 `file_submit`/`file_wait` 调用方的有界等待票面表。
///
/// 新拆分路径由 [`FileWaitTicket`] 直接持有原文件面，不经此表；这里只保存旧
/// 无票面 API 的提交，按插入序号 FIFO 淘汰到固定上限，避免每次提交遍历全表。
const MAX_PENDING_FILE_WAITS: usize = 64;

#[derive(Default)]
struct PendingFileWaits {
    next_seq: u64,
    by_key: HashMap<(Uuid, Uuid), u64>,
    waits: BTreeMap<u64, ((Uuid, Uuid), HostFilePlane)>,
}

impl PendingFileWaits {
    /// 登记旧 API 的等待票面；满额时只淘汰最旧一条，不因新提交删除其它终态
    /// 而尚未等待的票面。
    fn insert(&mut self, machine: Uuid, operation: Uuid, plane: HostFilePlane) {
        let key = (machine, operation);
        if let Some(seq) = self.by_key.get(&key).copied() {
            self.waits.insert(seq, (key, plane));
            return;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.by_key.insert(key, seq);
        self.waits.insert(seq, (key, plane));
        while self.waits.len() > MAX_PENDING_FILE_WAITS {
            let Some((&old_seq, _)) = self.waits.first_key_value() else {
                break;
            };
            if let Some((old_key, _)) = self.waits.remove(&old_seq) {
                self.by_key.remove(&old_key);
            }
        }
    }

    /// 取走且仅取走一个待等待票面；未登记时返回 `None`。
    fn take(&mut self, machine: Uuid, operation: Uuid) -> Option<HostFilePlane> {
        let key = (machine, operation);
        let seq = self.by_key.remove(&key)?;
        self.waits.remove(&seq).map(|(_, plane)| plane)
    }
}

/// 宿主来宾配对服务。
///
/// 一个进程一个实例即可；每台虚拟机拥有独立通道、独立宿主身份与独立配对
/// 注册表，避免同一实例的来宾身份跨机器串用。
pub struct GuestChannelService {
    settings: GuestChannelSettings,
    stores: Arc<dyn SecretStoreFactory>,
    channels: Mutex<BTreeMap<Uuid, Channel>>,
    /// Ubuntu Continue 启动前预绑定的固定端口；与 channels 分开保存，
    /// 但在锁序上始终先取 channels 再取 prepared，避免与 stop/reset 交叉。
    prepared: Mutex<BTreeMap<Uuid, PreparedListener>>,
    /// 应用助手中继注册表；`None` 表示不声明 `apps` 能力。
    apps_relay: Option<AppsRelayHub>,
    /// 兼容旧 `file_submit`/`file_wait` 的有界票面表；新拆分路径使用
    /// [`FileWaitTicket`] 直接持有原文件面，不依赖全局表。
    pending_files: Mutex<PendingFileWaits>,
    /// 宿主当前聚焦的文本机器。
    ///
    /// 为什么记在服务层而不只存在 `HostTransferState`：焦点事件可能早于通道
    /// 启动（用户先选中，互通页还没启动），那时没有 `Channel` 可写入；把意图
    /// 留在这里，`text_data_plane` 创建时再注入，两种顺序才真正等价。
    text_focus: Mutex<Option<Uuid>>,
}

impl fmt::Debug for GuestChannelService {
    /// 不输出通道内容或存储实现细节。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = lock(&self.channels).len();
        formatter
            .debug_struct("GuestChannelService")
            .field("channel_root", &self.settings.channel_root)
            .field("policy", &self.settings.policy)
            .field("channels", &count)
            .finish_non_exhaustive()
    }
}

impl GuestChannelService {
    /// 构造服务；此时不绑定端口、不读取存储。
    pub fn new(
        settings: GuestChannelSettings,
        stores: Arc<dyn SecretStoreFactory>,
    ) -> Result<Self, GuestHostError> {
        settings.policy.validate().map_err(|error| {
            GuestHostError::invalid_input(error.to_string(), "使用协议库默认策略")
        })?;
        if let Some(text) = &settings.text_sync {
            if !text.policy.allow_text {
                return Err(GuestHostError::invalid_input(
                    "文本同步必须允许纯文本",
                    "设置 allow_text=true；方向可以是关闭以外的四态",
                ));
            }
            text.limits.validate().map_err(|error| {
                GuestHostError::invalid_input(
                    format!("文本数据面上限无效：{}", error.code()),
                    "使用默认上限或只收紧各项上限",
                )
            })?;
        }
        if let Some(shares) = &settings.shares {
            shares.limits.validate().map_err(|error| {
                GuestHostError::invalid_input(
                    format!("共享目录数据面上限无效：{}", error.code()),
                    "使用默认上限或只收紧各项上限",
                )
            })?;
        }
        Ok(Self {
            settings,
            stores,
            channels: Mutex::new(BTreeMap::new()),
            prepared: Mutex::new(BTreeMap::new()),
            apps_relay: None,
            pending_files: Mutex::new(PendingFileWaits::default()),
            text_focus: Mutex::new(None),
        })
    }

    /// 启用应用助手中继。
    ///
    /// 只有同时具备已配对会话与中继注册表时才在握手声明 `apps`；调用方
    /// （装配层）必须在启动通道前完成设置，运行中更换注册表需要重建通道，
    /// 避免同一代次悄悄改变协商能力。
    pub fn with_apps_relay(mut self, relay: AppsRelayHub) -> Self {
        self.apps_relay = Some(relay);
        self
    }

    /// 构造数据面；文本同步和共享目录共用同一个 `TransferService`。
    ///
    /// 暂存根由配置显式给出并限制在调用方选择的隔离目录；每台机器一个子目录，
    /// 避免多个通道共享会话/恢复暂存。共享记录在建立任何 P13 会话之前安装，
    /// 安装失败直接阻止启动，不能留下“能力已声明、挂载未生效”的通道。
    fn data_plane(
        &self,
        machine: Uuid,
        policy: &ClipboardPolicy,
        shares: &[ShareRecord],
        text_ready: bool,
        image_ready: bool,
    ) -> Result<Arc<Mutex<HostTransferState>>, GuestHostError> {
        let staging_parent = self
            .settings
            .shares
            .as_ref()
            .map(|settings| &settings.staging_root)
            .or_else(|| {
                self.settings
                    .text_sync
                    .as_ref()
                    .map(|settings| &settings.staging_root)
            })
            .ok_or_else(|| GuestHostError::text_sync_failed("not_configured"))?;
        let limits = self
            .settings
            .shares
            .as_ref()
            .map(|settings| settings.limits.clone())
            .or_else(|| {
                self.settings
                    .text_sync
                    .as_ref()
                    .map(|settings| settings.limits.clone())
            })
            .unwrap_or_default();
        let staging_root = staging_parent.join(machine.hyphenated().to_string());
        std::fs::create_dir_all(&staging_root)
            .map_err(|_| GuestHostError::text_sync_failed("staging_create_failed"))?;
        let service = TransferService::new(ServiceConfig {
            staging_root,
            limits: limits.clone(),
        })
        .map_err(|error| GuestHostError::text_sync_failed(error.code()))?;
        let mut state = HostTransferState::new(service).with_clipboard_policy(policy.clone());
        if text_ready || image_ready {
            let settings = self
                .settings
                .text_sync
                .as_ref()
                .ok_or_else(|| GuestHostError::text_sync_failed("not_configured"))?;
            if text_ready {
                let sync = TextSync::new(
                    Arc::clone(&settings.clipboard),
                    policy.clone(),
                    limits.clone(),
                )
                .map_err(|error| GuestHostError::text_sync_failed(error.code()))?;
                let sync = match settings.lock_probe.as_ref() {
                    Some(probe) => sync.with_lock_probe(Arc::clone(probe)),
                    // 没有探测时只有装配显式声明“嵌入方是会话权威”才启用调用方证据；
                    // 否则协调器保持锁定，宁可永不同步，也不在没有证据时读写。
                    None if settings.caller_lock_evidence => sync.with_caller_lock_evidence(),
                    None => sync,
                };
                state = state.with_text_sync(sync);
            }
            if image_ready {
                // 图片与文本共享同一个窄适配器实例与同一套锁屏证据，但不共用
                // blocker/pending；图片策略未开启或适配器未就绪时不会走到这里。
                let sync = ImageSync::new(Arc::clone(&settings.clipboard), policy.clone(), limits)
                    .map_err(|error| GuestHostError::image_sync_failed(error.code()))?;
                let sync = match settings.lock_probe.as_ref() {
                    Some(probe) => sync.with_lock_probe(Arc::clone(probe)),
                    None if settings.caller_lock_evidence => sync.with_caller_lock_evidence(),
                    None => sync,
                };
                state = state.with_image_sync(sync);
            }
        }
        if self.settings.shares.is_some() {
            state
                .install_share_records(shares)
                .map_err(|error| GuestHostError::share_service_failed(error.code()))?;
        }
        // 焦点可能早于通道启动：把服务层记录的意图注入新数据面。没有这一步，
        // “先选机器 → 再启动通道 → 来宾连上”会永远停在未聚焦。
        if *lock(&self.text_focus) == Some(machine) {
            state
                .set_text_focus(true)
                .map_err(|error| GuestHostError::text_sync_failed(error.code()))?;
        }
        Ok(Arc::new(Mutex::new(state)))
    }

    /// 让运行中的通道应用新的已确认共享集合。
    ///
    /// 不重启监听、不重新认证：只更新已认证数据面的挂载表与撤销清理。未启用
    /// 共享服务的通道返回明确错误，绝不临时声明一个握手时未协商的能力。
    pub fn replace_share_grants(
        &self,
        machine: Uuid,
        records: &[ShareRecord],
    ) -> Result<(), GuestHostError> {
        if self.settings.shares.is_none() {
            return Err(GuestHostError::share_service_failed("not_configured"));
        }
        let channels = lock(&self.channels);
        let channel = channels
            .get(&machine)
            .ok_or_else(GuestHostError::not_started)?;
        let data = channel
            .data
            .as_ref()
            .ok_or_else(|| GuestHostError::share_service_failed("data_plane_missing"))?;
        lock(data)
            .install_share_records(records)
            .map_err(|error| GuestHostError::share_service_failed(error.code()))?;
        Ok(())
    }

    /// 启动前预绑定并持久化这台机器的固定回环监听端口。
    ///
    /// 约束：只绑定 `127.0.0.1`，端口固定且不在本次配置转发避让列表里；
    /// 该监听尚未安装 `HostAuthority`，不能接受或认证任何来宾，只用于让 QEMU
    /// guestfwd chardev 有一个确定且不可被抢走的连接目标。预绑定只解决端口时序，
    /// 不自行决定传输模式；接管方必须在 `start_with_*` 中按当前受控运行事实显式
    /// 传入 `GuestChannelTransport::Guestfwd`，停止后重连也重新传入。调用方必须在
    /// QEMU 启动失败/取消时调用 [`Self::release_prepared_listener`]，避免持锁空闲。
    pub fn prepare_listener(
        &self,
        machine: Uuid,
        avoided_ports: &[u16],
    ) -> Result<u16, GuestHostError> {
        if machine.is_nil() {
            return Err(GuestHostError::invalid_input(
                "虚拟机 UUID 不能为空",
                "使用已保存的虚拟机记录",
            ));
        }
        // 锁序固定为 channels → prepared，与 start/stop/reset 一致。
        let channels = lock(&self.channels);
        if let Some(channel) = channels.get(&machine) {
            let Some(addr) = channel.listener_addr else {
                return Err(GuestHostError::not_listening());
            };
            if avoided_ports.contains(&addr.port()) {
                return Err(GuestHostError::listener_port_conflicts_with_forward(
                    addr.port(),
                ));
            }
            return Ok(addr.port());
        }
        let mut prepared = lock(&self.prepared);
        if let Some(existing) = prepared.get(&machine) {
            if avoided_ports.contains(&existing.addr.port()) {
                return Err(GuestHostError::listener_port_conflicts_with_forward(
                    existing.addr.port(),
                ));
            }
            return Ok(existing.addr.port());
        }
        let machine_root = self
            .settings
            .channel_root
            .join(machine.hyphenated().to_string());
        let owner = ChannelOwnerLock::try_acquire(&machine_root)?;
        let mut store = self.stores.open(machine).map_err(store_error)?;
        // 与 start 一致：只检查身份缺失但已有配对记录的不可恢复状态，
        // 不在这里生成宿主证书或配对注册表。
        ensure_identity_recoverable(&mut *store, machine)?;
        let persisted_port = read_listener_port(&mut *store)?;
        let (listener, port, newly_selected) = match persisted_port {
            Some(port) => {
                if avoided_ports.contains(&port) {
                    return Err(GuestHostError::listener_port_conflicts_with_forward(port));
                }
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map_err(|error| {
                    if error.kind() == std::io::ErrorKind::AddrInUse {
                        GuestHostError::listener_port_in_use(port)
                    } else {
                        GuestHostError::bind_failed()
                    }
                })?;
                (listener, port, false)
            }
            None => {
                let mut bound = None;
                for _ in 0..8 {
                    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                        .map_err(|_| GuestHostError::bind_failed())?;
                    let port = listener
                        .local_addr()
                        .map_err(|_| GuestHostError::bind_failed())?
                        .port();
                    if avoided_ports.contains(&port) {
                        drop(listener);
                        continue;
                    }
                    bound = Some((listener, port));
                    break;
                }
                let (listener, port) =
                    bound.ok_or(GuestHostError::listener_port_selection_conflicts())?;
                (listener, port, true)
            }
        };
        let addr = listener
            .local_addr()
            .map_err(|_| GuestHostError::bind_failed())?;
        if !addr.ip().is_loopback() {
            return Err(GuestHostError::bind_failed());
        }
        listener
            .set_nonblocking(true)
            .map_err(|_| GuestHostError::bind_failed())?;
        if newly_selected {
            write_listener_port(&mut *store, port)?;
        }
        prepared.insert(
            machine,
            PreparedListener {
                listener,
                addr,
                owner,
            },
        );
        Ok(port)
    }

    /// Reserve the same per-machine loopback port later adopted by the running
    /// channel and return the public fingerprint of its persistent host identity.
    /// Drop the unadopted listener if the identity cannot be read so a later
    /// attempt can bind the persisted port again.
    pub fn prepare_macos_bootstrap(
        &self,
        machine: Uuid,
        avoided_ports: &[u16],
    ) -> Result<(String, u16), GuestHostError> {
        let port = self.prepare_listener(machine, avoided_ports)?;
        // Match start's channels -> prepared lock ordering. Another operation
        // may have adopted the reservation between the two lock acquisitions.
        let channels = lock(&self.channels);
        if let Some(channel) = channels.get(&machine) {
            let status = channel.status();
            return match (status.host_fingerprint, status.listener_port) {
                (Some(fingerprint), Some(current)) if current == port => Ok((fingerprint, port)),
                _ => Err(GuestHostError::not_listening()),
            };
        }
        let mut prepared = lock(&self.prepared);
        if prepared
            .get(&machine)
            .is_none_or(|entry| entry.addr.port() != port)
        {
            return Err(GuestHostError::not_listening());
        }
        let fingerprint = self
            .stores
            .open(machine)
            .map_err(store_error)
            .and_then(|mut store| bootstrap_host_fingerprint(&mut *store, machine))
            .inspect_err(|_| {
                prepared.remove(&machine);
            })?;
        Ok((fingerprint, port))
    }

    /// 释放启动前预绑定的监听；没有预留时是幂等空操作。
    pub fn release_prepared_listener(&self, machine: Uuid) {
        let _ = lock(&self.prepared).remove(&machine);
    }

    /// 运行中更新某台机器的剪贴板方向与图片开关。
    ///
    /// 关闭图片/方向必须立即生效：同步更新通道状态配置、活跃数据面的文本与
    /// 图片协调器策略以及每个 P13 会话策略，并取消旧策略下的队列/pending。
    /// 不更新 `channel.text_policy`，使下一次启动/重连重建通道并按新配置
    /// 重新协商能力（尤其是运行中开启图片无法在已建立的 P12 握手里追加能力）。
    pub fn update_clipboard_policy(
        &self,
        machine: Uuid,
        text_policy: ClipboardPolicy,
    ) -> Result<usize, GuestHostError> {
        if !text_policy.allow_text {
            return Err(GuestHostError::invalid_input(
                "文本同步必须允许纯文本",
                "设置 allow_text=true；方向可以是关闭以外的四态",
            ));
        }
        let mut channels = lock(&self.channels);
        let Some(channel) = channels.get_mut(&machine) else {
            return Ok(0);
        };
        let Some(settings) = channel.text_settings.as_mut() else {
            return Ok(0);
        };
        if settings.policy == text_policy {
            return Ok(0);
        }
        settings.policy = text_policy.clone();
        let mut cancelled = 0usize;
        if let Some(data) = &channel.data {
            let mut state = lock(data);
            cancelled = state
                .update_clipboard_policy(text_policy)
                .map_err(|error| GuestHostError::text_sync_failed(error.code()))?;
        }
        Ok(cancelled)
    }

    /// 当前策略。
    pub fn policy(&self) -> ChannelPolicy {
        self.settings.policy
    }

    /// 只读状态查询。
    ///
    /// 通道未启动时**不返回空内存快照**，而是从平台安全存储读取已配对来宾
    /// （离线视图）；安全存储不可用或记录损坏时通过 `registry_error` 明确说明，
    /// 不把“读不到”展示成“没有配对”。
    pub fn status(&self, machine: Uuid) -> GuestHostStatus {
        let channels = lock(&self.channels);
        match channels.get(&machine) {
            Some(channel) => channel.status(),
            None => self.offline_status(machine),
        }
    }

    /// 纯只读文本同步状态；通道不存在时报告未绑定，不访问平台剪贴板。
    pub fn text_sync_status_read_only(&self, machine: Uuid) -> TextSyncStatus {
        let channels = lock(&self.channels);
        match channels.get(&machine) {
            Some(channel) => channel.text_status_read_only(),
            None => TextSyncStatus::unavailable(TextSyncBlocker::NotBound),
        }
    }

    /// 纯只读图片同步状态；与文本同样不触发刷新或平台剪贴板探测。
    pub fn image_sync_status_read_only(&self, machine: Uuid) -> TextSyncStatus {
        let channels = lock(&self.channels);
        match channels.get(&machine) {
            Some(channel) => channel.image_status_read_only(),
            None => TextSyncStatus::unavailable(TextSyncBlocker::NotBound),
        }
    }

    /// 文本同步状态；通道不存在时明确报告未绑定，而非“就绪”。
    pub fn text_sync_status(&self, machine: Uuid) -> TextSyncStatus {
        let channels = lock(&self.channels);
        match channels.get(&machine) {
            Some(channel) => channel.text_status(),
            None => TextSyncStatus::unavailable(TextSyncBlocker::NotBound),
        }
    }

    /// 图片同步状态；与文本独立，未验证平台/未开启图片时明确未就绪。
    pub fn image_sync_status(&self, machine: Uuid) -> ImageSyncStatus {
        let channels = lock(&self.channels);
        match channels.get(&machine) {
            Some(channel) => channel.image_status(),
            None => ImageSyncStatus::unavailable(TextSyncBlocker::NotBound),
        }
    }

    /// 宿主显式发送文本到当前来宾。
    ///
    /// 只有已认证、已绑定且满足焦点/锁屏/权限/方向条件的会话才会返回内容
    /// 标识；这里不读取、不写入真实系统剪贴板，只把队列交给数据面。
    pub fn send_text(&self, machine: Uuid, text: String) -> Result<Uuid, GuestHostError> {
        let channels = lock(&self.channels);
        let channel = channels
            .get(&machine)
            .ok_or_else(GuestHostError::not_started)?;
        let status = channel.text_status();
        if !status.ready {
            return Err(GuestHostError::text_sync_not_ready(
                status
                    .blocker
                    .map(TextSyncBlocker::code)
                    .unwrap_or("not_bound"),
            ));
        }
        let data = channel
            .data
            .as_ref()
            .ok_or_else(|| GuestHostError::text_sync_not_ready("not_bound"))?;
        let mut state = lock(data);
        let queued = state
            .queue_host_text_checked(text, true)
            .map_err(|error| GuestHostError::text_sync_not_ready(error.code()))?;
        Ok(queued.offer.content_id)
    }

    /// 宿主显式发送图片；先校验 PNG/策略/焦点/权限，再进入有界附件传输。
    ///
    /// 返回附件传输标识（不是剪贴板内容标识）；提交后的引用与回执由来宾下一次
    /// Poll 推进，未确认前不得当作已应用。
    pub fn send_image(
        &self,
        machine: Uuid,
        name: &str,
        bytes: Vec<u8>,
    ) -> Result<Uuid, GuestHostError> {
        let channels = lock(&self.channels);
        let channel = channels
            .get(&machine)
            .ok_or_else(GuestHostError::not_started)?;
        let status = channel.image_status();
        if !status.ready {
            return Err(GuestHostError::image_sync_not_ready(
                status
                    .blocker
                    .map(TextSyncBlocker::code)
                    .unwrap_or("not_bound"),
            ));
        }
        let data = channel
            .data
            .as_ref()
            .ok_or_else(|| GuestHostError::image_sync_not_ready("not_bound"))?;
        let mut state = lock(data);
        let offer = state
            .queue_host_image_checked(name, bytes, true)
            .map_err(|error| GuestHostError::image_sync_not_ready(error.code()))?;
        Ok(offer.transfer_id)
    }

    /// 报告虚拟机窗口焦点；失焦会取消该机器滞留文本与图片。
    ///
    /// 焦点是全局事实，即使通道尚未启动也要记住（见 `text_focus`）：先选机器、
    /// 后启动通道、再等来宾连上，这条常见路径不应依赖界面重发。
    pub fn set_text_focus(&self, machine: Uuid, focused: bool) -> Result<usize, GuestHostError> {
        {
            let mut intent = lock(&self.text_focus);
            if focused {
                *intent = Some(machine);
            } else if *intent == Some(machine) {
                *intent = None;
            }
        }
        let channels = lock(&self.channels);
        let mut cancelled = 0usize;
        if focused {
            // 焦点是全局事实：即使目标机器还没有通道（未启动/未连接），也
            // 必须把其它所有已存在通道置为失焦，避免旧机器继续接收或读取
            // 剪贴板；目标机器没有通道时只保留服务层意图，待其启动后再聚焦。
            for (candidate, channel) in channels.iter() {
                let Some(data) = &channel.data else {
                    continue;
                };
                let wanted = *candidate == machine;
                cancelled = cancelled.saturating_add(
                    lock(data)
                        .set_text_focus(wanted)
                        .map_err(|error| GuestHostError::text_sync_failed(error.code()))?,
                );
            }
        } else if let Some(target) = channels.get(&machine)
            && let Some(data) = &target.data
        {
            cancelled = cancelled.saturating_add(
                lock(data)
                    .set_text_focus(false)
                    .map_err(|error| GuestHostError::text_sync_failed(error.code()))?,
            );
        }
        Ok(cancelled)
    }

    /// 系统锁屏/解锁：锁屏时取消所有通道的滞留文本。
    ///
    /// 锁屏是整机事件，不能只清理当前窗口；各通道没有数据面时跳过，不把
    /// “未启用文本”当成错误。
    pub fn set_system_locked(&self, locked: bool) -> Result<usize, GuestHostError> {
        let channels = lock(&self.channels);
        let mut cancelled = 0usize;
        for channel in channels.values() {
            let Some(data) = &channel.data else {
                continue;
            };
            cancelled = cancelled.saturating_add(
                lock(data)
                    .set_text_locked(locked)
                    .map_err(|error| GuestHostError::text_sync_failed(error.code()))?,
            );
        }
        Ok(cancelled)
    }

    /// 报告单台机器的锁屏状态；用于按机器隔离的验收/诊断入口。
    pub fn set_text_locked(&self, machine: Uuid, locked: bool) -> Result<usize, GuestHostError> {
        let channels = lock(&self.channels);
        let Some(channel) = channels.get(&machine) else {
            return Ok(0);
        };
        let Some(data) = &channel.data else {
            return Ok(0);
        };
        lock(data)
            .set_text_locked(locked)
            .map_err(|error| GuestHostError::text_sync_failed(error.code()))
    }

    /// 取消该机器全部滞留图片；返回实际取消数量。
    pub fn cancel_image_pending(&self, machine: Uuid) -> usize {
        let channels = lock(&self.channels);
        let Some(channel) = channels.get(&machine) else {
            return 0;
        };
        channel
            .data
            .as_ref()
            .map(|data| lock(data).cancel_image_pending())
            .unwrap_or(0)
    }

    /// 取消该机器全部滞留文本；返回实际取消数量。
    pub fn cancel_text_pending(&self, machine: Uuid) -> usize {
        let channels = lock(&self.channels);
        let Some(channel) = channels.get(&machine) else {
            return 0;
        };
        channel
            .data
            .as_ref()
            .map(|data| lock(data).cancel_text_pending())
            .unwrap_or(0)
    }

    /// 报告虚拟机暂停/恢复；暂停取消滞留文本并停止自动读取。
    pub fn set_text_suspended(
        &self,
        machine: Uuid,
        suspended: bool,
    ) -> Result<usize, GuestHostError> {
        let channels = lock(&self.channels);
        let Some(channel) = channels.get(&machine) else {
            return Ok(0);
        };
        let Some(data) = &channel.data else {
            return Ok(0);
        };
        lock(data)
            .set_text_suspended(suspended)
            .map_err(|error| GuestHostError::text_sync_failed(error.code()))
    }

    /// 轮询该机器当前绑定的系统剪贴板（文本与可选图片）；只有内容变化才
    /// 排入发送队列。界面只调用这一个 tick，避免两个轮询节奏互相覆盖。
    pub fn poll_local_text(&self, machine: Uuid) -> Result<bool, GuestHostError> {
        let channels = lock(&self.channels);
        let Some(channel) = channels.get(&machine) else {
            return Ok(false);
        };
        let Some(data) = &channel.data else {
            return Ok(false);
        };
        let mut state = lock(data);
        let text_queued = state
            .poll_local_text()
            .map(|queued| queued.is_some())
            .map_err(|error| GuestHostError::text_sync_not_ready(error.code()))?;
        // 图片未启用/未绑定时 poll_local_image 返回 Ok(None) 或 NotBound；不能
        // 让文本已成功时因为图片未配置把整个 tick 报错，但内容级错误需上报。
        let image_queued = match state.poll_local_image() {
            Ok(queued) => queued.is_some(),
            Err(taovm_transfer_session::TextSyncError::NotReady(
                TextSyncBlocker::NotBound | TextSyncBlocker::ImagesDisabled,
            )) => false,
            Err(error) => {
                return Err(GuestHostError::image_sync_not_ready(error.code()));
            }
        };
        Ok(text_queued || image_queued)
    }

    /// 单独轮询本地图片；验收与独立适配器路径使用。
    pub fn poll_local_image(&self, machine: Uuid) -> Result<bool, GuestHostError> {
        let channels = lock(&self.channels);
        let Some(channel) = channels.get(&machine) else {
            return Ok(false);
        };
        let Some(data) = &channel.data else {
            return Ok(false);
        };
        lock(data)
            .poll_local_image()
            .map(|queued| queued.is_some())
            .map_err(|error| GuestHostError::image_sync_not_ready(error.code()))
    }

    /// 执行面纯只读状态；不推进终端超时/状态机，仅读取当前快照。
    pub fn exec_status_read_only(&self, machine: Uuid) -> ExecStatusView {
        let plane = lock(&self.channels)
            .get(&machine)
            .and_then(|channel| channel.exec.clone());
        match plane {
            Some(plane) => plane.status_read_only(),
            None => ExecStatusView {
                enabled: self.settings.exec.is_some(),
                connected: false,
                session_id: None,
                host_generation: None,
                taken_over: false,
                queued: 0,
                live: 0,
                terminals: Vec::new(),
                last_error: None,
            },
        }
    }

    /// 执行面状态。
    ///
    /// 未配置执行面时返回 `enabled=false` 而不是错误：界面需要能展示“这台机器
    /// 没有开启来宾命令”，而不是把“未开启”渲染成一次失败。已配置但通道未启动
    /// 时 `enabled=true, connected=false`：能力在、只是还没有会话。
    pub fn exec_status(&self, machine: Uuid) -> ExecStatusView {
        let plane = lock(&self.channels)
            .get(&machine)
            .and_then(|channel| channel.exec.clone());
        match plane {
            Some(plane) => plane.status(),
            None => ExecStatusView {
                enabled: self.settings.exec.is_some(),
                connected: false,
                session_id: None,
                host_generation: None,
                taken_over: false,
                queued: 0,
                live: 0,
                terminals: Vec::new(),
                last_error: None,
            },
        }
    }

    /// 取一个终端的当前视图；终端不存在（已被淘汰/未知）时返回明确错误。
    pub fn exec_terminal(
        &self,
        machine: Uuid,
        terminal: Uuid,
    ) -> Result<TerminalView, GuestHostError> {
        let view = self
            .exec_plane(machine)?
            .view(terminal)
            .ok_or_else(|| GuestHostError::exec_rejected("exec_unknown_terminal"))?;
        Ok(view)
    }

    /// 取执行面；未配置或未运行时给出可区分的阻断。
    ///
    /// 两个错误码刻意分开：`exec_not_enabled` 是配置问题（用户需要去开开关），
    /// `exec_not_connected` 是时序问题（等 Tools 连上）。合成一个码会让用户
    /// 去改一个本来就对的设置。
    fn exec_plane(&self, machine: Uuid) -> Result<HostExecPlane, GuestHostError> {
        let channels = lock(&self.channels);
        let channel = channels.get(&machine).ok_or_else(|| {
            if self.settings.exec.is_some() {
                GuestHostError::exec_not_connected()
            } else {
                GuestHostError::exec_not_enabled()
            }
        })?;
        channel
            .exec
            .clone()
            .ok_or_else(GuestHostError::exec_not_enabled)
    }

    /// 受理一条属于 `owner`（控制面客户端 id）的结构化命令。
    pub fn exec_submit(
        &self,
        machine: Uuid,
        request: ExecRequest,
        owner: &str,
    ) -> Result<TerminalView, GuestHostError> {
        self.exec_plane(machine)?.submit(request, owner)
    }

    /// 写入终端 stdin；只有创建它的客户端可以写。
    pub fn exec_write(
        &self,
        machine: Uuid,
        terminal: Uuid,
        data: String,
        actor: &str,
    ) -> Result<(), GuestHostError> {
        self.exec_plane(machine)?.write(terminal, data, actor)
    }

    /// 关闭终端 stdin；只有创建它的客户端可以关。
    pub fn exec_close_input(
        &self,
        machine: Uuid,
        terminal: Uuid,
        actor: &str,
    ) -> Result<(), GuestHostError> {
        self.exec_plane(machine)?.close_input(terminal, actor)
    }

    /// 取消/关闭终端；`actor = None` 是用户级操作（接管/撤销）。
    pub fn exec_cancel(
        &self,
        machine: Uuid,
        terminal: Uuid,
        actor: Option<&str>,
    ) -> Result<(), GuestHostError> {
        self.exec_plane(machine)?.cancel(terminal, actor)
    }

    /// 用户接管：立即停止在跑的终端并拒绝新的提交。
    pub fn exec_takeover(&self, machine: Uuid) -> Result<usize, GuestHostError> {
        self.exec_plane(machine)?.takeover()
    }

    /// 结束接管。
    pub fn exec_resume(&self, machine: Uuid) -> Result<bool, GuestHostError> {
        Ok(self.exec_plane(machine)?.resume())
    }

    /// 停掉指定客户端的在跑终端；`None` 是用户接管（停全部并阻止新提交）。
    ///
    /// 用于撤销单个客户端授权：只停它自己创建的终端，其他客户端正在观察的
    /// 终端不受影响；用户接管才停全部。通道未启用/未运行时返回 0。
    pub fn exec_stop_client(&self, machine: Uuid, client: Option<&str>) -> usize {
        match self.exec_plane(machine) {
            Ok(plane) => plane.stop_client(client),
            Err(_) => 0,
        }
    }

    /// 增量读取终端输出。
    pub fn exec_output(
        &self,
        machine: Uuid,
        terminal: Uuid,
        after_seq: u64,
        max_chunks: usize,
    ) -> Result<OutputPage, GuestHostError> {
        self.exec_plane(machine)?
            .output(terminal, after_seq, max_chunks)
    }

    /// 最近的执行审计（已脱敏）。
    pub fn exec_audit(&self, machine: Uuid, limit: usize) -> Vec<AuditEntry> {
        match self.exec_plane(machine) {
            Ok(plane) => plane.audit(limit),
            Err(_) => Vec::new(),
        }
    }

    /// 文件面纯只读状态；不推进操作超时/状态机，仅读取当前快照。
    pub fn file_status_read_only(&self, machine: Uuid) -> FileStatusView {
        let plane = lock(&self.channels)
            .get(&machine)
            .and_then(|channel| channel.files.clone());
        match plane {
            Some(plane) => plane.status_read_only(),
            None => FileStatusView {
                enabled: self.settings.files.is_some(),
                connected: false,
                fence: None,
                queued: 0,
                live: 0,
                last_error: None,
            },
        }
    }

    /// 文件面状态；未配置/未启动时返回 enabled/connected 事实。
    pub fn file_status(&self, machine: Uuid) -> FileStatusView {
        let plane = lock(&self.channels)
            .get(&machine)
            .and_then(|channel| channel.files.clone());
        match plane {
            Some(plane) => plane.status(),
            None => FileStatusView {
                enabled: self.settings.files.is_some(),
                connected: false,
                fence: None,
                queued: 0,
                live: 0,
                last_error: None,
            },
        }
    }

    /// 取当前机器的文本/文件数据面；拖放只走已认证 P13 会话，不新建监听或共享。
    fn drop_data_plane(
        &self,
        machine: Uuid,
    ) -> Result<Arc<Mutex<HostTransferState>>, GuestHostError> {
        let channels = lock(&self.channels);
        let channel = channels.get(&machine).ok_or_else(|| {
            GuestHostError::new("drop_not_connected", "来宾尚未连接已配对 Tools")
                .with_hint("启动虚拟机并在来宾中运行已配对的 TaoVM Tools 后重试")
        })?;
        channel.data.clone().ok_or_else(|| {
            GuestHostError::new("drop_capability_missing", "数据通道未启用文件传输能力")
                .with_hint("宿主启用共享/文件数据面并确认来宾 Tools 已配置 transfer")
        })
    }

    /// 预检用户拖放的宿主文件并绑定来宾已公布的可写下载挂载。
    ///
    /// 这里只签发一次性源授权与返回预览，不启动传输；目录/链接/只读目标
    /// 都会在真正发送前得到稳定原因。宿主路径不会进入任何通道帧。
    pub fn drop_prepare(
        &self,
        machine: Uuid,
        job_id: Uuid,
        paths: &[std::path::PathBuf],
    ) -> Result<HostDropPreview, GuestHostError> {
        let data = self.drop_data_plane(machine)?;
        let mut state = lock(&data);
        state
            .prepare_host_drop(job_id, machine, paths)
            .map_err(|error| {
                let reason = match &error {
                    taovm_transfer::TransferError::AccessDenied { reason } => *reason,
                    _ => "",
                };
                if reason.contains("not connected") {
                    GuestHostError::new("drop_not_connected", "来宾尚未连接已配对 Tools")
                } else if reason.contains("no published writable") {
                    GuestHostError::new("drop_no_download_mount", "来宾没有公布可写的下载挂载")
                        .with_hint(
                            "在来宾 Tools 的 transfer 配置中提供可写 download_root 并重新连接",
                        )
                } else if reason.contains("read-only") {
                    GuestHostError::new(
                        "drop_download_mount_read_only",
                        "来宾公布的下载挂载是只读的，已拒绝传输",
                    )
                    .with_hint("来宾需要显式提供可写 download_root，而不是只读共享目录")
                } else if reason.contains("ambiguous") {
                    GuestHostError::new(
                        "drop_download_mount_ambiguous",
                        "来宾公布了多个可写挂载且未指定当前下载目录",
                    )
                    .with_hint("在来宾 Tools 中显式指定唯一的 download_root 后重新连接")
                } else if reason.contains("changed") || reason.contains("no longer available") {
                    GuestHostError::new(
                        "drop_download_mount_changed",
                        "来宾当前下载挂载已变化，请重新连接或重新拖入",
                    )
                    .with_hint("来宾 Tools 的 download_root 可能已替换，请重新连接后重试")
                } else if matches!(
                    error,
                    taovm_transfer::TransferError::UnsupportedCapability { .. }
                ) {
                    GuestHostError::new("drop_capability_missing", "双方未协商文件传输能力")
                        .with_hint("确认宿主与来宾 Tools 都启用了 transfer/file_transfer")
                } else {
                    GuestHostError::new("drop_rejected", error.code())
                }
            })
    }

    /// 用户确认后开始拖放上传；不等待传输完成，后续由来宾 Poll 驱动。
    pub fn drop_confirm(
        &self,
        machine: Uuid,
        job_id: Uuid,
    ) -> Result<HostDropProgress, GuestHostError> {
        let data = self.drop_data_plane(machine)?;
        let mut state = lock(&data);
        state
            .confirm_host_drop(job_id)
            .map_err(|error| match error {
                taovm_transfer::TransferError::TransferNotFound { .. } => {
                    GuestHostError::new("drop_not_found", "拖放作业不存在或已结束")
                }
                taovm_transfer::TransferError::AccessDenied { reason }
                    if reason.contains("read-only") =>
                {
                    GuestHostError::new(
                        "drop_download_mount_read_only",
                        "来宾公布的下载挂载是只读的，已拒绝传输",
                    )
                }
                taovm_transfer::TransferError::AccessDenied { reason }
                    if reason.contains("ambiguous") =>
                {
                    GuestHostError::new(
                        "drop_download_mount_ambiguous",
                        "来宾公布了多个可写挂载且未指定当前下载目录",
                    )
                }
                taovm_transfer::TransferError::AccessDenied { reason }
                    if reason.contains("changed") || reason.contains("no longer available") =>
                {
                    GuestHostError::new(
                        "drop_download_mount_changed",
                        "来宾当前下载挂载已变化，请重新连接或重新拖入",
                    )
                }
                taovm_transfer::TransferError::AccessDenied { .. } => {
                    GuestHostError::new("drop_no_download_mount", "来宾没有公布可写的下载挂载")
                }
                other => GuestHostError::new("drop_rejected", other.code()),
            })
    }

    /// 读取拖放进度或终态；供界面轮询，不改变状态。
    pub fn drop_progress(
        &self,
        machine: Uuid,
        job_id: Uuid,
    ) -> Result<HostDropProgress, GuestHostError> {
        let data = self.drop_data_plane(machine)?;
        let state = lock(&data);
        state
            .host_drop_progress(job_id)
            .ok_or_else(|| GuestHostError::new("drop_not_found", "拖放作业不存在或已结束"))
    }

    /// 取消拖放作业并通知来宾清理当前入站暂存。
    pub fn drop_cancel(
        &self,
        machine: Uuid,
        job_id: Uuid,
    ) -> Result<HostDropProgress, GuestHostError> {
        let data = self.drop_data_plane(machine)?;
        let mut state = lock(&data);
        state
            .cancel_host_drop(job_id)
            .ok_or_else(|| GuestHostError::new("drop_not_found", "拖放作业不存在或已结束"))
    }

    /// 界面关闭终态进度条目；运行中作业必须先取消。
    pub fn drop_dismiss(&self, machine: Uuid, job_id: Uuid) -> Result<(), GuestHostError> {
        let data = self.drop_data_plane(machine)?;
        let mut state = lock(&data);
        state
            .dismiss_host_drop(job_id)
            .map_err(|error| GuestHostError::new("drop_rejected", error.code()))
    }

    /// 取文件面；未配置/未连接给出可区分阻断。
    fn file_plane(&self, machine: Uuid) -> Result<HostFilePlane, GuestHostError> {
        let channels = lock(&self.channels);
        let channel = channels.get(&machine).ok_or_else(|| {
            if self.settings.files.is_some() {
                GuestHostError::file_not_connected()
            } else {
                GuestHostError::file_not_enabled()
            }
        })?;
        channel
            .files
            .clone()
            .ok_or_else(GuestHostError::file_not_enabled)
    }

    /// 提交一个来宾文件操作（不等待执行）；只用于底层测试与控制面异步测试。
    ///
    /// 兼容旧调用方的无票面等待只在此登记有界映射；新的拆分路径应使用
    /// [`Self::file_submit_with_cancel_ticket`]。
    pub fn file_submit(
        &self,
        machine: Uuid,
        request: FileRequest,
        owner: &str,
        timeout_ms: Option<u64>,
    ) -> Result<FileOperationView, GuestHostError> {
        let plane = self.file_plane(machine)?;
        let view = plane.submit(owner, request, timeout_ms)?;
        lock(&self.pending_files).insert(machine, view.operation, plane);
        Ok(view)
    }

    /// 同步执行一个来宾文件操作；超时/撤销/拒绝返回稳定错误码。
    pub fn file_execute(
        &self,
        machine: Uuid,
        request: FileRequest,
        owner: &str,
        timeout_ms: Option<u64>,
    ) -> Result<FileOutcome, GuestHostError> {
        self.file_plane(machine)?
            .execute(owner, request, timeout_ms)
    }

    /// 同步执行一个可被请求取消/撤销令牌中止的文件操作。
    pub fn file_execute_with_cancel(
        &self,
        machine: Uuid,
        request: FileRequest,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<FileOutcome, GuestHostError> {
        self.file_plane(machine)?
            .execute_with_cancel(owner, request, timeout_ms, cancel)
    }

    /// 提交一个文件操作并返回实际持有原文件面的等待票面；不等待来宾轮询。
    ///
    /// 这是拆分路径的主入口：票面直接持有原操作 id、所属机器与原文件面，等待
    /// 无需再按机器查找当前通道，也不会在后续提交时被全局表淘汰。策略闸门只在
    /// 调用本方法的短提交阶段持有，等待由调用方在闸门外完成。
    pub fn file_submit_with_cancel_ticket(
        &self,
        machine: Uuid,
        request: FileRequest,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<(FileOperationView, FileWaitTicket), GuestHostError> {
        let plane = self.file_plane(machine)?;
        let view = plane.submit_with_cancel(owner, request, timeout_ms, cancel)?;
        let ticket = FileWaitTicket {
            machine,
            operation: view.operation,
            plane,
        };
        Ok((view, ticket))
    }

    /// 提交一个文件操作并立即返回视图；兼容旧调用方，内部使用有界票面表。
    pub fn file_submit_with_cancel(
        &self,
        machine: Uuid,
        request: FileRequest,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<FileOperationView, GuestHostError> {
        let (view, ticket) =
            self.file_submit_with_cancel_ticket(machine, request, owner, timeout_ms, cancel)?;
        lock(&self.pending_files).insert(machine, view.operation, ticket.plane);
        Ok(view)
    }

    /// 等待拆分提交返回的票面；校验机器绑定并直接使用票面持有的原文件面。
    ///
    /// 跨机传入直接拒绝为 `file_invalid_state`，不触碰另一机器的会话/文件面；
    /// 原文件面已因停止/换代终止时按其真实终态返回 `file_outcome_unknown` 或
    /// `file_session_superseded`。
    pub fn file_wait_ticket(
        &self,
        machine: Uuid,
        ticket: FileWaitTicket,
        timeout_ms: Option<u64>,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<FileOutcome, GuestHostError> {
        if ticket.machine != machine {
            return Err(GuestHostError::file_rejected("file_invalid_state"));
        }
        let FileWaitTicket {
            operation, plane, ..
        } = ticket;
        plane.wait_for_cancel(operation, timeout_ms, cancel)
    }

    /// 等待旧无票面提交的终态；在策略闸门外阻塞，保留规则层的超时/取消语义。
    ///
    /// 兼容旧 API：按 `(machine, operation)` 从有界表取提交时捕获的原文件面；
    /// 新代码应使用 [`Self::file_submit_with_cancel_ticket`] + [`Self::file_wait_ticket`]。
    pub fn file_wait(
        &self,
        machine: Uuid,
        operation: Uuid,
        timeout_ms: Option<u64>,
        cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<FileOutcome, GuestHostError> {
        let captured = lock(&self.pending_files).take(machine, operation);
        let plane = match captured {
            Some(plane) => plane,
            None => self.file_plane(machine)?,
        };
        plane.wait_for_cancel(operation, timeout_ms, cancel)
    }

    /// 读取单个文件操作视图；不存在返回 `file_invalid_state`。
    pub fn file_operation(
        &self,
        machine: Uuid,
        operation: Uuid,
    ) -> Result<FileOperationView, GuestHostError> {
        self.file_plane(machine)?
            .operation(operation)
            .ok_or_else(|| GuestHostError::file_rejected("file_invalid_state"))
    }

    /// 停掉指定客户端（`None` 全部）的活跃文件操作；返回被停止数。
    pub fn file_stop_client(&self, machine: Uuid, client: Option<&str>) -> usize {
        match self.file_plane(machine) {
            Ok(plane) => plane.stop_client(client),
            Err(_) => 0,
        }
    }

    /// 离线状态：只读注册表，不绑定端口、不打开宿主权威。
    fn offline_status(&self, machine: Uuid) -> GuestHostStatus {
        let mut status = GuestHostStatus::stopped();
        // 端口不是秘密，也不需要宿主身份：离线时先读取它，互通页才能在
        // 通道未启动（甚至虚拟机未运行）时给出手抄所需的稳定端点。
        if let Ok(mut store) = self.stores.open(machine)
            && let Ok(Some(port)) = read_listener_port(&mut *store)
        {
            status.listener_port = Some(port);
            status.guest_endpoint = Some(guest_endpoint(port));
        }
        match self.open_registry(machine) {
            Ok(registry) => {
                status.paired_guests = registry
                    .guests()
                    .into_iter()
                    .map(paired_guest_view)
                    .collect();
            }
            Err(error) => {
                status.registry_error = Some(format!("{}（{}）", error.message(), error.code()));
            }
        }
        status
    }

    /// 打开持久注册表的离线视图；不需要运行秘密或宿主证书。
    fn open_registry(&self, machine: Uuid) -> Result<HostRegistryFile, GuestHostError> {
        let mut store = self.stores.open(machine).map_err(store_error)?;
        HostRegistryFile::open(&mut *store, machine)
            .map_err(|error| GuestHostError::registry_failed(error.code()))
    }

    /// 以本次运行会话的绑定启动普通直连通道。
    ///
    /// 幂等规则：同一机器、同一运行代次**且同一运行秘密**且监听正常时直接返回
    /// 现有状态，不清空配对窗口、不打断已建立会话。代次或秘密任一不同（旧库
    /// 恢复/引擎复用代次/真正的重启）都重建通道，因为旧的运行绑定已经无效。
    /// 该兼容入口默认 `Direct`；Ubuntu guestfwd 必须走显式传输模式入口，避免
    /// 停止通道后的重连从预绑定或配置猜测模式。
    pub fn start(
        &self,
        machine: Uuid,
        binding: RunBinding,
    ) -> Result<GuestHostStatus, GuestHostError> {
        self.start_with_text_policy(machine, binding, ClipboardPolicy::default(), &[])
    }

    /// 启动通道并使用调用方给出的文本方向策略与需要避开的宿主端口。
    ///
    /// `avoided_ports` 来自这台虚拟机已配置的宿主端口转发：固定端口与它们
    /// 互斥，否则下一次启动时转发预检会以“端口被占用”拒绝，而占用者正是
    /// TaoVM 自己的通道。
    ///
    /// 方向来自该机器的用户配置（关闭/单向/双向）；策略变化会让同代次的
    /// 现有通道重建，避免界面显示新方向而实际数据面仍用旧方向。
    pub fn start_with_text_policy(
        &self,
        machine: Uuid,
        binding: RunBinding,
        text_policy: ClipboardPolicy,
        avoided_ports: &[u16],
    ) -> Result<GuestHostStatus, GuestHostError> {
        self.start_with_shares(machine, binding, text_policy, &[], avoided_ports)
    }

    /// 启动普通直连通道并安装已由本地用户确认的共享目录记录。
    ///
    /// 共享能力只在 `GuestChannelSettings::shares` 显式配置时声明；记录为空
    /// 仍表示服务已启用但不共享任何目录。记录在监听建立前安装，失败即拒绝
    /// 启动，不会出现“界面显示共享已开启、来宾查询却访问失败”的半状态。
    /// 既有调用保持 `Direct` 语义；Ubuntu guestfwd 使用显式传输入口。
    pub fn start_with_shares(
        &self,
        machine: Uuid,
        binding: RunBinding,
        text_policy: ClipboardPolicy,
        shares: &[ShareRecord],
        avoided_ports: &[u16],
    ) -> Result<GuestHostStatus, GuestHostError> {
        self.start_with_shares_and_transport(
            machine,
            binding,
            text_policy,
            shares,
            avoided_ports,
            GuestChannelTransport::Direct,
        )
    }

    /// 以显式传输模式启动通道；仅需默认策略的测试夹具可走该入口。
    pub fn start_with_transport(
        &self,
        machine: Uuid,
        binding: RunBinding,
        transport: GuestChannelTransport,
    ) -> Result<GuestHostStatus, GuestHostError> {
        self.start_with_shares_and_transport(
            machine,
            binding,
            ClipboardPolicy::default(),
            &[],
            &[],
            transport,
        )
    }

    /// 启动通道并安装共享记录，同时按调用方给出的当前运行事实选择传输模式。
    ///
    /// 为什么模式必须由调用方在每次启动/重连时传入：停止通道只关闭监听与会话，
    /// 不能让服务把 guestfwd 当成永久属性；服务也不读取机器配置或界面状态。
    /// 停机、启动失败清理、新代次、普通直连与其它机器都必须自然回退 `Direct`。
    /// 已有同代次/同秘密通道若传输模式不同（例如登记刚被清除或新登记生效），
    /// 必须关闭并按新模式重建，不能复用旧模式及其准入上限。
    pub fn start_with_shares_and_transport(
        &self,
        machine: Uuid,
        binding: RunBinding,
        text_policy: ClipboardPolicy,
        shares: &[ShareRecord],
        avoided_ports: &[u16],
        transport: GuestChannelTransport,
    ) -> Result<GuestHostStatus, GuestHostError> {
        if machine.is_nil() {
            return Err(GuestHostError::invalid_input(
                "虚拟机 UUID 不能为空",
                "使用已保存的虚拟机记录",
            ));
        }
        let binding_digest = binding.digest();
        let expected_text_policy = self
            .settings
            .text_sync
            .as_ref()
            .map(|_| text_policy.clone());
        let text_ready_now = self
            .settings
            .text_sync
            .as_ref()
            .is_some_and(|text| text.readiness() == ClipboardReadiness::Ready);
        let image_ready_now = self.settings.text_sync.as_ref().is_some_and(|text| {
            text_policy.allow_images && text.image_readiness() == ClipboardReadiness::Ready
        });
        let shares_enabled = self.settings.shares.is_some();
        let expected_exec_policy = self.settings.exec.as_ref().map(|exec| exec.policy.clone());
        let files_settings = self.settings.files;
        let mut channels = lock(&self.channels);
        if let Some(existing) = channels.get(&machine) {
            let healthy = lock(&existing.listener_error).is_none()
                && existing.listener_addr.is_some()
                && existing.run_generation == binding.generation()
                && existing.binding_digest == binding_digest
                && existing.transport == transport
                && existing.text_policy == expected_text_policy
                // 执行策略变化（允许列表/限额）必须重建通道：不能让界面显示新的
                // 允许列表、实际仍在用旧的。
                && existing.exec_policy == expected_exec_policy
                && existing.files_settings == files_settings
                && existing.apps_relay.is_some() == self.apps_relay.is_some()
                // 启动时未授权、现在刚授权：旧的“无数据面”通道不能复用，
                // 否则界面永远停在 permission_required。
                && (expected_text_policy.is_none()
                    || existing.data.is_some()
                    || !(text_ready_now || image_ready_now))
                && (!shares_enabled || existing.data.is_some());
            if healthy {
                if shares_enabled {
                    let data = existing.data.as_ref().ok_or_else(|| {
                        GuestHostError::share_service_failed("data_plane_missing")
                    })?;
                    lock(data)
                        .install_share_records(shares)
                        .map_err(|error| GuestHostError::share_service_failed(error.code()))?;
                }
                return Ok(existing.status());
            }
        }
        if let Some(channel) = channels.remove(&machine) {
            channel.shutdown();
        }

        // 先接管启动前预绑定的端口；没有预留时才按旧路径自行取 owner 锁与
        // 绑定端口。传输模式只取本次显式参数，不能由预绑定是否存在推断：
        // 停止通道后的重连没有 prepared，但仍必须按受控运行事实恢复 guestfwd。
        let prepared = lock(&self.prepared).remove(&machine);
        let guestfwd_transport = transport == GuestChannelTransport::Guestfwd;
        let machine_root = self
            .settings
            .channel_root
            .join(machine.hyphenated().to_string());
        let (owner, prepared_listener) = match prepared {
            Some(prepared) => (prepared.owner, Some((prepared.listener, prepared.addr))),
            None => (ChannelOwnerLock::try_acquire(&machine_root)?, None),
        };
        let mut store = self.stores.open(machine).map_err(store_error)?;
        // 先确认注册表与身份槽的关系，再允许任何新建：`HostAuthority::open`
        // 会在身份槽缺失时生成新身份，这一步必须放在它之前。
        ensure_identity_recoverable(&mut *store, machine)?;
        let host_uuid = load_or_create_host_uuid(&mut *store)?;
        // P12i：固定端口在打开宿主权威之前确定。先绑定再写盘：写盘失败就
        // 放弃本次监听，不会留下“记录了一个自己没绑上的端口”。已存在的
        // 固定端口被占用时明确阻断，不换端口、不信任占用者。
        let persisted_port = read_listener_port(&mut *store)?;
        let (listener, prepared_addr, newly_selected_port) =
            match (prepared_listener, persisted_port) {
                (Some((listener, addr)), Some(port)) => {
                    if avoided_ports.contains(&port) {
                        return Err(GuestHostError::listener_port_conflicts_with_forward(port));
                    }
                    if addr.port() != port {
                        return Err(GuestHostError::listener_port_corrupt());
                    }
                    (listener, Some(addr), None)
                }
                (Some(_), None) => return Err(GuestHostError::listener_port_corrupt()),
                (None, Some(port)) => {
                    // 固定端口与用户配置的宿主端口转发互斥：不静默换端口。
                    if avoided_ports.contains(&port) {
                        return Err(GuestHostError::listener_port_conflicts_with_forward(port));
                    }
                    let listener =
                        TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map_err(|error| {
                            if error.kind() == std::io::ErrorKind::AddrInUse {
                                GuestHostError::listener_port_in_use(port)
                            } else {
                                GuestHostError::bind_failed()
                            }
                        })?;
                    (listener, None, None)
                }
                (None, None) => {
                    // 首次选取：跳过与转发冲突的端口，但不把候选写入状态；
                    // 尝试次数有界，避免与大量转发冲突时无限重选。
                    let mut bound = None;
                    for _ in 0..8 {
                        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                            .map_err(|_| GuestHostError::bind_failed())?;
                        let port = listener
                            .local_addr()
                            .map_err(|_| GuestHostError::bind_failed())?
                            .port();
                        if avoided_ports.contains(&port) {
                            drop(listener);
                            continue;
                        }
                        bound = Some((listener, Some(port)));
                        break;
                    }
                    let (listener, port) =
                        bound.ok_or(GuestHostError::listener_port_selection_conflicts())?;
                    (listener, None, port)
                }
            };
        let listener_addr = match prepared_addr {
            Some(addr) => addr,
            None => listener
                .local_addr()
                .map_err(|_| GuestHostError::bind_failed())?,
        };
        // 只接受本机回环：绑定时写死 LOCALHOST，这里再核对实际地址。
        if !listener_addr.ip().is_loopback() {
            return Err(GuestHostError::bind_failed());
        }
        if let Some(port) = newly_selected_port {
            write_listener_port(&mut *store, port)?;
        }
        listener
            .set_nonblocking(true)
            .map_err(|_| GuestHostError::bind_failed())?;

        let authority = HostAuthority::open(
            host_uuid,
            machine,
            binding.generation(),
            RunSecret::from_bytes(binding.secret_bytes()),
            store,
            self.settings.policy,
        )
        .map_err(|error| match error {
            ProtocolError::Store { .. } => GuestHostError::store_failed(),
            other => GuestHostError::open_failed(other.code()),
        })?;
        // 只有系统适配器现在就绪时才声明文本能力：权限未授予却先协商成功，
        // 会让界面把“协议已谈好”误当成“可以同步”。运行中权限被撤销时，
        // 数据面仍会拒绝写入并在状态里报告未就绪。
        let text_ready = self
            .settings
            .text_sync
            .as_ref()
            .is_some_and(|text| text.readiness() == ClipboardReadiness::Ready);
        // 图片能力与文本独立：既要用户开启图片、又要图片适配器就绪；未验证
        // 平台（例如 macOS 图片路径）的 image_readiness 为不可用，不会误声明。
        let image_ready = self.settings.text_sync.as_ref().is_some_and(|text| {
            text_policy.allow_images && text.image_readiness() == ClipboardReadiness::Ready
        });
        let mut optional = Vec::new();
        if text_ready {
            optional.push(Capability::ClipboardText);
        }
        if image_ready {
            optional.push(Capability::ClipboardImage);
            // 图片经文件传输面分块；只有真正声明图片能力时才把 FileTransfer
            // 纳入协商，避免缺少底层附件通道的半套能力。
            if !optional.contains(&Capability::FileTransfer) {
                optional.push(Capability::FileTransfer);
            }
        }
        if shares_enabled {
            optional.push(Capability::SharedFolders);
            if !optional.contains(&Capability::FileTransfer) {
                optional.push(Capability::FileTransfer);
            }
        }
        if self.settings.exec.is_some() {
            // 命令能力只在本机显式配置执行策略时才声明；与文本/共享能力合并成
            // 同一份协商声明（只能调一次 `with_capabilities`）。
            optional.push(Capability::GuestExec);
        }
        if self.settings.files.is_some() {
            // 来宾文件能力同样只在宿主显式启用时声明；具体可访问根仍由来宾
            // Tools 配置决定，宿主不持有任何根路径。
            optional.push(Capability::GuestFiles);
        }
        if self.apps_relay.is_some() {
            // 应用助手中继与文本/共享/命令共用同一条已认证连接；不另开监听。
            optional.push(Capability::Apps);
        }
        let authority = if optional.is_empty() {
            authority
        } else {
            authority
                .with_capabilities(CapabilityOffer::implemented().with_optional(&optional))
                .map_err(|error| GuestHostError::open_failed(error.code()))?
        };
        let data = if text_ready || image_ready || shares_enabled {
            Some(self.data_plane(machine, &text_policy, shares, text_ready, image_ready)?)
        } else {
            None
        };
        // 执行面在启动时就创建：即使还没有会话，也能提前暴露策略配置错误，
        // 而不是等到第一个命令被拒才发现允许列表写错。
        let exec = match &self.settings.exec {
            Some(settings) => Some(HostExecPlane::new(settings.policy.clone())?),
            None => None,
        };
        let files = self.settings.files.map(HostFilePlane::new);

        let stop = Arc::new(AtomicBool::new(false));
        let listener_error = Arc::new(Mutex::new(None));
        let monitor = Arc::new(Mutex::new(Monitor::default()));
        // 准入上限取协议策略；Ubuntu guestfwd 的单个 chardev 只允许一条持久
        // 连接（串行复用），因此单独收紧为 1，避免本机空闲连接占满 4 个槽位。
        let admission_limit = if guestfwd_transport {
            1
        } else {
            self.settings.policy.max_concurrent_connections
        };
        let admission = Admission::new(admission_limit);
        // 指纹来自即将装入通道的同一份宿主身份；在 `Arc` 包装前提取，避免
        // 从注册表或界面输入推断“宿主是谁”。
        let host_fingerprint = authority.identity().fingerprint().as_str().to_owned();
        let authority = Arc::new(authority);
        let accept = spawn_acceptor(
            listener,
            Arc::clone(&authority),
            Arc::clone(&stop),
            Arc::clone(&monitor),
            Arc::clone(&listener_error),
            Arc::clone(&admission),
            guestfwd_transport,
            DataPlanes {
                text: data.clone(),
                exec: exec.clone(),
                files: files.clone(),
                apps: self.apps_relay.clone(),
            },
        )?;
        let channel = Channel {
            host_uuid,
            host_fingerprint,
            run_generation: binding.generation(),
            transport,
            binding_digest,
            _owner: owner,
            authority,
            stop,
            listener_addr: Some(listener_addr),
            listener_error,
            #[cfg(test)]
            admission,
            accept: Some(accept),
            monitor,
            text_settings: self.settings.text_sync.clone().map(|mut settings| {
                settings.policy = text_policy;
                settings
            }),
            exec_policy: expected_exec_policy,
            exec,
            files,
            files_settings,
            apps_relay: self.apps_relay.clone(),
            data,
            text_policy: expected_text_policy,
        };
        let status = channel.status();
        channels.insert(machine, channel);
        Ok(status)
    }

    /// 开启（或重新生成）一次性配对窗口，返回给用户显示的配对码。
    ///
    /// 重新生成会立即作废上一个码；调用方必须是用户的显式动作。
    pub fn begin_pairing(&self, machine: Uuid) -> Result<PairingOffer, GuestHostError> {
        let channels = lock(&self.channels);
        let channel = channels
            .get(&machine)
            .ok_or_else(GuestHostError::not_started)?;
        if channel.listener_addr.is_none() || lock(&channel.listener_error).is_some() {
            return Err(GuestHostError::not_listening());
        }
        let token = PairingToken::generate()
            .map_err(|error| GuestHostError::pairing_failed(error.code()))?;
        let info = channel
            .authority
            .arm_pairing(token.clone())
            .map_err(|error| GuestHostError::pairing_failed(error.code()))?;
        Ok(PairingOffer {
            code_hex: token.to_hex(),
            expires_in_ms: info.expires_in_ms,
            attempts_left: info.attempts_left,
        })
    }

    /// 关闭当前配对窗口并丢弃内存中的凭证。
    pub fn cancel_pairing(&self, machine: Uuid) -> Result<(), GuestHostError> {
        let channels = lock(&self.channels);
        let channel = channels
            .get(&machine)
            .ok_or_else(GuestHostError::not_started)?;
        channel.authority.disarm_pairing();
        Ok(())
    }

    /// 批准当前一条续接请求（只能由本机用户在互通页显式操作）。
    ///
    /// 批准绑定目标机器、已配对身份、当前受控代次与这一条请求；有效期短、
    /// 只能被一次续接消费。控制面/CLI 不暴露该入口，避免隐式代批。
    pub fn approve_refresh(
        &self,
        machine: Uuid,
        request_id: Uuid,
    ) -> Result<GuestHostStatus, GuestHostError> {
        let channels = lock(&self.channels);
        let channel = channels
            .get(&machine)
            .ok_or_else(GuestHostError::not_started)?;
        channel
            .authority
            .approve_refresh(request_id)
            .map_err(|_| GuestHostError::refresh_request_unknown())?;
        Ok(channel.status())
    }

    /// 拒绝当前一条续接请求；对该请求终局，设备需要重新发起新的请求。
    pub fn reject_refresh(
        &self,
        machine: Uuid,
        request_id: Uuid,
    ) -> Result<GuestHostStatus, GuestHostError> {
        let channels = lock(&self.channels);
        let channel = channels
            .get(&machine)
            .ok_or_else(GuestHostError::not_started)?;
        channel
            .authority
            .reject_refresh(request_id)
            .map_err(|_| GuestHostError::refresh_request_unknown())?;
        Ok(channel.status())
    }

    /// 清除当前未批准的续接请求，让设备按自身退避重新发起（界面“重新请求”）。
    pub fn restart_refresh(
        &self,
        machine: Uuid,
        request_id: Uuid,
    ) -> Result<GuestHostStatus, GuestHostError> {
        let channels = lock(&self.channels);
        let channel = channels
            .get(&machine)
            .ok_or_else(GuestHostError::not_started)?;
        channel
            .authority
            .restart_refresh_request(request_id)
            .map_err(|_| GuestHostError::refresh_request_unknown())?;
        Ok(channel.status())
    }

    /// 撤销某个来宾指纹。返回是否确实移除了配对记录。
    ///
    /// 两条路径都写同一份持久注册表：
    /// - 通道运行中：通过 `HostAuthority` 的内存注册表撤销（先落盘后提交），
    ///   这样运行中的服务不会用旧内存覆盖变更；
    /// - 通道未启动：在 owner 锁内直接读写存储（离线撤销），因此应用重启后
    ///   仍可撤销，且与并发 `start` 互斥。
    pub fn revoke(&self, machine: Uuid, fingerprint: &str) -> Result<bool, GuestHostError> {
        let fingerprint = Fingerprint::from_hex(fingerprint).map_err(|_| {
            GuestHostError::invalid_input(
                "来宾指纹必须是 64 位小写十六进制",
                "指纹来自已配对记录列表，不要手工输入",
            )
        })?;
        let channels = lock(&self.channels);
        if let Some(channel) = channels.get(&machine) {
            let report = channel.authority.revoke(&fingerprint).map_err(|error| {
                if matches!(error, ProtocolError::IdentityUnknown) {
                    GuestHostError::revoke_failed("identity_unknown")
                } else {
                    GuestHostError::from_protocol(&error)
                }
            })?;
            // 撤销后立即清掉该机器数据面与滞留文本；即使 P12 关闭回调稍后才
            // 到达，也不能让旧排队的文本继续写入宿主剪贴板。
            if let Some(data) = &channel.data {
                let _ = lock(data).revoke_guest(machine);
            }
            return Ok(report.was_paired);
        }
        // 离线路径：与 start 使用同一把 owner 锁。另一个实例正在运行通道时
        // 拒绝离线写入，避免两边各自的注册表副本互相覆盖。
        let machine_root = self
            .settings
            .channel_root
            .join(machine.hyphenated().to_string());
        let _owner = ChannelOwnerLock::try_acquire(&machine_root)?;
        let mut store = self.stores.open(machine).map_err(store_error)?;
        let mut registry = HostRegistryFile::open(&mut *store, machine)
            .map_err(|error| GuestHostError::registry_failed(error.code()))?;
        let report = registry
            .revoke(&mut *store, &fingerprint)
            .map_err(|error| {
                if matches!(error, ProtocolError::IdentityUnknown) {
                    GuestHostError::revoke_failed("identity_unknown")
                } else {
                    GuestHostError::from_protocol(&error)
                }
            })?;
        Ok(report.was_paired)
    }

    /// 重置本机通道身份与配对注册表（用户确认后的破坏性操作）。
    ///
    /// 只删除本机的宿主身份与配对记录：来宾必须重新配对。它用于宿主身份
    /// 损坏、数据根被替换等无法自愈的情况，**不**降低任何认证要求——新的
    /// 身份仍需一次性凭证才能建立配对。通道运行中拒绝执行，必须先停止。
    pub fn reset_local_identity(&self, machine: Uuid) -> Result<GuestHostStatus, GuestHostError> {
        if machine.is_nil() {
            return Err(GuestHostError::invalid_input(
                "虚拟机 UUID 不能为空",
                "使用已保存的虚拟机记录",
            ));
        }
        let channels = lock(&self.channels);
        if channels.contains_key(&machine) || lock(&self.prepared).contains_key(&machine) {
            return Err(GuestHostError::reset_requires_stop());
        }
        let machine_root = self
            .settings
            .channel_root
            .join(machine.hyphenated().to_string());
        let _owner = ChannelOwnerLock::try_acquire(&machine_root)?;
        let mut store = self.stores.open(machine).map_err(store_error)?;
        // 重置必须清除**全部**本机通道状态，尤其是 UUID 槽：跨机/跨用户
        // 复制数据根后该槽无法解密，只删身份与注册表会让后续 start 卡在
        // `secure_store_failed`，而提示却要求“重新配对”。删除槽位不需要解密，
        // 所以即使密封数据已不可读，重置也能恢复可用状态。
        for slot in [
            guest_protocol::identity::identity_slot(guest_protocol::identity::IdentityRole::Host),
            HOST_UUID_SLOT,
            // 完整重置也清掉稳定端口：用户可能正是因为端口被占用才重置，
            // 保留它会让“重置后仍不能启动”变成第二个谜题。
            LISTENER_PORT_SLOT,
        ] {
            store
                .remove(slot)
                .map_err(|_| GuestHostError::reset_failed("identity_remove_failed"))?;
        }
        guest_protocol::host::HostRegistryFile::reset(&mut *store)
            .map_err(|error| GuestHostError::reset_failed(error.code()))?;
        Ok(self.offline_status(machine))
    }

    /// 重置本机固定回环端口；下次启动重新选取并持久化。
    ///
    /// 只在通道停止时允许（与重置身份共用 owner 锁）：换端口会改变来宾配置
    /// 里的端点，所以它必须是用户的显式动作，也不能在端口被占用时被自动
    /// 触发。重置后旧端口上的任何监听者都不会被当成这台机器的通道。
    pub fn reset_listener_port(&self, machine: Uuid) -> Result<GuestHostStatus, GuestHostError> {
        if machine.is_nil() {
            return Err(GuestHostError::invalid_input(
                "虚拟机 UUID 不能为空",
                "使用已保存的虚拟机记录",
            ));
        }
        {
            let channels = lock(&self.channels);
            if channels.contains_key(&machine) || lock(&self.prepared).contains_key(&machine) {
                return Err(GuestHostError::reset_requires_stop());
            }
        }
        let machine_root = self
            .settings
            .channel_root
            .join(machine.hyphenated().to_string());
        let _owner = ChannelOwnerLock::try_acquire(&machine_root)?;
        let mut store = self.stores.open(machine).map_err(store_error)?;
        store
            .remove(LISTENER_PORT_SLOT)
            .map_err(|_| GuestHostError::reset_failed("listener_port_remove_failed"))?;
        Ok(self.offline_status(machine))
    }

    /// 停止通道：关闭监听、退出会话线程、丢弃配对窗口。
    ///
    /// 不删除持久身份与配对记录；重新启动（同一运行会话）后它们仍然有效。
    /// 传输模式不缓存在服务里，重连时由调用方按当前受控运行事实重新显式选择。
    ///
    /// 本进程没有该通道时必须验证 owner 锁：否则第二个实例会把“别人的通道
    /// 仍在监听”报告成“已停止”。锁由持有通道的进程掌握，取不到就是
    /// `channel_busy`，不能伪装成功。
    pub fn stop(&self, machine: Uuid) -> Result<GuestHostStatus, GuestHostError> {
        let channel = lock(&self.channels).remove(&machine);
        // 预绑定监听没有授权，停止时一并释放；否则它会占着固定端口让
        // 下一次启动或离线重置被自己阻塞。
        lock(&self.prepared).remove(&machine);
        if let Some(channel) = channel {
            channel.shutdown();
            // 返回离线快照而不是空状态：固定端口是持久事实，界面停止后
            // 仍需要显示同一个端点，不能因为它“看起来像已停止”而丢掉。
            return Ok(self.offline_status(machine));
        }
        let machine_root = self
            .settings
            .channel_root
            .join(machine.hyphenated().to_string());
        // 从未启动过的机器没有任何文件：直接报告已停止，不为一次 stop 新建目录
        // 或锁文件。已启动过的机器才有 `channel.owner.lock`。
        if !machine_root.exists() {
            return Ok(GuestHostStatus::stopped());
        }
        let _owner = ChannelOwnerLock::try_acquire(&machine_root)?;
        Ok(self.offline_status(machine))
    }

    /// 仅当通道仍绑定到 `expected_generation` 时停止它。
    ///
    /// 查找、代次比较与移除在同一把 `channels` 锁内完成：`start` 替换或重建
    /// 通道也持同一把锁，所以“读到旧代次”与“移除”之间不可能插入新一代，
    /// 被移除的就是刚刚比较过的那条通道（实例）。代次不匹配或没有通道时
    /// 返回 `false`，不做任何修改。
    ///
    /// 线程 join 在锁外执行，避免为了一台机器的清理阻塞其他机器的状态查询。
    pub fn stop_if_generation(&self, machine: Uuid, expected_generation: u64) -> bool {
        // 比较与移除必须在同一个锁作用域内完成：`start` 也在这把锁里替换
        // 通道，因此中间不可能插入新一代。
        let mut channels = lock(&self.channels);
        let still_matches = channels
            .get(&machine)
            .is_some_and(|channel| channel.run_generation == expected_generation);
        let channel = if still_matches {
            channels.remove(&machine)
        } else {
            None
        };
        // 先释放锁再 join 线程，避免为了一台机器的清理阻塞其他机器。
        drop(channels);
        let Some(channel) = channel else {
            return false;
        };
        channel.shutdown();
        true
    }

    /// 停止所有通道；进程退出前调用。
    pub fn shutdown(&self) {
        let channels = {
            let mut guard = lock(&self.channels);
            std::mem::take(&mut *guard)
        };
        for (_, channel) in channels {
            channel.shutdown();
        }
        // 预绑定监听未授权但持有端口和 owner 锁，退出时同样释放。
        lock(&self.prepared).clear();
    }

    /// 当前是否正在为某台机器监听。
    pub fn is_listening(&self, machine: Uuid) -> bool {
        self.status(machine).is_listening()
    }

    /// 当前 TLS 完成前占用的准入槽位数（仅回归测试使用）。
    ///
    /// 不进入公开快照：界面关心的是“是否在监听/已连接”，准入计数是实现细节。
    #[cfg(test)]
    fn admitted_connections(&self, machine: Uuid) -> Option<usize> {
        lock(&self.channels)
            .get(&machine)
            .map(|channel| channel.admission.in_flight())
    }
}
impl Drop for GuestChannelService {
    /// 析构时尽力关闭监听与线程，避免测试或命令行进程遗留后台套接字。
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// 启动 accept 线程。
///
/// 线程在被置停止标志后退出，并 join 它创建的会话线程；会话线程的退出由
/// 协议层的轮询切片与超时保证，因此这里不需要额外的杀线程手段。
/// 线程创建失败必须作为启动错误返回：否则界面会显示"正在监听"而实际上
/// 没有任何线程接受连接。
#[allow(clippy::too_many_arguments)]
fn spawn_acceptor(
    listener: TcpListener,
    authority: Arc<HostAuthority>,
    stop: Arc<AtomicBool>,
    monitor: Arc<Mutex<Monitor>>,
    listener_error: Arc<Mutex<Option<String>>>,
    admission: Arc<Admission>,
    guestfwd: bool,
    planes: DataPlanes,
) -> Result<JoinHandle<()>, GuestHostError> {
    thread::Builder::new()
        .name("taovm-guest-accept".to_owned())
        .spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                // 先取准入槽位再 accept：达到上限时连接留在 backlog，由内核排队；
                // 来宾的握手会超时（可重试），不会创建无界线程。
                let Some(guard) = admission.try_acquire() else {
                    workers.retain(|handle| !handle.is_finished());
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                match listener.accept() {
                    Ok((tcp, _peer)) => {
                        workers.retain(|handle| !handle.is_finished());
                        let worker_authority = Arc::clone(&authority);
                        let worker_stop = Arc::clone(&stop);
                        let worker_monitor = Arc::clone(&monitor);
                        let worker_planes = planes.clone();
                        match thread::Builder::new()
                            .name("taovm-guest-serve".to_owned())
                            .spawn(move || {
                                // 槽位随 worker 一起释放；线程创建失败时闭包
                                // 被丢弃，守卫同样会归还槽位。
                                let _guard = guard;
                                serve_connection(
                                    worker_authority,
                                    tcp,
                                    worker_stop,
                                    worker_monitor,
                                    worker_planes,
                                    guestfwd,
                                );
                            }) {
                            Ok(handle) => workers.push(handle),
                            Err(_) => {
                                // 无法创建线程时立即关闭这条连接；不能悄悄排队，
                                // 否则界面会显示"正在连接"而实际没有任何处理者。
                                *lock(&listener_error) =
                                    Some("无法创建会话线程，已拒绝新连接".to_owned());
                            }
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        drop(guard);
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => {
                        *lock(&listener_error) = Some(format!("监听失败：{}", error.kind()));
                        drop(guard);
                        break;
                    }
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        })
        .map_err(|_| {
            GuestHostError::new("channel_thread_failed", "无法创建通道监听线程")
                .with_hint("查看系统资源与安全软件限制后重试")
        })
}

/// 未使用的空闲等待常量：测试辅助的超时统一放这里，避免各用例硬编码不一致。
#[cfg(test)]
const TEST_WAIT: Duration = Duration::from_secs(8);

/// 轮询等待某个条件成立；只用在本进程内的线程状态观察上。
#[cfg(test)]
fn wait_until(label: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + TEST_WAIT;
    while Instant::now() < deadline {
        if condition() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for {label}");
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use guest_protocol::capability::{Capability, CapabilityOffer};
    use guest_protocol::guest::{GuestClient, GuestSession};
    use guest_protocol::identity::{Identity, IdentityRole, PeerIdentity};
    use guest_protocol::secure_store::{MemorySecureStore, StoreError};
    use guest_protocol::session::HeartbeatPolicy;
    use std::path::PathBuf;
    use taovm_transfer::{AttachmentKind, ClipboardDirection, FileName, RejectReason, SendOutcome};
    use taovm_transfer_session::{
        GuestAck, GuestRequest, GuestTransferSession, HostAction, HostReply, ImageSync,
        InMemoryTextClipboard, TextSync, shared_text_clipboard,
    };
    use tempfile::TempDir;
    // P16：来宾命令的执行器是脚本化固定夹具，绝不在宿主上派生真实进程。
    use super::FileOutcome as GuestFileOutcome;
    use taovm_guest_exec::scripted::{ScriptedRunner, ScriptedScript};
    use taovm_guest_exec::{
        ExecDirective, ExecFence, ExecMode, ExecPolicy, ExecRequest, GuestExecHost, TerminalPhase,
        TerminalView, encode_poll,
    };
    use taovm_guest_files::{
        FileDirective as GuestFileDirective, FileFence as GuestFileFence,
        FileRequest as GuestFileRequest, FileRootAccess as GuestFileRootAccess, GuestFileHost,
        GuestFileRoot, encode_poll as encode_file_poll,
    };

    /// 预留与运行授权必须共用身份；已有身份也不能掩盖损坏的注册表。
    #[test]
    fn macos_bootstrap_identity_is_stable_and_rejects_corrupt_registry() {
        let machine = Uuid::new_v4();
        let mut store = MemorySecureStore::new();
        let first = bootstrap_host_fingerprint(&mut store, machine).unwrap();
        assert_eq!(
            first,
            bootstrap_host_fingerprint(&mut store, machine).unwrap()
        );
        let host_uuid = load_or_create_host_uuid(&mut store).unwrap();
        let identity = load_or_create_identity(&mut store, IdentityRole::Host, host_uuid).unwrap();
        assert_eq!(first, identity.fingerprint().as_str());
        assert!(
            HostRegistryFile::open(&mut store, machine)
                .unwrap()
                .guests()
                .is_empty()
        );
        store.put("pairing.host.v1", b"invalid registry").unwrap();
        assert!(bootstrap_host_fingerprint(&mut store, machine).is_err());
    }

    /// 指纹读取失败后释放回环监听和 owner 锁，修复注册表后沿用包内固定端口。
    #[test]
    fn macos_bootstrap_releases_listener_when_fingerprint_fails() {
        let stores = Arc::new(MemoryStores::default());
        let machine = Uuid::new_v4();
        let handle = stores.handle(machine);
        let fingerprint = {
            let mut store = lock(&handle);
            let fingerprint = bootstrap_host_fingerprint(&mut *store, machine).unwrap();
            store.put("pairing.host.v1", b"invalid registry").unwrap();
            fingerprint
        };
        let service = service_with("macos-bootstrap-release", stores);
        assert!(service.prepare_macos_bootstrap(machine, &[]).is_err());
        let port = read_listener_port(&mut *lock(&handle)).unwrap().unwrap();
        assert!(!lock(&service.prepared).contains_key(&machine));
        lock(&handle).remove("pairing.host.v1").unwrap();
        assert_eq!(
            service.prepare_macos_bootstrap(machine, &[]).unwrap(),
            (fingerprint, port)
        );
    }

    /// 对端指纹文本；只用于断言配对记录与连接行指向同一身份。
    fn peer_fingerprint(peer: &PeerIdentity) -> String {
        peer.fingerprint.as_str().to_owned()
    }

    /// 进程内安全存储工厂：测试不碰 DPAPI、也不写用户目录。
    #[derive(Clone, Default)]
    struct MemoryStores {
        inner: Arc<Mutex<BTreeMap<Uuid, Arc<Mutex<MemorySecureStore>>>>>,
    }

    /// 单个槽位的句柄，实现 `SecureStore` 以便交给协议层。
    struct MemoryStoreHandle {
        inner: Arc<Mutex<MemorySecureStore>>,
    }

    impl SecureStore for MemoryStoreHandle {
        fn get(&mut self, slot: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, StoreError> {
            lock(&self.inner).get(slot)
        }

        fn put(&mut self, slot: &str, value: &[u8]) -> Result<(), StoreError> {
            lock(&self.inner).put(slot, value)
        }

        fn remove(&mut self, slot: &str) -> Result<(), StoreError> {
            lock(&self.inner).remove(slot)
        }
    }

    impl MemoryStores {
        /// 取某台机器的共享存储句柄；测试包装器也用它。
        fn handle(&self, machine: Uuid) -> Arc<Mutex<MemorySecureStore>> {
            let mut guard = lock(&self.inner);
            guard
                .entry(machine)
                .or_insert_with(|| Arc::new(Mutex::new(MemorySecureStore::new())))
                .clone()
        }
    }

    impl SecretStoreFactory for MemoryStores {
        fn open(&self, machine: Uuid) -> Result<Box<dyn SecureStore>, StoreError> {
            Ok(Box::new(MemoryStoreHandle {
                inner: self.handle(machine),
            }))
        }
    }

    /// 模拟“数据根来自另一台机器/另一 Windows 用户”：UUID 槽读取返回
    /// `Decrypt`；删除该槽位后恢复正常（真实 DPAPI 删除文件后即如此）。
    struct CorruptUuidStores {
        inner: MemoryStores,
        corrupt: Arc<Mutex<bool>>,
    }

    impl CorruptUuidStores {
        fn new() -> Self {
            Self {
                inner: MemoryStores::default(),
                corrupt: Arc::new(Mutex::new(true)),
            }
        }
    }

    struct CorruptUuidHandle {
        inner: Arc<Mutex<MemorySecureStore>>,
        corrupt: Arc<Mutex<bool>>,
    }

    impl SecureStore for CorruptUuidHandle {
        fn get(&mut self, slot: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, StoreError> {
            if slot == HOST_UUID_SLOT && *lock(&self.corrupt) {
                return Err(StoreError::Decrypt);
            }
            lock(&self.inner).get(slot)
        }

        fn put(&mut self, slot: &str, value: &[u8]) -> Result<(), StoreError> {
            if slot == HOST_UUID_SLOT {
                *lock(&self.corrupt) = false;
            }
            lock(&self.inner).put(slot, value)
        }

        fn remove(&mut self, slot: &str) -> Result<(), StoreError> {
            if slot == HOST_UUID_SLOT {
                *lock(&self.corrupt) = false;
            }
            lock(&self.inner).remove(slot)
        }
    }

    impl SecretStoreFactory for CorruptUuidStores {
        fn open(&self, machine: Uuid) -> Result<Box<dyn SecureStore>, StoreError> {
            Ok(Box::new(CorruptUuidHandle {
                inner: self.inner.handle(machine),
                corrupt: Arc::clone(&self.corrupt),
            }))
        }
    }

    /// 永远报告"平台无安全存储"的工厂，用于验证阻断路径。
    struct UnsupportedStores;

    impl SecretStoreFactory for UnsupportedStores {
        fn open(&self, _machine: Uuid) -> Result<Box<dyn SecureStore>, StoreError> {
            Err(StoreError::Io {
                kind: std::io::ErrorKind::Unsupported,
            })
        }
    }

    /// 测试通道根目录；服务本身不使用它（存储由工厂提供），但设置必须真实。
    fn channel_root(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("taovm-guest-host-{label}-{}", Uuid::new_v4()))
    }

    /// 测试通道设置：同一个值可被两个服务实例共享（模拟重启/第二个实例）。
    ///
    /// 普通集成用例没有独立的心跳泵，必须使用产品默认的 5s/15s 心跳；把超时压成
    /// 400ms 会让 CI 调度抖动在数据面初始化期间误关会话，进而把正常的超时清理
    /// 误报成绑定竞态。需要短 deadline 的用例应在各自 settings 中显式覆盖。
    fn settings(label: &str) -> GuestChannelSettings {
        GuestChannelSettings {
            channel_root: channel_root(label),
            policy: ChannelPolicy::DEFAULT,
            text_sync: None,
            shares: None,
            exec: None,
            files: None,
        }
    }

    /// 以显式设置构造服务。
    fn service_with_settings(
        settings: GuestChannelSettings,
        stores: Arc<dyn SecretStoreFactory>,
    ) -> GuestChannelService {
        GuestChannelService::new(settings, stores).unwrap()
    }

    /// 构造服务；使用默认策略，与产品一致。
    fn service_with(label: &str, stores: Arc<dyn SecretStoreFactory>) -> GuestChannelService {
        service_with_settings(settings(label), stores)
    }

    /// 来宾客户端（进程内），使用与宿主相同的运行秘密才能通过运行绑定。
    fn guest(
        target: Uuid,
        addr: SocketAddr,
        generation_secret: [u8; 32],
        optional: &[Capability],
    ) -> GuestClient {
        let identity = Identity::generate(IdentityRole::Guest, target).unwrap();
        let mut client = GuestClient::new(
            identity,
            Box::new(MemorySecureStore::new()),
            addr,
            test_policy(),
        )
        .unwrap()
        .with_run_secret(RunSecret::from_bytes(generation_secret));
        let offer = CapabilityOffer::implemented().with_optional(optional);
        client.set_capabilities(offer).unwrap();
        client
    }

    /// 来宾侧测试策略：与宿主使用同一份产品默认心跳，避免两端协商出不同的
    /// 活性假设；短超时只属于显式构造 policy 的 deadline 回归用例。
    fn test_policy() -> ChannelPolicy {
        ChannelPolicy::DEFAULT
    }

    /// 无心跳泵的通用夹具不得重新引入初始化期间的短超时；显式 deadline
    /// 用例仍通过各自的 `ChannelPolicy` 覆盖，而不是修改这份公共默认值。
    #[test]
    fn unpumped_integration_fixtures_keep_product_heartbeat_policy() {
        assert_eq!(
            settings("heartbeat-policy").policy.heartbeat,
            HeartbeatPolicy::DEFAULT
        );
        assert_eq!(test_policy().heartbeat, HeartbeatPolicy::DEFAULT);
    }

    /// 来宾的持久存储；多个客户端共享它才能模拟“重启后同一身份”。
    fn guest_store() -> Arc<Mutex<MemorySecureStore>> {
        Arc::new(Mutex::new(MemorySecureStore::new()))
    }

    /// 用同一持久存储打开来宾客户端：身份从存储加载，配对记录保留。
    ///
    /// 只有这样才能验证“同代次换秘密”与“重启后仍已配对”这类真实语义；
    /// 每次新建身份会掩盖旧绑定被复用的问题。
    fn guest_from(
        store: &Arc<Mutex<MemorySecureStore>>,
        target: Uuid,
        addr: SocketAddr,
        generation_secret: [u8; 32],
    ) -> GuestClient {
        let mut handle = MemoryStoreHandle {
            inner: Arc::clone(store),
        };
        let identity = guest_protocol::identity::load_or_create_identity(
            &mut handle,
            IdentityRole::Guest,
            target,
        )
        .unwrap();
        GuestClient::new(identity, Box::new(handle), addr, test_policy())
            .unwrap()
            .with_run_secret(RunSecret::from_bytes(generation_secret))
    }

    /// 首次配对前的来宾：没有运行秘密，只有持久身份。
    ///
    /// 凭据必须由产品通道的配对确认交付；预置秘密会掩盖适配器/协议之间
    /// 的交接断点。
    fn guest_from_unseeded(
        store: &Arc<Mutex<MemorySecureStore>>,
        target: Uuid,
        addr: SocketAddr,
    ) -> GuestClient {
        let mut handle = MemoryStoreHandle {
            inner: Arc::clone(store),
        };
        let identity = guest_protocol::identity::load_or_create_identity(
            &mut handle,
            IdentityRole::Guest,
            target,
        )
        .unwrap();
        GuestClient::new(identity, Box::new(handle), addr, test_policy()).unwrap()
    }

    /// 启动通道并取出监听地址；失败直接用 panic 给出明确原因。
    fn listening(service: &GuestChannelService, machine: Uuid, binding: RunBinding) -> SocketAddr {
        let status = service.start(machine, binding).unwrap();
        match status.listener {
            ListenerState::Listening(addr) => addr,
            other => panic!("expected listening, got {other:?}"),
        }
    }

    /// 按 Ubuntu Continue 的真实顺序先预绑定固定端口再显式以 guestfwd 启动。
    fn listening_guestfwd(
        service: &GuestChannelService,
        machine: Uuid,
        binding: RunBinding,
    ) -> SocketAddr {
        let port = service.prepare_listener(machine, &[]).unwrap();
        let status = service
            .start_with_transport(machine, binding, GuestChannelTransport::Guestfwd)
            .unwrap();
        match status.listener {
            ListenerState::Listening(addr) => {
                assert_eq!(addr.port(), port);
                addr
            }
            other => panic!("expected listening, got {other:?}"),
        }
    }

    /// 读取当前运行通道的传输模式，供路由回归直接断言，不经过任何界面推断。
    fn live_transport(
        service: &GuestChannelService,
        machine: Uuid,
    ) -> Option<GuestChannelTransport> {
        lock(&service.channels)
            .get(&machine)
            .map(|channel| channel.transport)
    }

    /// 读取当前运行通道的准入上限；guestfwd 必须为 1，直连保持协议策略值。
    fn live_admission_limit(service: &GuestChannelService, machine: Uuid) -> Option<usize> {
        lock(&service.channels)
            .get(&machine)
            .map(|channel| channel.admission.limit)
    }

    /// 从配对码还原协议令牌；同时验证展示用分隔符不影响规范形式。
    fn token_from(offer: &PairingOffer) -> PairingToken {
        assert_eq!(offer.code_hex.len(), 64);
        assert!(offer.code_hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
        PairingToken::from_hex(&offer.code_hex).unwrap()
    }

    /// 运行秘密来自系统 CSPRNG：长度正确，两次调用不相同。
    #[test]
    fn run_secret_generation_uses_fresh_randomness() {
        let first = generate_run_secret().unwrap();
        let second = generate_run_secret().unwrap();
        assert_eq!(first.len(), 32);
        assert_ne!(first, second);
    }

    #[test]
    fn pairing_offer_groups_without_changing_the_secret() {
        let offer = PairingOffer {
            code_hex: "abcdef0123456789".repeat(4),
            expires_in_ms: 1,
            attempts_left: 1,
        };
        let grouped = offer.grouped();
        assert!(grouped.contains('-'));
        assert_eq!(grouped.replace('-', ""), offer.code_hex);
        // 调试输出不得包含配对码本体。
        let rendered = format!("{offer:?}");
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains("abcdef"));
    }

    #[test]
    fn start_binds_loopback_and_reports_generation() {
        let service = service_with("loopback", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [7u8; 32];
        let status = service
            .start(machine, RunBinding::new(4, secret).unwrap())
            .unwrap();
        let ListenerState::Listening(addr) = status.listener else {
            panic!("expected a listening channel, got {:?}", status.listener);
        };
        assert!(addr.ip().is_loopback(), "listener must stay on loopback");
        assert_eq!(status.run_generation, Some(4));
        assert!(status.host_uuid.is_some());
        let fingerprint = status
            .host_fingerprint
            .clone()
            .expect("a running channel must expose the host fingerprint");
        assert_eq!(fingerprint.len(), 64);
        assert!(fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(status.paired_guests.is_empty());
        assert!(status.pairing.is_none());
        // 未开启窗口时不允许未知证书进入握手。
        service.stop(machine).unwrap();
    }

    #[test]
    fn unsupported_platform_store_blocks_start() {
        let service = service_with("nostore", Arc::new(UnsupportedStores));
        let error = service
            .start(Uuid::new_v4(), RunBinding::new(1, [1u8; 32]).unwrap())
            .unwrap_err();
        assert_eq!(error.code(), "secure_store_unavailable");
        assert!(service.status(Uuid::new_v4()).paired_guests.is_empty());
    }

    /// 产品的首次配对路径：来宾没有运行秘密，凭据由适配器的通道交付。
    ///
    /// 这是 P12e 的产品级断言：不只是协议库自测，而是经过 `GuestChannelService`
    /// 的真实回环监听、平台存储抽象与配对窗口。
    #[test]
    fn first_pairing_through_the_service_hands_off_the_run_credential() {
        let service = service_with("handoff", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let addr = listening(&service, machine, RunBinding::new(1, [0x5au8; 32]).unwrap());
        let offer = service.begin_pairing(machine).unwrap();
        let store = guest_store();
        let mut client = guest_from_unseeded(&store, machine, addr);
        assert!(!client.has_run_credential());

        client.pair(&token_from(&offer)).unwrap();
        assert!(client.has_run_credential());
        assert_eq!(client.run_credential_generation(), Some(1));
        let mut session = client.open_session().unwrap();
        session.run_heartbeats(1).unwrap();
        assert_eq!(service.status(machine).paired_guests.len(), 1);

        // 新进程只有配对记录，没有凭据；必须重新走一次配对码。
        let mut restarted = guest_from_unseeded(&store, machine, addr);
        assert_eq!(
            restarted.open_session().unwrap_err().code(),
            "run_credential_missing"
        );
    }

    #[test]
    fn pairing_grants_identity_and_connection_reports_capabilities() {
        let stores = Arc::new(MemoryStores::default());
        let service = service_with("pair", stores.clone());
        let machine = Uuid::new_v4();
        let secret = [9u8; 32];
        let status = service
            .start(machine, RunBinding::new(2, secret).unwrap())
            .unwrap();
        let addr = match status.listener {
            ListenerState::Listening(addr) => addr,
            other => panic!("expected listening, got {other:?}"),
        };

        // 未开窗口时未知身份无法完成 TLS：身份未固定就不接受。
        // 宿主必须把拒绝原因记录下来，而不是静默丢弃连接。
        let mut unpaired = guest(
            machine,
            addr,
            secret,
            &[Capability::ClipboardText, Capability::FileTransfer],
        );
        let denied = unpaired.pair(&PairingToken::generate().unwrap());
        assert!(denied.is_err(), "untrusted peer must not pair");
        wait_until("denial recorded", || {
            service.status(machine).last_failure.is_some()
        });
        assert_eq!(
            service.status(machine).last_failure.unwrap().code,
            "secure_channel_failed"
        );

        // 用户主动开始配对，得到一次性码。
        let offer = service.begin_pairing(machine).unwrap();
        assert!(service.status(machine).pairing.is_some());
        unpaired.pair(&token_from(&offer)).unwrap();
        let paired = service.status(machine);
        assert!(paired.pairing.is_none(), "token must be consumed");
        assert_eq!(paired.paired_guests.len(), 1);
        // 互通页展示的宿主指纹必须就是来宾配对记录里固定下来的那一枚。
        assert_eq!(
            paired.host_fingerprint.as_deref(),
            Some(
                unpaired
                    .paired_host()
                    .expect("the guest must keep the paired host record")
                    .host
                    .fingerprint
                    .as_str()
            )
        );
        assert_eq!(paired.paired_guests[0].machine_uuid, machine);
        assert_eq!(
            paired.paired_guests[0].fingerprint,
            peer_fingerprint(&unpaired.identity().peer_identity())
        );

        // 已配对来宾建立会话；界面必须看到这一条连接的协商结果。
        let mut session = unpaired.open_session().unwrap();
        wait_until("session opened", || {
            service
                .status(machine)
                .session
                .as_ref()
                .is_some_and(|session| session.is_open())
        });
        let live = service.status(machine).session.unwrap();
        // 用协议库的当前版本断言，避免每次次版本变化都手改一个数字。
        assert_eq!(
            (live.protocol_major, live.protocol_minor),
            (
                guest_protocol::version::CURRENT_VERSION.major,
                guest_protocol::version::CURRENT_VERSION.minor
            )
        );
        assert_eq!(
            live.capabilities,
            Capability::CORE
                .iter()
                .map(|capability| capability.as_str().to_owned())
                .collect::<Vec<_>>()
        );
        assert_eq!(live.peer_machine_uuid, machine);
        assert!(live.close_reason.is_none());
        session.ping(1).unwrap();
        session.wait_pong(1).unwrap();
        session.close().unwrap();

        wait_until("session closed", || {
            service
                .status(machine)
                .session
                .as_ref()
                .is_some_and(|session| session.closed_at_unix_ms.is_some())
        });
        let closed = service.status(machine).session.unwrap();
        assert_eq!(closed.close_reason, Some("client_closed"));
        assert!(closed.heartbeats >= 1);
    }

    #[test]
    fn guest_cannot_negotiate_transfer_capabilities_before_p13() {
        let service = service_with("nocaps", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [3u8; 32];
        let addr = match service
            .start(machine, RunBinding::new(1, secret).unwrap())
            .unwrap()
            .listener
        {
            ListenerState::Listening(addr) => addr,
            other => panic!("expected listening, got {other:?}"),
        };
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(
            machine,
            addr,
            secret,
            &[Capability::ClipboardText, Capability::FileTransfer],
        );
        client.pair(&token_from(&offer)).unwrap();
        let session = client
            .open_session()
            .expect("core capabilities still negotiate");
        assert!(
            !session
                .capabilities()
                .iter()
                .any(|name| name == "clipboard_text" || name == "file_transfer"),
            "host must not advertise transfer capabilities: {:?}",
            session.capabilities()
        );
    }

    /// 配对不再要求来宾预先持有本次运行秘密：授权来自一次性凭证。
    ///
    /// P12e 之前配对 Hello 必须带当前运行秘密，而无 SSH 的首次配对没有这条
    /// 投递路径。现在旧秘密的来宾也能完成配对，但确认帧会把它替换成**当前**
    /// 运行凭据；旧秘密本身仍然不能建立会话（由同代次换秘密的用例覆盖）。
    #[test]
    fn pairing_replaces_a_stale_run_secret_with_the_current_credential() {
        let service = service_with("runbinding", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let host_secret = [5u8; 32];
        let addr = match service
            .start(machine, RunBinding::new(1, host_secret).unwrap())
            .unwrap()
            .listener
        {
            ListenerState::Listening(addr) => addr,
            other => panic!("expected listening, got {other:?}"),
        };
        let offer = service.begin_pairing(machine).unwrap();
        let mut stale = guest(machine, addr, [6u8; 32], &[]);
        stale.pair(&token_from(&offer)).unwrap();
        assert_eq!(stale.run_credential_generation(), Some(1));

        // 配对之后用的是宿主当前秘密，而不是启动时那个错误值。
        let mut session = stale.open_session().unwrap();
        session.run_heartbeats(1).unwrap();
        assert_eq!(service.status(machine).paired_guests.len(), 1);
        assert!(service.status(machine).last_failure.is_none());
    }

    #[test]
    fn revoke_closes_session_and_blocks_reconnect() {
        let service = service_with("revoke", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [11u8; 32];
        let addr = match service
            .start(machine, RunBinding::new(1, secret).unwrap())
            .unwrap()
            .listener
        {
            ListenerState::Listening(addr) => addr,
            other => panic!("expected listening, got {other:?}"),
        };
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(machine, addr, secret, &[]);
        client.pair(&token_from(&offer)).unwrap();
        let fingerprint = peer_fingerprint(&client.identity().peer_identity());
        let mut session = client.open_session().unwrap();
        session.ping(1).unwrap();
        session.wait_pong(1).unwrap();

        assert!(service.revoke(machine, &fingerprint).unwrap());
        wait_until("revoked session closed", || {
            service
                .status(machine)
                .session
                .as_ref()
                .is_some_and(|session| session.close_reason == Some("revoked"))
        });
        assert!(service.status(machine).paired_guests.is_empty());

        // 同一个来宾不能重新建立会话；已撤销指纹仍可完成 TLS，以便返回
        // 明确原因，而不是被当成网络故障。
        let error = client.open_session().unwrap_err();
        assert_eq!(error.code(), "identity_revoked");
        // 重新配对需要新的窗口与用户确认；同一密钥重新配对会清除撤销标记。
        let second = service.begin_pairing(machine).unwrap();
        client.pair(&token_from(&second)).unwrap();
        assert_eq!(service.status(machine).paired_guests.len(), 1);
    }

    #[test]
    fn stop_closes_listener_and_start_is_idempotent() {
        let service = service_with("stop", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [13u8; 32];
        let first = service
            .start(machine, RunBinding::new(1, secret).unwrap())
            .unwrap();
        let ListenerState::Listening(addr) = first.listener else {
            panic!("expected listening");
        };
        service.begin_pairing(machine).unwrap();
        let again = service
            .start(machine, RunBinding::new(1, secret).unwrap())
            .unwrap();
        assert_eq!(again.listener, ListenerState::Listening(addr));
        assert!(again.pairing.is_some(), "idempotent start keeps the window");

        service.stop(machine).unwrap();
        let stopped = service.stop(machine).unwrap();
        assert_eq!(stopped.listener_port, Some(addr.port()));
        // 停止后不再监听，但固定端口仍然保留：离线快照与互通页要能给出
        // 同一个端点，后台代理也能在重启后找回它。
        let stopped = service.status(machine);
        assert_eq!(stopped.listener, ListenerState::Stopped);
        assert_eq!(stopped.listener_port, Some(addr.port()));
        assert!(!stopped.is_listening());
        assert!(service.status(machine).pairing.is_none());
        let connect = TcpStream::connect_timeout(&addr, Duration::from_millis(300));
        assert!(connect.is_err(), "listener must be closed after stop");

        // 新代次重新启动后，旧配对窗口与旧会话都不复存在。
        let restarted = service
            .start(machine, RunBinding::new(2, secret).unwrap())
            .unwrap();
        assert_eq!(restarted.run_generation, Some(2));
        assert!(restarted.pairing.is_none());
    }

    #[test]
    fn invalid_inputs_are_rejected_without_starting() {
        let service = service_with("invalid", Arc::new(MemoryStores::default()));
        assert_eq!(
            service.begin_pairing(Uuid::new_v4()).unwrap_err().code(),
            "channel_not_started"
        );
        assert_eq!(
            service
                .start(Uuid::nil(), RunBinding::new(1, [0u8; 32]).unwrap())
                .unwrap_err()
                .code(),
            "invalid_input"
        );
        assert_eq!(
            RunBinding::new(0, [0u8; 32]).unwrap_err().code(),
            "invalid_input"
        );
        let machine = Uuid::new_v4();
        service
            .start(machine, RunBinding::new(1, [2u8; 32]).unwrap())
            .unwrap();
        assert_eq!(
            service
                .revoke(machine, "not-a-fingerprint")
                .unwrap_err()
                .code(),
            "invalid_input"
        );
        assert_eq!(
            service
                .revoke(machine, &"ab".repeat(32))
                .unwrap_err()
                .code(),
            "revoke_failed"
        );
    }

    #[test]
    fn binding_debug_never_prints_the_secret() {
        let binding = RunBinding::new(3, [0x42u8; 32]).unwrap();
        let rendered = format!("{binding:?}");
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains("42"));
        assert!(!rendered.contains("66"));
    }

    /// 会话对象 drop 必须让通道结束，而不是留下一个挂起的连接行。
    #[test]
    fn dropping_session_closes_channel() {
        let service = service_with("drop", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [17u8; 32];
        let addr = match service
            .start(machine, RunBinding::new(1, secret).unwrap())
            .unwrap()
            .listener
        {
            ListenerState::Listening(addr) => addr,
            other => panic!("expected listening, got {other:?}"),
        };
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(machine, addr, secret, &[]);
        client.pair(&token_from(&offer)).unwrap();
        {
            let _session: GuestSession = client.open_session().unwrap();
        }
        wait_until("session closed after drop", || {
            service
                .status(machine)
                .session
                .as_ref()
                .is_some_and(|session| session.closed_at_unix_ms.is_some())
        });
    }
    /// 同代次换秘密（旧库恢复/引擎复用代次）必须重建绑定，不能复用旧通道。
    #[test]
    fn same_generation_with_a_new_secret_rebinds_the_channel() {
        let service = service_with("rebinding", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let first_secret = [21u8; 32];
        let second_secret = [22u8; 32];
        let addr = listening(&service, machine, RunBinding::new(5, first_secret).unwrap());

        let offer = service.begin_pairing(machine).unwrap();
        let store = guest_store();
        let mut client = guest_from(&store, machine, addr, first_secret);
        client.pair(&token_from(&offer)).unwrap();
        let mut session = client.open_session().unwrap();
        session.run_heartbeats(1).unwrap();
        drop(session);

        // 同一代次、不同秘密：这已经是另一次运行，必须重建。
        let rebound = service
            .start(machine, RunBinding::new(5, second_secret).unwrap())
            .unwrap();
        assert_eq!(rebound.run_generation, Some(5));
        assert!(
            rebound.pairing.is_none(),
            "rebinding must drop the previous pairing window"
        );
        let addr = match rebound.listener {
            ListenerState::Listening(addr) => addr,
            other => panic!("expected listening after rebind, got {other:?}"),
        };

        // 旧秘密不能再拿到通道：这是运行绑定错误，不是身份问题。
        let mut stale = guest_from(&store, machine, addr, first_secret);
        assert_eq!(
            stale.open_session().unwrap_err().code(),
            "run_binding_mismatch"
        );

        // 新秘密沿用同一持久身份与会话登记，不需要重新配对。
        let mut current = guest_from(&store, machine, addr, second_secret);
        let mut session = current.open_session().unwrap();
        session.run_heartbeats(1).unwrap();
    }

    /// 停止通道后，已配对来宾必须仍能从安全存储列出并撤销。
    #[test]
    fn stopped_channel_still_lists_and_revokes_pairings() {
        let service = service_with("offline", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [31u8; 32];
        let addr = listening(&service, machine, RunBinding::new(1, secret).unwrap());
        let offer = service.begin_pairing(machine).unwrap();
        let store = guest_store();
        let mut client = guest_from(&store, machine, addr, secret);
        client.pair(&token_from(&offer)).unwrap();
        let fingerprint = peer_fingerprint(&client.identity().peer_identity());

        service.stop(machine).unwrap();
        let offline = service.status(machine);
        assert_eq!(offline.listener, ListenerState::Stopped);
        assert!(offline.registry_error.is_none());
        assert_eq!(offline.paired_guests.len(), 1);
        assert_eq!(offline.paired_guests[0].fingerprint, fingerprint);

        assert!(service.revoke(machine, &fingerprint).unwrap());
        assert!(service.status(machine).paired_guests.is_empty());

        // 重新启动不能“复活”已撤销记录。
        let addr = listening(&service, machine, RunBinding::new(2, secret).unwrap());
        assert!(service.status(machine).paired_guests.is_empty());
        let mut revoked = guest_from(&store, machine, addr, secret);
        assert_eq!(
            revoked.open_session().unwrap_err().code(),
            "identity_revoked"
        );
    }

    /// 应用重启（服务实例重建）后，注册表必须来自持久存储而不是内存。
    #[test]
    fn registry_survives_a_service_restart() {
        let stores = Arc::new(MemoryStores::default());
        let settings = settings("restart");
        let machine = Uuid::new_v4();
        let secret = [33u8; 32];
        let fingerprint;
        {
            let service = service_with_settings(settings.clone(), stores.clone());
            let addr = listening(&service, machine, RunBinding::new(1, secret).unwrap());
            let offer = service.begin_pairing(machine).unwrap();
            let store = guest_store();
            let mut client = guest_from(&store, machine, addr, secret);
            client.pair(&token_from(&offer)).unwrap();
            fingerprint = peer_fingerprint(&client.identity().peer_identity());
        }
        // 上一个实例已释放通道与 owner 锁；这里没有任何内存状态可复用。
        let restarted = service_with_settings(settings, stores);
        let status = restarted.status(machine);
        assert_eq!(status.listener, ListenerState::Stopped);
        assert!(status.registry_error.is_none());
        assert_eq!(status.paired_guests.len(), 1);
        assert_eq!(status.paired_guests[0].fingerprint, fingerprint);
        assert!(restarted.revoke(machine, &fingerprint).unwrap());
        assert!(restarted.status(machine).paired_guests.is_empty());
    }

    /// 撤销/重置与运行中的通道互斥；另一个实例只能得到 `channel_busy`。
    #[test]
    fn offline_writes_are_excluded_while_a_channel_owns_the_machine() {
        let stores = Arc::new(MemoryStores::default());
        let settings = settings("exclusive");
        let machine = Uuid::new_v4();
        let owner = service_with_settings(settings.clone(), stores.clone());
        listening(&owner, machine, RunBinding::new(1, [37u8; 32]).unwrap());

        let second = service_with_settings(settings, stores);
        assert_eq!(
            second.revoke(machine, &"ab".repeat(32)).unwrap_err().code(),
            "channel_busy"
        );
        assert_eq!(
            second.reset_local_identity(machine).unwrap_err().code(),
            "channel_busy"
        );
        // 同一个实例在通道运行中必须先停止才能重置。
        assert_eq!(
            owner.reset_local_identity(machine).unwrap_err().code(),
            "reset_requires_stop"
        );
    }

    /// 离线读取失败必须显式报错，不能把“读不到”展示成“没有配对”。
    #[test]
    fn offline_status_reports_store_failure_instead_of_an_empty_list() {
        let service = service_with("registryerror", Arc::new(UnsupportedStores));
        let machine = Uuid::new_v4();
        let status = service.status(machine);
        assert!(status.paired_guests.is_empty());
        let error = status
            .registry_error
            .expect("registry error must be surfaced");
        assert!(error.contains("secure_store_unavailable"), "{error}");
        assert_eq!(
            service
                .revoke(machine, &"ab".repeat(32))
                .unwrap_err()
                .code(),
            "secure_store_unavailable"
        );
    }

    /// 重置本机身份：清空配对、换掉宿主密钥；旧来宾被拒，新来宾仍需一次性码。
    #[test]
    fn reset_identity_forces_re_pairing_without_downgrading_auth() {
        let service = service_with("reset", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [41u8; 32];
        let addr = listening(&service, machine, RunBinding::new(1, secret).unwrap());
        let host_uuid = service.status(machine).host_uuid;
        let offer = service.begin_pairing(machine).unwrap();
        let store = guest_store();
        let mut client = guest_from(&store, machine, addr, secret);
        client.pair(&token_from(&offer)).unwrap();
        assert_eq!(service.status(machine).paired_guests.len(), 1);

        // 运行中拒绝重置。
        assert_eq!(
            service.reset_local_identity(machine).unwrap_err().code(),
            "reset_requires_stop"
        );
        service.stop(machine).unwrap();
        let reset = service.reset_local_identity(machine).unwrap();
        assert!(reset.paired_guests.is_empty());
        // UUID 槽必须一起删除：换机/换用户后它无法解密，留着会让后续 start 失败。
        assert_ne!(
            reset.host_uuid, host_uuid,
            "reset must rotate the channel UUID"
        );

        // 重新启动后宿主身份已变化；旧来宾的固定指纹不再匹配。
        let secret = [42u8; 32];
        let addr = listening(&service, machine, RunBinding::new(2, secret).unwrap());
        let mut stale = guest_from(&store, machine, addr, secret);
        assert_eq!(
            stale.open_session().unwrap_err().code(),
            "host_identity_mismatch"
        );

        // 重新配对仍需用户开启窗口并输入一次性码。
        let offer = service.begin_pairing(machine).unwrap();
        let mut renewed = guest_from(&store, machine, addr, secret);
        renewed.pair(&token_from(&offer)).unwrap();
        assert_eq!(service.status(machine).paired_guests.len(), 1);
    }

    /// 跨机/跨用户复制数据根后 UUID 槽无法解密：start 必须指向重置入口，
    /// 且重置后必须能真正重建（删槽不需要解密）。
    #[test]
    fn unreadable_host_uuid_slot_points_to_reset_and_reset_recovers() {
        let service = service_with("uuid-corrupt", Arc::new(CorruptUuidStores::new()));
        let machine = Uuid::new_v4();
        let secret = [61u8; 32];
        let error = service
            .start(machine, RunBinding::new(1, secret).unwrap())
            .unwrap_err();
        assert_eq!(error.code(), "host_uuid_corrupt");
        assert!(
            error
                .hint()
                .is_some_and(|hint| hint.contains("重置本机通道身份")),
            "hint must point at the reset path: {error}"
        );

        // 只删身份/注册表不够；重置必须能删掉不可解密的 UUID 槽。
        let reset = service.reset_local_identity(machine).unwrap();
        assert!(reset.paired_guests.is_empty());
        assert!(reset.registry_error.is_none());

        let started = service
            .start(machine, RunBinding::new(1, secret).unwrap())
            .unwrap();
        assert_eq!(started.run_generation, Some(1));
        assert!(matches!(started.listener, ListenerState::Listening(_)));
        service.stop(machine).unwrap();
    }

    /// 宿主身份槽丢失但配对记录仍在：不得静默新建身份。
    ///
    /// 新建身份会换掉宿主指纹，旧来宾全部连不上，而界面不会显示任何变化。
    /// 唯一恢复路径是显式重置，重置后仍需要新的一次性配对码。
    #[test]
    fn missing_identity_with_pairings_requires_reset() {
        let stores = Arc::new(MemoryStores::default());
        let service = service_with("identity-missing", stores.clone());
        let machine = Uuid::new_v4();
        let secret = [71u8; 32];
        let addr = listening(&service, machine, RunBinding::new(1, secret).unwrap());
        let offer = service.begin_pairing(machine).unwrap();
        let guest_storage = guest_store();
        let mut client = guest_from(&guest_storage, machine, addr, secret);
        client.pair(&token_from(&offer)).unwrap();
        assert_eq!(service.status(machine).paired_guests.len(), 1);
        service.stop(machine).unwrap();

        // 只删宿主身份，保留 `pairing.host.v1`。
        let shared = stores.handle(machine);
        lock(&shared)
            .remove(identity_slot(IdentityRole::Host))
            .unwrap();

        let error = service
            .start(machine, RunBinding::new(2, [72u8; 32]).unwrap())
            .unwrap_err();
        assert_eq!(error.code(), "host_identity_missing");
        assert!(
            error
                .hint()
                .is_some_and(|hint| hint.contains("重置本机通道身份")),
            "hint must point at the reset path: {error}"
        );
        // 没有生成新身份：身份槽仍然是空的。
        assert!(
            lock(&shared)
                .get(identity_slot(IdentityRole::Host))
                .unwrap()
                .is_none(),
            "a new host identity must not be created silently"
        );

        // 显式重置后可以重新建立通道，但仍需重新配对。
        let reset = service.reset_local_identity(machine).unwrap();
        assert!(reset.paired_guests.is_empty());
        let status = service
            .start(machine, RunBinding::new(3, [73u8; 32]).unwrap())
            .unwrap();
        assert!(matches!(status.listener, ListenerState::Listening(_)));
        assert!(status.paired_guests.is_empty());
        service.stop(machine).unwrap();
    }

    /// 损坏的身份记录也是显式失败：不得用新身份覆盖它。
    #[test]
    fn corrupt_identity_is_not_silently_rebuilt() {
        let stores = Arc::new(MemoryStores::default());
        let service = service_with("identity-corrupt", stores.clone());
        let machine = Uuid::new_v4();
        let status = service
            .start(machine, RunBinding::new(1, [74u8; 32]).unwrap())
            .unwrap();
        assert!(matches!(status.listener, ListenerState::Listening(_)));
        service.stop(machine).unwrap();

        let shared = stores.handle(machine);
        lock(&shared)
            .put(identity_slot(IdentityRole::Host), b"not a record")
            .unwrap();
        let error = service
            .start(machine, RunBinding::new(2, [75u8; 32]).unwrap())
            .unwrap_err();
        assert_eq!(error.code(), "secure_store_failed");
        let stored = lock(&shared)
            .get(identity_slot(IdentityRole::Host))
            .unwrap()
            .unwrap();
        assert_eq!(
            &*stored, b"not a record",
            "the corrupt slot must be left in place for an explicit reset"
        );
    }

    /// 第二个实例停止别人的通道：必须返回 `channel_busy`，不能假成功。
    #[test]
    fn stop_from_another_instance_reports_channel_busy() {
        let shared_settings = GuestChannelSettings::in_data_root(channel_root("busy-stop"));
        let owner =
            service_with_settings(shared_settings.clone(), Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let _addr = listening(&owner, machine, RunBinding::new(1, [76u8; 32]).unwrap());
        let second = service_with_settings(shared_settings, Arc::new(MemoryStores::default()));

        let error = second.stop(machine).unwrap_err();
        assert_eq!(error.code(), "channel_busy");
        // A 仍在监听：B 的成功提示不能出现。
        assert!(owner.is_listening(machine));

        owner.stop(machine).unwrap();
        assert!(!owner.is_listening(machine));
        // 通道真的停了以后，第二个实例的 stop 不再是 busy。
        second.stop(machine).unwrap();
    }

    /// 只停止仍绑定到预期代次的通道；被新一代替换后不得误关。
    ///
    /// 回归点：应用用例读到 g1 后用不带代次的 `stop` 清理，若中间已经有 g2，
    /// 就会把新通道一起关掉。窄操作必须在同一把锁里比较代次与实例后再移除。
    #[test]
    fn stop_if_generation_only_closes_the_matching_run() {
        let service = service_with("stop-generation", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let _addr = listening(&service, machine, RunBinding::new(5, [81u8; 32]).unwrap());

        // 代次不符：不动通道。
        assert!(!service.stop_if_generation(machine, 4));
        assert!(service.is_listening(machine));

        // 同机新一代替换（重连/重新配对）；旧代次的清理不能关掉它。
        let _new = listening(&service, machine, RunBinding::new(6, [82u8; 32]).unwrap());
        assert!(!service.stop_if_generation(machine, 5));
        assert!(service.is_listening(machine));
        assert_eq!(service.status(machine).run_generation, Some(6));

        // 匹配代次才真正停止；之后再调用是 false，不是错误。
        assert!(service.stop_if_generation(machine, 6));
        assert!(!service.is_listening(machine));
        assert!(!service.stop_if_generation(machine, 6));
    }

    /// 回归：TLS 完成前的并发/线程有上限；满额时新来宾得到可重试的超时。
    ///
    /// 旧实现每 accept 一条连接就创建一个线程并直接进入 TLS 握手；本地进程
    /// 可以用少量连接撑出无界线程。现在准入槽位取协议策略上限，满额时不再
    /// accept，连接留在内核 backlog，来宾看到可重试的握手超时。
    #[test]
    fn listener_admission_bounds_workers_and_keeps_errors_retryable() {
        let settings = GuestChannelSettings {
            channel_root: channel_root("admission"),
            policy: ChannelPolicy {
                heartbeat: HeartbeatPolicy::from_millis(100, 400).unwrap(),
                handshake_timeout: Duration::from_secs(3),
                frame_timeout: Duration::from_secs(1),
                max_concurrent_connections: 1,
                ..ChannelPolicy::DEFAULT
            },
            text_sync: None,
            shares: None,
            exec: None,
            files: None,
        };
        let service = service_with_settings(settings, Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let addr = listening(&service, machine, RunBinding::new(1, [0x71u8; 32]).unwrap());

        // 一个不完成握手的 TCP 连接占住唯一的准入槽位。
        let blocker = TcpStream::connect(addr).unwrap();
        wait_until("admission taken", || {
            service.admitted_connections(machine) == Some(1)
        });

        // 来宾握手超时属于可重试错误，不是身份/授权失败。
        let store = guest_store();
        let mut handle = MemoryStoreHandle {
            inner: Arc::clone(&store),
        };
        let identity = guest_protocol::identity::load_or_create_identity(
            &mut handle,
            IdentityRole::Guest,
            machine,
        )
        .unwrap();
        let short_policy = ChannelPolicy {
            heartbeat: HeartbeatPolicy::from_millis(100, 400).unwrap(),
            handshake_timeout: Duration::from_secs(1),
            frame_timeout: Duration::from_secs(2),
            ..ChannelPolicy::DEFAULT
        };
        let mut blocked = GuestClient::new(identity, Box::new(handle), addr, short_policy).unwrap();
        let error = blocked
            .pair(&PairingToken::generate().unwrap())
            .unwrap_err();
        assert_eq!(error.code(), "timeout");
        assert!(error.retryable());
        assert_eq!(service.admitted_connections(machine), Some(1));

        // 释放槽位后同一来宾可以完成配对与会话。
        drop(blocker);
        wait_until("admission released", || {
            service.admitted_connections(machine) == Some(0)
        });
        let offer = service.begin_pairing(machine).unwrap();
        blocked.pair(&token_from(&offer)).unwrap();
        let mut session = blocked.open_session().unwrap();
        session.run_heartbeats(1).unwrap();
        assert!(service.admitted_connections(machine).unwrap() <= 1);
    }

    /// 回归：QEMU guestfwd chardev 在虚拟机冷启时就提前连入宿主。
    ///
    /// 尚无 TLS 首字节的空闲连接不能按 `handshake_timeout` 反复超时断开，否则
    /// chardev 重连间隙会吞掉来宾稍后发出的 ClientHello；同时它仍占准入槽位，
    /// 且释放连接后槽位必须归还。
    #[test]
    fn idle_preconnected_stream_waits_past_handshake_timeout_without_failure() {
        let settings = GuestChannelSettings {
            channel_root: channel_root("idle-preconnect"),
            policy: ChannelPolicy {
                heartbeat: HeartbeatPolicy::from_millis(100, 400).unwrap(),
                handshake_timeout: Duration::from_millis(150),
                frame_timeout: Duration::from_millis(500),
                max_concurrent_connections: 2,
                ..ChannelPolicy::DEFAULT
            },
            text_sync: None,
            shares: None,
            exec: None,
            files: None,
        };
        let service = service_with_settings(settings, Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let addr = listening_guestfwd(&service, machine, RunBinding::new(1, [0x62u8; 32]).unwrap());

        let idle = TcpStream::connect(addr).unwrap();
        wait_until("idle preconnection admitted", || {
            service.admitted_connections(machine) == Some(1)
        });
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(
            service.admitted_connections(machine),
            Some(1),
            "idle preconnection must stay available while waiting for the first TLS record"
        );
        assert!(
            service.status(machine).last_failure.is_none(),
            "idle preconnection must not be recorded as a handshake timeout: {:?}",
            service.status(machine).last_failure
        );
        drop(idle);
        wait_until("idle preconnection released", || {
            service.admitted_connections(machine) == Some(0)
        });
        service.stop(machine).unwrap();
    }

    /// 回归：传输模式不寄存在服务里，必须由调用方按当前受控运行事实每次传入。
    /// 同一运行代次停止通道后重连仍显式恢复 guestfwd；新代次与兼容入口保持
    /// Direct；同代次模式变化必须重建通道而不能复用旧模式及其准入上限。
    #[test]
    fn guestfwd_transport_is_recomputed_across_stop_reconnect_and_new_generation() {
        let service = service_with("transport-reconnect", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [0x68u8; 32];
        let binding = || RunBinding::new(1, secret).unwrap();
        let first = service
            .start_with_transport(machine, binding(), GuestChannelTransport::Guestfwd)
            .unwrap();
        let port = first.listener_port.unwrap();
        assert_eq!(first.transport, Some(GuestChannelTransport::Guestfwd));
        assert_eq!(live_admission_limit(&service, machine), Some(1));

        // 停止通道：服务不保留模式/准入；同代次重连必须重新显式选择 guestfwd。
        service.stop(machine).unwrap();
        assert_eq!(service.status(machine).transport, None);
        let reconnected = service
            .start_with_transport(machine, binding(), GuestChannelTransport::Guestfwd)
            .unwrap();
        assert_eq!(
            reconnected.transport,
            Some(GuestChannelTransport::Guestfwd),
            "stop -> reconnect must restore guestfwd on the same fixed port"
        );
        assert_eq!(reconnected.listener_port, Some(port));
        assert_eq!(
            live_transport(&service, machine),
            Some(GuestChannelTransport::Guestfwd)
        );
        assert_eq!(live_admission_limit(&service, machine), Some(1));
        service.stop(machine).unwrap();

        // 新代次走兼容 start：保持直连与原策略准入上限，不继承 guestfwd。
        let policy_limit = service.policy().max_concurrent_connections;
        let direct = service
            .start(machine, RunBinding::new(2, [0x69u8; 32]).unwrap())
            .unwrap();
        assert_eq!(direct.transport, Some(GuestChannelTransport::Direct));
        assert_eq!(live_admission_limit(&service, machine), Some(policy_limit));
        service.stop(machine).unwrap();

        // 同代次/同秘密下新模式必须触发重建，不能复用已存在的 Direct 通道。
        let switched = service
            .start_with_transport(machine, binding(), GuestChannelTransport::Guestfwd)
            .unwrap();
        assert_eq!(switched.transport, Some(GuestChannelTransport::Guestfwd));
        assert_eq!(switched.run_generation, Some(1));
        assert_eq!(live_admission_limit(&service, machine), Some(1));
        service.stop(machine).unwrap();

        // 反向切换同理：失败清理/登记移除后不能把旧 guestfwd 留给普通直连。
        let direct_again = service.start(machine, binding()).unwrap();
        assert_eq!(direct_again.transport, Some(GuestChannelTransport::Direct));
        assert_eq!(live_admission_limit(&service, machine), Some(policy_limit));
        service.stop(machine).unwrap();
    }

    /// 回归：显式/默认 Direct 通道仍按原握手超时关闭空闲 TCP 并归还槽位，
    /// 不享受 guestfwd 的 120 秒预连接等待；避免持久流改动泄漏到普通直连。
    #[test]
    fn guestfwd_transport_default_start_keeps_direct_idle_timeout() {
        let settings = GuestChannelSettings {
            channel_root: channel_root("direct-idle-timeout"),
            policy: ChannelPolicy {
                heartbeat: HeartbeatPolicy::from_millis(100, 400).unwrap(),
                handshake_timeout: Duration::from_millis(150),
                frame_timeout: Duration::from_millis(500),
                max_concurrent_connections: 2,
                ..ChannelPolicy::DEFAULT
            },
            text_sync: None,
            shares: None,
            exec: None,
            files: None,
        };
        let service = service_with_settings(settings, Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let addr = listening(&service, machine, RunBinding::new(1, [0x6au8; 32]).unwrap());
        let idle = TcpStream::connect(addr).unwrap();
        wait_until("direct idle handshake times out", || {
            service.status(machine).last_failure.is_some()
        });
        let status = service.status(machine);
        assert_eq!(status.transport, Some(GuestChannelTransport::Direct));
        assert_eq!(
            status
                .last_failure
                .as_ref()
                .map(|failure| failure.code.as_str()),
            Some("timeout"),
            "direct idle TCP must hit the normal handshake deadline"
        );
        wait_until("direct idle slot released", || {
            service.admitted_connections(machine) == Some(0)
        });
        drop(idle);
        service.stop(machine).unwrap();
    }

    /// 回归：空闲提前连接只能受短切片轮询约束，不能把 stop 拖到握手超时。
    ///
    /// 使用预绑定 guestfwd 通道与默认 10 秒握手超时；停止置位后空闲 worker
    /// 必须在一个读切片内退出，且不产生失败的会话记录。
    #[test]
    fn idle_preconnected_stream_does_not_block_stop() {
        let service = service_with("idle-stop", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let addr = listening_guestfwd(&service, machine, RunBinding::new(1, [0x63u8; 32]).unwrap());
        let idle = TcpStream::connect(addr).unwrap();
        wait_until("idle preconnection admitted", || {
            service.admitted_connections(machine) == Some(1)
        });
        std::thread::sleep(Duration::from_millis(200));
        let started = Instant::now();
        service.stop(machine).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "stop waited on idle handshake timeout: {:?}",
            started.elapsed()
        );
        assert!(service.status(machine).last_failure.is_none());
        drop(idle);
    }

    /// 焦点在先：宿主在来宾连上之前就报告聚焦，两个方向都必须真实可达。
    ///
    /// 这是 P1 的回归用例。旧实现只在 `TextSync` 已绑定会话时才设数据面焦点，
    /// 而真实顺序是“用户先选中/启动 → 来宾后连上”；结果状态显示就绪，每条
    /// 发送却返回 `focus_lost`。这里用真回环 TLS 覆盖：
    /// 1. 焦点在 `open_session` 之前报告；
    /// 2. 来宾→宿主的回执确认并写入宿主落点；
    /// 3. 宿主→来宾送达并回执后，**宿主 pending 归零**（P2 回归）；
    /// 4. 断线与撤销后绑定清空、状态不再就绪。
    #[test]
    fn text_focus_before_connect_is_reachable_and_pending_clears() {
        let host_staging = TempDir::new().unwrap();
        let guest_staging = TempDir::new().unwrap();
        let host_clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let guest_clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: false,
            allow_files: false,
        };
        let settings = settings("text-focus-first").with_text_sync(TextSyncSettings {
            staging_root: host_staging.path().to_path_buf(),
            clipboard: shared_text_clipboard(Arc::clone(&host_clipboard)),
            policy: policy.clone(),
            limits: TransferLimits::default(),
            lock_probe: None,
            caller_lock_evidence: true,
        });
        let service = service_with_settings(settings, Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [0x52u8; 32];
        // 最早的一种顺序：通道还没启动（没有 `Channel`、没有 `HostTransferState`）
        // 就报告焦点；服务层必须记住这个意图。
        service.set_text_focus(machine, true).unwrap();
        let addr = listening(&service, machine, RunBinding::new(1, secret).unwrap());
        service.set_system_locked(false).unwrap();
        // 来宾还没连上、文本绑定仍为 None 时状态应明确是未绑定，而不是假就绪。
        assert_eq!(
            service.text_sync_status(machine).blocker,
            Some(TextSyncBlocker::NotBound)
        );
        service.set_text_focus(machine, true).unwrap();

        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(machine, addr, secret, &[Capability::ClipboardText]);
        client.pair(&token_from(&offer)).unwrap();
        let p12 = client.open_session().unwrap();
        let mut guest_service = TransferService::new(ServiceConfig {
            staging_root: guest_staging.path().to_path_buf(),
            limits: TransferLimits::default(),
        })
        .unwrap();
        let mut session = GuestTransferSession::open(p12, &mut guest_service).unwrap();
        let mut guest_sync = TextSync::new(
            shared_text_clipboard(Arc::clone(&guest_clipboard)),
            policy.clone(),
            TransferLimits::default(),
        )
        .unwrap()
        .with_caller_lock_evidence();
        guest_sync.bind(&session.grant().unwrap()).unwrap();
        guest_sync.set_focus(&mut guest_service, true).unwrap();
        guest_sync.set_locked(&mut guest_service, false).unwrap();

        // 焦点在先 + 连接在先最终落到同一份数据面焦点：状态必须就绪。
        let status = service.text_sync_status(machine);
        assert!(
            status.ready,
            "focus-before-connect must leave the data plane reachable: {status:?}"
        );

        // 来宾 → 宿主：确认回执，并写入宿主落点。
        let text = "来宾到宿主\n👋";
        let outcome = session
            .send_text_synced(&mut guest_service, &mut guest_sync, text.to_owned(), true)
            .unwrap();
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(host_clipboard.lock().unwrap().last_text(), Some(text));

        // 宿主 → 来宾：受理后 pending=1，投递并收到回执后必须归零。
        let content_id = service
            .send_text(machine, "宿主到来宾 ✅".to_owned())
            .unwrap();
        assert!(!content_id.is_nil());
        assert_eq!(service.text_sync_status(machine).pending, 1);
        session
            .receive_host_actions_synced(&mut guest_service, &mut guest_sync)
            .unwrap();
        assert_eq!(
            guest_clipboard.lock().unwrap().last_text(),
            Some("宿主到来宾 ✅")
        );
        assert_eq!(
            service.text_sync_status(machine).pending,
            0,
            "宿主收到回执后 pending 必须归零"
        );

        // 断线：会话关闭后文本绑定解绑，状态不再就绪且没有滞留。
        session.close(&mut guest_service).unwrap();
        let status = service.text_sync_status(machine);
        assert!(!status.ready, "断线后不得继续报就绪：{status:?}");
        assert_eq!(status.pending, 0);

        // 撤销：真实撤销入口清掉配对与文本绑定。
        let fingerprint = service
            .status(machine)
            .paired_guests
            .first()
            .expect("paired guest")
            .fingerprint
            .clone();
        service.revoke(machine, &fingerprint).unwrap();
        assert!(!service.text_sync_status(machine).ready);
    }

    /// 文本同步在真实回环 TLS 上双向工作，并在焦点/锁屏/撤销时取消滞留。
    ///
    /// 适配器是内存实现：不读真实系统剪贴板，也不启动真实来宾；焦点事件
    /// 完全由测试合成。这里验证的是宿主适配器、P12 会话与 P13 协调器的接线。
    #[test]
    fn text_sync_host_bridges_paired_session_with_fake_adapter() {
        let host_staging = TempDir::new().unwrap();
        let guest_staging = TempDir::new().unwrap();
        let host_clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let guest_clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: false,
            allow_files: false,
        };
        let settings = settings("text-sync").with_text_sync(TextSyncSettings {
            staging_root: host_staging.path().to_path_buf(),
            clipboard: shared_text_clipboard(Arc::clone(&host_clipboard)),
            policy: policy.clone(),
            limits: TransferLimits::default(),
            lock_probe: None,
            // 合成适配器验收：本测试就是会话权威（产品由平台探测驱动）。
            caller_lock_evidence: true,
        });
        let service = service_with_settings(settings, Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [0x51u8; 32];
        let addr = listening(&service, machine, RunBinding::new(1, secret).unwrap());
        // 产品由 WTS/CGSession 探测后解锁；测试显式合成“已解锁”证据。
        service.set_system_locked(false).unwrap();
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(machine, addr, secret, &[Capability::ClipboardText]);
        client.pair(&token_from(&offer)).unwrap();
        let p12 = client.open_session().unwrap();
        assert!(
            p12.capabilities()
                .iter()
                .any(|name| name == "clipboard_text"),
            "host must advertise text only when the fake adapter is ready"
        );

        let mut guest_service = TransferService::new(ServiceConfig {
            staging_root: guest_staging.path().to_path_buf(),
            limits: TransferLimits::default(),
        })
        .unwrap();
        let mut session = GuestTransferSession::open(p12, &mut guest_service).unwrap();
        let mut guest_sync = TextSync::new(
            shared_text_clipboard(Arc::clone(&guest_clipboard)),
            policy.clone(),
            TransferLimits::default(),
        )
        .unwrap()
        // 来宾侧验收模拟器：测试本身就是会话权威（产品由 WTS/CGSession 探测）。
        .with_caller_lock_evidence();
        guest_sync.bind(&session.grant().unwrap()).unwrap();
        guest_sync.set_focus(&mut guest_service, true).unwrap();
        guest_sync.set_locked(&mut guest_service, false).unwrap();

        // 宿主默认未聚焦：必须先报告焦点，状态才可显示就绪。
        assert!(!service.text_sync_status(machine).ready);
        service.set_text_focus(machine, true).unwrap();
        assert!(service.text_sync_status(machine).ready);

        let text = "第一行\n第二行 👋\tend";
        let outcome = session
            .send_text_synced(&mut guest_service, &mut guest_sync, text.to_owned(), true)
            .unwrap();
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(host_clipboard.lock().unwrap().last_text(), Some(text));

        // 宿主 → 来宾：队列、轮询、回执与本地落点。
        let content_id = service
            .send_text(machine, "宿主回复\n✅".to_owned())
            .unwrap();
        assert!(!content_id.is_nil());
        session
            .receive_host_actions_synced(&mut guest_service, &mut guest_sync)
            .unwrap();
        assert_eq!(
            guest_clipboard.lock().unwrap().last_text(),
            Some("宿主回复\n✅")
        );
        // 连接在先的顺序同样要求回执后 pending 归零（P2 回归）。
        assert_eq!(
            service.text_sync_status(machine).pending,
            0,
            "连接在先：回执后宿主 pending 必须归零"
        );

        // 锁屏：来宾发送得到明确的拒绝回执，宿主落点不被写入。
        service.set_text_locked(machine, true).unwrap();
        assert!(!service.text_sync_status(machine).ready);
        let outcome = session
            .send_text_synced(
                &mut guest_service,
                &mut guest_sync,
                "锁屏文本".to_owned(),
                true,
            )
            .unwrap();
        assert!(matches!(
            outcome,
            SendOutcome::Rejected {
                reason: RejectReason::PolicyDenied,
                ..
            }
        ));
        assert_eq!(host_clipboard.lock().unwrap().last_text(), Some(text));
        service.set_text_locked(machine, false).unwrap();

        // 失焦：同样拒绝，且不写宿主剪贴板。
        service.set_text_focus(machine, false).unwrap();
        let outcome = session
            .send_text_synced(
                &mut guest_service,
                &mut guest_sync,
                "失焦文本".to_owned(),
                true,
            )
            .unwrap();
        assert!(matches!(
            outcome,
            SendOutcome::Rejected {
                reason: RejectReason::FocusLost,
                ..
            }
        ));
        assert_eq!(host_clipboard.lock().unwrap().last_text(), Some(text));
        service.set_text_focus(machine, true).unwrap();

        // 已聚焦时重复报告聚焦不能丢弃仍在队列里的宿主动作。
        service.send_text(machine, "聚焦保持".to_owned()).unwrap();
        service.set_text_focus(machine, true).unwrap();
        session
            .receive_host_actions_synced(&mut guest_service, &mut guest_sync)
            .unwrap();
        assert_eq!(
            guest_clipboard.lock().unwrap().last_text(),
            Some("聚焦保持")
        );

        // 宿主已排队但未确认的文本在锁屏时取消，来宾轮询拿不到。
        service
            .send_text(machine, "滞留宿主文本".to_owned())
            .unwrap();
        service.set_text_locked(machine, true).unwrap();
        assert_eq!(service.cancel_text_pending(machine), 0);
        session
            .receive_host_actions_synced(&mut guest_service, &mut guest_sync)
            .unwrap();
        assert_eq!(
            guest_clipboard.lock().unwrap().last_text(),
            Some("聚焦保持")
        );
        service.set_text_locked(machine, false).unwrap();

        // 撤销：数据面解绑，旧会话不能再写宿主；状态不得显示就绪。
        let fingerprint = peer_fingerprint(&client.identity().peer_identity());
        assert!(service.revoke(machine, &fingerprint).unwrap());
        assert!(!service.text_sync_status(machine).ready);
        assert!(
            session
                .send_text_synced(
                    &mut guest_service,
                    &mut guest_sync,
                    "撤销后".to_owned(),
                    true,
                )
                .is_err()
        );
        assert_eq!(host_clipboard.lock().unwrap().writes(), 1);
    }

    /// 多虚拟机焦点隔离：只有当前焦点机器能写入宿主剪贴板。
    #[test]
    fn text_sync_routes_only_the_focused_machine() {
        let host_staging = TempDir::new().unwrap();
        let guest_a = TempDir::new().unwrap();
        let guest_b = TempDir::new().unwrap();
        let clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let machine_a = Uuid::new_v4();
        let machine_b = Uuid::new_v4();
        let secret_a = [0x61u8; 32];
        let secret_b = [0x62u8; 32];
        let policy = ClipboardPolicy::default();
        // 一个服务、两个通道：焦点必须由服务统一路由，不能各通道各自为政。
        let service = service_with_settings(
            settings("text-sync-focus").with_text_sync(TextSyncSettings {
                staging_root: host_staging.path().to_path_buf(),
                clipboard: shared_text_clipboard(Arc::clone(&clipboard)),
                policy: policy.clone(),
                limits: TransferLimits::default(),
                lock_probe: None,
                caller_lock_evidence: true,
            }),
            Arc::new(MemoryStores::default()),
        );
        let addr_a = listening(&service, machine_a, RunBinding::new(1, secret_a).unwrap());
        let addr_b = listening(&service, machine_b, RunBinding::new(1, secret_b).unwrap());
        // 合成解锁证据；锁屏/权限路径由 TextSync 单测覆盖。
        service.set_system_locked(false).unwrap();
        let offer_a = service.begin_pairing(machine_a).unwrap();
        let offer_b = service.begin_pairing(machine_b).unwrap();
        let mut client_a = guest(machine_a, addr_a, secret_a, &[Capability::ClipboardText]);
        let mut client_b = guest(machine_b, addr_b, secret_b, &[Capability::ClipboardText]);
        client_a.pair(&token_from(&offer_a)).unwrap();
        client_b.pair(&token_from(&offer_b)).unwrap();

        let mut service_a = TransferService::new(ServiceConfig {
            staging_root: guest_a.path().to_path_buf(),
            limits: TransferLimits::default(),
        })
        .unwrap();
        let mut service_b = TransferService::new(ServiceConfig {
            staging_root: guest_b.path().to_path_buf(),
            limits: TransferLimits::default(),
        })
        .unwrap();
        let mut session_a =
            GuestTransferSession::open(client_a.open_session().unwrap(), &mut service_a).unwrap();
        let mut session_b =
            GuestTransferSession::open(client_b.open_session().unwrap(), &mut service_b).unwrap();
        let mut sync_a = TextSync::new(
            shared_text_clipboard(Arc::new(Mutex::new(InMemoryTextClipboard::ready()))),
            policy.clone(),
            TransferLimits::default(),
        )
        .unwrap()
        .with_caller_lock_evidence();
        let mut sync_b = TextSync::new(
            shared_text_clipboard(Arc::new(Mutex::new(InMemoryTextClipboard::ready()))),
            policy.clone(),
            TransferLimits::default(),
        )
        .unwrap()
        .with_caller_lock_evidence();
        sync_a.bind(&session_a.grant().unwrap()).unwrap();
        sync_b.bind(&session_b.grant().unwrap()).unwrap();
        sync_a.set_focus(&mut service_a, true).unwrap();
        sync_b.set_focus(&mut service_b, true).unwrap();
        sync_a.set_locked(&mut service_a, false).unwrap();
        sync_b.set_locked(&mut service_b, false).unwrap();

        // 聚焦 A 时同一服务里的 B 必须被置为失焦。
        service.set_text_focus(machine_a, true).unwrap();
        assert!(service.text_sync_status(machine_a).ready);
        assert!(!service.text_sync_status(machine_b).ready);

        session_a
            .send_text_synced(&mut service_a, &mut sync_a, "来自 A".to_owned(), true)
            .unwrap();
        assert_eq!(clipboard.lock().unwrap().last_text(), Some("来自 A"));
        let written = clipboard.lock().unwrap().writes();
        let rejected = session_b
            .send_text_synced(&mut service_b, &mut sync_b, "来自 B".to_owned(), true)
            .unwrap();
        assert!(matches!(
            rejected,
            SendOutcome::Rejected {
                reason: RejectReason::FocusLost,
                ..
            }
        ));
        assert_eq!(clipboard.lock().unwrap().writes(), written);

        // 切到 B 后 A 对称失焦；只有被接受的内容写入宿主。
        service.set_text_focus(machine_b, true).unwrap();
        let rejected = session_a
            .send_text_synced(&mut service_a, &mut sync_a, "再次 A".to_owned(), true)
            .unwrap();
        assert!(matches!(
            rejected,
            SendOutcome::Rejected {
                reason: RejectReason::FocusLost,
                ..
            }
        ));
        session_b
            .send_text_synced(&mut service_b, &mut sync_b, "来自 B".to_owned(), true)
            .unwrap();
        assert_eq!(clipboard.lock().unwrap().last_text(), Some("来自 B"));
    }

    /// 系统权限未授予时不协商文本能力，也不报告就绪。
    #[test]
    fn text_sync_permission_missing_does_not_advertise_capability_or_ready() {
        let host_staging = TempDir::new().unwrap();
        let host_clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::new(
            ClipboardReadiness::PermissionRequired,
        )));
        let settings = settings("text-sync-permission").with_text_sync(TextSyncSettings {
            staging_root: host_staging.path().to_path_buf(),
            clipboard: shared_text_clipboard(Arc::clone(&host_clipboard)),
            policy: ClipboardPolicy::default(),
            limits: TransferLimits::default(),
            lock_probe: None,
            // 合成适配器验收：本测试就是会话权威（产品由平台探测驱动）。
            caller_lock_evidence: true,
        });
        let service = service_with_settings(settings, Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [0x52u8; 32];
        let addr = listening(&service, machine, RunBinding::new(1, secret).unwrap());
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(machine, addr, secret, &[Capability::ClipboardText]);
        client.pair(&token_from(&offer)).unwrap();
        let session = client.open_session().unwrap();
        assert!(
            !session
                .capabilities()
                .iter()
                .any(|name| name == "clipboard_text"),
            "permission missing must not advertise text"
        );
        let status = service.text_sync_status(machine);
        assert!(!status.ready);
        assert_eq!(status.blocker, Some(TextSyncBlocker::PermissionRequired));
        let error = service
            .send_text(machine, "不应该发送".to_owned())
            .unwrap_err();
        assert_eq!(error.code(), "text_sync_not_ready");
        assert_eq!(host_clipboard.lock().unwrap().writes(), 0);
    }

    /// 来宾没有请求文本能力时，宿主文本协调器保持未绑定，但数据会话仍建立。
    ///
    /// 回归点：不能因为宿主启用了文本同步就拒绝只使用文件/其他能力的来宾。
    #[test]
    fn text_sync_does_not_block_sessions_without_text_capability() {
        let host_staging = TempDir::new().unwrap();
        let host_clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let settings = settings("text-sync-no-cap").with_text_sync(TextSyncSettings {
            staging_root: host_staging.path().to_path_buf(),
            clipboard: shared_text_clipboard(Arc::clone(&host_clipboard)),
            policy: ClipboardPolicy::default(),
            limits: TransferLimits::default(),
            lock_probe: None,
            // 合成适配器验收：本测试就是会话权威（产品由平台探测驱动）。
            caller_lock_evidence: true,
        });
        let service = service_with_settings(settings, Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [0x53u8; 32];
        let addr = listening(&service, machine, RunBinding::new(1, secret).unwrap());
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(machine, addr, secret, &[Capability::FileTransfer]);
        client.pair(&token_from(&offer)).unwrap();
        let session = client.open_session().expect("session must still open");
        assert!(
            !session
                .capabilities()
                .iter()
                .any(|name| name == "clipboard_text"),
            "text was not requested, so it must not be negotiated"
        );
        let status = service.text_sync_status(machine);
        assert!(!status.ready);
        assert_eq!(status.blocker, Some(TextSyncBlocker::NotBound));
        assert_eq!(
            service
                .send_text(machine, "不应该发送".to_owned())
                .unwrap_err()
                .code(),
            "text_sync_not_ready"
        );
        assert_eq!(host_clipboard.lock().unwrap().writes(), 0);
    }

    /// 显式启用共享服务后才协商 `shared_folders`；记录在启动前安装，
    /// 身份失效会阻止启动；运行时替换为空集合会立即撤销。
    #[test]
    fn shares_are_explicit_and_capability_is_negotiated_only_when_enabled() {
        use taovm_transfer::{ShareConfirmation, ShareLedger};

        let base = TempDir::new().unwrap();
        let share_root = base.path().join("shared");
        std::fs::create_dir(&share_root).unwrap();
        std::fs::write(share_root.join("hello.txt"), b"hello").unwrap();
        let staging = base.path().join("share-staging");
        std::fs::create_dir(&staging).unwrap();
        let enabled_settings = settings("share-enabled").with_shares(ShareServiceSettings {
            staging_root: staging.clone(),
            limits: TransferLimits::default(),
        });
        let service = service_with_settings(enabled_settings, Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let mut ledger = ShareLedger::new(machine, staging.clone()).unwrap();
        let preview = ledger.request(&share_root, "docs").unwrap();
        let record = ledger
            .confirm(ShareConfirmation::approve(preview.request_id(), false))
            .unwrap();
        let secret = [0x61u8; 32];
        let status = service
            .start_with_shares(
                machine,
                RunBinding::new(1, secret).unwrap(),
                ClipboardPolicy::default(),
                std::slice::from_ref(&record),
                &[],
            )
            .expect("share data plane starts before listening");
        let ListenerState::Listening(addr) = status.listener else {
            panic!("share channel must be listening");
        };
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(
            machine,
            addr,
            secret,
            &[Capability::SharedFolders, Capability::FileTransfer],
        );
        let report = client.pair(&token_from(&offer)).unwrap();
        assert!(
            report
                .capabilities
                .iter()
                .any(|name| name == "shared_folders")
        );
        assert!(
            report
                .capabilities
                .iter()
                .any(|name| name == "file_transfer")
        );

        // 运行中撤销：数据面同步成功，不再公布任何挂载。
        service.replace_share_grants(machine, &[]).unwrap();

        // 目录被替换后，旧记录不能再安装；启动必须失败而不是静默无共享。
        std::fs::rename(&share_root, base.path().join("moved")).unwrap();
        std::fs::create_dir(&share_root).unwrap();
        drop(client);
        let second = service_with_settings(
            settings("share-stale").with_shares(ShareServiceSettings {
                staging_root: staging,
                limits: TransferLimits::default(),
            }),
            Arc::new(MemoryStores::default()),
        );
        let error = second
            .start_with_shares(
                machine,
                RunBinding::new(1, [0x62u8; 32]).unwrap(),
                ClipboardPolicy::default(),
                std::slice::from_ref(&record),
                &[],
            )
            .unwrap_err();
        assert_eq!(error.code(), "share_service_failed");
    }

    /// 固定端口在停止/重启后保持不变：后台代理能在同一机器上找回端点。
    #[test]
    fn stable_listener_port_survives_a_channel_restart() {
        let service = service_with("stable-port", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let binding = || RunBinding::new(1, [1u8; 32]).unwrap();
        let first = service.start(machine, binding()).unwrap();
        let port = first
            .listener_port
            .expect("a running channel must expose its port");
        // 候选端点必须标成未验证：策略允许 10.0.2.2 不等于 NAT 转发已存在。
        assert_eq!(first.guest_endpoint, Some(format!("10.0.2.2:{port}")));
        assert!(!first.guest_endpoint_verified);
        service.stop(machine).unwrap();

        let second = service.start(machine, binding()).unwrap();
        assert_eq!(second.listener_port, Some(port));
        service.stop(machine).unwrap();

        // 宿主换代（新代次、新运行秘密）也必须落在同一端口：否则来宾的
        // 后台入口在换代后找不到端点，刷新路径就无法真实发生。
        let next_generation = service
            .start(machine, RunBinding::new(2, [9u8; 32]).unwrap())
            .unwrap();
        assert_eq!(next_generation.listener_port, Some(port));
        assert_eq!(next_generation.run_generation, Some(2));
        service.stop(machine).unwrap();

        // 通道未启动时也读得到同一个端口，互通页与代理配置据此填写。
        let offline = service.status(machine);
        assert_eq!(offline.listener_port, Some(port));
        assert_eq!(offline.guest_endpoint, Some(format!("10.0.2.2:{port}")));
        assert!(!offline.guest_endpoint_verified);
        assert!(!offline.is_listening());
    }

    /// 启动前预绑定返回固定回环端口，未授权时不能监听/配对；start 接管同一
    /// 端口与 owner 锁。释放仅作用于未接管的监听，并保留固定端口供重试。
    #[test]
    fn prepared_listener_is_fixed_unauthorized_and_taken_over_by_start() {
        let service = service_with("prepared-port", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let port = service.prepare_listener(machine, &[]).unwrap();
        assert_ne!(port, 0);
        // 尚未安装 HostAuthority：状态只显示持久端口，不是已监听/已授权。
        let status = service.status(machine);
        assert_eq!(status.listener_port, Some(port));
        assert!(!status.is_listening());
        assert!(service.begin_pairing(machine).is_err());
        assert!(!service.is_listening(machine));
        // 预绑定期间重置/第二实例都被拒，端口不会被悄悄换掉。
        assert_eq!(
            service.reset_listener_port(machine).unwrap_err().code(),
            "reset_requires_stop"
        );
        assert_eq!(
            service.reset_local_identity(machine).unwrap_err().code(),
            "reset_requires_stop"
        );
        assert_eq!(
            service
                .prepare_listener(machine, &[port])
                .unwrap_err()
                .code(),
            "listener_port_conflicts_with_forward"
        );
        // 显式 guestfwd 启动接管同一个预绑定监听，不会二次绑定同一端口而失败。
        let status = service
            .start_with_transport(
                machine,
                RunBinding::new(1, [7u8; 32]).unwrap(),
                GuestChannelTransport::Guestfwd,
            )
            .unwrap();
        assert_eq!(status.listener_port, Some(port));
        service.release_prepared_listener(machine);
        assert!(status.is_listening());
        assert!(service.is_listening(machine));
        service.stop(machine).unwrap();

        // 启动失败/取消时的释放：端口立即回到可绑定状态，持久端口仍可复用。
        let machine2 = Uuid::new_v4();
        let port2 = service.prepare_listener(machine2, &[]).unwrap();
        service.release_prepared_listener(machine2);
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, port2))
            .expect("release must drop the prepared listener");
        drop(probe);
        let status = service
            .start_with_transport(
                machine2,
                RunBinding::new(1, [8u8; 32]).unwrap(),
                GuestChannelTransport::Guestfwd,
            )
            .unwrap();
        assert_eq!(status.listener_port, Some(port2));
        service.stop(machine2).unwrap();
    }

    /// 固定端口被其他进程占用：明确阻断，不换端口、不信任占用者。
    #[test]
    fn occupied_stable_port_blocks_without_switching_ports() {
        let service = service_with("occupied-port", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let binding = || RunBinding::new(1, [2u8; 32]).unwrap();
        let first = service.start(machine, binding()).unwrap();
        let port = first.listener_port.unwrap();
        service.stop(machine).unwrap();

        // 测试自己持有该端口的监听，模拟外部进程；不连接、不探测它。
        let occupier = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        let error = service.start(machine, binding()).unwrap_err();
        assert_eq!(error.code(), "listener_port_in_use");
        assert!(error.hint().unwrap().contains("重置通道端口"));
        let status = service.status(machine);
        assert_eq!(status.listener_port, Some(port));
        assert!(!status.is_listening());

        drop(occupier);
        // 占用释放后同一端口恢复，不需要改配置。
        let status = service.start(machine, binding()).unwrap();
        assert_eq!(status.listener_port, Some(port));
        service.stop(machine).unwrap();
    }

    /// 端口重置是显式动作：运行中拒绝；重置后选新端口（旧端口仍被占用时必然不同）。
    #[test]
    fn reset_listener_port_selects_a_new_endpoint_only_on_request() {
        let service = service_with("reset-port", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let binding = || RunBinding::new(1, [3u8; 32]).unwrap();
        let first = service.start(machine, binding()).unwrap();
        let port = first.listener_port.unwrap();
        assert_eq!(
            service.reset_listener_port(machine).unwrap_err().code(),
            "reset_requires_stop"
        );
        service.stop(machine).unwrap();

        let occupier = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        let status = service.reset_listener_port(machine).unwrap();
        assert_eq!(status.listener_port, None);
        let status = service.start(machine, binding()).unwrap();
        let new_port = status.listener_port.unwrap();
        assert_ne!(new_port, port, "reset must not reuse the blocked port");
        drop(occupier);
        service.stop(machine).unwrap();
    }

    /// 端口记录损坏时失败关闭，不猜端口；显式重置后可以重新选取。
    #[test]
    fn corrupt_listener_port_record_fails_closed_and_can_be_reset() {
        let stores = Arc::new(MemoryStores::default());
        let service = service_with_settings(
            settings("corrupt-port"),
            Arc::clone(&stores) as Arc<dyn SecretStoreFactory>,
        );
        let machine = Uuid::new_v4();
        lock(&stores.handle(machine))
            .put(LISTENER_PORT_SLOT, &[7u8, 7, 7])
            .unwrap();
        let error = service
            .start(machine, RunBinding::new(1, [4u8; 32]).unwrap())
            .unwrap_err();
        assert_eq!(error.code(), "listener_port_corrupt");
        // 离线状态不展示猜测值。
        assert_eq!(service.status(machine).listener_port, None);

        let status = service.reset_listener_port(machine).unwrap();
        assert_eq!(status.listener_port, None);
        let status = service
            .start(machine, RunBinding::new(1, [4u8; 32]).unwrap())
            .unwrap();
        assert!(status.listener_port.is_some());
        service.stop(machine).unwrap();
    }

    /// 完整身份重置也清掉固定端口：否则“重置后仍不能启动”会多一个原因。
    #[test]
    fn identity_reset_clears_the_stable_port() {
        let service = service_with("reset-identity-port", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let status = service
            .start(machine, RunBinding::new(1, [5u8; 32]).unwrap())
            .unwrap();
        assert!(status.listener_port.is_some());
        service.stop(machine).unwrap();
        let status = service.reset_local_identity(machine).unwrap();
        assert_eq!(status.listener_port, None);
    }

    /// 固定端口与已配置的宿主端口转发互斥：不静默换端口，显式重置后才换。
    #[test]
    fn stable_port_never_collides_with_a_configured_forward() {
        let service = service_with("port-forward", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let binding = || RunBinding::new(1, [6u8; 32]).unwrap();
        let first = service.start(machine, binding()).unwrap();
        let port = first.listener_port.unwrap();
        service.stop(machine).unwrap();
        let error = service
            .start_with_text_policy(machine, binding(), ClipboardPolicy::default(), &[port])
            .unwrap_err();
        assert_eq!(error.code(), "listener_port_conflicts_with_forward");
        // 端口与配对状态都不变：不会偷偷换一个端口。
        assert_eq!(service.status(machine).listener_port, Some(port));
        // 去掉冲突后同一端口恢复。
        let status = service
            .start_with_text_policy(machine, binding(), ClipboardPolicy::default(), &[])
            .unwrap();
        assert_eq!(status.listener_port, Some(port));
        service.stop(machine).unwrap();
    }

    /// 续接批准经适配器状态暴露；批准前不签发凭据，批准后可建立会话。
    #[test]
    fn continuation_requires_approval_through_the_service() {
        let stores = Arc::new(MemoryStores::default());
        let service = service_with("approval", stores);
        let machine = Uuid::new_v4();
        let addr = listening(&service, machine, RunBinding::new(1, [7u8; 32]).unwrap());
        let offer = service.begin_pairing(machine).unwrap();
        let store = guest_store();
        let mut client = guest_from_unseeded(&store, machine, addr);
        client.pair(&token_from(&offer)).unwrap();
        client.persist_run_credential().unwrap();
        let mut session = client.open_session().unwrap();
        session.close().unwrap();
        drop(client);

        // 宿主受控重启：同端口、新代次、新秘密。旧凭据被拒，续接等待批准。
        service.stop(machine).unwrap();
        let addr = listening(&service, machine, RunBinding::new(2, [8u8; 32]).unwrap());
        let mut agent = guest_from_unseeded(&store, machine, addr);
        assert!(matches!(
            agent.load_stored_run_credential().unwrap(),
            guest_protocol::guest::StoredRunCredentialState::Loaded { host_generation: 1 }
        ));
        assert_eq!(
            agent.open_session().unwrap_err().code(),
            "run_binding_mismatch"
        );
        let pending = match agent.refresh_session().unwrap_err() {
            ProtocolError::RefreshApprovalPending { request_id, .. } => request_id,
            other => panic!("expected approval pending, got {other:?}"),
        };
        let status = service.status(machine);
        let view = status.pending_refresh.expect("pending request");
        assert_eq!(view.request_id, pending);
        assert_eq!(view.guest.machine_uuid, machine);
        assert_eq!(view.host_generation, 2);
        assert!(!view.approved);
        assert_eq!(agent.run_credential_generation(), None);
        // 确认码回执由来宾活跃连接线程异步处理；等它落定后再批准，
        // 并确认只有回执后批准才会被接受。
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(view) = service.status(machine).pending_refresh
                && view.confirmed
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "guest must confirm the one-time code on its active session"
            );
            thread::sleep(Duration::from_millis(10));
        }

        let approved = service.approve_refresh(machine, pending).unwrap();
        assert!(
            approved
                .pending_refresh
                .as_ref()
                .is_some_and(|r| r.approved)
        );
        let mut session = agent.retry_refresh(pending).unwrap();
        session.run_heartbeats(1).unwrap();
        assert_eq!(agent.run_credential_generation(), Some(2));
        assert!(service.status(machine).pending_refresh.is_none());
    }
    // ---- P16：来宾命令与终端生命周期 -------------------------------------

    /// 执行策略：只允许固定测试命令，输出上限故意收紧到 64 字节，
    /// 让截断路径在一个回环周期里就能验证。
    fn exec_policy() -> ExecPolicy {
        ExecPolicy::restricted(&["uname", "yes", "cat"]).with_max_output_bytes(64)
    }

    /// 固定测试命令的结构化请求。
    fn exec_request(program: &str, args: &[&str], mode: ExecMode) -> ExecRequest {
        ExecRequest {
            request_id: None,
            program: program.to_owned(),
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            cwd: None,
            env: Vec::new(),
            timeout_ms: Some(5_000),
            max_output_bytes: None,
            label: Some("回环验收".to_owned()),
            mode,
        }
    }

    /// 模拟来宾执行宿主：脚本化执行器只对已知固定命令返回固定输出，
    /// 绝不派生任何进程，因此验收不会碰到宿主上的真实程序。
    fn scripted_exec_host(session: &GuestSession) -> GuestExecHost {
        let runner = ScriptedRunner::new()
            .on(
                "uname",
                &["-a"],
                ScriptedScript::new().stdout(b"Darwin guest 24\n").exit(0),
            )
            .on(
                "yes",
                &[],
                ScriptedScript::new().stdout(&[b'y'; 400]).never_exits(),
            )
            .on("cat", &["-a"], ScriptedScript::new().echo_stdin());
        GuestExecHost::new(
            ExecFence::new(session.session_id(), session.host_generation())
                .expect("fence from authenticated session"),
            exec_policy(),
            Box::new(runner),
        )
        .expect("scripted exec host")
    }

    /// 驱动一次来宾侧循环：读输出、上报确认/事件、取回并执行下一个动作。
    ///
    /// 与真实 Tools 的循环同形：一轮只带一个确认和一个事件，因为宿主的应答
    /// 本身就是“下一个动作”。
    fn exec_cycle(
        host: &mut GuestExecHost,
        session: &mut GuestSession,
    ) -> Result<ExecDirective, String> {
        host.pump(unix_ms_now());
        let poll = host.poll();
        let frame = encode_poll(&poll);
        let reply = session
            .request_data(&frame)
            .map_err(|error| error.code().to_owned())?;
        let directive: ExecDirective =
            serde_json::from_value(reply).map_err(|_| "decode_failed".to_owned())?;
        if let ExecDirective::ExecAction { action } = &directive {
            host.apply(action, unix_ms_now());
        }
        Ok(directive)
    }

    /// 连跑若干轮；返回最后一轮的应答。
    fn exec_cycles(
        host: &mut GuestExecHost,
        session: &mut GuestSession,
        cycles: usize,
    ) -> ExecDirective {
        let mut last = ExecDirective::ExecIdle;
        for _ in 0..cycles {
            last = exec_cycle(host, session).expect("exec cycle must succeed");
        }
        last
    }

    /// 按终端标识从状态快照里取视图。
    fn exec_view(service: &GuestChannelService, machine: Uuid, terminal: Uuid) -> TerminalView {
        service
            .exec_status(machine)
            .terminals
            .into_iter()
            .find(|view| view.terminal == terminal)
            .expect("terminal must be present in the snapshot")
    }

    /// 驱动一次来宾文件轮询：上报确认/事件并取回、执行下一个动作。
    fn file_cycle(
        host: &mut GuestFileHost,
        session: &mut GuestSession,
    ) -> Result<GuestFileDirective, String> {
        let poll = host.poll(unix_ms_now());
        let reply = session
            .request_data(&encode_file_poll(&poll))
            .map_err(|error| error.code().to_owned())?;
        let directive: GuestFileDirective =
            serde_json::from_value(reply).map_err(|_| "decode_failed".to_owned())?;
        if let GuestFileDirective::FileAction { action } = &directive {
            host.apply(action, unix_ms_now());
        }
        Ok(directive)
    }

    /// 在合成根回环里执行一个文件操作：提交后由来宾轮询完成，返回稳定结果。
    fn file_complete(
        service: &GuestChannelService,
        machine: Uuid,
        request: GuestFileRequest,
        owner: &str,
        guest: &mut GuestFileHost,
        session: &mut GuestSession,
    ) -> Result<GuestFileOutcome, GuestHostError> {
        let view = service
            .file_submit(machine, request, owner, Some(5_000))
            .map_err(|_| GuestHostError::file_rejected("file_invalid_request"))?;
        for _ in 0..6 {
            let _ = file_cycle(guest, session);
            let current = service
                .file_operation(machine, view.operation)
                .map_err(|_| GuestHostError::file_rejected("file_invalid_state"))?;
            if current.state == FileOperationState::Completed {
                return current
                    .result
                    .ok_or_else(|| GuestHostError::file_rejected("file_invalid_state"));
            }
            if current.state.is_terminal() {
                return Err(GuestHostError::file_rejected(
                    current.code.as_deref().unwrap_or("file_invalid_state"),
                ));
            }
        }
        Err(GuestHostError::file_rejected("file_timeout"))
    }

    /// 启动一台配置了文件面的通道并完成配对，返回（服务、机器、来宾客户、根临时目录）。
    fn paired_files_channel(
        label: &str,
        optional: &[Capability],
    ) -> (GuestChannelService, Uuid, GuestClient, TempDir) {
        let temp = TempDir::new().unwrap();
        std::fs::create_dir_all(temp.path().join("docs")).unwrap();
        std::fs::create_dir_all(temp.path().join("ro")).unwrap();
        let settings = settings(label).with_files(FileSettings::new());
        let service = service_with_settings(settings, Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [0x64u8; 32];
        let addr = listening(&service, machine, RunBinding::new(1, secret).unwrap());
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(machine, addr, secret, optional);
        client.pair(&token_from(&offer)).unwrap();
        (service, machine, client, temp)
    }

    /// 启动一台配置了执行面的通道并完成配对，返回（服务、机器、来宾客户端）。
    fn paired_exec_channel(
        label: &str,
        optional: &[Capability],
    ) -> (GuestChannelService, Uuid, GuestClient, [u8; 32]) {
        let settings = settings(label).with_exec(ExecSettings::new(exec_policy()));
        let service = service_with_settings(settings, Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [0x61u8; 32];
        let addr = listening(&service, machine, RunBinding::new(1, secret).unwrap());
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(machine, addr, secret, optional);
        client.pair(&token_from(&offer)).unwrap();
        (service, machine, client, secret)
    }

    /// 受信会话上的固定测试命令：结构化请求 → 开始 → 输出 → 退出 → 审计。
    ///
    /// 执行器是脚本化的固定夹具；这里验证的是“协议接线、开始/结束状态、
    /// 输出分页与审计”这一整条链路，而不是真的跑了一条命令。
    #[test]
    fn guest_exec_runs_a_fixed_test_command_over_the_trusted_channel() {
        let (service, machine, mut client, _) =
            paired_exec_channel("exec-e2e", &[Capability::GuestExec]);
        let mut session = client.open_session().unwrap();
        assert!(
            session
                .capabilities()
                .iter()
                .any(|name| name == "guest_exec"),
            "exec must be negotiated when the host is configured"
        );
        assert!(service.exec_status(machine).connected);
        let mut host = scripted_exec_host(&session);

        let view = service
            .exec_submit(
                machine,
                exec_request("uname", &["-a"], ExecMode::OneShot),
                "client-a",
            )
            .unwrap();
        assert_eq!(view.phase, TerminalPhase::Queued);
        assert!(view.started_at_ms.is_none());

        exec_cycles(&mut host, &mut session, 4);

        let finished = exec_view(&service, machine, view.terminal);
        assert_eq!(finished.phase, TerminalPhase::Exited);
        assert_eq!(finished.exit_code, Some(0));
        assert_eq!(finished.stdout_bytes, 16);
        assert!(finished.started_at_ms.is_some());
        assert!(finished.ended_at_ms.is_some());
        assert!(finished.ended_at_ms >= finished.started_at_ms);

        let page = service.exec_output(machine, view.terminal, 0, 8).unwrap();
        assert!(page.finished);
        assert_eq!(page.chunks.len(), 1);
        assert_eq!(page.chunks[0].data, "Darwin guest 24\n");

        let audit = service.exec_audit(machine, 4);
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].terminal, view.terminal);
        assert_eq!(audit[0].phase, TerminalPhase::Exited);
        assert_eq!(audit[0].exit_code, Some(0));
        assert_eq!(host.local_terminals(), 0, "the fixed command has exited");
    }

    /// 输出上限、编码替换与审计脱敏在同一条链路上生效。
    #[test]
    fn guest_exec_bounds_output_and_redacts_the_audit() {
        let (service, machine, mut client, _) =
            paired_exec_channel("exec-bounds", &[Capability::GuestExec]);
        let mut session = client.open_session().unwrap();
        let mut host = scripted_exec_host(&session);

        // 400 字节远超 64 字节上限：宿主判定截断、来宾被杀掉。
        let view = service
            .exec_submit(
                machine,
                exec_request("yes", &[], ExecMode::OneShot),
                "client-a",
            )
            .unwrap();
        exec_cycles(&mut host, &mut session, 3);
        let truncated = exec_view(&service, machine, view.terminal);
        assert_eq!(truncated.phase, TerminalPhase::Truncated);
        assert!(truncated.truncated);
        assert_eq!(host.local_terminals(), 0);

        // 审计只保留脱敏后的参数：凭据形状的值不能进入日志。
        let mut request = exec_request(
            "uname",
            &["-a", "--token", "s3cr3t-value"],
            ExecMode::OneShot,
        );
        request.label = Some("带凭据形状参数".to_owned());
        let audited = service.exec_submit(machine, request, "client-a").unwrap();
        exec_cycles(&mut host, &mut session, 4);
        let audit = service.exec_audit(machine, 8);
        let json = serde_json::to_string(&audit).unwrap();
        assert!(!json.contains("s3cr3t-value"), "{json}");
        assert!(json.contains("uname"));
        let entry = audit
            .iter()
            .find(|entry| entry.terminal == audited.terminal)
            .expect("the audited command must be recorded");
        assert_eq!(
            entry.args,
            vec!["-a".to_owned(), "--token".to_owned(), "***".to_owned()]
        );
    }

    /// 超时由两端各自收敛：宿主状态显示 TimedOut，来宾本地进程被杀掉。
    #[test]
    fn guest_exec_timeout_stops_both_sides() {
        let (service, machine, mut client, _) =
            paired_exec_channel("exec-timeout", &[Capability::GuestExec]);
        let mut session = client.open_session().unwrap();
        let mut host = scripted_exec_host(&session);

        let mut request = exec_request("cat", &["-a"], ExecMode::Terminal);
        request.timeout_ms = Some(200);
        let view = service.exec_submit(machine, request, "client-a").unwrap();
        exec_cycles(&mut host, &mut session, 2);
        assert_eq!(
            exec_view(&service, machine, view.terminal).phase,
            TerminalPhase::Running
        );

        std::thread::sleep(std::time::Duration::from_millis(250));
        let timed_out = exec_view(&service, machine, view.terminal);
        assert_eq!(timed_out.phase, TerminalPhase::TimedOut);
        assert_eq!(timed_out.code.as_deref(), Some("exec_timeout"));

        // 下一轮把取消送到来宾；本地不再留任何进程。
        exec_cycles(&mut host, &mut session, 2);
        assert_eq!(host.local_terminals(), 0, "the guest must stop the process");
    }

    /// 重连（同代次、新会话）取代旧终端：旧会话的动作被明确拒绝。
    ///
    /// 这是“不能拿旧连接操作新状态”的核心回归：宿主不因为“还是同一台机器”
    /// 就接受上一代会话的输出或取消。
    #[test]
    fn guest_exec_reconnect_supersedes_the_previous_session() {
        let (service, machine, mut client, _) =
            paired_exec_channel("exec-reconnect", &[Capability::GuestExec]);
        let mut first = client.open_session().unwrap();
        let mut first_host = scripted_exec_host(&first);
        let view = service
            .exec_submit(
                machine,
                exec_request("cat", &["-a"], ExecMode::Terminal),
                "client-a",
            )
            .unwrap();
        exec_cycles(&mut first_host, &mut first, 2);
        assert_eq!(
            exec_view(&service, machine, view.terminal).phase,
            TerminalPhase::Running
        );
        let first_session = first.session_id();

        let mut second = client.open_session().unwrap();
        assert_ne!(second.session_id(), first_session);
        let mut second_host = scripted_exec_host(&second);
        assert_eq!(
            exec_view(&service, machine, view.terminal).phase,
            TerminalPhase::Superseded
        );
        assert_eq!(
            service.exec_status(machine).session_id,
            Some(second.session_id())
        );

        // P12 在同机新会话建立时就退掉旧会话，因此旧连接的下一帧得到的是
        // `superseded` 关闭，而不是执行面的拒绝。这是比围栏更早的一道闸；
        // 执行面自己的旧代次拒绝由 plane 的单元用例覆盖。
        first_host.pump(unix_ms_now());
        let stale = first
            .request_data(&encode_poll(&first_host.poll()))
            .expect_err("the superseded session must not serve exec polls");
        assert_eq!(stale.code(), "superseded");

        // 新会话可以正常受理；旧终端的 id 不会在新会话里复活。
        let fresh = service
            .exec_submit(
                machine,
                exec_request("uname", &["-a"], ExecMode::OneShot),
                "client-a",
            )
            .unwrap();
        assert_eq!(fresh.session_id, second.session_id());
        assert_ne!(fresh.terminal, view.terminal);
        exec_cycles(&mut second_host, &mut second, 4);
        assert_eq!(
            exec_view(&service, machine, fresh.terminal).phase,
            TerminalPhase::Exited
        );
    }

    /// 用户接管：停止在跑的终端、拒绝新提交，恢复后才继续受理。
    #[test]
    fn guest_exec_takeover_stops_and_blocks_new_commands() {
        let (service, machine, mut client, _) =
            paired_exec_channel("exec-takeover", &[Capability::GuestExec]);
        let mut session = client.open_session().unwrap();
        let mut host = scripted_exec_host(&session);
        let view = service
            .exec_submit(
                machine,
                exec_request("cat", &["-a"], ExecMode::Terminal),
                "client-a",
            )
            .unwrap();
        exec_cycles(&mut host, &mut session, 2);
        assert_eq!(
            exec_view(&service, machine, view.terminal).phase,
            TerminalPhase::Running
        );

        assert_eq!(service.exec_takeover(machine).unwrap(), 1);
        let taken = exec_view(&service, machine, view.terminal);
        assert_eq!(taken.phase, TerminalPhase::TakenOver);
        assert_eq!(taken.code.as_deref(), Some("exec_user_takeover"));
        assert!(service.exec_status(machine).taken_over);

        let blocked = service
            .exec_submit(
                machine,
                exec_request("uname", &["-a"], ExecMode::OneShot),
                "client-a",
            )
            .unwrap_err();
        assert_eq!(blocked.code(), "exec_rejected");
        assert!(
            blocked.message().contains("exec_user_takeover"),
            "{}",
            blocked.message()
        );

        exec_cycles(&mut host, &mut session, 2);
        assert_eq!(host.local_terminals(), 0, "takeover must stop the process");

        assert!(service.exec_resume(machine).unwrap());
        assert!(!service.exec_status(machine).taken_over);
        assert!(
            service
                .exec_submit(
                    machine,
                    exec_request("uname", &["-a"], ExecMode::OneShot),
                    "client-a"
                )
                .is_ok()
        );
    }

    /// 来宾没有协商命令能力时不绑定执行面，但会话本身仍然可用。
    #[test]
    fn guest_exec_requires_the_negotiated_capability() {
        let (service, machine, mut client, _) =
            paired_exec_channel("exec-capability", &[Capability::FileTransfer]);
        let session = client.open_session().unwrap();
        assert!(
            !session
                .capabilities()
                .iter()
                .any(|name| name == "guest_exec"),
            "the guest did not ask for exec"
        );
        let status = service.exec_status(machine);
        assert!(status.enabled);
        assert!(!status.connected);
        assert_eq!(
            status.last_error.as_ref().map(|error| error.code.as_str()),
            Some("exec_capability_missing")
        );
        let error = service
            .exec_submit(
                machine,
                exec_request("uname", &["-a"], ExecMode::OneShot),
                "client-a",
            )
            .unwrap_err();
        assert_eq!(error.code(), "exec_not_connected");
    }

    /// 未配置执行面：不声明能力、不绑定执行面，提交得到“未启用”而不是超时。
    #[test]
    fn guest_exec_is_disabled_unless_configured() {
        let service = service_with("exec-disabled", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [0x62u8; 32];
        let addr = listening(&service, machine, RunBinding::new(1, secret).unwrap());
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(machine, addr, secret, &[Capability::GuestExec]);
        client.pair(&token_from(&offer)).unwrap();
        let mut session = client.open_session().unwrap();
        assert!(
            !session
                .capabilities()
                .iter()
                .any(|name| name == "guest_exec"),
            "a disabled plane must not be advertised"
        );
        let status = service.exec_status(machine);
        assert!(!status.enabled);
        assert!(status.terminals.is_empty());
        let error = service
            .exec_submit(
                machine,
                exec_request("uname", &["-a"], ExecMode::OneShot),
                "client-a",
            )
            .unwrap_err();
        assert_eq!(error.code(), "exec_not_enabled");
        assert!(service.exec_audit(machine, 4).is_empty());
        // 没有执行面时仍能正常关闭会话（能力缺失不影响其他功能）。
        session.close().unwrap();
    }

    /// 没有装配中继时宿主不得声明 `apps`，即使来宾要求也一样。能力位不是配置项，
    /// 不能因为对端打开就默认可用。
    #[test]
    fn apps_capability_requires_a_relay_hub() {
        let service = service_with("apps-no-hub", Arc::new(MemoryStores::default()));
        let machine = Uuid::new_v4();
        let secret = [0x62_u8; 32];
        let addr = listening(&service, machine, RunBinding::new(1, secret).unwrap());
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(machine, addr, secret, &[Capability::Apps]);
        client.pair(&token_from(&offer)).unwrap();
        let session = client.open_session().unwrap();
        assert!(
            !session.capabilities().iter().any(|name| name == "apps"),
            "a service without a relay must not advertise apps"
        );
        service.stop(machine).unwrap();
    }

    /// 应用助手中继经过真实回环 TLS、真实配对与真实数据会话，而不是直接调用
    /// 状态机：宿主发命令、来宾回响应、分块帧回到宿主，全部走同一条已认证连接。
    #[test]
    fn apps_relay_bridges_commands_and_frames_over_the_authenticated_session() {
        use taovm_apps_host::AppsRelayHub;
        use taovm_apps_protocol::{
            AppDisplayName, AppListEntry, AppsRelayCommand, AppsRelayGuest, AppsRelayHost,
            BundleId, ChunkBytes, FrameBudget, FrameHeader, Generation, HelperRequest,
            HelperResponse, PROTOCOL_VERSION, PermissionStatus, RELAY_VERSION, RequestId, StreamId,
            WindowRef,
        };

        let hub = AppsRelayHub::new();
        let service = service_with("apps-relay", Arc::new(MemoryStores::default()))
            .with_apps_relay(hub.clone());
        let machine = Uuid::new_v4();
        let secret = [0x61_u8; 32];
        let generation = 3;
        let addr = listening(
            &service,
            machine,
            RunBinding::new(generation, secret).unwrap(),
        );
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(machine, addr, secret, &[Capability::Apps]);
        client.pair(&token_from(&offer)).unwrap();
        let mut session = client.open_session().unwrap();
        assert!(
            session.capabilities().iter().any(|name| name == "apps"),
            "the host must advertise apps when a relay hub is installed"
        );

        let window =
            WindowRef::new(42, 900, BundleId::parse("com.apple.TextEdit").unwrap()).unwrap();
        let stream = StreamId::new(1).unwrap();
        let host = {
            let hub = hub.clone();
            let window = window.clone();
            thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                let relay = loop {
                    if let Some(relay) = hub.session(machine, generation)
                        && relay.report().report.helper.is_ready()
                    {
                        break relay;
                    }
                    assert!(Instant::now() < deadline, "relay handshake timed out");
                    thread::sleep(Duration::from_millis(10));
                };
                let list = HelperRequest::ListApps {
                    request_id: relay.next_request_id().unwrap(),
                    limit: 512,
                };
                let list_id = list.request_id();
                let response = relay.issue(list, Duration::from_secs(2)).unwrap();
                assert!(
                    matches!(&response, HelperResponse::Apps { apps, .. } if apps.len() == 512)
                );

                let start = HelperRequest::StartCapture {
                    request_id: relay.next_request_id().unwrap(),
                    stream_id: stream,
                    generation: Generation::new(1).unwrap(),
                    window: window.clone(),
                    budget: FrameBudget::single_app(),
                };
                let start_id = start.request_id();
                let response = relay.issue(start, Duration::from_secs(2)).unwrap();
                assert!(matches!(response, HelperResponse::CaptureStarted { .. }));
                let frame = relay
                    .next_frame(stream, 0, Duration::from_secs(2))
                    .unwrap()
                    .expect("one assembled frame");
                assert_eq!(frame.header.width, 320);
                assert_eq!(frame.pixels.len(), 320 * 200 * 4);

                let stop = HelperRequest::StopCapture {
                    request_id: relay.next_request_id().unwrap(),
                    stream_id: stream,
                };
                let stop_id = stop.request_id();
                relay.issue(stop, Duration::from_secs(2)).unwrap();
                (list_id, start_id, stop_id)
            })
        };

        // Send the handshake facts before the first poll so the host can report
        // a ready helper; then serve commands until the stop command arrives.
        let relay_message = |message: AppsRelayGuest| serde_json::to_value(message).unwrap();
        session
            .send_data(&relay_message(AppsRelayGuest::AppsState {
                relay_version: RELAY_VERSION,
                state: taovm_apps_protocol::RelayHelperState::Starting,
            }))
            .unwrap();
        session
            .send_data(&relay_message(AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response: HelperResponse::Welcome {
                    request_id: RequestId::new(u64::MAX - 1).unwrap(),
                    protocol_version: PROTOCOL_VERSION,
                    helper_version: taovm_apps_protocol::HelperVersion::parse("0.2.0-p18").unwrap(),
                    capabilities: taovm_apps_protocol::HelperCapabilities::p18(),
                },
            }))
            .unwrap();
        session
            .send_data(&relay_message(AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response: HelperResponse::PermissionReport {
                    request_id: RequestId::new(u64::MAX - 2).unwrap(),
                    screen_recording: PermissionStatus::Granted,
                    accessibility: PermissionStatus::Granted,
                },
            }))
            .unwrap();

        let mut stopped = false;
        while !stopped {
            let poll = relay_message(AppsRelayGuest::AppsPoll {
                relay_version: RELAY_VERSION,
            });
            let reply = session.request_data(&poll).unwrap();
            let reply: AppsRelayHost = serde_json::from_value(reply).unwrap();
            let AppsRelayHost::AppsCommand { command, .. } = reply;
            match command {
                Some(AppsRelayCommand::Helper {
                    request: HelperRequest::ListApps { request_id, .. },
                }) => {
                    let apps = (0..512)
                        .map(|index| {
                            AppListEntry::new(
                                BundleId::parse(&format!("com.example.longapp{index}")).unwrap(),
                                AppDisplayName::parse(&"A".repeat(48)).unwrap(),
                                false,
                                0,
                            )
                            .unwrap()
                        })
                        .collect::<Vec<_>>();
                    let response = HelperResponse::Apps {
                        request_id,
                        apps,
                        truncated: false,
                    };
                    let bytes = serde_json::to_vec(&response).unwrap();
                    assert!(bytes.len() > taovm_apps_protocol::MAX_CHUNK_BYTES);
                    let chunk_count = AppsRelayGuest::expected_control_chunks(bytes.len()).unwrap();
                    for index in 0..chunk_count {
                        let start = index as usize * taovm_apps_protocol::MAX_CHUNK_BYTES;
                        let end = (start + taovm_apps_protocol::MAX_CHUNK_BYTES).min(bytes.len());
                        session
                            .send_data(&relay_message(AppsRelayGuest::AppsControlChunk {
                                relay_version: RELAY_VERSION,
                                chunk_index: index,
                                chunk_count,
                                data: ChunkBytes::new(bytes[start..end].to_vec()).unwrap(),
                            }))
                            .unwrap();
                    }
                }
                Some(AppsRelayCommand::Helper {
                    request:
                        HelperRequest::StartCapture {
                            request_id,
                            stream_id,
                            generation,
                            window,
                            ..
                        },
                }) => {
                    session
                        .send_data(&relay_message(AppsRelayGuest::AppsControl {
                            relay_version: RELAY_VERSION,
                            response: HelperResponse::CaptureStarted {
                                request_id,
                                stream_id,
                                generation,
                                window: window.clone(),
                                width: 320,
                                height: 200,
                            },
                        }))
                        .unwrap();
                    let header = FrameHeader {
                        generation,
                        stream_id,
                        sequence: 1,
                        window_id: window.window_id,
                        owner_pid: window.owner_pid,
                        width: 320,
                        height: 200,
                        stride: 320 * 4,
                        timestamp_micros: 5,
                    };
                    let mut payload = header.encode().to_vec();
                    payload.extend(std::iter::repeat_n(3_u8, header.pixel_bytes()));
                    let chunk_count = AppsRelayGuest::expected_chunks(payload.len()).unwrap();
                    for index in 0..chunk_count {
                        let start = index as usize * taovm_apps_protocol::MAX_CHUNK_BYTES;
                        let end = (start + taovm_apps_protocol::MAX_CHUNK_BYTES).min(payload.len());
                        session
                            .send_data(&relay_message(AppsRelayGuest::AppsFrame {
                                relay_version: RELAY_VERSION,
                                stream_id,
                                frame_sequence: 1,
                                chunk_index: index,
                                chunk_count,
                                data: ChunkBytes::new(payload[start..end].to_vec()).unwrap(),
                            }))
                            .unwrap();
                    }
                }
                Some(AppsRelayCommand::Helper {
                    request:
                        HelperRequest::StopCapture {
                            request_id,
                            stream_id,
                        },
                }) => {
                    session
                        .send_data(&relay_message(AppsRelayGuest::AppsControl {
                            relay_version: RELAY_VERSION,
                            response: HelperResponse::CaptureStopped {
                                request_id,
                                stream_id,
                            },
                        }))
                        .unwrap();
                    stopped = true;
                }
                Some(AppsRelayCommand::RestartHelper) => {
                    panic!("no reconnect was requested in this test");
                }
                Some(other) => panic!("unexpected command: {other:?}"),
                None => thread::sleep(Duration::from_millis(10)),
            }
        }
        let (list_id, start_id, stop_id) = host.join().unwrap();
        assert_ne!(list_id, start_id);
        assert_ne!(start_id, stop_id);
        let report = hub.report(machine, generation);
        assert!(report.connected);
        assert!(report.report.evidence.catalog_loaded);
        assert!(!report.report.evidence.input_accepted);
        service.stop(machine).unwrap();
    }

    /// 文本同步、命令执行、受控根文件与应用助手中继共用同一条已认证 P12 会话。
    ///
    /// 四个数据面都走同一个 `ChannelHandler` 的 `Data` 帧分流：任一面各自开一条
    /// 会话时，后开的会按 P12“同机新会话”规则把先开的踢下线（`superseded`）。
    /// 这里在同一回环 TLS 会话上依次完成文本往返、固定测试命令、guest_files 写入/
    /// 读取、再次文本同步与应用中继握手/目录命令，并验证会话标识未变、应用断线后
    /// 重连为新会话。
    #[test]
    fn exec_and_text_sync_share_one_authenticated_session() {
        let host_staging = TempDir::new().unwrap();
        let guest_staging = TempDir::new().unwrap();
        let host_clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let guest_clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: false,
            allow_files: false,
        };
        let settings = settings("exec-shared-session")
            .with_text_sync(TextSyncSettings {
                staging_root: host_staging.path().to_path_buf(),
                clipboard: shared_text_clipboard(Arc::clone(&host_clipboard)),
                policy: policy.clone(),
                limits: TransferLimits::default(),
                lock_probe: None,
                caller_lock_evidence: true,
            })
            .with_exec(ExecSettings::new(exec_policy()))
            .with_files(FileSettings::new());
        let apps_hub = taovm_apps_host::AppsRelayHub::new();
        let service = service_with_settings(settings, Arc::new(MemoryStores::default()))
            .with_apps_relay(apps_hub.clone());
        let machine = Uuid::new_v4();
        let secret = [0x63u8; 32];
        let addr = listening(&service, machine, RunBinding::new(1, secret).unwrap());
        service.set_system_locked(false).unwrap();
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(
            machine,
            addr,
            secret,
            &[
                Capability::ClipboardText,
                Capability::GuestExec,
                Capability::GuestFiles,
                Capability::Apps,
            ],
        );
        client.pair(&token_from(&offer)).unwrap();
        let p12 = client.open_session().unwrap();
        let session_id = p12.session_id();
        assert!(
            p12.capabilities()
                .iter()
                .any(|name| name == "clipboard_text")
        );
        assert!(p12.capabilities().iter().any(|name| name == "guest_exec"));
        assert!(p12.capabilities().iter().any(|name| name == "guest_files"));
        assert!(p12.capabilities().iter().any(|name| name == "apps"));
        assert_eq!(
            service.status(machine).session.map(|s| s.session_id),
            Some(session_id)
        );

        // 同一条 P12 会话上建立文本数据面：不打开第二个会话。
        let mut guest_service = TransferService::new(ServiceConfig {
            staging_root: guest_staging.path().to_path_buf(),
            limits: TransferLimits::default(),
        })
        .unwrap();
        let mut data = GuestTransferSession::open(p12, &mut guest_service).unwrap();
        let mut guest_sync = TextSync::new(
            shared_text_clipboard(Arc::clone(&guest_clipboard)),
            policy.clone(),
            TransferLimits::default(),
        )
        .unwrap()
        .with_caller_lock_evidence();
        guest_sync.bind(&data.grant().unwrap()).unwrap();
        guest_sync.set_focus(&mut guest_service, true).unwrap();
        guest_sync.set_locked(&mut guest_service, false).unwrap();
        service.set_text_focus(machine, true).unwrap();

        // 1) 文本面：来宾 -> 宿主，仍使用同一条会话。
        let outcome = data
            .send_text_synced(
                &mut guest_service,
                &mut guest_sync,
                "同一会话".to_owned(),
                true,
            )
            .unwrap();
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(host_clipboard.lock().unwrap().last_text(), Some("同一会话"));

        // 2) 命令面：宿主受理 -> 来宾经同一个 `data.p12_mut()` 轮询执行面。
        let mut host = GuestExecHost::new(
            ExecFence::new(data.session_id(), data.host_generation()).unwrap(),
            exec_policy(),
            Box::new(ScriptedRunner::new().on(
                "uname",
                &["-a"],
                ScriptedScript::new().stdout(b"Darwin guest 24\n").exit(0),
            )),
        )
        .unwrap();
        let view = service
            .exec_submit(
                machine,
                exec_request("uname", &["-a"], ExecMode::OneShot),
                "client-a",
            )
            .unwrap();
        for _ in 0..4 {
            host.pump(unix_ms_now());
            let poll = host.poll();
            let reply = data.p12_mut().request_data(&encode_poll(&poll)).unwrap();
            let directive: ExecDirective = serde_json::from_value(reply).unwrap();
            if let ExecDirective::ExecAction { action } = &directive {
                host.apply(action, unix_ms_now());
            }
        }
        assert_eq!(
            exec_view(&service, machine, view.terminal).phase,
            TerminalPhase::Exited
        );
        assert_eq!(host.local_terminals(), 0);

        // 2b) 文件面：同一条会话上完成一次合成根写入与读取。
        let files_temp = TempDir::new().unwrap();
        std::fs::create_dir(files_temp.path().join("docs")).unwrap();
        let files_fence = GuestFileFence::new(data.session_id(), data.host_generation()).unwrap();
        let mut files_host = GuestFileHost::new(
            files_fence,
            vec![
                GuestFileRoot::authorize("work", files_temp.path(), GuestFileRootAccess::ReadWrite)
                    .unwrap(),
            ],
        )
        .unwrap();
        let wrote = service
            .file_submit(
                machine,
                GuestFileRequest::Write {
                    root: "work".to_owned(),
                    path: "docs/shared.txt".to_owned(),
                    data: b"same session".to_vec(),
                    overwrite: false,
                    sha256: None,
                },
                "client-a",
                Some(5_000),
            )
            .unwrap();
        for _ in 0..4 {
            let _ = file_cycle(&mut files_host, data.p12_mut()).unwrap();
            if service
                .file_operation(machine, wrote.operation)
                .unwrap()
                .state
                == FileOperationState::Completed
            {
                break;
            }
        }
        assert_eq!(
            service
                .file_operation(machine, wrote.operation)
                .unwrap()
                .state,
            FileOperationState::Completed
        );
        assert_eq!(
            std::fs::read(files_temp.path().join("docs/shared.txt")).unwrap(),
            b"same session"
        );

        // 3) 命令执行后同一条会话仍然可用：会话标识未变，文本同步继续成功。
        assert_eq!(data.session_id(), session_id);
        assert_eq!(data.p12_mut().session_id(), session_id);
        let outcome = data
            .send_text_synced(
                &mut guest_service,
                &mut guest_sync,
                "会话仍活".to_owned(),
                true,
            )
            .unwrap();
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(host_clipboard.lock().unwrap().last_text(), Some("会话仍活"));
        assert!(
            service
                .status(machine)
                .session
                .is_some_and(|s| s.is_open() && s.session_id == session_id),
            "文本/命令/文件/应用数据面必须共用同一条仍然活跃的 P12 会话"
        );

        // 3) 应用助手中继也附着在这条会话上：握手、目录命令与文本/命令共用同一
        // P12 会话，不另开 open_session。
        use taovm_apps_protocol::{
            AppsRelayGuest, AppsRelayHost, HelperCapabilities, HelperRequest, HelperResponse,
            HelperVersion, PROTOCOL_VERSION, RELAY_VERSION, RequestId,
        };
        let p12 = data.p12_mut();
        let send = |session: &mut GuestSession, message: AppsRelayGuest| {
            session
                .send_data(&serde_json::to_value(message).unwrap())
                .unwrap();
        };
        send(
            p12,
            AppsRelayGuest::AppsState {
                relay_version: RELAY_VERSION,
                state: taovm_apps_protocol::RelayHelperState::Starting,
            },
        );
        send(
            p12,
            AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response: HelperResponse::Welcome {
                    request_id: RequestId::new(u64::MAX - 1).unwrap(),
                    protocol_version: PROTOCOL_VERSION,
                    helper_version: HelperVersion::parse("0.2.0-p18").unwrap(),
                    capabilities: HelperCapabilities::p18(),
                },
            },
        );
        send(
            p12,
            AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response: HelperResponse::PermissionReport {
                    request_id: RequestId::new(u64::MAX - 2).unwrap(),
                    screen_recording: taovm_apps_protocol::PermissionStatus::Granted,
                    accessibility: taovm_apps_protocol::PermissionStatus::Granted,
                },
            },
        );
        // 一次 poll 确保前面三条控制消息已被同一条会话线程按顺序处理。
        let poll = serde_json::to_value(AppsRelayGuest::AppsPoll {
            relay_version: RELAY_VERSION,
        })
        .unwrap();
        let first_reply = p12.request_data(&poll).unwrap();
        let first_reply: AppsRelayHost = serde_json::from_value(first_reply).unwrap();
        assert!(matches!(
            first_reply,
            AppsRelayHost::AppsCommand { command: None, .. }
        ));
        let relay = apps_hub
            .session(machine, 1)
            .expect("apps session registered on the same P12 session");
        assert!(relay.report().report.helper.is_ready());

        let list = HelperRequest::ListApps {
            request_id: relay.next_request_id().unwrap(),
            limit: 512,
        };
        let list_id = list.request_id();
        let host = thread::spawn(move || relay.issue(list, Duration::from_secs(2)));
        let mut handled = false;
        for _ in 0..100 {
            let reply = data.p12_mut().request_data(&poll).unwrap();
            let reply: AppsRelayHost = serde_json::from_value(reply).unwrap();
            if let AppsRelayHost::AppsCommand {
                command:
                    Some(taovm_apps_protocol::AppsRelayCommand::Helper {
                        request: HelperRequest::ListApps { .. },
                    }),
                ..
            } = reply
            {
                data.p12_mut()
                    .send_data(
                        &serde_json::to_value(AppsRelayGuest::AppsControl {
                            relay_version: RELAY_VERSION,
                            response: HelperResponse::Apps {
                                request_id: list_id,
                                apps: Vec::new(),
                                truncated: false,
                            },
                        })
                        .unwrap(),
                    )
                    .unwrap();
                handled = true;
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            handled,
            "host command must arrive through the shared session"
        );
        let response = host.join().unwrap().unwrap();
        assert!(matches!(response, HelperResponse::Apps { .. }));
        assert!(apps_hub.report(machine, 1).report.evidence.catalog_loaded);
        assert_eq!(data.p12_mut().session_id(), session_id);
        assert!(
            service
                .status(machine)
                .session
                .is_some_and(|s| s.is_open() && s.session_id == session_id),
            "应用中继不能取代或关闭同一条 P12 会话"
        );

        // 4) 宿主侧观察来宾断线：中继会话随已认证会话关闭并清除画面证据；
        // 同一来宾重新建立会话后必须得到新的中继会话并重新握手。
        drop(data);
        wait_until("session closed after drop", || {
            service
                .status(machine)
                .session
                .as_ref()
                .is_some_and(|session| session.closed_at_unix_ms.is_some())
        });
        wait_until("apps relay disconnected with the session", || {
            !apps_hub.report(machine, 1).connected
        });
        let mut p12 = client.open_session().unwrap();
        let reconnected_session_id = p12.session_id();
        assert_ne!(reconnected_session_id, session_id);
        assert!(p12.capabilities().iter().any(|name| name == "apps"));
        send(
            &mut p12,
            AppsRelayGuest::AppsState {
                relay_version: RELAY_VERSION,
                state: taovm_apps_protocol::RelayHelperState::Starting,
            },
        );
        send(
            &mut p12,
            AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response: HelperResponse::Welcome {
                    request_id: RequestId::new(u64::MAX - 1).unwrap(),
                    protocol_version: PROTOCOL_VERSION,
                    helper_version: HelperVersion::parse("0.2.0-p18").unwrap(),
                    capabilities: HelperCapabilities::p18(),
                },
            },
        );
        send(
            &mut p12,
            AppsRelayGuest::AppsControl {
                relay_version: RELAY_VERSION,
                response: HelperResponse::PermissionReport {
                    request_id: RequestId::new(u64::MAX - 2).unwrap(),
                    screen_recording: taovm_apps_protocol::PermissionStatus::Granted,
                    accessibility: taovm_apps_protocol::PermissionStatus::Granted,
                },
            },
        );
        let reply = p12.request_data(&poll).unwrap();
        let reply: AppsRelayHost = serde_json::from_value(reply).unwrap();
        assert!(matches!(
            reply,
            AppsRelayHost::AppsCommand { command: None, .. }
        ));
        wait_until("reconnected apps session is ready", || {
            apps_hub.session(machine, 1).is_some_and(|session| {
                session.session_id() == reconnected_session_id
                    && session.report().connected
                    && session.report().report.helper.is_ready()
            })
        });
        assert!(
            !apps_hub.report(machine, 1).report.evidence.catalog_loaded,
            "new session starts without the old catalog evidence"
        );
    }

    /// 合成根完整回环：列举/写入/读取/分块上传/移动、默认不覆盖与只读根拒绝。
    ///
    /// 只使用临时目录作为“来宾根”，经真实回环 TLS 与文件数据帧驱动；验证
    /// 宿主不接触路径、来宾按根授权与相对路径访问，以及摘要校验与原子提交。
    #[test]
    fn guest_files_round_trip_over_the_trusted_channel() {
        let (service, machine, mut client, temp) =
            paired_files_channel("files-e2e", &[Capability::GuestFiles]);
        let mut session = client.open_session().unwrap();
        assert!(
            session
                .capabilities()
                .iter()
                .any(|name| name == "guest_files"),
            "files capability must be negotiated"
        );
        assert!(service.file_status(machine).connected);
        let fence = GuestFileFence::new(session.session_id(), session.host_generation()).unwrap();
        let roots = vec![
            GuestFileRoot::authorize("work", temp.path(), GuestFileRootAccess::ReadWrite).unwrap(),
            GuestFileRoot::authorize("ro", temp.path().join("ro"), GuestFileRootAccess::ReadOnly)
                .unwrap(),
        ];
        let mut guest = GuestFileHost::new(fence, roots).unwrap();

        // 写入 + 摘要校验。
        let written = file_complete(
            &service,
            machine,
            GuestFileRequest::Write {
                root: "work".to_owned(),
                path: "docs/note.txt".to_owned(),
                data: b"hello guest".to_vec(),
                overwrite: false,
                sha256: Some(taovm_guest_files::sha256_hex(b"hello guest")),
            },
            "client-a",
            &mut guest,
            &mut session,
        )
        .unwrap();
        assert!(matches!(
            written,
            GuestFileOutcome::Written {
                bytes: 11,
                overwritten: false,
                ..
            }
        ));
        // 默认不覆盖。
        let conflict = file_complete(
            &service,
            machine,
            GuestFileRequest::Write {
                root: "work".to_owned(),
                path: "docs/note.txt".to_owned(),
                data: b"other".to_vec(),
                overwrite: false,
                sha256: None,
            },
            "client-a",
            &mut guest,
            &mut session,
        )
        .unwrap_err();
        assert!(
            conflict.message().contains("file_already_exists"),
            "{}",
            conflict.message()
        );

        // 读取分块。
        let read = file_complete(
            &service,
            machine,
            GuestFileRequest::Read {
                root: "work".to_owned(),
                path: "docs/note.txt".to_owned(),
                offset: 0,
                max_bytes: 16,
            },
            "client-a",
            &mut guest,
            &mut session,
        )
        .unwrap();
        match read {
            GuestFileOutcome::Read {
                next_offset,
                eof,
                chunk_sha256,
                data_base64,
                ..
            } => {
                assert_eq!(next_offset, 11);
                assert!(eof);
                assert_eq!(chunk_sha256, taovm_guest_files::sha256_hex(b"hello guest"));
                assert_eq!(
                    taovm_guest_files::decode_chunk(&data_base64, 16).unwrap(),
                    b"hello guest"
                );
            }
            other => panic!("unexpected read result: {other:?}"),
        }

        // 分块上传：首块不提交、第二块摘要校验后原子提交。
        let upload_id = Uuid::new_v4();
        let first = file_complete(
            &service,
            machine,
            GuestFileRequest::Upload {
                upload_id,
                root: "work".to_owned(),
                path: "docs/big.bin".to_owned(),
                offset: 0,
                data: b"abc".to_vec(),
                finish: false,
                overwrite: false,
                sha256: None,
            },
            "client-a",
            &mut guest,
            &mut session,
        )
        .unwrap();
        assert!(matches!(
            first,
            GuestFileOutcome::Uploaded {
                committed: false,
                next_offset: 3,
                ..
            }
        ));
        let second = file_complete(
            &service,
            machine,
            GuestFileRequest::Upload {
                upload_id,
                root: "work".to_owned(),
                path: "docs/big.bin".to_owned(),
                offset: 3,
                data: b"def".to_vec(),
                finish: true,
                overwrite: false,
                sha256: Some(taovm_guest_files::sha256_hex(b"abcdef")),
            },
            "client-a",
            &mut guest,
            &mut session,
        )
        .unwrap();
        assert!(matches!(
            second,
            GuestFileOutcome::Uploaded {
                committed: true,
                bytes: 6,
                ..
            }
        ));
        assert_eq!(
            std::fs::read(temp.path().join("docs/big.bin")).unwrap(),
            b"abcdef"
        );

        // 同根移动与目录列举。
        let moved = file_complete(
            &service,
            machine,
            GuestFileRequest::Move {
                root: "work".to_owned(),
                from: "docs/note.txt".to_owned(),
                to: "docs/moved.txt".to_owned(),
                overwrite: false,
            },
            "client-a",
            &mut guest,
            &mut session,
        )
        .unwrap();
        assert_eq!(moved, GuestFileOutcome::Moved { overwritten: false });
        let listing = file_complete(
            &service,
            machine,
            GuestFileRequest::List {
                root: "work".to_owned(),
                path: Some("docs".to_owned()),
            },
            "client-a",
            &mut guest,
            &mut session,
        )
        .unwrap();
        match listing {
            GuestFileOutcome::Listing { entries, .. } => {
                let names: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
                assert!(names.contains(&"big.bin"), "{names:?}");
                assert!(names.contains(&"moved.txt"), "{names:?}");
            }
            other => panic!("unexpected listing: {other:?}"),
        }

        // 只读根拒绝写入。
        let readonly = file_complete(
            &service,
            machine,
            GuestFileRequest::Write {
                root: "ro".to_owned(),
                path: "x.txt".to_owned(),
                data: b"x".to_vec(),
                overwrite: false,
                sha256: None,
            },
            "client-a",
            &mut guest,
            &mut session,
        )
        .unwrap_err();
        assert!(
            readonly.message().contains("file_root_read_only"),
            "{}",
            readonly.message()
        );
    }

    /// 文件面超时、撤销清理与能力闸门。
    #[test]
    fn guest_files_timeout_revoke_and_capability_gates() {
        let (service, machine, mut client, temp) =
            paired_files_channel("files-timeout", &[Capability::GuestFiles]);
        let mut session = client.open_session().unwrap();
        let fence = GuestFileFence::new(session.session_id(), session.host_generation()).unwrap();
        let mut guest_host = GuestFileHost::new(
            fence,
            vec![
                GuestFileRoot::authorize("work", temp.path(), GuestFileRootAccess::ReadWrite)
                    .unwrap(),
            ],
        )
        .unwrap();

        // 未轮询时操作按超时收敛，不返回假成功。
        let view = service
            .file_submit(
                machine,
                GuestFileRequest::List {
                    root: "work".to_owned(),
                    path: None,
                },
                "client-a",
                Some(80),
            )
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(120));
        let timed = service.file_operation(machine, view.operation).unwrap();
        assert_eq!(timed.state, FileOperationState::TimedOut);
        assert_eq!(timed.code.as_deref(), Some("file_timeout"));

        // 未提交上传在撤销时取消操作并由来宾清理临时文件。
        let upload_id = Uuid::new_v4();
        let partial = file_complete(
            &service,
            machine,
            GuestFileRequest::Upload {
                upload_id,
                root: "work".to_owned(),
                path: "pending.bin".to_owned(),
                offset: 0,
                data: b"part".to_vec(),
                finish: false,
                overwrite: false,
                sha256: None,
            },
            "client-a",
            &mut guest_host,
            &mut session,
        )
        .unwrap();
        assert!(matches!(
            partial,
            GuestFileOutcome::Uploaded {
                committed: false,
                ..
            }
        ));
        let temp_files = || -> Vec<PathBuf> {
            std::fs::read_dir(temp.path())
                .unwrap()
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.contains(".taovm-upload-"))
                })
                .collect()
        };
        assert_eq!(temp_files().len(), 1);
        let stopped = service.file_stop_client(machine, Some("client-a"));
        assert_eq!(stopped, 0, "no in-flight op, but upload session must abort");
        for _ in 0..4 {
            let _ = file_cycle(&mut guest_host, &mut session);
        }
        assert!(
            temp_files().is_empty(),
            "revocation must remove upload temp files"
        );

        // 在途操作被撤销后不再报成功。
        let queued = service
            .file_submit(
                machine,
                GuestFileRequest::List {
                    root: "work".to_owned(),
                    path: None,
                },
                "client-b",
                Some(5_000),
            )
            .unwrap();
        assert_eq!(service.file_stop_client(machine, Some("client-b")), 1);
        assert_eq!(
            service
                .file_operation(machine, queued.operation)
                .unwrap()
                .state,
            FileOperationState::Cancelled
        );

        // 能力未协商：文件面不绑定，但会话不关闭；状态报告能力缺失。
        let (service2, machine2, mut client2, _) =
            paired_files_channel("files-cap-missing", &[Capability::FileTransfer]);
        let mut session2 = client2.open_session().unwrap();
        assert!(
            !session2
                .capabilities()
                .iter()
                .any(|name| name == "guest_files")
        );
        let status = service2.file_status(machine2);
        assert!(status.enabled);
        assert!(!status.connected);
        assert_eq!(
            status.last_error.as_ref().map(|error| error.code.as_str()),
            Some("file_capability_missing")
        );
        let error = service2
            .file_submit(
                machine2,
                GuestFileRequest::List {
                    root: "work".to_owned(),
                    path: None,
                },
                "client-a",
                None,
            )
            .unwrap_err();
        assert_eq!(error.code(), "file_not_connected");
        session2.close().unwrap();

        // 未配置文件面：不声明能力，提交返回未启用。
        let service3 = service_with("files-disabled", Arc::new(MemoryStores::default()));
        let machine3 = Uuid::new_v4();
        let secret = [0x65u8; 32];
        let addr = listening(&service3, machine3, RunBinding::new(1, secret).unwrap());
        let offer = service3.begin_pairing(machine3).unwrap();
        let mut client3 = guest(machine3, addr, secret, &[Capability::GuestFiles]);
        client3.pair(&token_from(&offer)).unwrap();
        let mut session3 = client3.open_session().unwrap();
        assert!(
            !session3
                .capabilities()
                .iter()
                .any(|name| name == "guest_files")
        );
        let error = service3
            .file_submit(
                machine3,
                GuestFileRequest::List {
                    root: "work".to_owned(),
                    path: None,
                },
                "client-a",
                None,
            )
            .unwrap_err();
        assert_eq!(error.code(), "file_not_enabled");
        session3.close().unwrap();
    }

    /// 真实回环 TLS 通道的慢轮询回归：写入动作已派发到来宾但未完成时，
    /// 策略停止不能在等待层阻塞或伪装成未发生；等待方必须得到 `file_outcome_unknown`。
    /// 用线程启动握手与回环会话本身同步，不靠固定 sleep 猜测时序。
    #[test]
    fn slow_file_poll_stop_reports_outcome_unknown_over_the_real_channel() {
        let (service, machine, mut client, temp) =
            paired_files_channel("files-slow-poll", &[Capability::GuestFiles]);
        let mut session = client.open_session().unwrap();
        let fence = GuestFileFence::new(session.session_id(), session.host_generation()).unwrap();
        let mut guest = GuestFileHost::new(
            fence,
            vec![
                GuestFileRoot::authorize("work", temp.path(), GuestFileRootAccess::ReadWrite)
                    .unwrap(),
            ],
        )
        .unwrap();
        let view = service
            .file_submit_with_cancel(
                machine,
                GuestFileRequest::Write {
                    root: "work".to_owned(),
                    path: "slow.txt".to_owned(),
                    data: b"slow".to_vec(),
                    overwrite: false,
                    sha256: None,
                },
                "client-a",
                Some(5_000),
                None,
            )
            .unwrap();
        // 来宾只取走动作、不确认也不执行：宿主观测到操作已派发但尚未终局。
        let poll = guest.poll(unix_ms_now());
        let reply = session
            .request_data(&encode_file_poll(&poll))
            .expect("dispatched file action");
        let directive: GuestFileDirective = serde_json::from_value(reply).expect("file directive");
        assert!(
            matches!(directive, GuestFileDirective::FileAction { .. }),
            "write must have been dispatched to the slow guest: {directive:?}"
        );
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(0);
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                entered_tx.send(()).expect("waiter handshake");
                service.file_wait(machine, view.operation, Some(5_000), None)
            });
            entered_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("waiter thread starts before policy stop");
            let stopped = service.file_stop_client(machine, Some("client-a"));
            assert_eq!(stopped, 1, "the dispatched write must be stopped");
            let error = waiter
                .join()
                .expect("waiter thread joins")
                .expect_err("dispatched mutation must not report success after stop");
            assert!(
                error.message().contains("file_outcome_unknown"),
                "outcome unknown must be preserved: {}",
                error.message()
            );
        });
        let current = service.file_operation(machine, view.operation).unwrap();
        assert_eq!(current.state, FileOperationState::Uncertain);
        assert_eq!(current.code.as_deref(), Some("file_outcome_unknown"));
        session.close().unwrap();
    }

    /// 请求级取消在真实等待循环中不等来宾轮询返回：取消标志置位后，已派发写入
    /// 必须立即收敛为 `file_outcome_unknown`，等待线程无需来宾动作或硬等超时。
    #[test]
    fn slow_file_poll_request_cancel_reports_outcome_unknown_over_the_real_channel() {
        let (service, machine, mut client, temp) =
            paired_files_channel("files-slow-cancel", &[Capability::GuestFiles]);
        let mut session = client.open_session().unwrap();
        let fence = GuestFileFence::new(session.session_id(), session.host_generation()).unwrap();
        let mut guest = GuestFileHost::new(
            fence,
            vec![
                GuestFileRoot::authorize("work", temp.path(), GuestFileRootAccess::ReadWrite)
                    .unwrap(),
            ],
        )
        .unwrap();
        let view = service
            .file_submit_with_cancel(
                machine,
                GuestFileRequest::Move {
                    root: "work".to_owned(),
                    from: "from.txt".to_owned(),
                    to: "to.txt".to_owned(),
                    overwrite: false,
                },
                "client-a",
                Some(5_000),
                None,
            )
            .unwrap();
        let poll = guest.poll(unix_ms_now());
        let reply = session
            .request_data(&encode_file_poll(&poll))
            .expect("dispatched move action");
        let directive: GuestFileDirective = serde_json::from_value(reply).expect("file directive");
        assert!(
            matches!(directive, GuestFileDirective::FileAction { .. }),
            "move must have been dispatched before request cancel: {directive:?}"
        );
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(0);
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                entered_tx.send(()).expect("waiter handshake");
                service.file_wait(machine, view.operation, Some(5_000), Some(&cancelled))
            });
            entered_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("waiter thread starts before request cancel");
            cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
            let error = waiter
                .join()
                .expect("waiter thread joins")
                .expect_err("dispatched move must not report success after cancel");
            assert!(
                error.message().contains("file_outcome_unknown"),
                "request cancel must preserve outcome-unknown semantics: {}",
                error.message()
            );
        });
        let current = service.file_operation(machine, view.operation).unwrap();
        assert_eq!(current.state, FileOperationState::Uncertain);
        assert_eq!(current.code.as_deref(), Some("file_outcome_unknown"));
        session.close().unwrap();
    }

    /// 窄窗口回归：短提交返回后、等待按机器重新取文件面之前，会话恰好停止或重建。
    ///
    /// 等待必须使用提交时捕获的同一文件面与会话隔离：已派发写入因旧会话关闭/换代
    /// 成为结果不确定时返回 `file_outcome_unknown`，不能误报 `file_not_connected`
    /// 或 `file_invalid_state`；未派发写入结果确定未发生，仍保持 `file_session_superseded`。
    #[test]
    fn file_wait_after_channel_stop_or_rebuild_uses_submit_plane() {
        for rebuild in [false, true] {
            for dispatched in [false, true] {
                let (service, machine, mut client, temp) = paired_files_channel(
                    &format!("files-window-{rebuild}-{dispatched}"),
                    &[Capability::GuestFiles],
                );
                let mut session = client.open_session().unwrap();
                let fence =
                    GuestFileFence::new(session.session_id(), session.host_generation()).unwrap();
                let mut guest = GuestFileHost::new(
                    fence,
                    vec![
                        GuestFileRoot::authorize(
                            "work",
                            temp.path(),
                            GuestFileRootAccess::ReadWrite,
                        )
                        .unwrap(),
                    ],
                )
                .unwrap();
                let view = service
                    .file_submit_with_cancel(
                        machine,
                        GuestFileRequest::Write {
                            root: "work".to_owned(),
                            path: "window.txt".to_owned(),
                            data: b"window".to_vec(),
                            overwrite: false,
                            sha256: None,
                        },
                        "client-a",
                        Some(5_000),
                        None,
                    )
                    .unwrap();
                if dispatched {
                    let poll = guest.poll(unix_ms_now());
                    let reply = session
                        .request_data(&encode_file_poll(&poll))
                        .expect("dispatched file action");
                    let directive: GuestFileDirective =
                        serde_json::from_value(reply).expect("file directive");
                    assert!(
                        matches!(directive, GuestFileDirective::FileAction { .. }),
                        "write must be dispatched before channel stop/rebuild: {directive:?}"
                    );
                }
                // 在短提交返回之后、等待开始之前停掉或重建整个通道：旧文件面仍被
                // 会话关闭/换代收敛，而新通道拥有另一套文件面。
                service.stop(machine).expect("stop channel");
                let _ = session.close();
                if rebuild {
                    service
                        .start(machine, RunBinding::new(2, [0x77u8; 32]).unwrap())
                        .expect("rebuild channel");
                }
                let error = service
                    .file_wait(machine, view.operation, Some(5_000), None)
                    .expect_err("closed channel must not report a committed write as success");
                if dispatched {
                    assert!(
                        error.message().contains("file_outcome_unknown"),
                        "dispatched write must stay uncertain after stop/rebuild={rebuild}: {}",
                        error.message()
                    );
                } else {
                    assert!(
                        error.message().contains("file_session_superseded"),
                        "queued write is known not committed after stop/rebuild={rebuild}: {}",
                        error.message()
                    );
                }
                assert!(
                    !error.message().contains("file_not_connected")
                        && !error.message().contains("file_invalid_state"),
                    "wait must not lose the submitted plane after stop/rebuild={rebuild}: {}",
                    error.message()
                );
                if rebuild {
                    service.stop(machine).expect("stop rebuilt channel");
                }
            }
        }
    }

    /// 同机后续提交不得淘汰尚未等待的旧票面：A 提交 → 通道停止换代 → 同机 B 成功
    /// 提交（新文件面）→ A 才进入 wait，仍必须取得 A 原文件面的真实终态。
    #[test]
    fn same_machine_second_submit_keeps_prior_ticket_result_after_channel_rebuild() {
        for dispatched in [false, true] {
            let (service, machine, mut client, temp) =
                paired_files_channel(&format!("files-ab-{dispatched}"), &[Capability::GuestFiles]);
            let mut session = client.open_session().unwrap();
            let fence =
                GuestFileFence::new(session.session_id(), session.host_generation()).unwrap();
            let mut guest_a = GuestFileHost::new(
                fence,
                vec![
                    GuestFileRoot::authorize("work", temp.path(), GuestFileRootAccess::ReadWrite)
                        .unwrap(),
                ],
            )
            .unwrap();
            let first = service
                .file_submit_with_cancel(
                    machine,
                    GuestFileRequest::Write {
                        root: "work".to_owned(),
                        path: "a.txt".to_owned(),
                        data: b"a".to_vec(),
                        overwrite: false,
                        sha256: None,
                    },
                    "client-a",
                    Some(5_000),
                    None,
                )
                .unwrap();
            if dispatched {
                let poll = guest_a.poll(unix_ms_now());
                let reply = session
                    .request_data(&encode_file_poll(&poll))
                    .expect("dispatched file action");
                let directive: GuestFileDirective =
                    serde_json::from_value(reply).expect("file directive");
                assert!(matches!(directive, GuestFileDirective::FileAction { .. }));
            }
            // 停止旧通道并换代建立新通道，接入新的已配对来宾后才让 B 成功提交。
            service.stop(machine).expect("stop old channel");
            let _ = session.close();
            let addr = listening(&service, machine, RunBinding::new(2, [0x79u8; 32]).unwrap());
            let offer = service.begin_pairing(machine).unwrap();
            let mut client_b = guest(machine, addr, [0x79u8; 32], &[Capability::GuestFiles]);
            client_b.pair(&token_from(&offer)).unwrap();
            let mut session_b = client_b.open_session().unwrap();
            let second = service
                .file_submit_with_cancel(
                    machine,
                    GuestFileRequest::Write {
                        root: "work".to_owned(),
                        path: "b.txt".to_owned(),
                        data: b"b".to_vec(),
                        overwrite: false,
                        sha256: None,
                    },
                    "client-b",
                    Some(5_000),
                    None,
                )
                .expect("second submit on rebuilt channel");
            assert_ne!(first.operation, second.operation);
            let error = service
                .file_wait(machine, first.operation, Some(5_000), None)
                .expect_err("first operation must not report success after old channel stop");
            if dispatched {
                assert!(
                    error.message().contains("file_outcome_unknown"),
                    "A dispatched write must keep its original uncertain result: {}",
                    error.message()
                );
            } else {
                assert!(
                    error.message().contains("file_session_superseded"),
                    "A queued write must keep its original superseded result: {}",
                    error.message()
                );
            }
            assert!(
                !error.message().contains("file_invalid_state")
                    && !error.message().contains("file_not_connected"),
                "second submit must not drop A's pending ticket: {}",
                error.message()
            );
            let _ = session_b.close();
            service.stop(machine).expect("stop rebuilt channel");
        }
    }

    /// 实际票面持有原文件面与操作身份：通道停止换代后仍可等待；跨机传入在
    /// 触碰任何文件面前直接拒绝，避免错误机器串用旧操作。
    #[test]
    fn file_wait_ticket_survives_rebuild_and_rejects_cross_machine_use() {
        let (service, machine, mut client, temp) =
            paired_files_channel("files-ticket", &[Capability::GuestFiles]);
        let mut session = client.open_session().unwrap();
        let fence = GuestFileFence::new(session.session_id(), session.host_generation()).unwrap();
        let mut guest = GuestFileHost::new(
            fence,
            vec![
                GuestFileRoot::authorize("work", temp.path(), GuestFileRootAccess::ReadWrite)
                    .unwrap(),
            ],
        )
        .unwrap();
        let (view, ticket) = service
            .file_submit_with_cancel_ticket(
                machine,
                GuestFileRequest::Write {
                    root: "work".to_owned(),
                    path: "ticket.txt".to_owned(),
                    data: b"ticket".to_vec(),
                    overwrite: false,
                    sha256: None,
                },
                "client-a",
                Some(5_000),
                None,
            )
            .unwrap();
        let poll = guest.poll(unix_ms_now());
        let reply = session
            .request_data(&encode_file_poll(&poll))
            .expect("dispatched file action");
        let directive: GuestFileDirective = serde_json::from_value(reply).expect("file directive");
        assert!(matches!(directive, GuestFileDirective::FileAction { .. }));
        let wrong = service
            .file_wait_ticket(Uuid::new_v4(), ticket.clone(), Some(5_000), None)
            .expect_err("cross-machine wait must be rejected");
        assert!(wrong.message().contains("file_invalid_state"));
        service.stop(machine).expect("stop channel");
        let _ = session.close();
        let error = service
            .file_wait_ticket(machine, ticket, Some(5_000), None)
            .expect_err("dispatched write must stay uncertain after channel stop");
        assert!(
            error.message().contains("file_outcome_unknown"),
            "captured ticket must use its original plane: {}",
            error.message()
        );
        assert!(!error.message().contains("file_invalid_state"));
        let _ = view;
    }

    /// 生成结构完整的最小合成 PNG，只用于图片剪贴板验收；不访问真实剪贴板。
    fn synthetic_png(width: u32, height: u32) -> Vec<u8> {
        fn crc32(bytes: &[u8]) -> u32 {
            let mut crc = 0xffff_ffffu32;
            for byte in bytes {
                crc ^= u32::from(*byte);
                for _ in 0..8 {
                    crc = if crc & 1 != 0 {
                        0xedb8_8320 ^ (crc >> 1)
                    } else {
                        crc >> 1
                    };
                }
            }
            !crc
        }
        fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(kind);
            out.extend_from_slice(data);
            let mut input = Vec::with_capacity(4 + data.len());
            input.extend_from_slice(kind);
            input.extend_from_slice(data);
            out.extend_from_slice(&crc32(&input).to_be_bytes());
        }
        let mut png = Vec::new();
        png.extend_from_slice(&taovm_transfer::PNG_SIGNATURE);
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        push_chunk(&mut png, b"IHDR", &ihdr);
        push_chunk(
            &mut png,
            b"IDAT",
            &[0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
        );
        push_chunk(&mut png, b"IEND", &[]);
        png
    }

    /// 生成带合法 tEXt 辅助块的大尺寸合成 PNG；用于产生多分块传输。
    fn synthetic_png_padded(width: u32, height: u32, padding: usize) -> Vec<u8> {
        fn crc32(bytes: &[u8]) -> u32 {
            let mut crc = 0xffff_ffffu32;
            for byte in bytes {
                crc ^= u32::from(*byte);
                for _ in 0..8 {
                    crc = if crc & 1 != 0 {
                        0xedb8_8320 ^ (crc >> 1)
                    } else {
                        crc >> 1
                    };
                }
            }
            !crc
        }
        fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(kind);
            out.extend_from_slice(data);
            let mut input = Vec::with_capacity(4 + data.len());
            input.extend_from_slice(kind);
            input.extend_from_slice(data);
            out.extend_from_slice(&crc32(&input).to_be_bytes());
        }
        let mut png = Vec::new();
        png.extend_from_slice(&taovm_transfer::PNG_SIGNATURE);
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        push_chunk(&mut png, b"IHDR", &ihdr);
        let mut text = vec![b'p'; padding];
        text.extend_from_slice(b"\0padding");
        push_chunk(&mut png, b"tEXt", &text);
        push_chunk(
            &mut png,
            b"IDAT",
            &[0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
        );
        push_chunk(&mut png, b"IEND", &[]);
        png
    }

    /// 在测试中手动发一次 Poll 并取出宿主动作；用于构造传输中途取消时序。
    fn poll_guest(session: &mut GuestTransferSession, ack: Option<GuestAck>) -> HostAction {
        let value = serde_json::to_value(GuestRequest::Poll { ack }).unwrap();
        let reply = session.p12_mut().request_data(&value).unwrap();
        let reply: HostReply = serde_json::from_value(reply).unwrap();
        match reply {
            HostReply::Action { action } => action,
            other => panic!("expected host action, got {other:?}"),
        }
    }

    /// 递归统计测试目录内普通文件数量；用于断言拒绝路径不留下暂存文件。
    fn count_files(path: &std::path::Path) -> usize {
        let Ok(entries) = std::fs::read_dir(path) else {
            return 0;
        };
        let mut total = 0usize;
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                total += count_files(&entry.path());
            } else if file_type.is_file() {
                total += 1;
            }
        }
        total
    }

    /// 图片能力回环测试夹具：持有临时目录、合成适配器与会话对象以便复用。
    struct ImageFixture {
        host_staging: TempDir,
        guest_staging: TempDir,
        host_clipboard: Arc<Mutex<InMemoryTextClipboard>>,
        guest_clipboard: Arc<Mutex<InMemoryTextClipboard>>,
        service: GuestChannelService,
        machine: Uuid,
        session: GuestTransferSession,
        guest_service: TransferService,
        guest_text: TextSync,
        guest_image: ImageSync,
    }

    /// 建立一条开启图片能力的受控回环 TLS 会话；只用合成适配器。
    fn image_fixture(label: &str, policy: ClipboardPolicy) -> ImageFixture {
        let host_staging = TempDir::new().unwrap();
        let guest_staging = TempDir::new().unwrap();
        let host_clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let guest_clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let service = service_with_settings(
            settings(label).with_text_sync(TextSyncSettings {
                staging_root: host_staging.path().to_path_buf(),
                clipboard: shared_text_clipboard(Arc::clone(&host_clipboard)),
                policy: policy.clone(),
                limits: TransferLimits::default(),
                lock_probe: None,
                caller_lock_evidence: true,
            }),
            Arc::new(MemoryStores::default()),
        );
        let machine = Uuid::new_v4();
        let secret = [0x91u8; 32];
        let status = service
            .start_with_text_policy(
                machine,
                RunBinding::new(1, secret).unwrap(),
                policy.clone(),
                &[],
            )
            .unwrap();
        let ListenerState::Listening(addr) = status.listener else {
            panic!("expected listening");
        };
        service.set_system_locked(false).unwrap();
        service.set_text_focus(machine, true).unwrap();
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(
            machine,
            addr,
            secret,
            &[
                Capability::ClipboardText,
                Capability::ClipboardImage,
                Capability::FileTransfer,
            ],
        );
        client.pair(&token_from(&offer)).unwrap();
        let p12 = client.open_session().unwrap();
        let mut guest_service = TransferService::new(ServiceConfig {
            staging_root: guest_staging.path().to_path_buf(),
            limits: TransferLimits::default(),
        })
        .unwrap();
        let session = GuestTransferSession::open(p12, &mut guest_service).unwrap();
        let grant = session.grant().unwrap();
        let mut guest_text = TextSync::new(
            shared_text_clipboard(Arc::clone(&guest_clipboard)),
            policy.clone(),
            TransferLimits::default(),
        )
        .unwrap()
        .with_caller_lock_evidence();
        let mut guest_image = ImageSync::new(
            shared_text_clipboard(Arc::clone(&guest_clipboard)),
            policy.clone(),
            TransferLimits::default(),
        )
        .unwrap()
        .with_caller_lock_evidence();
        guest_text.bind(&grant).unwrap();
        guest_image.bind(&grant).unwrap();
        guest_text.set_focus(&mut guest_service, true).unwrap();
        guest_image.set_focus(&mut guest_service, true).unwrap();
        guest_text.set_locked(&mut guest_service, false).unwrap();
        guest_image.set_locked(&mut guest_service, false).unwrap();
        guest_service
            .set_clipboard_policy(session.transfer_session(), policy)
            .unwrap();
        ImageFixture {
            host_staging,
            guest_staging,
            host_clipboard,
            guest_clipboard,
            service,
            machine,
            session,
            guest_service,
            guest_text,
            guest_image,
        }
    }

    /// 图片能力默认关闭/权限缺失/未验证时不会声明能力或报就绪。
    #[test]
    fn image_sync_requires_explicit_option_and_image_adapter_readiness() {
        let host_staging = TempDir::new().unwrap();
        let host_clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: false,
            allow_files: false,
        };
        let service = service_with_settings(
            settings("image-disabled").with_text_sync(TextSyncSettings {
                staging_root: host_staging.path().to_path_buf(),
                clipboard: shared_text_clipboard(Arc::clone(&host_clipboard)),
                policy: policy.clone(),
                limits: TransferLimits::default(),
                lock_probe: None,
                caller_lock_evidence: true,
            }),
            Arc::new(MemoryStores::default()),
        );
        let machine = Uuid::new_v4();
        let secret = [0x81u8; 32];
        let addr = listening(&service, machine, RunBinding::new(1, secret).unwrap());
        service.set_system_locked(false).unwrap();
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(
            machine,
            addr,
            secret,
            &[
                Capability::ClipboardText,
                Capability::ClipboardImage,
                Capability::FileTransfer,
            ],
        );
        client.pair(&token_from(&offer)).unwrap();
        let p12 = client.open_session().unwrap();
        assert!(
            !p12.capabilities()
                .iter()
                .any(|name| name == "clipboard_image"),
            "image must stay default-off"
        );
        assert_eq!(
            service.image_sync_status(machine).blocker,
            Some(TextSyncBlocker::ImagesDisabled)
        );
        let error = service
            .send_image(machine, "a.png", synthetic_png(1, 1))
            .unwrap_err();
        assert_eq!(error.code(), "image_sync_not_ready");
        assert_eq!(host_clipboard.lock().unwrap().image_writes(), 0);
        drop(p12);
        service.stop(machine).unwrap();

        // 图片适配器权限缺失时即使策略开启也不声明能力、不报告就绪、不读写。
        let host_staging = TempDir::new().unwrap();
        let host_clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        host_clipboard
            .lock()
            .unwrap()
            .set_image_readiness(ClipboardReadiness::PermissionRequired);
        let enabled_policy = ClipboardPolicy {
            allow_images: true,
            ..policy
        };
        let service = service_with_settings(
            settings("image-permission").with_text_sync(TextSyncSettings {
                staging_root: host_staging.path().to_path_buf(),
                clipboard: shared_text_clipboard(Arc::clone(&host_clipboard)),
                policy: enabled_policy.clone(),
                limits: TransferLimits::default(),
                lock_probe: None,
                caller_lock_evidence: true,
            }),
            Arc::new(MemoryStores::default()),
        );
        let machine = Uuid::new_v4();
        let secret = [0x82u8; 32];
        let status = service
            .start_with_text_policy(
                machine,
                RunBinding::new(1, secret).unwrap(),
                enabled_policy.clone(),
                &[],
            )
            .unwrap();
        let ListenerState::Listening(addr) = status.listener else {
            panic!("expected listening");
        };
        service.set_system_locked(false).unwrap();
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(
            machine,
            addr,
            secret,
            &[
                Capability::ClipboardText,
                Capability::ClipboardImage,
                Capability::FileTransfer,
            ],
        );
        client.pair(&token_from(&offer)).unwrap();
        let p12 = client.open_session().unwrap();
        assert!(
            !p12.capabilities()
                .iter()
                .any(|name| name == "clipboard_image")
        );
        assert_eq!(
            service.image_sync_status(machine).blocker,
            Some(TextSyncBlocker::PermissionRequired)
        );
        assert_eq!(host_clipboard.lock().unwrap().image_writes(), 0);
        drop(p12);
        service.stop(machine).unwrap();
    }

    /// 真回环 TLS 上验证图片双向、焦点/锁屏拒绝、取消与断线隔离。
    #[test]
    fn image_sync_bridges_paired_session_with_fake_adapters() {
        let host_staging = TempDir::new().unwrap();
        let guest_staging = TempDir::new().unwrap();
        let host_clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let guest_clipboard = Arc::new(Mutex::new(InMemoryTextClipboard::ready()));
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: true,
            allow_files: false,
        };
        let service = service_with_settings(
            settings("image-sync").with_text_sync(TextSyncSettings {
                staging_root: host_staging.path().to_path_buf(),
                clipboard: shared_text_clipboard(Arc::clone(&host_clipboard)),
                policy: policy.clone(),
                limits: TransferLimits::default(),
                lock_probe: None,
                caller_lock_evidence: true,
            }),
            Arc::new(MemoryStores::default()),
        );
        let machine = Uuid::new_v4();
        let secret = [0x83u8; 32];
        let status = service
            .start_with_text_policy(
                machine,
                RunBinding::new(1, secret).unwrap(),
                policy.clone(),
                &[],
            )
            .unwrap();
        let ListenerState::Listening(addr) = status.listener else {
            panic!("expected listening");
        };
        service.set_system_locked(false).unwrap();
        service.set_text_focus(machine, true).unwrap();
        let offer = service.begin_pairing(machine).unwrap();
        let mut client = guest(
            machine,
            addr,
            secret,
            &[
                Capability::ClipboardText,
                Capability::ClipboardImage,
                Capability::FileTransfer,
            ],
        );
        client.pair(&token_from(&offer)).unwrap();
        let p12 = client.open_session().unwrap();
        assert!(
            p12.capabilities()
                .iter()
                .any(|name| name == "clipboard_image")
        );
        assert!(
            p12.capabilities()
                .iter()
                .any(|name| name == "clipboard_text")
        );
        let mut guest_service = TransferService::new(ServiceConfig {
            staging_root: guest_staging.path().to_path_buf(),
            limits: TransferLimits::default(),
        })
        .unwrap();
        let mut session = GuestTransferSession::open(p12, &mut guest_service).unwrap();
        let grant = session.grant().unwrap();
        let mut guest_text = TextSync::new(
            shared_text_clipboard(Arc::clone(&guest_clipboard)),
            policy.clone(),
            TransferLimits::default(),
        )
        .unwrap()
        .with_caller_lock_evidence();
        let mut guest_image = ImageSync::new(
            shared_text_clipboard(Arc::clone(&guest_clipboard)),
            policy.clone(),
            TransferLimits::default(),
        )
        .unwrap()
        .with_caller_lock_evidence();
        guest_text.bind(&grant).unwrap();
        guest_image.bind(&grant).unwrap();
        guest_text.set_focus(&mut guest_service, true).unwrap();
        guest_image.set_focus(&mut guest_service, true).unwrap();
        guest_text.set_locked(&mut guest_service, false).unwrap();
        guest_image.set_locked(&mut guest_service, false).unwrap();
        guest_service
            .set_clipboard_policy(session.transfer_session(), policy.clone())
            .unwrap();
        assert!(service.image_sync_status(machine).ready);

        // 宿主 -> 来宾：图片经附件分块提交后写入合成图片落点。
        let host_png = synthetic_png(2, 1);
        service
            .send_image(machine, "host.png", host_png.clone())
            .unwrap();
        session
            .receive_host_actions_synced_with_image(
                &mut guest_service,
                &mut guest_text,
                Some(&mut guest_image),
            )
            .unwrap();
        assert_eq!(
            guest_clipboard.lock().unwrap().last_image(),
            Some(host_png.as_slice())
        );
        assert_eq!(
            service.image_sync_status(machine).pending,
            0,
            "回执后宿主图片 pending 必须归零"
        );

        // 来宾 -> 宿主：显式发送另一张图片，宿主写入并回执。
        let guest_png = synthetic_png(3, 2);
        let outcome = session
            .send_image_synced(
                &mut guest_service,
                &mut guest_image,
                "guest.png",
                guest_png.clone(),
                true,
            )
            .unwrap();
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(
            host_clipboard.lock().unwrap().last_image(),
            Some(guest_png.as_slice())
        );
        assert_eq!(service.image_sync_status(machine).applied, 1);
        assert_eq!(service.image_sync_status(machine).pending, 0);

        // 失焦：宿主拒绝发送并取消；来宾发送得到稳定拒绝且不写宿主。
        service.set_text_focus(machine, false).unwrap();
        assert!(!service.image_sync_status(machine).ready);
        assert_eq!(
            service
                .send_image(machine, "blocked.png", synthetic_png(4, 1))
                .unwrap_err()
                .code(),
            "image_sync_not_ready"
        );
        let writes_before = host_clipboard.lock().unwrap().image_writes();
        let error = session
            .send_image_synced(
                &mut guest_service,
                &mut guest_image,
                "blocked.png",
                synthetic_png(5, 1),
                true,
            )
            .unwrap_err();
        assert_eq!(error.code(), "unfocused");
        assert_eq!(host_clipboard.lock().unwrap().image_writes(), writes_before);

        // 重新聚焦前剪贴板里的图片只记基线，不补发历史；之后的新图片才自动发送。
        let while_unfocused = synthetic_png(9, 1);
        host_clipboard.lock().unwrap().set_image(while_unfocused);
        service.set_text_focus(machine, true).unwrap();
        assert!(!service.poll_local_text(machine).unwrap());
        let fresh = synthetic_png(10, 1);
        host_clipboard.lock().unwrap().set_image(fresh.clone());
        assert!(service.poll_local_text(machine).unwrap());
        session
            .receive_host_actions_synced_with_image(
                &mut guest_service,
                &mut guest_text,
                Some(&mut guest_image),
            )
            .unwrap();
        assert_eq!(
            guest_clipboard.lock().unwrap().last_image(),
            Some(fresh.as_slice())
        );
        assert_eq!(service.image_sync_status(machine).pending, 0);

        // 锁屏：即使重新聚焦也不得读写图片，附件必须在接受前被拒绝且不落盘。
        service.set_text_locked(machine, true).unwrap();
        assert_eq!(
            service.image_sync_status(machine).blocker,
            Some(TextSyncBlocker::Locked)
        );
        let locked_error = session
            .send_image_synced(
                &mut guest_service,
                &mut guest_image,
                "locked.png",
                synthetic_png(6, 1),
                true,
            )
            .unwrap_err();
        assert_eq!(locked_error.code(), "locked");
        assert_eq!(host_clipboard.lock().unwrap().image_writes(), writes_before);
        assert_eq!(count_files(host_staging.path()), 0);
        assert_eq!(service.image_sync_status(machine).pending, 0);
        service.set_text_locked(machine, false).unwrap();
        let unlocked_png = synthetic_png(11, 1);
        let outcome = session
            .send_image_synced(
                &mut guest_service,
                &mut guest_image,
                "unlocked.png",
                unlocked_png.clone(),
                true,
            )
            .unwrap();
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(
            host_clipboard.lock().unwrap().last_image(),
            Some(unlocked_png.as_slice())
        );
        assert_eq!(count_files(host_staging.path()), 0);

        // 断线：关闭会话后绑定解绑、pending 清零，状态不再就绪。
        session.close(&mut guest_service).unwrap();
        let status = service.image_sync_status(machine);
        assert!(!status.ready);
        assert_eq!(status.pending, 0);
        assert_eq!(
            service
                .send_image(machine, "after-close.png", synthetic_png(7, 1))
                .unwrap_err()
                .code(),
            "image_sync_not_ready"
        );
    }

    /// 运行中关闭图片/修改方向立即生效：不读取、不发送、不落盘，取消滞留任务。
    #[test]
    fn image_policy_switch_and_direction_apply_to_running_channel() {
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: true,
            allow_files: false,
        };
        let mut fixture = image_fixture("image-policy-runtime", policy.clone());
        let first = synthetic_png(2, 1);
        let outcome = fixture
            .session
            .send_image_synced(
                &mut fixture.guest_service,
                &mut fixture.guest_image,
                "first.png",
                first.clone(),
                true,
            )
            .unwrap();
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().last_image(),
            Some(first.as_slice())
        );

        // 关闭图片：活跃通道立即拒绝并取消；宿主轮询不读取剪贴板。
        let images_off = ClipboardPolicy {
            allow_images: false,
            ..policy.clone()
        };
        fixture
            .service
            .update_clipboard_policy(fixture.machine, images_off)
            .unwrap();
        let status = fixture.service.image_sync_status(fixture.machine);
        assert!(!status.ready);
        assert_eq!(status.blocker, Some(TextSyncBlocker::ImagesDisabled));
        let reads_before = fixture.host_clipboard.lock().unwrap().image_reads();
        fixture
            .host_clipboard
            .lock()
            .unwrap()
            .set_image(synthetic_png(20, 1));
        assert!(!fixture.service.poll_local_text(fixture.machine).unwrap());
        assert!(!fixture.service.poll_local_image(fixture.machine).unwrap());
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().image_reads(),
            reads_before
        );
        assert_eq!(
            fixture
                .service
                .send_image(fixture.machine, "x.png", synthetic_png(21, 1))
                .unwrap_err()
                .code(),
            "image_sync_not_ready"
        );
        let writes_before = fixture.host_clipboard.lock().unwrap().image_writes();
        let error = fixture
            .session
            .send_image_synced(
                &mut fixture.guest_service,
                &mut fixture.guest_image,
                "blocked.png",
                synthetic_png(22, 1),
                true,
            )
            .unwrap_err();
        assert_eq!(error.code(), "policy_denied");
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().image_writes(),
            writes_before
        );
        assert_eq!(count_files(fixture.host_staging.path()), 0);
        assert_eq!(
            fixture.service.image_sync_status(fixture.machine).pending,
            0
        );

        // 改为仅来宾到宿主：宿主只接收，本地轮询不读取也不报错；来宾仍可写入。
        let receive_only = ClipboardPolicy {
            direction: ClipboardDirection::GuestToHost,
            allow_images: true,
            ..policy.clone()
        };
        fixture
            .service
            .update_clipboard_policy(fixture.machine, receive_only)
            .unwrap();
        assert!(fixture.service.image_sync_status(fixture.machine).ready);
        let reads_before = fixture.host_clipboard.lock().unwrap().image_reads();
        fixture
            .host_clipboard
            .lock()
            .unwrap()
            .set_image(synthetic_png(23, 1));
        assert!(!fixture.service.poll_local_text(fixture.machine).unwrap());
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().image_reads(),
            reads_before
        );
        assert!(
            fixture
                .service
                .send_image(fixture.machine, "denied.png", synthetic_png(24, 1))
                .is_err()
        );
        let incoming = synthetic_png(25, 1);
        let outcome = fixture
            .session
            .send_image_synced(
                &mut fixture.guest_service,
                &mut fixture.guest_image,
                "incoming.png",
                incoming.clone(),
                true,
            )
            .unwrap();
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().last_image(),
            Some(incoming.as_slice())
        );

        // 改为仅宿主到来宾：来宾只接收方向的本地轮询零读取且不报错；
        // 宿主策略变化后第一份图片只作基线，新变化才自动投递。
        let send_only = ClipboardPolicy {
            direction: ClipboardDirection::HostToGuest,
            allow_images: true,
            ..policy.clone()
        };
        fixture
            .service
            .update_clipboard_policy(fixture.machine, send_only.clone())
            .unwrap();
        fixture
            .guest_image
            .set_policy(&mut fixture.guest_service, send_only.clone())
            .unwrap();
        let guest_reads = fixture.guest_clipboard.lock().unwrap().image_reads();
        fixture
            .guest_clipboard
            .lock()
            .unwrap()
            .set_image(synthetic_png(26, 1));
        assert!(
            fixture
                .session
                .poll_local_image(&mut fixture.guest_service, &mut fixture.guest_image)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            fixture.guest_clipboard.lock().unwrap().image_reads(),
            guest_reads
        );
        fixture
            .host_clipboard
            .lock()
            .unwrap()
            .set_image(synthetic_png(27, 1));
        assert!(!fixture.service.poll_local_text(fixture.machine).unwrap());
        let fresh = synthetic_png(28, 1);
        fixture
            .host_clipboard
            .lock()
            .unwrap()
            .set_image(fresh.clone());
        assert!(fixture.service.poll_local_text(fixture.machine).unwrap());
        fixture
            .session
            .receive_host_actions_synced_with_image(
                &mut fixture.guest_service,
                &mut fixture.guest_text,
                Some(&mut fixture.guest_image),
            )
            .unwrap();
        assert_eq!(
            fixture.guest_clipboard.lock().unwrap().last_image(),
            Some(fresh.as_slice())
        );
        assert_eq!(
            fixture.service.image_sync_status(fixture.machine).pending,
            0
        );

        // 关闭方向立即取消宿主排队图片，来宾轮询收不到旧任务。
        fixture
            .service
            .send_image(fixture.machine, "queued.png", synthetic_png(29, 1))
            .unwrap();
        assert_eq!(
            fixture.service.image_sync_status(fixture.machine).pending,
            1
        );
        let off = ClipboardPolicy {
            direction: ClipboardDirection::Off,
            allow_images: true,
            ..send_only
        };
        fixture
            .service
            .update_clipboard_policy(fixture.machine, off)
            .unwrap();
        assert_eq!(
            fixture.service.image_sync_status(fixture.machine).pending,
            0
        );
        let last_before = fixture
            .guest_clipboard
            .lock()
            .unwrap()
            .last_image()
            .map(|v| v.to_vec());
        fixture
            .session
            .receive_host_actions_synced_with_image(
                &mut fixture.guest_service,
                &mut fixture.guest_text,
                Some(&mut fixture.guest_image),
            )
            .unwrap();
        assert_eq!(
            fixture
                .guest_clipboard
                .lock()
                .unwrap()
                .last_image()
                .map(|v| v.to_vec()),
            last_before
        );
    }

    /// 焦点切到未启动/无通道机器时，旧通道立即失焦，来宾不能继续写入宿主。
    #[test]
    fn focus_switch_to_unstarted_machine_defocuses_previous_channel() {
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: true,
            allow_files: false,
        };
        let mut fixture = image_fixture("image-focus-unstarted", policy);
        let first = synthetic_png(2, 1);
        let outcome = fixture
            .session
            .send_image_synced(
                &mut fixture.guest_service,
                &mut fixture.guest_image,
                "first.png",
                first.clone(),
                true,
            )
            .unwrap();
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().last_image(),
            Some(first.as_slice())
        );
        let inactive = Uuid::new_v4();
        fixture.service.set_text_focus(inactive, true).unwrap();
        let image_status = fixture.service.image_sync_status(fixture.machine);
        assert!(!image_status.ready);
        assert_eq!(image_status.blocker, Some(TextSyncBlocker::Unfocused));
        let text_status = fixture.service.text_sync_status(fixture.machine);
        assert!(!text_status.ready);
        assert_eq!(text_status.blocker, Some(TextSyncBlocker::Unfocused));

        let reads_before = fixture.host_clipboard.lock().unwrap().image_reads();
        fixture
            .host_clipboard
            .lock()
            .unwrap()
            .set_image(synthetic_png(30, 1));
        assert!(!fixture.service.poll_local_text(fixture.machine).unwrap());
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().image_reads(),
            reads_before
        );
        let writes_before = fixture.host_clipboard.lock().unwrap().image_writes();
        let error = fixture
            .session
            .send_image_synced(
                &mut fixture.guest_service,
                &mut fixture.guest_image,
                "blocked.png",
                synthetic_png(31, 1),
                true,
            )
            .unwrap_err();
        assert_eq!(error.code(), "unfocused");
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().image_writes(),
            writes_before
        );
        assert_eq!(count_files(fixture.host_staging.path()), 0);
        assert_eq!(
            fixture.service.image_sync_status(fixture.machine).pending,
            0
        );

        fixture
            .service
            .set_text_focus(fixture.machine, true)
            .unwrap();
        assert!(fixture.service.image_sync_status(fixture.machine).ready);
        let allowed = synthetic_png(32, 1);
        let outcome = fixture
            .session
            .send_image_synced(
                &mut fixture.guest_service,
                &mut fixture.guest_image,
                "allowed.png",
                allowed.clone(),
                true,
            )
            .unwrap();
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().last_image(),
            Some(allowed.as_slice())
        );
    }

    /// 宿主中途失焦取消图片传输时，必须向已接受 offer 的来宾发送 Cancel
    /// 并回收入站传输与暂存，不能只返回 Idle 留下孤儿附件。
    #[test]
    fn host_cancel_mid_transfer_notifies_guest_and_cleans_staging() {
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: true,
            allow_files: false,
        };
        let mut fixture = image_fixture("image-cancel-mid", policy);
        let large = synthetic_png_padded(9, 9, 40_000);
        fixture
            .service
            .send_image(fixture.machine, "large.png", large)
            .unwrap();
        let transfer_id = match poll_guest(&mut fixture.session, None) {
            HostAction::FileOffer { offer } => {
                let accept = fixture
                    .guest_service
                    .accept_file(fixture.session.transfer_session(), offer.clone())
                    .unwrap();
                let chunk =
                    match poll_guest(&mut fixture.session, Some(GuestAck::FileAccept { accept })) {
                        HostAction::FileChunk { chunk } => chunk,
                        other => panic!("expected first chunk, got {other:?}"),
                    };
                fixture
                    .guest_service
                    .receive_chunk(fixture.session.transfer_session(), chunk)
                    .unwrap();
                offer.transfer_id
            }
            other => panic!("expected file offer, got {other:?}"),
        };
        assert!(
            fixture
                .guest_service
                .incoming_is_clipboard_image(fixture.session.transfer_session(), transfer_id)
        );
        assert!(count_files(fixture.guest_staging.path()) > 0);

        fixture
            .service
            .set_text_focus(fixture.machine, false)
            .unwrap();
        assert_eq!(
            fixture.service.image_sync_status(fixture.machine).pending,
            0
        );
        fixture
            .session
            .receive_host_actions_synced_with_image(
                &mut fixture.guest_service,
                &mut fixture.guest_text,
                Some(&mut fixture.guest_image),
            )
            .unwrap();
        assert!(
            !fixture
                .guest_service
                .incoming_is_clipboard_image(fixture.session.transfer_session(), transfer_id),
            "host cancel must remove guest incoming transfer"
        );
        assert_eq!(count_files(fixture.guest_staging.path()), 0);
        assert_eq!(count_files(fixture.host_staging.path()), 0);

        fixture
            .service
            .set_text_focus(fixture.machine, true)
            .unwrap();
        let fresh = synthetic_png(33, 1);
        let outcome = fixture
            .session
            .send_image_synced(
                &mut fixture.guest_service,
                &mut fixture.guest_image,
                "fresh.png",
                fresh.clone(),
                true,
            )
            .unwrap();
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().last_image(),
            Some(fresh.as_slice())
        );
    }

    /// 宿主关闭图片期间来宾自动同步不重试、不空转；重新开启后不补发
    /// 关闭期间剪贴板里的历史图片，只有之后的新复制才同步。
    #[test]
    fn host_policy_disable_does_not_retry_or_replay_history_after_reenable() {
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: true,
            allow_files: false,
        };
        let mut fixture = image_fixture("image-policy-replay", policy.clone());
        let historical = synthetic_png(4, 4);
        fixture
            .guest_clipboard
            .lock()
            .unwrap()
            .set_image(historical.clone());
        let images_off = ClipboardPolicy {
            allow_images: false,
            ..policy.clone()
        };
        fixture
            .service
            .update_clipboard_policy(fixture.machine, images_off)
            .unwrap();
        let error = fixture
            .session
            .poll_local_image(&mut fixture.guest_service, &mut fixture.guest_image)
            .unwrap_err();
        assert_eq!(error.code(), "policy_denied");
        assert_eq!(
            fixture
                .guest_image
                .status(&mut fixture.guest_service)
                .last_error,
            Some("policy_denied")
        );
        assert!(
            fixture
                .session
                .poll_local_image(&mut fixture.guest_service, &mut fixture.guest_image)
                .unwrap()
                .is_none(),
            "rejected content must not be retried every tick"
        );
        assert_eq!(count_files(fixture.host_staging.path()), 0);
        assert_eq!(
            fixture
                .guest_image
                .status(&mut fixture.guest_service)
                .pending,
            0
        );
        assert_eq!(fixture.host_clipboard.lock().unwrap().image_writes(), 0);

        fixture
            .service
            .update_clipboard_policy(fixture.machine, policy)
            .unwrap();
        assert!(fixture.service.image_sync_status(fixture.machine).ready);
        assert!(
            fixture
                .session
                .poll_local_image(&mut fixture.guest_service, &mut fixture.guest_image)
                .unwrap()
                .is_none(),
            "history copied while host disabled must not replay on re-enable"
        );
        assert_eq!(fixture.host_clipboard.lock().unwrap().image_writes(), 0);
        assert_eq!(
            fixture.service.image_sync_status(fixture.machine).applied,
            0
        );

        let fresh = synthetic_png(5, 4);
        fixture
            .guest_clipboard
            .lock()
            .unwrap()
            .set_image(fresh.clone());
        let outcome = fixture
            .session
            .poll_local_image(&mut fixture.guest_service, &mut fixture.guest_image)
            .unwrap()
            .expect("new content after re-enable must sync");
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().last_image(),
            Some(fresh.as_slice())
        );
    }

    /// 来宾上传图片分块中途宿主关闭策略：宿主清理入站暂存，后续分块得到
    /// 稳定 transfer_not_found；来宾侧取消本地传输后不留下暂存。
    #[test]
    fn host_policy_disable_clears_incoming_image_and_returns_stable_error() {
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: true,
            allow_files: false,
        };
        let mut fixture = image_fixture("image-mid-upload-policy", policy.clone());
        let large = synthetic_png_padded(9, 9, 40_000);
        let transfer_session = fixture.session.transfer_session();
        let offer = fixture
            .guest_service
            .begin_attachment_send(
                transfer_session,
                AttachmentKind::Image,
                FileName::parse("upload.png").unwrap(),
                large,
            )
            .unwrap();
        let offer_reply = fixture
            .session
            .p12_mut()
            .request_data(
                &serde_json::to_value(GuestRequest::FileOffer {
                    offer: offer.clone(),
                })
                .unwrap(),
            )
            .unwrap();
        let offer_reply: HostReply = serde_json::from_value(offer_reply).unwrap();
        assert!(matches!(offer_reply, HostReply::FileAccept { .. }));
        let chunk = fixture
            .guest_service
            .next_chunk(transfer_session, offer.transfer_id)
            .unwrap()
            .unwrap();
        let chunk_reply = fixture
            .session
            .p12_mut()
            .request_data(
                &serde_json::to_value(GuestRequest::FileChunk {
                    chunk: chunk.clone(),
                })
                .unwrap(),
            )
            .unwrap();
        let chunk_reply: HostReply = serde_json::from_value(chunk_reply).unwrap();
        assert!(matches!(chunk_reply, HostReply::ChunkAck { .. }));
        assert!(
            fixture
                .guest_service
                .transfer_is_active(transfer_session, offer.transfer_id)
        );
        assert!(count_files(fixture.host_staging.path()) > 0);

        let images_off = ClipboardPolicy {
            allow_images: false,
            ..policy
        };
        fixture
            .service
            .update_clipboard_policy(fixture.machine, images_off)
            .unwrap();
        assert_eq!(count_files(fixture.host_staging.path()), 0);
        assert_eq!(
            fixture.service.image_sync_status(fixture.machine).pending,
            0
        );

        let next_chunk = fixture
            .guest_service
            .next_chunk(transfer_session, offer.transfer_id)
            .unwrap()
            .unwrap();
        let reply = fixture
            .session
            .p12_mut()
            .request_data(
                &serde_json::to_value(GuestRequest::FileChunk { chunk: next_chunk }).unwrap(),
            )
            .unwrap();
        let reply: HostReply = serde_json::from_value(reply).unwrap();
        match reply {
            HostReply::Error { code } => assert_eq!(code, "transfer_not_found"),
            other => panic!("expected stable error after policy clear, got {other:?}"),
        }
        fixture
            .guest_service
            .cancel_file(transfer_session, offer.transfer_id)
            .unwrap();
        assert!(
            !fixture
                .guest_service
                .transfer_is_active(transfer_session, offer.transfer_id)
        );
        assert_eq!(count_files(fixture.guest_staging.path()), 0);
    }

    /// 自动本地图片上传必须按有界切片推进共享控制面：大图不能在一次
    /// 调用里连续发送全部分块，片间应回调 pump 以便 P17/P16 控制面及时处理。
    #[test]
    fn automatic_local_image_upload_pumps_shared_control_between_slices() {
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: true,
            allow_files: false,
        };
        let mut fixture = image_fixture("image-auto-slices", policy);
        let large = synthetic_png_padded(9, 9, 48_000);
        fixture
            .guest_clipboard
            .lock()
            .unwrap()
            .set_image(large.clone());
        let mut pumps = 0usize;
        let outcome = fixture
            .session
            .poll_local_image_interleaved(
                &mut fixture.guest_service,
                &mut fixture.guest_image,
                1,
                |_session| {
                    pumps += 1;
                    Ok::<(), taovm_transfer_session::IntegrationError>(())
                },
            )
            .unwrap()
            .expect("large local image must be uploaded");
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert!(
            pumps >= 5,
            "pump must run before each 1-chunk slice and after the loop, got {pumps}"
        );
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().last_image(),
            Some(large.as_slice())
        );
        assert_eq!(fixture.host_clipboard.lock().unwrap().image_writes(), 1);
        assert_eq!(count_files(fixture.guest_staging.path()), 0);
        assert_eq!(count_files(fixture.host_staging.path()), 0);
    }

    /// 来宾锁屏期间宿主排队的图片必须在锁屏期间被拒绝/取消，解锁后
    /// 不得自动补发到系统剪贴板；之后宿主也不能因同一剪贴板重复入队。
    #[test]
    fn guest_lock_rejects_queued_host_image_and_unlock_does_not_replay() {
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: true,
            allow_files: false,
        };
        let mut fixture = image_fixture("image-guest-lock-queue", policy);
        let historical = synthetic_png(6, 4);
        fixture.host_clipboard.lock().unwrap().set_image(historical);
        assert!(fixture.service.poll_local_image(fixture.machine).unwrap());
        assert_eq!(
            fixture.service.image_sync_status(fixture.machine).pending,
            1
        );

        fixture
            .guest_image
            .set_locked(&mut fixture.guest_service, true)
            .unwrap();
        let handled = fixture
            .session
            .receive_host_actions_synced_limited_with_image(
                &mut fixture.guest_service,
                &mut fixture.guest_text,
                Some(&mut fixture.guest_image),
                4,
            )
            .unwrap();
        assert!(handled >= 1, "locked guest must reject queued image offer");
        assert_eq!(
            fixture.service.image_sync_status(fixture.machine).pending,
            0
        );
        assert_eq!(count_files(fixture.guest_staging.path()), 0);
        assert_eq!(count_files(fixture.host_staging.path()), 0);

        fixture
            .guest_image
            .set_locked(&mut fixture.guest_service, false)
            .unwrap();
        let handled = fixture
            .session
            .receive_host_actions_synced_limited_with_image(
                &mut fixture.guest_service,
                &mut fixture.guest_text,
                Some(&mut fixture.guest_image),
                4,
            )
            .unwrap();
        assert_eq!(handled, 0, "unlock must not replay rejected queued image");
        assert_eq!(fixture.guest_clipboard.lock().unwrap().image_writes(), 0);
        assert_eq!(fixture.host_clipboard.lock().unwrap().image_writes(), 0);
        assert_eq!(
            fixture.service.image_sync_status(fixture.machine).applied,
            0
        );
        assert!(
            !fixture.service.poll_local_text(fixture.machine).unwrap(),
            "unchanged host clipboard must not requeue the rejected image"
        );
    }

    /// 宿主失焦/锁屏时来宾复制/上传图片被拒绝后，恢复不能自动重试补发；
    /// 只有之后的新复制事件才同步。
    #[test]
    fn guest_image_rejected_by_host_focus_or_lock_is_not_replayed_after_recovery() {
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: true,
            allow_files: false,
        };
        let mut fixture = image_fixture("image-host-gate-no-replay", policy);
        let first = synthetic_png(7, 4);
        fixture.guest_clipboard.lock().unwrap().set_image(first);
        fixture
            .service
            .set_text_focus(fixture.machine, false)
            .unwrap();
        let error = fixture
            .session
            .poll_local_image_interleaved(
                &mut fixture.guest_service,
                &mut fixture.guest_image,
                4,
                |_| Ok::<(), taovm_transfer_session::IntegrationError>(()),
            )
            .unwrap_err();
        assert_eq!(error.code(), "unfocused");
        assert_eq!(
            fixture
                .guest_image
                .status(&mut fixture.guest_service)
                .last_error,
            Some("unfocused")
        );
        assert_eq!(fixture.host_clipboard.lock().unwrap().image_writes(), 0);
        fixture
            .service
            .set_text_focus(fixture.machine, true)
            .unwrap();
        let reads_before = fixture.guest_clipboard.lock().unwrap().image_reads();
        assert!(
            fixture
                .session
                .poll_local_image_interleaved(
                    &mut fixture.guest_service,
                    &mut fixture.guest_image,
                    4,
                    |_| Ok::<(), taovm_transfer_session::IntegrationError>(()),
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(
            fixture.guest_clipboard.lock().unwrap().image_reads(),
            reads_before,
            "unchanged rejected image must not be reread on recovery"
        );
        assert_eq!(fixture.host_clipboard.lock().unwrap().image_writes(), 0);
        assert_eq!(
            fixture.service.image_sync_status(fixture.machine).applied,
            0
        );

        let second = synthetic_png(8, 4);
        fixture
            .guest_clipboard
            .lock()
            .unwrap()
            .set_image(second.clone());
        let outcome = fixture
            .session
            .poll_local_image_interleaved(
                &mut fixture.guest_service,
                &mut fixture.guest_image,
                4,
                |_| Ok::<(), taovm_transfer_session::IntegrationError>(()),
            )
            .unwrap()
            .expect("new copy after focus recovery must sync");
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().last_image(),
            Some(second.as_slice())
        );
        assert_eq!(fixture.host_clipboard.lock().unwrap().image_writes(), 1);

        let third = synthetic_png(9, 4);
        fixture.guest_clipboard.lock().unwrap().set_image(third);
        fixture
            .service
            .set_text_locked(fixture.machine, true)
            .unwrap();
        let error = fixture
            .session
            .poll_local_image_interleaved(
                &mut fixture.guest_service,
                &mut fixture.guest_image,
                4,
                |_| Ok::<(), taovm_transfer_session::IntegrationError>(()),
            )
            .unwrap_err();
        assert_eq!(error.code(), "locked");
        fixture
            .service
            .set_text_locked(fixture.machine, false)
            .unwrap();
        assert!(
            fixture
                .session
                .poll_local_image_interleaved(
                    &mut fixture.guest_service,
                    &mut fixture.guest_image,
                    4,
                    |_| Ok::<(), taovm_transfer_session::IntegrationError>(()),
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().image_writes(),
            1,
            "locked-period copy must not replay after unlock"
        );
        let fourth = synthetic_png(10, 4);
        fixture
            .guest_clipboard
            .lock()
            .unwrap()
            .set_image(fourth.clone());
        let outcome = fixture
            .session
            .poll_local_image_interleaved(
                &mut fixture.guest_service,
                &mut fixture.guest_image,
                4,
                |_| Ok::<(), taovm_transfer_session::IntegrationError>(()),
            )
            .unwrap()
            .expect("new copy after unlock must sync");
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().last_image(),
            Some(fourth.as_slice())
        );
        assert_eq!(fixture.host_clipboard.lock().unwrap().image_writes(), 2);
    }

    /// 最大允许尺寸/像素的合成图片能在双端合成会话中同步；仅超一像素的
    /// 图片在两端均被拒绝且只读取一次，不持续空转。
    #[test]
    fn maximum_allowed_image_syncs_both_ends_and_over_limit_rejected_once() {
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: true,
            allow_files: false,
        };
        let mut fixture = image_fixture("image-max-boundary", policy);
        let max_allowed = synthetic_png(8192, 2048);
        fixture
            .guest_clipboard
            .lock()
            .unwrap()
            .set_image(max_allowed.clone());
        let outcome = fixture
            .session
            .poll_local_image(&mut fixture.guest_service, &mut fixture.guest_image)
            .unwrap()
            .expect("max allowed image must sync");
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().last_image(),
            Some(max_allowed.as_slice())
        );
        assert_eq!(fixture.host_clipboard.lock().unwrap().image_writes(), 1);

        let over_limit = synthetic_png_padded(8192, 2049, 0);
        fixture
            .guest_clipboard
            .lock()
            .unwrap()
            .set_image(over_limit);
        let reads_before = fixture.guest_clipboard.lock().unwrap().image_reads();
        let error = fixture
            .session
            .poll_local_image(&mut fixture.guest_service, &mut fixture.guest_image)
            .unwrap_err();
        assert_eq!(error.code(), "invalid_content");
        assert_eq!(
            fixture.guest_clipboard.lock().unwrap().image_reads(),
            reads_before + 1
        );
        assert!(
            fixture
                .session
                .poll_local_image(&mut fixture.guest_service, &mut fixture.guest_image)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            fixture.guest_clipboard.lock().unwrap().image_reads(),
            reads_before + 1,
            "over-limit clipboard image must not be reread every tick"
        );
        assert_eq!(fixture.host_clipboard.lock().unwrap().image_writes(), 1);
        assert_eq!(count_files(fixture.guest_staging.path()), 0);
        assert_eq!(count_files(fixture.host_staging.path()), 0);
    }

    /// 锁屏期间复制到剪贴板的历史图在双端都只作基线：使用像素摘要且
    /// 无变化标记的适配器解锁后不补发；之后的新复制仍能同步。
    #[test]
    fn locked_history_is_baseline_on_both_ends_with_pixel_digest_and_no_marker() {
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: true,
            allow_files: false,
        };
        let mut fixture = image_fixture("image-lock-baseline-both", policy);
        {
            let mut clipboard = fixture.guest_clipboard.lock().unwrap();
            clipboard.use_distinct_pixel_digest();
            clipboard.disable_image_change_marker();
        }
        fixture
            .guest_image
            .set_locked(&mut fixture.guest_service, true)
            .unwrap();
        fixture
            .guest_clipboard
            .lock()
            .unwrap()
            .set_image(synthetic_png(11, 4));
        fixture
            .guest_image
            .set_locked(&mut fixture.guest_service, false)
            .unwrap();
        assert!(
            fixture
                .session
                .poll_local_image_interleaved(
                    &mut fixture.guest_service,
                    &mut fixture.guest_image,
                    4,
                    |_| Ok::<(), taovm_transfer_session::IntegrationError>(()),
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(fixture.host_clipboard.lock().unwrap().image_writes(), 0);
        let fresh_guest = synthetic_png(12, 4);
        fixture
            .guest_clipboard
            .lock()
            .unwrap()
            .set_image(fresh_guest.clone());
        let outcome = fixture
            .session
            .poll_local_image_interleaved(
                &mut fixture.guest_service,
                &mut fixture.guest_image,
                4,
                |_| Ok::<(), taovm_transfer_session::IntegrationError>(()),
            )
            .unwrap()
            .expect("new guest copy after unlock must sync");
        assert!(matches!(outcome, SendOutcome::Confirmed { .. }));
        assert_eq!(
            fixture.host_clipboard.lock().unwrap().last_image(),
            Some(fresh_guest.as_slice())
        );
        assert_eq!(fixture.host_clipboard.lock().unwrap().image_writes(), 1);

        {
            let mut clipboard = fixture.host_clipboard.lock().unwrap();
            clipboard.use_distinct_pixel_digest();
            clipboard.disable_image_change_marker();
        }
        fixture
            .service
            .set_text_locked(fixture.machine, true)
            .unwrap();
        fixture
            .host_clipboard
            .lock()
            .unwrap()
            .set_image(synthetic_png(13, 4));
        fixture
            .service
            .set_text_locked(fixture.machine, false)
            .unwrap();
        assert!(
            !fixture.service.poll_local_image(fixture.machine).unwrap(),
            "host locked-period history must remain baseline"
        );
        assert_eq!(fixture.guest_clipboard.lock().unwrap().image_writes(), 0);
        let fresh_host = synthetic_png(14, 4);
        fixture
            .host_clipboard
            .lock()
            .unwrap()
            .set_image(fresh_host.clone());
        assert!(fixture.service.poll_local_image(fixture.machine).unwrap());
        fixture
            .session
            .receive_host_actions_synced_with_image(
                &mut fixture.guest_service,
                &mut fixture.guest_text,
                Some(&mut fixture.guest_image),
            )
            .unwrap();
        assert_eq!(
            fixture.guest_clipboard.lock().unwrap().last_image(),
            Some(fresh_host.as_slice())
        );
        assert_eq!(fixture.guest_clipboard.lock().unwrap().image_writes(), 1);
    }
}
