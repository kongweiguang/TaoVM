// @author kongweiguang
//! TaoVM 来宾工具（P12e）：首次配对、本次运行内的会话与可选隔离数据面。
//!
//! 秘密的传递路径是刻意收窄的：
//! - 一次性配对码只从**控制终端**的无回显输入读取（`rpassword` 直接打开 tty，
//!   不经过 stdin/stdout 管道），不接受命令行参数、环境变量或配置文件里的秘密；
//!   Windows、macOS 与 Linux 终端入口共用这条路径，Linux 不读取用户密码或现成密钥环条目；
//! - 本次运行秘密由宿主在配对确认帧里密封交付，解出后只留在内存，并且只用于
//!   同一个宿主代次的重连；进程重启或宿主换代后必须重新生成配对码；
//! - 标准输入只承载**不含秘密**的 JSON 配置，标准输出只发结构化事件；
//! - 命令执行只在显式配置 `exec` 时启用，且只接受允许列表里的结构化程序；
//!   提权与 shell 默认拒绝，宿主任意命令入口不存在。
//!
//! 启动形态只有两种：无参数（交互式配对）与 `--agent`（LaunchAgent 后台入口）。
//! 其他参数一律拒绝，避免把秘密传到命令行。
//!
//! 后台入口的边界（P12h）：它不读一次性配对码，只用用户在终端里完成首次配对
//! 后写入平台安全存储的**运行凭据**；该凭据绑定本机身份、宿主身份、配对标识
//! 与宿主当前运行代次，换代、撤销或身份不符都要求重新配对。后台入口不创建
//! 身份、不重置状态、不代替用户同意任何授权。

#![forbid(unsafe_code)]

mod agent;

use std::fmt;
use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use guest_protocol::capability::{Capability, CapabilityOffer};
use guest_protocol::error::{ProtocolError, ProtocolResult};
use guest_protocol::guest::{GuestClient, GuestSession};
use guest_protocol::identity::{
    Fingerprint, IdentityRole, load_or_create_identity, renew_identity_certificate,
};
use guest_protocol::pairing::PairingToken;
use guest_protocol::secure_store::{MemorySecureStore, SecureStore};
#[cfg(feature = "test-store")]
use guest_protocol::secure_store::{ProtectedFileStore, SecureStoreKey};
use guest_protocol::session::{ChannelPolicy, HeartbeatPolicy};
use guest_protocol::wire::unix_ms_now;
use serde::Deserialize;
#[cfg(test)]
use taovm_guest_exec::ExecPoll;
use taovm_guest_exec::{
    ExecDirective, ExecError, ExecFence, ExecPolicy, GuestExecHost, encode_poll,
};
use taovm_guest_files::{
    FileDirective, FileError, FileFence, GuestFileHost, GuestFileRoot,
    encode_poll as encode_file_poll,
};
use taovm_platform_clipboard::shared_platform_text_clipboard;
use taovm_transfer::MemoryClipboard;
use taovm_transfer::{
    ClipboardDirection, ClipboardPolicy, CommitReceipt, Destination, FileName, MountAccess,
    MountId, MountRequest, RecoveryDirection, RelativePath, SendOutcome, ServiceConfig,
    TransferError, TransferLimits, TransferService, UserConfirmation, is_link_or_reparse,
    validate_real_directory_chain,
};
use taovm_transfer_session::{
    ClipboardReadiness, GuestTransferSession, ImageSync, InMemoryTextClipboard, IntegrationError,
    TextSync, TextSyncBlocker, TextSyncError, shared_text_clipboard, validate_png,
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub(crate) mod apps;
mod system_runner;

use system_runner::SystemRunner;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_TIMEOUT: Duration = Duration::from_secs(5);

/// 同一次运行内两次会话之间的退避。
///
/// 会话已被认证过，重连失败只可能是对端暂时不可用；短退避避免把宿主
/// 忙碌变成 CPU 忙等，又不让用户感到“卡住”。
const RECONNECT_DELAY: Duration = Duration::from_millis(200);

/// 单次文件/图片分块切片上限。每片之后先推进共享会话上的应用控制与命令
/// 轮询，再继续下一片；避免大文件把 Focus/ReleaseInput/StopCapture 或
/// 首次助手握手拖到整文件结束。
pub(crate) const TRANSFER_SLICE_CHUNKS: usize = 4;
/// 后台代理/共享数据面每轮最多处理的宿主动作数；图片、文件分块与文本动作
/// 都按同一上界切片，切片之间回到心跳、命令与应用轮询。
pub(crate) const HOST_ACTION_SLICE: usize = 4;

/// Stambha 用户态 NAT 中固定映射到宿主的来宾侧别名。
///
/// 只允许这一个非回环地址：其他 10.0.2.x / 局域网地址一律拒绝，
/// 不提供扫描或自动发现。该别名能否到达宿主回环端口属于平台事实，
/// 必须由 P10d 用真实 NAT 转发验证，本工具不据此宣称可用。
const STAMBHA_HOST_ALIAS: [u8; 4] = [10, 0, 2, 2];

/// Ubuntu `guestfwd` 固定来宾别名与端口（与任务 A 固定模板同步）。
///
/// 只允许 `10.0.2.100:47823` 这一固定端点：它不是宿主网关 `10.0.2.2`，
/// 也不允许扫描/填写其他 10.0.2.x、其他端口、局域网或公网地址。当前 QEMU
/// `guestfwd + restrict=on` 组合与固定宿主端口时序尚未在真实来宾上实测，工具
/// 只做端点约束，不据此宣称可达。
const UBUNTU_GUESTFWD_HOST_ALIAS: [u8; 4] = [10, 0, 2, 100];
const UBUNTU_GUESTFWD_PORT: u16 = 47823;

/// 工具进程的启动形态。
///
/// 不再是配置字段：是否允许一次性配对码输入由运行环境决定（终端 / LaunchAgent），
/// 不能让配置文件把工具切到一条没有任何受保护输入的路径。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolMode {
    /// 用户在自己会话的终端里运行：从无回显终端读配对码。
    Interactive,
    /// LaunchAgent 入口：只能用已持久化的运行凭据恢复连接，不能输入配对码。
    Agent,
    /// 交互式入口并启用应用助手中继；与已配置的文本/共享/命令共用同一条会话。
    Apps,
}

/// 来宾持久身份与配对记录的存储选择。
///
/// 产品只接受 `platform`（Windows DPAPI / macOS Keychain / Linux 内核 keyring）
/// 或 `memory`（测试）；`protected_file`
/// 是测试专用夹具，只在 `test-store` feature（开发/测试构建）中存在，
/// 发布构建里连变体都不存在。
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "kind")]
pub(crate) enum StoreConfig {
    Memory,
    /// 平台安全存储；`path` 缺省使用本用户的持久数据目录。
    Platform {
        #[serde(default)]
        path: Option<PathBuf>,
    },
    #[cfg(feature = "test-store")]
    ProtectedFile {
        path: PathBuf,
        key_hex: String,
    },
}

/// 来宾到宿主的传输方式。
///
/// 默认（也是产品主线）只允许回环。`stambha_nat` 是为“宿主 127.0.0.1 +
/// Stambha 用户态 NAT 固定端口转发”准备的唯一例外：只接受 `10.0.2.2`
/// 这个固定别名，不扫描、不探测其他网段，也不接受用户自填的任意地址。
/// 这个例外必须由配置显式选择，因为“能连上”不等于“应该信任”。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PeerTransport {
    /// 只接受 `127.0.0.0/8` 与 `::1`。
    #[default]
    Loopback,
    /// 回环或 Stambha NAT 固定别名 `10.0.2.2`。
    StambhaNat,
    /// 回环或 Ubuntu Continue 固定 guestfwd 端点 `10.0.2.100:47823`。
    /// 只允许这单个固定端点，不能用于普通 NAT 或任意主机地址。
    UbuntuGuestfwd,
}

impl fmt::Debug for StoreConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Memory => formatter.write_str("StoreConfig::Memory"),
            Self::Platform { path } => formatter
                .debug_struct("StoreConfig::Platform")
                .field("path", path)
                .finish(),
            #[cfg(feature = "test-store")]
            Self::ProtectedFile { path, .. } => formatter
                .debug_struct("StoreConfig::ProtectedFile")
                .field("path", path)
                .field("key_hex", &"«redacted»")
                .finish(),
        }
    }
}

impl Drop for StoreConfig {
    fn drop(&mut self) {
        #[cfg(feature = "test-store")]
        if let Self::ProtectedFile { key_hex, .. } = self {
            key_hex.zeroize();
        }
    }
}

/// 隔离数据通道配置。只有显式给出本对象才启用，默认完全不开放。
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub(crate) struct TransferConfig {
    /// 会话/恢复暂存目录，必须由调用方显式指定。
    staging_root: PathBuf,
    /// 来宾只读源目录；文件发送只读该目录下的相对路径。
    ///
    /// 可选：后台代理只做文本互通时不需要文件源目录，但仍需要同一个
    /// 数据面配置。给出时必须是一个已存在的目录。
    #[serde(default)]
    source_root: Option<PathBuf>,
    /// 可选：接收宿主共享文件的目标目录。
    ///
    /// 只有请求 `fetch_share` 时才需要；该目录作为来宾挂载授权，宿主只能写入
    /// 这个已公布的挂载，且仍不能覆盖同名文件。
    #[serde(default)]
    download_root: Option<PathBuf>,
    /// 可选的文本同步验收配置；缺省时仍只做显式文件/文本操作。
    #[serde(default)]
    text_sync: Option<TextSyncConfig>,
    /// 数据面操作计划；交互式验收按顺序执行，后台代理要求为空。
    #[serde(default)]
    plan: Vec<TransferOp>,
}

/// 来宾文本同步的隔离验收配置。
///
/// 只驱动进程内假适配器与合成焦点/锁屏状态；真实 macOS 剪贴板与 TCC 授权
/// 不在这里，也不得因为给出了本配置就声称已系统就绪。
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub(crate) struct TextSyncConfig {
    /// 进程内假适配器（测试/验收）或真实系统剪贴板（产品来宾）。
    #[serde(default)]
    adapter: TextAdapter,
    #[serde(default = "default_text_direction")]
    direction: ClipboardDirection,
    #[serde(default = "default_readiness")]
    readiness: ClipboardReadiness,
    #[serde(default = "default_true")]
    focused: bool,
    #[serde(default)]
    locked: bool,
    /// 是否启用图片剪贴板；独立默认关闭，必须具备可用的图片适配器。
    #[serde(default)]
    images: bool,
}

/// 文本同步适配器选择。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TextAdapter {
    /// 进程内内存适配器；测试/隔离验收默认。
    #[default]
    Memory,
    /// 真实系统剪贴板；只允许在真实来宾/桌面环境使用。
    System,
}

/// 未配置方向时使用双向文本，与产品默认一致。
fn default_text_direction() -> ClipboardDirection {
    ClipboardDirection::Both
}

/// 验收适配器默认就绪；权限缺失必须显式写 `permission_required`。
fn default_readiness() -> ClipboardReadiness {
    ClipboardReadiness::Ready
}

/// 焦点默认开启；来宾没有多虚拟机焦点，但仍可用它验证失焦取消路径。
fn default_true() -> bool {
    true
}

impl fmt::Debug for TransferConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TransferConfig")
            .field("staging_root_configured", &true)
            .field("source_root_configured", &true)
            .field("text_sync_configured", &self.text_sync.is_some())
            .field(
                "images_enabled",
                &self.text_sync.as_ref().is_some_and(|text| text.images),
            )
            .field("plan_ops", &self.plan.len())
            .finish()
    }
}

/// 应用助手中继配置。显式给出才启用 `apps` 能力；`--apps` 等价于空配置。
///
/// 中继与文本/共享/命令共用同一 P12 会话，不会另开连接把其他数据面踢下线。
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub(crate) struct AppsConfig {
    /// 轮询上限；只用于有界验收，产品省略即一直随会话运行。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_polls: Option<u32>,
}

impl fmt::Debug for AppsConfig {
    /// 只报轮询上限；不把配置细节写进日志。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AppsConfig")
            .field("max_polls", &self.max_polls)
            .finish()
    }
}

/// 来宾命令与终端配置。只有显式给出本对象才启用，默认完全不开放。
///
/// 允许列表是必填项且默认为空：不写程序名就是“不允许任何命令”，而不是
/// “允许常用命令”。这一点与宿主的策略一致，两边都默认拒绝。
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub(crate) struct ExecConfig {
    /// 允许执行的程序 basename（按统一规则去 `.exe` 比较；执行器仍只接受固定
    /// 受信系统目录中的规范化完整路径，脚本/启动器扩展名即使写入也不会执行）。
    allowed_programs: Vec<String>,
    /// 显式允许 shell 解释器；默认拒绝（结构化请求不解释 shell）。
    #[serde(default)]
    allow_shell_interpreters: bool,
    /// 轮询上限；省略或 0 表示不设上限（运行到会话结束）。
    ///
    /// 只用于有界验收；命令超时上限是 600 秒，代理不能在此之前自己退出。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_polls: Option<u32>,
    /// 无动作时的轮询间隔毫秒。
    #[serde(default = "default_exec_idle_ms")]
    idle_ms: u64,
}

/// 默认轮询间隔：足够快到能及时取走命令，又不至于空转烧 CPU。
fn default_exec_idle_ms() -> u64 {
    100
}

impl ExecConfig {
    /// 由配置构造执行策略；允许列表为空时仍然构造成功，但任何命令都会被拒。
    ///
    /// 这里只生成名字/限额规则，不读取 PATH/当前目录；可执行文件解析交给
    /// `SystemRunner` 的固定系统目录解析器，并且两端使用同一份策略复核。
    fn policy(&self) -> ExecPolicy {
        let programs: Vec<&str> = self.allowed_programs.iter().map(String::as_str).collect();
        ExecPolicy::restricted(&programs).with_shell_interpreters(self.allow_shell_interpreters)
    }
}

impl fmt::Debug for ExecConfig {
    /// 只报数量与开关：程序名本身不是秘密，但也没有进入日志的必要。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExecConfig")
            .field("allowed_programs", &self.allowed_programs.len())
            .field("allow_shell_interpreters", &self.allow_shell_interpreters)
            .field("max_polls", &self.max_polls)
            .field("idle_ms", &self.idle_ms)
            .finish()
    }
}

/// 来宾文件访问配置。只有显式给出本对象才启用来宾端受控根；默认完全关闭。
///
/// 根路径只在来宾本地授权；协议永远只看到 `id` 与相对路径。`access` 省略时
/// 为只读，写权限必须显式选择 `read_write`。
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub(crate) struct FilesConfig {
    /// 显式授权的根列表；空列表表示能力已启用但没有任何根可访问。
    roots: Vec<FileRootConfig>,
    /// 无动作时的轮询间隔毫秒。
    #[serde(default = "default_exec_idle_ms")]
    idle_ms: u64,
    /// 轮询上限；省略或 0 表示不设上限（只用于有界验收）。
    #[serde(default)]
    max_polls: Option<u32>,
}

/// 单个来宾授权根配置；`path` 从不进入任何线上帧。
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
struct FileRootConfig {
    /// 协议中使用的稳定短标识。
    id: String,
    /// 来宾本地真实目录路径。
    path: PathBuf,
    /// 权限；缺省只读。
    #[serde(default)]
    access: taovm_guest_files::FileRootAccess,
}

impl FilesConfig {
    /// 校验并绑定每个根的真实目录身份；任何一个根无效都拒绝启动，不静默跳过。
    fn roots(&self) -> Result<Vec<GuestFileRoot>, FileError> {
        let mut roots = Vec::with_capacity(self.roots.len());
        for root in &self.roots {
            roots.push(GuestFileRoot::authorize(
                root.id.clone(),
                &root.path,
                root.access,
            )?);
        }
        taovm_guest_files::validate_root_set(&roots)?;
        Ok(roots)
    }
}

impl fmt::Debug for FilesConfig {
    /// 只报根数量与轮询参数，不打印任何来宾本地路径。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FilesConfig")
            .field("roots", &self.roots.len())
            .field("max_polls", &self.max_polls)
            .field("idle_ms", &self.idle_ms)
            .finish()
    }
}

/// 固定数据面操作；不支持任意命令、真实剪贴板或目录递归。
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "op")]
pub(crate) enum TransferOp {
    SendText {
        text: String,
    },
    SendImage {
        path: PathBuf,
        name: String,
    },
    SendFile {
        path: String,
        name: String,
        #[serde(default)]
        max_chunks: Option<usize>,
    },
    ReceiveHost,
    /// 列出宿主已公布的第 N 个共享目录；只传相对路径。
    ListShare {
        mount_index: usize,
        #[serde(default)]
        path: Option<String>,
    },
    /// 请求宿主把共享文件发送到来宾 `download_root` 挂载。
    FetchShare {
        mount_index: usize,
        path: String,
    },
    /// 恢复宿主→来宾取回方向；path 是共享内相对路径，用于核对落点。
    ResumeFetch {
        path: String,
    },
    /// 持续轮询宿主动作与本地剪贴板；`ticks` 只用于有界验收，产品省略。
    RunTextSync {
        #[serde(default)]
        ticks: Option<u32>,
    },
    CloseData,
    OpenData,
    ResumeFile,
    CancelRecovered,
}

/// 标准输入配置。
///
/// **不含任何秘密**：既没有运行秘密，也没有一次性配对码。两者一旦进入配置，
/// 就会被进程参数、环境、日志或复制粘贴带出受保护范围；配对码只从终端读取，
/// 运行秘密只从配对通道交付。没有 `generation` 字段：来宾不上报代次。
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub(crate) struct CommandConfig {
    peer: String,
    #[serde(default)]
    peer_transport: PeerTransport,
    machine_uuid: Uuid,
    heartbeat_interval_ms: u64,
    heartbeat_timeout_ms: u64,
    heartbeat_count: u32,
    #[serde(default)]
    idle_ms: u64,
    /// 同一进程内在同一次运行里重建会话的次数上限（0 表示不重连）。
    ///
    /// 每次重连都用内存中的运行凭据；凭据被宿主拒绝时立即停止，
    /// 不会用旧秘密反复试探。
    #[serde(default)]
    reconnect_attempts: u32,
    #[serde(default)]
    renew_identity_days: Option<u64>,
    /// 丢弃本机来宾身份与配对记录后重新配对（显式用户动作）。
    ///
    /// 用于来宾磁盘被克隆后 SAN 仍绑旧机器 UUID 的情况：旧身份无法通过
    /// 宿主目标校验。它只删除本地状态，不能绕过任何宿主认证——重新配对仍需
    /// 宿主的一次性码。默认关闭。
    #[serde(default)]
    reset_guest_identity: bool,
    /// 可选的宿主证书指纹（64 位小写十六进制）。
    ///
    /// 给出后配对时会先比对证书事实，不一致就立即停止，连配对证明都不提交。
    /// 不给出时仍由一次性凭证的宿主证明完成首次认证，并在配对记录里固定指纹。
    /// 它不是秘密，可以放在配置里；互通页会展示完整指纹，用户可通过
    /// `host_fingerprint` 预先固定。
    #[serde(default)]
    host_fingerprint: Option<String>,
    /// 只有显式配置才启用隔离数据通道；缺省完全关闭。
    #[serde(default)]
    transfer: Option<TransferConfig>,
    /// 只有显式配置才启用来宾命令；缺省完全关闭（不声明 `guest_exec`）。
    #[serde(default)]
    exec: Option<ExecConfig>,
    /// 只有显式配置或 `--apps` 才启用应用助手中继（不另开会话）。
    #[serde(default)]
    apps: Option<AppsConfig>,
    /// 只有显式配置才启用来宾文件接口；缺省完全关闭（不声明 `guest_files`）。
    #[serde(default)]
    files: Option<FilesConfig>,
    /// 后台代理参数；只在 `--agent` 形态生效，交互式配对忽略它。
    ///
    /// 仍然严格反序列化：一个配置文件不应该因为启动形态不同而接受不同字段。
    #[serde(default)]
    agent: AgentConfig,
    store: StoreConfig,
}

impl fmt::Debug for CommandConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CommandConfig")
            .field("peer", &self.peer)
            .field("peer_transport", &self.peer_transport)
            .field("machine_uuid", &self.machine_uuid)
            .field("heartbeat_interval_ms", &self.heartbeat_interval_ms)
            .field("heartbeat_timeout_ms", &self.heartbeat_timeout_ms)
            .field("heartbeat_count", &self.heartbeat_count)
            .field("idle_ms", &self.idle_ms)
            .field("reconnect_attempts", &self.reconnect_attempts)
            .field("renew_identity_days", &self.renew_identity_days)
            .field("reset_guest_identity", &self.reset_guest_identity)
            .field("host_fingerprint", &self.host_fingerprint)
            .field("transfer", &self.transfer)
            .field("exec", &self.exec)
            .field("apps", &self.apps)
            .field("files", &self.files)
            .field("agent", &self.agent)
            .field("store", &self.store)
            .finish()
    }
}

/// 后台代理参数（`--agent`）。
///
/// 默认值全部有上界：后台进程不能无限重试、不能忙等，也不能在宿主不可达时
/// 变成常驻 CPU 负担。`max_ticks` 只用于有界验收，产品配置不填。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub(crate) struct AgentConfig {
    /// 单次断线内最多尝试建立会话的次数（含首次）；达到上限就带着稳定原因退出。
    #[serde(default = "default_agent_attempts")]
    max_attempts: u32,
    /// 首次失败后的总重试窗口毫秒；两个上界谁先到就停。
    ///
    /// 仅靠次数无法覆盖“握手超时 5 秒”的网络黑洞：12 次可能在窗口内
    /// 只跑了几次；反过来，纯时间窗口又会在瞬时故障上刷太多次。
    #[serde(default = "default_agent_retry_window_ms")]
    retry_window_ms: u64,
    /// 快速重试预算用完后，等待宿主出现的轮询间隔。
    ///
    /// 后台入口不能因为宿主晚启动就静默永久退出，也不能忙轮询：进入慢等待
    /// 后按固定间隔重试，直到宿主出现、请求被拒绝或进程被停止。
    #[serde(default = "default_agent_slow_retry_ms")]
    slow_retry_ms: u64,
    /// 等待本机用户批准续接时的轮询间隔。
    #[serde(default = "default_agent_approval_poll_ms")]
    approval_poll_ms: u64,
    /// 等待批准时的最大轮询间隔。
    ///
    /// 用户未操作时按指数退避重试；上限必须明显小于批准有效期
    /// （`guest_protocol::host::REFRESH_APPROVAL_TTL_MS`），否则一次退避就会跨过
    /// 整个批准窗口，让界面显示“已允许”而代理永远来不及兑换。默认 5 秒，
    /// 最大 10 秒，既不高频打扰宿主，也保证批准能被及时读到。
    #[serde(default = "default_agent_approval_poll_max_ms")]
    approval_poll_max_ms: u64,
    /// 首次退避毫秒；之后指数增长并封顶 5 秒。
    #[serde(default = "default_agent_backoff_ms")]
    backoff_ms: u64,
    /// 文本轮询间隔毫秒；同时决定心跳的发送频率上限。
    #[serde(default = "default_agent_poll_ms")]
    poll_ms: u64,
    /// 最多处理多少个轮询周期后正常退出；只用于有界验收。
    #[serde(default)]
    max_ticks: Option<u32>,
}

/// 默认最多 12 次：配合 200ms 起、封顶 5 秒的退避，大约覆盖半分钟内
/// 的连续失败；真正兜底的是 `retry_window_ms`，不是这个数字。
fn default_agent_attempts() -> u32 {
    12
}

/// 默认重试窗口 30 秒：足够熬过一次通道重启或端口重新绑定，又不会让
/// 后台进程在无人监督时无限重连。
fn default_agent_retry_window_ms() -> u64 {
    30_000
}

/// 慢等待默认 30 秒一次：宿主还没开始监听时既不退出也不忙轮询。
fn default_agent_slow_retry_ms() -> u64 {
    30_000
}

/// 等待批准时默认每秒看一次结果。
fn default_agent_approval_poll_ms() -> u64 {
    1_000
}

/// 未操作时逐步退避到 5 秒一次：明显小于 60 秒批准有效期，
/// 既避免高频重试，又保证界面已允许的请求能在有效期内被代理读到。
fn default_agent_approval_poll_max_ms() -> u64 {
    5_000
}

/// 默认 200ms 首次退避，与同一次运行内的交互式重连节奏一致。
fn default_agent_backoff_ms() -> u64 {
    200
}

/// 默认 250ms 轮询：文本变化足够及时，又不至于把通道变成忙轮询。
fn default_agent_poll_ms() -> u64 {
    250
}

impl Default for AgentConfig {
    /// 全部使用有界默认值。
    fn default() -> Self {
        Self {
            max_attempts: default_agent_attempts(),
            retry_window_ms: default_agent_retry_window_ms(),
            slow_retry_ms: default_agent_slow_retry_ms(),
            approval_poll_ms: default_agent_approval_poll_ms(),
            approval_poll_max_ms: default_agent_approval_poll_max_ms(),
            backoff_ms: default_agent_backoff_ms(),
            poll_ms: default_agent_poll_ms(),
            max_ticks: None,
        }
    }
}

impl AgentConfig {
    /// 校验边界。
    ///
    /// 上限不是“建议值”：后台入口没有任何交互式监督，过大的重试次数或
    /// 过小的轮询间隔会把一次本地故障放大成持续重连或忙等。越界直接报错，
    /// 不静默钳制，否则用户以为配置生效而实际不是。
    fn validate(&self) -> Result<(), ToolError> {
        let invalid = |code: &'static str, action: &'static str| ToolError::Mode {
            code,
            message: "后台代理参数超出允许范围",
            action,
        };
        if !(1..=20).contains(&self.max_attempts) {
            return Err(invalid(
                "agent_attempts_out_of_range",
                "把 agent.max_attempts 设为 1..=20",
            ));
        }
        if !(1_000..=600_000).contains(&self.retry_window_ms) {
            return Err(invalid(
                "agent_window_out_of_range",
                "把 agent.retry_window_ms 设为 1000..=600000",
            ));
        }
        if !(1_000..=300_000).contains(&self.slow_retry_ms) {
            return Err(invalid(
                "agent_slow_retry_out_of_range",
                "把 agent.slow_retry_ms 设为 1000..=300000",
            ));
        }
        if !(100..=5_000).contains(&self.approval_poll_ms) {
            return Err(invalid(
                "agent_approval_poll_out_of_range",
                "把 agent.approval_poll_ms 设为 100..=5000",
            ));
        }
        // 最大轮询间隔必须同时满足：不小于初始值、不超过 10 秒且严格小于
        // 宿主批准有效期（60 秒）。这样“批准后必有至少一次轮询落在窗口内”
        // 是可计算的硬上界，不依赖默认值碰巧奏效。
        let approval_poll_limit =
            10_000u64.min(guest_protocol::host::REFRESH_APPROVAL_TTL_MS.saturating_sub(1));
        if self.approval_poll_max_ms < self.approval_poll_ms
            || !(100..=approval_poll_limit).contains(&self.approval_poll_max_ms)
        {
            return Err(invalid(
                "agent_approval_poll_max_out_of_range",
                "把 agent.approval_poll_max_ms 设为不小于 approval_poll_ms、且在 100..=10000 内（必须小于 60 秒批准有效期）",
            ));
        }
        if !(50..=5_000).contains(&self.backoff_ms) {
            return Err(invalid(
                "agent_backoff_out_of_range",
                "把 agent.backoff_ms 设为 50..=5000",
            ));
        }
        if !(50..=5_000).contains(&self.poll_ms) {
            return Err(invalid(
                "agent_poll_out_of_range",
                "把 agent.poll_ms 设为 50..=5000",
            ));
        }
        if let Some(ticks) = self.max_ticks
            && !(1..=1_000_000).contains(&ticks)
        {
            return Err(invalid(
                "agent_ticks_out_of_range",
                "把 agent.max_ticks 设为 1..=1000000，或删掉该字段",
            ));
        }
        Ok(())
    }
}

/// 工具错误：协议、数据面、受保护输入与本地 I/O 分层。
///
/// 受保护输入不可用（无终端、读取失败）必须在认证之前就返回稳定原因：
/// 不能退化为“从 stdin 读一行”，也不能提示用户把配对码放进配置。
pub(crate) enum ToolError {
    Protocol(ProtocolError),
    Transfer(TransferError),
    Integration(IntegrationError),
    TextSync(TextSyncError),
    /// 来宾命令规则层错误（策略、限额、状态机）。
    Exec(ExecError),
    /// 应用助手中继错误（助手缺失/退出、协议/IO、能力未协商）。
    Apps(apps::AppsError),
    /// 来宾文件规则层错误（受控根、路径、限额与提交）。
    File(FileError),
    Io(std::io::Error),
    /// 受保护输入不可用；携带稳定码与下一步动作。
    Input {
        code: &'static str,
        action: &'static str,
    },
    /// 启动形态不允许的操作或参数越界；携带稳定码与下一步动作。
    Mode {
        code: &'static str,
        message: &'static str,
        action: &'static str,
    },
    /// 当前平台没有可用的系统安全存储；绝不回退到明文文件。
    StoreUnavailable,
}

impl ToolError {
    /// 稳定错误码；不包含路径、内容或秘密。
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Protocol(error) => error.code(),
            Self::Transfer(error) => error.code(),
            Self::Integration(error) => error.code(),
            Self::TextSync(error) => error.code(),
            Self::Exec(error) => error.code(),
            Self::Apps(error) => error.code(),
            Self::File(error) => error.code(),
            Self::Io(_) => "io_error",
            Self::Input { code, .. } => code,
            Self::Mode { code, .. } => code,
            Self::StoreUnavailable => "secure_store_unavailable",
        }
    }

    /// 面向用户的可执行动作。
    pub(crate) fn user_action(&self) -> &'static str {
        match self {
            Self::Protocol(error) => error.user_action(),
            Self::Transfer(_) => "检查数据通道配置、暂存目录与双方能力",
            Self::Integration(_) => "检查两端能力协商与数据通道状态",
            Self::TextSync(_) => "检查焦点、锁屏、系统剪贴板权限与文本方向",
            Self::Exec(error) => error.user_action(),
            Self::Apps(error) => error.action(),
            Self::File(error) => error.user_action(),
            Self::Io(_) => "检查文件路径与权限",
            Self::Input { action, .. } => action,
            Self::Mode { action, .. } => action,
            Self::StoreUnavailable => {
                "启用系统安全存储后重新配对；TaoVM 不会把身份或凭据写入明文文件"
            }
        }
    }

    /// 退出码：认证/授权、配置与传输配置分开，便于自动化区分。
    pub(crate) fn exit_code(&self) -> u8 {
        match self {
            Self::Protocol(error) => exit_code(error),
            Self::Transfer(_) | Self::Integration(_) => 6,
            Self::TextSync(_) => 6,
            Self::Exec(_) | Self::File(_) => 6,
            Self::Apps(error) => error.exit_code(),
            Self::Io(_) | Self::Input { .. } => 2,
            Self::Mode { .. } => 2,
            Self::StoreUnavailable => 2,
        }
    }
}

impl fmt::Debug for ToolError {
    /// 只输出稳定码。
    ///
    /// 错误本体可能携带系统 IO 文本（含路径）；调试输出与测试断言只需要
    /// 可判断的类别，不能成为泄漏路径的旁路。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl fmt::Display for ToolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(error) => error.fmt(formatter),
            Self::Transfer(error) => error.fmt(formatter),
            Self::Integration(error) => error.fmt(formatter),
            Self::TextSync(error) => error.fmt(formatter),
            Self::Exec(error) => error.fmt(formatter),
            Self::Apps(error) => write!(formatter, "{}（{}）", error.message(), error.action()),
            Self::File(error) => error.fmt(formatter),
            Self::Io(error) => error.fmt(formatter),
            Self::Input { code, action } => write!(formatter, "{code}（{action}）"),
            Self::Mode {
                code,
                message,
                action,
            } => write!(formatter, "{code}：{message}（{action}）"),
            Self::StoreUnavailable => write!(
                formatter,
                "secure_store_unavailable：当前平台没有可用的系统安全存储，配对保持未就绪（不会写入明文）"
            ),
        }
    }
}

impl From<ProtocolError> for ToolError {
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error)
    }
}

impl From<TransferError> for ToolError {
    fn from(error: TransferError) -> Self {
        Self::Transfer(error)
    }
}

impl From<IntegrationError> for ToolError {
    fn from(error: IntegrationError) -> Self {
        Self::Integration(error)
    }
}

impl From<TextSyncError> for ToolError {
    fn from(error: TextSyncError) -> Self {
        Self::TextSync(error)
    }
}

impl From<ExecError> for ToolError {
    /// 命令规则层错误直接透传稳定码：宿主与来宾看到同一个原因。
    fn from(error: ExecError) -> Self {
        Self::Exec(error)
    }
}

impl From<apps::AppsError> for ToolError {
    /// 应用助手中继保持稳定码与退出类别；不包装成通用 IO 错误。
    fn from(error: apps::AppsError) -> Self {
        Self::Apps(error)
    }
}

impl From<FileError> for ToolError {
    /// 文件规则层错误与命令一样透传稳定码，不拼接本地路径。
    fn from(error: FileError) -> Self {
        Self::File(error)
    }
}

impl From<std::io::Error> for ToolError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// 入口：只接受无参数、`--agent` 或 `--apps`。
///
/// 参数一律不允许携带秘密；`--agent` 交给 launchd 入口，`--apps` 只启用应用
/// 助手中继，不会另开一条会话。其余多余参数直接拒绝。
fn main() -> ExitCode {
    match parse_arguments(std::env::args().skip(1)) {
        Ok(ToolMode::Interactive) => run_interactive(false),
        Ok(ToolMode::Apps) => run_interactive(true),
        Ok(ToolMode::Agent) => run_agent(),
        Err(()) => {
            emit_error(
                "arguments_not_accepted",
                "TaoVM Tools 不接受命令行参数",
                "配置从标准输入读取；一次性配对码在终端中输入，不要放进命令行",
            );
            ExitCode::from(2)
        }
    }
}

/// 只接受无参数、单个 `--agent` 或单个 `--apps`；其余组合都是配置错误。
///
/// 集成测试二进制会把同一份产品源码作为私有模块编译并重新进入 `--apps`
/// 分支；可见性仅限 crate 内，不扩大 CLI 入口，也不接受额外参数。
pub(crate) fn parse_arguments(args: impl IntoIterator<Item = String>) -> Result<ToolMode, ()> {
    let mut iter = args.into_iter();
    match (iter.next(), iter.next()) {
        (None, _) => Ok(ToolMode::Interactive),
        (Some(flag), None) if flag == "--agent" => Ok(ToolMode::Agent),
        (Some(flag), None) if flag == "--apps" => Ok(ToolMode::Apps),
        _ => Err(()),
    }
}

/// 交互式入口：读**不含秘密**的配置，再走受保护的配对输入与会话流程。
fn run_interactive(force_apps: bool) -> ExitCode {
    let config = match read_config() {
        Ok(config) => config,
        Err(code) => return ExitCode::from(code),
    };
    match run(config, force_apps) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            emit_error(error.code(), &error.to_string(), error.user_action());
            ExitCode::from(error.exit_code())
        }
    }
}

/// 从标准输入读取**不含秘密**的配置。
///
/// 两种启动形态共用同一条配置通道：后台入口由 launchd 的 `StandardInPath`
/// 提供文件（只有非秘密字段），交互式入口由调用方管道提供。任何秘密字段
/// 都会被 `deny_unknown_fields` 拒绝。
fn read_config() -> Result<CommandConfig, u8> {
    let mut input = String::new();
    if std::io::stdin().read_to_string(&mut input).is_err() {
        emit_error(
            "stdin_read_failed",
            "无法读取配置",
            "重新运行并写入配置 JSON",
        );
        return Err(2);
    }
    let config: CommandConfig = match serde_json::from_str(&input) {
        Ok(config) => config,
        Err(_) => {
            input.zeroize();
            emit_error(
                "invalid_config",
                "配置不是合法 JSON、包含未知字段或携带秘密",
                "按对接说明提供配置；配对码与运行秘密不得出现在配置里",
            );
            return Err(2);
        }
    };
    input.zeroize();
    Ok(config)
}

/// LaunchAgent 入口。
///
/// launchd 没有控制终端：这里**不读**一次性配对码，只使用用户在终端里完成
/// 首次配对后写入平台安全存储的运行凭据。没有可用凭据时输出稳定的
/// `agent_pairing_required` 事件并退出（安装模板的 `KeepAlive=false` 避免
/// 重启循环），而不是把失败伪装成“正在连接”或“已获系统授权”。
fn run_agent() -> ExitCode {
    let config = match read_config() {
        Ok(config) => config,
        Err(code) => return ExitCode::from(code),
    };
    match agent::run(config) {
        Ok(stop) => {
            emit(stop.event());
            ExitCode::from(stop.exit_code())
        }
        Err(error) => {
            emit_error(error.code(), &error.to_string(), error.user_action());
            ExitCode::from(error.exit_code())
        }
    }
}

/// 正常产品入口：一次性配对码只经受保护 TTY 读取。
///
/// 把读取函数作为参数注入只是为了集成测试二进制在子进程中通过私有管道
/// 提供同一个一次性码；产品 `main` 永远只传 `read_pairing_code`，没有参数、
/// 环境变量或文件来源的测试后门。
fn run(config: CommandConfig, force_apps: bool) -> Result<(), ToolError> {
    run_with_pairing_code(config, force_apps, read_pairing_code)
}

/// 执行真实 Tools 启动/配对/中继路径；`read_pairing` 由调用方提供。
///
/// 约束：产品 release 入口只传 TTY 读取器；测试侧只在集成测试二进制的
/// 私有子进程函数中传入私有 stdin 管道读取器，配对码不进入命令行、环境、
/// 文件或日志，也不存在可被 release 调用的额外入口。
pub(crate) fn run_with_pairing_code(
    mut config: CommandConfig,
    force_apps: bool,
    read_pairing: impl FnOnce() -> Result<Zeroizing<String>, ToolError>,
) -> Result<(), ToolError> {
    let peer = parse_peer(&config.peer, config.peer_transport)?;
    let expected_host = match &config.host_fingerprint {
        Some(hex) => Some(
            Fingerprint::from_hex(hex).map_err(|_| ProtocolError::InvalidInput {
                reason: "host_fingerprint must be 64 hexadecimal characters",
            })?,
        ),
        None => None,
    };
    let policy = channel_policy(&config)?;
    let mut store = build_store(&config.store)?;
    #[cfg(feature = "test-store")]
    if let StoreConfig::ProtectedFile { key_hex, .. } = &mut config.store {
        key_hex.zeroize();
    }
    if config.reset_guest_identity {
        reset_guest_state(&mut *store)?;
    }

    let identity = load_or_create_identity(&mut *store, IdentityRole::Guest, config.machine_uuid)?;
    let identity = if let Some(days) = config.renew_identity_days {
        drop(identity);
        renew_identity_certificate(
            &mut *store,
            IdentityRole::Guest,
            config.machine_uuid,
            time::Duration::seconds((days.min(3650) * 86_400) as i64),
        )?;
        load_or_create_identity(&mut *store, IdentityRole::Guest, config.machine_uuid)?
    } else {
        identity
    };
    // 构造时不带运行秘密：它只能来自下面这条已认证的配对通道。
    let mut client = GuestClient::new(identity, store, peer, policy)?;
    if transport_enables_pre_handshake_recovery(config.peer_transport) {
        client.enable_ubuntu_guestfwd_pre_handshake_recovery();
    }
    if let Some(expected) = expected_host {
        client.expect_host_fingerprint(expected);
    }
    let transfer = config.transfer.take();
    let exec = config.exec.take();
    let configured_apps = config.apps.take();
    let apps = if force_apps && configured_apps.is_none() {
        Some(AppsConfig::default())
    } else {
        configured_apps
    };
    let files = config.files.take();
    // 可选能力集中声明一次：两次 `with_optional` 不会累加，只会被后者覆盖。
    let mut optional: Vec<Capability> = Vec::new();
    if let Some(transfer) = transfer.as_ref() {
        optional.extend([Capability::ClipboardText, Capability::ClipboardFiles]);
        if transfer.text_sync.as_ref().is_some_and(|text| text.images)
            && configured_image_adapter_ready(transfer)
        {
            optional.extend([Capability::ClipboardImage, Capability::FileTransfer]);
        }
        optional.push(Capability::SharedFolders);
        if !optional.contains(&Capability::FileTransfer) {
            optional.push(Capability::FileTransfer);
        }
    }
    if exec.is_some() {
        // 命令能力是可选能力：不配置就绝不声明，宿主也不会声明，两边没有交集。
        optional.push(Capability::GuestExec);
    }
    if apps.is_some() {
        // 应用助手中继与文本/共享/命令共用同一条会话；不配置就不声明。
        optional.push(Capability::Apps);
    }
    if files.is_some() {
        // 文件面同样只在显式配置根时声明；根来自来宾本地配置，不来自宿主。
        optional.push(Capability::GuestFiles);
    }
    if !optional.is_empty() {
        client.set_capabilities(CapabilityOffer::implemented().with_optional(&optional))?;
    }

    // 一次性配对码只从调用方给定的受保护输入读取；产品入口给的是控制终端，
    // 因此不会落进配置管道、命令行或 JSON 事件流。
    let code = read_pairing()?;
    let token = parse_pairing_code(&code)?;
    let report = client.pair(&token)?;
    drop(token);
    // 首次配对后把运行凭据写入平台安全存储：这是后台入口在本代次内恢复连接的
    // 唯一来源。写入失败不能包装成配对失败（宿主已登记、内存凭据可用），但必须
    // 如实告知“重启后需要重新输入配对码”，否则用户会以为重启后还能连。
    let reconnect_credential = match client.persist_run_credential() {
        Ok(()) => true,
        Err(error) => {
            emit(serde_json::json!({
                "event": "reconnect_credential_unavailable",
                "code": error.code(),
                "message": "配对已完成，但运行凭据未能写入平台安全存储",
                "action": "检查平台安全存储后重新配对；在此之前重启需要新的配对码",
            }));
            false
        }
    };
    emit(serde_json::json!({
        "event": "paired",
        "host_machine_uuid": report.host.machine_uuid.to_string(),
        "host_fingerprint": report.host.fingerprint.as_str(),
        "pairing_id": report.pairing_id.to_string(),
        "protocol": report.protocol.to_string(),
        "capabilities": report.capabilities,
        "host_generation": report.host_generation,
        "run_credential": client.run_credential_generation(),
        "reconnect_credential": reconnect_credential,
    }));

    if let Some(transfer) = transfer {
        return run_transfer_plan(&mut client, transfer, exec, files, apps);
    }
    if exec.is_some() || files.is_some() {
        return run_guest_ops_plan(&mut client, exec, files, config.reconnect_attempts, apps);
    }
    if let Some(apps) = apps {
        return run_apps_plan(&mut client, apps, config.reconnect_attempts);
    }
    run_sessions(
        &mut client,
        config.heartbeat_count,
        config.idle_ms,
        config.reconnect_attempts,
    )
}

/// 来宾通道策略：交互式配对与后台代理共用同一组上下界。
///
/// 两种形态不能各自定义心跳/握手/配对窗口：后台入口是长期驻留的，用一套
/// 更宽松的参数会绕过协议库审核过的边界。
pub(crate) fn channel_policy(config: &CommandConfig) -> Result<ChannelPolicy, ToolError> {
    let heartbeat =
        HeartbeatPolicy::from_millis(config.heartbeat_interval_ms, config.heartbeat_timeout_ms)?;
    let policy = ChannelPolicy {
        heartbeat,
        handshake_timeout: HANDSHAKE_TIMEOUT,
        frame_timeout: FRAME_TIMEOUT,
        pairing: guest_protocol::pairing::PairingPolicy::default(),
        max_concurrent_connections: 2,
    };
    policy.validate()?;
    Ok(policy)
}

/// 建立会话；在同一次运行内按次数上限重建，超限就用完即停。
///
/// 重连只使用内存中的运行凭据：凭据被宿主拒绝时 `open_session` 已经丢弃它，
/// 这里不会拿着已失效的秘密循环试探。
fn run_sessions(
    client: &mut GuestClient,
    heartbeat_count: u32,
    idle_ms: u64,
    reconnect_attempts: u32,
) -> Result<(), ToolError> {
    let mut used = 0u32;
    loop {
        if let Err(error) = open_and_run(client, heartbeat_count, idle_ms)
            && (!error.retryable() || used >= reconnect_attempts)
        {
            return Err(error.into());
        }
        if used >= reconnect_attempts {
            return Ok(());
        }
        used += 1;
        emit(serde_json::json!({
            "event": "session_reconnecting",
            "attempt": used,
        }));
        thread::sleep(RECONNECT_DELAY);
    }
}

/// 打开一条会话并执行心跳/空闲计划。
fn open_and_run(
    client: &mut GuestClient,
    heartbeat_count: u32,
    idle_ms: u64,
) -> ProtocolResult<()> {
    let session = client.open_session()?;
    run_session(session, heartbeat_count, idle_ms)
}

/// 执行循环的结束原因（只用于合成应答单测）。
#[cfg(test)]
enum ExecLoopEnd {
    /// 到达配置的轮询上限（只用于有界验收）。
    PollLimit,
}

/// 执行一轮轮询循环；任何退出路径都会先停掉本地进程。
///
/// 把“收发一轮”抽成 `exchange` 参数，是为了在单元测试里用合成应答验证生命周期
/// 与清理，而不需要真实 TLS 会话或真实进程。清理先显式 `shutdown`，`GuestExecHost`
/// 的 `Drop` 再兜一层底：两条路径都不依赖调用方记得收尾。
#[cfg(test)]
fn run_exec_loop(
    host: &mut GuestExecHost,
    max_polls: Option<u32>,
    idle: Duration,
    exchange: &mut dyn FnMut(ExecPoll) -> Result<ExecDirective, ToolError>,
) -> Result<ExecLoopEnd, ToolError> {
    let outcome = (|| -> Result<ExecLoopEnd, ToolError> {
        let mut polls = 0u32;
        loop {
            if let Some(limit) = max_polls
                && polls >= limit
            {
                return Ok(ExecLoopEnd::PollLimit);
            }
            host.pump(unix_ms_now());
            let poll = host.poll();
            polls = polls.saturating_add(1);
            match exchange(poll)? {
                ExecDirective::ExecAction { action } => host.apply(&action, unix_ms_now()),
                ExecDirective::ExecIdle => thread::sleep(idle),
                ExecDirective::ExecError { code } => return Err(exec_rejected_error(&code).into()),
            }
        }
    })();
    host.shutdown();
    outcome
}

/// 宿主拒绝一次轮询（旧代次、接管、帧非法）→ 稳定错误。
///
/// `superseded` 不重连：重连只会把对方那条新会话反过来顶掉，形成两条工具互相
/// 取代的循环。被取代是明确的终止原因，交给调用方决定是否人工重启。
fn exec_rejected_error(code: &str) -> ExecError {
    ExecError::InvalidState {
        reason: match code {
            "exec_session_superseded" | "exec_stale_generation" => {
                "this session was superseded; reconnect to keep running commands"
            }
            _ => "host rejected the exec poll",
        },
    }
}

/// 在同一条已认证 P12 会话上推进一轮来宾命令轮询。
///
/// 执行面不是另一条 TLS 连接：宿主按 `exec_` 前缀在同一个 `ChannelHandler` 上把
/// 帧分流给文本/共享数据面或执行面。交互式数据面计划与后台代理都把执行轮询并入
/// 已有的会话循环：否则同一来宾的剪贴板/共享目录与命令终端各自开一条会话，后开的
/// 会按 P12“同机新会话”规则把先开的踢下线（`superseded`）。
pub(crate) fn pump_exec_round(
    host: &mut GuestExecHost,
    session: &mut GuestSession,
) -> Result<(), ToolError> {
    host.pump(unix_ms_now());
    let poll = host.poll();
    let reply = session.request_data(&encode_poll(&poll))?;
    let directive: ExecDirective =
        serde_json::from_value(reply).map_err(|_| ExecError::InvalidState {
            reason: "exec directive is unreadable",
        })?;
    match directive {
        ExecDirective::ExecAction { action } => host.apply(&action, unix_ms_now()),
        ExecDirective::ExecIdle => {}
        ExecDirective::ExecError { code } => return Err(exec_rejected_error(&code).into()),
    }
    Ok(())
}

/// 把应用助手中继附着到已建立的共享 P12 会话。
///
/// `required=true` 只用于 `--apps`/仅应用模式；与文本/共享/命令组合时能力未协商只报
/// `apps_relay_blocked`，不中断其他数据面，也不向宿主发送任何 apps 帧。
pub(crate) fn attach_apps_relay(
    session: &GuestSession,
    config: Option<&AppsConfig>,
    required: bool,
) -> Result<Option<apps::AppsRelay>, ToolError> {
    let Some(config) = config else {
        return Ok(None);
    };
    let mut relay = apps::AppsRelay::new();
    match relay.start(session) {
        Ok(()) => {
            emit(serde_json::json!({
                "event": "apps_relay_started",
                "host_generation": session.host_generation(),
                "capabilities": session.capabilities(),
                "shared_session": true,
                "max_polls": config.max_polls,
            }));
            Ok(Some(relay))
        }
        Err(error) if error.code() == "apps_relay_unsupported" && !required => {
            emit(serde_json::json!({
                "event": "apps_relay_blocked",
                "blocker": "capability_missing",
            }));
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

/// 在共享会话上推进一轮应用中继；返回宿主建议的下一次轮询毫秒。
pub(crate) fn pump_apps_round(
    relay: &mut apps::AppsRelay,
    session: &mut GuestSession,
) -> Result<u64, ToolError> {
    relay.pump(session).map_err(ToolError::from)
}

/// 推进共享会话上的非文本控制面（命令执行与应用助手）。
///
/// 文件和宿主动作按有界切片推进时，每片前后都调用这里：同一 P12 连接上
/// 命令与应用控制不会等到大文件结束才被处理，撤销/关闭帧也会在每次
/// 请求-响应中及时暴露。
fn pump_shared_control(
    session: &mut GuestTransferSession,
    exec_host: &mut Option<GuestExecHost>,
    file_host: &mut Option<GuestFileHost>,
    apps_relay: &mut Option<apps::AppsRelay>,
    app_limit: Option<u32>,
    app_polls: &mut u32,
) -> Result<(), ToolError> {
    // 应用控制（含最优先的输入释放/停止采集）先于命令/文件轮询；三条都在同一
    // P12 连接上，任一条遇到撤销/关闭都会立即返回错误。
    if let Some(relay) = apps_relay.as_mut()
        && app_limit.is_none_or(|limit| *app_polls < limit)
    {
        let _ = pump_apps_round(relay, session.p12_mut())?;
        *app_polls = app_polls.saturating_add(1);
    }
    if let Some(host) = exec_host.as_mut() {
        pump_exec_round(host, session.p12_mut())?;
    }
    if let Some(host) = file_host.as_mut() {
        pump_file_round(host, session.p12_mut())?;
    }
    Ok(())
}

/// 计算下一次有界切片大小；总量上限与单次切片上限取较小者。
fn bounded_slice_size(total: usize, limit: Option<usize>) -> usize {
    limit
        .map(|limit| limit.saturating_sub(total).min(TRANSFER_SLICE_CHUNKS))
        .unwrap_or(TRANSFER_SLICE_CHUNKS)
}

/// 有界推进循环：每次 send 之前和循环结束后都先调用 pump。
///
/// 把循环抽成状态无关的函数，使得计划步骤的分块发送与单元测试共享
/// 同一份“先推进控制面、再发至多 TRANSFER_SLICE_CHUNKS 个分块”的顺序。
fn run_interleaved_slices<S, E>(
    state: &mut S,
    limit: Option<usize>,
    mut pump: impl FnMut(&mut S) -> Result<(), E>,
    mut send: impl FnMut(&mut S, usize) -> Result<usize, E>,
) -> Result<usize, E> {
    let mut total = 0usize;
    loop {
        if let Some(limit) = limit
            && total >= limit
        {
            break;
        }
        pump(state)?;
        let slice = bounded_slice_size(total, limit);
        if slice == 0 {
            break;
        }
        let sent = send(state, slice)?;
        total = total.saturating_add(sent);
        if sent < slice {
            break;
        }
    }
    pump(state)?;
    Ok(total)
}

/// 按有界切片发送文件分块，并在每片前后推进共享控制面。
///
/// `send_chunks` 的 `limit` 只限制本次调用发送的块数；这里再把它裁成
/// `TRANSFER_SLICE_CHUNKS`，确保一次计划步骤不会独占整条 TLS 会话。
fn send_chunks_interleaved<F>(
    session: &mut GuestTransferSession,
    service: &mut TransferService,
    transfer_id: Uuid,
    limit: Option<usize>,
    mut pump: F,
) -> Result<usize, ToolError>
where
    F: FnMut(&mut GuestTransferSession) -> Result<(), ToolError>,
{
    run_interleaved_slices(
        session,
        limit,
        |session| pump(session),
        |session, slice| Ok(session.send_chunks(service, transfer_id, Some(slice))?),
    )
}

/// 处理一片宿主动作（文本/可选图片协调器或普通内存落点）。
///
/// 有界切片与共享应用/命令/文件控制面共用同一条会话；同时传入文本与图片
/// 协调器，确保图片附件/取消动作不会在文本同步启用时被当成纯文本处理。
fn receive_host_action_slice(
    session: &mut GuestTransferSession,
    service: &mut TransferService,
    clipboard_sync: &mut Option<ClipboardSyncs>,
    memory_sink: &mut MemoryClipboard,
    max_actions: usize,
) -> Result<usize, ToolError> {
    if let Some(syncs) = clipboard_sync.as_mut() {
        Ok(session.receive_host_actions_synced_limited_with_image(
            service,
            &mut syncs.text,
            syncs.image.as_mut(),
            max_actions,
        )?)
    } else {
        Ok(session.receive_host_actions_limited(service, memory_sink, max_actions)?)
    }
}

/// 按有界切片发送经图片协调器准入的图片，并在片间推进共享控制面。
///
/// 为什么不能直接调用 `send_image_synced`：单会话无泵版本只适合独立验收/
/// 短计划；共享 Tools 会话必须把大图分块拆成有界切片并推进应用/命令/文件，
/// 否则一次大图会把输入释放/撤销检查拖到整图结束。失败时统一取消本地附件
/// 与协调器 pending，保持“不留下孤儿暂存”，并复用数据面的错误分类。
fn send_image_synced_interleaved<F>(
    session: &mut GuestTransferSession,
    service: &mut TransferService,
    sync: &mut ImageSync,
    name: &str,
    bytes: Vec<u8>,
    explicit: bool,
    mut pump: F,
) -> Result<SendOutcome, ToolError>
where
    F: FnMut(&mut GuestTransferSession) -> Result<(), ToolError>,
{
    session.send_image_synced_interleaved(
        service,
        sync,
        name,
        bytes,
        explicit,
        TRANSFER_SLICE_CHUNKS,
        &mut pump,
    )
}

/// 仅应用助手中继的有界/持续会话循环（同一 P12 会话，无第二条连接）。
fn run_apps_plan(
    client: &mut GuestClient,
    config: AppsConfig,
    reconnect_attempts: u32,
) -> Result<(), ToolError> {
    let mut used = 0u32;
    loop {
        let outcome = run_apps_session(client, &config);
        match outcome {
            Ok(()) => {
                emit(serde_json::json!({ "event": "apps_plan_finished" }));
                return Ok(());
            }
            Err(ToolError::Apps(error)) if error.retryable() && used < reconnect_attempts => {
                used += 1;
                emit(serde_json::json!({
                    "event": "apps_session_reconnecting",
                    "attempt": used,
                }));
                thread::sleep(RECONNECT_DELAY);
            }
            Err(error) => return Err(error),
        }
    }
}

/// 打开一条已认证会话并运行应用中继；不额外调用 `open_session`。
fn run_apps_session(client: &mut GuestClient, config: &AppsConfig) -> Result<(), ToolError> {
    let mut session = client.open_session()?;
    let mut relay = apps::AppsRelay::new();
    relay.start(&session)?;
    emit(serde_json::json!({
        "event": "apps_relay_started",
        "host_generation": session.host_generation(),
        "capabilities": session.capabilities(),
        "shared_session": true,
        "max_polls": config.max_polls,
    }));
    let limit = config.max_polls.unwrap_or(u32::MAX);
    let mut polls = 0u32;
    while polls < limit {
        let next_poll_ms = pump_apps_round(&mut relay, &mut session)?;
        polls = polls.saturating_add(1);
        if polls >= limit {
            break;
        }
        thread::sleep(Duration::from_millis(next_poll_ms));
    }
    emit(serde_json::json!({ "event": "apps_relay_stopped" }));
    Ok(())
}

/// 构造与策略绑定的来宾命令宿主：交互式、共享数据面与 `--agent` 共用同一边界。
///
/// 为什么必须只留一个入口：真实派生进程的 `SystemRunner` 本身不读策略，
/// [`GuestExecHost`] 会在把计划交给执行器前用这里的 `ExecPolicy` 再校验一次。
/// 三个入口（独立 exec 会话、共享 transfer 会话、后台 agent）都经
/// [`build_exec_host`] 创建宿主后，就不会出现某条路径漏绑策略或绕过校验；
/// 策略通过后，`SystemRunner` 还会把裸名/绝对路径解析到固定受信系统目录的
/// 规范化完整文件路径（Windows/macOS/Linux 同一规则），拒绝 PATH/当前目录、
/// 外部绝对路径、脚本扩展与重解析点；测试构建里 `SystemRunner` 自己还会拒绝
/// 派生，保证测试不运行真实命令。
pub(crate) fn build_exec_host(
    fence: ExecFence,
    config: &ExecConfig,
) -> Result<GuestExecHost, ToolError> {
    GuestExecHost::new(fence, config.policy(), Box::new(SystemRunner::new()))
        .map_err(ToolError::from)
}

/// 在同一条已认证 P12 会话上推进一轮来宾文件轮询。
///
/// 文件面帧以 `guest_file_` 前缀路由，和文本/共享/命令帧共用同一条 TLS 连接；
/// 任何交互式计划与后台代理都不能为它另开 `open_session()`。
pub(crate) fn pump_file_round(
    host: &mut GuestFileHost,
    session: &mut GuestSession,
) -> Result<(), ToolError> {
    let poll = host.poll(unix_ms_now());
    let reply = session.request_data(&encode_file_poll(&poll))?;
    let directive: FileDirective =
        serde_json::from_value(reply).map_err(|_| FileError::InvalidState {
            reason: "file directive is unreadable",
        })?;
    match directive {
        FileDirective::FileAction { action } => host.apply(&action, unix_ms_now()),
        FileDirective::FileIdle => {}
        FileDirective::FileError { code } => return Err(file_rejected_error(&code)),
    }
    Ok(())
}

/// 上层协议拒绝文件轮询时的稳定错误。
///
/// 旧会话/旧代次用明确的 `SessionSuperseded`/`StaleGeneration` 表达，便于调用方
/// 判断该重连而不是把它当成一次普通文件失败；能力缺失优先提示配置。
fn file_rejected_error(code: &str) -> ToolError {
    match code {
        "file_capability_missing" => ToolError::Input {
            code: "file_capability_missing",
            action: "在宿主上启用来宾文件能力，并在来宾 Tools 配置 files 授权根后重新连接",
        },
        "file_session_superseded" => FileError::SessionSuperseded.into(),
        "file_stale_generation" => FileError::StaleGeneration.into(),
        "file_not_connected" => FileError::NotConnected.into(),
        _ => FileError::InvalidState {
            reason: "host rejected the guest file poll",
        }
        .into(),
    }
}

/// 打开一条会话并在其中轮询应用/命令/文件动作；共用同一条 P12 会话。
///
/// 应用控制先于命令与文件轮询，避免任一控制面被连续数据面帧压住；缺失应用
/// 能力只阻断应用面（`required=false`），已授权的命令/文件面仍继续工作。
#[allow(clippy::too_many_arguments)]
fn run_guest_ops_session(
    client: &mut GuestClient,
    exec: Option<&ExecConfig>,
    files: Option<&FilesConfig>,
    file_roots: Option<&[GuestFileRoot]>,
    apps: Option<&AppsConfig>,
    exec_host: &mut Option<GuestExecHost>,
    file_host: &mut Option<GuestFileHost>,
    idle: Duration,
    max_polls: Option<u32>,
) -> Result<(), ToolError> {
    let mut session = client.open_session()?;
    // 应用助手中继附着在同一条会话上，不另开连接；能力缺失时只阻断 apps。
    let mut apps_relay = attach_apps_relay(&session, apps, false)?;
    let app_limit = apps.and_then(|config| config.max_polls);
    let mut app_polls = 0u32;
    if let Some(exec) = exec {
        if !session
            .capabilities()
            .iter()
            .any(|name| name == "guest_exec")
        {
            return Err(ToolError::Input {
                code: "exec_capability_missing",
                action: "在宿主上为这台虚拟机启用命令执行并列出允许的程序，然后重新连接",
            });
        }
        let fence = ExecFence::new(session.session_id(), session.host_generation())?;
        match exec_host.as_mut() {
            Some(existing) => existing.rebind(fence),
            None => {
                *exec_host = Some(build_exec_host(fence, exec)?);
            }
        }
        emit(serde_json::json!({
            "event": "exec_ready",
            "host_generation": session.host_generation(),
            "protocol": session.protocol().to_string(),
            "allowed_programs": exec.allowed_programs.len(),
            "allow_shell_interpreters": exec.allow_shell_interpreters,
        }));
    }
    if let Some(files) = files {
        if !session
            .capabilities()
            .iter()
            .any(|name| name == "guest_files")
        {
            return Err(ToolError::Input {
                code: "file_capability_missing",
                action: "在宿主上启用来宾文件能力，并在来宾 Tools 配置 files 授权根后重新连接",
            });
        }
        let roots = file_roots.ok_or(FileError::InvalidState {
            reason: "file roots missing",
        })?;
        let fence = FileFence::new(session.session_id(), session.host_generation())?;
        match file_host.as_mut() {
            Some(existing) => existing.rebind(fence),
            None => *file_host = Some(GuestFileHost::new(fence, roots.to_vec())?),
        }
        emit(serde_json::json!({
            "event": "file_ready",
            "host_generation": session.host_generation(),
            "protocol": session.protocol().to_string(),
            "shared_session": true,
            "roots": files.roots.len(),
        }));
    }
    let mut polls = 0u32;
    loop {
        if let Some(limit) = max_polls
            && polls >= limit
        {
            return Ok(());
        }
        let mut sleep = idle;
        if let Some(relay) = apps_relay.as_mut()
            && app_limit.is_none_or(|limit| app_polls < limit)
        {
            let next_poll_ms = pump_apps_round(relay, &mut session)?;
            app_polls = app_polls.saturating_add(1);
            sleep = sleep.min(Duration::from_millis(next_poll_ms));
        }
        if let Some(host) = exec_host.as_mut() {
            pump_exec_round(host, &mut session)?;
        }
        if let Some(host) = file_host.as_mut() {
            pump_file_round(host, &mut session)?;
        }
        polls = polls.saturating_add(1);
        thread::sleep(sleep);
    }
}
/// 来宾侧命令/文件交互计划：共用一条已认证会话，默认无轮询上限。
///
/// 可重试协议错误在 `reconnect_attempts` 内重建；每次退出都显式停掉本地命令
/// 进程并删除未提交上传临时文件，`Drop` 再兜底。
fn run_guest_ops_plan(
    client: &mut GuestClient,
    exec: Option<ExecConfig>,
    files: Option<FilesConfig>,
    reconnect_attempts: u32,
    apps: Option<AppsConfig>,
) -> Result<(), ToolError> {
    let exec_policy = exec.as_ref().map(|config| config.policy());
    if let Some(policy) = &exec_policy {
        policy.validate()?;
    }
    let file_roots = files.as_ref().map(FilesConfig::roots).transpose()?;
    let idle = Duration::from_millis(
        exec.as_ref()
            .map(|config| config.idle_ms)
            .or(files.as_ref().map(|config| config.idle_ms))
            .unwrap_or(100)
            .clamp(10, 1_000),
    );
    let limits: Vec<u32> = [
        exec.as_ref().and_then(|config| config.max_polls),
        files.as_ref().and_then(|config| config.max_polls),
    ]
    .into_iter()
    .flatten()
    .collect();
    let max_polls = limits.iter().copied().min();
    let mut exec_host: Option<GuestExecHost> = None;
    let mut file_host: Option<GuestFileHost> = None;
    let mut used = 0u32;
    loop {
        let outcome = run_guest_ops_session(
            client,
            exec.as_ref(),
            files.as_ref(),
            file_roots.as_deref(),
            apps.as_ref(),
            &mut exec_host,
            &mut file_host,
            idle,
            max_polls,
        );
        if let Some(host) = exec_host.as_mut() {
            host.shutdown();
        }
        if let Some(host) = file_host.as_mut() {
            host.shutdown();
        }
        match outcome {
            Ok(()) => {
                emit(serde_json::json!({ "event": "guest_ops_plan_finished" }));
                return Ok(());
            }
            Err(ToolError::Protocol(error)) if error.retryable() && used < reconnect_attempts => {
                used += 1;
                emit(serde_json::json!({
                    "event": "guest_ops_session_reconnecting",
                    "attempt": used,
                }));
                thread::sleep(RECONNECT_DELAY);
            }
            // 应用助手中继与命令共用会话；中继读到的可重试断线同样属于
            // 会话断线，不能因为错误被包在 Apps 分支里就跳过重连。
            Err(ToolError::Apps(error)) if error.retryable() && used < reconnect_attempts => {
                used += 1;
                emit(serde_json::json!({
                    "event": "guest_ops_session_reconnecting",
                    "attempt": used,
                }));
                thread::sleep(RECONNECT_DELAY);
            }
            Err(error) => return Err(error),
        }
    }
}
/// 从控制终端读取一次性配对码，输入不回显。
///
/// 明确不读 stdin：stdin 承载配置，常被重定向；从环境变量或参数读取会让
/// 秘密进入进程表与 shell 历史。没有可用终端时返回稳定阻断原因，
/// 而不是退化成可见输入。提示语保持简洁纯 ASCII：Linux 纯文本控制台通常没有
/// 完整 CJK 点阵字库，中文提示会显示为乱码；这里不让显示编码问题影响秘密输入。
fn read_pairing_code() -> Result<Zeroizing<String>, ToolError> {
    let code = rpassword::prompt_password_with_config(
        "TaoVM pairing code (hidden input, Enter): ",
        rpassword::ConfigBuilder::new().build(),
    )
    .map_err(|_| ToolError::Input {
        code: "protected_input_required",
        action: "在来宾的终端会话中直接运行 TaoVM Tools 并手动输入配对码；不接受配置、参数或环境变量里的配对码",
    })?;
    Ok(Zeroizing::new(code))
}

/// 把用户输入归一化为配对凭证。
///
/// 宿主界面按 4 位分组显示，用户可能带 `-` 或空白；只去掉分隔符，不改变
/// 熵、不做模糊匹配，长度与字符集仍由 `PairingToken::from_hex` 严格校验。
/// 原地处理同一个 `Zeroizing` 缓冲区，避免多一份可打印副本。
fn parse_pairing_code(code: &str) -> Result<PairingToken, ProtocolError> {
    let mut normalized = Zeroizing::new(code.to_owned());
    normalized.retain(|ch| !ch.is_whitespace() && ch != '-');
    PairingToken::from_hex(&normalized)
}

/// 有界读取图片文件：先检查文件长度，再最多读 `max_bytes + 1` 字节确认未增长。
///
/// 为什么不能直接 `fs::read`：`SendImage` 可指向任意路径，先整体读入再校验
/// PNG/上限会让超大文件在拒绝前就无界占用内存；这里在分配前拒绝明显超限，
/// 并在读取时用 `take(max+1)` 兜住元数据与实际内容之间的变化。
fn read_bounded_file(path: &std::path::Path, max_bytes: u64) -> Result<Vec<u8>, ToolError> {
    let file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    if metadata.len() > max_bytes {
        return Err(TransferError::LimitExceeded {
            limit: "clipboard_image_bytes",
        }
        .into());
    }
    let capacity = usize::try_from(metadata.len()).unwrap_or(usize::MAX);
    let mut bytes = Vec::with_capacity(capacity.min(max_bytes as usize));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(TransferError::LimitExceeded {
            limit: "clipboard_image_bytes",
        }
        .into());
    }
    Ok(bytes)
}

/// 按配置构造文本与可选图片协调器；交互式计划与后台代理共用同一套适配器规则。
///
/// 为什么单独抽出来：两条路径都必须满足同一条安全约束——系统适配器只能配
/// 平台锁屏探测（拿不到就保持锁定），内存适配器只能作为验收替身并显式声明
/// “调用方是会话权威”。文本与图片共享同一个适配器句柄，但各自保存独立
/// 的就绪/去环/取消状态；图片默认关闭，只有配置 `images=true` 且平台图片
/// 适配器可用时才构造图片协调器并声明能力。
pub(crate) struct ClipboardSyncs {
    text: TextSync,
    image: Option<ImageSync>,
}

pub(crate) fn build_clipboard_sync(config: &TextSyncConfig) -> Result<ClipboardSyncs, ToolError> {
    let clipboard = match config.adapter {
        TextAdapter::Memory => shared_text_clipboard(Arc::new(Mutex::new(
            InMemoryTextClipboard::new(config.readiness),
        ))),
        TextAdapter::System => shared_platform_text_clipboard()
            .ok_or(TextSyncError::NotReady(TextSyncBlocker::AdapterUnavailable))?,
    };
    let policy = ClipboardPolicy {
        direction: config.direction,
        allow_text: true,
        allow_images: config.images,
        allow_files: false,
    };
    let limits = TransferLimits::default();
    let mut text = TextSync::new(Arc::clone(&clipboard), policy.clone(), limits.clone())?;
    let mut image = if config.images {
        Some(ImageSync::new(clipboard, policy, limits)?)
    } else {
        None
    };
    match config.adapter {
        TextAdapter::System => {
            if let Some(probe) = taovm_platform_clipboard::platform_session_lock_probe() {
                text = text.with_lock_probe(Arc::clone(&probe));
                if let Some(sync) = image.take() {
                    image = Some(sync.with_lock_probe(probe));
                }
            }
            // 系统适配器拿不到会话探测时不允许落在“调用方自报解锁”：
            // 宁可持续保持锁定，也不在没有证据时读写系统剪贴板。
        }
        // 内存适配器只用于验收：锁屏状态由计划里的 locked 字段/平台查询
        // 作为调用方权威证据，不接触真实剪贴板。
        TextAdapter::Memory => {
            text = text.with_caller_lock_evidence();
            if let Some(sync) = image.take() {
                image = Some(sync.with_caller_lock_evidence());
            }
        }
    }
    Ok(ClipboardSyncs { text, image })
}

/// 来宾是否能在启动握手前声明图片能力。
///
/// 内存适配器按配置的 readiness 判定；系统适配器必须由平台适配器明确报告
/// 图片就绪（未验证的 macOS 等平台始终不可用），不能只看平台有文本实现。
pub(crate) fn configured_image_adapter_ready(transfer: &TransferConfig) -> bool {
    let Some(config) = transfer.text_sync.as_ref() else {
        return false;
    };
    if !config.images {
        return false;
    }
    match config.adapter {
        TextAdapter::Memory => config.readiness == ClipboardReadiness::Ready,
        TextAdapter::System => shared_platform_text_clipboard().is_some_and(|clipboard| {
            clipboard
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .image_readiness()
                == ClipboardReadiness::Ready
        }),
    }
}

/// 顺序执行显式数据面计划；每个操作都在已认证 P12 会话上重新校验。
fn run_transfer_plan(
    client: &mut GuestClient,
    transfer: TransferConfig,
    exec: Option<ExecConfig>,
    files: Option<FilesConfig>,
    apps: Option<AppsConfig>,
) -> Result<(), ToolError> {
    let TransferConfig {
        staging_root,
        source_root,
        download_root,
        text_sync: text_config,
        plan,
    } = transfer;
    ensure_private_directory(&staging_root, true)?;
    if let Some(root) = source_root.as_ref() {
        validate_guest_root_directory(root)?;
    }
    if let Some(root) = download_root.as_ref() {
        validate_guest_root_directory(root)?;
        ensure_private_directory(root, false)?;
    }
    let mut service = TransferService::new(ServiceConfig {
        staging_root: staging_root.clone(),
        limits: TransferLimits::default(),
    })?;
    // 文本/图片同步只在显式配置时启用；系统适配器未就绪时明确报 adapter_unavailable。
    let mut clipboard_sync = match &text_config {
        Some(config) => Some(build_clipboard_sync(config)?),
        None => None,
    };
    let direction = text_config
        .as_ref()
        .map(|config| config.direction)
        .unwrap_or(ClipboardDirection::Both);
    let images_enabled = text_config.as_ref().is_some_and(|config| config.images);
    let mut current: Option<GuestTransferSession> = None;
    // 执行面与文本/共享数据面共用同一条已认证 P12 会话，不另开会话。
    let mut exec_host: Option<GuestExecHost> = None;
    // 应用助手中继同样附着在这条会话上，不另开 open_session。
    let mut apps_relay: Option<apps::AppsRelay> = None;
    let app_limit = apps.as_ref().and_then(|config| config.max_polls);
    let mut app_polls = 0u32;
    // 文件面同样并入该会话；根只在来宾本地配置并绑定真实目录身份。
    let file_roots = files.as_ref().map(FilesConfig::roots).transpose()?;
    let mut file_host: Option<GuestFileHost> = None;
    let mut source_mount: Option<MountId> = None;
    let mut download_mount: Option<MountId> = None;

    for op in plan {
        // 每个计划步骤开始前先推进共享控制面；步骤内部的大文件分块也会继续
        // 按有界切片回调这里，避免控制命令等到整文件结束。
        if let Some(session) = current.as_mut() {
            pump_shared_control(
                session,
                &mut exec_host,
                &mut file_host,
                &mut apps_relay,
                app_limit,
                &mut app_polls,
            )?;
        }
        match op {
            TransferOp::OpenData => {
                if current.is_some() {
                    return Err(TransferError::InvalidInput {
                        reason: "data session is already open",
                    }
                    .into());
                }
                let p12 = client.open_session()?;
                let mut session = GuestTransferSession::open(p12, &mut service)?;
                service.set_focus(session.host_machine())?;
                service.set_clipboard_policy(
                    session.transfer_session(),
                    ClipboardPolicy {
                        direction,
                        allow_text: true,
                        allow_images: images_enabled,
                        allow_files: true,
                    },
                )?;
                if source_mount.is_none()
                    && let Some(root) = &source_root
                {
                    source_mount = Some(add_mount(
                        &mut service,
                        root,
                        session.host_machine(),
                        MountAccess::ReadOnly,
                    )?);
                }
                if download_mount.is_none()
                    && let Some(root) = download_root.as_ref()
                {
                    download_mount = Some(add_mount(
                        &mut service,
                        root,
                        session.host_machine(),
                        MountAccess::ReadWrite,
                    )?);
                }
                // 明确上报当前 download_root，宿主不会在多个可写挂载间猜目标。
                session.set_download_mount(download_mount);
                let grant = session.grant()?;
                let text_capability = session
                    .capabilities()
                    .iter()
                    .any(|name| name == taovm_transfer::CAPABILITY_CLIPBOARD_TEXT);
                let image_capability = session
                    .capabilities()
                    .iter()
                    .any(|name| name == taovm_transfer::CAPABILITY_CLIPBOARD_IMAGE);
                let (text_status, image_status) = if let Some(syncs) = clipboard_sync.as_mut() {
                    let Some(config) = text_config.as_ref() else {
                        return Err(TextSyncError::NotReady(TextSyncBlocker::NotBound).into());
                    };
                    // 能力未协商时不把整条数据通道判死：其他文件/图片能力仍
                    // 可用，但文本状态必须明确显示 capability_missing。
                    match syncs.text.bind(&grant) {
                        Ok(()) => {}
                        Err(taovm_transfer_session::TextSyncError::NotReady(
                            TextSyncBlocker::CapabilityMissing,
                        )) => {}
                        Err(error) => return Err(error.into()),
                    }
                    let initial_locked = match config.adapter {
                        TextAdapter::System => true,
                        TextAdapter::Memory => config.locked,
                    };
                    syncs.text.set_locked(&mut service, initial_locked)?;
                    syncs.text.set_focus(&mut service, config.focused)?;
                    let text_status = syncs.text.status(&mut service);
                    let image_status = if let Some(image) = syncs.image.as_mut() {
                        match image.bind(&grant) {
                            Ok(()) => {}
                            Err(taovm_transfer_session::TextSyncError::NotReady(
                                TextSyncBlocker::CapabilityMissing,
                            )) => {}
                            Err(error) => return Err(error.into()),
                        }
                        image.set_locked(&mut service, initial_locked)?;
                        image.set_focus(&mut service, config.focused)?;
                        Some(image.status(&mut service))
                    } else {
                        None
                    };
                    (Some(text_status), image_status)
                } else {
                    (None, None)
                };
                let text_blocker = if text_status.is_some() && !text_capability {
                    Some(TextSyncBlocker::CapabilityMissing)
                } else {
                    text_status.as_ref().and_then(|status| status.blocker)
                };
                let image_blocker = if image_status.is_some() && !image_capability {
                    Some(TextSyncBlocker::CapabilityMissing)
                } else {
                    image_status.as_ref().and_then(|status| status.blocker)
                };
                emit(serde_json::json!({
                    "event": "transfer_ready",
                    "host_generation": session.host_generation(),
                    "capabilities": session.capabilities(),
                    // 适配器事实必须出现在事件里：memory 只能用于验收，真实来宾
                    // 验收若看到 memory 就应立即判为无效证据，而不是看配置猜。
                    "text_adapter": text_config.as_ref().map(|config| match config.adapter {
                        TextAdapter::System => "system",
                        TextAdapter::Memory => "memory",
                    }),
                    "text_capability": text_capability,
                    "text_ready": text_status.as_ref().is_some_and(|status| status.ready),
                    "text_blocker": text_blocker,
                    "image_enabled": images_enabled,
                    "image_adapter": if images_enabled {
                        text_config.as_ref().map(|config| match config.adapter {
                            TextAdapter::System => "system",
                            TextAdapter::Memory => "memory",
                        })
                    } else {
                        None
                    },
                    "image_capability": image_capability,
                    "image_ready": image_status.as_ref().is_some_and(|status| status.ready),
                    "image_blocker": image_blocker,
                }));
                if let Some(exec) = exec.as_ref() {
                    // 命令能力也是可选能力：未协商时不能向该会话发执行帧，否则宿主按
                    // 协议违规关闭整条会话；直接报稳定阻断而不影响文本/共享数据面。
                    if !session
                        .capabilities()
                        .iter()
                        .any(|name| name == "guest_exec")
                    {
                        return Err(ToolError::Input {
                            code: "exec_capability_missing",
                            action: "在宿主上为这台虚拟机启用命令执行并列出允许的程序，然后重新连接",
                        });
                    }
                    let fence = ExecFence::new(session.session_id(), session.host_generation())?;
                    let host = build_exec_host(fence, exec)?;
                    emit(serde_json::json!({
                        "event": "exec_ready",
                        "host_generation": session.host_generation(),
                        "shared_session": true,
                        "allowed_programs": exec.allowed_programs.len(),
                        "allow_shell_interpreters": exec.allow_shell_interpreters,
                    }));
                    exec_host = Some(host);
                }
                apps_relay = attach_apps_relay(session.p12_mut(), apps.as_ref(), false)?;
                if let (Some(files_config), Some(roots)) = (files.as_ref(), file_roots.as_ref()) {
                    if !session
                        .capabilities()
                        .iter()
                        .any(|name| name == "guest_files")
                    {
                        return Err(ToolError::Input {
                            code: "file_capability_missing",
                            action: "在宿主上启用来宾文件能力，并在来宾 Tools 配置 files 授权根后重新连接",
                        });
                    }
                    let fence = FileFence::new(session.session_id(), session.host_generation())?;
                    let host = GuestFileHost::new(fence, roots.clone())?;
                    emit(serde_json::json!({
                        "event": "file_ready",
                        "host_generation": session.host_generation(),
                        "shared_session": true,
                        "roots": files_config.roots.len(),
                    }));
                    file_host = Some(host);
                }
                current = Some(session);
            }
            TransferOp::CloseData => {
                let Some(session) = current.take() else {
                    return Err(TransferError::InvalidInput {
                        reason: "no open data session",
                    }
                    .into());
                };
                session.close(&mut service)?;
                // 执行面随同一条会话结束：停掉归属这条会话的本地进程，不留孤儿。
                if let Some(host) = exec_host.as_mut() {
                    host.shutdown();
                }
                exec_host = None;
                // 中继随同一会话结束，先优雅关闭助手子进程。
                apps_relay = None;
                if let Some(host) = file_host.as_mut() {
                    host.shutdown();
                }
                file_host = None;
                if let Some(syncs) = clipboard_sync.as_mut() {
                    syncs.text.unbind();
                    if let Some(image) = syncs.image.as_mut() {
                        image.unbind();
                    }
                }
                emit(serde_json::json!({ "event": "data_session_closed" }));
            }
            TransferOp::ReceiveHost => {
                let Some(session) = current.as_mut() else {
                    return Err(TransferError::InvalidInput {
                        reason: "no open data session",
                    }
                    .into());
                };
                let mut memory_sink = MemoryClipboard::default();
                let mut handled_total = 0usize;
                loop {
                    pump_shared_control(
                        session,
                        &mut exec_host,
                        &mut file_host,
                        &mut apps_relay,
                        app_limit,
                        &mut app_polls,
                    )?;
                    let handled = receive_host_action_slice(
                        session,
                        &mut service,
                        &mut clipboard_sync,
                        &mut memory_sink,
                        HOST_ACTION_SLICE,
                    )?;
                    if handled == 0 {
                        break;
                    }
                    handled_total = handled_total.saturating_add(handled);
                }
                if let Some(syncs) = clipboard_sync.as_mut() {
                    let status = syncs.text.status(&mut service);
                    let image_status = syncs.image.as_mut().map(|sync| sync.status(&mut service));
                    emit(serde_json::json!({
                        "event": "host_actions_received",
                        "handled": handled_total,
                        "applied_total": status.applied,
                        "suppressed_total": status.suppressed,
                        "text_ready": status.ready,
                        "image_applied_total": image_status.as_ref().map(|status| status.applied),
                        "host_mounts": session.host_mounts().len(),
                    }));
                } else {
                    emit(serde_json::json!({
                        "event": "host_actions_received",
                        "handled": handled_total,
                        "texts": memory_sink.texts().len(),
                        "images": memory_sink.images().len(),
                        "host_mounts": session.host_mounts().len(),
                    }));
                }
            }
            TransferOp::ListShare { mount_index, path } => {
                let Some(session) = current.as_mut() else {
                    return Err(TransferError::InvalidInput {
                        reason: "no open data session",
                    }
                    .into());
                };
                let mount = session.host_mounts().get(mount_index).copied().ok_or(
                    TransferError::AccessDenied {
                        reason: "host share index is not advertised",
                    },
                )?;
                let listing = session.list_share(mount, path.as_deref())?;
                let entries: Vec<serde_json::Value> = listing
                    .entries
                    .iter()
                    .map(|entry| {
                        serde_json::json!({
                            "name": entry.name,
                            "kind": entry.kind,
                            "size": entry.size,
                        })
                    })
                    .collect();
                emit(serde_json::json!({
                    "event": "share_listing",
                    "mount_index": mount_index,
                    "path": listing.path,
                    "entries": entries,
                    "truncated": listing.truncated,
                    "skipped": listing.skipped,
                }));
            }
            TransferOp::FetchShare { mount_index, path } => {
                let Some(session) = current.as_mut() else {
                    return Err(TransferError::InvalidInput {
                        reason: "no open data session",
                    }
                    .into());
                };
                let mount = session.host_mounts().get(mount_index).copied().ok_or(
                    TransferError::AccessDenied {
                        reason: "host share index is not advertised",
                    },
                )?;
                let destination = download_mount.ok_or(TransferError::InvalidInput {
                    reason: "fetch_share requires transfer download_root",
                })?;
                let transfer_id = session.fetch_share(mount, &path, destination.as_uuid())?;
                let mut memory_sink = MemoryClipboard::default();
                let mut handled_total = 0usize;
                loop {
                    pump_shared_control(
                        session,
                        &mut exec_host,
                        &mut file_host,
                        &mut apps_relay,
                        app_limit,
                        &mut app_polls,
                    )?;
                    let handled = receive_host_action_slice(
                        session,
                        &mut service,
                        &mut clipboard_sync,
                        &mut memory_sink,
                        HOST_ACTION_SLICE,
                    )?;
                    handled_total = handled_total.saturating_add(handled);
                    if handled == 0 {
                        if session.completed_file(transfer_id).is_some() {
                            break;
                        }
                        return Err(TransferError::InvalidState {
                            reason: "share fetch did not commit",
                        }
                        .into());
                    }
                }
                let receipt = session.completed_file(transfer_id).cloned().ok_or(
                    TransferError::InvalidState {
                        reason: "share fetch did not commit",
                    },
                )?;
                verify_downloaded_file(&download_root, &path, &receipt)?;
                emit(serde_json::json!({
                    "event": "share_fetch_completed",
                    "mount_index": mount_index,
                    "transfer_id": transfer_id,
                    "handled": handled_total,
                    "bytes": receipt.byte_len,
                    "digest_verified": true,
                }));
            }
            TransferOp::RunTextSync { ticks } => {
                let Some(syncs) = clipboard_sync.as_mut() else {
                    return Err(TextSyncError::NotReady(TextSyncBlocker::NotBound).into());
                };
                // 无界运行由 launchd/终端生命周期约束；`ticks` 只用于验收，
                // 防止测试计划永远不返回。
                let limit = ticks.unwrap_or(u32::MAX);
                let mut reported_locked = false;
                for _ in 0..limit {
                    // 应用中继优先一轮：即使文本被锁屏/忙阻塞，已授权的应用通道仍能
                    // 取走控制/焦点命令而不会被跳过。
                    if let Some(session) = current.as_mut() {
                        pump_shared_control(
                            session,
                            &mut exec_host,
                            &mut file_host,
                            &mut apps_relay,
                            app_limit,
                            &mut app_polls,
                        )?;
                    }
                    // 来宾锁屏状态必须由平台证据决定；Unknown 也按锁屏。
                    let lock = taovm_platform_clipboard::session_lock_state();
                    let locked = lock.blocks_sync();
                    syncs.text.set_locked(&mut service, locked)?;
                    if let Some(image) = syncs.image.as_mut() {
                        image.set_locked(&mut service, locked)?;
                    }
                    if locked {
                        if !reported_locked {
                            emit(serde_json::json!({
                                "event": "text_sync_blocked",
                                "blocker": if lock == taovm_platform_clipboard::SessionLockState::Unknown {
                                    "lock_unknown"
                                } else {
                                    "locked"
                                },
                            }));
                            reported_locked = true;
                        }
                        // 锁屏期间仍要消费并拒绝宿主动作：图片附件/offer 会在
                        // ImageSync 内被拒绝并回收，不能留到解锁后才落盘或补发。
                        let drained = if let Some(session) = current.as_mut() {
                            session.receive_host_actions_synced_limited_with_image(
                                &mut service,
                                &mut syncs.text,
                                syncs.image.as_mut(),
                                HOST_ACTION_SLICE,
                            )?
                        } else {
                            0
                        };
                        if drained > 0 {
                            continue;
                        }
                        thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                    reported_locked = false;

                    let status = syncs.text.status(&mut service);
                    if !status.ready {
                        if status.blocker == Some(TextSyncBlocker::Locked)
                            || status.blocker == Some(TextSyncBlocker::Busy)
                        {
                            // 文本暂时不可用时仍取走拖放/文件动作，避免宿主的
                            // FileOffer 与分块因剪贴板忙或锁定永久滞留。
                            let drained = if let Some(session) = current.as_mut() {
                                session.receive_host_actions_synced_limited_with_image(
                                    &mut service,
                                    &mut syncs.text,
                                    syncs.image.as_mut(),
                                    HOST_ACTION_SLICE,
                                )?
                            } else {
                                0
                            };
                            if drained > 0 {
                                continue;
                            }
                            thread::sleep(Duration::from_millis(200));
                            continue;
                        }
                        emit(serde_json::json!({
                            "event": "text_sync_unavailable",
                            "blocker": status.blocker,
                        }));
                        return Err(TextSyncError::NotReady(
                            status.blocker.unwrap_or(TextSyncBlocker::NotBound),
                        )
                        .into());
                    }
                    let Some(session) = current.as_mut() else {
                        return Err(TransferError::InvalidInput {
                            reason: "no open data session",
                        }
                        .into());
                    };
                    let handled = session.receive_host_actions_synced_limited_with_image(
                        &mut service,
                        &mut syncs.text,
                        syncs.image.as_mut(),
                        HOST_ACTION_SLICE,
                    )?;
                    let text_outcome = session.poll_local_text(&mut service, &mut syncs.text)?;
                    let text_status = syncs.text.status(&mut service);
                    if text_outcome.is_some() {
                        emit(serde_json::json!({
                            "event": "text_sync_local_sent",
                            "applied_total": text_status.applied,
                            "suppressed_total": text_status.suppressed,
                        }));
                    }
                    if let Some(image) = syncs.image.as_mut() {
                        let image_ready = image.status(&mut service).ready;
                        if image_ready {
                            let image_result = session.poll_local_image_interleaved(
                                &mut service,
                                image,
                                TRANSFER_SLICE_CHUNKS,
                                |session| {
                                    pump_shared_control(
                                        session,
                                        &mut exec_host,
                                        &mut file_host,
                                        &mut apps_relay,
                                        app_limit,
                                        &mut app_polls,
                                    )
                                },
                            );
                            match image_result {
                                Ok(Some(_)) => {
                                    let image_status = image.status(&mut service);
                                    emit(serde_json::json!({
                                        "event": "image_sync_local_sent",
                                        "applied_total": image_status.applied,
                                        "suppressed_total": image_status.suppressed,
                                    }));
                                }
                                Ok(None) => {}
                                Err(ToolError::Integration(error)) if error.is_transient() => {
                                    // 对端锁屏/失焦/忙等瞬态拒绝：ImageSync 已保留
                                    // 基线或退避限流，跳过本 tick，不终止长计划。
                                }
                                Err(ToolError::Integration(error)) => {
                                    emit(serde_json::json!({
                                        "event": "image_sync_blocked",
                                        "blocker": error.code(),
                                    }));
                                }
                                Err(error) => return Err(error),
                            }
                        }
                    }
                    pump_shared_control(
                        session,
                        &mut exec_host,
                        &mut file_host,
                        &mut apps_relay,
                        app_limit,
                        &mut app_polls,
                    )?;
                    if handled > 0 {
                        // 有持续宿主动作时不睡满文本间隔；下一轮仍先经过心跳/
                        // 应用/命令/文件轮询，再处理下一片上界动作。
                        continue;
                    }
                    thread::sleep(Duration::from_millis(200));
                }
            }
            TransferOp::SendText { text } => {
                let Some(session) = current.as_mut() else {
                    return Err(TransferError::InvalidInput {
                        reason: "no open data session",
                    }
                    .into());
                };
                let byte_len = text.len();
                let outcome = if let Some(syncs) = clipboard_sync.as_mut() {
                    session.send_text_synced(&mut service, &mut syncs.text, text, true)?
                } else {
                    session.send_text(&mut service, text)?
                };
                let rejected = match &outcome {
                    SendOutcome::Rejected { reason, .. } => Some(reason.code()),
                    _ => None,
                };
                emit(serde_json::json!({
                    "event": "transfer_text_sent",
                    "bytes": byte_len,
                    "confirmed": matches!(outcome, SendOutcome::Confirmed { .. }),
                    "rejected": rejected,
                }));
            }
            TransferOp::SendImage { path, name } => {
                let Some(session) = current.as_mut() else {
                    return Err(TransferError::InvalidInput {
                        reason: "no open data session",
                    }
                    .into());
                };
                let max_image_bytes = TransferLimits::default().max_clipboard_image_bytes;
                let bytes = read_bounded_file(&path, max_image_bytes)?;
                let byte_len = bytes.len();
                validate_png(&bytes, max_image_bytes).map_err(|error| match error {
                    taovm_transfer::PngError::TooLarge => TransferError::LimitExceeded {
                        limit: "clipboard_image_bytes",
                    },
                    taovm_transfer::PngError::Dimensions | taovm_transfer::PngError::Invalid => {
                        TransferError::InvalidInput {
                            reason: "clipboard image is not a valid bounded PNG",
                        }
                    }
                })?;
                let mut pump = |session: &mut GuestTransferSession| {
                    pump_shared_control(
                        session,
                        &mut exec_host,
                        &mut file_host,
                        &mut apps_relay,
                        app_limit,
                        &mut app_polls,
                    )
                };
                let outcome = if let Some(sync) = clipboard_sync
                    .as_mut()
                    .and_then(|syncs| syncs.image.as_mut())
                {
                    send_image_synced_interleaved(
                        session,
                        &mut service,
                        sync,
                        &name,
                        bytes,
                        true,
                        &mut pump,
                    )?
                } else {
                    let offer = session.begin_image(&mut service, &name, bytes)?;
                    let transfer_id = offer.transfer_id;
                    pump(session)?;
                    session.offer_file(offer)?;
                    send_chunks_interleaved(session, &mut service, transfer_id, None, &mut pump)?;
                    let _ = session.finish_file(&mut service, transfer_id)?;
                    session.complete_image(&mut service, transfer_id)?
                };
                let rejected = match &outcome {
                    SendOutcome::Rejected { reason, .. } => Some(reason.code()),
                    _ => None,
                };
                emit(serde_json::json!({
                    "event": "transfer_image_sent",
                    "bytes": byte_len,
                    "confirmed": matches!(outcome, taovm_transfer::SendOutcome::Confirmed { .. }),
                    "rejected": rejected,
                }));
            }
            TransferOp::SendFile {
                path,
                name,
                max_chunks,
            } => {
                let Some(session) = current.as_mut() else {
                    return Err(TransferError::InvalidInput {
                        reason: "no open data session",
                    }
                    .into());
                };
                let Some(mount) = source_mount else {
                    return Err(TransferError::InvalidInput {
                        reason: "source mount is not available",
                    }
                    .into());
                };
                let host_mount =
                    session
                        .host_mounts()
                        .first()
                        .copied()
                        .ok_or(TransferError::InvalidInput {
                            reason: "host mount must be received before sending files",
                        })?;
                let host_mount = MountId::try_from(host_mount)?;
                let source_path = RelativePath::parse(&path)?;
                let destination_path = RelativePath::parse(&name)?;
                let file_name = FileName::parse(&name)?;
                let destination = Destination::Mount {
                    mount_id: host_mount,
                    path: destination_path,
                };
                let mut pump = |session: &mut GuestTransferSession| {
                    pump_shared_control(
                        session,
                        &mut exec_host,
                        &mut file_host,
                        &mut apps_relay,
                        app_limit,
                        &mut app_polls,
                    )
                };
                let offer =
                    session.begin_file(&mut service, mount, source_path, destination, file_name)?;
                let transfer_id = offer.transfer_id;
                pump(session)?;
                session.offer_file(offer)?;
                if let Some(limit) = max_chunks {
                    let sent = send_chunks_interleaved(
                        session,
                        &mut service,
                        transfer_id,
                        Some(limit),
                        &mut pump,
                    )?;
                    emit(serde_json::json!({
                        "event": "transfer_file_partial",
                        "chunks": sent,
                    }));
                } else {
                    send_chunks_interleaved(session, &mut service, transfer_id, None, &mut pump)?;
                    let receipt = session.finish_file(&mut service, transfer_id)?;
                    emit(serde_json::json!({
                        "event": "transfer_file_sent",
                        "bytes": receipt.byte_len,
                    }));
                }
            }
            TransferOp::ResumeFile => {
                let Some(session) = current.as_mut() else {
                    return Err(TransferError::InvalidInput {
                        reason: "no open data session",
                    }
                    .into());
                };
                let summaries = session.recoverable(&service)?;
                let Some(summary) = summaries
                    .iter()
                    .find(|summary| summary.direction == RecoveryDirection::Send)
                else {
                    return Err(TransferError::TransferNotFound {
                        transfer: Uuid::nil(),
                    }
                    .into());
                };
                let transfer_id = summary.transfer_id;
                let byte_len = summary.byte_len;
                session.prepare_resume_file(&mut service, transfer_id)?;
                let mut pump = |session: &mut GuestTransferSession| {
                    pump_shared_control(
                        session,
                        &mut exec_host,
                        &mut file_host,
                        &mut apps_relay,
                        app_limit,
                        &mut app_polls,
                    )
                };
                send_chunks_interleaved(session, &mut service, transfer_id, None, &mut pump)?;
                let receipt = session.finish_file(&mut service, transfer_id)?;
                emit(serde_json::json!({
                    "event": "recovery_resumed",
                    "direction": "send",
                    "bytes": receipt.byte_len,
                    "expected_bytes": byte_len,
                }));
            }
            TransferOp::ResumeFetch { path } => {
                let Some(session) = current.as_mut() else {
                    return Err(TransferError::InvalidInput {
                        reason: "no open data session",
                    }
                    .into());
                };
                let summaries = session.recoverable(&service)?;
                let Some(summary) = summaries
                    .iter()
                    .find(|summary| summary.direction == RecoveryDirection::Receive)
                else {
                    return Err(TransferError::TransferNotFound {
                        transfer: Uuid::nil(),
                    }
                    .into());
                };
                let transfer_id = summary.transfer_id;
                let byte_len = summary.byte_len;
                session.prepare_resume_fetch(&mut service, transfer_id)?;
                let mut memory_sink = MemoryClipboard::default();
                loop {
                    pump_shared_control(
                        session,
                        &mut exec_host,
                        &mut file_host,
                        &mut apps_relay,
                        app_limit,
                        &mut app_polls,
                    )?;
                    let handled = receive_host_action_slice(
                        session,
                        &mut service,
                        &mut clipboard_sync,
                        &mut memory_sink,
                        HOST_ACTION_SLICE,
                    )?;
                    if handled == 0 {
                        if session.completed_file(transfer_id).is_some() {
                            break;
                        }
                        return Err(
                            IntegrationError::Remote("resume_not_committed".to_owned()).into()
                        );
                    }
                }
                let receipt = session
                    .completed_file(transfer_id)
                    .cloned()
                    .ok_or_else(|| IntegrationError::Remote("resume_not_committed".to_owned()))?;
                verify_downloaded_file(&download_root, &path, &receipt)?;
                emit(serde_json::json!({
                    "event": "recovery_resumed",
                    "direction": "receive",
                    "bytes": receipt.byte_len,
                    "expected_bytes": byte_len,
                    "digest_verified": true,
                }));
            }
            TransferOp::CancelRecovered => {
                let Some(session) = current.as_mut() else {
                    return Err(TransferError::InvalidInput {
                        reason: "no open data session",
                    }
                    .into());
                };
                let summaries = session.recoverable(&service)?;
                let Some(summary) = summaries.first() else {
                    return Err(TransferError::TransferNotFound {
                        transfer: Uuid::nil(),
                    }
                    .into());
                };
                let transfer_id = summary.transfer_id;
                session.cancel_file(&mut service, transfer_id)?;
                emit(serde_json::json!({
                    "event": "recovery_cancelled",
                    "transfer_id": transfer_id.to_string(),
                }));
            }
        }
    }
    if let Some(session) = current {
        session.close(&mut service)?;
        if let Some(syncs) = clipboard_sync.as_mut() {
            syncs.text.unbind();
            if let Some(image) = syncs.image.as_mut() {
                image.unbind();
            }
        }
    }
    // 计划结束：停掉仍属于这条会话的本地命令进程并清理文件面（Drop 也会做，这里显式收尾）。
    if let Some(host) = exec_host.as_mut() {
        host.shutdown();
    }
    if let Some(host) = file_host.as_mut() {
        host.shutdown();
    }
    Ok(())
}

/// 核对取回落点：文件名来自协议相对路径，根来自用户显式配置的 download_root。
///
/// 不能只看 Poll 是否结束：丢失的取回会让 Poll 正常返回却没有目标文件。
/// 这里用回执里的字节数与 SHA-256 复核实际落点，任何不一致都返回稳定原因。
fn verify_downloaded_file(
    download_root: &Option<PathBuf>,
    path: &str,
    receipt: &CommitReceipt,
) -> Result<(), ToolError> {
    let root = download_root.as_ref().ok_or(TransferError::InvalidInput {
        reason: "fetch requires transfer download_root",
    })?;
    let name = path.rsplit('/').next().ok_or(TransferError::PathRejected {
        reason: "share path has no file name",
    })?;
    let (length, digest) = taovm_transfer::digest_file(&root.join(name))?;
    if length != receipt.byte_len || !digest.equals(&receipt.digest) {
        return Err(TransferError::DigestMismatch.into());
    }
    Ok(())
}

/// 统一的传输目录安全拒绝错误；只给稳定码与修复动作，不暴露宿主路径。
#[cfg(unix)]
fn insecure_transfer_directory() -> ToolError {
    ToolError::Input {
        code: "transfer_directory_insecure",
        action: "使用当前用户拥有、非链接且权限 0700 的私有目录；并确认从根到该目录的关键祖先属于当前用户或 root，且不被其他用户改写",
    }
}

/// 校验/创建仅当前用户可访问的传输目录（staging/download）。
///
/// 为什么不能只用默认 `mkdir -p`：多用户来宾中 `/var/tmp` 下的共享暂存/下载目录
/// 可能被其他用户读取、预先创建占用，或在可写父目录下被替换。Linux 上除最终目录
/// 必须非链接、权限恰为 0700 外，还要求其 uid 等于当前有效 uid，并沿祖先链检查：
/// 每个组件都是非链接目录，所有者只能是当前用户或 root，除 root 所有的粘滞目录
/// （如 /tmp、/var/tmp）外不得对组/其他用户可写；直接父目录必须属于当前用户
/// （或为 root 粘滞共享目录）。新建 staging 时以 0700 创建。任何一项不满足都明确
/// 拒绝，不继续写入。
/// 校验来宾本地显式配置的根目录必须是真实目录，而不是链接或重解析点。
///
/// 为什么不能在调用 `add_mount` 前先 `canonicalize`：那会先跟随符号链接/Windows
/// junction 再交给挂载层，令挂载根的链接拒绝失效；这里用 `symlink_metadata`
/// 直接检查配置路径本身，并让 `add_mount` 继续看到原始路径做二次拒绝。
pub(crate) fn validate_guest_root_directory(path: &std::path::Path) -> Result<(), ToolError> {
    if !path.is_absolute() {
        return Err(TransferError::InvalidInput {
            reason: "guest root must be an absolute path",
        }
        .into());
    }
    let metadata = std::fs::symlink_metadata(path)?;
    if is_link_or_reparse(&metadata) {
        return Err(TransferError::InvalidInput {
            reason: "guest root must not be a link or reparse point",
        }
        .into());
    }
    if !metadata.is_dir() {
        return Err(TransferError::InvalidInput {
            reason: "guest root must be an existing directory",
        }
        .into());
    }
    // 末级真实目录仍可能挂在符号链接/junction 祖先下（如 `/link_parent/download`
    // 或 `C:\junction_parent\download`）；必须在挂载前逐段拒绝整条路径链。
    if validate_real_directory_chain(path).is_err() {
        return Err(TransferError::InvalidInput {
            reason: "guest root path must not contain a link or reparse point",
        }
        .into());
    }
    Ok(())
}

pub(crate) fn ensure_private_directory(
    path: &std::path::Path,
    create: bool,
) -> Result<(), ToolError> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        if create {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)?;
        } else if !path.is_dir() {
            return Err(TransferError::InvalidInput {
                reason: "transfer download_root must be an existing directory",
            }
            .into());
        }
        let euid = current_effective_uid().ok_or_else(insecure_transfer_directory)?;
        let components = absolute_path_components(path).ok_or_else(insecure_transfer_directory)?;
        let mut facts = Vec::with_capacity(components.len());
        for component in components {
            let metadata = std::fs::symlink_metadata(&component)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(insecure_transfer_directory());
            }
            facts.push((metadata.uid(), metadata.permissions().mode() & 0o7777));
        }
        if !validate_linux_directory_chain(&facts, euid) {
            return Err(insecure_transfer_directory());
        }
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::os::unix::fs::PermissionsExt;
        if create {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)?;
        } else if !path.is_dir() {
            return Err(TransferError::InvalidInput {
                reason: "transfer download_root must be an existing directory",
            }
            .into());
        }
        let metadata = std::fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || !is_private_directory_mode(metadata.permissions().mode())
        {
            return Err(insecure_transfer_directory());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        if create {
            fs::create_dir_all(path)?;
        }
        // Windows 上 `is_dir` 会跟随目录联接/符号链接；私有目录检查必须用
        // `symlink_metadata` 再加 `is_link_or_reparse`，不能把链接当真实目录。
        let metadata = std::fs::symlink_metadata(path)?;
        if is_link_or_reparse(&metadata) || !metadata.is_dir() {
            return Err(TransferError::InvalidInput {
                reason: "transfer directory must be a real directory",
            }
            .into());
        }
        Ok(())
    }
}

/// 把绝对路径拆成从根到自身的逐级组件；拒绝相对路径、`..`/`.` 等歧义形式。
#[cfg(target_os = "linux")]
fn absolute_path_components(path: &std::path::Path) -> Option<Vec<PathBuf>> {
    use std::path::Component;
    if !path.is_absolute() {
        return None;
    }
    let mut current = PathBuf::new();
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => current.push(component.as_os_str()),
            Component::Normal(_) => current.push(component.as_os_str()),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => return None,
        }
        if components.last() != Some(&current) {
            components.push(current.clone());
        }
    }
    Some(components)
}

/// 读取当前进程的有效 uid；只解析 `/proc/self/status` 的 Uid 行，不访问账户数据库。
#[cfg(target_os = "linux")]
fn current_effective_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_effective_uid(&status)
}

/// 从 `/proc/self/status` 文本解析有效 uid（第二个 Uid 字段）。
#[cfg(any(target_os = "linux", test))]
fn parse_effective_uid(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut fields = rest.split_whitespace();
            let real = fields.next()?;
            real.parse::<u32>().ok()?;
            return fields.next()?.parse().ok();
        }
    }
    None
}

/// 校验 Linux 目录链（从根到最终目录的 `(uid, mode)`）：最终目录必须属于当前用户
/// 且恰为 0700；祖先只能是当前用户或 root 所有，除 root 粘滞目录外不得组/其他可写，
/// 直接父目录必须是当前用户所有或 root 粘滞共享目录。
#[cfg(any(target_os = "linux", test))]
fn validate_linux_directory_chain(facts: &[(u32, u32)], euid: u32) -> bool {
    let Some(&(final_uid, final_mode)) = facts.last() else {
        return false;
    };
    if facts.len() < 2 || final_uid != euid || final_mode & 0o777 != 0o700 {
        return false;
    }
    let parent_index = facts.len() - 2;
    for (index, &(uid, mode)) in facts[..facts.len() - 1].iter().enumerate() {
        if uid != euid && uid != 0 {
            return false;
        }
        let root_sticky = uid == 0 && mode & 0o1000 != 0;
        if mode & 0o022 != 0 && !root_sticky {
            return false;
        }
        if index == parent_index && uid != euid && !root_sticky {
            return false;
        }
    }
    true
}

/// 判断目录权限位是否恰为当前用户私有（0700，允许额外粘滞位但不允许组/其他权限）。
#[cfg(any(all(unix, not(target_os = "linux")), test))]
fn is_private_directory_mode(mode: u32) -> bool {
    mode & 0o777 == 0o700
}

/// 把来宾本地目录显式批准给已认证宿主。
///
/// 源目录固定只读；下载目录是来宾自己的落点，显式使用读写。两条路径都走
/// 一次性批准流程，不是在配置里写一个路径就自动授权。
pub(crate) fn add_mount(
    service: &mut TransferService,
    root: &std::path::Path,
    host_machine: Uuid,
    access: MountAccess,
) -> Result<MountId, ToolError> {
    let request = MountRequest::new(root.to_path_buf(), host_machine).with_access(access);
    let request_id = service.request_mount(request)?;
    let approval = service.confirm_mount(request_id, UserConfirmation::approve(request_id))?;
    Ok(service.add_mount(approval)?)
}

/// 解析并约束对端地址。
///
/// 这是“不默认信任网络”的第一道门：三种传输模式都只接受回环；
/// `stambha_nat` 额外只开放 `10.0.2.2` 的任意非 0 端口；`ubuntu_guestfwd`
/// 额外只开放固定端点 `10.0.2.100:47823`（与任务 A 启动模板同步，端口不匹配
/// 也拒绝）。任何其他地址（包括 10.0.2.3、局域网、公网、`0.0.0.0`、组播、
/// IPv6 未指定）都拒绝，不做 DNS 解析、不扫描、不回退。
/// 只有显式 `peer_transport=ubuntu_guestfwd` 才启用配对前握手恢复。
///
/// 为什么按显式传输配置而不是端点地址判断：回环/Stambha NAT 直连必须保持
/// 原单次握手与超时分类；用户填写的端点本身不能作为放宽重试语义的依据。
fn transport_enables_pre_handshake_recovery(transport: PeerTransport) -> bool {
    transport == PeerTransport::UbuntuGuestfwd
}

pub(crate) fn parse_peer(value: &str, transport: PeerTransport) -> ProtocolResult<SocketAddr> {
    let peer: SocketAddr = value.parse().map_err(|_| ProtocolError::InvalidInput {
        reason: "peer must be an ip:port address",
    })?;
    if peer.port() == 0 {
        return Err(ProtocolError::InvalidInput {
            reason: "peer port must not be zero",
        });
    }
    if peer.ip().is_loopback() {
        return Ok(peer);
    }
    match transport {
        PeerTransport::StambhaNat => {
            if let std::net::IpAddr::V4(address) = peer.ip()
                && address.octets() == STAMBHA_HOST_ALIAS
            {
                return Ok(peer);
            }
            Err(ProtocolError::InvalidInput {
                reason: "stambha_nat only permits the fixed alias 10.0.2.2",
            })
        }
        PeerTransport::UbuntuGuestfwd => {
            if let std::net::IpAddr::V4(address) = peer.ip()
                && address.octets() == UBUNTU_GUESTFWD_HOST_ALIAS
                && peer.port() == UBUNTU_GUESTFWD_PORT
            {
                return Ok(peer);
            }
            Err(ProtocolError::InvalidInput {
                reason: "ubuntu_guestfwd only permits the fixed endpoint 10.0.2.100:47823",
            })
        }
        PeerTransport::Loopback => Err(ProtocolError::InvalidInput {
            reason: "peer must be a loopback address",
        }),
    }
}

/// 把平台存储打开错误映射成稳定的工具错误。
///
/// 平台明确没有安全存储时返回独立的 `secure_store_unavailable`，让用户在配对前
/// 就得到可执行原因；其他读写/格式错误仍走协议存储错误。两条路径都不会回退到
/// 明文文件或临时文件。
fn store_open_error(error: guest_protocol::secure_store::StoreError) -> ToolError {
    if taovm_secure_store::is_platform_unsupported(&error) {
        ToolError::StoreUnavailable
    } else {
        ToolError::Protocol(ProtocolError::Store {
            reason: error.code(),
        })
    }
}

/// 构造存储；`memory` 是显式测试替身，产品配置走平台安全存储。
pub(crate) fn build_store(config: &StoreConfig) -> Result<Box<dyn SecureStore>, ToolError> {
    match config {
        StoreConfig::Memory => Ok(Box::new(MemorySecureStore::new())),
        StoreConfig::Platform { path } => {
            // 产品路径：平台安全存储。缺省目录按用户持久数据目录计算；
            // 拿不到目录就明确失败，不回退到临时目录或明文文件。
            let root = match path {
                Some(path) => path.clone(),
                None => default_platform_store_root().map_err(ToolError::Protocol)?,
            };
            let store =
                taovm_secure_store::PlatformSecretStore::open(root).map_err(store_open_error)?;
            Ok(Box::new(store))
        }
        #[cfg(feature = "test-store")]
        StoreConfig::ProtectedFile { path, key_hex } => {
            let key = SecureStoreKey::from_hex(key_hex).map_err(ToolError::Protocol)?;
            let store = ProtectedFileStore::open_for_test(path, key).map_err(|error| {
                ToolError::Protocol(ProtocolError::Store {
                    reason: error.code(),
                })
            })?;
            Ok(Box::new(store))
        }
    }
}

/// 删除来宾侧持久身份与配对记录（显式重置）。
///
/// 只影响本机本地状态；下一次连接仍需宿主的一次性码，因此这不是认证降级。
fn reset_guest_state(store: &mut dyn SecureStore) -> ProtocolResult<()> {
    store
        .remove(guest_protocol::identity::identity_slot(IdentityRole::Guest))
        .map_err(|error| ProtocolError::Store {
            reason: error.code(),
        })?;
    store
        .remove(guest_protocol::guest::GUEST_PAIRING_SLOT)
        .map_err(|error| ProtocolError::Store {
            reason: error.code(),
        })
}

/// 平台存储的缺省根目录。
///
/// 只用当前用户的持久数据目录；拿不到环境变量时失败，而不是静默改用临时
/// 目录（那会让“持久身份”每次重启都丢失）。Linux 上该路径只用于 keyring
/// 命名空间哈希，不会在目录内写出身份或明文文件。
fn default_platform_store_root() -> ProtocolResult<PathBuf> {
    // 空环境变量按“未设置”处理：Linux 按 XDG 语义回退 HOME/.local/share，Windows/
    // macOS 则留给 platform_store_root_from 明确失败；绝不把空串拼成相对路径。
    #[cfg(windows)]
    let base: Option<PathBuf> = std::env::var_os("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    #[cfg(target_os = "macos")]
    let base: Option<PathBuf> = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(|home| PathBuf::from(home).join("Library/Application Support"));
    #[cfg(all(unix, not(target_os = "macos")))]
    let base: Option<PathBuf> = std::env::var_os("XDG_DATA_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|value| !value.is_empty())
                .map(|home| PathBuf::from(home).join(".local/share"))
        });
    #[cfg(not(any(windows, unix)))]
    let base: Option<PathBuf> = None;

    platform_store_root_from(base)
}

/// 把平台基础目录规范化为 Tools 存储根；缺失或空值明确失败，不回退临时目录。
///
/// Linux 的 `XDG_DATA_HOME` 为空时先按 XDG 语义回退 `HOME/.local/share`；只有
/// 最终基础目录仍缺失或为空串时才失败。这样空环境变量不会被拼成相对路径
/// `TaoVM/Tools`，也不会悄悄改变 Linux keyring 命名空间导致已配对身份丢失。
fn platform_store_root_from(base: Option<PathBuf>) -> ProtocolResult<PathBuf> {
    let base = base
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or(ProtocolError::Store {
            reason: "guest_data_directory_unavailable",
        })?;
    Ok(base.join("TaoVM").join("Tools"))
}

fn run_session(
    mut session: GuestSession,
    heartbeat_count: u32,
    idle_ms: u64,
) -> ProtocolResult<()> {
    let heartbeat = session.heartbeat();
    emit(serde_json::json!({
        "event": "session_opened",
        "host_machine_uuid": session.peer().machine_uuid.to_string(),
        "host_fingerprint": session.peer().fingerprint.as_str(),
        "protocol": session.protocol().to_string(),
        "capabilities": session.capabilities(),
    }));

    if heartbeat_count > 0 {
        for seq in 1..=u64::from(heartbeat_count) {
            session.ping(seq)?;
            session.wait_pong(seq)?;
            emit(serde_json::json!({
                "event": "heartbeat_ack",
                "seq": seq,
            }));
            if seq < u64::from(heartbeat_count) {
                thread::sleep(heartbeat.interval);
            }
        }
        session.close()?;
        emit(serde_json::json!({
            "event": "session_closed",
            "reason": "client_closed",
        }));
        return Ok(());
    }

    if idle_ms > 0 {
        thread::sleep(Duration::from_millis(idle_ms.min(60_000)));
        return session.wait_pong(1);
    }

    session.close()?;
    emit(serde_json::json!({
        "event": "session_closed",
        "reason": "client_closed",
    }));
    Ok(())
}

pub(crate) fn emit(value: serde_json::Value) {
    match serde_json::to_string(&value) {
        Ok(line) => println!("{line}"),
        Err(_) => println!("{{\"event\":\"error\",\"code\":\"event_encoding_failed\"}}"),
    }
}

pub(crate) fn emit_error(code: &str, message: &str, action: &str) {
    emit(serde_json::json!({
        "event": "error",
        "code": code,
        "message": message,
        "action": action,
    }));
}

pub(crate) fn exit_code(error: &ProtocolError) -> u8 {
    match error.code() {
        "invalid_input" | "secure_store_failure" => 2,
        "pairing_not_armed"
        | "pairing_expired"
        | "pairing_already_used"
        | "pairing_token_mismatch"
        | "pairing_attempts_exhausted"
        | "pairing_confirmation_failed"
        | "version_unsupported"
        | "capability_required_unsupported" => 4,
        "identity_unknown"
        | "identity_revoked"
        | "machine_identity_mismatch"
        | "guest_identity_reset_required"
        | "host_identity_reset_required"
        | "stale_generation"
        | "run_binding_mismatch"
        | "run_credential_missing"
        | "host_identity_mismatch"
        | "peer_rejected_channel"
        | "not_paired" => 3,
        _ => 5,
    }
}
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    // 来宾侧单元测试只能使用脚本化固定夹具，绝不派生真实进程。
    use taovm_guest_exec::scripted::{ScriptedRunner, ScriptedScript};
    use taovm_guest_exec::{
        ExecAck, ExecAction, ExecActionKind, ExecMode, ExecPlan, ExecRequest, StartSpec,
        error::codes,
    };
    use taovm_transfer::{AttachmentKind, Digest, EndpointIdentity, Generation};

    /// 来宾本地配置的 source_root/download_root 必须是真实目录，且整条祖先链
    /// 不能含符号链接或 Windows 重解析点/目录联接；夹具可用时必须拒绝。
    #[test]
    fn configured_guest_roots_reject_links_and_non_directories() {
        let base = tempfile::Builder::new()
            .prefix("taovm-root-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap();
        let real = base.path().join("download");
        std::fs::create_dir(&real).unwrap();
        assert!(validate_guest_root_directory(&real).is_ok());
        let file = base.path().join("file.txt");
        std::fs::write(&file, b"x").unwrap();
        assert!(validate_guest_root_directory(&file).is_err());
        assert!(validate_guest_root_directory(std::path::Path::new("relative")).is_err());
        let link = base.path().join("link-download");
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_dir(&real, &link).is_ok();
        #[cfg(not(windows))]
        let created = std::os::unix::fs::symlink(&real, &link).is_ok();
        if created {
            assert!(validate_guest_root_directory(&link).is_err());
            assert!(ensure_private_directory(&link, false).is_err());
            // 祖先段是链接、末级是真实目录时同样拒绝（/link_parent/download）。
            let linked_parent_child = link.join("nested");
            std::fs::create_dir(&linked_parent_child).unwrap();
            assert!(validate_guest_root_directory(&linked_parent_child).is_err());
            // 尾部 `/` 与 `/.` 不能绕过祖先链接检查。
            assert!(
                validate_guest_root_directory(&std::path::PathBuf::from(format!(
                    "{}/",
                    linked_parent_child.display()
                )))
                .is_err()
            );
            assert!(
                validate_guest_root_directory(&std::path::PathBuf::from(format!(
                    "{}/.",
                    linked_parent_child.display()
                )))
                .is_err()
            );
            let staging = base.path().join("staging");
            std::fs::create_dir(&staging).unwrap();
            let mut service = TransferService::new(ServiceConfig {
                staging_root: staging,
                limits: TransferLimits::default(),
            })
            .unwrap();
            assert!(
                add_mount(&mut service, &link, Uuid::new_v4(), MountAccess::ReadOnly).is_err(),
                "add_mount must still see the original link path and reject it"
            );
        }
    }

    /// 实际 `--agent` 与交互式计划必须共用同一个策略绑定宿主边界：路径由
    /// [`build_exec_host`] 统一构造，不允许程序在 [`GuestExecHost`] 内就被策略
    /// 拒绝、根本到不了 `SystemRunner`；允许的程序在测试构建里再由
    /// `SystemRunner` 的禁止派生护栏拒绝，因此本测试不运行任何真实命令。
    #[test]
    fn exec_host_binds_policy_before_system_runner_for_all_entrypoints() {
        let config = ExecConfig {
            allowed_programs: vec!["uname".to_owned()],
            allow_shell_interpreters: false,
            max_polls: None,
            idle_ms: 100,
        };
        let fence = ExecFence::new(Uuid::new_v4(), 1).unwrap();
        let mut host = build_exec_host(fence, &config).unwrap();
        let terminal = Uuid::new_v4();
        let action = |program: &str, seq: u64| ExecAction {
            seq,
            terminal,
            kind: ExecActionKind::Start {
                spec: StartSpec {
                    terminal,
                    plan: ExecPlan {
                        program: program.to_owned(),
                        args: Vec::new(),
                        cwd: None,
                        env: Vec::new(),
                        timeout_ms: 1_000,
                        max_output_bytes: 1_024,
                        mode: ExecMode::OneShot,
                        label: None,
                    },
                },
            },
        };
        host.apply(&action("sudo", 1), 1_000);
        match host.poll().ack.unwrap() {
            ExecAck::Rejected { code, .. } => assert_eq!(code, codes::ELEVATION_DENIED),
            other => panic!("policy must reject elevation before SystemRunner: {other:?}"),
        }
        assert_eq!(host.local_terminals(), 0);
        host.apply(&action("uname", 2), 1_001);
        match host.poll().ack.unwrap() {
            ExecAck::Rejected { code, .. } => assert_eq!(code, codes::RUNNER_FAILED),
            other => panic!("test-build SystemRunner guard must reject spawn: {other:?}"),
        }
        assert_eq!(host.local_terminals(), 0);
    }

    /// 无秘密的最小配置；新增字段一律走默认值。
    fn config_json() -> serde_json::Value {
        serde_json::json!({
            "peer": "127.0.0.1:9",
            "machine_uuid": Uuid::new_v4().to_string(),
            "heartbeat_interval_ms": 100,
            "heartbeat_timeout_ms": 500,
            "heartbeat_count": 1,
            "idle_ms": 0,
            "store": { "kind": "memory" }
        })
    }

    fn config() -> CommandConfig {
        serde_json::from_value(config_json()).unwrap()
    }

    /// 配置里出现运行秘密或一次性配对码必须直接拒绝。
    ///
    /// 这两种秘密只能来自受保护终端输入与配对通道；一旦允许写进配置，
    /// 调用方就会把它塞进文件、管道或命令行，受保护输入随之失效。
    #[test]
    fn config_rejects_run_secret_and_pairing_code() {
        for field in ["run_secret", "token", "pairing_code"] {
            let mut value = config_json();
            value[field] = serde_json::Value::String("11".repeat(32));
            assert!(
                serde_json::from_value::<CommandConfig>(value).is_err(),
                "{field} must not be part of the config"
            );
        }
    }

    /// Debug 不得出现任何秘密字段名，也不得把配对码带进日志。
    #[test]
    fn config_debug_has_no_secret_fields() {
        let rendered = format!("{:?}", config());
        assert!(rendered.contains("peer"));
        assert!(!rendered.contains("run_secret"));
        assert!(!rendered.contains("token"));
    }

    /// 回归：配对前握手恢复只能由显式 ubuntu_guestfwd 打开；默认回环与
    /// stambha_nat 直连保持原有单次握手和错误分类。
    #[test]
    fn pre_handshake_recovery_requires_explicit_ubuntu_guestfwd_transport() {
        assert!(!transport_enables_pre_handshake_recovery(
            PeerTransport::Loopback
        ));
        assert!(!transport_enables_pre_handshake_recovery(
            PeerTransport::StambhaNat
        ));
        assert!(transport_enables_pre_handshake_recovery(
            PeerTransport::UbuntuGuestfwd
        ));
    }

    /// 默认传输方式必须是回环：只有显式选择 stambha_nat 才允许固定别名。
    #[test]
    fn peer_transport_defaults_to_loopback() {
        assert_eq!(config().peer_transport, PeerTransport::Loopback);
        let mut value = config_json();
        value["peer_transport"] = serde_json::Value::String("stambha_nat".to_owned());
        let parsed: CommandConfig = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.peer_transport, PeerTransport::StambhaNat);
        let mut value = config_json();
        value["peer_transport"] = serde_json::Value::String("ubuntu_guestfwd".to_owned());
        let parsed: CommandConfig = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.peer_transport, PeerTransport::UbuntuGuestfwd);
    }

    /// Ubuntu guestfwd 只允许固定别名与固定端口；不能借它访问普通 NAT 或其它宿主服务。
    #[test]
    fn ubuntu_guestfwd_only_permits_the_fixed_alias_and_port() {
        let allowed = parse_peer("10.0.2.100:47823", PeerTransport::UbuntuGuestfwd).unwrap();
        assert_eq!(allowed.to_string(), "10.0.2.100:47823");
        assert!(parse_peer("127.0.0.1:54321", PeerTransport::UbuntuGuestfwd).is_ok());
        assert!(parse_peer("[::1]:54321", PeerTransport::UbuntuGuestfwd).is_ok());
        for denied in [
            "10.0.2.100:47824",
            "10.0.2.101:47823",
            "10.0.2.2:47823",
            "10.0.2.2:54321",
            "192.168.1.10:47823",
            "0.0.0.0:47823",
        ] {
            assert!(
                parse_peer(denied, PeerTransport::UbuntuGuestfwd).is_err(),
                "{denied} must be rejected"
            );
        }
    }

    /// Stambha NAT 只开放 `10.0.2.2`；其他地址一律拒绝，不做探测或回退。
    #[test]
    fn stambha_nat_only_permits_the_fixed_alias() {
        let allowed = parse_peer("10.0.2.2:54321", PeerTransport::StambhaNat).unwrap();
        assert_eq!(allowed.to_string(), "10.0.2.2:54321");
        assert!(parse_peer("127.0.0.1:54321", PeerTransport::StambhaNat).is_ok());
        assert!(parse_peer("[::1]:54321", PeerTransport::StambhaNat).is_ok());
        for denied in [
            "10.0.2.3:54321",
            "10.0.2.2:0",
            "192.168.1.10:54321",
            "172.16.0.2:54321",
            "0.0.0.0:54321",
            "8.8.8.8:54321",
            "[::]:54321",
        ] {
            assert!(
                parse_peer(denied, PeerTransport::StambhaNat).is_err(),
                "{denied} must be rejected"
            );
        }
    }

    /// `ubuntu_guestfwd` 只开放固定端点 `10.0.2.100:47823` 与回环；端口、别名
    /// 任一不符都拒绝，固定端点可达性本身仍待真实 QEMU 验证。
    #[test]
    fn ubuntu_guestfwd_only_permits_the_fixed_endpoint() {
        let allowed = parse_peer("10.0.2.100:47823", PeerTransport::UbuntuGuestfwd).unwrap();
        assert_eq!(allowed.to_string(), "10.0.2.100:47823");
        assert!(parse_peer("127.0.0.1:54321", PeerTransport::UbuntuGuestfwd).is_ok());
        assert!(parse_peer("[::1]:54321", PeerTransport::UbuntuGuestfwd).is_ok());
        for denied in [
            "10.0.2.2:47823",
            "10.0.2.101:47823",
            "10.0.2.100:54321",
            "10.0.2.100:0",
            "192.168.1.10:47823",
            "0.0.0.0:47823",
            "8.8.8.8:47823",
            "[::]:47823",
        ] {
            assert!(
                parse_peer(denied, PeerTransport::UbuntuGuestfwd).is_err(),
                "{denied} must be rejected"
            );
        }
    }

    /// `ubuntu_guestfwd` 的 serde 名称必须是 `ubuntu_guestfwd`，不能继续接受旧名。
    #[test]
    fn ubuntu_guestfwd_config_name_is_exact() {
        let mut value = config_json();
        value["peer_transport"] = serde_json::json!("ubuntu_guestfwd");
        let parsed: CommandConfig = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(parsed.peer_transport, PeerTransport::UbuntuGuestfwd);
        value["peer_transport"] = serde_json::json!("guestfwd");
        assert!(serde_json::from_value::<CommandConfig>(value).is_err());
    }

    /// 回环模式下任何非回环地址都必须拒绝，包括 Stambha 固定别名。
    #[test]
    fn loopback_transport_rejects_remote_peers() {
        assert!(parse_peer("127.0.0.1:54321", PeerTransport::Loopback).is_ok());
        for denied in ["10.0.2.2:54321", "192.168.1.10:22", "0.0.0.0:1", "[::]:1"] {
            assert!(
                parse_peer(denied, PeerTransport::Loopback).is_err(),
                "{denied} must be rejected"
            );
        }
    }

    /// 命令行只接受 `--agent` 或 `--apps`；任何其他参数都拒绝，避免秘密进进程表。
    #[test]
    fn arguments_accept_only_agent_mode() {
        assert_eq!(
            parse_arguments(Vec::<String>::new()),
            Ok(ToolMode::Interactive)
        );
        assert_eq!(
            parse_arguments(vec!["--agent".to_owned()]),
            Ok(ToolMode::Agent)
        );
        assert_eq!(
            parse_arguments(vec!["--apps".to_owned()]),
            Ok(ToolMode::Apps)
        );
        assert!(parse_arguments(vec!["--token".to_owned(), "ab".to_owned()]).is_err());
        assert!(parse_arguments(vec!["--agent".to_owned(), "extra".to_owned()]).is_err());
        assert!(parse_arguments(vec!["--apps".to_owned(), "extra".to_owned()]).is_err());
        assert!(
            parse_arguments(vec!["--agent".to_owned(), "--apps".to_owned()]).is_err(),
            "two modes must not silently pick one"
        );
    }

    /// 后台入口不能靠“读 stdin 一行”配对：配置通道不含秘密，事件单列出来。
    ///
    /// 这条用例只验证配置层事实（agent 字段可独立解析、默认有界），真正的
    /// 连接/重连行为由 `agent` 模块与回环集成测试覆盖。
    #[test]
    fn agent_section_is_optional_and_bounded() {
        assert_eq!(config().agent, AgentConfig::default());
        let mut value = config_json();
        value["agent"] = serde_json::json!({ "max_attempts": 5, "poll_ms": 500 });
        let parsed: CommandConfig = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.agent.max_attempts, 5);
        assert_eq!(parsed.agent.backoff_ms, default_agent_backoff_ms());
        assert_eq!(parsed.agent.poll_ms, 500);
        // 未知字段不会被静默忽略：agent 段同样严格。
        let mut value = config_json();
        value["agent"] = serde_json::json!({ "token": "11" });
        assert!(serde_json::from_value::<CommandConfig>(value).is_err());
    }

    /// 平台存储的显式目录必须可配置（测试与本机诊断用）；缺省时不由命令行决定。
    #[test]
    fn platform_store_accepts_an_explicit_directory() {
        let mut value = config_json();
        value["store"] = serde_json::json!({
            "kind": "platform",
            "path": "C:\\Temp\\taovm-tools"
        });
        let config: CommandConfig = serde_json::from_value(value).unwrap();
        assert!(matches!(
            config.store,
            StoreConfig::Platform { path: Some(_) }
        ));
    }

    /// 平台存储缺省根必须追加 `TaoVM/Tools`，缺失或空基础目录都明确失败；
    /// 该回归同时固定 Linux/Unix 分支应传入统一的 `Option<PathBuf>`，且空串不能
    /// 变成相对 `TaoVM/Tools` 而改变 keyring namespace。
    #[test]
    fn platform_store_root_appends_tools_and_rejects_missing_or_empty_base() {
        let root =
            platform_store_root_from(Some(PathBuf::from("/home/test/.local/share"))).unwrap();
        assert_eq!(
            root,
            PathBuf::from("/home/test/.local/share")
                .join("TaoVM")
                .join("Tools")
        );
        for base in [None, Some(PathBuf::new())] {
            let error = platform_store_root_from(base).unwrap_err();
            match error {
                ProtocolError::Store { reason } => {
                    assert_eq!(reason, "guest_data_directory_unavailable");
                }
                other => panic!("unexpected error: {other:?}"),
            }
        }
    }

    /// Linux 暂存/下载目录只接受严格的 0700 权限，组/其他用户权限一律拒绝。
    #[test]
    fn private_transfer_directory_mode_requires_exact_0700() {
        assert!(is_private_directory_mode(0o700));
        assert!(is_private_directory_mode(0o1700));
        for mode in [0o000, 0o600, 0o750, 0o705, 0o755, 0o770, 0o777] {
            assert!(!is_private_directory_mode(mode), "{mode:o}");
        }
    }

    /// Linux 目录链必须同时检查最终目录与关键祖先的所有者和不可写性。
    #[test]
    fn linux_directory_chain_requires_owned_final_and_safe_ancestors() {
        let root = (0u32, 0o755u32);
        let var = (0, 0o755);
        let tmp = (0, 0o1777);
        let parent = (1000, 0o700);
        let final_dir = (1000, 0o700);
        assert!(validate_linux_directory_chain(
            &[root, var, tmp, parent, final_dir],
            1000
        ));
        // 可预测父目录被其他用户预建为可写，或当前用户设成组/其他可写，均拒绝。
        assert!(!validate_linux_directory_chain(
            &[root, var, tmp, (1001, 0o777), final_dir],
            1000
        ));
        assert!(!validate_linux_directory_chain(
            &[root, var, tmp, (1000, 0o777), final_dir],
            1000
        ));
        // 直接父目录 root 所有但不是粘滞共享目录时也拒绝（不能冒充私有父目录）。
        assert!(!validate_linux_directory_chain(
            &[root, var, tmp, (0, 0o755), final_dir],
            1000
        ));
        // /tmp 这类 root 粘滞父目录可作为 staging 的直接父目录。
        assert!(validate_linux_directory_chain(
            &[root, var, tmp, final_dir],
            1000
        ));
        // 最终目录所有者/权限不符、祖先属于其他非 root 用户或 root 非粘滞可写都拒绝。
        assert!(!validate_linux_directory_chain(
            &[root, var, tmp, parent, (1001, 0o700)],
            1000
        ));
        assert!(!validate_linux_directory_chain(
            &[root, var, tmp, parent, (1000, 0o755)],
            1000
        ));
        assert!(!validate_linux_directory_chain(
            &[root, var, (1001, 0o755), parent, final_dir],
            1000
        ));
        assert!(!validate_linux_directory_chain(
            &[root, var, (0, 0o777), parent, final_dir],
            1000
        ));
    }

    /// 有效 uid 只从 `/proc/self/status` 的 Uid 行第二个字段解析，缺失/畸形失败。
    #[test]
    fn effective_uid_parser_uses_second_uid_field() {
        assert_eq!(
            parse_effective_uid("Name:\ttaovm\nUid:\t1000\t1001\t1001\t1001\n"),
            Some(1001)
        );
        assert_eq!(parse_effective_uid("Name:\ttaovm\n"), None);
        assert_eq!(parse_effective_uid("Uid:\t1000\n"), None);
        assert_eq!(parse_effective_uid("Uid:\tbad\t1001\n"), None);
    }

    /// 平台安全存储不可用必须映射为稳定的 `secure_store_unavailable`，
    /// 且在配对前失败，不存在任何自动改写为 memory/明文文件的路径。
    #[test]
    fn platform_unsupported_store_fails_closed() {
        let error = store_open_error(guest_protocol::secure_store::StoreError::Io {
            kind: std::io::ErrorKind::Unsupported,
        });
        assert_eq!(error.code(), "secure_store_unavailable");
        assert_eq!(error.exit_code(), 2);
        assert_eq!(format!("{error:?}"), "secure_store_unavailable");
        let other = store_open_error(guest_protocol::secure_store::StoreError::Decrypt);
        assert_eq!(other.code(), "secure_store_failure");
    }

    /// Linux 只读介质内的两份示例配置必须能被真实配置解析器接受，
    /// 不含任何秘密字段，且 `exec` 只包含约定的只读诊断程序。
    #[test]
    fn linux_media_config_templates_are_valid_and_non_secret() {
        let tools: CommandConfig = serde_json::from_str(include_str!(
            "../../../packaging/linux/tools-config.example.json"
        ))
        .unwrap();
        assert_eq!(tools.peer_transport, PeerTransport::UbuntuGuestfwd);
        assert_eq!(tools.peer, "10.0.2.100:47823");
        assert_eq!(
            parse_peer(&tools.peer, tools.peer_transport)
                .unwrap()
                .to_string(),
            "10.0.2.100:47823"
        );
        assert!(tools.transfer.is_none());
        let exec = tools.exec.expect("diagnostic template enables exec");
        assert_eq!(
            exec.allowed_programs,
            vec!["uname", "whoami", "id", "pwd", "echo", "df", "uptime"]
        );
        assert!(!exec.allow_shell_interpreters);
        assert!(matches!(tools.store, StoreConfig::Platform { .. }));

        let transfer: CommandConfig = serde_json::from_str(include_str!(
            "../../../packaging/linux/transfer-config.example.json"
        ))
        .unwrap();
        assert_eq!(transfer.peer_transport, PeerTransport::UbuntuGuestfwd);
        assert_eq!(transfer.peer, "10.0.2.100:47823");
        assert_eq!(
            parse_peer(&transfer.peer, transfer.peer_transport)
                .unwrap()
                .to_string(),
            "10.0.2.100:47823"
        );
        let transfer_config = transfer.transfer.expect("transfer template");
        assert_eq!(
            transfer_config.staging_root,
            PathBuf::from("/var/tmp/taovm-tools/staging")
        );
        assert!(transfer_config.source_root.is_some());
        assert!(transfer_config.download_root.is_some());
        assert!(!transfer_config.plan.is_empty());
        assert!(matches!(transfer.store, StoreConfig::Platform { .. }));
    }

    /// 测试专用文件存储不得出现在发布（默认）构建中：配置直接拒绝。
    #[cfg(not(feature = "test-store"))]
    #[test]
    fn protected_file_store_is_not_part_of_the_release_config() {
        let mut value = config_json();
        value["store"] = serde_json::json!({
            "kind": "protected_file",
            "path": "C:\\Temp",
            "key_hex": "00"
        });
        assert!(serde_json::from_value::<CommandConfig>(value).is_err());
    }

    /// 未显式配置 transfer 时保持关闭；这是产品默认安全状态。
    #[test]
    fn transfer_channel_is_off_by_default() {
        assert!(config().transfer.is_none());
        assert!(config().exec.is_none());
        assert_eq!(config().reconnect_attempts, 0);
    }

    /// 配置生成的策略与来宾执行器共用同一名字边界：允许列表按精确 basename
    /// 匹配（Unix 不剥除 `.exe`，协议使用裸名），脚本扩展名在受理前拒绝，
    /// 避免 Windows 经 `.cmd`/`.bat` 进入 shell 语义。
    #[test]
    fn exec_policy_matches_names_exactly_and_rejects_script_extensions() {
        let config = ExecConfig {
            allowed_programs: vec!["whoami".to_owned()],
            allow_shell_interpreters: false,
            max_polls: None,
            idle_ms: 100,
        };
        let policy = config.policy();
        assert!(policy.program_allowed("whoami"));
        assert!(!policy.program_allowed("whoami.exe"));
        for program in ["whoami.cmd", "whoami.bat", "C:\\Temp\\whoami.cmd"] {
            assert!(!policy.program_allowed(program), "{program}");
            let error = policy
                .validate_request(&ExecRequest {
                    request_id: None,
                    program: program.to_owned(),
                    args: Vec::new(),
                    cwd: None,
                    env: Vec::new(),
                    timeout_ms: None,
                    max_output_bytes: None,
                    label: None,
                    mode: ExecMode::OneShot,
                })
                .unwrap_err();
            assert_eq!(error.code(), codes::INVALID_REQUEST, "{program}");
        }
    }

    /// 命令配置必须显式、严格：未知字段拒绝，允许列表为空就什么都不允许。
    #[test]
    fn exec_config_is_explicit_and_strict() {
        let mut value = config_json();
        value["exec"] = serde_json::json!({
            "allowed_programs": ["uname", "cat"],
        });
        let parsed: CommandConfig = serde_json::from_value(value.clone()).unwrap();
        let exec = parsed.exec.as_ref().unwrap();
        assert_eq!(exec.allowed_programs, vec!["uname", "cat"]);
        assert!(!exec.allow_shell_interpreters, "shell is opt-in");
        assert_eq!(exec.idle_ms, default_exec_idle_ms());

        // 非结构化或含糊的字段不能被默默忽略。
        let mut unknown = value.clone();
        unknown["exec"]["sudo"] = serde_json::json!(true);
        assert!(serde_json::from_value::<CommandConfig>(unknown).is_err());
        let mut command = value.clone();
        command["exec"]["command"] = serde_json::json!("uname -a");
        assert!(
            serde_json::from_value::<CommandConfig>(command).is_err(),
            "a single command string would bypass structured argv"
        );

        // 策略由同一份规则生成：提权与 shell 默认拒绝，空列表拒绝一切。
        let policy = exec.policy();
        assert!(policy.program_allowed("uname"));
        assert!(!policy.program_allowed("sudo"));
        assert!(policy.validate().is_ok());

        let mut empty = config_json();
        empty["exec"] = serde_json::json!({ "allowed_programs": [] });
        let parsed: CommandConfig = serde_json::from_value(empty).unwrap();
        assert!(!parsed.exec.unwrap().policy().program_allowed("uname"));
    }

    /// 文件分块按有界切片发送，并在第一片之前、每片之间与结束后推进控制面。
    #[test]
    fn interleaved_file_slices_pump_control_between_batches() {
        const {
            assert!(TRANSFER_SLICE_CHUNKS > 0 && TRANSFER_SLICE_CHUNKS <= 8);
            assert!(HOST_ACTION_SLICE > 0 && HOST_ACTION_SLICE <= 8);
        }
        #[derive(Default)]
        struct State {
            pumped: usize,
            batches: Vec<usize>,
            sent: usize,
        }
        let mut state = State::default();
        let total = run_interleaved_slices(
            &mut state,
            Some(19usize),
            |state: &mut State| {
                state.pumped += 1;
                Ok::<(), ()>(())
            },
            |state: &mut State, slice| {
                state.batches.push(slice);
                let remaining = 19usize.saturating_sub(state.sent);
                let sent = remaining.min(slice);
                state.sent += sent;
                Ok(sent)
            },
        )
        .unwrap();
        assert_eq!(total, 19);
        assert_eq!(state.batches, vec![4, 4, 4, 4, 3]);
        assert_eq!(
            state.pumped, 6,
            "pump must run before every batch and once after the loop"
        );

        let mut short = State::default();
        let total = run_interleaved_slices(
            &mut short,
            None,
            |state: &mut State| {
                state.pumped += 1;
                Ok::<(), ()>(())
            },
            |state: &mut State, slice| {
                state.batches.push(slice);
                let remaining = 10usize.saturating_sub(state.sent);
                let sent = remaining.min(slice);
                state.sent += sent;
                Ok(sent)
            },
        )
        .unwrap();
        assert_eq!(total, 10);
        assert_eq!(short.batches, vec![4, 4, 4]);
        assert_eq!(short.pumped, 4);
    }

    /// 应用助手中继配置必须显式且严格；默认不启用，Debug 不泄漏配置细节。
    #[test]
    fn apps_config_is_explicit_and_strict() {
        assert!(config().apps.is_none());
        let mut value = config_json();
        value["apps"] = serde_json::json!({});
        let parsed: CommandConfig = serde_json::from_value(value.clone()).unwrap();
        let apps = parsed.apps.unwrap();
        assert!(apps.max_polls.is_none());
        assert!(!format!("{apps:?}").contains("max_polls: Some"));
        value["apps"] = serde_json::json!({ "max_polls": 7 });
        let parsed: CommandConfig = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.apps.unwrap().max_polls, Some(7));
        let mut unknown = config_json();
        unknown["apps"] = serde_json::json!({ "helper_path": "/tmp/helper" });
        assert!(
            serde_json::from_value::<CommandConfig>(unknown).is_err(),
            "host/config must never supply a helper path or arguments"
        );
    }

    /// 命令配置的 Debug 只报数量与开关，不把程序列表带进日志样本。
    #[test]
    fn exec_config_debug_stays_minimal() {
        let mut value = config_json();
        value["exec"] = serde_json::json!({ "allowed_programs": ["uname"] });
        let parsed: CommandConfig = serde_json::from_value(value).unwrap();
        let rendered = format!("{:?}", parsed);
        assert!(rendered.contains("exec"));
        assert!(!rendered.contains("uname"), "{rendered}");
    }

    /// 文本同步验收配置必须显式、严格，且 Debug 不带方向/权限之外的正文。
    #[test]
    fn text_sync_config_is_explicit_and_strict() {
        let mut value = config_json();
        value["transfer"] = serde_json::json!({
            "staging_root": "C:\\Temp\\taovm-stage",
            "source_root": "C:\\Temp\\taovm-source",
            "text_sync": {
                "adapter": "system",
                "direction": "guest_to_host",
                "readiness": "permission_required",
                "focused": false,
                "locked": true
            },
            "plan": [{ "op": "open_data" }]
        });
        let config: CommandConfig = serde_json::from_value(value.clone()).unwrap();
        let text = config
            .transfer
            .as_ref()
            .and_then(|transfer| transfer.text_sync.as_ref())
            .expect("text sync must be explicit");
        assert_eq!(text.direction, ClipboardDirection::GuestToHost);
        assert_eq!(text.adapter, TextAdapter::System);
        assert_eq!(text.readiness, ClipboardReadiness::PermissionRequired);
        assert!(!text.focused);
        assert!(text.locked);
        let rendered = format!("{:?}", config.transfer);
        assert!(!rendered.contains("permission_required"));
        assert!(!rendered.contains("guided"));

        // 任意未知字段（尤其是正文/秘密）必须被拒绝。
        value["transfer"]["text_sync"]["text"] = serde_json::json!("不应该出现");
        assert!(serde_json::from_value::<CommandConfig>(value).is_err());
    }

    /// 图片配置独立默认关闭、严格校验；内存适配器只在显式开启且就绪时构造图片协调器。
    #[test]
    fn image_sync_config_is_explicit_and_default_off() {
        let mut value = config_json();
        value["transfer"] = serde_json::json!({
            "staging_root": "C:\\Temp\\taovm-stage",
            "text_sync": { "direction": "both" },
            "plan": []
        });
        let config: CommandConfig = serde_json::from_value(value.clone()).unwrap();
        let transfer = config.transfer.as_ref().unwrap();
        assert!(!transfer.text_sync.as_ref().unwrap().images);
        assert!(!configured_image_adapter_ready(transfer));
        let syncs = build_clipboard_sync(transfer.text_sync.as_ref().unwrap()).unwrap();
        assert!(syncs.image.is_none());

        value["transfer"]["text_sync"]["images"] = serde_json::json!(true);
        let config: CommandConfig = serde_json::from_value(value.clone()).unwrap();
        let transfer = config.transfer.as_ref().unwrap();
        let text = transfer.text_sync.as_ref().unwrap();
        assert!(text.images);
        assert!(configured_image_adapter_ready(transfer));
        let syncs = build_clipboard_sync(text).unwrap();
        assert!(syncs.image.is_some());
        assert_eq!(syncs.text.direction(), ClipboardDirection::Both);

        // 适配器权限未就绪时不声明图片能力。
        let mut unready = value.clone();
        unready["transfer"]["text_sync"]["readiness"] = serde_json::json!("permission_required");
        let config: CommandConfig = serde_json::from_value(unready).unwrap();
        assert!(!configured_image_adapter_ready(
            config.transfer.as_ref().unwrap()
        ));

        // 未知字段仍然拒绝。
        value["transfer"]["text_sync"]["image"] = serde_json::json!(true);
        assert!(serde_json::from_value::<CommandConfig>(value).is_err());
    }

    /// `SendImage` 必须在分配大缓冲前按上限拒绝超大文件，并只读取有界字节。
    #[test]
    fn send_image_file_read_is_bounded_before_png_validation() {
        let dir = tempfile::tempdir().unwrap();
        let limit = TransferLimits::default().max_clipboard_image_bytes;
        let huge = dir.path().join("huge.png");
        let file = fs::File::create(&huge).unwrap();
        file.set_len(limit + 1).unwrap();
        let error = read_bounded_file(&huge, limit).unwrap_err();
        assert_eq!(error.code(), "limit_exceeded");

        let small = dir.path().join("small.png");
        fs::write(&small, b"12345678").unwrap();
        assert_eq!(read_bounded_file(&small, 8).unwrap(), b"12345678".to_vec());
        let error = read_bounded_file(&small, 4).unwrap_err();
        assert_eq!(error.code(), "limit_exceeded");
    }

    /// 取回落点必须用回执核对长度与摘要；文件名只取协议相对路径末段。
    #[test]
    fn share_fetch_verification_rejects_missing_or_wrong_file() {
        let base = tempfile::Builder::new()
            .prefix("taovm-tools-share-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap();
        let bytes = b"verified bytes";
        std::fs::write(base.path().join("说明.txt"), bytes).unwrap();
        let identity = EndpointIdentity {
            machine: Uuid::new_v4(),
            generation: Generation::new(1).unwrap(),
        };
        let receipt = CommitReceipt {
            session_id: Uuid::new_v4(),
            transfer_id: Uuid::new_v4(),
            origin: identity,
            target: identity,
            destination: Destination::Clipboard {
                attachment: AttachmentKind::Files,
            },
            byte_len: bytes.len() as u64,
            digest: Digest::of_bytes(bytes),
        };
        assert!(
            verify_downloaded_file(&Some(base.path().to_path_buf()), "说明.txt", &receipt).is_ok()
        );
        let wrong = CommitReceipt {
            digest: Digest::of_bytes(b"other"),
            ..receipt.clone()
        };
        assert!(
            verify_downloaded_file(&Some(base.path().to_path_buf()), "说明.txt", &wrong).is_err()
        );
        assert!(
            verify_downloaded_file(&Some(base.path().to_path_buf()), "missing.txt", &receipt)
                .is_err()
        );
    }

    /// 共享目录计划只接受相对路径与已公布挂载序号，不接受宿主路径字段。
    #[test]
    fn share_plan_is_explicit_and_path_free() {
        let mut value = config_json();
        value["transfer"] = serde_json::json!({
            "staging_root": "C:\\Temp\\taovm-stage",
            "source_root": "C:\\Temp\\taovm-source",
            "download_root": "C:\\Temp\\taovm-download",
            "plan": [
                { "op": "list_share", "mount_index": 0, "path": "文档" },
                { "op": "fetch_share", "mount_index": 0, "path": "文档/说明.txt" }
            ]
        });
        let config: CommandConfig = serde_json::from_value(value.clone()).unwrap();
        let transfer = config.transfer.expect("transfer config");
        assert_eq!(
            transfer.download_root.as_deref(),
            Some(std::path::Path::new("C:\\Temp\\taovm-download"))
        );
        assert!(matches!(
            transfer.plan[0],
            TransferOp::ListShare { mount_index: 0, .. }
        ));
        assert!(matches!(
            transfer.plan[1],
            TransferOp::FetchShare { mount_index: 0, .. }
        ));
        // 计划不接受宿主路径字段：线上只公布挂载标识与相对路径。
        value["transfer"]["plan"][0]["host_path"] = serde_json::json!("C:\\secret");
        assert!(serde_json::from_value::<CommandConfig>(value).is_err());
    }

    /// 客户端上报代次（包括 u64::MAX）属于旧协议字段，必须被拒绝。
    #[test]
    fn client_reported_generation_is_rejected() {
        let mut value = config_json();
        value["generation"] = serde_json::json!(u64::MAX);
        assert!(serde_json::from_value::<CommandConfig>(value).is_err());
    }

    /// 宿主界面显示的是分组配对码；工具必须接受用户原样复制进来的分隔符。
    /// 归一化只去掉空白与 `-`，不改变长度要求，也不把非十六进制字符当分隔符。
    #[test]
    fn grouped_pairing_code_is_accepted_after_normalization() {
        let hex = "ab".repeat(32);
        let grouped = hex
            .as_bytes()
            .chunks(4)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join(" - ");
        assert!(parse_pairing_code(&grouped).is_ok());
        assert!(parse_pairing_code(&hex).is_ok());
        assert!(parse_pairing_code(&format!("{grouped}zz")).is_err());
        assert!(parse_pairing_code("").is_err());
    }

    /// 重置开关默认关闭。
    #[test]
    fn guest_identity_reset_is_opt_in() {
        assert!(!config().reset_guest_identity);
        let mut value = config_json();
        value["reset_guest_identity"] = serde_json::json!(true);
        let parsed: CommandConfig = serde_json::from_value(value).unwrap();
        assert!(parsed.reset_guest_identity);
    }

    /// 重置只删除来宾身份与配对记录两个槽位；不清空其他状态。
    #[test]
    fn reset_guest_state_removes_only_identity_and_pairing() {
        let mut store = MemorySecureStore::new();
        store
            .put(
                guest_protocol::identity::identity_slot(IdentityRole::Guest),
                b"identity",
            )
            .unwrap();
        store
            .put(guest_protocol::guest::GUEST_PAIRING_SLOT, b"pairing")
            .unwrap();
        store.put("other.slot.v1", b"keep").unwrap();

        reset_guest_state(&mut store).unwrap();

        assert!(
            store
                .get(guest_protocol::identity::identity_slot(IdentityRole::Guest))
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get(guest_protocol::guest::GUEST_PAIRING_SLOT)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store.get("other.slot.v1").unwrap().unwrap().as_slice(),
            b"keep"
        );
    }

    // ---- P16：执行循环的寿命与清理 ---------------------------------------

    /// 脚本化执行宿主 + 共享的“被杀过”标记；不派生任何真实进程。
    fn scripted_exec_host_with(
        script: ScriptedScript,
    ) -> (GuestExecHost, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        let flag = script.kill_flag();
        let host = GuestExecHost::new(
            ExecFence::new(Uuid::new_v4(), 1).unwrap(),
            ExecPolicy::restricted(&["cat"]),
            Box::new(ScriptedRunner::new().on("cat", &["-a"], script)),
        )
        .unwrap();
        (host, flag)
    }

    /// 启动一个终端模式固定命令的 Start 动作。
    fn terminal_start_action(terminal: Uuid) -> ExecAction {
        let plan = ExecPolicy::restricted(&["cat"])
            .validate_request(&ExecRequest {
                request_id: None,
                program: "cat".to_owned(),
                args: vec!["-a".to_owned()],
                cwd: None,
                env: Vec::new(),
                timeout_ms: Some(30_000),
                max_output_bytes: Some(1_024),
                label: None,
                mode: ExecMode::Terminal,
            })
            .unwrap();
        ExecAction {
            seq: 1,
            terminal,
            kind: ExecActionKind::Start {
                spec: StartSpec { terminal, plan },
            },
        }
    }

    /// 执行循环默认不设 600 轮上限：命令超时上限是 600 秒，代理不能提前退出。
    ///
    /// 旧实现固定 600 轮 × 100 ms ≈ 60 s 就 `shutdown`，一条 `timeout_ms=600000`
    /// 的命令会被工具自己提前杀掉。
    #[test]
    fn exec_loop_has_no_implicit_poll_cap() {
        let (mut host, _flag) = scripted_exec_host_with(ScriptedScript::new());
        let mut polls = 0u32;
        let mut exchange = |_poll: ExecPoll| -> Result<ExecDirective, ToolError> {
            polls += 1;
            if polls >= 650 {
                return Err(ToolError::Input {
                    code: "stop",
                    action: "test",
                });
            }
            Ok(ExecDirective::ExecIdle)
        };
        let outcome = run_exec_loop(&mut host, None, Duration::from_millis(1), &mut exchange);
        assert!(matches!(
            outcome,
            Err(ToolError::Input { code: "stop", .. })
        ));
        assert_eq!(
            polls, 650,
            "the loop must keep polling past the old 600-poll cap"
        );
        assert_eq!(host.local_terminals(), 0);
    }

    /// 任何退出路径都要先停掉本地进程：交换失败与被宿主拒绝都不例外。
    #[test]
    fn exec_loop_error_paths_stop_local_processes() {
        use std::sync::atomic::Ordering;

        // 1) 取回机制失败（近似会话被断开/帧不可读）。
        let (mut host, flag) = scripted_exec_host_with(ScriptedScript::new().never_exits());
        let start = terminal_start_action(Uuid::from_u128(0x7e20));
        let mut round = 0u32;
        let mut exchange = |_poll: ExecPoll| -> Result<ExecDirective, ToolError> {
            round += 1;
            match round {
                1 => Ok(ExecDirective::ExecAction {
                    action: start.clone(),
                }),
                2 => Err(ToolError::Input {
                    code: "peer_gone",
                    action: "test",
                }),
                _ => Ok(ExecDirective::ExecIdle),
            }
        };
        let outcome = run_exec_loop(&mut host, None, Duration::from_millis(1), &mut exchange);
        assert!(matches!(
            outcome,
            Err(ToolError::Input {
                code: "peer_gone",
                ..
            })
        ));
        assert_eq!(
            host.local_terminals(),
            0,
            "the local process must be stopped before returning"
        );
        assert!(
            flag.load(Ordering::SeqCst),
            "the process must have been killed"
        );

        // 2) 宿主拒绝轮询（例如用户接管）。
        let (mut host, flag) = scripted_exec_host_with(ScriptedScript::new().never_exits());
        let start = terminal_start_action(Uuid::from_u128(0x7e21));
        let mut round = 0u32;
        let mut exchange = |_poll: ExecPoll| -> Result<ExecDirective, ToolError> {
            round += 1;
            match round {
                1 => Ok(ExecDirective::ExecAction {
                    action: start.clone(),
                }),
                _ => Ok(ExecDirective::ExecError {
                    code: "exec_user_takeover".to_owned(),
                }),
            }
        };
        let outcome = run_exec_loop(&mut host, None, Duration::from_millis(1), &mut exchange);
        assert!(matches!(outcome, Err(ToolError::Exec(_))));
        assert_eq!(host.local_terminals(), 0);
        assert!(flag.load(Ordering::SeqCst));
    }

    /// 有界验收配置才会在轮询上限处返回；普通配置没有上限字段。
    #[test]
    fn exec_poll_limit_is_optional_and_explicit() {
        let mut value = config_json();
        value["exec"] = serde_json::json!({ "allowed_programs": ["uname"] });
        let parsed: CommandConfig = serde_json::from_value(value.clone()).unwrap();
        assert!(parsed.exec.as_ref().unwrap().max_polls.is_none());
        value["exec"]["max_polls"] = serde_json::json!(5);
        let parsed: CommandConfig = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.exec.unwrap().max_polls, Some(5));
    }

    /// 来宾文件配置必须显式给出根；路径只在来宾本地，Debug 不输出路径。
    #[test]
    fn files_config_is_explicit_strict_and_redacts_paths() {
        let temp = tempfile::Builder::new()
            .prefix("taovm-tools-files-")
            .tempdir()
            .unwrap();
        let mut value = config_json();
        value["files"] = serde_json::json!({
            "roots": [
                {"id": "work", "path": temp.path(), "access": "read_write"},
            ]
        });
        let parsed: CommandConfig = serde_json::from_value(value.clone()).unwrap();
        let files = parsed.files.as_ref().expect("files config");
        assert_eq!(files.roots.len(), 1);
        assert_eq!(
            files.roots[0].access,
            taovm_guest_files::FileRootAccess::ReadWrite
        );
        let roots = files.roots().unwrap();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].id(), "work");
        let debug = format!("{parsed:?}");
        assert!(
            !debug.contains(&temp.path().display().to_string()),
            "{debug}"
        );

        // 缺省 access 为只读；未知字段与重复根标识拒绝。
        value["files"]["roots"] = serde_json::json!([
            {"id": "work", "path": temp.path()},
        ]);
        let parsed: CommandConfig = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            parsed.files.as_ref().unwrap().roots[0].access,
            taovm_guest_files::FileRootAccess::ReadOnly
        );
        value["files"]["roots"] = serde_json::json!([
            {"id": "work", "path": temp.path()},
            {"id": "work", "path": temp.path()},
        ]);
        let parsed: CommandConfig = serde_json::from_value(value.clone()).unwrap();
        assert!(parsed.files.as_ref().unwrap().roots().is_err());
        value["files"]["host_path"] = serde_json::json!("/etc");
        assert!(serde_json::from_value::<CommandConfig>(value).is_err());
    }
}
