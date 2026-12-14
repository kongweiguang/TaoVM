// @author kongweiguang
//! TaoVM 来宾工具（P12）：默认只做配对与连接状态；显式配置 `transfer` 后
//! 在同一认证连接上执行固定、有界的剪贴板/文件操作计划。
//!
//! 从标准输入读取一份 JSON 配置，敏感值（一次性配对凭证、本次运行秘密、
//! 测试存储主密钥）只经匿名管道注入，不出现在命令行参数中；标准输出只发
//! 结构化事件，不含凭证、密钥或剪贴板等用户内容。本程序不提供任意命令执行；
//! 未配置 `transfer` 时不打开文件或剪贴板接口。
//!
//! 持久身份跨进程复用；运行秘密由宿主本次启动提供，不持久化，也不接受
//! 客户端上报运行代次。

#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use guest_protocol::capability::{Capability, CapabilityOffer};
use guest_protocol::crypto::RunSecret;
use guest_protocol::error::{ProtocolError, ProtocolResult};
use guest_protocol::guest::{GuestClient, GuestSession};
use guest_protocol::identity::{IdentityRole, load_or_create_identity, renew_identity_certificate};
use guest_protocol::pairing::PairingToken;
use guest_protocol::secure_store::{MemorySecureStore, SecureStore};
#[cfg(feature = "test-store")]
use guest_protocol::secure_store::{ProtectedFileStore, SecureStoreKey};
use guest_protocol::session::{ChannelPolicy, HeartbeatPolicy};
use serde::Deserialize;
use taovm_transfer::MemoryClipboard;
use taovm_transfer::{
    ClipboardDirection, ClipboardPolicy, Destination, FileName, MountAccess, MountId, MountRequest,
    RecoveryDirection, RelativePath, ServiceConfig, TransferError, TransferLimits, TransferService,
    UserConfirmation,
};
use taovm_transfer_session::{GuestTransferSession, IntegrationError};
use uuid::Uuid;
use zeroize::Zeroize;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Pair,
    Connect,
}

/// 来宾持久身份与配对记录的存储选择。
///
/// 产品只接受 `platform`（Windows DPAPI）或 `memory`（测试）；`protected_file`
/// 是测试专用夹具，只在 `test-store` feature（开发/测试构建）中存在，
/// 发布构建里连变体都不存在。
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "kind")]
enum StoreConfig {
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
struct TransferConfig {
    /// 会话/恢复暂存目录，必须由调用方显式指定。
    staging_root: PathBuf,
    /// 来宾只读源目录；文件发送只读该目录下的相对路径。
    source_root: PathBuf,
    plan: Vec<TransferOp>,
}

impl fmt::Debug for TransferConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TransferConfig")
            .field("staging_root_configured", &true)
            .field("source_root_configured", &true)
            .field("plan_ops", &self.plan.len())
            .finish()
    }
}

/// 固定数据面操作；不支持任意命令、真实剪贴板或目录递归。
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "op")]
enum TransferOp {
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
    CloseData,
    OpenData,
    ResumeFile,
    CancelRecovered,
}

/// 标准输入配置。没有 `generation` 字段：来宾不上报代次。
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
struct CommandConfig {
    mode: Mode,
    peer: String,
    machine_uuid: Uuid,
    heartbeat_interval_ms: u64,
    heartbeat_timeout_ms: u64,
    heartbeat_count: u32,
    #[serde(default)]
    idle_ms: u64,
    #[serde(default)]
    renew_identity_days: Option<u64>,
    /// 丢弃本机来宾身份与配对记录后重新配对（显式用户动作）。
    ///
    /// 用于来宾磁盘被克隆后 SAN 仍绑旧机器 UUID 的情况：旧身份无法通过
    /// 宿主目标校验。它只删除本地状态，不能绕过任何宿主认证——重新配对仍需
    /// 宿主的一次性码。默认关闭。
    #[serde(default)]
    reset_guest_identity: bool,
    /// 宿主本次运行秘密，必须与宿主启动配置一致；不持久化。
    run_secret: String,
    #[serde(default)]
    token: Option<String>,
    /// 只有显式配置才启用隔离数据通道；缺省完全关闭。
    #[serde(default)]
    transfer: Option<TransferConfig>,
    store: StoreConfig,
}

impl fmt::Debug for CommandConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CommandConfig")
            .field("mode", &self.mode)
            .field("peer", &self.peer)
            .field("machine_uuid", &self.machine_uuid)
            .field("heartbeat_interval_ms", &self.heartbeat_interval_ms)
            .field("heartbeat_timeout_ms", &self.heartbeat_timeout_ms)
            .field("heartbeat_count", &self.heartbeat_count)
            .field("idle_ms", &self.idle_ms)
            .field("renew_identity_days", &self.renew_identity_days)
            .field("reset_guest_identity", &self.reset_guest_identity)
            .field("run_secret", &"«redacted»")
            .field(
                "token",
                &if self.token.is_some() {
                    "«redacted»"
                } else {
                    "none"
                },
            )
            .field("store", &self.store)
            .field("transfer", &self.transfer)
            .finish()
    }
}

impl Drop for CommandConfig {
    fn drop(&mut self) {
        self.run_secret.zeroize();
        if let Some(token) = &mut self.token {
            token.zeroize();
        }
    }
}

/// 工具错误：协议、数据面和本地 I/O 分层，避免把传输失败误报成认证失败。
enum ToolError {
    Protocol(ProtocolError),
    Transfer(TransferError),
    Integration(IntegrationError),
    Io(std::io::Error),
}

impl ToolError {
    /// 稳定错误码；不包含路径、内容或秘密。
    fn code(&self) -> &'static str {
        match self {
            Self::Protocol(error) => error.code(),
            Self::Transfer(error) => error.code(),
            Self::Integration(_) => "transfer_session_error",
            Self::Io(_) => "io_error",
        }
    }

    /// 面向用户的可执行动作。
    fn user_action(&self) -> &'static str {
        match self {
            Self::Protocol(error) => error.user_action(),
            Self::Transfer(_) => "检查数据通道配置、暂存目录与双方能力",
            Self::Integration(_) => "检查两端能力协商与数据通道状态",
            Self::Io(_) => "检查文件路径与权限",
        }
    }

    /// 退出码：认证/授权与传输配置分开，便于自动化区分。
    fn exit_code(&self) -> u8 {
        match self {
            Self::Protocol(error) => exit_code(error),
            Self::Transfer(_) | Self::Integration(_) => 6,
            Self::Io(_) => 2,
        }
    }
}

impl fmt::Display for ToolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(error) => error.fmt(formatter),
            Self::Transfer(error) => error.fmt(formatter),
            Self::Integration(error) => error.fmt(formatter),
            Self::Io(error) => error.fmt(formatter),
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

impl From<std::io::Error> for ToolError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

fn main() -> ExitCode {
    let mut input = String::new();
    if std::io::stdin().read_to_string(&mut input).is_err() {
        emit_error(
            "stdin_read_failed",
            "无法读取配置",
            "重新运行并写入配置 JSON",
        );
        return ExitCode::from(2);
    }
    let config: CommandConfig = match serde_json::from_str(&input) {
        Ok(config) => config,
        Err(_) => {
            input.zeroize();
            emit_error(
                "invalid_config",
                "配置不是合法 JSON 或包含未知字段",
                "按对接说明提供配置，不要把凭证放在命令行",
            );
            return ExitCode::from(2);
        }
    };
    input.zeroize();
    match run(config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            emit_error(error.code(), &error.to_string(), error.user_action());
            ExitCode::from(error.exit_code())
        }
    }
}

fn run(mut config: CommandConfig) -> Result<(), ToolError> {
    let peer = parse_loopback_peer(&config.peer)?;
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
    let mut store = build_store(&config.store)?;
    #[cfg(feature = "test-store")]
    if let StoreConfig::ProtectedFile { key_hex, .. } = &mut config.store {
        key_hex.zeroize();
    }
    if config.reset_guest_identity {
        reset_guest_state(&mut *store)?;
    }
    let mut secret_hex = std::mem::take(&mut config.run_secret);
    let run_secret = match RunSecret::from_hex(&secret_hex) {
        Ok(secret) => secret,
        Err(error) => {
            secret_hex.zeroize();
            return Err(error.into());
        }
    };
    secret_hex.zeroize();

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
    let mut client = GuestClient::new(identity, store, peer, run_secret, policy)?;
    let transfer = config.transfer.take();
    if transfer.is_some() {
        // 只有显式数据面配置才声明可选能力；未配置时仍只报核心能力。
        client.set_capabilities(CapabilityOffer::implemented().with_optional(&[
            Capability::ClipboardText,
            Capability::ClipboardImage,
            Capability::ClipboardFiles,
            Capability::FileTransfer,
        ]))?;
    }

    match config.mode {
        Mode::Pair => {
            let mut token_hex = config.token.take().ok_or(ProtocolError::InvalidInput {
                reason: "pair mode requires a pairing token on stdin",
            })?;
            // 宿主界面按 4 位分组显示配对码，用户手工输入时可能带 `-` 或空白。
            // 只去掉分隔符，不改变熵也不做模糊匹配；长度与字符集仍由
            // `PairingToken::from_hex` 严格校验。原地修改保证同一缓冲区最后被清零。
            token_hex.retain(|ch| !ch.is_whitespace() && ch != '-');
            let token = PairingToken::from_hex(&token_hex)?;
            token_hex.zeroize();
            let report = client.pair(&token)?;
            drop(token);
            emit(serde_json::json!({
                "event": "paired",
                "host_machine_uuid": report.host.machine_uuid.to_string(),
                "host_fingerprint": report.host.fingerprint.as_str(),
                "pairing_id": report.pairing_id.to_string(),
                "protocol": report.protocol.to_string(),
                "capabilities": report.capabilities,
                "host_generation": report.host_generation,
            }));
            if let Some(transfer) = transfer {
                return run_transfer_plan(&mut client, transfer);
            }
            let session = client.open_session()?;
            run_session(session, config.heartbeat_count, config.idle_ms).map_err(ToolError::from)
        }
        Mode::Connect => {
            if config.token.is_some() {
                return Err(ProtocolError::InvalidInput {
                    reason: "connect mode must not carry a pairing token",
                }
                .into());
            }
            if let Some(transfer) = transfer {
                return run_transfer_plan(&mut client, transfer);
            }
            let session = client.open_session()?;
            run_session(session, config.heartbeat_count, config.idle_ms).map_err(ToolError::from)
        }
    }
}

/// 顺序执行显式数据面计划；每个操作都在已认证 P12 会话上重新校验。
fn run_transfer_plan(client: &mut GuestClient, transfer: TransferConfig) -> Result<(), ToolError> {
    fs::create_dir_all(&transfer.staging_root)?;
    if !transfer.source_root.is_dir() {
        return Err(TransferError::InvalidInput {
            reason: "transfer source_root must be an existing directory",
        }
        .into());
    }
    let mut service = TransferService::new(ServiceConfig {
        staging_root: transfer.staging_root.clone(),
        limits: TransferLimits::default(),
    })?;
    let mut current: Option<GuestTransferSession> = None;
    let mut source_mount: Option<MountId> = None;

    for op in transfer.plan {
        match op {
            TransferOp::OpenData => {
                if current.is_some() {
                    return Err(TransferError::InvalidInput {
                        reason: "data session is already open",
                    }
                    .into());
                }
                let p12 = client.open_session()?;
                let session = GuestTransferSession::open(p12, &mut service)?;
                service.set_focus(session.host_machine())?;
                service.set_clipboard_policy(
                    session.transfer_session(),
                    ClipboardPolicy {
                        direction: ClipboardDirection::Both,
                        allow_text: true,
                        allow_images: true,
                        allow_files: true,
                    },
                )?;
                if source_mount.is_none() {
                    source_mount = Some(add_source_mount(
                        &mut service,
                        &transfer.source_root,
                        session.host_machine(),
                    )?);
                }
                emit(serde_json::json!({
                    "event": "transfer_ready",
                    "host_generation": session.host_generation(),
                    "capabilities": session.capabilities(),
                }));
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
                emit(serde_json::json!({ "event": "data_session_closed" }));
            }
            TransferOp::ReceiveHost => {
                let Some(session) = current.as_mut() else {
                    return Err(TransferError::InvalidInput {
                        reason: "no open data session",
                    }
                    .into());
                };
                let mut sink = MemoryClipboard::default();
                let handled = session.receive_host_actions(&mut service, &mut sink)?;
                emit(serde_json::json!({
                    "event": "host_actions_received",
                    "handled": handled,
                    "texts": sink.texts().len(),
                    "images": sink.images().len(),
                    "host_mounts": session.host_mounts().len(),
                }));
            }
            TransferOp::SendText { text } => {
                let Some(session) = current.as_mut() else {
                    return Err(TransferError::InvalidInput {
                        reason: "no open data session",
                    }
                    .into());
                };
                let byte_len = text.len();
                let outcome = session.send_text(&mut service, text)?;
                emit(serde_json::json!({
                    "event": "transfer_text_sent",
                    "bytes": byte_len,
                    "confirmed": matches!(outcome, taovm_transfer::SendOutcome::Confirmed { .. }),
                }));
            }
            TransferOp::SendImage { path, name } => {
                let Some(session) = current.as_mut() else {
                    return Err(TransferError::InvalidInput {
                        reason: "no open data session",
                    }
                    .into());
                };
                let bytes = fs::read(path)?;
                let byte_len = bytes.len();
                let outcome = session.send_image(&mut service, &name, bytes)?;
                emit(serde_json::json!({
                    "event": "transfer_image_sent",
                    "bytes": byte_len,
                    "confirmed": matches!(outcome, taovm_transfer::SendOutcome::Confirmed { .. }),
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
                if let Some(limit) = max_chunks {
                    let offer = session.begin_file(
                        &mut service,
                        mount,
                        source_path,
                        destination,
                        file_name,
                    )?;
                    let transfer_id = offer.transfer_id;
                    session.offer_file(offer)?;
                    let sent = session.send_chunks(&mut service, transfer_id, Some(limit))?;
                    emit(serde_json::json!({
                        "event": "transfer_file_partial",
                        "chunks": sent,
                    }));
                } else {
                    let receipt = session.send_file(
                        &mut service,
                        mount,
                        source_path,
                        destination,
                        file_name,
                    )?;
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
                let receipt = session.resume_file(&mut service, transfer_id)?;
                emit(serde_json::json!({
                    "event": "recovery_resumed",
                    "bytes": receipt.byte_len,
                    "expected_bytes": byte_len,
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
    }
    Ok(())
}

/// 把来宾本地只读目录显式批准给已认证宿主，用于文件发送源。
fn add_source_mount(
    service: &mut TransferService,
    root: &std::path::Path,
    host_machine: Uuid,
) -> Result<MountId, ToolError> {
    let request =
        MountRequest::new(root.to_path_buf(), host_machine).with_access(MountAccess::ReadOnly);
    let request_id = service.request_mount(request)?;
    let approval = service.confirm_mount(request_id, UserConfirmation::approve(request_id))?;
    Ok(service.add_mount(approval)?)
}

fn parse_loopback_peer(value: &str) -> ProtocolResult<SocketAddr> {
    let peer: SocketAddr = value.parse().map_err(|_| ProtocolError::InvalidInput {
        reason: "peer must be an ip:port address",
    })?;
    if !peer.ip().is_loopback() {
        return Err(ProtocolError::InvalidInput {
            reason: "peer must be a loopback address",
        });
    }
    Ok(peer)
}

fn build_store(config: &StoreConfig) -> ProtocolResult<Box<dyn SecureStore>> {
    match config {
        StoreConfig::Memory => Ok(Box::new(MemorySecureStore::new())),
        StoreConfig::Platform { path } => {
            // 产品路径：平台安全存储。缺省目录按用户持久数据目录计算；
            // 拿不到目录就明确失败，不回退到临时目录或明文文件。
            let root = match path {
                Some(path) => path.clone(),
                None => default_platform_store_root()?,
            };
            let store = taovm_secure_store::PlatformSecretStore::open(root).map_err(|error| {
                ProtocolError::Store {
                    reason: error.code(),
                }
            })?;
            Ok(Box::new(store))
        }
        #[cfg(feature = "test-store")]
        StoreConfig::ProtectedFile { path, key_hex } => {
            let key = SecureStoreKey::from_hex(key_hex)?;
            let store = ProtectedFileStore::open_for_test(path, key).map_err(|error| {
                ProtocolError::Store {
                    reason: error.code(),
                }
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
/// 目录（那会让“持久身份”每次重启都丢失）。非 Windows 平台即使拿到目录，
/// 平台存储也会返回“未适配”。
fn default_platform_store_root() -> ProtocolResult<PathBuf> {
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA");
    #[cfg(target_os = "macos")]
    let base = std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join("Library/Application Support"));
    #[cfg(all(unix, not(target_os = "macos")))]
    let base = std::env::var_os("XDG_DATA_HOME")
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")));
    #[cfg(not(any(windows, unix)))]
    let base: Option<std::ffi::OsString> = None;

    let base = base.ok_or(ProtocolError::Store {
        reason: "guest_data_directory_unavailable",
    })?;
    Ok(PathBuf::from(base).join("TaoVM").join("Tools"))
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

fn emit(value: serde_json::Value) {
    match serde_json::to_string(&value) {
        Ok(line) => println!("{line}"),
        Err(_) => println!("{{\"event\":\"error\",\"code\":\"event_encoding_failed\"}}"),
    }
}

fn emit_error(code: &str, message: &str, action: &str) {
    emit(serde_json::json!({
        "event": "error",
        "code": code,
        "message": message,
        "action": action,
    }));
}

fn exit_code(error: &ProtocolError) -> u8 {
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

    fn config_with_secrets() -> CommandConfig {
        let token = "11".repeat(32);
        let secret = "22".repeat(32);
        let value = serde_json::json!({
            "mode": "pair",
            "peer": "127.0.0.1:9",
            "machine_uuid": Uuid::new_v4().to_string(),
            "heartbeat_interval_ms": 100,
            "heartbeat_timeout_ms": 500,
            "heartbeat_count": 1,
            "idle_ms": 0,
            "run_secret": secret,
            "token": token,
            "store": { "kind": "platform" }
        });
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn config_debug_redacts_secrets() {
        let config = config_with_secrets();
        let rendered = format!("{config:?}");
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains(&"11".repeat(32)));
        assert!(!rendered.contains(&"22".repeat(32)));
    }

    /// 平台存储的显式目录必须可配置（测试与本机诊断用）；缺省时不由命令行决定。
    #[test]
    fn platform_store_accepts_an_explicit_directory() {
        let value = serde_json::json!({
            "mode": "connect",
            "peer": "127.0.0.1:9",
            "machine_uuid": Uuid::new_v4().to_string(),
            "heartbeat_interval_ms": 100,
            "heartbeat_timeout_ms": 500,
            "heartbeat_count": 1,
            "run_secret": "44".repeat(32),
            "store": { "kind": "platform", "path": "C:\\Temp\\taovm-tools" }
        });
        let config: CommandConfig = serde_json::from_value(value).unwrap();
        assert!(matches!(
            config.store,
            StoreConfig::Platform { path: Some(_) }
        ));
    }

    /// 测试专用文件存储不得出现在发布（默认）构建中：配置直接拒绝。
    #[cfg(not(feature = "test-store"))]
    #[test]
    fn protected_file_store_is_not_part_of_the_release_config() {
        let value = serde_json::json!({
            "mode": "connect",
            "peer": "127.0.0.1:9",
            "machine_uuid": Uuid::new_v4().to_string(),
            "heartbeat_interval_ms": 100,
            "heartbeat_timeout_ms": 500,
            "heartbeat_count": 1,
            "run_secret": "44".repeat(32),
            "store": { "kind": "protected_file", "path": "C:\\Temp", "key_hex": "00" }
        });
        assert!(serde_json::from_value::<CommandConfig>(value).is_err());
    }

    /// 未显式配置 transfer 时保持关闭；这是产品默认安全状态。
    #[test]
    fn transfer_channel_is_off_by_default() {
        let config = config_with_secrets();
        assert!(config.transfer.is_none());
    }

    /// 客户端上报代次（包括 u64::MAX）属于旧协议字段，必须被拒绝。
    #[test]
    fn client_reported_generation_is_rejected() {
        let value = serde_json::json!({
            "mode": "connect",
            "peer": "127.0.0.1:9",
            "machine_uuid": Uuid::new_v4().to_string(),
            "generation": u64::MAX,
            "heartbeat_interval_ms": 100,
            "heartbeat_timeout_ms": 500,
            "heartbeat_count": 1,
            "run_secret": "44".repeat(32),
            "store": { "kind": "memory" }
        });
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
        let mut normalized = grouped.clone();
        normalized.retain(|ch| !ch.is_whitespace() && ch != '-');
        assert_eq!(normalized, hex);
        assert!(PairingToken::from_hex(&normalized).is_ok());
        assert_eq!(grouped.replace(['-', ' '], ""), hex);

        let mut bad = format!("{grouped}zz");
        bad.retain(|ch| !ch.is_whitespace() && ch != '-');
        assert!(PairingToken::from_hex(&bad).is_err());
    }
    /// 重置开关默认关闭，且不把身份/配对槽位的具体内容带进 Debug。
    #[test]
    fn guest_identity_reset_is_opt_in() {
        let config = config_with_secrets();
        assert!(!config.reset_guest_identity);
        assert!(format!("{config:?}").contains("reset_guest_identity"));

        let value = serde_json::json!({
            "mode": "pair",
            "peer": "127.0.0.1:9",
            "machine_uuid": Uuid::new_v4().to_string(),
            "heartbeat_interval_ms": 100,
            "heartbeat_timeout_ms": 500,
            "heartbeat_count": 1,
            "run_secret": "55".repeat(32),
            "token": "66".repeat(32),
            "reset_guest_identity": true,
            "store": { "kind": "memory" }
        });
        let config: CommandConfig = serde_json::from_value(value).unwrap();
        assert!(config.reset_guest_identity);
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
}
