// @author kongweiguang

//! Wire format and operation catalogue for the local control channel.
//!
//! Design constraints, in order of importance:
//!
//! 1. **Bounded.** Every frame is one JSON line capped at [`MAX_FRAME_BYTES`];
//!    the server closes a connection instead of buffering an unbounded stream.
//! 2. **Explicit.** The client id is a canonical UUID and the operation name is
//!    matched against [`ControlOp::ALL`]; an unknown operation is refused rather
//!    than routed to a "closest" handler.
//! 3. **Replay resistant.** Authentication proves knowledge of the paired secret
//!    over a fresh server nonce per connection, and pairing codes are single use
//!    with a short lifetime (see [`server`](crate::server)).
//! 4. **Parseable by both sides.** The same types are used by the CLI, the MCP
//!    server and the manager host, so a field cannot be renamed on one side only.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::{borrow::Cow, fmt, time::Duration};
use subtle::ConstantTimeEq;
use taovm_application::{ServiceError, ServiceErrorCode, StoreError};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

/// Protocol revision. Bumped whenever an existing frame changes meaning; a
/// mismatch is refused before authentication so an older client cannot half-work.
///
/// Version 2 adds the user-channel proof in `hello`: the client proves it can
/// decrypt this Windows user's DPAPI channel token. That is a real identity
/// constraint independent of the pipe DACL.
pub const PROTOCOL_VERSION: u32 = 2;

/// Largest accepted request frame including the trailing newline.
///
/// 128 KiB holds a machine list with dozens of machines and their task records
/// while staying far below anything that would let a client exhaust the host's
/// memory one line at a time.
pub const MAX_FRAME_BYTES: usize = 128 * 1024;

/// Largest accepted *response* frame for screenshot operations only.
///
/// 一张 2560×1600 桌面的 PNG 通常 1–3 MiB，base64 再加三分之一。这个上限是
/// 一次性的，只对截图应答（`screen_capture` 与只输出区域的 `screen_region`）
/// 生效，其它应答仍然受 [`MAX_FRAME_BYTES`] 约束：控制通道不传输连续视频，
/// 一张静止画面是唯一允许的大负载。上限在写入端强制，超限的图片整张拒绝，
/// 不截断也不静默降采样。
pub const MAX_CAPTURE_FRAME_BYTES: usize = 6 * 1024 * 1024;

/// Maximum display label length the manager will store or echo.
pub const MAX_LABEL_CHARS: usize = 96;

/// How long a pending pairing may wait for the user to type the code.
pub const PAIRING_TTL: Duration = Duration::from_secs(120);

/// Wrong codes accepted before the pending request is discarded.
pub const PAIRING_MAX_ATTEMPTS: u32 = 3;

/// Deadline for the hello/challenge/auth exchange.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How often a pairing client asks the manager whether the user approved.
pub const PAIRING_POLL: Duration = Duration::from_millis(250);

/// Default caller deadline for one operation.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Hard server-side cap for one operation, including the read-only host probe.
pub const MAX_REQUEST_TIMEOUT: Duration = Duration::from_secs(90);

/// Time a client waits for the server's acknowledgement after sending cancel.
pub const CANCEL_GRACE: Duration = Duration::from_secs(2);

/// Concurrent connections the manager accepts.
pub const MAX_CONNECTIONS: usize = 8;

/// Long-term paired clients (existing and future machines share one grant).
pub const MAX_PAIRED_CLIENTS: usize = 16;

/// Revocation markers kept so a revoked client is told why it was refused
/// instead of looking like a client that was never paired.
pub const MAX_REVOCATION_MARKERS: usize = 32;

/// A connection with no frame for this long is closed and its request cancelled.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Stable error codes crossing the wire. Values are part of the documented
/// interface; changing one is a breaking change for scripts.
pub mod codes {
    /// Request shape or field values were rejected.
    pub const INVALID_REQUEST: &str = "INVALID_REQUEST";
    /// The client presented no identity the manager knows.
    pub const PAIRING_REQUIRED: &str = "PAIRING_REQUIRED";
    /// The user revoked this client's long-term authorization.
    pub const AUTHORIZATION_REVOKED: &str = "AUTHORIZATION_REVOKED";
    /// The user took over; write actions are paused until control resumes.
    pub const AI_CONTROL_STOPPED: &str = "AI_CONTROL_STOPPED";
    /// Another pairing request is already waiting for the user.
    pub const PAIRING_BUSY: &str = "PAIRING_BUSY";
    /// The user declined the pairing request.
    pub const PAIRING_DENIED: &str = "PAIRING_DENIED";
    /// The pairing window elapsed before the user approved.
    pub const PAIRING_EXPIRED: &str = "PAIRING_EXPIRED";
    /// Too many wrong codes for the pending request.
    pub const PAIRING_FAILED: &str = "PAIRING_FAILED";
    /// Paired clients or connection slots are exhausted.
    pub const LIMIT_REACHED: &str = "LIMIT_REACHED";
    /// Frame or handshake message could not be parsed.
    pub const BAD_FRAME: &str = "BAD_FRAME";
    /// Frame exceeded the bounded message size.
    pub const FRAME_TOO_LARGE: &str = "FRAME_TOO_LARGE";
    /// The caller's deadline elapsed; the server was asked to cancel.
    pub const TIMEOUT: &str = "TIMEOUT";
    /// The request was cancelled before it committed.
    pub const CANCELLED: &str = "CANCELLED";
    /// 远程登录写请求失去结果时不能假设取消已经阻止系统设置变更。
    pub const REMOTE_LOGIN_OUTCOME_UNKNOWN: &str = "REMOTE_LOGIN_OUTCOME_UNKNOWN";
    /// No manager is listening for this data root.
    pub const MANAGER_UNAVAILABLE: &str = "MANAGER_UNAVAILABLE";
    /// The operation name is not part of the documented catalogue.
    pub const UNKNOWN_OPERATION: &str = "UNKNOWN_OPERATION";
    /// A deliberately unsupported action (destructive, new-share, disk shrink) was
    /// asked for. Requires a separate user confirmation outside this channel.
    pub const NOT_PERMITTED: &str = "NOT_PERMITTED";
    /// Storage or engine failure that is neither a request nor a permission issue.
    pub const INTERNAL: &str = "INTERNAL";
    /// One long read-only measurement is already running.
    pub const BUSY: &str = "BUSY";
    /// Client and server protocol revisions differ.
    pub const PROTOCOL_MISMATCH: &str = "PROTOCOL_MISMATCH";
    /// The caller could not prove it can decrypt this user's channel token.
    /// Another Windows account (or a client pointed at a different user's data
    /// root) is refused here, before the entry state is revealed.
    pub const CHANNEL_USER_MISMATCH: &str = "CHANNEL_USER_MISMATCH";
    /// 引用的会话、帧序号或显示尺寸已经不是当前目标。必须重新读取
    /// `screen_state` 并重新截图，旧坐标不会发送。
    pub const SCREEN_STALE: &str = "SCREEN_STALE";
    /// 观察到的目标与调用方声明（启动代次、屏幕、画面尺寸）不一致。
    pub const SCREEN_MISMATCH: &str = "SCREEN_MISMATCH";
    /// 一张截图的编码结果超过 [`super::MAX_CAPTURE_FRAME_BYTES`]。调用方必须
    /// 降低分辨率；图片不会被截断或静默降采样。
    pub const SCREEN_CAPTURE_TOO_LARGE: &str = "SCREEN_CAPTURE_TOO_LARGE";
    /// 发送键鼠前必须先取得唯一写入权。
    pub const WRITER_LEASE_REQUIRED: &str = "WRITER_LEASE_REQUIRED";
    /// 另一个客户端正持有键鼠写入权；可以继续观察，但不能写入。
    pub const WRITER_LEASE_HELD: &str = "WRITER_LEASE_HELD";
    /// 出示的 `lease_token` 与当前写入权不匹配（旧实例、旧租约或猜的值）。
    pub const LEASE_TOKEN_INVALID: &str = "LEASE_TOKEN_INVALID";
}

/// One structured failure crossing the control channel.
///
/// `code` is the stable machine-readable value; `message` is shown to the user
/// and must not contain secrets or absolute host paths. `hint` names the next
/// step, and `retryable` is only set when repeating the request can plausibly
/// succeed (same rule as [`ServiceError`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlError {
    code: String,
    message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
    #[serde(default)]
    retryable: bool,
}

impl ControlError {
    /// Build an error with the documented code table in mind. Callers should use
    /// the [`codes`] constants instead of literals so scripts and docs agree.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            hint: None,
            retryable: false,
        }
    }

    /// Attach the next step a user can take. Hints never repeat the message.
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Mark a failure as safe to repeat.
    pub fn retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    /// Stable code used by scripts, MCP error text and tests.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// User-visible explanation.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Optional next step.
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    /// Whether repeating the same request may succeed.
    pub fn is_retryable(&self) -> bool {
        self.retryable
    }

    /// 统一脱敏：把 message/hint 里的绝对路径换成占位符。
    ///
    /// 为什么错误也要走同一层：应用层的阅读器（P09 `fsx`）会把 `path.display()` 拼进
    /// 错误文本，而错误会原样发给 AI 客户端。这里不区分“是谁拼的”，只保证出去的文字
    /// 不再包含本机目录；`code` 与 `retryable` 不动，脚本契约不受影响。
    pub fn redacted(mut self) -> Self {
        if let Cow::Owned(replaced) = crate::redact::redact_host_paths(&self.message) {
            self.message = replaced;
        }
        if let Some(hint) = self.hint.take() {
            self.hint = Some(match crate::redact::redact_host_paths(&hint) {
                Cow::Owned(replaced) => replaced,
                Cow::Borrowed(_) => hint,
            });
        }
        self
    }

    /// Whether this failure is about authorization rather than execution. The
    /// CLI maps these to exit code 2 so scripts can tell "not allowed" apart from
    /// "the manager rejected the value".
    pub fn is_authorization(&self) -> bool {
        matches!(
            self.code.as_str(),
            codes::PAIRING_REQUIRED
                | codes::AUTHORIZATION_REVOKED
                | codes::AI_CONTROL_STOPPED
                | codes::PAIRING_BUSY
                | codes::PAIRING_DENIED
                | codes::PAIRING_EXPIRED
                | codes::PAIRING_FAILED
        )
    }

    /// Render `code: message (hint)` for human output. Secrets are never part of
    /// an error by construction; this only joins the structured fields.
    pub fn render(&self) -> String {
        match &self.hint {
            Some(hint) => format!("{}: {}（{}）", self.code, self.message, hint),
            None => format!("{}: {}", self.code, self.message),
        }
    }

    /// Reject a request field with a next step; shared by dispatch and MCP
    /// argument decoding so both surfaces phrase the same problem the same way.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(codes::INVALID_REQUEST, message)
    }

    /// Replace already-known absolute path strings in the user-facing text.
    ///
    /// Why this exists: an MCP tool result is copied into an AI transcript, and
    /// host paths are user context that the channel does not expose (see
    /// `machine_view`, which hides share/image paths). Pairing hints and identity
    /// errors are still built from local paths, so the MCP adapter removes the
    /// exact strings it knows before returning the error.
    ///
    /// This is not path detection: only the caller-supplied strings are replaced,
    /// so unrelated text stays intact and a path the caller did not name cannot be
    /// revealed by this function. Codes and retryability are preserved for
    /// scripts; only display text changes.
    pub fn with_paths_redacted(mut self, paths: &[(String, &'static str)]) -> Self {
        for (needle, placeholder) in paths {
            if needle.is_empty() {
                continue;
            }
            self.message = self.message.replace(needle.as_str(), placeholder);
            if let Some(hint) = self.hint.as_mut() {
                *hint = hint.replace(needle.as_str(), placeholder);
            }
        }
        self
    }
}

impl fmt::Display for ControlError {
    /// CLI output and MCP tool text use the rendered form.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.render())
    }
}

impl std::error::Error for ControlError {}

impl From<ServiceError> for ControlError {
    /// Application errors already carry a stable wire code (`ENGINE_UNAVAILABLE`,
    /// `INVALID_STATE`, …); they are forwarded unchanged so the CLI, MCP and the
    /// workbench describe one failure with one vocabulary.
    ///
    /// Cancellation is the one exception: the application reports
    /// `TAOVM_APP_CANCELLED`, while the control channel documents `CANCELLED` for
    /// "stopped before it committed", so callers can check one code regardless of
    /// whether the cancel came from a token, a deadline or the user.
    fn from(error: ServiceError) -> Self {
        let code = if error.code() == ServiceErrorCode::Cancelled {
            codes::CANCELLED.to_owned()
        } else {
            error.wire_code().to_owned()
        };
        Self {
            code,
            message: error.message().to_owned(),
            hint: error.hint().map(str::to_owned),
            retryable: error.is_retryable(),
        }
    }
}

impl From<StoreError> for ControlError {
    /// Storage categories are kept in the message; the wire code stays generic
    /// because scripts act on `INTERNAL`/retry, not on SQLite specifics.
    fn from(error: StoreError) -> Self {
        Self {
            code: codes::INTERNAL.to_owned(),
            message: error.message().to_owned(),
            hint: error.hint().map(str::to_owned),
            retryable: error.is_transient(),
        }
    }
}

impl From<taovm_manager::ManagerError> for ControlError {
    /// Manager startup failures (busy data root, corrupt authorization file) are
    /// not request errors; the host prints them and exits non-zero.
    fn from(error: taovm_manager::ManagerError) -> Self {
        Self {
            code: codes::MANAGER_UNAVAILABLE.to_owned(),
            message: error.message().to_owned(),
            hint: error.hint().map(str::to_owned),
            retryable: false,
        }
    }
}

/// Operations an authenticated client may ask for.
///
/// This list *is* the permission boundary: there is no generic "call use case"
/// escape hatch, so a tool that is not here cannot be reached over the channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ControlOp {
    HostInfo,
    HostCapabilities,
    ControlStatus,
    VmList,
    VmGet,
    VmCreate,
    VmUpdate,
    VmStart,
    VmStop,
    /// 来宾内就地复位（同一进程/代次），只允许已确认运行且有受控会话证明的机器。
    VmRestart,
    VmPause,
    VmResume,
    // P11 资源监控：只读查询引擎进程的实际采样值。受信客户端可用它观察运行中的
    // 机器；没有任何会话时返回明确原因，不用 0 或旧值填充。
    VmMetrics,
    TaskList,
    TaskGet,
    TaskCancel,
    ImageList,
    InstallStatus,
    // P15/P16 只读诊断：只读取已经存在的运行时元数据、配置/转发事实、
    // 来宾互通快照与已脱敏活动记录，不触发安装、启动或配置写入。
    RuntimeList,
    NetworkGet,
    ToolsStatus,
    VmLogs,
    VmDiagnose,
    // P16b 屏幕与输入。观察三项（状态/整帧/局部）只读，其余都必须先取得唯一写入权。
    ScreenState,
    ScreenCapture,
    ScreenRegion,
    InputClaim,
    InputRelease,
    MouseMove,
    MouseClick,
    MouseDrag,
    Scroll,
    KeyPress,
    Hotkey,
    SnapshotList,
    SnapshotCreate,
    SnapshotCancel,
    /// 从已核验快照克隆成新机器；控制入口只受理，返回 task 后由 snapshot_list 查终态。
    VmClone,
    // P19d 应用与代理窗口。列表只读；启动/附着/聚焦必须先经工作台主线程展示，
    // 所以应答里的“已展示/已聚焦”只能是工作台的回报，不是控制面猜的。
    AppList,
    AppLaunch,
    AppAttach,
    WindowList,
    WindowFocus,
    // P16 来宾命令与终端。命令只在已配对的 Tools 会话上、按宿主允许列表执行；
    // 宿主不执行命令，也不提权。
    GuestExec,
    TerminalCreate,
    TerminalWrite,
    TerminalRead,
    TerminalClose,
    // P16 来宾端受控根文件操作。只接受来宾显式授权根与相对路径；宿主侧输入
    // 输出都是有限分块，不暴露任意宿主路径。
    FileList,
    FileRead,
    FileWrite,
    FileUpload,
    FileDownload,
    FileMove,
    // macOS 远程登录结构化操作（P12/P14/P16 §5.6）：经已配对 Tools 固定命令，
    // 不要求 SSH 先开启；开启/关闭幂等，验证只使用目标 VM 已确认端点。
    RemoteLoginStatus,
    RemoteLoginEnable,
    RemoteLoginVerify,
    RemoteLoginDisable,
}

impl ControlOp {
    /// Complete catalogue. `taovm-cli` and `taovm-mcp` both render discovery from
    /// this array, so a tool cannot exist on one surface only.
    pub const ALL: [Self; 58] = [
        Self::HostInfo,
        Self::HostCapabilities,
        Self::ControlStatus,
        Self::VmList,
        Self::VmGet,
        Self::VmCreate,
        Self::VmUpdate,
        Self::VmStart,
        Self::VmStop,
        Self::VmRestart,
        Self::VmPause,
        Self::VmResume,
        Self::VmMetrics,
        Self::TaskList,
        Self::TaskGet,
        Self::TaskCancel,
        Self::ImageList,
        Self::InstallStatus,
        Self::RuntimeList,
        Self::NetworkGet,
        Self::ToolsStatus,
        Self::VmLogs,
        Self::VmDiagnose,
        Self::ScreenState,
        Self::ScreenCapture,
        Self::ScreenRegion,
        Self::InputClaim,
        Self::InputRelease,
        Self::MouseMove,
        Self::MouseClick,
        Self::MouseDrag,
        Self::Scroll,
        Self::KeyPress,
        Self::Hotkey,
        Self::SnapshotList,
        Self::SnapshotCreate,
        Self::SnapshotCancel,
        Self::VmClone,
        Self::AppList,
        Self::AppLaunch,
        Self::AppAttach,
        Self::WindowList,
        Self::WindowFocus,
        Self::GuestExec,
        Self::TerminalCreate,
        Self::TerminalWrite,
        Self::TerminalRead,
        Self::TerminalClose,
        Self::FileList,
        Self::FileRead,
        Self::FileWrite,
        Self::FileUpload,
        Self::FileDownload,
        Self::FileMove,
        Self::RemoteLoginStatus,
        Self::RemoteLoginEnable,
        Self::RemoteLoginVerify,
        Self::RemoteLoginDisable,
    ];

    /// Wire name. These names are also the MCP tool names and the CLI verbs.
    pub const fn wire(self) -> &'static str {
        match self {
            Self::HostInfo => "host_info",
            Self::HostCapabilities => "host_capabilities",
            Self::ControlStatus => "control_status",
            Self::VmList => "vm_list",
            Self::VmGet => "vm_get",
            Self::VmCreate => "vm_create",
            Self::VmUpdate => "vm_update",
            Self::VmStart => "vm_start",
            Self::VmStop => "vm_stop",
            Self::VmRestart => "vm_restart",
            Self::VmPause => "vm_pause",
            Self::VmResume => "vm_resume",
            Self::VmMetrics => "vm_metrics",
            Self::TaskList => "task_list",
            Self::TaskGet => "task_get",
            Self::TaskCancel => "task_cancel",
            Self::ImageList => "image_list",
            Self::InstallStatus => "install_status",
            Self::RuntimeList => "runtime_list",
            Self::NetworkGet => "network_get",
            Self::ToolsStatus => "tools_status",
            Self::VmLogs => "vm_logs",
            Self::VmDiagnose => "vm_diagnose",
            Self::ScreenState => "screen_state",
            Self::ScreenCapture => "screen_capture",
            Self::ScreenRegion => "screen_region",
            Self::InputClaim => "input_claim",
            Self::InputRelease => "input_release",
            Self::MouseMove => "mouse_move",
            Self::MouseClick => "mouse_click",
            Self::MouseDrag => "mouse_drag",
            Self::Scroll => "scroll",
            Self::KeyPress => "key_press",
            Self::Hotkey => "hotkey",
            Self::SnapshotList => "snapshot_list",
            Self::SnapshotCreate => "snapshot_create",
            Self::SnapshotCancel => "snapshot_cancel",
            Self::VmClone => "vm_clone",
            Self::AppList => "app_list",
            Self::AppLaunch => "app_launch",
            Self::AppAttach => "app_attach",
            Self::WindowList => "window_list",
            Self::WindowFocus => "window_focus",
            Self::GuestExec => "guest_exec",
            Self::TerminalCreate => "terminal_create",
            Self::TerminalWrite => "terminal_write",
            Self::TerminalRead => "terminal_read",
            Self::TerminalClose => "terminal_close",
            Self::FileList => "file_list",
            Self::FileRead => "file_read",
            Self::FileWrite => "file_write",
            Self::FileUpload => "file_upload",
            Self::FileDownload => "file_download",
            Self::FileMove => "file_move",
            Self::RemoteLoginStatus => "remote_login_status",
            Self::RemoteLoginEnable => "remote_login_enable",
            Self::RemoteLoginVerify => "remote_login_verify",
            Self::RemoteLoginDisable => "remote_login_disable",
        }
    }

    /// Parse an exact wire name. No case folding, aliases or prefixes: an
    /// imported client must use the documented spelling.
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|op| op.wire() == value)
    }

    /// Read-only operations stay available while the user has taken over, so an
    /// AI can still observe but not change anything.
    ///
    /// 截图也是只读：它不改来宾状态，而且用户接管期间 AI 仍必须能看到人类刚才
    /// 操作出了什么结果。
    pub const fn is_read_only(self) -> bool {
        matches!(
            self,
            Self::HostInfo
                | Self::HostCapabilities
                | Self::ControlStatus
                | Self::VmList
                | Self::VmGet
                | Self::VmMetrics
                | Self::TaskList
                | Self::TaskGet
                | Self::ImageList
                | Self::InstallStatus
                | Self::RuntimeList
                | Self::NetworkGet
                | Self::ToolsStatus
                | Self::VmLogs
                | Self::VmDiagnose
                | Self::ScreenState
                | Self::ScreenCapture
                | Self::ScreenRegion
                | Self::SnapshotList
                // 应用目录与窗口列表只读：用户接管期间 AI 仍可观察，但启动、
                // 附着与聚焦会改变宿主窗口，属于写类动作。
                | Self::AppList
                | Self::WindowList
                // 终端列表与输出只读：用户接管后 AI 仍可以看已经发生了什么，
                // 但不能提交、写入或关闭终端。
                | Self::TerminalRead
                // 目录列举、读取与下载分块只读；写入/上传/移动是写动作。
                | Self::FileList
                | Self::FileRead
                | Self::FileDownload
                // 远程登录状态/连接验证只读；开启与关闭会修改来宾系统，属于写动作。
                | Self::RemoteLoginStatus
                | Self::RemoteLoginVerify
        )
    }

    /// 用户已经接管控制时仍然允许的操作。
    ///
    /// 两个写类例外都是“减少控制通道自己造成的影响”：
    /// - `input_release`：接管发生时用户已经停掉 AI 写入，但客户端仍必须能主动交回
    ///   剩余的控制状态并释放按键。不允许它，就只能靠空闲超时缓慢回收，这与“用户
    ///   接管立即生效”矛盾。
    /// - `snapshot_cancel`：已受理的整盘复制可以在后台跑很久；若接管把停止入口也关
    ///   掉，用户只能等它自己结束，与计划 7.4 的“一键停止 AI 控制”相反。它只能停
    ///   控制入口自己受理的任务，不会碰用户在工作台发起的复制。
    pub const fn allowed_while_paused(self) -> bool {
        self.is_read_only() || matches!(self, Self::InputRelease | Self::SnapshotCancel)
    }

    /// 是否为截图类操作（整帧 `screen_capture` 或只输出区域的 `screen_region`）。
    ///
    /// 统一判定让应答帧上限、服务端超限回退错误与文档口径只用一处规则，
    /// 避免新增截图入口时漏掉其中一条路径。
    pub const fn is_screenshot(self) -> bool {
        matches!(self, Self::ScreenCapture | Self::ScreenRegion)
    }

    /// 该操作的应答帧上限。
    ///
    /// 只有截图类操作（`screen_capture` 与只输出区域的 `screen_region`）允许
    /// 超过 [`MAX_FRAME_BYTES`]：一张静止画面是控制通道唯一允许的大负载，而且
    /// 它是一次性的（不是流）。其余应答一律沿用协议帧上限，避免一个普通查询
    /// 把内存预算放大五十倍。
    pub const fn response_limit(self) -> usize {
        if self.is_screenshot() {
            MAX_CAPTURE_FRAME_BYTES
        } else {
            MAX_FRAME_BYTES
        }
    }

    /// Operations that spawn a long read-only measurement and therefore take a
    /// global slot. Starting the probe twice would multiply PowerShell work
    /// without adding information.
    pub const fn is_long_read(self) -> bool {
        matches!(self, Self::HostCapabilities)
    }

    /// Whether the action would need a separate confirmation in the workbench
    /// (destructive actions, new shares). All currently exposed operations are
    /// false; the flag exists so discovery can state the rule and so adding a
    /// destructive operation later cannot default to "allowed".
    pub const fn needs_user_confirmation(self) -> bool {
        false
    }

    /// 停止类动作：只减少控制通道自己造成的影响，因此用户在接管期间仍然允许。
    ///
    /// 为什么需要这条例外：计划 7.4 要求“一键停止 AI 控制”。如果接管把停止入口
    /// 也关掉，用户就只能等一次整盘复制自己结束——那是相反的语义。`snapshot_cancel`
    /// 只能停控制入口自己受理的任务，不会碰用户在工作台发起的复制。
    pub const fn is_stop_action(self) -> bool {
        matches!(self, Self::SnapshotCancel)
    }

    /// One-line description used by `control_status`, `host_capabilities` and
    /// the MCP tool catalogue.
    pub const fn summary(self) -> &'static str {
        match self {
            Self::HostInfo => "管理器、平台与授权概况（不含主机路径）",
            Self::HostCapabilities => "只读宿主能力探测与工具能力清单（可能耗时数秒）",
            Self::ControlStatus => "当前授权、用户接管状态与已配对客户端",
            Self::VmList => "列出全部虚拟机与损坏记录",
            Self::VmGet => "读取一台虚拟机的完整记录",
            Self::VmCreate => "按名称与系统类型创建虚拟机配置（不安装、不启动）",
            Self::VmUpdate => "修改名称、描述、处理器、内存或磁盘（磁盘只能增大；不含共享与固件）",
            Self::VmStart => "请求启动虚拟机；预检不足时返回结构化拒绝，不伪造运行状态",
            Self::VmStop => "请求正常关机；必须匹配运行代次",
            Self::VmRestart => {
                "在已确认运行的受控会话内重启来宾（保持同一进程与代次；不是 stop+start，接管期间拒绝）"
            }
            Self::VmPause => "请求暂停运行中的虚拟机",
            Self::VmResume => "请求继续已暂停的虚拟机",
            Self::VmMetrics => {
                "只读查询这台虚拟机引擎进程的 CPU、内存与磁盘 I/O（来自工作台后台真实采样；无会话时返回原因，不给 0）"
            }
            Self::TaskList => "列出任务及状态，可按虚拟机过滤",
            Self::TaskGet => "读取单个任务的阶段、进度与取消状态",
            Self::TaskCancel => "记录取消意图，由执行器在安全检查点停止",
            Self::ImageList => "列出镜像库引用、可信状态与占用情况（不含宿主路径）",
            Self::SnapshotList => {
                "列出停机一致性快照、无法创建的原因与当前复制进度（只读；不含宿主路径）"
            }
            Self::SnapshotCreate => {
                "受理一次停机一致性快照复制；返回只表示已受理，需用 snapshot_list 查后续状态"
            }
            Self::SnapshotCancel => {
                "请求取消本客户端受理、且刚观察到的那一次快照复制；已写入的未完成内容保留"
            }
            Self::VmClone => {
                "从已核验快照克隆成一台新 UUID 的虚拟机；受理后返回 task，必须用 snapshot_list 查终态。不会覆盖原机/原快照"
            }
            Self::InstallStatus => {
                "读取安装/恢复阶段、重开对账结果与安全下一步（只读；仅 macOS ARM64 有 P09 阶段，其他系统返回稳定拒绝）"
            }
            Self::RuntimeList => {
                "只读列出已登记的运行时元数据（不含宿主路径、可执行文件路径或导入/切换动作）"
            }
            Self::NetworkGet => {
                "只读读取网络配置与转发事实（桥接网卡名隐藏；不含宿主路径，不修改配置或转发）"
            }
            Self::ToolsStatus => {
                "只读读取来宾互通快照（连接/协商能力/阻断/执行面与文件面状态；不含配对码、密钥、指纹或宿主路径）"
            }
            Self::VmLogs => {
                "只读读取这台机器已脱敏的活动记录（稳定事件类型与结果码，不含原始错误、路径、命令或凭据）"
            }
            Self::VmDiagnose => {
                "只读聚合诊断（机器摘要、引擎/存储、运行时、资源、互通、网络/转发与最近活动；不修改任何状态）"
            }
            Self::ScreenState => {
                "只读控制台状态：会话代次、启动代次、画面尺寸、帧年龄、指针能力、用户接管与当前写入权持有者"
            }
            Self::ScreenCapture => {
                "取一帧新的控制台画面（QMP screendump 单帧 → PNG）；像素来源与未验收范围写在应答里"
            }
            Self::ScreenRegion => {
                "取一帧新画面的局部区域（原图像素坐标，越界/溢出明确拒绝）；PNG 只含所选区域，frame 仍是原图标记，输入沿用原图坐标"
            }
            Self::InputClaim => {
                "取得该机器唯一键鼠写入权，绑定会话/启动代次/屏幕/尺寸/帧序号；同一时间只能有一个客户端写入"
            }
            Self::InputRelease => "主动交回键鼠写入权并释放按住的键（用户接管后也允许）",
            Self::MouseMove => "把绝对指针移到指定画面坐标（需要写入权）",
            Self::MouseClick => "在指定画面坐标点击一次（按下+抬起，不重试）",
            Self::MouseDrag => "从起点拖到终点的完整按下/移动/抬起（不重试）",
            Self::Scroll => "在当前指针位置滚动 ±档数（上限 ±10）",
            Self::KeyPress => "发送一个具名键：回车/Esc/Tab/Backspace/方向键（需要写入权）",
            Self::Hotkey => {
                "发送组合键：修饰键依次按下、目标键、逆序抬起（只支持可打印 ASCII 与方向/确认键）"
            }
            Self::AppList => {
                "列出应用目录与两个启动分组（只读；不采集画面、不启动应用；不含宿主路径）"
            }
            Self::AppLaunch => {
                "启动或复用应用；已有窗口时复用（不重复启动、不主动抢焦点）。宿主窗口由工作台主线程展示，未确认时返回 accepted"
            }
            Self::AppAttach => "为已在来宾中运行的应用附着宿主独立窗口；不会启动新进程",
            Self::WindowList => {
                "列出代理窗口、展示状态与焦点（只读；区分已受理/已展示/已过期/失败）"
            }
            Self::WindowFocus => "聚焦一个已存在的代理窗口并交接输入焦点；窗口不存在时拒绝，不新建",
            Self::GuestExec => {
                "在来宾中执行一条结构化命令（程序 + 参数，不经 shell；仅宿主允许列表内的普通账户程序）。accepted 只表示已受理，result/succeeded 才表示执行结果"
            }
            Self::TerminalCreate => {
                "创建交互终端并启动一个结构化程序（终端模式，可写 stdin）；accepted 只表示已受理，用 terminal_read 读取输出与最终状态"
            }
            Self::TerminalWrite => {
                "向自己创建的终端 stdin 写入一段 UTF-8 文本（单次上限 8 KiB）；其他客户端的终端只能观察"
            }
            Self::TerminalRead => {
                "只读：读取终端状态与输出（增量分块），省略 terminal 时列出终端与最近审计"
            }
            Self::TerminalClose => {
                "关闭/取消自己创建的终端并让来宾停掉对应进程；其他客户端的终端不能关闭"
            }
            Self::FileList => {
                "只读：列出来宾显式授权根内的目录一层；只接受根标识与相对路径，不返回任何宿主路径"
            }
            Self::FileRead => {
                "只读：按偏移读取来宾受控根内文件的有界分块（≤16 KiB），返回分块摘要与下次游标"
            }
            Self::FileWrite => {
                "原子写入来宾受控根内一个小文件（单块≤16 KiB）；默认不覆盖，写权限必须由来宾授权，摘要不匹配时不提交"
            }
            Self::FileUpload => {
                "分块上传到来宾受控根：每次提交≤16 KiB 内容与偏移，最后一块 finish=true 时校验摘要并原子提交；不提供宿主路径"
            }
            Self::FileDownload => {
                "只读：按偏移下载来宾受控根内文件的有界分块（≤16 KiB）；用 next_offset 继续，不接收宿主路径"
            }
            Self::FileMove => {
                "在同一来宾授权根内原子移动文件；不能跨根、不跟随链接、默认不覆盖目标"
            }
            Self::RemoteLoginStatus => {
                "只读查询 macOS 来宾能力与远程登录服务状态（经已配对 Tools；SSH 未开启时也可用）"
            }
            Self::RemoteLoginEnable => {
                "按需开启 macOS 远程登录；区分临时与持久状态，系统确需授权时给出用户操作，不索取密码"
            }
            Self::RemoteLoginVerify => {
                "验证宿主到目标虚拟机已保存且来源确认端点的 SSH 服务应答；不接受任意宿主地址"
            }
            Self::RemoteLoginDisable => {
                "按需关闭 macOS 受管远程登录；回环无应答不代表其他地址上的 SSH 已关闭"
            }
        }
    }
}

/// Operations that are intentionally absent from the catalogue.
///
/// They are listed in discovery so a caller learns the rule instead of guessing,
/// but sending one is refused as an unknown operation. This is policy, not a
/// temporary gap: every entry requires user confirmation or is forbidden forever.
pub const WITHHELD_OPS: [(&str, &str); 18] = [
    (
        "vm_delete",
        "永久删除磁盘与配置属于破坏性操作，必须由用户在管理器中单独确认，控制通道不提供",
    ),
    (
        "install_start",
        "安装必须先由用户在机器页面逐项确认 Apple 授权、联网与镜像来源；控制接口不代替用户接受条款",
    ),
    (
        "install_retry",
        "破坏性重试会再次擦写系统盘，必须由用户在当前页面确认具体尝试号",
    ),
    (
        "task_retry",
        "安装/破坏性任务重试必须由用户确认具体尝试号；控制接口不提供隐式重跑",
    ),
    (
        "install_cancel",
        "安装任务的取消只在机器页面提供：管理器尚未向控制面暴露安装会话的取消句柄",
    ),
    (
        "share_mount",
        "新增宿主共享目录必须由用户单独确认，控制通道不提供",
    ),
    (
        "share_unmount",
        "移除宿主共享会影响正在进行的来宾访问，必须由用户在管理器共享页操作",
    ),
    (
        "host_command",
        "任意宿主命令执行永不提供，无论客户端是否已配对",
    ),
    (
        "vm_recover",
        "恢复待确认的状态需要用户判断虚拟机是否仍在运行；正在执行的引擎会话不能被 AI 抢占",
    ),
    (
        "vm_abandon",
        "放弃未确认运行需要用户显式确认进程已不在；控制接口不提供这类声明",
    ),
    (
        "text_type",
        "任意文本键入需要 P13 的来宾文字通道（中文、输入法与布局尚未验证）；控制面只发送具名键与可打印 ASCII 组合键",
    ),
    (
        "console_stop",
        "停止安装任务会取消 P09 令牌并导致进程退出，必须在机器页面由用户确认；控制面不提供该副作用",
    ),
    (
        "snapshot_restore",
        "从快照回写系统盘是破坏性动作，会覆盖当前系统盘；必须由用户在管理器里单独确认，控制通道不提供",
    ),
    (
        "snapshot_delete",
        "删除快照属于不可逆的磁盘回收，本阶段没有任何删除入口（含工作台）",
    ),
    ("vm_migrate", "迁移会复制或搬移整块磁盘，按计划属于后续阶段"),
    (
        "app_close",
        "关闭代理窗口会让用户正在看的宿主窗口消失；本轮只提供打开/附着/聚焦，关闭仍由工作台窗口按钮完成",
    ),
    (
        "window_capture",
        "单窗口采集尚未接入真实 macOS 助手；控制面只提供整帧 screen_capture 与区域 screen_region，不把窗口裁切当已实现",
    ),
    (
        "window_resize",
        "远程改宿主窗口尺寸需要真实窗口与多 DPI 验收；控制面暂不提供，避免把未验证的坐标当成能力",
    ),
];

/// Plan 7.2 tools that are not implemented in the control plane yet.
///
/// 与 [`WITHHELD_OPS`] 的区别是语义：这些条目不是安全策略永久拒绝，而是当前阶段
/// 还没有接入控制面。发现清单把它们单独列出并给出稳定原因，避免计划工具静默缺席。
/// 发送其中任何名字仍然按未知操作拒绝（不在 [`ControlOp::ALL`] 中）。
pub const UNIMPLEMENTED_OPS: [(&str, &str); 15] = [
    (
        "host_diagnostics",
        "尚未提供独立宿主诊断入口；用 host_capabilities 查看只读宿主探测，用 vm_diagnose 查看单机聚合状态",
    ),
    (
        "image_inspect",
        "控制面尚未接入镜像详情检查；用 image_list 查看引用、信任与占用",
    ),
    (
        "image_import",
        "镜像导入需要用户选择本机文件并由管理器中执行；控制面不接收宿主路径",
    ),
    (
        "image_verify",
        "镜像完整重哈希需要用户显式发起；控制面不提供长任务或文件路径入口",
    ),
    (
        "runtime_check",
        "运行时就绪检查尚未接入控制面；runtime_list 只列出已登记元数据",
    ),
    (
        "runtime_install",
        "运行时导入需要用户确认可信来源并写入数据根；控制面不提供导入入口",
    ),
    (
        "runtime_switch",
        "运行时切换会改写机器绑定；必须由用户在机器设置页操作",
    ),
    (
        "network_update",
        "网络配置修改尚未接入控制面；在机器配置页修改，network_get 只读",
    ),
    (
        "port_forward_manage",
        "端口转发增删尚未接入控制面；在机器配置页修改，network_get 只读",
    ),
    (
        "text_send",
        "文本发送/剪贴板写入尚未接入控制面；不使用剪贴板替代键鼠输入",
    ),
    (
        "clipboard_read",
        "宿主剪贴板读取尚未接入控制面；不把用户剪贴板暴露给 AI 调用方",
    ),
    (
        "clipboard_write",
        "宿主剪贴板写入尚未接入控制面；不把用户剪贴板暴露给 AI 调用方",
    ),
    (
        "share_list",
        "共享目录台账只读视图尚未接入控制面；不读取或显示宿主共享路径",
    ),
    (
        "tools_install_guide",
        "Tools 安装引导尚未接入控制面；按互通页步骤在来宾中安装并配对",
    ),
    (
        "tools_reconnect",
        "Tools 重连尚未接入控制面；由用户在工作台互通页重连或重新配对",
    ),
];

/// Maximum length of the descriptor path a launch hand-off may carry.
///
/// The descriptor always lives inside the product data root, so a few hundred
/// characters cover long roots. The bound exists so the field cannot be used as a
/// general-purpose data channel: the hand-off is one path, nothing else.
pub const MAX_HANDOFF_PATH_CHARS: usize = 1024;

/// Client greeting. `label` and `kind` are self-reported and only used for
/// display/audit; they never grant access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ClientFrame {
    Hello {
        v: u32,
        client_id: String,
        client_nonce: String,
        label: String,
        kind: String,
        /// HMAC over the current Windows user's channel token, the client id and
        /// the fresh client nonce. It proves possession of the DPAPI-protected
        /// token without sending it; the manager checks it before any challenge.
        /// Defaulted so a version-1 client still parses far enough to receive
        /// `PROTOCOL_MISMATCH` instead of a generic frame error.
        #[serde(default)]
        channel_proof: String,
    },
    /// A second launch of the desktop for the same data root hands over one host
    /// shortcut instead of starting a second manager.
    ///
    /// Why this is not a `Request`: the hand-off has no client identity, no paired
    /// secret and no place in [`ControlOp::ALL`]. It can only enqueue a request
    /// that the running workbench shows to the user, so it cannot act on its own
    /// and cannot be widened into an operation by editing a catalogue.
    Handoff {
        v: u32,
        client_nonce: String,
        /// Same channel-token proof as `hello`, computed over
        /// [`crate::pipe::HANDOFF_PROOF_ID`]. It proves "same Windows user, same
        /// data root" — the only claim this frame is allowed to make.
        channel_proof: String,
        /// Absolute path of a `taovm.host-shortcut` document. The manager reads it
        /// with the same bounded, link-refusing parser a cold start uses; the
        /// field itself carries no executable, argument or command.
        path: String,
    },
    Auth {
        proof: String,
    },
    Pair {
        server_nonce: String,
        client_id: String,
        secret: String,
        label: String,
        kind: String,
    },
    PairPoll,
    Request {
        n: u64,
        op: String,
        #[serde(default)]
        args: Value,
    },
    Cancel {
        n: u64,
    },
}

/// Server answer. `Response` is always tied to the request sequence number so a
/// delayed reply cannot be mistaken for the answer to a newer request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ServerFrame {
    Challenge {
        server_nonce: String,
        protocol: u32,
    },
    Unpaired {
        reason: String,
        /// Echoed so the pairing message can bind to this connection only. A
        /// stale or replayed `pair` frame carries a different nonce and is refused.
        server_nonce: String,
        /// True when a previous grant was revoked. The client may still pair, but a
        /// plain call must say "revoked" rather than "never paired" so the user
        /// knows an approval decision was undone.
        #[serde(default)]
        revoked: bool,
    },
    PairPending {
        code: String,
        expires_in_ms: u64,
    },
    PairState {
        state: PairState,
    },
    Ready {
        client_id: String,
    },
    Response {
        n: u64,
        ok: bool,
        #[serde(default)]
        data: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<ControlError>,
    },
    Bye {
        error: ControlError,
    },
    /// Answer to a launch hand-off.
    ///
    /// `queued` is false when the manager recognised the request but refused it
    /// (for example the pending queue is full). Either way the answer is only
    /// "the running workbench will ask the user"; it is never "the app opened".
    HandoffAccepted {
        queued: bool,
        message: String,
    },
}

/// Progress of a one-time pairing request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairState {
    Pending,
    Approved,
    Denied,
    Expired,
}

/// Domain separation for the authentication proof. Including it prevents a proof
/// computed for another purpose from being replayed here.
const AUTH_DOMAIN: &[u8] = b"taovm.control.auth.v1";

/// Compute the proof the client sends after the server challenge.
///
/// The secret never crosses the wire during normal operation: both sides derive
/// the same MAC over the client id and both nonces. The server nonce is fresh per
/// connection, so a recorded proof cannot be replayed.
pub fn auth_proof(
    secret: &[u8],
    client_id: &str,
    client_nonce: &str,
    server_nonce: &str,
) -> Result<String, ControlError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret)
        .map_err(|_| ControlError::new(codes::INTERNAL, "无法初始化配对校验"))?;
    mac.update(AUTH_DOMAIN);
    for part in [client_id, client_nonce, server_nonce] {
        mac.update(b"\0");
        mac.update(part.as_bytes());
    }
    Ok(crate::secret::to_hex(&mac.finalize().into_bytes()))
}

/// Constant-time comparison of two hex proofs. Length differences are rejected
/// first because `ct_eq` requires equal lengths.
pub fn proof_matches(expected: &str, actual: &str) -> bool {
    expected.len() == actual.len() && bool::from(expected.as_bytes().ct_eq(actual.as_bytes()))
}

/// Read one frame. `Ok(None)` means the peer closed the connection cleanly.
///
/// The size cap is enforced before deserialization so an oversized line cannot
/// allocate a huge buffer or reach the parser. The buffer is local, so this form
/// must only be used where the future is never dropped mid-read (handshakes and
/// non-racing request reads). A read that can be cancelled by `select!` must use
/// [`read_frame_into`] with a caller-owned buffer.
pub async fn read_frame<T, R>(reader: &mut R) -> Result<Option<T>, ControlError>
where
    T: serde::de::DeserializeOwned,
    R: AsyncBufRead + Unpin,
{
    let mut buffer = Vec::new();
    read_frame_into(reader, &mut buffer).await
}

/// Read one frame into a caller-owned buffer.
///
/// Why the buffer is an argument: `AsyncBufReadExt::read_until` is cancel-safe
/// only for the buffer it is given. Tokio may drop a read future that loses a
/// `select!` race, and bytes already copied into a local `Vec` would be lost
/// while the reader has consumed them — the next frame would then be parsed from
/// a truncated line. Keeping the bytes in the caller's buffer means a cancelled
/// read can be retried and continues where it stopped.
///
/// The function leaves the buffer empty after a complete frame or a fatal error
/// (parse, size or truncation); an I/O error is terminal for the connection and may
/// leave bytes behind. Partial bytes otherwise stay in place only when the caller
/// stopped waiting (the future was dropped); the next call appends to them.
pub async fn read_frame_into<T, R>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
) -> Result<Option<T>, ControlError>
where
    T: serde::de::DeserializeOwned,
    R: AsyncBufRead + Unpin,
{
    read_frame_into_with_limit(reader, buffer, MAX_FRAME_BYTES).await
}

/// Read one frame with an explicit size bound.
///
/// 为什么需要独立的界限：截图类应答（`screen_capture` / `screen_region`）允许
/// 超过协议帧上限（见 [`ControlOp::response_limit`]），但界限必须来自操作目录
/// 而不是负载本身——否则一个客户端就能用一条消息把对端的内存预算抬高到任意值。
/// 请求方向永远使用 [`MAX_FRAME_BYTES`]。
pub async fn read_frame_into_with_limit<T, R>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
    limit: usize,
) -> Result<Option<T>, ControlError>
where
    T: serde::de::DeserializeOwned,
    R: AsyncBufRead + Unpin,
{
    loop {
        let read = reader.read_until(b'\n', buffer).await.map_err(|error| {
            ControlError::new(codes::BAD_FRAME, format!("读取控制通道失败：{error}"))
        })?;
        if read == 0 {
            // A clean EOF between frames is a normal client disconnect. EOF in
            // the middle of a frame is a truncated message and must not be
            // parsed as if the missing bytes were absent.
            if buffer.is_empty() {
                return Ok(None);
            }
            buffer.clear();
            return Err(ControlError::new(
                codes::BAD_FRAME,
                "消息在换行前结束，连接已关闭",
            ));
        }
        if buffer.len() > limit {
            buffer.clear();
            return Err(ControlError::new(
                codes::FRAME_TOO_LARGE,
                format!("单条消息超过 {limit} 字节上限"),
            )
            .with_hint("缩小请求内容；控制通道不传输大文件"));
        }
        if buffer.ends_with(b"\n") {
            break;
        }
        // The peer is mid-frame. Keep reading; `read_until` blocks until more
        // bytes arrive or the connection ends.
    }
    let mut body = &buffer[..buffer.len() - 1];
    if let Some(stripped) = body.strip_suffix(b"\r") {
        body = stripped;
    }
    let frame = serde_json::from_slice(body).map(Some).map_err(|error| {
        ControlError::new(codes::BAD_FRAME, format!("消息格式不正确：{error}"))
            .with_hint("控制通道使用每行一个 JSON 对象；字段名与协议版本必须匹配")
    });
    buffer.clear();
    frame
}

/// Write one frame and flush it. A frame above the cap is refused locally so a
/// bug cannot produce a message the peer must reject after buffering it.
pub async fn write_frame<T, W>(writer: &mut W, frame: &T) -> Result<(), ControlError>
where
    T: Serialize,
    W: AsyncWrite + Unpin,
{
    write_frame_with_limit(writer, frame, MAX_FRAME_BYTES).await
}

/// Write one frame under an explicit bound.
///
/// 只在截图类操作的应答上用更宽的上限（`screen_capture` / `screen_region`）；
/// 超限的图片整张拒绝，不截断。
pub async fn write_frame_with_limit<T, W>(
    writer: &mut W,
    frame: &T,
    limit: usize,
) -> Result<(), ControlError>
where
    T: Serialize,
    W: AsyncWrite + Unpin,
{
    let mut bytes = serde_json::to_vec(frame)
        .map_err(|error| ControlError::new(codes::INTERNAL, format!("序列化消息失败：{error}")))?;
    if bytes.len() + 1 > limit {
        return Err(
            ControlError::new(codes::FRAME_TOO_LARGE, "响应超过控制通道的消息上限")
                .with_hint("用 vm_get 逐个读取，或降低截图分辨率"),
        );
    }
    bytes.push(b'\n');
    writer.write_all(&bytes).await.map_err(|error| {
        ControlError::new(
            codes::MANAGER_UNAVAILABLE,
            format!("写入控制通道失败：{error}"),
        )
    })?;
    writer.flush().await.map_err(|error| {
        ControlError::new(
            codes::MANAGER_UNAVAILABLE,
            format!("刷新控制通道失败：{error}"),
        )
    })
}

/// Normalize a self-reported label before display or storage: control characters
/// removed, whitespace collapsed, length bounded in characters (not bytes).
pub fn normalize_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_LABEL_CHARS * 4));
    let mut pending_space = false;
    let mut chars = 0usize;
    for character in raw.chars() {
        if character.is_control() {
            continue;
        }
        if character.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        if chars >= MAX_LABEL_CHARS {
            break;
        }
        out.push(character);
        chars += 1;
    }
    if out.is_empty() {
        "未命名客户端".to_owned()
    } else {
        out
    }
}

/// Which entry point is talking. Stored with the pairing so the manager can show
/// and audit the holder kind without trusting a per-request claim.
pub fn parse_client_kind(raw: &str) -> Option<taovm_domain::ClientKind> {
    match raw {
        "cli" => Some(taovm_domain::ClientKind::Cli),
        "mcp" => Some(taovm_domain::ClientKind::Mcp),
        _ => None,
    }
}

/// Canonical lowercase-hyphenated UUID check for client ids and machine ids.
/// Reusing the domain parser keeps one definition of "canonical".
pub fn canonical_client_id(raw: &str) -> Option<String> {
    let uuid = uuid::Uuid::try_parse(raw).ok()?;
    let canonical = uuid.hyphenated().to_string();
    (canonical == raw).then_some(canonical)
}

/// A 32-byte nonce rendered as 64 hex characters.
pub fn fresh_nonce() -> Result<String, ControlError> {
    let bytes = crate::secret::random_bytes::<32>()?;
    Ok(crate::secret::to_hex(&bytes))
}

/// True when a nonce field has the expected shape. Checked before any HMAC work.
pub fn is_nonce(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|byte| byte.is_ascii_hexdigit())
}
