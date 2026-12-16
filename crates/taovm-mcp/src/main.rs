// @author kongweiguang

//! TaoVM local MCP server (stdio).
//!
//! The process is a protocol adapter, not a second manager: every tool call opens
//! an authenticated connection to the local manager host and runs one existing
//! application use case. That is why it can run without GPUI and why it cannot
//! start a competing manager or write the database directly.
//!
//! Authorization: the MCP server never pairs itself. It presents the local
//! client identity, and an unpaired identity gets `PAIRING_REQUIRED` in the tool
//! text with the one-time steps a human must take. Tool discovery (`tools/list`)
//! is available without authorization because it reveals no machine data; the
//! first actual call is refused.
//!
//! Scope: host facts, machine management, power actions that exist in the use
//! cases, task query/cancel, and capability discovery. Destructive actions, share
//! changes, arbitrary host commands and arbitrary file access are not exposed at
//! all — a call cannot ask for them.
//!
//! stdout carries only MCP frames; diagnostics go to stderr.

use clap::Parser;
use rmcp::{
    ErrorData, RoleServer,
    handler::server::ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorCode,
        Implementation, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
        Tool, ToolAnnotations,
    },
    service::{RequestContext, ServiceExt},
    transport::io::stdio,
};
use serde_json::{Map, Value, json};
use std::{
    path::PathBuf,
    process::ExitCode,
    sync::{Arc, Mutex},
    time::Duration,
};
use taovm_application::CancelToken;
use taovm_control::{
    ClientIdentity, ControlClient, ControlError, ControlOp, LeaseHold, args, codes, identity, pipe,
};

/// Command line flags. `--data-root` and `--client-home` exist so an automated
/// verification run can use its own isolated root; a normal MCP configuration
/// relies on the defaults.
#[derive(Debug, Parser)]
#[command(
    name = "taovm-mcp",
    version,
    about = "TaoVM 本地 MCP 服务（stdio）：经受限本地通道操作管理器"
)]
struct Args {
    /// 数据目录。省略时使用 %LOCALAPPDATA%\TaoVM
    #[arg(long, value_name = "DIR")]
    data_root: Option<PathBuf>,

    /// 客户端身份目录。省略时由 --client-label 派生一个稳定目录
    #[arg(long, value_name = "DIR")]
    client_home: Option<PathBuf>,

    /// 客户端名称（必填，除非给了 --client-home）。每个 MCP 客户端使用不同名称，
    /// 才能分别批准与撤销；名称不参与授权，授权由配对码与密钥决定。
    #[arg(long, value_name = "名称")]
    client_label: Option<String>,

    /// 单个请求时限（毫秒，上限 90000）
    #[arg(long, value_name = "MS", default_value_t = 60_000)]
    timeout_ms: u64,

    /// 兼容 MCP 配置中的 --stdio；stdio 是唯一传输
    #[arg(long)]
    stdio: bool,
}

/// Shared configuration for every tool call.
struct TaovmMcp {
    data_root: PathBuf,
    client_home: PathBuf,
    /// Name of this MCP client. Used when the identity is created and shown to
    /// the user at approval; it never decides authorization.
    client_label: String,
    /// Path-free `--client-*` selector for pairing hints and server instructions.
    identity_selector: String,
    /// Absolute strings that must not appear in a tool result. The MCP result is
    /// copied into an AI transcript, so the data root and this client's identity
    /// directory are replaced with placeholders (see `with_paths_redacted`).
    private_paths: Vec<(String, &'static str)>,
    timeout: Duration,
    /// 当前持有的键鼠写入权。
    ///
    /// 为什么放在服务对象里：`input_claim` 发放的 `lease_token` 是一次性能力，
    /// 一旦写进工具结果就会进到 AI 会话记录里，等于把写入能力永久地写到了日志里。
    /// 所以令牌只保存在本地，后续鼠标/键盘工具自动带上它，调用方看不到也不需要
    /// 传递它。`LeaseHold` 同时把取权连接活住，进程结束时管理器立即释放。
    lease: Arc<Mutex<Option<HeldLease>>>,
}

/// 一次已取得的写入权。丢弃它（或进程退出）就关闭取权连接，管理器随即释放
/// 租约与按住的键。
struct HeldLease {
    token: String,
    machine_id: String,
    /// 字段只用于维持连接存活，从不读取。
    _hold: LeaseHold,
}

impl Clone for TaovmMcp {
    /// rmcp clones the handler for concurrent requests; the configuration is small
    /// and immutable, so cloning the paths keeps one handler per session.
    fn clone(&self) -> Self {
        Self {
            data_root: self.data_root.clone(),
            client_home: self.client_home.clone(),
            client_label: self.client_label.clone(),
            identity_selector: self.identity_selector.clone(),
            private_paths: self.private_paths.clone(),
            timeout: self.timeout,
            lease: self.lease.clone(),
        }
    }
}

impl TaovmMcp {
    /// Resolve defaults once at startup. A missing environment is reported here
    /// instead of failing on the first tool call with a confusing message.
    ///
    /// The identity is resolved through the same helper the pairing CLI uses, so a
    /// named client always gets the same directory in both processes. There is no
    /// shared MCP default: one identity per client is what makes per-client
    /// approval and revocation real.
    fn from_args(args: Args) -> Result<Self, String> {
        let data_root = match args.data_root {
            Some(root) => root,
            None => pipe::default_root().map_err(|error| error.render())?,
        };
        let explicit_home = args.client_home.clone();
        let (client_home, client_label) = identity::resolve_identity_home(
            identity::KIND_MCP,
            explicit_home.clone(),
            args.client_label.as_deref(),
        )
        .map_err(|error| error.render())?;
        // The hint cannot carry a real path: it becomes tool text, which an AI
        // transcript records. An explicit home is therefore shown as a placeholder
        // the user fills from their own MCP configuration.
        let identity_selector = match explicit_home {
            Some(_) => format!(
                "--client-home <该客户端配置中的身份目录> --client-label \"{client_label}\""
            ),
            None => format!("--client-label \"{client_label}\""),
        };
        let mut private_paths = vec![(data_root.display().to_string(), "<数据目录>")];
        if let Ok(canonical) = pipe::canonical_root(&data_root) {
            let text = canonical.display().to_string();
            if !private_paths.iter().any(|(known, _)| *known == text) {
                private_paths.push((text, "<数据目录>"));
            }
        }
        private_paths.push((client_home.display().to_string(), "<客户端身份目录>"));
        Ok(Self {
            data_root,
            client_home,
            client_label,
            identity_selector,
            private_paths,
            timeout: Duration::from_millis(args.timeout_ms.clamp(1, 90_000)),
            lease: Arc::new(Mutex::new(None)),
        })
    }

    /// One tool call: load the local identity, connect, run the operation.
    ///
    /// Identity loading and path canonicalization touch the filesystem, so they
    /// run on the blocking pool; the request itself is async and cancellable.
    /// Every failure is redacted before it becomes a tool result: the error text
    /// is copied into an AI transcript, where this machine's paths are user
    /// context the channel does not reveal anywhere else.
    async fn call(
        &self,
        op: ControlOp,
        arguments: Value,
        cancel: CancelToken,
    ) -> Result<Value, ControlError> {
        let client = self.client().await?;
        client
            .call(op, arguments, cancel)
            .await
            .map_err(|error| self.redact(error))
    }

    /// Build one per-request client from the local identity.
    ///
    /// Identity loading and path canonicalization touch the filesystem, so they
    /// run on the blocking pool. A failure is redacted before it becomes tool text.
    async fn client(&self) -> Result<ControlClient, ControlError> {
        let home = self.client_home.clone();
        let data_root = self.data_root.clone();
        let label = self.client_label.clone();
        let timeout = self.timeout;
        tokio::task::spawn_blocking(move || {
            let identity = ClientIdentity::load_or_create(&identity::IdentityOptions::new(
                home,
                identity::KIND_MCP,
                &label,
            ))?;
            ControlClient::new(&data_root, identity, timeout)
        })
        .await
        .map_err(|error| {
            self.redact(ControlError::new(
                codes::INTERNAL,
                format!("客户端初始化失败：{error}"),
            ))
        })?
        .map_err(|error| self.redact(error))
    }

    /// 取得键鼠写入权，并把一次性令牌留在本进程。
    ///
    /// `hold` 被强制打开：MCP 用取权连接作为租约存活信号，进程崩溃/stdio 结束
    /// 时管理器会立即释放按键。返回的数据里会移除 `lease_token`——它是一次性
    /// 能力，绝不能进入 AI 会话记录。
    async fn claim_lease(
        &self,
        arguments: Value,
        cancel: CancelToken,
    ) -> Result<Value, ControlError> {
        let machine = arguments
            .get("vm_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let client = self.client().await?;
        // `hold` 由 `claim_and_hold` 强制打开：租约的存活信号就是这条连接。
        let (data, hold) = client
            .claim_and_hold(arguments, cancel)
            .await
            .map_err(|error| self.redact(error))?;
        let token = data
            .get("lease_token")
            .and_then(Value::as_str)
            .ok_or_else(|| ControlError::new(codes::INTERNAL, "管理器没有返回写入权令牌"))?
            .to_owned();
        // 同一时间只持有一份写入权：新的取权取代旧的，丢掉旧的连接即释放。
        if let Ok(mut slot) = self.lease.lock() {
            *slot = Some(HeldLease {
                token,
                machine_id: machine,
                _hold: hold,
            });
        }
        Ok(data)
    }

    /// 当前持有的写入权令牌与目标机器。不跨 await 持锁。
    fn held_token(&self, machine_id: &str) -> Option<String> {
        self.lease.lock().ok().and_then(|slot| {
            slot.as_ref().and_then(|lease| {
                if lease.machine_id == machine_id {
                    Some(lease.token.clone())
                } else {
                    None
                }
            })
        })
    }

    /// 交回写入权：先尽力在管理器侧显式释放，再丢掉持有连接。
    ///
    /// 顺序不能反：先丢掉连接就只能靠服务端感知断开，用户看到的是“已释放”
    /// 但没有任何安装路径的确认。两者都做，任一失败都仍会回到安全状态。
    async fn release_lease(&self) -> Result<Value, ControlError> {
        let (token, machine) = self
            .lease
            .lock()
            .ok()
            .and_then(|slot| {
                slot.as_ref()
                    .map(|lease| (lease.token.clone(), lease.machine_id.clone()))
            })
            .ok_or_else(|| {
                ControlError::new(codes::WRITER_LEASE_REQUIRED, "当前没有持有写入权")
                    .with_hint("先 screen_capture 或 screen_region 取帧并 input_claim；本服务不保留其他实例的令牌")
            })?;
        let result = self
            .call(
                ControlOp::InputRelease,
                json!({"vm_id": machine, "lease_token": token}),
                CancelToken::new(),
            )
            .await;
        if let Ok(mut slot) = self.lease.lock() {
            *slot = None;
        }
        result
    }

    /// Remove this process's absolute host paths from a tool result.
    ///
    /// The manager's machine views already withhold paths; this closes the text
    /// channel left by pairing/identity errors. Only the exact strings this client
    /// knows are replaced, so the message keeps its meaning without leaking a
    /// directory layout into an AI transcript.
    fn redact(&self, error: ControlError) -> ControlError {
        error.with_paths_redacted(&self.private_paths)
    }

    /// Directory that owns this client's identity (used by the process lock).
    fn identity_home(&self) -> &std::path::Path {
        &self.client_home
    }

    /// Pairing command for this server's identity, without host paths.
    ///
    /// The data root is deliberately not printed: it is already in the MCP
    /// configuration the user wrote, and repeating it would put an absolute path
    /// into every AI-visible refusal. The selector names the exact identity so the
    /// pairing CLI cannot create a second, unrelated one.
    fn pair_hint(&self) -> String {
        format!(
            "taovm-cli pair --kind mcp {}（--data-root 使用本 MCP 配置中的同一目录）",
            self.identity_selector
        )
    }
}

/// Build the advertised tool catalogue from the one shared operation list.
///
/// Deriving names, descriptions and schemas from `ControlOp` keeps discovery and
/// dispatch in step: a tool cannot appear here without an operation to route it,
/// and a new operation cannot be routable without being advertised.
fn tool_catalog() -> Vec<Tool> {
    let mut tools = Vec::with_capacity(ControlOp::ALL.len());
    for op in ControlOp::ALL {
        let annotations = ToolAnnotations::new()
            .read_only(op.is_read_only())
            .destructive(false)
            .idempotent(matches!(
                op,
                ControlOp::HostInfo
                    | ControlOp::HostCapabilities
                    | ControlOp::ControlStatus
                    | ControlOp::VmList
                    | ControlOp::VmGet
                    | ControlOp::VmMetrics
                    | ControlOp::TaskList
                    | ControlOp::TaskGet
                    | ControlOp::ImageList
                    | ControlOp::InstallStatus
                    | ControlOp::RuntimeList
                    | ControlOp::NetworkGet
                    | ControlOp::ToolsStatus
                    | ControlOp::VmLogs
                    | ControlOp::VmDiagnose
                    // 状态读取可重复；截图不可：每次调用都可能返回新的一帧，
                    // 把旧帧序号当成“同一次调用”会让 AI 拿过期坐标去点击。
                    | ControlOp::ScreenState
                    | ControlOp::SnapshotList
                    // P16：终端状态与输出只读，可重复读取；提交/写入/关闭不可重复。
                    | ControlOp::TerminalRead
                    // 来宾受控根目录列举与分块读取只读可重复；写入/上传/移动不可重复。
                    | ControlOp::FileList
                    | ControlOp::FileRead
                    | ControlOp::FileDownload
                    | ControlOp::RemoteLoginStatus
                    | ControlOp::RemoteLoginVerify
            ))
            .open_world(false);
        let tool = Tool::new(op.wire(), tool_description(op), tool_schema(op))
            .with_annotations(annotations);
        tools.push(tool);
    }
    tools
}

/// Tool description: what it does plus the boundary that matters to the caller.
fn tool_description(op: ControlOp) -> String {
    let boundary = match op {
        ControlOp::HostCapabilities => {
            "。只读系统探测，可能耗时数秒；同一时间只允许一次。取消会中止探测。报告不返回宿主绝对路径：PowerShell 只留文件名，数据卷与 Vulkan 清单用占位符或末级名称。"
        }
        ControlOp::VmStart => {
            "。启动由用例的真实预检决定：缺少运行时、安装介质或 Ready 证据时返回结构化拒绝，不会伪造运行状态。"
        }
        ControlOp::VmStop | ControlOp::VmPause | ControlOp::VmResume => {
            "。没有运行会话时返回 INVALID_STATE；引擎不可用时返回结构化不可用。"
        }
        ControlOp::VmRestart => {
            "。只在已确认运行的受控会话内做来宾内复位，保持同一进程与代次；不是 stop+start。未运行、未确认会话或用户接管时拒绝，失败保持运行状态并返回引擎原因。"
        }
        ControlOp::RuntimeList => {
            "。只读；只列出已登记运行时的身份/版本/哈希/验证状态，不含宿主目录、可执行文件路径，也不导入或切换运行时。"
        }
        ControlOp::NetworkGet => {
            "。只读；返回网络模式、配置转发与本次启动的转发事实（confirmed/observed 等）；桥接网卡名隐藏，不返回宿主路径，不修改配置。"
        }
        ControlOp::ToolsStatus => {
            "。只读；返回互通快照的连接/协商能力/阻断/引导与执行面、文件面状态；不含配对码、密钥、指纹、会话标识或宿主路径，不开启配对或重连。"
        }
        ControlOp::VmLogs => {
            "。只读；只返回已脱敏的稳定活动类型/标签/结果码与时间，不含原始错误、路径、命令或凭据。"
        }
        ControlOp::VmDiagnose => {
            "。只读聚合：机器摘要、引擎/存储诊断、运行时状态、真实资源采样、互通、网络/转发与最近活动。单个子项读取失败以结构化错误显示；不启动探测或改变状态。"
        }
        ControlOp::VmUpdate => {
            "。共享目录、固件、删除与缩小磁盘不在此接口范围：这些动作需要用户在管理器中单独确认。"
        }
        ControlOp::VmMetrics => {
            "。只读；返回最近一次真实采样（pid、CPU 单核百分比、内存、磁盘 I/O 与年龄）。没有已核实会话时 `available=false` 并在 `reason` 说明原因，不返回 0 或旧值。采样只在工作台窗口打开时进行（前台 1 秒、后台 5 秒），窗口关闭即停止；本工具不会为查询临时启动采样。首个 CPU 采样点没有区间时 `cpu_percent` 为 null。"
        }
        ControlOp::TaskCancel => "。记录取消意图；执行器在安全检查点停止，不会强杀进程。",
        ControlOp::ImageList => {
            "。只读；不返回宿主文件路径。导入、重定位、重新校验与移除在管理器镜像库中完成。"
        }
        ControlOp::InstallStatus => {
            "。只读；仅 macOS ARM64 进入 P09 恢复阶段，其他系统返回 `TAOVM_APP_RESTORE_PREFLIGHT_FAILED` 并给出实际系统，不伪造“尚未准备”。控制接口不提供 install_start：安装必须先由用户在机器页面逐项确认授权。"
        }
        ControlOp::ScreenState => {
            "。只读：会话代次、启动代次、画面尺寸、帧年龄、`absolute_pointer`、`taken_over`（用户接管）与当前写入权持有者。画面来自正在工作的唯一 QMP `screendump` 单帧；`verified_guest_pixels` 在有真机证据前恒为 false。"
        }
        ControlOp::ScreenCapture => {
            "。返回一张 PNG 与它的帧标记（会话/序号/尺寸/年龄）。不另开 QMP，不推流；拿不到新帧时返回 `SCREEN_STALE`（可重试）。像素进入工具结果一次，不写入文本或日志；下一步必须用该 `frame_seq` 取权后才能输入。"
        }
        ControlOp::ScreenRegion => {
            "。按原图像素坐标取矩形区域（x/y/width/height），权限、会话、帧下界、过期与取帧限流和 `screen_capture` 相同。宽高为 0、坐标相加溢出或超出原图时明确拒绝（INVALID_REQUEST），不裁切、不缩放。PNG 只含所选区域（尺寸等于 region.width x region.height）；应答 `frame` 仍是完整原图标记，用它的 `frame_seq` 取权；`mouse_*` 等输入坐标仍是原图像素，局部图 (rx, ry) 对应原图 (region.x+rx, region.y+ry)。"
        }
        ControlOp::InputClaim => {
            "。同一台机器同一时间只允许一个客户端写入；多个客户端可同时观察。租约绑定会话/启动代次/屏幕/尺寸/帧序号，发送前会重新校验。令牌由本服务保存，不写入工具结果；进程退出或连接断开时管理器立即释放按住的键。"
        }
        ControlOp::InputRelease => {
            "。主动交回写入权并释放按住的键；用户接管后仍然允许。没有持有写入权时返回“无可撤销租约”，不算失败。"
        }
        ControlOp::MouseMove
        | ControlOp::MouseClick
        | ControlOp::MouseDrag
        | ControlOp::Scroll
        | ControlOp::KeyPress
        | ControlOp::Hotkey => {
            "。必须先用 `screen_capture` 或 `screen_region` 取帧并用该原图帧的 `frame_seq` 调 `input_claim` 取权；坐标是原图像素（局部图 (rx, ry) 对应原图 (region.x+rx, region.y+ry)）。发送前控制面会重采一帧并比对像素校验和：画面未变时命令会被重绑到新帧序号，画面变了则返回 `SCREEN_STALE`。失败不会被自动重试：一次点击重放会变成双击。被拒绝、接管或超时会撤销写入权并释放按键，届时需重新截图取权。"
        }
        ControlOp::SnapshotList => {
            "。只读；返回可创建性、阻断项与下一步、磁盘上的清单（含未完成/损坏）、当前复制阶段与 `last_run` 终态。`running` 与 `last_run` 由同一次登记表读取成对返回；`entries[].warnings` 是“已发布但辅助步骤失败”的告警，条目仍可用，建议用 `snapshot_verify` 复核。`last_run` 是本进程事实（`persisted=false`）：一致性/安装/锁/数量门禁拒绝时磁盘上没有记录，只能由它回答。不含宿主路径；恢复、删除、克隆与迁移不在接口范围内。"
        }
        ControlOp::SnapshotCreate => {
            "。受理后立即返回，`accepted=true` 只代表已受理：整盘复制在后台进行，必须用 snapshot_list 查 `running`、`last_run` 与磁盘上的真实状态。`retry_of` 只能指向未完成条目，已发布的快照不会被覆盖。接管/禁用/撤销会停掉已受理的复制；断开连接不会。"
        }
        ControlOp::SnapshotCancel => {
            "。只取消**同一客户端受理、且调用方刚观察到的那一次**任务，且只设置取消意图：复制在下一个块边界停下，已写入的未完成内容保留供用户重试。另一客户端受理或工作台发起的任务返回 NOT_PERMITTED；观察之后运行已换代（旧 `task_id`）返回可重试的 `TAOVM_APP_INVALID_STATE`，不会取消下一次任务。它是唯一的停止类动作，在用户接管期间仍然允许。"
        }
        ControlOp::VmClone => {
            "。必须显式传 `confirm=true`。只从已通过显式校验的快照克隆；新机器使用新 UUID 与独立复制的新文件，不继承宿主授权/凭据/端口/共享目录。原机与原快照不会被修改；就地恢复与覆盖不在接口范围。受理后返回 `task`，必须用 snapshot_list 查 `last_run`（成功时 `target_machine_id` 指向新机器）。"
        }
        ControlOp::AppList => {
            "。只读；返回 bundle、名称、运行状态、分组归属与展示情况，不返回图标字节、可执行路径、命令或宿主目录。`adapter=fixture` 表示隔离测试夹具，`verified=false` 表示没有真实助手证据。"
        }
        ControlOp::AppLaunch => {
            "。`status=accepted/presented/focused` 只描述宿主窗口：`accepted` 表示请求已受理（快速启动只在来宾桌面激活时也停在 `accepted`，此时没有 `presentation`）；有宿主窗口请求时 `presentation.status` 说明工作台是否已确认展示（`queued`/`dispatching`/`presented`/`focused`/`expired`/`failed`），`step`/`launched` 说明来宾里是否真的启动了应用。已有窗口时复用，不会重复启动，也不会主动抢焦点（最多返回 `presented`）；需要置前请显式 `window_focus`。请求可为工作台未选中的虚拟机在后台建窗，不改变机器选择。宿主快捷方式的用户在 .lnk 上仍需点击确认，与本工具无关。参数不接受路径、命令或启动参数。"
        }
        ControlOp::AppAttach => {
            "。只附着已在来宾中运行的应用窗口；应用未运行时返回 `TAOVM_APP_NOT_FOUND` 并提示改用 `app_launch`，不会为了附着而启动新进程。`status` 语义与 `app_launch` 相同。"
        }
        ControlOp::WindowList => {
            "。只读；每个窗口带 `presentation`（queued/dispatching/presented/focused/failed/expired/cancelled），它是工作台主线程的真实回报而不是控制面推测。`focused`/`input_ready` 才是输入焦点状态。"
        }
        ControlOp::WindowFocus => {
            "。只聚焦已存在的宿主窗口并交接输入焦点；宿主窗口不在工作台会话中时返回 `TAOVM_APP_INVALID_STATE`，不会为了“聚焦”新建窗口。首帧到达前返回 `presented`（窗口已置前但输入未交接）。用户接管期间该工具被拒绝，读取仍可用。"
        }
        ControlOp::GuestExec => {
            "。结构化请求（程序 + 参数，不经 shell）；只执行宿主允许列表里的来宾普通账户程序，不提权、不在宿主执行。`accepted` 只表示已受理，`result.succeeded` 才是执行成功；`wait_ms` 到期仍未结束仍只返回已受理，用 `terminal_read` 继续。"
        }
        ControlOp::TerminalCreate => {
            "。创建终端模式（可写 stdin）的结构化程序；只在来宾普通账户下执行，不在宿主执行、不提权。`accepted` 只表示已受理，用 `terminal_read` 读输出与最终状态。"
        }
        ControlOp::TerminalWrite => {
            "。只能写自己创建的终端；单次最多 8 KiB，整体受策略上限约束。写入受理不等于进程已读取。"
        }
        ControlOp::TerminalRead => {
            "。只读；带 `terminal` 读增量输出与状态，省略 `terminal` 列出当前终端与最近审计（已脱敏）。任何已配对客户端都可观察；用户接管期间仍可用。"
        }
        ControlOp::TerminalClose => {
            "。只能关闭/取消自己创建的终端；取消动作入队由来宾停掉进程，需用 `terminal_read` 确认终态。"
        }
        ControlOp::FileList => {
            "。只读；输入只有来宾配置里的根标识与根内相对路径，绝不接受宿主路径；不返回任何宿主绝对路径。来宾未显式授权的根返回 `file_root_denied`。"
        }
        ControlOp::FileRead | ControlOp::FileDownload => {
            "。只读；每次最多读取 16 KiB，返回 `data_base64`、`chunk_sha256`、`next_offset` 与 `eof`；按 `next_offset` 继续。不接收宿主路径，也不把宿主共享目录当来宾文件系统。"
        }
        ControlOp::FileWrite => {
            "。单块原子写入（编码前最多 16 KiB），默认不覆盖既有文件；根必须由来宾显式授予 `read_write`。`sha256` 不符时来宾拒绝提交。"
        }
        ControlOp::FileUpload => {
            "。分块上传：每块编码前最多 16 KiB，按 `offset` 顺序发送，最后一块 `finish=true` 并带 `sha256` 时校验并原子提交；省略 `upload_id` 创建会话，后续块必须复用同一 `upload_id`。不接受宿主源路径。"
        }
        ControlOp::FileMove => {
            "。只在同一个来宾授权根内移动普通文件，不能跨根、不能跟随链接或硬链接；默认不覆盖目标（显式 `overwrite=true` 才替换）。"
        }
        _ => "",
    };
    format!("{}{boundary}", op.summary())
}

/// JSON schema for one tool. Empty object for the no-argument operations; the
/// field shapes follow the `args` module used by the CLI.
fn tool_schema(op: ControlOp) -> Map<String, Value> {
    let vm_id = json!({
        "type": "string",
        "description": "虚拟机标识（vm_list 输出的 UUID）"
    });
    // 键鼠共用的字段定义：会话与帧序号都是必填，因为一组坐标只对特定的一帧有意义。
    let session = json!({
        "type": "integer",
        "minimum": 1,
        "description": "控制台会话代次（screen_state 的 session）"
    });
    let frame_seq = json!({
        "type": "integer",
        "minimum": 1,
        "description": "刚截图的帧序号（screen_capture/screen_region 的 frame.seq，均为完整原图）；旧帧会被拒绝"
    });
    let coordinate = json!({
        "type": "integer",
        "minimum": 0,
        "description": "帧的像素坐标，原点在左上角"
    });
    let button = json!({
        "type": "string",
        "enum": ["left", "middle", "right"],
        "description": "省略时是左键"
    });
    let named_key = json!({
        "type": "string",
        "enum": [
            "return", "escape", "tab", "backspace",
            "arrow_up", "arrow_down", "arrow_left", "arrow_right"
        ]
    });
    let object = |properties: Value, required: Value| -> Map<String, Value> {
        let mut schema = Map::new();
        schema.insert("type".to_owned(), json!("object"));
        schema.insert("properties".to_owned(), properties);
        schema.insert("required".to_owned(), required);
        schema.insert("additionalProperties".to_owned(), json!(false));
        schema
    };
    match op {
        ControlOp::HostInfo
        | ControlOp::HostCapabilities
        | ControlOp::ControlStatus
        | ControlOp::VmList => object(json!({}), json!([])),
        ControlOp::VmGet | ControlOp::VmPause | ControlOp::VmResume | ControlOp::VmMetrics => {
            object(json!({"vm_id": vm_id}), json!(["vm_id"]))
        }
        ControlOp::VmRestart => object(
            json!({
                "vm_id": vm_id,
                "expected_generation": {"type": "integer", "minimum": 0, "description": "省略时使用当前会话代次；不一致会被拒绝"},
            }),
            json!(["vm_id"]),
        ),
        ControlOp::RuntimeList => object(json!({}), json!([])),
        ControlOp::NetworkGet
        | ControlOp::ToolsStatus
        | ControlOp::VmLogs
        | ControlOp::VmDiagnose
        | ControlOp::RemoteLoginStatus
        | ControlOp::RemoteLoginVerify => object(json!({"vm_id": vm_id}), json!(["vm_id"])),
        ControlOp::RemoteLoginEnable | ControlOp::RemoteLoginDisable => object(
            json!({
                "vm_id": vm_id,
                "persistence": {"type": "string", "enum": ["persistent", "temporary"]},
            }),
            json!(["vm_id"]),
        ),
        ControlOp::VmCreate => object(
            json!({
                "name": {"type": "string", "description": "名称，1 至 64 个字符，重名会被拒绝"},
                "guest_family": {"type": "string", "enum": ["macos", "windows", "linux"]},
                "guest_arch": {"type": "string", "enum": ["aarch64", "x86_64"], "description": "省略时 macOS 为 aarch64，其余为 x86_64"},
                "description": {"type": "string"},
                "cpu_count": {"type": "integer", "minimum": 1, "maximum": 64},
                "memory_mib": {"type": "integer", "minimum": 512, "maximum": 1048576},
                "disk_gib": {"type": "integer", "minimum": 8, "maximum": 16384},
            }),
            json!(["name", "guest_family"]),
        ),
        ControlOp::VmUpdate => object(
            json!({
                "vm_id": vm_id,
                "expected_revision": {"type": "integer", "minimum": 1, "description": "省略时读取当前修订，仍由用例校验"},
                "name": {"type": "string"},
                "description": {"type": "string"},
                "cpu_count": {"type": "integer", "minimum": 1, "maximum": 64},
                "memory_mib": {"type": "integer", "minimum": 512, "maximum": 1048576},
                "disk_gib": {"type": "integer", "minimum": 8, "maximum": 16384, "description": "只允许增大；缩小需用户在管理器中确认"},
            }),
            json!(["vm_id"]),
        ),
        ControlOp::VmStart => object(
            json!({
                "vm_id": vm_id,
                "expected_revision": {"type": "integer", "minimum": 1},
            }),
            json!(["vm_id"]),
        ),
        ControlOp::VmStop => object(
            json!({
                "vm_id": vm_id,
                "expected_generation": {"type": "integer", "minimum": 0, "description": "省略时使用当前会话代次"},
            }),
            json!(["vm_id"]),
        ),
        ControlOp::TaskList => object(
            json!({"vm_id": {"type": "string", "description": "只列该虚拟机的任务；省略时列出全部"}}),
            json!([]),
        ),
        ControlOp::TaskGet => object(
            json!({"vm_id": vm_id, "task_id": {"type": "string", "description": "任务标识（task_list 输出）"}}),
            json!(["vm_id", "task_id"]),
        ),
        ControlOp::TaskCancel => object(
            json!({
                "vm_id": vm_id,
                "task_id": {"type": "string"},
                "expected_revision": {"type": "integer", "minimum": 1},
            }),
            json!(["vm_id", "task_id"]),
        ),
        ControlOp::ImageList => object(json!({}), json!([])),
        ControlOp::InstallStatus => object(json!({"vm_id": vm_id}), json!(["vm_id"])),
        ControlOp::ScreenState => object(json!({"vm_id": vm_id}), json!(["vm_id"])),
        ControlOp::ScreenCapture => object(
            json!({
                "vm_id": vm_id,
                "expect_session": {"type": "integer", "minimum": 1, "description": "省略时使用当前会话；不一致会被拒绝"},
                "expect_generation": {"type": "integer", "minimum": 0, "description": "省略时使用机器记录里的启动代次"},
                "after_frame": {"type": "integer", "minimum": 0, "description": "只接受序号大于该值的帧；省略时以当前帧为下界，即“给我一张比现在新的图”"},
                "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 5000, "description": "等待新帧的上限，默认 1500"},
            }),
            json!(["vm_id"]),
        ),
        ControlOp::ScreenRegion => object(
            json!({
                "vm_id": vm_id,
                "x": coordinate,
                "y": coordinate,
                "width": {"type": "integer", "minimum": 1, "description": "区域宽度（原图像素，必须 > 0 且完整落在原图内）"},
                "height": {"type": "integer", "minimum": 1, "description": "区域高度（原图像素，必须 > 0 且完整落在原图内）"},
                "expect_session": {"type": "integer", "minimum": 1, "description": "省略时使用当前会话；不一致会被拒绝"},
                "expect_generation": {"type": "integer", "minimum": 0, "description": "省略时使用机器记录里的启动代次"},
                "after_frame": {"type": "integer", "minimum": 0, "description": "只接受序号大于该值的帧；省略时以当前帧为下界"},
                "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 5000, "description": "等待新帧的上限，默认 1500"},
            }),
            json!(["vm_id", "x", "y", "width", "height"]),
        ),
        ControlOp::InputClaim => object(
            json!({
                "vm_id": vm_id,
                "frame_seq": frame_seq,
                "expect_session": {"type": "integer", "minimum": 1},
                "expect_generation": {"type": "integer", "minimum": 0},
            }),
            json!(["vm_id", "frame_seq"]),
        ),
        ControlOp::InputRelease => object(json!({"vm_id": vm_id}), json!(["vm_id"])),
        ControlOp::MouseMove => object(
            json!({"vm_id": vm_id, "session": session, "frame_seq": frame_seq, "x": coordinate, "y": coordinate}),
            json!(["vm_id", "session", "frame_seq", "x", "y"]),
        ),
        ControlOp::MouseClick => object(
            json!({
                "vm_id": vm_id,
                "session": session,
                "frame_seq": frame_seq,
                "x": coordinate,
                "y": coordinate,
                "button": button,
            }),
            json!(["vm_id", "session", "frame_seq", "x", "y"]),
        ),
        ControlOp::MouseDrag => object(
            json!({
                "vm_id": vm_id,
                "session": session,
                "frame_seq": frame_seq,
                "from_x": coordinate,
                "from_y": coordinate,
                "to_x": coordinate,
                "to_y": coordinate,
                "button": button,
            }),
            json!([
                "vm_id",
                "session",
                "frame_seq",
                "from_x",
                "from_y",
                "to_x",
                "to_y"
            ]),
        ),
        ControlOp::Scroll => object(
            json!({
                "vm_id": vm_id,
                "session": session,
                "frame_seq": frame_seq,
                "notches": {"type": "integer", "minimum": -10, "maximum": 10, "description": "正值向下/向后，不允许 0"},
            }),
            json!(["vm_id", "session", "frame_seq", "notches"]),
        ),
        ControlOp::KeyPress => object(
            json!({"vm_id": vm_id, "session": session, "frame_seq": frame_seq, "key": named_key}),
            json!(["vm_id", "session", "frame_seq", "key"]),
        ),
        ControlOp::Hotkey => object(
            json!({
                "vm_id": vm_id,
                "session": session,
                "frame_seq": frame_seq,
                "modifiers": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 3,
                    "items": {"type": "string", "enum": ["ctrl", "alt", "shift", "meta"]},
                    "description": "按顺序按下、逆序抬起；不允许重复"
                },
                "key": {"type": "string", "description": "单个可打印 ASCII 字符，或 return/escape/tab/backspace/arrow_*"},
            }),
            json!(["vm_id", "session", "frame_seq", "modifiers", "key"]),
        ),
        ControlOp::SnapshotList => object(json!({"vm_id": vm_id}), json!(["vm_id"])),
        ControlOp::SnapshotCreate => object(
            json!({
                "vm_id": vm_id,
                "label": {"type": "string", "maxLength": 60, "description": "名称；省略时按已有条目数生成。只用于展示，不进入目录名"},
                "retry_of": {"type": "string", "description": "要重试的未完成快照标识（snapshot_list 输出的 snapshot_id）；已完成条目会被拒绝"},
            }),
            json!(["vm_id"]),
        ),
        ControlOp::SnapshotCancel => object(json!({"vm_id": vm_id}), json!(["vm_id"])),
        ControlOp::VmClone => object(
            json!({
                "vm_id": vm_id,
                "snapshot_id": {"type": "string", "description": "要克隆的快照标识（snapshot_list 输出的 snapshot_id）；必须已通过显式校验"},
                "name": {"type": "string", "maxLength": 60, "description": "新机器名称；省略时按“<原名称> 副本”生成唯一名称"},
                "confirm": {"type": "boolean", "description": "必须为 true：会写入一张新的整盘副本并创建一台新虚拟机"},
            }),
            json!(["vm_id", "snapshot_id", "confirm"]),
        ),
        ControlOp::AppList => object(
            json!({
                "vm_id": vm_id,
                "refresh": {"type": "boolean", "description": "true 时重新读取一次应用目录（有界读取；不改布局、不启动应用）"},
            }),
            json!(["vm_id"]),
        ),
        ControlOp::AppLaunch => object(
            json!({
                "vm_id": vm_id,
                "bundle": {"type": "string", "description": "反向域名形式的 bundle id，例如 com.apple.Safari"},
                "mode": {
                    "type": "string",
                    "enum": ["quick_launch", "detached_window"],
                    "description": "省略时 quick_launch（只在来宾桌面激活）；detached_window 需要工作台创建宿主窗口"
                },
                "expect_generation": {"type": "integer", "minimum": 0, "description": "省略时使用当前启动代次；不一致会被拒绝"},
                "wait_ms": {"type": "integer", "minimum": 0, "maximum": 10000, "description": "等待工作台确认展示的上限，默认 2500；超时返回 accepted"},
            }),
            json!(["vm_id", "bundle"]),
        ),
        ControlOp::AppAttach => object(
            json!({
                "vm_id": vm_id,
                "bundle": {"type": "string", "description": "已在来宾中运行的应用 bundle id"},
                "expect_generation": {"type": "integer", "minimum": 0},
                "wait_ms": {"type": "integer", "minimum": 0, "maximum": 10000},
            }),
            json!(["vm_id", "bundle"]),
        ),
        ControlOp::WindowList => object(json!({"vm_id": vm_id}), json!(["vm_id"])),
        ControlOp::WindowFocus => object(
            json!({
                "vm_id": vm_id,
                "window_key": {"type": "integer", "minimum": 1, "description": "window_list 输出的窗口键"},
                "expect_generation": {"type": "integer", "minimum": 0},
                "wait_ms": {"type": "integer", "minimum": 0, "maximum": 10000},
            }),
            json!(["vm_id", "window_key"]),
        ),
        ControlOp::GuestExec | ControlOp::TerminalCreate => object(
            json!({
                "vm_id": vm_id,
                "program": {"type": "string", "description": "程序名或绝对路径；必须在宿主允许列表内，不经过 shell"},
                "args": {"type": "array", "maxItems": 64, "items": {"type": "string"}, "description": "逐项参数，不做 shell 展开"},
                "cwd": {"type": "string", "description": "绝对工作目录（可选）"},
                "env": {"type": "array", "maxItems": 16, "items": {"type": "string"}, "description": "只传名字的来宾环境变量（可选）"},
                "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 600000},
                "max_output_bytes": {"type": "integer", "minimum": 1, "maximum": 262144},
                "label": {"type": "string", "maxLength": 64, "description": "展示与审计标签（进入审计前脱敏）"},
                "request_id": {"type": "string", "description": "幂等键（UUID）；同键同请求返回同一终端"},
                "wait_ms": {"type": "integer", "minimum": 0, "maximum": 15000, "description": "最多等待结果多少毫秒（0=只受理）；到期仍是已受理"},
            }),
            json!(["vm_id", "program"]),
        ),
        ControlOp::TerminalWrite => object(
            json!({
                "vm_id": vm_id,
                "terminal": {"type": "string", "description": "terminal_create 返回的终端 UUID"},
                "data": {"type": "string", "description": "UTF-8 文本，单次最多 8192 字节"},
            }),
            json!(["vm_id", "terminal", "data"]),
        ),
        ControlOp::TerminalRead => object(
            json!({
                "vm_id": vm_id,
                "terminal": {"type": "string", "description": "省略时列出终端与最近审计"},
                "after_seq": {"type": "integer", "minimum": 0, "description": "从上一次 next_seq 之后继续读"},
                "max_chunks": {"type": "integer", "minimum": 1, "maximum": 2, "description": "本次最多返回分块数，默认 1"},
            }),
            json!(["vm_id"]),
        ),
        ControlOp::TerminalClose => object(
            json!({
                "vm_id": vm_id,
                "terminal": {"type": "string", "description": "要关闭/取消的终端 UUID"},
            }),
            json!(["vm_id", "terminal"]),
        ),
        ControlOp::FileList => object(
            json!({
                "vm_id": vm_id,
                "root": {"type": "string", "maxLength": 32, "description": "来宾 Tools 显式授权的根标识（非宿主路径）"},
                "path": {"type": "string", "maxLength": 4096, "description": "根内相对目录；省略表示根本身"},
                "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 60000},
            }),
            json!(["vm_id", "root"]),
        ),
        ControlOp::FileRead | ControlOp::FileDownload => object(
            json!({
                "vm_id": vm_id,
                "root": {"type": "string", "maxLength": 32, "description": "来宾显式授权根标识"},
                "path": {"type": "string", "maxLength": 4096, "description": "根内相对路径"},
                "offset": {"type": "integer", "minimum": 0, "description": "起始字节偏移；省略为 0"},
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": 16384, "description": "单次最多返回字节数，上限 16 KiB"},
                "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 60000},
            }),
            json!(["vm_id", "root", "path"]),
        ),
        ControlOp::FileWrite => object(
            json!({
                "vm_id": vm_id,
                "root": {"type": "string", "maxLength": 32, "description": "来宾显式授权且可写的根标识"},
                "path": {"type": "string", "maxLength": 4096, "description": "根内相对路径"},
                "data_base64": {"type": "string", "maxLength": 21848, "description": "标准 base64 内容，编码前最多 16 KiB"},
                "overwrite": {"type": "boolean", "description": "省略 false；仅在显式为 true 时替换既有文件"},
                "sha256": {"type": "string", "description": "可选完整内容 SHA-256（64 位十六进制）；不符时拒绝提交"},
                "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 60000},
            }),
            json!(["vm_id", "root", "path", "data_base64"]),
        ),
        ControlOp::FileUpload => object(
            json!({
                "vm_id": vm_id,
                "root": {"type": "string", "maxLength": 32, "description": "来宾显式授权且可写的根标识"},
                "path": {"type": "string", "maxLength": 4096, "description": "根内相对路径"},
                "upload_id": {"type": "string", "description": "首块省略；后续块复用应答返回的 upload_id"},
                "offset": {"type": "integer", "minimum": 0, "description": "期望已接收字节数；首块为 0"},
                "data_base64": {"type": "string", "maxLength": 21848, "description": "标准 base64 分块，编码前最多 16 KiB"},
                "finish": {"type": "boolean", "description": "本块是否结束并提交；省略时首块自动提交"},
                "overwrite": {"type": "boolean", "description": "省略 false"},
                "sha256": {"type": "string", "description": "结束块可带完整内容 SHA-256"},
                "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 60000},
            }),
            json!(["vm_id", "root", "path", "data_base64"]),
        ),
        ControlOp::FileMove => object(
            json!({
                "vm_id": vm_id,
                "root": {"type": "string", "maxLength": 32, "description": "来宾显式授权且可写的根标识"},
                "from": {"type": "string", "maxLength": 4096, "description": "源相对路径"},
                "to": {"type": "string", "maxLength": 4096, "description": "目标相对路径"},
                "overwrite": {"type": "boolean", "description": "省略 false"},
                "timeout_ms": {"type": "integer", "minimum": 1, "maximum": 60000},
            }),
            json!(["vm_id", "root", "from", "to"]),
        ),
    }
}

/// Uniform success envelope. Both the text block (what MCP clients render) and
/// `structuredContent` carry the same answer so an automation client does not have
/// to parse prose.
fn success_result(data: Value) -> CallToolResult {
    let text = serde_json::to_string_pretty(&json!({"ok": true, "data": data}))
        .unwrap_or_else(|_| "{\"ok\":true}".to_owned());
    let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
    result.structured_content = Some(json!({"ok": true, "data": data}));
    result
}

/// Uniform failure envelope: the tool ran and was refused, so the caller sees the
/// code, the message and the next step instead of an opaque protocol error.
fn error_result(error: &ControlError) -> CallToolResult {
    let mut text = format!("{}: {}", error.code(), error.message());
    if let Some(hint) = error.hint() {
        text.push_str(&format!("\n处理建议：{hint}"));
    }
    let mut result = CallToolResult::error(vec![ContentBlock::text(text)]);
    result.structured_content = Some(json!({
        "ok": false,
        "error": {
            "code": error.code(),
            "message": error.message(),
            "hint": error.hint(),
            "retryable": error.is_retryable(),
        }
    }));
    result
}

impl ServerHandler for TaovmMcp {
    /// Advertise tools only. Resources, prompts and sampling are not implemented,
    /// and the instructions state the current engine boundary up front so a client
    /// does not discover it by failing.
    fn get_info(&self) -> ServerConfig {
        let pair_hint = self.pair_hint();
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("taovm", env!("CARGO_PKG_VERSION")))
            .with_instructions(format!(
                "TaoVM 本地 MCP：虚拟机配置管理、电源请求、任务查询、镜像库与安装状态（只读）、屏幕观察与键鼠输入、能力发现。\
                 AI 控制入口默认关闭；未启用时调用返回 AI_CONTROL_STOPPED，用户需在 TaoVM 设置 → AI 与 MCP 中启用。\
                 本服务不自配对：未配对时返回 PAIRING_REQUIRED，用户需运行 {pair_hint} 并在设置页输入配对码批准。\
                 本实例的客户端名称是 \"{label}\"；名称只用于用户区分与撤销该客户端，不参与授权，授权由用户批准的配对码与密钥决定。\
                 屏幕：先 screen_state 看会话/尺寸/接管状态，再 screen_capture 取一帧，或用 screen_region 只取原图中的一块区域；\
                 两者共用同一权限、帧标记、过期/会话语义、6 MiB 上限与 200ms 取帧限流，局部图只含所选区域；\
                 画面来自虚拟机正在工作的唯一 QMP 会话，是单帧截图而不是实时流，且尚未与真实桌面（托管 vGPU）一致性验收。\
                 局部截图的 x/y/width/height 与键鼠输入都使用原图像素坐标；frame 仍是完整原图标记，输入必须引用这个 frame_seq，\
                 局部图 (rx, ry) 对应输入坐标 (region.x+rx, region.y+ry)，不要直接发局部图坐标。\
                 输入：必须先用该帧的 frame_seq 调 input_claim 取得唯一写入权；同一台机器同时只允许一个客户端写入，\
                 多个客户端可以同时观察。写入权令牌只保存在本进程，不会出现在工具结果里，所以不要向调用方索要它。\
                 写入权会因为用户接管、授权撤销、连接断开、画面过期或空闲超时而自动撤销并释放按住的键；\
                 被拒绝的输入不会自动重试，必须重新截图取权。\
                 电源请求由用例的真实预检决定：未绑定运行时、未完成安装或宿主不支持时返回结构化拒绝，不会伪造运行状态；\
                 用 host_info 或 control_status 的 engine 字段确认本构建接入了哪个运行引擎。\
                 来宾文件接口只访问来宾 Tools 显式授权的根与根内相对路径，不接收任意宿主路径、不新增宿主共享，也不把宿主共享目录当来宾文件系统。\
                 安装、破坏性重试、永久删除、共享目录、缩小磁盘、任意宿主命令、停机与任意文本输入不在接口范围内，需要用户单独确认。\
                 停机一致性快照只提供列出、受理（后台复制）、取消与从已核验快照克隆成新机器：snapshot_create 返回只代表已受理，\
                 必须用 snapshot_list 的 running/last_run 与磁盘条目看真实结果；就地恢复、快照删除与整机迁移不在接口范围内。\
                 只读诊断：runtime_list 只列元数据、network_get 只读配置/转发事实、tools_status 只读互通快照、vm_logs 只读已脱敏活动、\
                 vm_diagnose 聚合已有只读状态；不返回宿主路径、配对码或密钥。vm_restart 仅在已确认运行的受控会话内做来宾内复位，\
                 不是 stop+start；用户接管期间所有写操作（含 vm_restart）被拒绝，只读诊断仍可用。\
                 计划中存在但当前阶段未实现的工具会在 control_status 的 unimplemented 中给出稳定原因；withheld 是需要用户单独确认或永不提供的能力。",
                label = self.client_label,
            ))
    }

    /// Tool discovery. Available before authorization because it exposes no machine
    /// data; the operations themselves still require a paired client.
    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult {
            tools: tool_catalog(),
            ..Default::default()
        })
    }

    /// Route one tool call into the control channel.
    ///
    /// Cancellation (`notifications/cancelled`) is bridged to the manager's cancel
    /// frame, so a long read-only probe can be abandoned without killing the MCP
    /// process or the manager.
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let name = request.name.to_string();
        let Some(op) = ControlOp::parse(&name) else {
            return Err(ErrorData::new(
                ErrorCode::METHOD_NOT_FOUND,
                format!("未知工具 `{name}`；可用工具见 tools/list"),
                Some(json!({
                    "available": ControlOp::ALL.iter().map(|op| op.wire()).collect::<Vec<_>>(),
                    "withheld_reason": "破坏性动作、新增宿主共享、任意宿主路径/命令与恢复/放弃待确认状态不在控制接口范围内；来宾文件只访问来宾显式授权的根",
                })),
            ));
        };
        let arguments = match request.arguments {
            Some(map) => Value::Object(map),
            None => Value::Null,
        };
        // Reject malformed argument shapes before opening a connection, so the
        // error names the field instead of looking like a manager problem.
        if let Err(error) = validate_arguments(op, &arguments) {
            return Ok(CallToolResponse::Complete(error_result(&error)));
        }

        let cancel = CancelToken::new();
        let bridge_cancel = cancel.clone();
        let request_cancel = context.ct.clone();
        let bridge = tokio::spawn(async move {
            request_cancel.cancelled().await;
            bridge_cancel.cancel();
        });
        let result = self.route(op, arguments, cancel).await;
        bridge.abort();

        Ok(CallToolResponse::Complete(match result {
            Ok(data) => data,
            Err(error) => error_result(&error),
        }))
    }
}

impl TaovmMcp {
    /// 把一次工具调用路由到控制通道，并处理两个需要本地状态的例外。
    ///
    /// * `screen_capture` / `screen_region` 的应答包含像素，必须变成 MCP 的 image 内容块，而不是
    ///   一大段 JSON 文本；否则客户端不会把它当图渲染，日志也会变胖。
    /// * 写入权令牌由本进程保存：取权时存下、输入时自动填入、释放时清除。
    ///   AI 看不到令牌，也就不可能把它写进会话记录、交给另一个客户端。
    async fn route(
        &self,
        op: ControlOp,
        arguments: Value,
        cancel: CancelToken,
    ) -> Result<CallToolResult, ControlError> {
        match op {
            ControlOp::ScreenCapture | ControlOp::ScreenRegion => {
                Ok(capture_result(self.call(op, arguments, cancel).await?))
            }
            ControlOp::InputClaim => {
                let data = self.claim_lease(arguments, cancel).await?;
                Ok(claimed_result(data))
            }
            ControlOp::InputRelease => Ok(released_result(self.release_lease().await?)),
            _ if is_screen_input(op) => {
                let machine = arguments
                    .get("vm_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let token = self.held_token(&machine).ok_or_else(|| {
                    ControlError::new(
                        codes::WRITER_LEASE_REQUIRED,
                        "本服务当前没有该机器的键鼠写入权",
                    )
                    .with_hint("先 screen_capture 或 screen_region 取帧，再 input_claim；令牌只保存在本进程，不能借用其他实例的")
                })?;
                let mut arguments = arguments;
                if let Some(object) = arguments.as_object_mut() {
                    object.insert("lease_token".to_owned(), Value::String(token));
                }
                Ok(success_result(self.call(op, arguments, cancel).await?))
            }
            _ => Ok(success_result(self.call(op, arguments, cancel).await?)),
        }
    }
}

/// 是否是六个需要写入权的键鼠操作。
fn is_screen_input(op: ControlOp) -> bool {
    matches!(
        op,
        ControlOp::MouseMove
            | ControlOp::MouseClick
            | ControlOp::MouseDrag
            | ControlOp::Scroll
            | ControlOp::KeyPress
            | ControlOp::Hotkey
    )
}

/// 截图结果：元数据走文本与 `structuredContent`，像素只以 image 块出现一次。
///
/// 为什么要删掉 base64 再序列化元数据：把图片既放图又放文本，等于把同样的
/// 几兆字节写两遍，还会让“不往日志/会话记录发图”的约束被自己的返回顺带破掉。
fn capture_result(data: Value) -> CallToolResult {
    let base64 = data
        .get("image")
        .and_then(|image| image.get("base64"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut metadata = data;
    if let Some(image) = metadata.get_mut("image").and_then(Value::as_object_mut) {
        image.remove("base64");
    }
    let envelope = json!({"ok": true, "data": metadata});
    let text =
        serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| "{\"ok\":true}".to_owned());
    let mut result = CallToolResult::success(vec![
        ContentBlock::text(text),
        ContentBlock::image(base64, "image/png"),
    ]);
    result.structured_content = Some(envelope);
    result
}

/// 取权结果：令牌留在本地，回复只说“已持有”。
fn claimed_result(data: Value) -> CallToolResult {
    let mut data = data;
    if let Some(object) = data.as_object_mut() {
        object.remove("lease_token");
        object.insert("lease_token_held".to_owned(), Value::Bool(true));
        object.insert(
            "next".to_owned(),
            Value::String(
                "用 screen_capture/screen_region 返回的 frame_seq 发送 mouse_*/key_press/hotkey；坐标用原图像素，结束时调用 input_release"
                    .to_owned(),
            ),
        );
    }
    success_result(data)
}

/// 释放回执：没有可撤销的租约也算成功，但把“未确认”的区别保留下来。
fn released_result(data: Value) -> CallToolResult {
    success_result(data)
}

/// Validate one tool's arguments against the same structs the CLI serializes.
///
/// The manager validates again (one policy, one place); this early pass exists so
/// the tool result names the argument problem and no connection is opened for a
/// request that cannot succeed.
fn validate_arguments(op: ControlOp, arguments: &Value) -> Result<(), ControlError> {
    match op {
        ControlOp::HostInfo
        | ControlOp::HostCapabilities
        | ControlOp::ControlStatus
        | ControlOp::VmList => args::decode_empty(arguments.clone()),
        ControlOp::VmGet | ControlOp::VmPause | ControlOp::VmResume | ControlOp::VmMetrics => {
            args::decode::<args::VmRefArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::VmRestart => args::decode::<args::RestartVmArgs>(arguments.clone()).map(|_| ()),
        ControlOp::RuntimeList => args::decode_empty(arguments.clone()),
        ControlOp::NetworkGet
        | ControlOp::ToolsStatus
        | ControlOp::VmLogs
        | ControlOp::VmDiagnose
        | ControlOp::RemoteLoginStatus
        | ControlOp::RemoteLoginVerify => {
            args::decode::<args::VmRefArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::RemoteLoginEnable | ControlOp::RemoteLoginDisable => {
            args::decode::<args::RemoteLoginArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::VmCreate => args::decode::<args::CreateVmArgs>(arguments.clone()).map(|_| ()),
        ControlOp::VmUpdate => args::decode::<args::UpdateVmArgs>(arguments.clone()).map(|_| ()),
        ControlOp::VmStart => args::decode::<args::StartVmArgs>(arguments.clone()).map(|_| ()),
        ControlOp::VmStop => args::decode::<args::StopVmArgs>(arguments.clone()).map(|_| ()),
        ControlOp::TaskList => args::decode::<args::TaskListArgs>(arguments.clone()).map(|_| ()),
        ControlOp::TaskGet => args::decode::<args::TaskRefArgs>(arguments.clone()).map(|_| ()),
        ControlOp::TaskCancel => {
            args::decode::<args::TaskCancelArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::ImageList => args::decode_empty(arguments.clone()),
        ControlOp::SnapshotList | ControlOp::SnapshotCancel => {
            args::decode::<args::VmRefArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::SnapshotCreate => {
            args::decode::<args::SnapshotCreateArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::VmClone => args::decode::<args::CloneVmArgs>(arguments.clone()).map(|_| ()),
        ControlOp::AppList => args::decode::<args::AppListArgs>(arguments.clone()).map(|_| ()),
        ControlOp::AppLaunch => args::decode::<args::AppLaunchArgs>(arguments.clone()).map(|_| ()),
        ControlOp::AppAttach => args::decode::<args::AppAttachArgs>(arguments.clone()).map(|_| ()),
        ControlOp::WindowList => {
            args::decode::<args::WindowListArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::WindowFocus => {
            args::decode::<args::WindowFocusArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::GuestExec | ControlOp::TerminalCreate => {
            args::decode::<args::GuestExecArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::TerminalWrite => {
            args::decode::<args::TerminalWriteArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::TerminalRead => {
            args::decode::<args::TerminalReadArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::TerminalClose => {
            args::decode::<args::TerminalCloseArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::FileList => args::decode::<args::FileListArgs>(arguments.clone()).map(|_| ()),
        ControlOp::FileRead => args::decode::<args::FileReadArgs>(arguments.clone()).map(|_| ()),
        ControlOp::FileWrite => args::decode::<args::FileWriteArgs>(arguments.clone()).map(|_| ()),
        ControlOp::FileUpload => {
            args::decode::<args::FileUploadArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::FileDownload => {
            args::decode::<args::FileDownloadArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::FileMove => args::decode::<args::FileMoveArgs>(arguments.clone()).map(|_| ()),
        ControlOp::InstallStatus => args::decode::<args::VmRefArgs>(arguments.clone()).map(|_| ()),
        ControlOp::ScreenState => {
            args::decode::<args::ScreenStateArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::ScreenCapture => {
            args::decode::<args::ScreenCaptureArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::ScreenRegion => {
            args::decode::<args::ScreenRegionArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::InputClaim => {
            args::decode::<args::InputClaimArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::InputRelease => {
            args::decode::<args::InputReleaseArgs>(arguments.clone()).map(|_| ())
        }
        ControlOp::MouseMove
        | ControlOp::MouseClick
        | ControlOp::MouseDrag
        | ControlOp::Scroll
        | ControlOp::KeyPress
        | ControlOp::Hotkey => {
            // 字段是否属于该操作由管理器判定（同一个 `foreign_input_fields`），
            // 这里只把形状错误提前成具体的字段问题。
            args::decode::<args::ScreenInputArgs>(arguments.clone()).map(|_| ())
        }
    }
}

/// Entry point: resolve configuration, then serve MCP over stdio until the peer
/// closes. stdout stays reserved for protocol frames; startup errors go to stderr.
fn main() -> ExitCode {
    // stderr only: stdout is reserved for MCP frames.
    let args = Args::parse();
    let server = match TaovmMcp::from_args(args) {
        Ok(server) => server,
        Err(message) => {
            eprintln!("taovm-mcp 启动失败：{message}");
            return ExitCode::from(1);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("taovm-mcp 无法启动异步运行时：{error}");
            return ExitCode::from(1);
        }
    };
    runtime.block_on(async move {
        // Claim this client identity for the process lifetime. Two hosts started
        // from the same configuration must not silently share one grant; the
        // second one fails here with a message naming the fix. The pairing CLI
        // does not take this lock, so the user can still approve this identity.
        let _instance = match identity::InstanceLock::acquire(server.identity_home()) {
            Ok(lock) => lock,
            Err(error) => {
                eprintln!("taovm-mcp 启动失败：{}", error.render());
                return ExitCode::from(1);
            }
        };
        eprintln!(
            "taovm-mcp {} 已启动（stdio）；数据目录由本地控制通道定位",
            env!("CARGO_PKG_VERSION")
        );
        let running = match server.serve(stdio()).await {
            Ok(running) => running,
            Err(error) => {
                eprintln!("taovm-mcp 初始化失败：{error}");
                return ExitCode::from(1);
            }
        };
        match running.waiting().await {
            Ok(_) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("taovm-mcp 会话异常结束：{error}");
                ExitCode::from(1)
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Discovery is generated from the same catalogue as dispatch. A tool that
    /// exists on one surface only would let a client discover an operation the
    /// manager refuses, or hide one it accepts.
    #[test]
    fn tool_catalog_covers_every_control_op_once() {
        let tools = tool_catalog();
        assert_eq!(tools.len(), ControlOp::ALL.len());
        let mut names: Vec<String> = tools.iter().map(|tool| tool.name.to_string()).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), tools.len(), "duplicate tool names: {names:?}");
        for op in ControlOp::ALL {
            assert!(
                tools.iter().any(|tool| tool.name == op.wire()),
                "missing tool {}",
                op.wire()
            );
        }
    }

    /// Read-only hints must match the catalogue, including the P15b image and
    /// install-status queries. A client that trusts the hint must not be told a
    /// read is a write or vice versa.
    #[test]
    fn annotations_match_the_read_only_catalogue() {
        let tools = tool_catalog();
        for op in ControlOp::ALL {
            let tool = tools
                .iter()
                .find(|tool| tool.name == op.wire())
                .expect("tool");
            let annotations = tool.annotations.as_ref().expect("annotations");
            assert_eq!(
                annotations.read_only_hint,
                Some(op.is_read_only()),
                "{} read_only_hint",
                op.wire()
            );
            assert_eq!(
                annotations.destructive_hint,
                Some(false),
                "{} must not advertise destructive writes",
                op.wire()
            );
        }
        for read_only in [ControlOp::ImageList, ControlOp::InstallStatus] {
            let tool = tools
                .iter()
                .find(|tool| tool.name == read_only.wire())
                .expect("tool");
            assert_eq!(
                tool.annotations.as_ref().and_then(|a| a.read_only_hint),
                Some(true)
            );
        }
    }

    /// Every schema is a closed object, so a misspelled field is rejected instead
    /// of silently ignored by a client that believes it was honoured.
    #[test]
    fn tool_schemas_are_closed_objects() {
        for op in ControlOp::ALL {
            let schema = tool_schema(op);
            assert_eq!(schema.get("type"), Some(&json!("object")), "{}", op.wire());
            assert_eq!(
                schema.get("additionalProperties"),
                Some(&json!(false)),
                "{}",
                op.wire()
            );
            assert!(schema.contains_key("properties"), "{}", op.wire());
            assert!(schema.contains_key("required"), "{}", op.wire());
        }
        let get = tool_schema(ControlOp::VmGet);
        assert_eq!(get.get("required"), Some(&json!(["vm_id"])));
        let install = tool_schema(ControlOp::InstallStatus);
        assert_eq!(install.get("required"), Some(&json!(["vm_id"])));
    }

    /// Argument validation runs before a connection is opened and uses the same
    /// structs as the CLI, so a malformed call names the argument problem.
    #[test]
    fn validation_uses_the_shared_argument_structs() {
        assert!(
            validate_arguments(ControlOp::HostInfo, &json!({})).is_ok(),
            "empty object is a valid no-argument call"
        );
        assert!(
            validate_arguments(ControlOp::VmList, &json!({"include": "secret"})).is_err(),
            "unknown fields must be refused"
        );
        assert!(validate_arguments(ControlOp::VmGet, &json!({"vm_id": "x"})).is_ok());
        assert!(validate_arguments(ControlOp::InstallStatus, &json!({})).is_err());
        assert!(
            validate_arguments(
                ControlOp::VmUpdate,
                &json!({"vm_id": "x", "disk_gib": 100, "shared_folder": "/tmp"})
            )
            .is_err(),
            "share changes are not expressible"
        );
    }

    /// 远程登录入口不接受调用方地址、命令或密码，且开启和关闭才是写操作。
    #[test]
    fn remote_login_schema_rejects_custom_targets_and_commands() {
        for op in [
            ControlOp::RemoteLoginStatus,
            ControlOp::RemoteLoginVerify,
            ControlOp::RemoteLoginEnable,
            ControlOp::RemoteLoginDisable,
        ] {
            assert!(validate_arguments(op, &json!({"vm_id": "x"})).is_ok());
            for field in ["host", "port", "command", "password"] {
                let mut args = json!({"vm_id": "x"});
                args[field] = json!("unexpected");
                assert!(
                    validate_arguments(op, &args).is_err(),
                    "{} {field}",
                    op.wire()
                );
            }
        }
        assert!(ControlOp::RemoteLoginStatus.is_read_only());
        assert!(ControlOp::RemoteLoginVerify.is_read_only());
        assert!(!ControlOp::RemoteLoginEnable.is_read_only());
        assert!(!ControlOp::RemoteLoginDisable.is_read_only());
    }

    /// Tool results carry the same envelope in text and structured content, and a
    /// refusal is `isError` rather than an opaque protocol failure.
    #[test]
    fn result_envelopes_are_structured() {
        let success = success_result(json!({"count": 0}));
        assert_eq!(success.is_error, Some(false));
        assert_eq!(success.structured_content.unwrap()["ok"], json!(true));

        let error =
            ControlError::new("PAIRING_REQUIRED", "尚未配对").with_hint("先运行 taovm-cli pair");
        let failure = error_result(&error);
        assert_eq!(failure.is_error, Some(true));
        let structured = failure.structured_content.expect("structured content");
        assert_eq!(structured["ok"], json!(false));
        assert_eq!(structured["error"]["code"], json!("PAIRING_REQUIRED"));
        assert_eq!(structured["error"]["hint"], json!("先运行 taovm-cli pair"));
    }

    /// The pairing hint and the server instructions are AI-visible text, so they
    /// must name the identity selector and never repeat a host path.
    ///
    /// An explicit identity directory is shown as a placeholder: the user wrote
    /// that path in their own MCP configuration, so repeating it would leak a
    /// directory layout into every transcript without adding information.
    #[test]
    fn identity_selector_never_contains_a_host_path() {
        let server = TaovmMcp::from_args(Args {
            data_root: Some(PathBuf::from("D:\\Temp\\taovm-root")),
            client_home: Some(PathBuf::from("D:\\Temp\\taovm-home")),
            client_label: Some("codex".to_owned()),
            timeout_ms: 1_000,
            stdio: true,
        })
        .expect("config");
        let hint = server.pair_hint();
        assert!(hint.contains("--client-label \"codex\""), "{hint}");
        assert!(hint.contains("--client-home"), "{hint}");
        assert!(!hint.contains("D:\\Temp"), "{hint}");
    }

    /// No shared default MCP identity: starting without a label or a home must be
    /// refused before any tool call, so one approval cannot cover every host.
    #[test]
    fn mcp_without_an_identity_selector_is_refused() {
        let error = TaovmMcp::from_args(Args {
            data_root: Some(PathBuf::from("D:\\Temp\\taovm-root")),
            client_home: None,
            client_label: None,
            timeout_ms: 1_000,
            stdio: true,
        })
        .err()
        .expect("a default MCP identity must not exist");
        assert!(error.contains("--client-label"), "{error}");
    }

    /// 截图结果：像素只以 image 块出现一次，元数据里不能再带 base64。
    ///
    /// 这条断言是“不往日志/会话记录发图”的落地点：同样几兆字节的图片如果同时
    /// 出现在文本块和 image 块里，客户端会把两份都存进对话历史。
    #[test]
    fn a_capture_result_carries_the_image_exactly_once() {
        let data = json!({
            "frame": {"session": 3, "seq": 9, "width": 800, "height": 600, "age_ms": 4},
            "image": {"mime": "image/png", "bytes": 1234, "base64": "QUJD"},
        });
        let result = capture_result(data);
        assert_eq!(result.is_error, Some(false));
        let blocks = result.content;
        assert_eq!(blocks.len(), 2, "metadata + image");
        let image = blocks[1].as_image().expect("second block is an image");
        assert_eq!(image.data, "QUJD");
        assert_eq!(image.mime_type, "image/png");
        let text = blocks[0]
            .as_text()
            .expect("first block is text")
            .text
            .clone();
        assert!(
            !text.contains("QUJD"),
            "base64 must not be repeated: {text}"
        );
        assert!(text.contains("800"));
        let structured = result.structured_content.expect("structured content");
        assert!(
            !structured.to_string().contains("QUJD"),
            "structured content must not repeat the image"
        );
    }

    /// 取权结果不能把一次性令牌写进工具结果：那是写入能力，不是状态。
    #[test]
    fn a_claim_result_hides_the_lease_token() {
        let data = json!({
            "lease": {"lease_id": "0011aabb", "session": 3, "holding": true},
            "lease_token": "5ec2e7",
            "frame": {"session": 3, "seq": 9},
        });
        let result = claimed_result(data);
        let structured = result.structured_content.expect("structured content");
        assert!(!structured.to_string().contains("5ec2e7"));
        assert_eq!(structured["data"]["lease_token_held"], json!(true));
        assert_eq!(structured["data"]["lease"]["lease_id"], json!("0011aabb"));
        for block in &result.content {
            if let Some(text) = block.as_text() {
                assert!(!text.text.contains("5ec2e7"), "{}", text.text);
            }
        }
    }

    /// 键鼠工具的参数必须带会话与帧序号：缺任意一个就在开连接前被拒绝。
    #[test]
    fn screen_input_tools_require_a_session_and_a_frame() {
        for op in [
            ControlOp::MouseMove,
            ControlOp::MouseClick,
            ControlOp::MouseDrag,
            ControlOp::Scroll,
            ControlOp::KeyPress,
            ControlOp::Hotkey,
        ] {
            assert!(
                validate_arguments(op, &json!({"vm_id": "x"})).is_err(),
                "{} must require session/frame_seq",
                op.wire()
            );
            let schema = tool_schema(op);
            let required = schema["required"].as_array().expect("required");
            assert!(
                required.iter().any(|field| field == "session"),
                "{}",
                op.wire()
            );
            assert!(
                required.iter().any(|field| field == "frame_seq"),
                "{}",
                op.wire()
            );
        }
        // 截图与状态是只读的，取权/释放不是。
        let tools = tool_catalog();
        for (op, read_only) in [
            (ControlOp::ScreenState, true),
            (ControlOp::ScreenCapture, true),
            (ControlOp::ScreenRegion, true),
            (ControlOp::InputClaim, false),
            (ControlOp::InputRelease, false),
        ] {
            let tool = tools
                .iter()
                .find(|tool| tool.name == op.wire())
                .expect("tool");
            assert_eq!(
                tool.annotations.as_ref().and_then(|a| a.read_only_hint),
                Some(read_only),
                "{} read_only_hint",
                op.wire()
            );
        }
    }

    /// 局部截图工具的参数必须带区域矩形，并复用截图结果的 image 块路由。
    #[test]
    fn screen_region_requires_geometry_and_returns_region_identity() {
        assert!(validate_arguments(ControlOp::ScreenRegion, &json!({"vm_id": "x"})).is_err());
        assert!(
            validate_arguments(
                ControlOp::ScreenRegion,
                &json!({"vm_id": "x", "x": 10, "y": 20, "width": 30, "height": 40})
            )
            .is_ok()
        );
        let schema = tool_schema(ControlOp::ScreenRegion);
        assert_eq!(
            schema.get("required"),
            Some(&json!(["vm_id", "x", "y", "width", "height"]))
        );
        // 区域图只作为 image 块出现一次；文本与 structuredContent 保留原图 frame 与 region。
        let data = json!({
            "frame": {"session": 3, "seq": 9, "width": 800, "height": 600, "age_ms": 4},
            "region": {"x": 10, "y": 20, "width": 30, "height": 40},
            "image": {"mime": "image/png", "bytes": 1234, "base64": "QUJD"},
        });
        let result = capture_result(data);
        assert_eq!(result.content.len(), 2);
        let text = result.content[0].as_text().expect("text").text.clone();
        assert!(
            !text.contains("QUJD"),
            "base64 must not be repeated: {text}"
        );
        assert!(text.contains("\"region\""), "{text}");
        assert_eq!(result.content[1].as_image().expect("image").data, "QUJD");
    }

    /// Known host paths in a client error are replaced before the error becomes a
    /// tool result; codes survive so automation still branches on them.
    #[test]
    fn tool_errors_redact_known_host_paths() {
        let server = TaovmMcp::from_args(Args {
            data_root: Some(PathBuf::from("D:\\Temp\\taovm-root")),
            client_home: Some(PathBuf::from("D:\\Temp\\taovm-home")),
            client_label: Some("codex".to_owned()),
            timeout_ms: 1_000,
            stdio: true,
        })
        .expect("config");
        let error = ControlError::new("MANAGER_UNAVAILABLE", "无法连接 D:\\Temp\\taovm-root")
            .with_hint("先运行 taovm-cli host --data-root D:\\Temp\\taovm-root，并使用 D:\\Temp\\taovm-home");
        let redacted = server.redact(error);
        assert_eq!(redacted.code(), "MANAGER_UNAVAILABLE");
        assert!(!redacted.message().contains("D:\\Temp"), "{redacted}");
        assert!(
            !redacted.hint().unwrap_or_default().contains("D:\\Temp"),
            "{redacted}"
        );
    }

    /// P15/P16 新增操作的工具 schema 与共享参数结构体一致：vm_restart 可带可选代次，
    /// 只读诊断只需要 vm_id；runtime_list 无参数并封闭多余字段。
    #[test]
    fn restart_and_read_only_diagnostics_use_shared_arguments() {
        let restart = tool_schema(ControlOp::VmRestart);
        assert_eq!(restart.get("required"), Some(&json!(["vm_id"])));
        assert!(validate_arguments(ControlOp::VmRestart, &json!({"vm_id": "x"})).is_ok());
        assert!(
            validate_arguments(
                ControlOp::VmRestart,
                &json!({"vm_id": "x", "expected_generation": 2})
            )
            .is_ok()
        );
        assert!(
            validate_arguments(
                ControlOp::VmRestart,
                &json!({"vm_id": "x", "mode": "stop_start"})
            )
            .is_err()
        );
        let runtime = tool_schema(ControlOp::RuntimeList);
        assert_eq!(runtime.get("required"), Some(&json!([])));
        assert!(validate_arguments(ControlOp::RuntimeList, &json!({})).is_ok());
        assert!(validate_arguments(ControlOp::RuntimeList, &json!({"vm_id": "x"})).is_err());
        for op in [
            ControlOp::NetworkGet,
            ControlOp::ToolsStatus,
            ControlOp::VmLogs,
            ControlOp::VmDiagnose,
        ] {
            assert!(validate_arguments(op, &json!({})).is_err(), "{}", op.wire());
            assert!(
                validate_arguments(op, &json!({"vm_id": "x"})).is_ok(),
                "{}",
                op.wire()
            );
        }
    }

    /// 工具目录里的新增只读诊断必须同时标记只读与幂等；vm_restart 是写操作。
    #[test]
    fn restart_and_diagnostics_annotations_are_honest() {
        let tools = tool_catalog();
        for op in [
            ControlOp::RuntimeList,
            ControlOp::NetworkGet,
            ControlOp::ToolsStatus,
            ControlOp::VmLogs,
            ControlOp::VmDiagnose,
        ] {
            let tool = tools
                .iter()
                .find(|tool| tool.name == op.wire())
                .expect("tool");
            let annotations = tool.annotations.as_ref().expect("annotations");
            assert_eq!(annotations.read_only_hint, Some(true), "{}", op.wire());
            assert_eq!(annotations.idempotent_hint, Some(true), "{}", op.wire());
        }
        let restart = tools
            .iter()
            .find(|tool| tool.name == ControlOp::VmRestart.wire())
            .expect("restart");
        let annotations = restart.annotations.as_ref().expect("annotations");
        assert_eq!(annotations.read_only_hint, Some(false));
        assert_eq!(annotations.destructive_hint, Some(false));
        assert_eq!(annotations.idempotent_hint, Some(false));
    }
}
