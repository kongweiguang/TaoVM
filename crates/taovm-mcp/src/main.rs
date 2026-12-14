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
use std::{path::PathBuf, process::ExitCode, time::Duration};
use taovm_application::CancelToken;
use taovm_control::{
    ClientIdentity, ControlClient, ControlError, ControlOp, args, codes, identity, pipe,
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

    /// 客户端身份目录。省略时使用 %LOCALAPPDATA%\TaoVM\control\mcp（与 CLI 分开）
    #[arg(long, value_name = "DIR")]
    client_home: Option<PathBuf>,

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
    timeout: Duration,
}

impl Clone for TaovmMcp {
    /// rmcp clones the handler for concurrent requests; the configuration is small
    /// and immutable, so cloning the paths keeps one handler per session.
    fn clone(&self) -> Self {
        Self {
            data_root: self.data_root.clone(),
            client_home: self.client_home.clone(),
            timeout: self.timeout,
        }
    }
}

impl TaovmMcp {
    /// Resolve defaults once at startup. A missing environment is reported here
    /// instead of failing on the first tool call with a confusing message.
    fn from_args(args: Args) -> Result<Self, String> {
        let data_root = match args.data_root {
            Some(root) => root,
            None => pipe::default_root().map_err(|error| error.render())?,
        };
        let client_home = match args.client_home {
            Some(home) => home,
            // The MCP entry owns its own default identity, separate from the CLI.
            None => {
                identity::default_client_home(identity::KIND_MCP).map_err(|error| error.render())?
            }
        };
        Ok(Self {
            data_root,
            client_home,
            timeout: Duration::from_millis(args.timeout_ms.clamp(1, 90_000)),
        })
    }

    /// One tool call: load the local identity, connect, run the operation.
    ///
    /// Identity loading and path canonicalization touch the filesystem, so they
    /// run on the blocking pool; the request itself is async and cancellable.
    async fn call(
        &self,
        op: ControlOp,
        arguments: Value,
        cancel: CancelToken,
    ) -> Result<Value, ControlError> {
        let home = self.client_home.clone();
        let data_root = self.data_root.clone();
        let timeout = self.timeout;
        let identity = tokio::task::spawn_blocking(move || {
            let identity = ClientIdentity::load_or_create(&identity::IdentityOptions::new(
                home,
                identity::KIND_MCP,
                identity::LABEL_MCP,
            ))?;
            ControlClient::new(&data_root, identity, timeout)
        })
        .await
        .map_err(|error| {
            ControlError::new(codes::INTERNAL, format!("客户端初始化失败：{error}"))
        })??;
        identity.call(op, arguments, cancel).await
    }

    /// Pairing command for this server's data root.
    ///
    /// The MCP server gets the same `--data-root` its client uses; a hint without
    /// it would send the user to the default root and the CLI would fail to find
    /// this manager. The path is canonical when available and always quoted.
    fn pair_hint(&self) -> String {
        let root = pipe::canonical_root(&self.data_root).unwrap_or_else(|_| self.data_root.clone());
        format!(
            "taovm-cli pair --kind mcp --data-root {}",
            pipe::quoted_data_root(&root)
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
                    | ControlOp::TaskList
                    | ControlOp::TaskGet
                    | ControlOp::ImageList
                    | ControlOp::InstallStatus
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
            "。只读系统探测，可能耗时数秒；同一时间只允许一次。取消会中止探测。"
        }
        ControlOp::VmStart => {
            "。启动由用例的真实预检决定：缺少运行时、安装介质或 Ready 证据时返回结构化拒绝，不会伪造运行状态。"
        }
        ControlOp::VmStop | ControlOp::VmPause | ControlOp::VmResume => {
            "。没有运行会话时返回 INVALID_STATE；引擎不可用时返回结构化不可用。"
        }
        ControlOp::VmUpdate => {
            "。共享目录、固件、删除与缩小磁盘不在此接口范围：这些动作需要用户在管理器中单独确认。"
        }
        ControlOp::TaskCancel => "。记录取消意图；执行器在安全检查点停止，不会强杀进程。",
        ControlOp::ImageList => {
            "。只读；不返回宿主文件路径。导入、重定位、重新校验与移除在管理器镜像库中完成。"
        }
        ControlOp::InstallStatus => {
            "。只读；仅 macOS ARM64 进入 P09 恢复阶段，其他系统返回 `TAOVM_APP_RESTORE_PREFLIGHT_FAILED` 并给出实际系统，不伪造“尚未准备”。控制接口不提供 install_start：安装必须先由用户在机器页面逐项确认授权。"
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
        ControlOp::VmGet | ControlOp::VmPause | ControlOp::VmResume => {
            object(json!({"vm_id": vm_id}), json!(["vm_id"]))
        }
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
                "TaoVM 本地 MCP：虚拟机配置管理、电源请求、任务查询、镜像库与安装状态（只读）与能力发现。\
                 AI 控制入口默认关闭；未启用时调用返回 AI_CONTROL_STOPPED，用户需在 TaoVM 设置 → AI 与 MCP 中启用。\
                 本服务不自配对：未配对时返回 PAIRING_REQUIRED，用户需运行 {pair_hint} 并在设置页输入配对码批准。\
                 电源请求由用例的真实预检决定：未绑定运行时、未完成安装或宿主不支持时返回结构化拒绝，不会伪造运行状态；\
                 用 host_info 或 control_status 的 engine 字段确认本构建接入了哪个运行引擎。\
                 安装、破坏性重试、永久删除、共享目录、来宾命令、缩小磁盘与任意宿主命令不在接口范围内，需要用户单独确认。",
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
                    "withheld_reason": "破坏性动作、共享目录、来宾命令、任意宿主命令与恢复/放弃待确认状态不在控制接口范围内",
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
        let result = self.call(op, arguments, cancel).await;
        bridge.abort();

        Ok(CallToolResponse::Complete(match result {
            Ok(data) => success_result(data),
            Err(error) => error_result(&error),
        }))
    }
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
        ControlOp::VmGet | ControlOp::VmPause | ControlOp::VmResume => {
            args::decode::<args::VmRefArgs>(arguments.clone()).map(|_| ())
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
        ControlOp::InstallStatus => args::decode::<args::VmRefArgs>(arguments.clone()).map(|_| ()),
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
}
