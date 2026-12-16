// @author kongweiguang

//! Operation dispatch: the only place that maps a control request to a manager
//! use case.
//!
//! Every write goes through `WorkbenchBackend`, which the manager implements with
//! `MachineService` and the SQLite repository. Nothing here touches `state.db`,
//! `machine.json` or the filesystem, so CLI/MCP actions cannot bypass validation,
//! compare-and-swap revisions or lifecycle rules.
//!
//! Two policies live here as well, because both entry points must share them:
//!
//! * **Read-only while the user has taken over.** Mutations answer
//!   `AI_CONTROL_STOPPED` instead of proceeding.
//! * **Truthful capabilities.** Start/stop answers come from the engine gateway;
//!   without an engine the caller receives the adapter's own refusal, never a
//!   simulated success.

use crate::{
    admission::ControlPolicy,
    args, codes,
    registry::{ClientRegistry, PublicClient},
    screen::{
        InputRequest, MAX_CAPTURE_WAIT_MS, ScreenCaller, ScreenCommand, ScreenCoordinator,
        ScreenNamedKey, ScreenPointerButton, ScreenRegion, ScreenStrokeKey,
    },
    wire::{ControlError, ControlOp, WITHHELD_OPS},
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use taovm_application::{
    CancelToken, EngineAvailability, GuestBlocker, GuestBlockerCode, GuestExecMode,
    GuestExecOutput, GuestExecRequest, GuestExecStatus, GuestExecTerminal, GuestFileCompletion,
    GuestFileStatus, GuestImageStatus, GuestTextStatus, MAX_CONCURRENT_SNAPSHOT_TASKS,
    MAX_SNAPSHOTS_PER_MACHINE, METRICS_BACKGROUND_INTERVAL_MS, METRICS_FOREGROUND_INTERVAL_MS,
    MachineList, MachineMetrics, MetricsReading, RemoteLoginAdmission, RemoteLoginPersistence,
    RemoteLoginView, SNAPSHOT_LABEL_MAX_CHARS, ServiceError, ServiceErrorCode,
    SnapshotCloneRequest, SnapshotCreateRequest, SnapshotEntry, SnapshotOrigin, SnapshotRunOutcome,
    SnapshotTaskStatus, WorkbenchBackend,
    app_control::{self, AppControlOutcome, AppWindowRecord, AppWindowRequestView},
    apps::{AppsSnapshot, OpenMode},
};
use taovm_domain::{
    ClientHolder, ClientKind, ConfigChange, FirmwareSelection, GuestArch, GuestFamily,
    GuestProfile, MachineId, MachineName, MachineSpec, NetworkMode, Operation, OperationId,
    OperationStatus, SnapshotId, SupportLevel,
};

/// Caller identity for one request. Authorization was decided at the handshake;
/// this value only feeds the lease label and the response metadata.
#[derive(Debug, Clone)]
pub struct Caller {
    pub client_id: String,
    pub label: String,
    pub kind: ClientKind,
    pub paired_at_ms: i64,
}

/// Everything one dispatch needs. Built per request so a cancellation, a
/// takeover or a revocation applied meanwhile is observed by the next request.
pub struct DispatchContext {
    pub backend: Arc<dyn WorkbenchBackend>,
    pub registry: Arc<Mutex<ClientRegistry>>,
    /// 控制台观察与唯一写入权。与桌面窗口共用 P10 的唯一 QMP 会话。
    pub screen: Arc<ScreenCoordinator>,
    /// 本次请求所在的连接编号。持有型写入权绑定它，连接结束即释放。
    pub connection: u64,
    pub caller: Caller,
    pub cancel: CancelToken,
    /// Whether the user enabled the control entry. Dispatch refuses everything
    /// when it is closed, in addition to the server's handshake check: two
    /// independent gates keep a bug in one from opening the entry by accident.
    pub enabled: bool,
    /// `true` when the user took over: mutations are refused, reads still work.
    pub paused: bool,
    /// One permit: only one long host probe may run at a time across clients.
    pub probe_gate: Arc<tokio::sync::Semaphore>,
    /// 与 `server::Shared` 共用的策略状态与 FIFO 闸门。
    ///
    /// 来宾命令的提交/写入需要在同一临界区内完成活策略与授权复核并调用后端；
    /// 撤销/禁用/接管也持同一闸门完成状态变更与停止扫描。只在请求前后读快照
    /// 会留下“扫描结束后才投递命令”的空窗，因此所有执行面写操作必须经它。
    pub(crate) policy: Arc<ControlPolicy>,
}

impl DispatchContext {
    /// Enforce the request-level rules: the entry must be open, work that was
    /// cancelled must stop, and writes are refused while the user holds control.
    fn guard(&self, op: ControlOp) -> Result<(), ControlError> {
        self.cancel.check()?;
        Self::check_flags(self.enabled, self.paused, op)
    }

    /// 快照开关下的统一拒绝消息；快照检查只用于不触达来宾终端的路径。
    fn check_flags(enabled: bool, paused: bool, op: ControlOp) -> Result<(), ControlError> {
        if !enabled {
            return Err(
                ControlError::new(codes::AI_CONTROL_STOPPED, "AI 控制入口未启用")
                    .with_hint("请本机用户在 TaoVM 设置 → AI 与 MCP 中启用控制通道"),
            );
        }
        if paused && !op.allowed_while_paused() {
            return Err(ControlError::new(
                codes::AI_CONTROL_STOPPED,
                "用户已接管控制，AI 写入动作暂时停止",
            )
            .with_hint("等待用户在管理器中恢复控制；读取与停止自己受理的任务仍可使用"));
        }
        Ok(())
    }

    /// 在策略闸门内复核活策略/授权并执行短提交（入队/受理），不执行阻塞等待。
    ///
    /// 约束：闭包内调用后端时仍持有闸门，但只能做非阻塞的短提交；任何等待来宾
    /// 完成的调用（文件 `guest_file_wait`、exec 的等待循环）必须在返回后于闸门外
    /// 进行。否则慢来宾轮询会把禁用/撤销/接管以及其它机器的写操作一起拖在锁上。
    /// 这样策略事件要么先取得闸门并改完状态、扫描完终态后才轮到本次提交（本次
    /// 直接被拒，不触达后端），要么等本次短提交完成后由随后扫描收敛已入队操作。
    /// 取消令牌、入口开关、撤销登记和接管标志都在闸门内读取，避免旧快照放行。
    fn admit_exec_write<T>(
        &self,
        op: ControlOp,
        write: impl FnOnce() -> Result<T, ControlError>,
    ) -> Result<T, ControlError> {
        let _gate = self.policy.lock_gate();
        self.cancel.check()?;
        if !self.policy.is_enabled() {
            return Err(
                ControlError::new(codes::AI_CONTROL_STOPPED, "AI 控制入口未启用")
                    .with_hint("请本机用户在 TaoVM 设置 → AI 与 MCP 中启用控制通道"),
            );
        }
        let paired = self
            .registry
            .lock()
            .map(|registry| registry.get(&self.caller.client_id).is_some())
            .unwrap_or(false);
        if !paired {
            return Err(ControlError::new(
                codes::AUTHORIZATION_REVOKED,
                "该客户端的授权已被用户撤销",
            ));
        }
        if self.policy.is_paused() && !op.allowed_while_paused() {
            return Err(ControlError::new(
                codes::AI_CONTROL_STOPPED,
                "用户已接管控制，AI 写入动作暂时停止",
            )
            .with_hint("等待用户在管理器中恢复控制；读取与停止自己受理的任务仍可使用"));
        }
        write()
    }

    /// Holder for lifecycle use cases. Uses the name approved at pairing time,
    /// not a per-request value, so the audit trail cannot be renamed later.
    fn holder(&self) -> Result<ClientHolder, ControlError> {
        ClientHolder::new(self.caller.kind, self.caller.label.clone())
            .map_err(|error| ControlError::invalid(error.message().to_owned()))
    }

    /// 屏幕写入的调用方：名称与类型来自配对记录，不是本次请求自报的值。
    fn screen_caller(&self) -> ScreenCaller {
        ScreenCaller {
            client_id: self.caller.client_id.clone(),
            label: self.caller.label.clone(),
            kind: match self.caller.kind {
                ClientKind::Cli => "cli".to_owned(),
                ClientKind::Mcp => "mcp".to_owned(),
                ClientKind::Desktop => "desktop".to_owned(),
                ClientKind::Manager => "manager".to_owned(),
            },
        }
    }

    /// Public snapshot of paired clients for `control_status`.
    fn clients(&self) -> Vec<PublicClient> {
        self.registry
            .lock()
            .map(|registry| registry.public_list())
            .unwrap_or_default()
    }
}

/// Run one operation. Errors are values, not panics: a broken record or a refused
/// action must still produce a structured answer for the caller.
pub fn dispatch(op: ControlOp, args: Value, ctx: &DispatchContext) -> Result<Value, ControlError> {
    ctx.guard(op)?;
    match op {
        ControlOp::HostInfo => host_info(ctx),
        ControlOp::HostCapabilities => host_capabilities(ctx),
        ControlOp::ControlStatus => control_status(ctx),
        ControlOp::VmList => {
            let list = ctx.backend.list_machines()?;
            machine_list_json(ctx, &list)
        }
        ControlOp::VmGet => {
            let request: args::VmRefArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            Ok(machine_view(&machine))
        }
        ControlOp::VmCreate => {
            let request: args::CreateVmArgs = args::decode(args)?;
            let spec = build_spec(&request)?;
            let machine = ctx.backend.create_machine_cancellable(spec, &ctx.cancel)?;
            Ok(machine_view(&machine))
        }
        ControlOp::VmUpdate => {
            let request: args::UpdateVmArgs = args::decode(args)?;
            if !request.has_change() {
                return Err(ControlError::invalid(
                    "没有需要修改的字段；共享目录与固件修改不在控制接口范围内",
                ));
            }
            let id = parse_machine_id(&request.vm_id)?;
            // Shrinking a disk can destroy data, so it needs a separate user
            // confirmation that this channel cannot give. Growing is allowed
            // because it is additive; neither reaches a real disk without an
            // engine.
            if let Some(disk_gib) = request.disk_gib {
                let current = find_machine(ctx, &request.vm_id)?;
                if disk_gib < current.spec().disk_gib {
                    return Err(ControlError::new(
                        codes::NOT_PERMITTED,
                        format!(
                            "磁盘容量不能从 {} GiB 缩小到 {disk_gib} GiB",
                            current.spec().disk_gib
                        ),
                    )
                    .with_hint(
                        "缩小磁盘可能丢失数据，必须由用户在管理器中单独确认；控制接口只允许增大",
                    ));
                }
            }
            let revision = match request.expected_revision {
                Some(revision) => revision,
                None => current_revision(ctx, id)?,
            };
            let changes = build_changes(&request)?;
            let result =
                ctx.backend
                    .update_config_cancellable(id, revision, changes, &ctx.cancel)?;
            Ok(json!({
                "machine": machine_view(&result.machine),
                "outcomes": result.outcomes,
            }))
        }
        ControlOp::VmStart => {
            let request: args::StartVmArgs = args::decode(args)?;
            let id = parse_machine_id(&request.vm_id)?;
            let revision = match request.expected_revision {
                Some(revision) => revision,
                None => current_revision(ctx, id)?,
            };
            let result =
                ctx.backend
                    .start_machine_cancellable(id, revision, ctx.holder()?, &ctx.cancel);
            match result {
                // A start can be refused before the engine is consulted (no pinned
                // runtime, pending observation, …). Appending the engine answer
                // to the hint keeps "why can no VM start here" visible without
                // rewriting the use case's own code.
                Ok(value) => Ok(json!({
                    "machine": machine_view(&value.machine),
                    "generation": value.generation,
                    "applied_pending": value.applied_pending,
                })),
                Err(error) => Err(annotate_engine_gap(ctx, error.into())),
            }
        }
        ControlOp::VmStop => {
            let request: args::StopVmArgs = args::decode(args)?;
            let id = parse_machine_id(&request.vm_id)?;
            let generation = match request.expected_generation {
                Some(generation) => generation,
                None => match find_machine(ctx, &request.vm_id)?.session_generation() {
                    Some(generation) => generation,
                    None => {
                        return Err(ControlError::new(
                            ServiceErrorCode::InvalidState.as_str(),
                            "该虚拟机没有可停止的运行会话",
                        )
                        .with_hint("先用 vm_get 查看状态；未接入引擎时不会有运行会话"));
                    }
                },
            };
            let result =
                ctx.backend
                    .stop_machine_cancellable(id, generation, ctx.holder()?, &ctx.cancel)?;
            Ok(json!({"machine": machine_view(&result.machine)}))
        }
        // 来宾内就地重启：只调用共享应用用例，绝不拆成 stop+start。运行态、
        // 已验证会话与租约持有人由用例复核；失败保持原运行状态并透传引擎原因。
        ControlOp::VmRestart => {
            let request: args::RestartVmArgs = args::decode(args)?;
            let id = parse_machine_id(&request.vm_id)?;
            if let Some(expected) = request.expected_generation {
                let machine = find_machine(ctx, &request.vm_id)?;
                match machine.session_generation() {
                    Some(current) if current == expected => {}
                    Some(current) => {
                        return Err(ControlError::new(
                            ServiceErrorCode::InvalidState.as_str(),
                            format!("会话代次为 {current}，请求重启的是 {expected}"),
                        )
                        .with_hint("重新读取 vm_get 的会话代次后再重启；旧代次不会重启新会话"));
                    }
                    None => {
                        return Err(ControlError::new(
                            ServiceErrorCode::InvalidState.as_str(),
                            "该虚拟机没有可重启的运行会话",
                        )
                        .with_hint("只有运行中且有受控证明的会话可以重启"));
                    }
                }
            }
            let result = ctx
                .backend
                .restart_machine_cancellable(id, ctx.holder()?, &ctx.cancel)
                .map_err(|error| annotate_engine_gap(ctx, error.into()))?;
            Ok(json!({
                "machine": machine_view(&result.machine),
                "generation": result.machine.session_generation(),
            }))
        }
        ControlOp::VmPause => {
            let request: args::VmRefArgs = args::decode(args)?;
            let id = parse_machine_id(&request.vm_id)?;
            let result = ctx
                .backend
                .pause_machine_cancellable(id, ctx.holder()?, &ctx.cancel)?;
            Ok(json!({"machine": machine_view(&result.machine)}))
        }
        ControlOp::VmResume => {
            let request: args::VmRefArgs = args::decode(args)?;
            let id = parse_machine_id(&request.vm_id)?;
            let result = ctx
                .backend
                .resume_machine_cancellable(id, ctx.holder()?, &ctx.cancel)?;
            Ok(json!({"machine": machine_view(&result.machine)}))
        }
        ControlOp::VmMetrics => {
            let request: args::VmRefArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            let sample = ctx.backend.machine_metrics(machine.id())?;
            Ok(metrics_view(
                &machine,
                sample.as_ref(),
                crate::registry::now_ms(),
            ))
        }
        ControlOp::TaskList => {
            let request: args::TaskListArgs = args::decode(args)?;
            task_list(ctx, request.vm_id.as_deref())
        }
        ControlOp::TaskGet => {
            let request: args::TaskRefArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            let task = find_task(&machine, &request.task_id)?;
            Ok(json!({
                "vm_id": machine.id().canonical(),
                "vm_name": machine.name().as_str(),
                "task": task,
            }))
        }
        ControlOp::TaskCancel => {
            let request: args::TaskCancelArgs = args::decode(args)?;
            let id = parse_machine_id(&request.vm_id)?;
            let task = parse_operation_id(&request.task_id)?;
            let revision = match request.expected_revision {
                Some(revision) => revision,
                None => current_revision(ctx, id)?,
            };
            // A cancel request is a request, not a state assertion: the domain
            // still refuses an unknown or already-finished task. One retry on a
            // concurrent edit keeps "someone renamed it meanwhile" from surfacing
            // as a spurious conflict.
            let result = match ctx.backend.request_cancel_operation_cancellable(
                id,
                revision,
                task,
                &ctx.cancel,
            ) {
                Ok(result) => result,
                Err(error) if error.code() == ServiceErrorCode::StaleRevision => {
                    let retry_revision = current_revision(ctx, id)?;
                    ctx.backend.request_cancel_operation_cancellable(
                        id,
                        retry_revision,
                        task,
                        &ctx.cancel,
                    )?
                }
                Err(error) => return Err(error.into()),
            };
            Ok(json!({
                "machine": machine_view(&result.machine),
                "operation": result.operation,
            }))
        }
        // P07 catalog, redacted: a reference path is user host context and must
        // not enter an AI transcript. The id is enough to act, and the workbench
        // remains the place where the original path is shown.
        ControlOp::ImageList => image_list(ctx),
        // P09 recovery status, read-only. It reports the persisted stage, the
        // process reconciliation result and the safe next step; it never starts
        // media creation, a QEMU process or a destructive retry.
        ControlOp::InstallStatus => {
            let request: args::VmRefArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            let status = ctx.backend.restore_install_status(machine.id())?;
            Ok(json!({
                "vm_id": machine.id().canonical(),
                "vm_name": machine.name().as_str(),
                "status": status,
            }))
        }
        // 只读诊断五件套：运行环境元数据、网络/转发事实、互通快照、已脱敏活动
        // 记录与聚合状态。全部只读，不启动进程、不写配置、不接触宿主路径/密钥。
        ControlOp::RuntimeList => {
            args::decode_empty(args)?;
            runtime_list(ctx)
        }
        ControlOp::NetworkGet => {
            let request: args::VmRefArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            network_get_json(ctx, &machine)
        }
        ControlOp::ToolsStatus => {
            let request: args::VmRefArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            tools_status_json(ctx, &machine)
        }
        ControlOp::VmLogs => {
            let request: args::VmRefArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            vm_logs_json(ctx, &machine, usize::MAX)
        }
        ControlOp::VmDiagnose => {
            let request: args::VmRefArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            vm_diagnose_json(ctx, &machine)
        }
        // P16b 观察：控制台会话、帧、尺寸、接管与当前写入权。观察到的一切都
        // 来自 P10 已持有的唯一 QMP 会话；控制面不开第二条通道。
        ControlOp::ScreenState => {
            let request: args::ScreenStateArgs = args::decode(args)?;
            let id = parse_machine_id(&request.vm_id)?;
            let snapshot = ctx.screen.observe(id, &ctx.caller.client_id)?;
            Ok(serde_json::to_value(snapshot)
                .map_err(|error| ControlError::new(codes::INTERNAL, error.to_string()))?)
        }
        ControlOp::ScreenCapture => {
            let request: args::ScreenCaptureArgs = args::decode(args)?;
            let id = parse_machine_id(&request.vm_id)?;
            let outcome = ctx.screen.capture(
                id,
                request.expect_session,
                request.expect_generation,
                request.after_frame,
                request.timeout_ms,
            )?;
            Ok(json!({
                "frame": outcome.frame,
                "image": {
                    "mime": "image/png",
                    "bytes": outcome.image_bytes,
                    // 这里出现一次、也只出现一次：工具结果/终端输出不得再写日志。
                    "base64": outcome.image_base64,
                },
            }))
        }
        // 局部截图：权限/会话/过期/限流与 screen_capture 完全一致；frame 仍是
        // 原图标记（供 input_claim 使用），region 给出裁剪原点与尺寸，图片只含
        // 所选区域。输入坐标始终是原图像素，不从局部图 0,0 直接发送。
        ControlOp::ScreenRegion => {
            let request: args::ScreenRegionArgs = args::decode(args)?;
            let id = parse_machine_id(&request.vm_id)?;
            let outcome = ctx.screen.capture_region(
                id,
                ScreenRegion {
                    x: request.x,
                    y: request.y,
                    width: request.width,
                    height: request.height,
                },
                request.expect_session,
                request.expect_generation,
                request.after_frame,
                request.timeout_ms,
            )?;
            Ok(json!({
                "frame": outcome.frame,
                "region": outcome.region,
                "image": {
                    "mime": "image/png",
                    "bytes": outcome.image_bytes,
                    "base64": outcome.image_base64,
                },
            }))
        }
        ControlOp::InputClaim => {
            let request: args::InputClaimArgs = args::decode(args)?;
            let id = parse_machine_id(&request.vm_id)?;
            let outcome = ctx.screen.claim(&crate::screen::ClaimRequest {
                caller: ctx.screen_caller(),
                machine: id,
                connection: ctx.connection,
                hold: request.hold.unwrap_or(false),
                expect_session: request.expect_session,
                expect_generation: request.expect_generation,
                frame_seq: request.frame_seq,
            })?;
            Ok(json!({
                "lease": outcome.lease,
                // 一次性能力：只回给取权连接。MCP 会把它留在本地，不写进 AI 会话。
                "lease_token": outcome.lease_token,
                "frame": outcome.frame,
                "released_previous": outcome.released_previous,
                "release_warning": outcome.release_warning,
            }))
        }
        ControlOp::InputRelease => {
            let request: args::InputReleaseArgs = args::decode(args)?;
            let _ = parse_machine_id(&request.vm_id)?;
            let outcome = ctx
                .screen
                .release(&ctx.caller.client_id, request.lease_token.as_deref())?;
            Ok(json!({
                "released": outcome.released,
                "release_acknowledged": outcome.release_acknowledged,
                "release_error": outcome.release_error,
            }))
        }
        ControlOp::MouseMove
        | ControlOp::MouseClick
        | ControlOp::MouseDrag
        | ControlOp::Scroll
        | ControlOp::KeyPress
        | ControlOp::Hotkey => {
            let request: args::ScreenInputArgs = args::decode(args)?;
            let id = parse_machine_id(&request.vm_id)?;
            let command = build_input_command(op, &request)?;
            let receipt = ctx.screen.input(&InputRequest {
                client_id: ctx.caller.client_id.clone(),
                machine: id,
                lease_token: request.lease_token.clone(),
                command,
            })?;
            Ok(json!({
                "action": receipt.action,
                "session": receipt.session,
                "frame_seq": receipt.frame_seq,
                "screen": receipt.screen,
                "pointer_guest": receipt.pointer_guest,
                "lease": receipt.lease,
            }))
        }
        // 快照库 + 一致性阻断 + 当前复制进度，全部只读。
        // 为什么把三件事放在一个应答里：调用方需要知道“能不能拍”、“磁盘上有什么”
        // 与“现在在跑什么”才能决定下一步；分开三个调用会让三次读取互不相关，
        // 也让客户端把上一秒的清单与这一秒的进度混在一起展示。
        ControlOp::SnapshotList => {
            let request: args::VmRefArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            snapshot_view(ctx, machine.id())
        }
        // 受理一次复制。返回只代表“已受理”：整盘复制远超一次请求的时限，
        // 真实状态由 snapshot_list 从磁盘清单与进度记录回答。
        ControlOp::SnapshotCreate => {
            let request: args::SnapshotCreateArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            let retry_of = match request.retry_of.as_deref() {
                Some(raw) => Some(parse_snapshot_id(raw)?),
                None => None,
            };
            let label = request
                .label
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            // 名称超长在这里挡住：适配器会再规范化一次，但一个被静默截断的名字
            // 会让调用方以为自己的名称生效了。
            if let Some(label) = label
                && label.chars().count() > SNAPSHOT_LABEL_MAX_CHARS
            {
                return Err(ControlError::invalid(format!(
                    "快照名称最多 {SNAPSHOT_LABEL_MAX_CHARS} 个字符"
                ))
                .with_hint("缩短名称后重试；名称只用于展示，不进入磁盘目录"));
            }
            let mut create = SnapshotCreateRequest::new(machine.id());
            if let Some(label) = label {
                create = SnapshotCreateRequest::with_label(machine.id(), label);
            }
            if let Some(id) = retry_of {
                create.retry_of = Some(id);
            }
            let status = ctx
                .backend
                .snapshot_start_task(create, Some(ctx.caller.client_id.clone()))?;
            Ok(json!({
                "accepted": true,
                "completed": false,
                "vm_id": machine.id().canonical(),
                "task": snapshot_task_json(machine.id(), &status),
                "next": "复制在后台进行；用 snapshot_list 查看阶段与磁盘上的真实状态；同一 task_id 的 last_run 是该次运行的终态",
            }))
        }
        // 取消控制入口自己受理的任务。工作台上正在看着的复制不在这里取消。
        //
        // 先观察一次拿到任务 id，再把它交给管理器在同一把登记表锁内核对“来源、
        // 客户端、同一次运行”。观察与取消之间即使旧运行结束、新运行受理，旧 id
        // 也不会落到新任务上（管理器返回 INVALID_STATE 并要求重新读取）。
        ControlOp::SnapshotCancel => {
            let request: args::SnapshotCancelArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            let observation = ctx.backend.snapshot_observation(machine.id())?;
            if let Some(task) = &observation.running
                && task.origin == SnapshotOrigin::Desktop
            {
                return Err(ControlError::new(
                    codes::NOT_PERMITTED,
                    "这个快照任务由工作台发起，控制通道不能取消它",
                )
                .with_hint("请在 TaoVM 工作台的快照页取消；取消只在该任务自己的入口生效"));
            }
            let expected = observation.running.as_ref().map(|task| task.task_id);
            let status = match ctx.backend.snapshot_cancel_task(
                machine.id(),
                expected,
                &ctx.caller.client_id,
            ) {
                Ok(status) => status,
                Err(error) if error.code() == ServiceErrorCode::SnapshotNotOwned => {
                    return Err(ControlError::new(
                        codes::NOT_PERMITTED,
                        error.message().to_owned(),
                    )
                    .with_hint(
                        error
                            .hint()
                            .unwrap_or("只有受理该任务的客户端可以取消；用户可在工作台停止它"),
                    ));
                }
                Err(error) => return Err(error.into()),
            };
            Ok(json!({
                "cancel_requested": true,
                "vm_id": machine.id().canonical(),
                "task": snapshot_task_json(machine.id(), &status),
                "next": "取消在下一个块边界生效；已写入的未完成内容保留，可由用户显式重试",
            }))
        }
        // 从已核验快照克隆成新机器。和创建快照一样只受理：整盘复制远超一次请求
        // 时限；真实结果由 snapshot_list 的 running/last_run 与目标机器的
        // clone/clone.json 回答。
        ControlOp::VmClone => {
            let request: args::CloneVmArgs = args::decode(args)?;
            if !request.confirm {
                return Err(ControlError::invalid(
                    "克隆需要显式 confirm=true：会写入新磁盘并创建一台新虚拟机",
                )
                .with_hint("确认来源快照、目标名称与磁盘占用后重试；原机与原快照不会被修改"));
            }
            let machine = find_machine(ctx, &request.vm_id)?;
            let snapshot = parse_snapshot_id(&request.snapshot_id)?;
            let name = request
                .name
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            if let Some(name) = name
                && name.chars().count() > SNAPSHOT_LABEL_MAX_CHARS
            {
                return Err(ControlError::invalid(format!(
                    "新机器名称最多 {SNAPSHOT_LABEL_MAX_CHARS} 个字符"
                ))
                .with_hint("缩短名称后重试；名称只用于展示，不进入磁盘目录"));
            }
            let clone_request =
                SnapshotCloneRequest::confirmed_as(machine.id(), snapshot, name.map(str::to_owned));
            let status = ctx
                .backend
                .snapshot_start_clone(clone_request, Some(ctx.caller.client_id.clone()))?;
            Ok(json!({
                "accepted": true,
                "completed": false,
                "vm_id": machine.id().canonical(),
                "snapshot_id": snapshot.canonical(),
                "task": snapshot_task_json(machine.id(), &status),
                "next": "克隆在后台进行；用 snapshot_list 查看阶段与 last_run。成功时 last_run.target_machine_id 是新机器；原机与原快照未被修改",
            }))
        }
        ControlOp::AppList => {
            let request: args::AppListArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            let id = machine.id();
            // Refresh 只重新读一次目录（有界的适配器读取），不启动、不采集、
            // 不改布局；它不改变“只读操作”的性质。
            let snapshot = if request.refresh.unwrap_or(false) {
                ctx.backend.apps_refresh(id)?
            } else {
                ctx.backend.apps_snapshot(id)?
            };
            Ok(app_list_json(&machine, &snapshot))
        }
        ControlOp::AppLaunch => {
            let request: args::AppLaunchArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            let mode = parse_open_mode(request.mode.as_deref())?;
            let outcome = ctx.backend.apps_launch(&app_control::AppOpenCommand {
                machine: machine.id(),
                // 代次由管理器现读；调用方声明的代次只做守卫。
                generation: None,
                bundle: &request.bundle,
                mode,
                expect_generation: request.expect_generation,
                wait_millis: app_control::clamp_wait_millis(request.wait_ms),
                requested_by: &ctx.caller.label,
                client_id: &ctx.caller.client_id,
                cancel: &ctx.cancel,
            })?;
            Ok(app_action_json(&outcome))
        }
        ControlOp::AppAttach => {
            let request: args::AppAttachArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            let outcome = ctx.backend.apps_attach(&app_control::AppAttachCommand {
                machine: machine.id(),
                generation: None,
                bundle: &request.bundle,
                expect_generation: request.expect_generation,
                wait_millis: app_control::clamp_wait_millis(request.wait_ms),
                requested_by: &ctx.caller.label,
                client_id: &ctx.caller.client_id,
                cancel: &ctx.cancel,
            })?;
            Ok(app_action_json(&outcome))
        }
        ControlOp::WindowList => {
            let request: args::WindowListArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            let snapshot = ctx.backend.apps_snapshot(machine.id())?;
            let records = ctx.backend.apps_host_window_records(machine.id())?;
            Ok(window_list_json(&snapshot, &records))
        }
        ControlOp::WindowFocus => {
            let request: args::WindowFocusArgs = args::decode(args)?;
            let machine = find_machine(ctx, &request.vm_id)?;
            let outcome = ctx
                .backend
                .apps_window_focus(&app_control::AppWindowFocusCommand {
                    machine: machine.id(),
                    generation: None,
                    key: request.window_key,
                    expect_generation: request.expect_generation,
                    wait_millis: app_control::clamp_wait_millis(request.wait_ms),
                    requested_by: &ctx.caller.label,
                    client_id: &ctx.caller.client_id,
                    cancel: &ctx.cancel,
                })?;
            Ok(app_action_json(&outcome))
        }
        ControlOp::GuestExec => guest_exec(ctx, args, GuestExecMode::OneShot),
        ControlOp::TerminalCreate => guest_exec(ctx, args, GuestExecMode::Terminal),
        ControlOp::TerminalWrite => terminal_write(ctx, args),
        ControlOp::TerminalRead => terminal_read(ctx, args),
        ControlOp::TerminalClose => terminal_close(ctx, args),
        ControlOp::FileList => file_list(ctx, args),
        ControlOp::FileRead => file_read(ctx, args, false),
        ControlOp::FileWrite => file_write(ctx, args),
        ControlOp::FileUpload => file_upload(ctx, args),
        ControlOp::FileDownload => file_read(ctx, args, true),
        ControlOp::FileMove => file_move(ctx, args),
        ControlOp::RemoteLoginStatus => remote_login_status(ctx, args),
        ControlOp::RemoteLoginEnable => remote_login_change(ctx, args, true),
        ControlOp::RemoteLoginVerify => remote_login_verify(ctx, args),
        ControlOp::RemoteLoginDisable => remote_login_change(ctx, args, false),
    }
}

/// 单块原始字节上限：与来宾文件规则层一致，保证 base64 后的帧远低于 128 KiB。
const MAX_FILE_CHUNK_BYTES: usize = 16 * 1024;

/// 校验根标识形状（与来宾侧一致）；具体根是否授权由来宾裁决。
fn validate_file_root(root: &str) -> Result<(), ControlError> {
    let valid = !root.is_empty()
        && root.len() <= 32
        && root
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    if !valid {
        return Err(ControlError::invalid(
            "root 必须是 1..=32 位 ASCII 字母、数字、下划线或连字符；它由来宾配置授权，不是宿主路径",
        ));
    }
    Ok(())
}

/// 校验相对路径的早期形状；完整逐段解析仍在来宾侧执行。
///
/// 这里拒绝绝对路径、反斜杠、点段与控制字符，使 MCP/CLI 的畸形请求不触达
/// 适配器；绝不接受调用方传入的宿主路径。
fn validate_file_path(path: &str) -> Result<(), ControlError> {
    let valid = !path.is_empty()
        && path.len() <= 4096
        && !path.starts_with('/')
        && !path.starts_with('\\')
        && !path.contains('\\')
        && !path.contains(':')
        && !path.chars().any(char::is_control)
        && path.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part.len() <= 255
                && !part.ends_with('.')
                && !part.ends_with(' ')
        });
    if !valid {
        return Err(ControlError::invalid(
            "path 必须是以 / 分隔的根内相对路径；绝对路径、..、反斜杠与控制字符一律拒绝",
        ));
    }
    Ok(())
}

/// 解码有界内容分块；超过 16 KiB 或非法 base64 在控制面就拒绝。
fn decode_file_chunk(data_base64: &str) -> Result<Vec<u8>, ControlError> {
    let max_encoded = MAX_FILE_CHUNK_BYTES.div_ceil(3) * 4;
    if data_base64.len() > max_encoded {
        return Err(ControlError::invalid(format!(
            "data_base64 超过单块上限（编码前最多 {MAX_FILE_CHUNK_BYTES} 字节）"
        )));
    }
    let bytes = BASE64.decode(data_base64).map_err(|_| {
        ControlError::invalid("data_base64 不是合法 base64")
            .with_hint("按标准 base64 提供有界分块内容")
    })?;
    if bytes.len() > MAX_FILE_CHUNK_BYTES {
        return Err(ControlError::invalid(format!(
            "内容分块超过上限（编码前最多 {MAX_FILE_CHUNK_BYTES} 字节）"
        )));
    }
    Ok(bytes)
}

/// 校验可选摘要为 64 位十六进制并归一化小写，避免畸形摘要触达来宾。
fn validate_file_sha256(raw: Option<&str>) -> Result<Option<String>, ControlError> {
    match raw {
        None => Ok(None),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.len() != 64 || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(ControlError::invalid("sha256 必须是 64 位十六进制字符串"));
            }
            Ok(Some(trimmed.to_ascii_lowercase()))
        }
    }
}

/// 校验可选超时范围（0 或超上限在控制面拒绝，与来宾规则一致）。
fn validate_file_timeout(timeout_ms: Option<u64>) -> Result<Option<u64>, ControlError> {
    if let Some(timeout) = timeout_ms
        && (timeout == 0 || timeout > 60_000)
    {
        return Err(ControlError::invalid("timeout_ms 必须在 1..=60000 范围内"));
    }
    Ok(timeout_ms)
}

/// 列出来宾受控根目录一层；只返回名称/类型/大小，不返回宿主路径。
fn file_list(ctx: &DispatchContext, args: Value) -> Result<Value, ControlError> {
    let request: args::FileListArgs = args::decode(args)?;
    validate_file_root(&request.root)?;
    if let Some(path) = request.path.as_deref() {
        validate_file_path(path)?;
    }
    let timeout_ms = validate_file_timeout(request.timeout_ms)?;
    let id = parse_machine_id(&request.vm_id)?;
    ctx.cancel.check()?;
    let listing = ctx.backend.guest_file_list(
        id,
        &request.root,
        request.path.as_deref(),
        timeout_ms,
        &ctx.caller.client_id,
        &ctx.cancel,
    )?;
    Ok(json!({
        "root": listing.root,
        "path": listing.path,
        "entries": listing.entries.iter().map(|entry| json!({
            "name": entry.name,
            "kind": entry.kind,
            "size": entry.size,
        })).collect::<Vec<_>>(),
        "truncated": listing.truncated,
        "skipped": listing.skipped,
    }))
}

/// 读取或下载一片有界内容；两个操作共用同一分块语义，仅入口名称不同。
fn file_read(ctx: &DispatchContext, args: Value, download: bool) -> Result<Value, ControlError> {
    let (vm_id, root, path, offset, max_bytes, timeout_ms) = if download {
        let request: args::FileDownloadArgs = args::decode(args)?;
        (
            request.vm_id,
            request.root,
            request.path,
            request.offset,
            request.max_bytes,
            request.timeout_ms,
        )
    } else {
        let request: args::FileReadArgs = args::decode(args)?;
        (
            request.vm_id,
            request.root,
            request.path,
            request.offset,
            request.max_bytes,
            request.timeout_ms,
        )
    };
    validate_file_root(&root)?;
    validate_file_path(&path)?;
    let timeout_ms = validate_file_timeout(timeout_ms)?;
    let offset = offset.unwrap_or(0);
    let max_bytes = max_bytes.unwrap_or(MAX_FILE_CHUNK_BYTES as u32);
    if max_bytes == 0 || max_bytes as usize > MAX_FILE_CHUNK_BYTES {
        return Err(ControlError::invalid(format!(
            "max_bytes 必须在 1..={MAX_FILE_CHUNK_BYTES} 范围内"
        )));
    }
    let id = parse_machine_id(&vm_id)?;
    ctx.cancel.check()?;
    let page = ctx.backend.guest_file_read(
        id,
        &root,
        &path,
        offset,
        max_bytes,
        timeout_ms,
        &ctx.caller.client_id,
        &ctx.cancel,
    )?;
    Ok(json!({
        "root": page.root,
        "path": page.path,
        "offset": page.offset,
        "next_offset": page.next_offset,
        "eof": page.eof,
        "size": page.size,
        "chunk_sha256": page.chunk_sha256,
        "data_base64": page.data_base64,
        "operation": if download { "file_download" } else { "file_read" },
    }))
}

/// 一次性原子写入一个有界内容块；默认不覆盖，摘要不符由来宾拒绝提交。
fn file_write(ctx: &DispatchContext, args: Value) -> Result<Value, ControlError> {
    let request: args::FileWriteArgs = args::decode(args)?;
    validate_file_root(&request.root)?;
    validate_file_path(&request.path)?;
    let timeout_ms = validate_file_timeout(request.timeout_ms)?;
    let data = decode_file_chunk(&request.data_base64)?;
    let sha256 = validate_file_sha256(request.sha256.as_deref())?;
    let id = parse_machine_id(&request.vm_id)?;
    ctx.cancel.check()?;
    // 闸门只覆盖复核与短提交（入队）；等待来宾轮询可能长达几十秒，必须在
    // 闸门外进行，否则禁用/撤销/接管和全局其它写入都会被慢文件操作拖住。
    let pending = ctx.admit_exec_write(ControlOp::FileWrite, || {
        Ok(ctx.backend.guest_file_write_submit(
            id,
            &request.root,
            &request.path,
            data,
            request.overwrite,
            sha256,
            &ctx.caller.client_id,
            timeout_ms,
            &ctx.cancel,
        )?)
    })?;
    let written = match ctx.backend.guest_file_wait(id, pending, &ctx.cancel)? {
        GuestFileCompletion::Written(written) => written,
        _ => {
            return Err(ControlError::new(
                codes::INTERNAL,
                "文件写入返回了不匹配的操作结果",
            ));
        }
    };
    Ok(json!({
        "operation": "file_write",
        "root": written.root,
        "path": written.path,
        "bytes": written.bytes,
        "sha256": written.sha256,
        "overwritten": written.overwritten,
    }))
}

/// 上传一个分块；未指定 upload_id 时由管理器创建会话并返回标识。
fn file_upload(ctx: &DispatchContext, args: Value) -> Result<Value, ControlError> {
    let request: args::FileUploadArgs = args::decode(args)?;
    validate_file_root(&request.root)?;
    validate_file_path(&request.path)?;
    let timeout_ms = validate_file_timeout(request.timeout_ms)?;
    let data = decode_file_chunk(&request.data_base64)?;
    let sha256 = validate_file_sha256(request.sha256.as_deref())?;
    let upload_id = match request.upload_id.as_deref() {
        Some(raw) => {
            let parsed = uuid::Uuid::parse_str(raw.trim())
                .map_err(|_| ControlError::invalid("upload_id 必须是 UUID"))?;
            Some(parsed.to_string())
        }
        None => None,
    };
    let finish = request.finish.unwrap_or(upload_id.is_none());
    let offset = request.offset.unwrap_or(0);
    let id = parse_machine_id(&request.vm_id)?;
    ctx.cancel.check()?;
    // 上传分块会修改来宾临时文件或提交目标；闸门只做复核与入队，等待在锁外。
    let pending = ctx.admit_exec_write(ControlOp::FileUpload, || {
        Ok(ctx.backend.guest_file_upload_submit(
            id,
            &request.root,
            &request.path,
            upload_id,
            offset,
            data,
            finish,
            request.overwrite,
            sha256,
            &ctx.caller.client_id,
            timeout_ms,
            &ctx.cancel,
        )?)
    })?;
    let uploaded = match ctx.backend.guest_file_wait(id, pending, &ctx.cancel)? {
        GuestFileCompletion::Uploaded(uploaded) => uploaded,
        _ => {
            return Err(ControlError::new(
                codes::INTERNAL,
                "文件上传返回了不匹配的操作结果",
            ));
        }
    };
    Ok(json!({
        "operation": "file_upload",
        "root": uploaded.root,
        "path": uploaded.path,
        "upload_id": uploaded.upload_id,
        "next_offset": uploaded.next_offset,
        "committed": uploaded.committed,
        "bytes": uploaded.bytes,
        "sha256": uploaded.sha256,
        "overwritten": uploaded.overwritten,
    }))
}

/// 同一来宾授权根内移动文件；不跨根，不接收宿主路径。
fn file_move(ctx: &DispatchContext, args: Value) -> Result<Value, ControlError> {
    let request: args::FileMoveArgs = args::decode(args)?;
    validate_file_root(&request.root)?;
    validate_file_path(&request.from)?;
    validate_file_path(&request.to)?;
    let timeout_ms = validate_file_timeout(request.timeout_ms)?;
    let id = parse_machine_id(&request.vm_id)?;
    ctx.cancel.check()?;
    // 移动会替换或移走目标；闸门只复核并短提交，等待来宾结果期间不持锁。
    let pending = ctx.admit_exec_write(ControlOp::FileMove, || {
        Ok(ctx.backend.guest_file_move_submit(
            id,
            &request.root,
            &request.from,
            &request.to,
            request.overwrite,
            &ctx.caller.client_id,
            timeout_ms,
            &ctx.cancel,
        )?)
    })?;
    let moved = match ctx.backend.guest_file_wait(id, pending, &ctx.cancel)? {
        GuestFileCompletion::Moved(moved) => moved,
        _ => {
            return Err(ControlError::new(
                codes::INTERNAL,
                "文件移动返回了不匹配的操作结果",
            ));
        }
    };
    Ok(json!({
        "operation": "file_move",
        "root": moved.root,
        "from": moved.from,
        "to": moved.to,
        "overwritten": moved.overwritten,
    }))
}

/// 固定命令逐条经过活策略闸门；来宾执行等待不持有全局锁。
struct RemoteLoginControlAdmission<'a> {
    context: &'a DispatchContext,
    refusal: RefCell<Option<ControlError>>,
}

impl RemoteLoginAdmission for RemoteLoginControlAdmission<'_> {
    /// 每条命令，包括只读探测，都要与禁用、撤销和接管的停止扫描线性化。
    fn submit(
        &self,
        action: &mut dyn FnMut() -> Result<GuestExecTerminal, ServiceError>,
    ) -> Result<GuestExecTerminal, ServiceError> {
        let mut submitted = None;
        let result = self.context.admit_exec_write(ControlOp::GuestExec, || {
            submitted = Some(action());
            Ok(())
        });
        match result {
            Ok(()) => submitted.unwrap_or_else(|| {
                Err(ServiceError::new(
                    ServiceErrorCode::Internal,
                    "固定命令未提交",
                ))
            }),
            Err(error) => {
                self.refusal.replace(Some(error));
                Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    "控制策略拒绝固定命令",
                ))
            }
        }
    }
}

/// 保留控制层原始拒绝码，同时让应用层只依赖提交准入接口而不依赖控制协议。
fn with_remote_login_admission(
    ctx: &DispatchContext,
    action: impl FnOnce(&dyn RemoteLoginAdmission) -> Result<RemoteLoginView, ServiceError>,
) -> Result<RemoteLoginView, ControlError> {
    let admission = RemoteLoginControlAdmission {
        context: ctx,
        refusal: RefCell::new(None),
    };
    let result = action(&admission);
    finish_remote_login_admission(result, admission.refusal.into_inner())
}

/// 已提交修改的未知结果优先于后续拒绝；尚未提交时保留原始授权错误。
fn finish_remote_login_admission(
    result: Result<RemoteLoginView, ServiceError>,
    refusal: Option<ControlError>,
) -> Result<RemoteLoginView, ControlError> {
    if let Some(error) = refusal {
        // 已提交修改后再次准入失败时，必须保留“可能已生效”，不能覆盖为
        // 看似从未受理的普通撤销错误；未提交时继续返回原始控制错误。
        if let Ok(mut view) = result
            && view.outcome == "outcome_unknown"
        {
            view.detail = Some(format!("{}：修改已提交，最终结果未知", error.code()));
            return Ok(view);
        }
        return Err(error);
    }
    result.map_err(ControlError::from)
}

/// 远程登录状态查询：只读调用后端，结果保留独立的 `service_running` 与
/// `ssh_connected` 字段；状态查询本身不声称宿主已连接 SSH。
fn remote_login_status(ctx: &DispatchContext, args: Value) -> Result<Value, ControlError> {
    let request: args::VmRefArgs = args::decode(args)?;
    let id = parse_machine_id(&request.vm_id)?;
    let view = with_remote_login_admission(ctx, |admission| {
        ctx.backend
            .remote_login_status(id, &ctx.caller.client_id, &ctx.cancel, admission)
    })?;
    remote_login_json(id, &view)
}

/// 远程登录开启/关闭：写操作经策略闸门校验入口、配对授权与用户接管；
/// 缺系统授权时返回结构化 needs_authorization 与最小操作，不伪造成功。
fn remote_login_change(
    ctx: &DispatchContext,
    args: Value,
    enable: bool,
) -> Result<Value, ControlError> {
    let request: args::RemoteLoginArgs = args::decode(args)?;
    let id = parse_machine_id(&request.vm_id)?;
    let persistence = match request.persistence.as_deref() {
        Some(raw) => RemoteLoginPersistence::parse(raw).ok_or_else(|| {
            ControlError::invalid(format!("未知的 persistence `{raw}`")).with_hint(
                "persistence 只能是 persistent（默认，重启后仍生效）或 temporary（仅本次启动）",
            )
        })?,
        None => RemoteLoginPersistence::Persistent,
    };
    let view = with_remote_login_admission(ctx, |admission| {
        if enable {
            ctx.backend.remote_login_enable(
                id,
                persistence,
                &ctx.caller.client_id,
                &ctx.cancel,
                admission,
            )
        } else {
            ctx.backend.remote_login_disable(
                id,
                persistence,
                &ctx.caller.client_id,
                &ctx.cancel,
                admission,
            )
        }
    })?;
    remote_login_json(id, &view)
}

/// 远程登录连接验证：只读，只使用后端保存且来源确认的目标虚拟机端点；
/// 不接受调用方 host/port 参数，也不把端口应答说成 SSH 成功。
fn remote_login_verify(ctx: &DispatchContext, args: Value) -> Result<Value, ControlError> {
    let request: args::VmRefArgs = args::decode(args)?;
    let id = parse_machine_id(&request.vm_id)?;
    let view = with_remote_login_admission(ctx, |admission| {
        ctx.backend
            .remote_login_verify(id, &ctx.caller.client_id, &ctx.cancel, admission)
    })?;
    remote_login_json(id, &view)
}

/// 序列化远程登录统一应答并附上目标机器标识；字段语义由应用层 DTO 保持。
fn remote_login_json(
    id: MachineId,
    view: &taovm_application::RemoteLoginView,
) -> Result<Value, ControlError> {
    let mut value = serde_json::to_value(view)
        .map_err(|error| ControlError::new(codes::INTERNAL, error.to_string()))?;
    if let Some(object) = value.as_object_mut() {
        object.insert("vm_id".to_owned(), json!(id.canonical()));
    }
    Ok(value)
}

/// `guest_exec` 默认等待执行结果的上限（毫秒）。
///
/// 取值明显低于控制通道默认请求超时（30 s），所以“命令跑得慢”不会变成控制
/// 请求超时；到期只返回“已受理”，由调用方继续 `terminal_read`。
const DEFAULT_EXEC_WAIT_MS: u64 = 5_000;
/// `wait_ms` 上限：单次工具调用不能长时间占住一条控制连接。
const MAX_EXEC_WAIT_MS: u64 = 15_000;
/// 终端读取单次最多返回的分块数：每块序列化后 ≤ 40 KiB，两块仍远低于 128 KiB 帧上限。
const MAX_TERMINAL_READ_CHUNKS: usize = 2;
/// stdin 单次写入的字节上限（与规则层默认策略一致；适配器还会再校验一次）。
const MAX_TERMINAL_WRITE_BYTES: usize = 8 * 1024;

/// 把控制参数折算为应用层请求并提交；“受理”与“执行结果”分开返回。
///
/// 响应里的三个层次不能混：
/// - `accepted=true`：管理器已受理并入队（此调用成功）；
/// - `terminal`：当前状态（queued/running/...）；
/// - `result`：只有进入终态才有；`result.succeeded` 才是“执行成功”。
///
/// 等待是可选的（`wait_ms`），到期仍只返回已受理，绝不把“等不到”冒充成成功。
fn guest_exec(
    ctx: &DispatchContext,
    args: Value,
    mode: GuestExecMode,
) -> Result<Value, ControlError> {
    let request: args::GuestExecArgs = args::decode(args)?;
    let id = parse_machine_id(&request.vm_id)?;
    if request.program.trim().is_empty() {
        return Err(ControlError::invalid(
            "program 不能为空；请求是结构化的程序 + 参数，不接受整行命令",
        ));
    }
    let default_wait = match mode {
        GuestExecMode::OneShot => DEFAULT_EXEC_WAIT_MS,
        GuestExecMode::Terminal => 0,
    };
    let wait_ms = request
        .wait_ms
        .unwrap_or(default_wait)
        .min(MAX_EXEC_WAIT_MS);
    let exec_request = GuestExecRequest {
        request_id: request.request_id,
        program: request.program,
        args: request.args.unwrap_or_default(),
        cwd: request.cwd,
        env: request.env.unwrap_or_default(),
        timeout_ms: request.timeout_ms,
        max_output_bytes: request.max_output_bytes,
        label: request.label,
        mode,
    };
    let owner = ctx.caller.client_id.clone();
    let operation = match mode {
        GuestExecMode::OneShot => ControlOp::GuestExec,
        GuestExecMode::Terminal => ControlOp::TerminalCreate,
    };
    // 提交本身与策略变更同处一个闸门临界区：撤销/禁用/接管要么先完成并拒绝，
    // 要么在本次提交完成后扫描并停止新终端；不存在扫描之后才落入队列的窗口。
    let mut view = ctx.admit_exec_write(operation, || {
        Ok(ctx.backend.guest_exec_submit(id, exec_request, &owner)?)
    })?;
    if wait_ms > 0 && !view.finished() {
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        while !view.finished() && Instant::now() < deadline {
            ctx.cancel.check()?;
            std::thread::sleep(Duration::from_millis(20));
            let status = ctx.backend.guest_exec_status(id)?;
            if let Some(fresh) = status
                .terminals
                .into_iter()
                .find(|terminal| terminal.terminal == view.terminal)
            {
                view = fresh;
            }
        }
        // 等待期间被取消/接管：请求失败，不把半成品当结果。
        ctx.cancel.check()?;
    }
    let output = if wait_ms > 0 || view.finished() {
        Some(exec_output_json(&ctx.backend.guest_exec_read(
            id,
            &view.terminal,
            0,
            MAX_TERMINAL_READ_CHUNKS,
        )?))
    } else {
        None
    };
    Ok(json!({
        "accepted": true,
        "operation": match mode {
            GuestExecMode::OneShot => "guest_exec",
            GuestExecMode::Terminal => "terminal_create",
        },
        "terminal": exec_terminal_json(&view),
        "result": exec_result_json(&view),
        "output": output,
        "next": "accepted 只表示已受理；用 terminal_read（带上 terminal 与 next_seq）继续读取状态与输出，result 非空才表示已有终局",
    }))
}

/// 向自己创建的终端写入 stdin；只表示写入动作已受理。
fn terminal_write(ctx: &DispatchContext, args: Value) -> Result<Value, ControlError> {
    let request: args::TerminalWriteArgs = args::decode(args)?;
    let id = parse_machine_id(&request.vm_id)?;
    if request.data.len() > MAX_TERMINAL_WRITE_BYTES {
        return Err(ControlError::invalid(format!(
            "data 超过单次 stdin 上限 {MAX_TERMINAL_WRITE_BYTES} 字节；请分段写入"
        )));
    }
    let terminal = require_terminal(&request.terminal)?;
    let view = ctx.admit_exec_write(ControlOp::TerminalWrite, || {
        Ok(ctx
            .backend
            .guest_exec_write(id, &terminal, request.data, &ctx.caller.client_id)?)
    })?;
    Ok(json!({
        "accepted": true,
        "operation": "terminal_write",
        "terminal": exec_terminal_json(&view),
        "next": "写入已受理并入队；执行结果用 terminal_read 确认",
    }))
}

/// 关闭/取消自己创建的终端；取消动作入队后由来宾停掉进程。
fn terminal_close(ctx: &DispatchContext, args: Value) -> Result<Value, ControlError> {
    let request: args::TerminalCloseArgs = args::decode(args)?;
    let id = parse_machine_id(&request.vm_id)?;
    let terminal = require_terminal(&request.terminal)?;
    let view = ctx.admit_exec_write(ControlOp::TerminalClose, || {
        Ok(ctx
            .backend
            .guest_exec_cancel(id, &terminal, &ctx.caller.client_id)?)
    })?;
    Ok(json!({
        "accepted": true,
        "operation": "terminal_close",
        "terminal": exec_terminal_json(&view),
    }))
}

/// 读取终端：带 `terminal` 读输出与状态；不带时列出终端与最近审计（只读）。
fn terminal_read(ctx: &DispatchContext, args: Value) -> Result<Value, ControlError> {
    let request: args::TerminalReadArgs = args::decode(args)?;
    let id = parse_machine_id(&request.vm_id)?;
    let status = ctx.backend.guest_exec_status(id)?;
    match request.terminal {
        Some(raw) => {
            let terminal = require_terminal(&raw)?;
            let view = status
                .terminals
                .iter()
                .find(|candidate| candidate.terminal == terminal)
                .cloned()
                .ok_or_else(|| {
                    ControlError::new(
                        codes::INVALID_REQUEST,
                        "终端不存在或已被历史淘汰；不带 terminal 调用 terminal_read 查看当前终端",
                    )
                })?;
            let chunks = request
                .max_chunks
                .unwrap_or(1)
                .clamp(1, MAX_TERMINAL_READ_CHUNKS as u32) as usize;
            let output = ctx.backend.guest_exec_read(
                id,
                &terminal,
                request.after_seq.unwrap_or(0),
                chunks,
            )?;
            Ok(json!({
                "terminal": exec_terminal_json(&view),
                "output": exec_output_json(&output),
            }))
        }
        None => {
            let audit = ctx.backend.guest_exec_audit(id, 16)?;
            Ok(json!({
                "exec": exec_status_json(&status),
                "terminals": status.terminals.iter().map(exec_terminal_json).collect::<Vec<_>>(),
                "audit": audit.iter().map(exec_audit_json).collect::<Vec<_>>(),
            }))
        }
    }
}

/// 终端标识必须是 UUID；其它形状在触达适配器前拒绝。
fn require_terminal(raw: &str) -> Result<String, ControlError> {
    let parsed = uuid::Uuid::parse_str(raw.trim())
        .map_err(|_| ControlError::invalid("terminal 必须是 UUID（terminal_create 返回值）"))?;
    Ok(parsed.to_string())
}

/// 终端视图：程序、参数、标签、工作目录都已由适配器/规则层脱敏。
fn exec_terminal_json(view: &GuestExecTerminal) -> Value {
    json!({
        "terminal": view.terminal,
        "session_id": view.session_id,
        "host_generation": view.host_generation,
        "owner": view.owner,
        "program": view.program,
        "args": view.args,
        "cwd": view.cwd,
        "label": view.label,
        "mode": view.mode.as_str(),
        "state": view.phase.as_str(),
        "code": view.code,
        "exit_code": view.exit_code,
        "created_at": view.created_at.millis(),
        "started_at": view.started_at.map(|at| at.millis()),
        "ended_at": view.ended_at.map(|at| at.millis()),
        "deadline_at": view.deadline_at.map(|at| at.millis()),
        "stdout_bytes": view.stdout_bytes,
        "stderr_bytes": view.stderr_bytes,
        "truncated": view.truncated,
        "encoding_recovered": view.encoding_recovered,
        "finished": view.finished(),
        "succeeded": view.succeeded(),
    })
}

/// 执行结果：只有终态才存在；`succeeded` 只在正常退出且码 0、未截断时为真。
fn exec_result_json(view: &GuestExecTerminal) -> Option<Value> {
    if !view.finished() {
        return None;
    }
    Some(json!({
        "finished": true,
        "state": view.phase.as_str(),
        "code": view.code,
        "exit_code": view.exit_code,
        "succeeded": view.succeeded(),
        "truncated": view.truncated,
        "encoding_recovered": view.encoding_recovered,
        "stdout_bytes": view.stdout_bytes,
        "stderr_bytes": view.stderr_bytes,
    }))
}

/// 执行面状态。
fn exec_status_json(status: &GuestExecStatus) -> Value {
    json!({
        "enabled": status.enabled,
        "connected": status.connected,
        "session_id": status.session_id,
        "host_generation": status.host_generation,
        "taken_over": status.taken_over,
        "live": status.live,
        "queued": status.queued,
        "last_error": status.last_error.as_ref().map(|failure| json!({
            "code": failure.code,
            "action": failure.action,
            "at": failure.at.millis(),
        })),
    })
}

/// 增量输出页。
fn exec_output_json(output: &GuestExecOutput) -> Value {
    json!({
        "terminal": output.terminal,
        "chunks": output.chunks.iter().map(|chunk| json!({
            "seq": chunk.seq,
            "stream": chunk.stream,
            "data": chunk.data,
        })).collect::<Vec<_>>(),
        "next_seq": output.next_seq,
        "finished": output.finished,
        "truncated": output.truncated,
    })
}

/// 审计条目（已脱敏）。
fn exec_audit_json(entry: &taovm_application::GuestExecAuditEntry) -> Value {
    json!({
        "audit_id": entry.audit_id,
        "terminal": entry.terminal,
        "owner": entry.owner,
        "program": entry.program,
        "args": entry.args,
        "cwd": entry.cwd,
        "label": entry.label,
        "mode": entry.mode.as_str(),
        "state": entry.phase.as_str(),
        "code": entry.code,
        "exit_code": entry.exit_code,
        "created_at": entry.created_at.millis(),
        "updated_at": entry.updated_at.millis(),
        "stdout_bytes": entry.stdout_bytes,
        "stderr_bytes": entry.stderr_bytes,
        "truncated": entry.truncated,
    })
}

/// 把五个键鼠请求字段变成一条结构化命令。
///
/// 字段缺失与多余都逐项报错：一个拼错的 `notches` 被静默忽略，调用方就会以为
/// 已经滚动了。所有枚举值都拒绝未知写法，没有“默认成左键/控制键”的情况。
fn build_input_command(
    op: ControlOp,
    request: &args::ScreenInputArgs,
) -> Result<ScreenCommand, ControlError> {
    let foreign = args::foreign_input_fields(op, request);
    if !foreign.is_empty() {
        return Err(ControlError::invalid(format!(
            "{} 不接受字段：{}",
            op.wire(),
            foreign.join(", ")
        ))
        .with_hint("用 control_status 的能力清单确认每个操作的参数"));
    }
    let session = request.session;
    let frame_seq = request.frame_seq;
    match op {
        ControlOp::MouseMove => Ok(ScreenCommand::PointerMove {
            session,
            frame_seq,
            x: required_coordinate(request.x, "x")?,
            y: required_coordinate(request.y, "y")?,
        }),
        ControlOp::MouseClick => Ok(ScreenCommand::PointerClick {
            session,
            frame_seq,
            x: required_coordinate(request.x, "x")?,
            y: required_coordinate(request.y, "y")?,
            button: parse_button(request.button.as_deref())?,
        }),
        ControlOp::MouseDrag => Ok(ScreenCommand::PointerDrag {
            session,
            frame_seq,
            from_x: required_coordinate(request.from_x, "from_x")?,
            from_y: required_coordinate(request.from_y, "from_y")?,
            to_x: required_coordinate(request.to_x, "to_x")?,
            to_y: required_coordinate(request.to_y, "to_y")?,
            button: parse_button(request.button.as_deref())?,
        }),
        ControlOp::Scroll => Ok(ScreenCommand::Scroll {
            session,
            frame_seq,
            notches: request.notches.ok_or_else(|| {
                ControlError::invalid("scroll 需要 notches（±1 至 ±10，不能为 0）")
            })?,
        }),
        ControlOp::KeyPress => Ok(ScreenCommand::Key {
            session,
            frame_seq,
            key: parse_named_key(request.key.as_deref())?,
        }),
        ControlOp::Hotkey => Ok(ScreenCommand::Hotkey {
            session,
            frame_seq,
            modifiers: parse_modifiers(request.modifiers.as_deref())?,
            key: parse_stroke_key(request.key.as_deref())?,
        }),
        other => Err(ControlError::invalid(format!(
            "{} 不是键鼠操作",
            other.wire()
        ))),
    }
}

/// 必填坐标。缺字段时直接拒绝，不默认成 0（那会点左上角）。
fn required_coordinate(value: Option<u32>, field: &str) -> Result<u32, ControlError> {
    value.ok_or_else(|| {
        ControlError::invalid(format!("缺少坐标字段 {field}"))
            .with_hint("坐标是 screen_capture/screen_region 返回的原图帧像素位置，原点在左上角")
    })
}

/// 鼠标按键；省略时默认左键（单击的默认语义），但未知写法一律拒绝。
fn parse_button(raw: Option<&str>) -> Result<ScreenPointerButton, ControlError> {
    match raw {
        None => Ok(ScreenPointerButton::Left),
        Some(raw) => ScreenPointerButton::parse(raw).ok_or_else(|| {
            ControlError::invalid(format!("不支持的鼠标按键 `{raw}`"))
                .with_hint("使用 left、middle 或 right")
        }),
    }
}

/// 具名键；未知值拒绝，并按可用集合给出提示。
fn parse_named_key(raw: Option<&str>) -> Result<ScreenNamedKey, ControlError> {
    let Some(raw) = raw else {
        return Err(ControlError::invalid("key_press 需要 key"));
    };
    ScreenNamedKey::parse(raw).ok_or_else(|| {
        ControlError::invalid(format!("不支持的按键 `{raw}`"))
            .with_hint("支持 return、escape、tab、backspace、arrow_up/down/left/right")
    })
}

/// 组合键目标：单个可打印 ASCII 字符或一个具名键。多字符值是调用方搞错了 API。
fn parse_stroke_key(raw: Option<&str>) -> Result<ScreenStrokeKey, ControlError> {
    let Some(raw) = raw else {
        return Err(ControlError::invalid("hotkey 需要 key"));
    };
    let mut characters = raw.chars();
    if let (Some(character), None) = (characters.next(), characters.next()) {
        let key = ScreenStrokeKey::Char(character);
        if key.is_supported() {
            return Ok(key);
        }
        return Err(
            ControlError::invalid(format!("组合键不支持字符 `{character}`"))
                .with_hint("只支持可打印 ASCII；中文与输入法需要在来宾里用 P13 的文字通道"),
        );
    }
    ScreenNamedKey::parse(raw)
        .map(ScreenStrokeKey::Named)
        .ok_or_else(|| {
            ControlError::invalid(format!("不支持的组合键目标 `{raw}`"))
                .with_hint("使用单个可打印 ASCII 字符或 return/escape/tab/backspace/方向键")
        })
}

/// 修饰键列表。空列表、重复项与未知写法都在应用层拒绝：发出一个错位组合键
/// 比拒绝更糟。
fn parse_modifiers(
    raw: Option<&[String]>,
) -> Result<Vec<crate::screen::ScreenModifier>, ControlError> {
    let Some(raw) = raw else {
        return Err(ControlError::invalid("hotkey 需要 modifiers"));
    };
    if raw.is_empty() {
        return Err(
            ControlError::invalid("hotkey 至少需要一个修饰键").with_hint("普通按键请用 key_press")
        );
    }
    raw.iter()
        .map(|modifier| {
            crate::screen::ScreenModifier::parse(modifier).ok_or_else(|| {
                ControlError::invalid(format!("不支持的修饰键 `{modifier}`"))
                    .with_hint("使用 ctrl、alt、shift、meta")
            })
        })
        .collect()
}

/// Redacted machine view returned by every machine-returning operation.
///
/// The raw aggregate is deliberately not serialized to the AI channel: it carries
/// `shares[].host_path`, a bridged adapter name and pending-change values, which
/// are host context like the data-root path that `host_info` already withholds.
/// The view keeps everything an operator needs to decide the next step (state,
/// resources, pending fields, tasks) and replaces host-specific strings with
/// explicit "hidden" markers so a caller can tell the difference from "unset".
pub(crate) fn machine_view(machine: &taovm_domain::Machine) -> Value {
    let spec = machine.spec();
    let network = match &spec.network {
        NetworkMode::Nat => json!({"mode": "nat"}),
        NetworkMode::Bridged { .. } => {
            json!({"mode": "bridged", "interface_hidden": true})
        }
        NetworkMode::HostOnly => json!({"mode": "host_only"}),
        NetworkMode::Disconnected => json!({"mode": "disconnected"}),
    };
    let shares: Vec<Value> = spec
        .shares
        .iter()
        .map(|share| {
            json!({
                "guest_name": share.guest_name,
                "read_only": share.read_only,
                // The absolute host path never enters the control channel or an AI
                // transcript; the user sees it in the workbench.
                "host_path_hidden": true,
            })
        })
        .collect();
    // Pending changes keep the field and its effect but drop the value: a queued
    // share or network edit carries the same host strings.
    let pending: Vec<Value> = machine
        .pending()
        .changes()
        .iter()
        .map(|change| {
            json!({
                "field": change.field,
                "effect": change.field.effect(),
            })
        })
        .collect();
    let firmware = match &spec.firmware {
        FirmwareSelection::RuntimeDefault => json!({"kind": "runtime_default"}),
        // A user override label may name a local file, so only its kind is shown.
        FirmwareSelection::UserOverride { .. } => json!({"kind": "user_override"}),
    };
    // A bound install medium is part of the configuration an operator needs, but
    // its absolute path is not: the catalog snapshot is reduced to display facts
    // and the digest stays a content identity.
    let image = match &spec.image {
        Some(image) => json!({
            "reference_id": image.reference_id,
            "display_name": image.display_name,
            "family": image.family.as_str(),
            "platform": image.platform,
            "product_version": image.product_version,
            "product_build": image.product_build,
            "architectures": image.architectures.iter().map(|arch| arch.as_str()).collect::<Vec<_>>(),
            "size_bytes": image.size_bytes,
            "trust": image.trust.as_str(),
            "host_path_hidden": true,
        }),
        None => Value::Null,
    };
    json!({
        "id": machine.id().canonical(),
        "name": machine.name().as_str(),
        "state": machine.state().as_str(),
        "state_label": machine.state().label(),
        "revision": machine.revision(),
        "generation": machine.generation(),
        "spec": {
            "name": spec.name.as_str(),
            "description": spec.description,
            "guest": {
                "family": spec.guest.family.as_str(),
                "arch": spec.guest.arch.as_str(),
                "label": spec.guest.to_string(),
            },
            "cpu_count": spec.cpu_count,
            "memory_mib": spec.memory_mib,
            "disk_gib": spec.disk_gib,
            "network": network,
            "clipboard": spec.clipboard,
            "display": spec.display,
            "shares": shares,
            "guest_tools": spec.guest_tools,
        "ubuntu_tools_network": spec.ubuntu_tools_network,
            "firmware": firmware,
            "image": image,
        },
        "pending": {"changes": pending},
        "observed": {
            "state": machine.state().as_str(),
            "since_ms": machine.observed().since().millis(),
            "detail": machine.observed().detail(),
        },
        "runtime_bound": machine.runtime().is_some(),
        "operations": machine.operations().collect::<Vec<_>>(),
        "created_at_ms": machine.created_at().millis(),
        "updated_at_ms": machine.updated_at().millis(),
    })
}

/// 一台机器的资源监控应答（只读）。
///
/// 形状是刻意设计的：
/// - `available` + `reason`/`reason_code` 回答“有没有可归属的数值”；没有时
///   `metrics` 里**不出现** CPU/内存/I/O 字段，而不是填 0。这样调用方无法把
///   "没有会话"误读成"引擎空闲"。
/// - 有会话但进程已退出或 pid 被复用（`Unavailable`）时保留 pid/代次/采样
///   时间与原因，不保留最后一次读数。
/// - `age_ms` 让调用方判断新鲜度：采样只在工作台窗口打开时进行（前台 1 秒、
///   后台 5 秒），关闭窗口即停止；这不是持续推流。
/// - 不返回命令行、宿主路径或来宾数据。
pub(crate) fn metrics_view(
    machine: &taovm_domain::Machine,
    sample: Option<&MachineMetrics>,
    now_ms: i64,
) -> Value {
    use serde_json::Map;

    let linux = machine.spec().guest.family == GuestFamily::Linux;
    let domain_active = matches!(
        machine.state(),
        taovm_domain::LifecycleState::Running | taovm_domain::LifecycleState::Paused
    );
    let mut available = false;
    let mut reason: Option<String> = None;
    let mut reason_code: Option<&'static str> = None;
    let mut metrics = Value::Null;
    if let Some(sample) = sample {
        let age_ms = now_ms.saturating_sub(sample.sampled_at.millis()).max(0);
        let mut object = Map::new();
        object.insert("pid".to_owned(), json!(sample.pid));
        object.insert("generation".to_owned(), json!(sample.generation));
        object.insert("paused".to_owned(), json!(sample.paused));
        object.insert(
            "sampled_at_ms".to_owned(),
            json!(sample.sampled_at.millis()),
        );
        object.insert("age_ms".to_owned(), json!(age_ms));
        match &sample.reading {
            MetricsReading::Usage {
                cpu_percent,
                memory_bytes,
                disk_read_bytes,
                disk_written_bytes,
                cpu_history,
            } => {
                available = true;
                // 浮点只用于展示，保留两位小数，避免 12.300000190... 进入 AI 记录。
                object.insert(
                    "cpu_percent".to_owned(),
                    cpu_percent
                        .map(|value| json!((f64::from(value) * 100.0).round() / 100.0))
                        .unwrap_or(Value::Null),
                );
                object.insert(
                    "cpu_history_percent".to_owned(),
                    json!(
                        cpu_history
                            .iter()
                            .map(|value| (f64::from(*value) * 100.0).round() / 100.0)
                            .collect::<Vec<_>>()
                    ),
                );
                object.insert("memory_bytes".to_owned(), json!(memory_bytes));
                object.insert("disk_read_bytes".to_owned(), json!(disk_read_bytes));
                object.insert("disk_written_bytes".to_owned(), json!(disk_written_bytes));
                if memory_bytes.is_none()
                    || disk_read_bytes.is_none()
                    || disk_written_bytes.is_none()
                {
                    object.insert(
                        "counter_note".to_owned(),
                        json!("为 null 的计数器表示系统没有提供可读值；不显示 0 B 或推测值"),
                    );
                }
                if cpu_percent.is_none() {
                    object.insert(
                        "cpu_note".to_owned(),
                        json!(
                            "这是该进程的第一个采样点，没有可比的 CPU 区间；下一次采样后给出百分比"
                        ),
                    );
                }
            }
            MetricsReading::Unavailable {
                reason: unavailable,
            } => {
                reason = Some(unavailable.message().to_owned());
                reason_code = Some(unavailable.code());
            }
        }
        metrics = Value::Object(object);
    } else if !linux
        && matches!(
            machine.state(),
            taovm_domain::LifecycleState::Stopped | taovm_domain::LifecycleState::Crashed
        )
    {
        reason = Some("虚拟机未运行；没有可归属的引擎进程，不提供资源数值".to_owned());
        reason_code = Some("not_running");
    } else {
        // 包括：Linux 来宾（领域状态不反映 Ubuntu 会话）、启动/停止意图态、
        // 待观测状态，以及运行中但还没完成首个采样。这里如实合并说明，不猜。
        reason = Some(
            "没有可用的采样值：虚拟机可能未运行、尚未完成首个采样，或工作台窗口未打开；资源监控只在工作台窗口打开时进行".to_owned(),
        );
        reason_code = Some("no_sample");
    }
    json!({
        "vm_id": machine.id().canonical(),
        "vm_name": machine.name().as_str(),
        "state": machine.state().as_str(),
        "state_label": machine.state().label(),
        // Ubuntu 会话不写领域生命周期：有真实采样但领域状态仍是已关机时，
        // 必须明确说明这不是矛盾的“已关机却有占用”。
        "state_note": if linux && sample.is_some() && !domain_active {
            Some("Ubuntu 会话不写领域生命周期；资源值来自运行许可与已核实的进程身份")
        } else {
            None
        },
        "session_generation": machine.session_generation(),
        "available": available,
        "reason": reason,
        "reason_code": reason_code,
        "metrics": metrics,
        "sampling": {
            "source": "workbench_sampler",
            "foreground_interval_ms": METRICS_FOREGROUND_INTERVAL_MS,
            "background_interval_ms": METRICS_BACKGROUND_INTERVAL_MS,
            "note": "只在工作台窗口打开时采样；窗口关闭即停止。只返回最近一次真实采样，不会为查询临时采样。",
        },
    })
}

/// Append the engine gap to a refusal hint.
///
/// Only when the engine is actually unavailable: with a real adapter the hint is
/// left untouched, because the use case's message is the complete answer.
fn annotate_engine_gap(ctx: &DispatchContext, error: ControlError) -> ControlError {
    let engine = ctx.backend.engine_availability();
    if engine.available {
        return error;
    }
    let mut hint = error.hint().unwrap_or_default().to_owned();
    if !hint.is_empty() {
        hint.push('；');
    }
    hint.push_str("运行引擎不可用：");
    hint.push_str(&engine.message);
    if let Some(next) = &engine.hint {
        hint.push('（');
        hint.push_str(next);
        hint.push('）');
    }
    error.with_hint(hint)
}

/// Static facts about this manager. Deliberately contains no absolute paths: the
/// response is written to AI transcripts, and a data-root path is user context.
fn host_info(ctx: &DispatchContext) -> Result<Value, ControlError> {
    let storage = ctx.backend.diagnostics().map_err(ControlError::from)?;
    let engine = ctx.backend.engine_availability();
    Ok(json!({
        "server": {
            "name": "taovm-manager-host",
            "version": env!("CARGO_PKG_VERSION"),
            "protocol": crate::wire::PROTOCOL_VERSION,
        },
        "host_platform": platform_json(ctx.backend.host_platform()),
        "storage": {
            "schema_version": storage.schema_version,
            "journal_mode": storage.journal_mode,
            "machine_count": storage.machine_count,
            "runtime_count": storage.runtime_count,
            "quick_check": storage.quick_check,
        },
        "engine": engine_json(&engine),
        "control": {
            "enabled": ctx.enabled,
            "paused": ctx.paused,
            "scope": "all_machines",
            "paired_clients": ctx.clients().len(),
        },
        "caller": caller_json(ctx),
    }))
}

/// Real, read-only capability measurement.
///
/// This is the one operation that can take seconds: it runs the same host probe
/// the workbench uses (fixed read-only scripts, no caller-supplied paths). It is
/// cancellable, bounded by the request deadline, and serialized by the probe gate
/// so several clients cannot multiply the work.
///
/// Only `HostReport::control_view()` is returned: the probe's local report names
/// the trusted PowerShell executable, the data volume and Vulkan ICD manifests,
/// which are host context that must not reach an AI transcript. The settings page
/// calls the backend directly and keeps the original report.
fn host_capabilities(ctx: &DispatchContext) -> Result<Value, ControlError> {
    let permit = ctx.probe_gate.try_acquire().map_err(|_| {
        ControlError::new(codes::BUSY, "已有一次宿主探测在进行中")
            .with_hint("等待当前探测结束后重试；控制通道不并发运行系统查询")
            .retryable(true)
    })?;
    let report = ctx
        .backend
        .probe_host_environment(
            taovm_application::host::HostProbeRequest::default(),
            &ctx.cancel,
        )
        .map_err(ControlError::from)?;
    drop(permit);
    let engine = ctx.backend.engine_availability();
    Ok(json!({
        "engine": engine_json(&engine),
        "host": report.control_view(),
        "screen": screen_json(ctx),
        "authorization": authorization_json(ctx),
        "capabilities": capability_json(ctx),
        "withheld": withheld_json(),
        "unimplemented": unimplemented_json(),
    }))
}

/// Authorization and discovery answer for the current caller.
fn control_status(ctx: &DispatchContext) -> Result<Value, ControlError> {
    Ok(json!({
        "server": {
            "name": "taovm-manager-host",
            "version": env!("CARGO_PKG_VERSION"),
            "protocol": crate::wire::PROTOCOL_VERSION,
        },
        "host_platform": platform_json(ctx.backend.host_platform()),
        "engine": engine_json(&ctx.backend.engine_availability()),
        "control": {"enabled": ctx.enabled, "paused": ctx.paused},
        "caller": caller_json(ctx),
        "authorization": authorization_json(ctx),
        "clients": ctx.clients(),
        "screen": screen_json(ctx),
        "capabilities": capability_json(ctx),
        "withheld": withheld_json(),
        "unimplemented": unimplemented_json(),
    }))
}

/// 屏幕与输入能力的发现块。
///
/// 能力声明必须诚实：`pixel_source` 写死 QMP 单帧，`verified_guest_pixels` 恒为
/// false（与托管 vGPU 桌面的一致性尚未真机验收），并明确“同一时间只有一个
/// 客户端可写”。AI 靠这份报告就能判断下一步该做什么，不用先失败一次再猜。
fn screen_json(ctx: &DispatchContext) -> Value {
    json!({
        "pixel_source": taovm_application::CONSOLE_PIXEL_SOURCE_QMP_SCREENDUMP,
        "verified_guest_pixels": false,
        "observe": true,
        "input": true,
        "single_writer": true,
        "max_capture_bytes": crate::wire::MAX_CAPTURE_FRAME_BYTES,
        "max_input_frame_age_ms": crate::screen::MAX_INPUT_FRAME_AGE_MS,
        "max_capture_wait_ms": MAX_CAPTURE_WAIT_MS,
        // 输入是否“过时”看的是画面身份：发送前重采一帧并比对像素校验和。
        "frame_identity": "pixel_checksum",
        "writer": ctx.screen.holder_line(),
        "notes": [
            "截图来自正在工作的唯一 QMP 会话（screendump 单帧 → PNG），不另开第二条通道",
            "screen_region 与 screen_capture 共用同一取帧限流与权限；PNG 只含所选区域，frame 仍是原图标记，输入坐标仍为原图像素",
            "多客户端可同时观察，键鼠写入同一时间只允许一个客户端；用户本机操作优先",
            "输入前会重新采一帧：画面没变则把命令重绑到新帧序号，画面变了则拒绝并撤销写入权",
            "关闭连接/撤销授权/接管/超时都会主动释放写入权并释放按住的键",
        ],
    })
}

/// Per-machine summary used by `vm_list`.
///
/// The full aggregate can be large (tasks, lease, runtime locks), so the list view
/// returns what an operator or AI needs to choose a target and asks for `vm_get`
/// when details matter. That keeps every response inside the frame bound.
fn machine_list_json(ctx: &DispatchContext, list: &MachineList) -> Result<Value, ControlError> {
    let host = ctx.backend.host_platform();
    let machines: Vec<Value> = list
        .machines
        .iter()
        .map(|machine| {
            let spec = machine.spec();
            let (queued, running, interrupted) = task_counts(machine);
            json!({
                "id": machine.id().canonical(),
                "name": machine.name().as_str(),
                "state": machine.state().as_str(),
                "state_label": machine.state().label(),
                "guest": {
                    "family": spec.guest.family.as_str(),
                    "arch": spec.guest.arch.as_str(),
                    "label": spec.guest.to_string(),
                },
                "cpu_count": spec.cpu_count,
                "memory_mib": spec.memory_mib,
                "disk_gib": spec.disk_gib,
                "revision": machine.revision(),
                "generation": machine.generation(),
                "pending_changes": machine.pending().len(),
                "tasks": {
                    "queued": queued,
                    "running": running,
                    "interrupted": interrupted,
                    "total": machine.operations().count(),
                },
                "runtime_bound": machine.runtime().is_some(),
                "support": support_json(host.support_level(spec.guest)),
                "created_at_ms": machine.created_at().millis(),
                "updated_at_ms": machine.updated_at().millis(),
            })
        })
        .collect();
    let issues: Vec<Value> = list
        .issues
        .iter()
        .map(|issue| {
            json!({
                "vm_id": issue.machine_id.map(|id| id.canonical()),
                "message": issue.message,
            })
        })
        .collect();
    Ok(json!({
        "count": machines.len(),
        "machines": machines,
        "issues": issues,
    }))
}

/// Task counts by coarse bucket. `Interrupted` is separate because recovery turns
/// running tasks into that state and the caller must see it rather than "running".
fn task_counts(machine: &taovm_domain::Machine) -> (usize, usize, usize) {
    let mut queued = 0;
    let mut running = 0;
    let mut interrupted = 0;
    for operation in machine.operations() {
        match operation.status() {
            OperationStatus::Queued => queued += 1,
            OperationStatus::Running => running += 1,
            OperationStatus::Interrupted => interrupted += 1,
            _ => {}
        }
    }
    (queued, running, interrupted)
}

/// List tasks across machines, or only the requested one.
fn task_list(ctx: &DispatchContext, vm_id: Option<&str>) -> Result<Value, ControlError> {
    let machines: Vec<taovm_domain::Machine> = match vm_id {
        Some(raw) => vec![find_machine(ctx, raw)?],
        None => ctx.backend.list_machines()?.machines,
    };
    let mut tasks = Vec::new();
    let mut total = 0usize;
    for machine in &machines {
        for operation in machine.operations() {
            total += 1;
            tasks.push(task_json(machine, operation));
        }
    }
    Ok(json!({"count": total, "tasks": tasks}))
}

/// One task with its owning machine, so the caller can act without a second
/// lookup and without mixing task ids from two machines.
fn task_json(machine: &taovm_domain::Machine, operation: &Operation) -> Value {
    json!({
        "vm_id": machine.id().canonical(),
        "vm_name": machine.name().as_str(),
        "task": operation,
    })
}

/// Image catalog without host paths.
///
/// Shape follows the same rule as [`machine_view`]: identity, size, trust and
/// usage are what a caller needs to choose or explain a medium; the absolute path
/// stays in the workbench because it is user host context.
fn image_list(ctx: &DispatchContext) -> Result<Value, ControlError> {
    let library = ctx.backend.image_library()?;
    let usage = ctx.backend.image_usage()?;
    Ok(image_list_json(&library, &usage))
}

/// Pure redaction step for the image catalog.
///
/// Split from [`image_list`] so the "no host path, no secret" property can be
/// asserted without a manager, SQLite or the filesystem. Any new field added to
/// the response has to pass through this function, which is the one place that
/// decides what leaves the channel.
pub(crate) fn image_list_json(
    library: &taovm_application::ImageLibraryView,
    usage: &[taovm_application::ImageUsage],
) -> Value {
    let mut users = std::collections::BTreeMap::new();
    for entry in usage {
        let names = entry
            .machines
            .iter()
            .map(|machine| {
                json!({
                    "vm_id": machine.machine_id.canonical(),
                    "vm_name": machine.name,
                })
            })
            .collect::<Vec<_>>();
        users.insert(entry.reference_id, names);
    }
    let images: Vec<Value> = library
        .images
        .iter()
        .map(|image| {
            let used_by = users.get(&image.reference_id).cloned().unwrap_or_default();
            json!({
                "reference_id": image.reference_id,
                "display_name": image.display_name,
                "format": image.format_label,
                "origin": image.origin_label,
                "platform": image.platform,
                "product_version": image.product_version,
                "product_build": image.product_build,
                "architectures": image.architectures.iter().map(|arch| arch.as_str()).collect::<Vec<_>>(),
                "size_bytes": image.size_bytes,
                "trust": image.trust.as_str(),
                "trust_label": image.trust.label(),
                "presence": image.presence,
                "presence_label": image.presence.label(),
                "in_use": !used_by.is_empty(),
                "used_by": used_by,
                "host_path_hidden": true,
            })
        })
        .collect();
    let issues: Vec<Value> = library
        .issues
        .iter()
        .map(|issue| {
            json!({
                "reference_id": issue.reference_id,
                "message": issue.message,
            })
        })
        .collect();
    json!({
        "count": images.len(),
        "images": images,
        "issues": issues,
    })
}

/// 统一把外发说明文本里的宿主绝对路径替换为占位符。
///
/// 为什么在构造视图时也做一次：服务端响应出口还会统一脱敏，但直接调用
/// `dispatch` 的单测或未来复用路径不应因此看到数据根。纯文本替换不改变字段语义。
fn safe_channel_text(raw: &str) -> String {
    crate::redact::redact_host_paths(raw).into_owned()
}

/// 结构化错误的安全 JSON 视图；只保留稳定码、说明、下一步与可重试标记。
fn control_error_json(error: &ControlError) -> Value {
    json!({
        "code": error.code(),
        "message": safe_channel_text(error.message()),
        "hint": error.hint().map(safe_channel_text),
        "retryable": error.is_retryable(),
    })
}

/// 把一个只读子组件包装成“成功数据或结构化错误”。
///
/// 聚合诊断里单个子系统读取失败不能抹掉其他只读事实；错误仍保留稳定码，
/// 调用方可以区分“没有该项”与“该项读取失败”。
fn component_json<T>(result: Result<T, ControlError>, map: impl FnOnce(T) -> Value) -> Value {
    match result {
        Ok(value) => map(value),
        Err(error) => json!({"available": false, "error": control_error_json(&error)}),
    }
}

/// 进程内“正在运行且会话已核验”的控制证明。
///
/// 为什么不能只看 `state == running`：重启和运行态写操作都要求已验证的运行
/// 会话；重开后仅有状态记录的机器没有控制证明，不能对其宣称可重启。
fn has_verified_control(machine: &taovm_domain::Machine) -> bool {
    matches!(
        machine.state(),
        taovm_domain::LifecycleState::Running | taovm_domain::LifecycleState::Paused
    ) && machine
        .session()
        .is_some_and(taovm_domain::RunSession::is_verified)
}

/// 注册运行时元数据的安全视图。
///
/// 不输出 `destination`/`install_rel`/可执行文件路径：这些是宿主目录上下文，
/// 会进入 AI 会话记录；只保留身份、版本、哈希、验证状态与用户固件摘要。
fn runtime_list_json(registrations: &[taovm_application::RuntimeRegistration]) -> Value {
    let runtimes: Vec<Value> = registrations
        .iter()
        .map(|registration| {
            json!({
                "runtime_id": registration.runtime_id.canonical(),
                "kind": registration.kind,
                "version": registration.version,
                "build": registration.build,
                "api": registration.api,
                "commit": registration.commit,
                "manifest_sha256": registration.manifest_sha256,
                "verified": registration.verified,
                "already_registered": registration.already_registered,
                "user_firmware": registration.user_firmware.as_ref().map(|firmware| json!({
                    "origin": firmware.origin,
                    "label": firmware.label,
                    "sha256": firmware.sha256,
                    "size_bytes": firmware.size_bytes,
                    "bindable": firmware.bindable,
                })),
                "host_path_hidden": true,
            })
        })
        .collect();
    json!({
        "count": runtimes.len(),
        "runtimes": runtimes,
        "host_path_hidden": true,
    })
}

/// `runtime_list` 入口：只读已登记元数据，不读取或校验运行时目录内容。
fn runtime_list(ctx: &DispatchContext) -> Result<Value, ControlError> {
    let registrations = ctx.backend.registered_runtimes()?;
    Ok(runtime_list_json(&registrations))
}

/// 网络模式的安全视图：桥接模式只保留隐藏标记，绝不带出宿主网卡名称。
fn network_mode_json(mode: &NetworkMode) -> Value {
    match mode {
        NetworkMode::Nat => json!({"mode": "nat"}),
        NetworkMode::Bridged { .. } => json!({"mode": "bridged", "interface_hidden": true}),
        NetworkMode::HostOnly => json!({"mode": "host_only"}),
        NetworkMode::Disconnected => json!({"mode": "disconnected"}),
    }
}

/// 配置里的环回转发规则：地址固定为 127.0.0.1，不接收宿主路径或网卡名。
fn port_forwards_json(forwards: &[taovm_domain::PortForward]) -> Vec<Value> {
    forwards
        .iter()
        .map(|forward| {
            json!({
                "host_address": taovm_domain::LOOPBACK_FORWARD_HOST,
                "host_port": forward.host_port(),
                "guest_port": forward.guest_port(),
            })
        })
        .collect()
}

/// 端口转发状态机的稳定字符串；调用方按它分支，不解析中文标签。
fn port_forward_state_str(state: taovm_application::PortForwardStateView) -> &'static str {
    use taovm_application::PortForwardStateView as State;
    match state {
        State::NotRequested => "not_requested",
        State::Confirmed => "confirmed",
        State::Observed => "observed",
        State::Unconfirmed => "unconfirmed",
        State::Invalidated => "invalidated",
    }
}

/// 转发证据来源的结构化白名单：只认可已知来源码，不转发任意原始标签文本。
fn forwarding_source_code(raw: Option<&str>) -> Option<&'static str> {
    match raw {
        Some(label) if label.starts_with("本次运行会话") => Some("run_session"),
        Some(label) if label.starts_with("运行许可") => Some("persisted_run"),
        Some(label) if label.starts_with("安装阶段") => Some("install_phase"),
        Some(_) => Some("other"),
        None => None,
    }
}

/// 转发报告的结构化白名单视图。
///
/// 不直接回传应用层 `facts`/`missing`/`detail` 自由文本，也不输出 `pid` /
/// `process_start_time`：真实 `build_report()` 会把进程 PID 与启动时间写进这些
/// 文本，原样透传会绕过字段裁剪。这里只由状态枚举与逐条结构化规则推导允许的
/// 代码与端口事实，文本说明固定为白名单常量，不包含宿主进程身份。
fn forwarding_report_json(report: &taovm_application::PortForwardReportView) -> Value {
    use taovm_application::PortForwardStateView as State;
    let mut facts = Vec::new();
    let mut missing = Vec::new();
    let (detail, state_fact) = match report.state {
        State::NotRequested => ("本次启动未登记回环转发规则", Some("no_forward_requested")),
        State::Confirmed => (
            "受控会话已确认回环转发监听",
            Some("controlled_session_confirmed"),
        ),
        State::Observed => (
            "仅观察到启动证据与端口占用，未确认监听来源",
            Some("listener_observed"),
        ),
        State::Unconfirmed => ("转发证据不完整，未确认监听归属", None),
        State::Invalidated => (
            "转发已失效或不再由本次会话监听",
            Some("forwarding_invalidated"),
        ),
    };
    if let Some(code) = state_fact {
        facts.push(json!({"code": code}));
    }
    match report.state {
        State::Observed => missing.push(json!({"code": "control_channel_missing"})),
        State::Unconfirmed => missing.push(json!({"code": "forwarding_evidence_incomplete"})),
        _ => {}
    }
    for rule in &report.rules {
        if rule.listener_present {
            facts.push(json!({
                "code": "listener_present",
                "host_port": rule.host_port,
                "guest_port": rule.guest_port,
            }));
        } else if matches!(report.state, State::Observed | State::Confirmed) {
            missing.push(json!({
                "code": "listener_absent",
                "host_port": rule.host_port,
                "guest_port": rule.guest_port,
            }));
        }
        if rule.qemu_reported {
            facts.push(json!({
                "code": "qemu_reported",
                "host_port": rule.host_port,
                "guest_port": rule.guest_port,
            }));
        }
    }
    json!({
        "available": true,
        "state": port_forward_state_str(report.state),
        "state_label": report.state.label(),
        "confirmed": report.state.is_confirmed(),
        "usable": report.state.is_usable(),
        "generation": report.generation,
        "source": forwarding_source_code(report.source.as_deref()),
        "rules": report.rules.iter().map(|rule| json!({
            "host_address": taovm_domain::LOOPBACK_FORWARD_HOST,
            "host_port": rule.host_port,
            "guest_port": rule.guest_port,
            "listener_present": rule.listener_present,
            "qemu_reported": rule.qemu_reported,
        })).collect::<Vec<_>>(),
        "facts": facts,
        "missing": missing,
        "detail": detail,
        "checked_at_ms": report.checked_at.millis(),
    })
}

/// `network_get` 视图：配置与真实转发事实分块并列，转发报告读不到时不伪造状态。
///
/// 目标是只读诊断而非配置编辑：不修改网络或转发，不返回桥接网卡名与任意宿主
/// 路径；配置与当前启动证据可能不同，因此两段都标明来源。
fn network_get_json(
    ctx: &DispatchContext,
    machine: &taovm_domain::Machine,
) -> Result<Value, ControlError> {
    let spec = machine.spec();
    let network = network_mode_json(&spec.network);
    let port_forwards = port_forwards_json(&spec.port_forwards);
    let forwarding = match ctx.backend.port_forward_report(machine.id()) {
        Ok(report) => forwarding_report_json(&report),
        Err(error) => {
            let error: ControlError = error.into();
            json!({
                "available": false,
                "state": "unavailable",
                "state_label": "无法读取转发报告",
                "confirmed": false,
                "usable": false,
                "rules": [],
                "facts": [],
                "missing": [{"code": "forwarding_report_unavailable"}],
                "detail": "转发报告暂不可读；不把配置当成已监听",
                "error": control_error_json(&error),
            })
        }
    };
    Ok(json!({
        "vm_id": machine.id().canonical(),
        "vm_name": machine.name().as_str(),
        "state": machine.state().as_str(),
        "state_label": machine.state().label(),
        "network": network.clone(),
        "port_forwards": port_forwards.clone(),
        "config": {
            "network": network,
            "port_forwards": port_forwards,
            "guest_tools": spec.guest_tools,
            "ubuntu_tools_network": spec.ubuntu_tools_network,
        },
        "forwarding": forwarding,
        "host_path_hidden": true,
    }))
}

/// 执行面状态的安全 JSON 视图；终端详情/程序参数不在这里重复展开。
///
/// `available` 表示能力已配置且当前已绑定协商会话，与发现清单使用同一
/// 判定；关闭 Tools、失效绑定或未连接时不能只把状态查询成功当成可用。
fn guest_exec_status_json(status: &taovm_application::GuestExecStatus) -> Value {
    json!({
        "available": status.enabled && status.connected,
        "enabled": status.enabled,
        "connected": status.connected,
        "taken_over": status.taken_over,
        "live": status.live,
        "queued": status.queued,
        "last_error": status.last_error.as_ref().map(|failure| json!({
            "code": failure.code,
            "action": safe_channel_text(&failure.action),
            "at_ms": failure.at.millis(),
        })),
    })
}

/// 文件面状态的安全 JSON 视图；只保留协商/连接与计数事实。
///
/// 与执行面相同，`available` 只反映已配置且同代次会话完成协商绑定。
fn guest_file_status_json(status: &taovm_application::GuestFileStatus) -> Value {
    json!({
        "available": status.enabled && status.connected,
        "enabled": status.enabled,
        "connected": status.connected,
        "queued": status.queued,
        "live": status.live,
        "last_error": status.last_error.as_ref().map(|failure| json!({
            "code": failure.code,
            "action": safe_channel_text(&failure.action),
            "at_ms": failure.at.millis(),
        })),
    })
}

/// 引导步骤状态的稳定字符串。
fn guest_step_state_str(state: taovm_application::GuestStepState) -> &'static str {
    use taovm_application::GuestStepState as State;
    match state {
        State::Ready => "ready",
        State::NeedsUser => "needs_user",
        State::Unavailable => "unavailable",
        State::Unverified => "unverified",
    }
}

/// `tools_status` 视图：只从纯读取互通快照与执行/文件面状态派生安全字段。
///
/// 为什么逐字段构造而不是直接序列化 `GuestInteropSnapshot`：快照里有宿主证书
/// 指纹、待批续接请求（其确认码是 `skip` 字段）等界面/安全上下文；AI 只需要
/// 是否连接、协商了哪些能力、阻断原因与下一步。配对窗口只报是否开启，不返回
/// 配对码；已配对来宾只报数量，不返回指纹或配对标识。查询走
/// `guest_interop_read_only`，不关闭失效通道，用户接管期间也可安全调用。
/// 控制层再按调用入口的机器记录统一裁剪关闭 Tools 的机器：即使适配器或旧
/// 后端仍报连接/使能，顶层、exec/files 与阻断原因也必须一致为禁用，避免
/// 把配置关闭的能力显示成可用。
fn tools_status_json(
    ctx: &DispatchContext,
    machine: &taovm_domain::Machine,
) -> Result<Value, ControlError> {
    let read_only = ctx.backend.guest_interop_read_only(machine.id())?;
    let tools_enabled = machine.spec().guest_tools;
    let mut snapshot = read_only.snapshot.clone();
    if !tools_enabled {
        // 与应用的只读快照保持同样的视图抑制；只改快照副本，不触碰适配器、
        // 通道或其他机器状态。
        snapshot.channel.listening = false;
        snapshot.channel.address = None;
        snapshot.channel.listener_error = None;
        snapshot.channel.listener_port = None;
        snapshot.channel.guest_endpoint = None;
        snapshot.channel.guest_endpoint_verified = false;
        snapshot.channel.pending_refresh = None;
        snapshot.channel.run_generation = None;
        snapshot.channel.pairing = None;
        snapshot.channel.session = None;
        snapshot.can_begin_pairing = false;
        snapshot.text = GuestTextStatus::unavailable("guest_tools_disabled");
        snapshot.image = GuestImageStatus::unavailable("guest_tools_disabled");
        snapshot.image.enabled = machine.spec().clipboard_images;
        if !snapshot
            .blockers
            .iter()
            .any(|blocker| blocker.code == GuestBlockerCode::GuestToolsDisabled)
        {
            snapshot.blockers.push(GuestBlocker::new(
                GuestBlockerCode::GuestToolsDisabled,
                "这台虚拟机的配置关闭了 TaoVM Tools",
                "启用 Tools 后先在来宾中完成首次配对；关闭期间不会建立通道",
            ));
        }
    }
    let snapshot = &snapshot;
    let channel = &snapshot.channel;
    let session = channel.session.as_ref().map(|session| {
        json!({
            "open": session.is_open(),
            "protocol": session.protocol,
            "capabilities": session.capabilities,
            "host_generation": session.host_generation,
            "opened_at_ms": session.opened_at.millis(),
            "closed_at_ms": session.closed_at.map(|time| time.millis()),
            "close_reason": session.close_reason,
            "heartbeats": session.heartbeats,
        })
    });
    let disabled_exec = GuestExecStatus::disabled();
    let disabled_files = GuestFileStatus::disabled();
    let exec = guest_exec_status_json(if tools_enabled {
        &read_only.exec
    } else {
        &disabled_exec
    });
    let files = guest_file_status_json(if tools_enabled {
        &read_only.files
    } else {
        &disabled_files
    });
    Ok(json!({
        "vm_id": machine.id().canonical(),
        "vm_name": machine.name().as_str(),
        "lifecycle": snapshot.lifecycle.as_str(),
        "lifecycle_label": snapshot.lifecycle.label(),
        "observation_confirmed": snapshot.observation_confirmed,
        "tools_enabled": machine.spec().guest_tools,
        "connected": snapshot.connected(),
        "binding_stale": read_only.binding_stale,
        "can_begin_pairing": snapshot.can_begin_pairing,
        "blockers": snapshot.blockers.iter().map(|blocker| json!({
            "code": blocker.code.as_str(),
            "message": safe_channel_text(&blocker.message),
            "hint": safe_channel_text(&blocker.hint),
        })).collect::<Vec<_>>(),
        "channel": {
            "listening": channel.listening,
            "address": channel.address,
            "guest_endpoint": channel.guest_endpoint,
            "guest_endpoint_verified": channel.guest_endpoint_verified,
            "run_generation": channel.run_generation,
            "paired_guest_count": channel.paired_guests.len(),
            "pairing_window_open": channel.pairing.is_some(),
            "pending_refresh": channel.pending_refresh.is_some(),
            "listener_error": channel.listener_error.as_deref().map(safe_channel_text),
            "registry_error": channel.registry_error.as_deref().map(safe_channel_text),
            "last_failure": channel.last_failure.as_ref().map(|failure| json!({
                "code": failure.code,
                "action": safe_channel_text(&failure.action),
                "at_ms": failure.at.millis(),
            })),
            "session": session,
        },
        "text": {
            "ready": snapshot.text.ready,
            "blocker": snapshot.text.blocker,
            "direction": snapshot.text.direction,
            "pending": snapshot.text.pending,
            "applied": snapshot.text.applied,
            "suppressed": snapshot.text.suppressed,
            "cancelled": snapshot.text.cancelled,
            "last_error": snapshot.text.last_error,
        },
        "image": {
            "enabled": snapshot.image.enabled,
            "ready": snapshot.image.ready,
            "blocker": snapshot.image.blocker,
            "direction": snapshot.image.direction,
            "pending": snapshot.image.pending,
            "applied": snapshot.image.applied,
            "suppressed": snapshot.image.suppressed,
            "cancelled": snapshot.image.cancelled,
            "last_error": snapshot.image.last_error,
        },
        "bootstrap": {
            "family": snapshot.bootstrap.family.as_str(),
            "steps": snapshot.bootstrap.steps.iter().map(|step| json!({
                "title": safe_channel_text(&step.title),
                "detail": safe_channel_text(&step.detail),
                "state": guest_step_state_str(step.state),
                "state_label": step.state.label(),
            })).collect::<Vec<_>>(),
        },
        "exec": exec,
        "files": files,
        "notes": snapshot.notes.iter().map(|note| safe_channel_text(note)).collect::<Vec<_>>(),
    }))
}

/// 活动分类的稳定字符串，供 vm_logs 与 vm_diagnose 共用。
fn activity_category_str(category: taovm_application::ActivityCategory) -> &'static str {
    use taovm_application::ActivityCategory as Category;
    match category {
        Category::Power => "power",
        Category::Config => "config",
        Category::Task => "task",
        Category::Connection => "connection",
    }
}

/// 活动严重程度的稳定字符串。
fn activity_severity_str(severity: taovm_application::ActivitySeverity) -> &'static str {
    use taovm_application::ActivitySeverity as Severity;
    match severity {
        Severity::Info => "info",
        Severity::Success => "success",
        Severity::Warning => "warning",
        Severity::Error => "error",
    }
}

/// 已脱敏活动记录的 JSON 视图。
///
/// 只映射闭集事件类型、中文标签与稳定结果码，不读取数据库原始 detail；活动
/// 仓储本身也有界，`limit` 只用于聚合诊断进一步截断响应体积。
fn vm_logs_json(
    ctx: &DispatchContext,
    machine: &taovm_domain::Machine,
    limit: usize,
) -> Result<Value, ControlError> {
    let records = ctx.backend.machine_activity(machine.id())?;
    let entries: Vec<Value> = records
        .iter()
        .take(limit)
        .map(|record| {
            json!({
                "id": record.id,
                "at_ms": record.at.millis(),
                "kind": record.kind.as_str(),
                "kind_label": record.label(),
                "category": activity_category_str(record.kind.category()),
                "severity": activity_severity_str(record.kind.severity()),
                "detail_code": record.detail_code,
            })
        })
        .collect();
    Ok(json!({
        "vm_id": machine.id().canonical(),
        "vm_name": machine.name().as_str(),
        "count": entries.len(),
        "total": records.len(),
        "truncated": records.len() > entries.len(),
        "entries": entries,
        "note": "只包含已脱敏的稳定事件类型与结果码；不含原始错误、路径、命令或凭据",
    }))
}

/// 单机运行时状态的安全视图；省略安装相对路径与宿主目标路径。
fn runtime_status_json(status: &taovm_application::MachineRuntimeStatus) -> Value {
    json!({
        "available": true,
        "bound": status.bound,
        "runtime_id": status.runtime_id.map(|id| id.canonical()),
        "runtime_label": status.runtime_label,
        "manifest_sha256": status.manifest_sha256,
        "runtime_present": status.runtime_present,
        "manifest_matches": status.manifest_matches,
        "engine_hash_matches": status.engine_hash_matches,
        "firmware_matches": status.firmware_matches,
        "firmware_label": status.firmware_label,
        "ready": status.ready,
        "blockers": status.blockers.iter().map(|item| safe_channel_text(item)).collect::<Vec<_>>(),
        "notes": status.notes.iter().map(|item| safe_channel_text(item)).collect::<Vec<_>>(),
        "host_path_hidden": true,
    })
}

/// `vm_diagnose` 聚合视图：每项独立读取，单个读取失败以结构化错误返回。
///
/// 全部组件都来自已有只读查询（机器/存储/运行时/采样缓存/互通/网络/活动）；
/// 不启动探测进程、不请求新采样、不创建 QMP 会话，也不改变任何聚合状态。
fn vm_diagnose_json(
    ctx: &DispatchContext,
    machine: &taovm_domain::Machine,
) -> Result<Value, ControlError> {
    let now_ms = crate::registry::now_ms();
    let machine_view_json = machine_view(machine);
    let storage = component_json(
        ctx.backend.diagnostics().map_err(ControlError::from),
        |diagnostics| {
            json!({
                "available": true,
                "schema_version": diagnostics.schema_version,
                "journal_mode": diagnostics.journal_mode,
                "machine_count": diagnostics.machine_count,
                "runtime_count": diagnostics.runtime_count,
                "quick_check": diagnostics.quick_check,
            })
        },
    );
    let runtime = component_json(
        ctx.backend
            .machine_runtime_status(machine.id())
            .map_err(ControlError::from),
        |status| runtime_status_json(&status),
    );
    let metrics = component_json(
        ctx.backend
            .machine_metrics(machine.id())
            .map_err(ControlError::from),
        |sample| metrics_view(machine, sample.as_ref(), now_ms),
    );
    let tools = match tools_status_json(ctx, machine) {
        Ok(value) => value,
        Err(error) => json!({"available": false, "error": control_error_json(&error)}),
    };
    let network = match network_get_json(ctx, machine) {
        Ok(value) => value,
        Err(error) => json!({"available": false, "error": control_error_json(&error)}),
    };
    let logs = match vm_logs_json(ctx, machine, 20) {
        Ok(value) => value,
        Err(error) => json!({"available": false, "error": control_error_json(&error)}),
    };
    Ok(json!({
        "vm_id": machine.id().canonical(),
        "vm_name": machine.name().as_str(),
        "state": machine.state().as_str(),
        "state_label": machine.state().label(),
        "revision": machine.revision(),
        "generation": machine.generation(),
        "has_verified_control": has_verified_control(machine),
        "machine": machine_view_json,
        "engine": engine_json(&ctx.backend.engine_availability()),
        "storage": storage,
        "runtime": runtime,
        "metrics": metrics,
        "tools": tools,
        "network": network,
        "logs": logs,
        "read_only": true,
        "note": "聚合只读快照；不启动探测进程、不触发新采样、不改变任何状态；文本字段不含宿主路径",
    }))
}

/// 快照页的只读视图：一致性阻断、证据、清单、目录问题与正在跑的任务。
///
/// 为什么一次返回三件事：调用方要判断“能不能拍”、“磁盘上有什么”与“现在在跑什么”；
/// 分开三次读取会让客户端把上一秒的清单与这一秒的进度混在一起。这里只报告事实，
/// 不自造百分比、不把未完成条目当成可用快照。
fn snapshot_view(ctx: &DispatchContext, id: MachineId) -> Result<Value, ControlError> {
    let readiness = ctx.backend.snapshot_readiness(id)?;
    let library = ctx.backend.snapshot_library(id)?;
    // running 与 last_run 必须来自**同一次**登记表读取：分两次调用会在“上一条结束、
    // 下一条受理”的窗口拼出“第 2 次在跑 + 第 1 次失败”的假状态，而客户端靠
    // task_id 对齐受理与终态。适配器只暴露成对读取的 SnapshotObservation。
    let observation = ctx.backend.snapshot_observation(id)?;
    let running = observation
        .running
        .map(|status| snapshot_task_json(id, &status));
    // 受理过的运行必须能查到结局：一致性/空间/数量门禁拒绝发生在写任何字节之前，
    // 磁盘上没有记录可读，这条终态是本进程唯一的答案。
    let last_run = observation.last.as_ref().map(snapshot_last_run_json);
    Ok(json!({
        "vm_id": id.canonical(),
        "ready": readiness.ready,
        "blockers": readiness
            .blockers
            .iter()
            .map(|blocker| json!({
                "code": blocker.code.as_str(),
                "message": blocker.message,
                "hint": blocker.hint,
            }))
            .collect::<Vec<_>>(),
        "evidence": readiness.evidence,
        "entries": library
            .entries
            .iter()
            .map(snapshot_entry_json)
            .collect::<Vec<_>>(),
        "issues": library
            .issues
            .iter()
            .map(|issue| json!({
                "name": issue.name,
                "code": issue.code,
                "message": issue.message,
            }))
            .collect::<Vec<_>>(),
        // 上限也一并返回：调用方不必猜到一个拒绝才知道有上限，而且这些数字
        // 与拒绝文案来自同一组常量。
        "limits": json!({
            "max_per_machine": MAX_SNAPSHOTS_PER_MACHINE,
            "max_concurrent": MAX_CONCURRENT_SNAPSHOT_TASKS,
            "label_max_chars": SNAPSHOT_LABEL_MAX_CHARS,
        }),
        "running": running,
        "last_run": last_run,
    }))
}

/// 一条快照条目。字段与磁盘清单一一对应，不含宿主管径。
fn snapshot_entry_json(entry: &SnapshotEntry) -> Value {
    json!({
        "snapshot_id": entry.id.canonical(),
        "label": entry.label,
        "state": entry.state.as_str(),
        "state_label": entry.state.label(),
        "attempt": entry.attempt,
        "schema_version": entry.schema_version,
        "created_at_ms": entry.created_at.millis(),
        "updated_at_ms": entry.updated_at.millis(),
        "disk_bytes": entry.disk_bytes,
        "stored_bytes": entry.stored_bytes,
        "checksum_sha256": entry.checksum_sha256,
        // 副本文件名是快照目录内的单段名字（不是路径）；保留它才能把“哪个文件”
        // 说清楚，而它不可能指向快照目录之外。
        "disk_name": entry.disk_name,
        "verified_at_ms": entry.verified_at.map(|time| time.millis()),
        "verify_ok": entry.verify_ok,
        "boot_volume_bytes": entry.boot_volume_bytes,
        "clone_ready": entry.clone_ready,
        "clone_blocker": entry.clone_blocker,
        "usable": entry.is_usable(),
        "can_retry": entry.can_retry(),
        // 结构化类别优先：文本可能来自磁盘上不可信的进度记录，调用方按码分支。
        "issue_kind": entry.issue_kind.map(|kind| kind.as_str()),
        "issue": entry.issue,
        // 已发布但辅助步骤失败时的告警；不影响 usable，界面/CLI 提示重新校验。
        "warnings": entry.warnings,
    })
}

/// 当前复制的阶段与字节数。`bytes_total` 为 0 表示还在核对/规划阶段，不是 100%。
fn snapshot_task_json(id: MachineId, status: &SnapshotTaskStatus) -> Value {
    json!({
        "task_id": status.task_id.get(),
        "vm_id": id.canonical(),
        "task_kind": status.task_kind.as_str(),
        "task_kind_label": status.task_kind.label(),
        "origin": status.origin.as_str(),
        "label": status.label,
        "phase": status.phase.as_str(),
        "phase_label": status.phase.label(),
        "bytes_done": status.bytes_done,
        "bytes_total": status.bytes_total,
        "written_bytes": status.written_bytes,
        "started_at_ms": status.started_at.millis(),
        "cancel_requested": status.cancel_requested,
    })
}

/// 最近一次运行的终态。
///
/// `persisted` 写死为 `false`：它描述的是本进程内的一次受理，重启后不存在；而
/// `entries[]` 里的条目才是磁盘事实。两者并列给出，调用方不用猜哪个能跨重开。
fn snapshot_last_run_json(outcome: &SnapshotRunOutcome) -> Value {
    json!({
        "task_id": outcome.task_id.get(),
        "vm_id": outcome.machine_id.canonical(),
        "origin": outcome.origin.as_str(),
        "task_kind": outcome.task_kind.as_str(),
        "task_kind_label": outcome.task_kind.label(),
        "target_machine_id": outcome.target_machine_id.map(|id| id.canonical()),
        "target_name": outcome.target_name,
        "label": outcome.label,
        "state": outcome.state.as_str(),
        "state_label": outcome.state.label(),
        "snapshot_id": outcome.snapshot_id.map(|id| id.canonical()),
        "phase": outcome.phase.as_str(),
        "phase_label": outcome.phase.label(),
        "code": outcome.code,
        "message": outcome.message,
        "hint": outcome.hint,
        "cancel_requested": outcome.cancel_requested,
        "started_at_ms": outcome.started_at.millis(),
        "finished_at_ms": outcome.finished_at.millis(),
        "persisted": false,
    })
}

/// 规范快照标识。非规范输入被拒绝，而不是尝试修正：目录名必须与清单严格对应。
fn parse_snapshot_id(raw: &str) -> Result<SnapshotId, ControlError> {
    SnapshotId::parse(raw).map_err(|_| {
        ControlError::invalid("快照标识不是规范 UUID")
            .with_hint("用 snapshot_list 输出里的 snapshot_id 原样重试")
    })
}

/// Resolve a machine by id through the list API.
///
/// The backend contract has no single-record read; using the list keeps one
/// source of truth (including decode issues) instead of adding a second path that
/// could disagree about a damaged record.
fn find_machine(
    ctx: &DispatchContext,
    raw_id: &str,
) -> Result<taovm_domain::Machine, ControlError> {
    let id = parse_machine_id(raw_id)?;
    let list = ctx.backend.list_machines()?;
    let damaged = list.issues.iter().any(|issue| issue.machine_id == Some(id));
    list.machines
        .into_iter()
        .find(|machine| machine.id() == id)
        .ok_or_else(|| {
            let error = ControlError::new(
                ServiceErrorCode::NotFound.as_str(),
                format!("找不到虚拟机 {raw_id}"),
            );
            if damaged {
                error.with_hint("该记录存在但无法解码；在管理器诊断中查看并修复")
            } else {
                error.with_hint("用 vm_list 列出可用标识")
            }
        })
}

/// Current revision of one machine, used when the caller omits the CAS guard.
fn current_revision(ctx: &DispatchContext, id: MachineId) -> Result<u64, ControlError> {
    let list = ctx.backend.list_machines()?;
    list.machines
        .into_iter()
        .find(|machine| machine.id() == id)
        .map(|machine| machine.revision())
        .ok_or_else(|| {
            ControlError::new(
                ServiceErrorCode::NotFound.as_str(),
                format!("找不到虚拟机 {id}"),
            )
            .with_hint("用 vm_list 列出可用标识")
        })
}

/// Build a machine spec from the documented create fields.
fn build_spec(request: &args::CreateVmArgs) -> Result<MachineSpec, ControlError> {
    let family = parse_family(&request.guest_family)?;
    let arch = match request.guest_arch.as_deref() {
        Some(raw) => parse_arch(raw)?,
        None => default_arch(family),
    };
    let name = MachineName::parse(&request.name)
        .map_err(|error| ControlError::invalid(error.message().to_owned()))?;
    let mut spec = MachineSpec::new(name, GuestProfile::new(family, arch));
    if let Some(description) = &request.description {
        spec = spec.with_description(description.clone());
    }
    if let Some(cpu_count) = request.cpu_count {
        spec = spec.with_cpu_count(cpu_count);
    }
    if let Some(memory_mib) = request.memory_mib {
        spec = spec.with_memory_mib(memory_mib);
    }
    if let Some(disk_gib) = request.disk_gib {
        spec = spec.with_disk_gib(disk_gib);
    }
    Ok(spec)
}

/// Build the ordered change list. Order follows the caller's fields but is
/// irrelevant to the domain: changes apply atomically.
fn build_changes(request: &args::UpdateVmArgs) -> Result<Vec<ConfigChange>, ControlError> {
    let mut changes = Vec::new();
    if let Some(name) = &request.name {
        let parsed = MachineName::parse(name)
            .map_err(|error| ControlError::invalid(error.message().to_owned()))?;
        changes.push(ConfigChange::name(parsed));
    }
    if let Some(description) = &request.description {
        changes.push(ConfigChange::description(description.clone()));
    }
    if let Some(cpu_count) = request.cpu_count {
        changes.push(ConfigChange::cpu_count(cpu_count));
    }
    if let Some(memory_mib) = request.memory_mib {
        changes.push(ConfigChange::memory_mib(memory_mib));
    }
    if let Some(disk_gib) = request.disk_gib {
        changes.push(ConfigChange::disk_gib(disk_gib));
    }
    Ok(changes)
}

/// Find one task inside a machine, refusing an id that belongs elsewhere.
fn find_task<'a>(
    machine: &'a taovm_domain::Machine,
    raw_id: &str,
) -> Result<&'a Operation, ControlError> {
    let id = parse_operation_id(raw_id)?;
    machine.operation(id).ok_or_else(|| {
        ControlError::new(
            ServiceErrorCode::NotFound.as_str(),
            format!("虚拟机「{}」没有任务 {raw_id}", machine.name()),
        )
        .with_hint("用 task_list 查看该虚拟机当前的任务标识")
    })
}

/// Parse a canonical machine id, turning the domain error into a request error.
fn parse_machine_id(raw: &str) -> Result<MachineId, ControlError> {
    MachineId::parse(raw).map_err(|error| {
        ControlError::invalid(error.message().to_owned()).with_hint("使用 vm_list 返回的原始标识")
    })
}

/// Parse a canonical task id (machine-scoped, never a path fragment).
fn parse_operation_id(raw: &str) -> Result<OperationId, ControlError> {
    OperationId::parse(raw).map_err(|error| {
        ControlError::invalid(error.message().to_owned())
            .with_hint("使用 task_list 返回的原始任务标识")
    })
}

/// Map a guest family string; unknown values are refused, never defaulted.
fn parse_family(raw: &str) -> Result<GuestFamily, ControlError> {
    match raw {
        "macos" => Ok(GuestFamily::Macos),
        "windows" => Ok(GuestFamily::Windows),
        "linux" => Ok(GuestFamily::Linux),
        other => Err(ControlError::invalid(format!("不支持的系统类型 `{other}`"))
            .with_hint("使用 macos、windows 或 linux")),
    }
}

/// Map an architecture string. The aliases exist for CLI convenience only; the
/// canonical values are what the field documents.
fn parse_arch(raw: &str) -> Result<GuestArch, ControlError> {
    match raw {
        "aarch64" | "arm64" => Ok(GuestArch::Aarch64),
        "x86_64" | "x64" => Ok(GuestArch::X86_64),
        other => Err(ControlError::invalid(format!("不支持的架构 `{other}`"))
            .with_hint("使用 aarch64 或 x86_64")),
    }
}

/// First-class architecture per family; macOS is ARM64-only by product decision.
fn default_arch(family: GuestFamily) -> GuestArch {
    match family {
        GuestFamily::Macos => GuestArch::Aarch64,
        GuestFamily::Windows | GuestFamily::Linux => GuestArch::X86_64,
    }
}

/// Platform label. This is the domain matrix entry, not a capability claim.
fn platform_json(platform: taovm_domain::HostPlatform) -> Value {
    json!({"label": platform.label()})
}

/// Engine availability as a reason-bearing object: callers must see why, not a
/// bare `false`.
fn engine_json(engine: &EngineAvailability) -> Value {
    json!({
        "available": engine.available,
        "message": engine.message,
        "hint": engine.hint,
    })
}

/// Support level with a stable code and the user-facing label.
fn support_json(level: SupportLevel) -> Value {
    json!({
        "code": match level {
            SupportLevel::Supported => "supported",
            SupportLevel::Experimental => "experimental",
            SupportLevel::Planned => "planned",
            SupportLevel::Unsupported => "unsupported",
        },
        "label": level.label(),
    })
}

/// Caller identity echoed for audit. Contains the approved label and id only.
fn caller_json(ctx: &DispatchContext) -> Value {
    json!({
        "client_id": ctx.caller.client_id,
        "label": ctx.caller.label,
        "kind": match ctx.caller.kind {
            ClientKind::Cli => "cli",
            ClientKind::Mcp => "mcp",
            ClientKind::Desktop => "desktop",
            ClientKind::Manager => "manager",
        },
    })
}

/// Authorization facts for this caller (scope, timestamp, revocation rule).
fn authorization_json(ctx: &DispatchContext) -> Value {
    json!({
        "scope": "all_machines",
        "long_term": true,
        "client_id": ctx.caller.client_id,
        "label": ctx.caller.label,
        "paired_at_ms": ctx.caller.paired_at_ms,
        "revocation": "用户在管理器中执行 revoke 后立即失效",
    })
}

/// 一次能力发现所需的真实前置条件快照。
///
/// 为什么集中收集：`available_now` 要反映调用方现在能否直接调用，而不是只看入口
/// 开关。无机器、当前没有运行/已验证会话、Tools 未连接或未协商对应能力（执行面/
/// 文件面）都必须如实为 false。读取失败按不可用处理，不向调用方虚报可用，也不改变
/// 任何状态。
#[derive(Debug, Default)]
struct DiscoveryFacts {
    has_machine: bool,
    has_running: bool,
    has_running_verified: bool,
    has_paused_verified: bool,
    has_verified_active: bool,
    engine_available: bool,
    exec_connected: bool,
    exec_writable: bool,
    macos_exec_writable: bool,
    file_connected: bool,
}

/// 从现有只读后端接口收集发现条件。
///
/// 约束：不新增/不执行探测、不启动通道、不签发凭据；`guest_exec_status` 只在
/// 适配器真正绑定已协商 `guest_exec` 的会话后报 `connected=true`，`guest_file_status`
/// 同理代表已协商并绑定 `guest_files`。配置关闭 Tools 的机器直接跳过平面状态，
/// 与 `tools_status` 顶层一致按禁用处理；任一读取失败都保持对应能力 false。
fn discovery_facts(ctx: &DispatchContext) -> DiscoveryFacts {
    let mut facts = DiscoveryFacts {
        engine_available: ctx.backend.engine_availability().available,
        ..DiscoveryFacts::default()
    };
    let Ok(list) = ctx.backend.list_machines() else {
        return facts;
    };
    facts.has_machine = !list.machines.is_empty();
    for machine in &list.machines {
        let running = machine.state() == taovm_domain::LifecycleState::Running;
        let paused = machine.state() == taovm_domain::LifecycleState::Paused;
        let verified = machine
            .session()
            .is_some_and(taovm_domain::RunSession::is_verified);
        facts.has_running |= running;
        facts.has_running_verified |= running && verified;
        facts.has_paused_verified |= paused && verified;
        facts.has_verified_active |= (running || paused) && verified;
        if machine.spec().guest_tools
            && let Ok(status) = ctx.backend.guest_interop_read_only(machine.id())
            && !status.binding_stale
        {
            if status.exec.enabled && status.exec.connected {
                facts.exec_connected = true;
                if !status.exec.taken_over {
                    facts.exec_writable = true;
                    if machine.spec().guest.family == GuestFamily::Macos
                        && (running || paused)
                        && verified
                    {
                        facts.macos_exec_writable = true;
                    }
                }
            }
            if status.files.enabled && status.files.connected {
                facts.file_connected = true;
            }
        }
        if facts.has_running_verified
            && facts.has_paused_verified
            && facts.has_verified_active
            && facts.exec_connected
            && facts.exec_writable
            && facts.macos_exec_writable
            && facts.file_connected
        {
            break;
        }
    }
    facts
}

/// 按真实前置条件计算单个操作的 `available_now`。
///
/// 规则分层：入口开关与接管只放行读操作（已由 `guard` 强制）；主机级只读/建机
/// 不依赖已有机器；其余机器级操作要求至少有机器；运行态电源/屏幕/重启要求已有
/// 运行或已验证会话；执行面与文件面分别要求 Tools 已连接且已协商对应能力。
fn op_available_now(op: ControlOp, paused: bool, facts: &DiscoveryFacts) -> bool {
    match op {
        // 主机级能力与不依赖单台机器的列表/创建：入口启用且（若为写操作）未接管。
        ControlOp::HostInfo
        | ControlOp::HostCapabilities
        | ControlOp::ControlStatus
        | ControlOp::VmList
        | ControlOp::VmCreate
        | ControlOp::TaskList
        | ControlOp::ImageList
        | ControlOp::RuntimeList => true,
        // 执行面：读写分离；连接事实已包含是否协商 `guest_exec`。
        ControlOp::GuestExec
        | ControlOp::TerminalCreate
        | ControlOp::TerminalWrite
        | ControlOp::TerminalClose => !paused && facts.exec_writable,
        ControlOp::TerminalRead => facts.exec_connected,
        // 文件面：读写分离；连接事实已包含是否协商 `guest_files`。
        ControlOp::FileList | ControlOp::FileRead | ControlOp::FileDownload => facts.file_connected,
        ControlOp::FileWrite | ControlOp::FileUpload | ControlOp::FileMove => {
            !paused && facts.file_connected
        }
        // 协商 guest_exec 不证明 Tools 允许全部固定程序。缺少程序级证据时，
        // 发现保持不可确认；客户端仍可调用具体操作取得明确的缺失原因。
        ControlOp::RemoteLoginStatus
        | ControlOp::RemoteLoginEnable
        | ControlOp::RemoteLoginVerify
        | ControlOp::RemoteLoginDisable => false,
        // 电源与重启：必须有真实机器与会话证明，不能只看入口开关。
        ControlOp::VmStart => !paused && facts.engine_available && facts.has_machine,
        ControlOp::VmStop => !paused && facts.has_verified_active,
        ControlOp::VmPause => !paused && facts.has_running_verified,
        ControlOp::VmResume => !paused && facts.has_paused_verified,
        ControlOp::VmRestart => !paused && facts.has_running_verified,
        // 屏幕观察与输入依赖运行中的控制台会话；状态/释放至少要有目标机器。
        ControlOp::ScreenState | ControlOp::InputRelease => facts.has_machine,
        ControlOp::ScreenCapture
        | ControlOp::ScreenRegion
        | ControlOp::InputClaim
        | ControlOp::MouseMove
        | ControlOp::MouseClick
        | ControlOp::MouseDrag
        | ControlOp::Scroll
        | ControlOp::KeyPress
        | ControlOp::Hotkey => facts.has_running,
        // 其余机器级只读/配置/任务/快照/应用窗口/网络/诊断：至少存在一台机器。
        ControlOp::VmGet
        | ControlOp::VmUpdate
        | ControlOp::VmMetrics
        | ControlOp::TaskGet
        | ControlOp::TaskCancel
        | ControlOp::InstallStatus
        | ControlOp::NetworkGet
        | ControlOp::ToolsStatus
        | ControlOp::VmLogs
        | ControlOp::VmDiagnose
        | ControlOp::SnapshotList
        | ControlOp::SnapshotCreate
        | ControlOp::SnapshotCancel
        | ControlOp::VmClone
        | ControlOp::AppList
        | ControlOp::AppLaunch
        | ControlOp::AppAttach
        | ControlOp::WindowList
        | ControlOp::WindowFocus => facts.has_machine,
    }
}

/// Operation catalogue with availability computed from the current gates, so a
/// client can explain a refusal without guessing.
///
/// `guest_exec`/`terminal_*` 的 `available_now` 核对至少一台机器已连接且协商了
/// `guest_exec`；`file_*` 核对 `guest_files`；`vm_restart` 核对运行且已验证的
/// 受控会话；其他机器级操作无机器时为 false。具体调用仍会按 `vm_id` 复核运行态、
/// 允许列表、归属与错误分类。
fn capability_json(ctx: &DispatchContext) -> Value {
    let paused = ctx.paused;
    let enabled = ctx.enabled;
    let facts = if enabled {
        discovery_facts(ctx)
    } else {
        DiscoveryFacts::default()
    };
    Value::Array(
        ControlOp::ALL
            .iter()
            .map(|op| {
                let gate_available = enabled && (!paused || op.allowed_while_paused());
                let available_now = gate_available && op_available_now(*op, paused, &facts);
                let mut value = json!({
                    "op": op.wire(),
                    "summary": op.summary(),
                    "read_only": op.is_read_only(),
                    "needs_user_confirmation": op.needs_user_confirmation(),
                    "available_now": available_now,
                });
                if matches!(
                    op,
                    ControlOp::RemoteLoginStatus
                        | ControlOp::RemoteLoginEnable
                        | ControlOp::RemoteLoginVerify
                        | ControlOp::RemoteLoginDisable
                ) {
                    value["reason_code"] =
                        json!(if !enabled || paused || !facts.macos_exec_writable {
                            "guest_exec_not_ready"
                        } else {
                            "remote_login_programs_unverified"
                        });
                }
                value
            })
            .collect(),
    )
}

/// Actions the interface deliberately does not offer, each with the rule that
/// governs it. Discovery states the boundary instead of hiding it.
fn withheld_json() -> Value {
    Value::Array(
        WITHHELD_OPS
            .iter()
            .map(|(op, reason)| {
                json!({
                    "op": op,
                    "status": "withheld",
                    "reason_code": "withheld",
                    "reason": reason,
                })
            })
            .collect(),
    )
}

/// Plan 7.2 tools that exist only as planned API names so far.
///
/// 与 `withheld` 分开列出：调用方不会把“这阶段还没接”误认为“永远禁止”；
/// 每个条目给出稳定 `reason_code` 与说明，便于规划而不是静默缺席。
fn unimplemented_json() -> Value {
    Value::Array(
        crate::wire::UNIMPLEMENTED_OPS
            .iter()
            .map(|(op, reason)| {
                json!({
                    "op": op,
                    "status": "not_implemented",
                    "reason_code": "not_implemented",
                    "reason": reason,
                })
            })
            .collect(),
    )
}

/// 解析应用打开方式。未知写法直接拒绝，不能猜成“单独打开”或“快速启动”。
fn parse_open_mode(raw: Option<&str>) -> Result<OpenMode, ControlError> {
    match raw.unwrap_or("quick_launch") {
        "quick_launch" => Ok(OpenMode::QuickLaunch),
        "detached_window" => Ok(OpenMode::DetachedWindow),
        other => Err(
            ControlError::invalid(format!("未知的打开方式 `{other}`")).with_hint(
                "mode 只能是 quick_launch（来宾桌面激活）或 detached_window（宿主独立窗口）",
            ),
        ),
    }
}

/// 适配器类别的稳定文本。它是调用方判断“这是真实来宾还是夹具”的唯一依据。
fn adapter_str(adapter: taovm_application::apps::AppsAdapterKind) -> &'static str {
    match adapter {
        taovm_application::apps::AppsAdapterKind::Unavailable => "unavailable",
        taovm_application::apps::AppsAdapterKind::HostHelper => "host_helper",
        taovm_application::apps::AppsAdapterKind::Fixture => "fixture",
    }
}

/// `app_list` 的只读视图。
///
/// 为什么不含图标字节：MCP 结果会进入 AI 会话，一张图标就是几 MB 的 PNG；调用方
/// 需要的是 bundle、名称、运行状态与分组归属。也不含宿主路径：适配器细节文本由
/// 管理器自己生成，`machine_view` 的路径裁剪规则在这里继续成立。
fn app_list_json(machine: &taovm_domain::Machine, snapshot: &AppsSnapshot) -> Value {
    let entries = snapshot
        .entries
        .iter()
        .map(|entry| {
            let pinned: Vec<&str> = snapshot
                .groups
                .iter()
                .filter(|group| {
                    group
                        .slots
                        .iter()
                        .any(|slot| slot.bundle_id.matches(entry.bundle_id()))
                })
                .map(|group| group.kind.as_str())
                .collect();
            json!({
                "bundle_id": entry.bundle_id().as_str(),
                "name": entry.display_name().as_str(),
                "running": entry.is_running(),
                "window_count": entry.window_count(),
                "pinned_in": pinned,
                "has_icon": entry.icon().is_some(),
            })
        })
        .collect::<Vec<_>>();
    let groups = snapshot
        .groups
        .iter()
        .map(|group| {
            json!({
                "kind": group.kind.as_str(),
                "label": group.label,
                "entries": group
                    .slots
                    .iter()
                    .map(|slot| json!({
                        "bundle_id": slot.bundle_id.as_str(),
                        "name": slot.display_name,
                        "running": slot.running,
                        "window_count": slot.window_count,
                        "present": slot.present,
                        "last_used_micros": slot.last_used_micros,
                    }))
                    .collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>();
    json!({
        "vm_id": machine.id().to_string(),
        "vm_name": machine.name().as_str(),
        "running": snapshot.machine_generation.is_some(),
        "machine_generation": snapshot.machine_generation,
        "session_generation": snapshot.session_generation,
        "session_state": snapshot.session_state.as_str(),
        "adapter": adapter_str(snapshot.adapter),
        "adapter_label": snapshot.adapter_label,
        "adapter_detail": snapshot.adapter_detail,
        // “未验证”必须能从应答本身读出来，不能靠调用方猜 adapter 的含义。
        "verified": snapshot.is_verified(),
        "readiness": snapshot.readiness.label(),
        "notice": snapshot.notice,
        "rejected_rows": snapshot.rejected_rows,
        "sort_label": snapshot.sort.label(),
        "groups": groups,
        "entries": entries,
        "window_count": snapshot.windows.len(),
    })
}

/// `window_list` 的只读视图：窗口事实 + 每个窗口最近的展示状态。
fn window_list_json(snapshot: &AppsSnapshot, records: &[AppWindowRecord]) -> Value {
    let now = app_control_now_millis();
    let windows = snapshot
        .windows
        .iter()
        .map(|window| {
            let record = latest_presentation_record(
                records,
                snapshot.machine,
                snapshot.machine_generation,
                snapshot.session_generation,
                window.key,
            );
            json!({
                "key": window.key,
                "bundle_id": window.bundle_id.as_str(),
                "name": window.display_name,
                "role": window.role.label(),
                "phase": window.phase.as_str(),
                "first_frame_seen": window.first_frame_seen,
                "focused": window.focused,
                "input_ready": window.input_ready,
                "size": window.size.map(|size| json!({
                    "width": size.width(),
                    "height": size.height(),
                })),
                "failure": window.failure.map(|failure| failure.as_str()),
                "presentation": record.map(|record| presentation_json(&record.view(now))),
            })
        })
        .collect::<Vec<_>>();
    json!({
        "vm_id": snapshot.machine.to_string(),
        "running": snapshot.machine_generation.is_some(),
        "machine_generation": snapshot.machine_generation,
        "session_generation": snapshot.session_generation,
        "session_state": snapshot.session_state.as_str(),
        "focused": snapshot.focused,
        "adapter": adapter_str(snapshot.adapter),
        "adapter_label": snapshot.adapter_label,
        "verified": snapshot.is_verified(),
        "windows": windows,
    })
}

/// 一次启动/附着/聚焦的结果。`status` 只描述宿主窗口；`step`/`launched` 描述
/// 来宾侧事实。两者分开，调用方不会把“窗口没出现”误读成“应用没启动”。
fn app_action_json(outcome: &AppControlOutcome) -> Value {
    let window = outcome.window.and_then(|key| {
        outcome.snapshot.window(key).map(|info| {
            json!({
                "key": key,
                "bundle_id": info.bundle_id.as_str(),
                "name": info.display_name,
                "role": info.role.label(),
                "phase": info.phase.as_str(),
                "focused": info.focused,
                "input_ready": info.input_ready,
            })
        })
    });
    json!({
        "vm_id": outcome.snapshot.machine.to_string(),
        "status": outcome.status.as_str(),
        "status_label": outcome.status.label(),
        "pending": outcome
            .request
            .as_ref()
            .is_some_and(|view| !view.is_confirmed()),
        "step": outcome.step.as_str(),
        "reused": outcome.step.reuses_existing(),
        "launched": outcome.launched,
        "deduplicated": outcome.deduplicated,
        "machine_generation": outcome.snapshot.machine_generation,
        "session_generation": outcome.snapshot.session_generation,
        "window": window,
        "presentation": outcome.request.as_ref().map(presentation_json),
        "notice": outcome.notice,
        "adapter": adapter_str(outcome.snapshot.adapter),
        "adapter_label": outcome.snapshot.adapter_label,
        "verified": outcome.snapshot.is_verified(),
    })
}

/// 找到当前会话里某个窗口最近一条展示记录。
///
/// 为什么不能只按 `key` 匹配：窗口键只是来宾 `window_id`，机器重启或助手重连后
/// 会被新窗口复用。必须同时匹配机器、引擎代次与助手会话代次，否则上一代的
/// “已展示”或“已聚焦”会被错误贴到当前窗口上，控制面就变成了虚假状态。
fn latest_presentation_record(
    records: &[AppWindowRecord],
    machine: MachineId,
    machine_generation: Option<u64>,
    session_generation: u64,
    key: u64,
) -> Option<&AppWindowRecord> {
    records.iter().rev().find(|record| {
        record.machine == machine
            && record.machine_generation == machine_generation
            && record.session_generation == session_generation
            && record.key == key
    })
}

/// 一条展示请求的公开视图。`confirmed` 是调用方判断“工作台已确认”而不需要
/// 自己解释状态字符串的布尔值。
fn presentation_json(view: &AppWindowRequestView) -> Value {
    json!({
        "request_id": view.id,
        "kind": view.kind.as_str(),
        "status": view.status.as_str(),
        "requested_by": view.requested_by,
        "expires_in_ms": view.expires_in_millis,
        "detail": view.detail,
        "confirmed": view.is_confirmed(),
    })
}

/// 控制层自己的墙钟毫秒，用来计算展示请求的剩余生存期。
fn app_control_now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_application::{AppWindowRecordStatus, AppWindowRequestKind};

    /// 撤销发生在已提交修改之后时，不让外层错误映射丢失在途结果不确定性。
    #[test]
    fn remote_login_revocation_preserves_submitted_unknown_outcome() {
        let caps = taovm_application::RemoteLoginCapabilities::from_family(
            GuestFamily::Macos,
            true,
            false,
        );
        let view = RemoteLoginView::outcome_unknown(caps.clone(), "test");
        let refusal = ControlError::new(codes::AUTHORIZATION_REVOKED, "revoked");
        let result = finish_remote_login_admission(Ok(view), Some(refusal.clone())).unwrap();
        assert!(result.accepted);
        assert_eq!(result.changed, None);
        assert_eq!(result.outcome, "outcome_unknown");
        assert!(
            result
                .detail
                .unwrap()
                .contains(codes::AUTHORIZATION_REVOKED)
        );
        let unsubmitted = RemoteLoginView::capability_missing(caps);
        assert_eq!(
            finish_remote_login_admission(Ok(unsubmitted), Some(refusal))
                .unwrap_err()
                .code(),
            codes::AUTHORIZATION_REVOKED
        );
    }

    /// 能力发现不能把其他来宾的连接或用户接管期间的执行面标为 macOS 可用。
    #[test]
    fn remote_login_discovery_requires_writable_macos_session() {
        let mut facts = DiscoveryFacts {
            has_machine: true,
            exec_connected: true,
            exec_writable: true,
            ..DiscoveryFacts::default()
        };
        for op in [
            ControlOp::RemoteLoginStatus,
            ControlOp::RemoteLoginEnable,
            ControlOp::RemoteLoginVerify,
            ControlOp::RemoteLoginDisable,
        ] {
            assert!(!op_available_now(op, false, &facts));
            facts.macos_exec_writable = true;
            assert!(!op_available_now(op, true, &facts));
            // 连接只证明执行面存在，不能证明固定程序在 Tools 端获准。
            assert!(!op_available_now(op, false, &facts));
            facts.macos_exec_writable = false;
        }
    }

    /// 展示记录只能匹配同一台机器、同一引擎代次与同一助手会话；旧代次的终态
    /// 不能贴到复用窗口键的新窗口上。
    #[test]
    fn presentation_lookup_is_scoped_to_machine_and_session() {
        let machine = MachineId::new_v4();
        let other_machine = MachineId::new_v4();
        let make = |id: u64, machine_id: MachineId, machine_gen: Option<u64>, session: u64| {
            AppWindowRecord {
                id,
                machine: machine_id,
                machine_generation: machine_gen,
                session_generation: session,
                key: 42,
                kind: AppWindowRequestKind::Ensure,
                status: AppWindowRecordStatus::Presented,
                requested_by: "codex".to_owned(),
                client_id: "codex".to_owned(),
                expires_at_millis: 1,
                detail: None,
            }
        };
        let records = vec![
            make(1, machine, Some(1), 1),
            make(2, machine, Some(1), 2),
            make(3, machine, Some(2), 2),
            make(4, other_machine, Some(2), 2),
        ];
        assert_eq!(
            latest_presentation_record(&records, machine, Some(1), 2, 42).map(|record| record.id),
            Some(2)
        );
        assert_eq!(
            latest_presentation_record(&records, machine, Some(2), 2, 42).map(|record| record.id),
            Some(3)
        );
        assert!(latest_presentation_record(&records, machine, Some(3), 2, 42).is_none());
        assert!(latest_presentation_record(&records, machine, Some(1), 2, 7).is_none());
    }
}
