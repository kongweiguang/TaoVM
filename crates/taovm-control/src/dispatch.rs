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
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use taovm_application::{
    CancelToken, EngineAvailability, GuestExecMode, GuestExecOutput, GuestExecRequest,
    GuestExecStatus, GuestExecTerminal, GuestFileCompletion, MAX_CONCURRENT_SNAPSHOT_TASKS,
    MAX_SNAPSHOTS_PER_MACHINE, METRICS_BACKGROUND_INTERVAL_MS, METRICS_FOREGROUND_INTERVAL_MS,
    MachineList, MachineMetrics, MetricsReading, SNAPSHOT_LABEL_MAX_CHARS, ServiceErrorCode,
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

/// 当前是否至少有一台机器存在已连接且已协商 `guest_exec` 的执行面。
///
/// 为什么发现清单不能只看控制入口开关与 `paused`：`available_now=true` 是调用方
/// 判断“下一步能否直接调用”的依据；没有 Tools 会话或来宾未协商 `guest_exec` 时，
/// 写类调用会分别得到 `exec_not_connected` / `exec_capability_missing`，此时继续
/// 报 true 属于误导。`GuestExecStatus.connected` 只在宿主握手把执行面围栅绑定
/// 成功后才为真（未协商时同样是 false 并带 `last_error`），`enabled` 排除未配置
/// 执行面的后端；`taken_over` 为真时拒绝新提交，所以可写还要求未接管。
///
/// 返回值是（只读可用，可写可用）：`terminal_read` 在接管期间仍允许，但需要
/// 执行面已连接；写类操作需要已连接且未被接管。读取机器或状态失败一律按不可用
/// 处理，不向调用方虚报可用，也不改变现有 `WorkbenchBackend` 接口。
fn exec_availability(ctx: &DispatchContext) -> (bool, bool) {
    let Ok(list) = ctx.backend.list_machines() else {
        return (false, false);
    };
    let mut connected = false;
    let mut writable = false;
    for machine in &list.machines {
        let Ok(status) = ctx.backend.guest_exec_status(machine.id()) else {
            continue;
        };
        if status.enabled && status.connected {
            connected = true;
            if !status.taken_over {
                writable = true;
            }
        }
        if connected && writable {
            break;
        }
    }
    (connected, writable)
}

/// Operation catalogue with availability computed from the current gates, so a
/// client can explain a refusal without guessing.
///
/// `guest_exec`/`terminal_*` 的 `available_now` 还会核对至少一台机器的执行面已
/// 连接且协商了 `guest_exec`（见 [`exec_availability`]），避免未连接 Tools 或
/// 未协商能力时虚报可执行；具体调用仍按 `vm_id` 校验运行态、允许列表与终端归属。
fn capability_json(ctx: &DispatchContext) -> Value {
    let paused = ctx.paused;
    let enabled = ctx.enabled;
    let (exec_connected, exec_writable) = if enabled {
        exec_availability(ctx)
    } else {
        (false, false)
    };
    Value::Array(
        ControlOp::ALL
            .iter()
            .map(|op| {
                let gate_available = enabled && (!paused || op.allowed_while_paused());
                let available_now = match *op {
                    ControlOp::GuestExec
                    | ControlOp::TerminalCreate
                    | ControlOp::TerminalWrite
                    | ControlOp::TerminalClose => enabled && !paused && exec_writable,
                    ControlOp::TerminalRead => enabled && exec_connected,
                    _ => gate_available,
                };
                json!({
                    "op": op.wire(),
                    "summary": op.summary(),
                    "read_only": op.is_read_only(),
                    "needs_user_confirmation": op.needs_user_confirmation(),
                    // The entry must be enabled and, while the user holds control,
                    // only reads (plus an explicit release) are available.
                    "available_now": available_now,
                })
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
            .map(|(op, reason)| json!({"op": op, "reason": reason}))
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
