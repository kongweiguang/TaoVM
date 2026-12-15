// @author kongweiguang
//! 宿主侧来宾命令适配器：把 P12 已认证会话接到命令/终端规则层。
//!
//! 这个模块只有三件事：
//! 1. 在 `on_open` 用已认证的会话标识与宿主代次绑定围栏，`on_close` 解绑；
//! 2. 把 `exec_poll` 载荷交给 [`ExecPlane`] 并把应答写回；
//! 3. 给服务层一组查询/受理入口，让界面、CLI 与 MCP 都能看到真实状态。
//!
//! **它不派生进程。** 宿主侧唯一的执行路径是“把动作排进队列，等来宾轮询取走”；
//! 任何在这里调用 `std::process` 的实现都是越界，`exec.rs` 与 `lib.rs` 的源码
//! 断言测试会把这条约束固定下来。
//!
//! 拒绝与失败分开记录：围栏不匹配（旧一代）是预期结果，只回给来宾一个稳定码，
//! 不计入“最近错误”；真正的失败（帧非法、输出越限）才写进状态，供界面提示。

use std::sync::{Arc, Mutex};

use guest_protocol::application::{DataHandler, SessionDataContext};
use guest_protocol::error::ProtocolError;
use guest_protocol::wire::unix_ms_now;
use serde_json::Value;
use taovm_guest_exec::{
    AuditEntry, ExecDirective, ExecError, ExecFence, ExecPlane, ExecPolicy, ExecRequest,
    ExecStopReason, OutputPage, TerminalPhase, TerminalView, decode_poll, is_exec_frame,
};
use uuid::Uuid;

use crate::{GuestHostError, lock};

/// 执行面配置。
///
/// 只要这台机器配置了这个结构，通道就会在能力协商里声明 `guest_exec`；
/// 不配置时既不声明能力，也不接受执行帧。允许列表默认空，即默认拒绝一切程序。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecSettings {
    /// 允许的程序、限额与超时。
    pub policy: ExecPolicy,
}

impl ExecSettings {
    /// 用策略构造；策略会在创建执行面时自检，这里不做重复校验。
    pub fn new(policy: ExecPolicy) -> Self {
        Self { policy }
    }
}

/// 最近一次执行面失败。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecFailureView {
    /// 稳定原因码。
    pub code: String,
    /// 面向用户的下一步动作。
    pub action: String,
    /// 发生时间。
    pub at_unix_ms: u64,
}

/// 执行面状态快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecStatusView {
    /// 是否配置了执行面。
    pub enabled: bool,
    /// 是否已绑定已认证会话。
    pub connected: bool,
    /// 绑定的 P12 会话标识。
    pub session_id: Option<Uuid>,
    /// 宿主权威运行代次。
    pub host_generation: Option<u64>,
    /// 用户是否已接管。
    pub taken_over: bool,
    /// 排队中的动作数。
    pub queued: usize,
    /// 仍在排队/运行的终端数。
    pub live: usize,
    /// 全部终端视图（新的在前）。
    pub terminals: Vec<TerminalView>,
    /// 最近一次失败。
    pub last_error: Option<ExecFailureView>,
}

/// 宿主侧执行面句柄；可在通道、连接处理器与服务层之间共享。
#[derive(Clone)]
pub struct HostExecPlane {
    state: Arc<Mutex<ExecPlane>>,
    failure: Arc<Mutex<Option<ExecFailureView>>>,
}

impl HostExecPlane {
    /// 用策略创建；策略非法时返回明确阻断，不建立半可用的执行面。
    pub fn new(policy: ExecPolicy) -> Result<Self, GuestHostError> {
        let state = ExecPlane::new(policy).map_err(|error| exec_error(&error))?;
        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            failure: Arc::new(Mutex::new(None)),
        })
    }

    /// 纯只读状态快照；与 `status` 相同字段，但不调用 `tick`，不推进超时/终止状态。
    pub fn status_read_only(&self) -> ExecStatusView {
        let state = lock(&self.state);
        let snapshot = state.snapshot();
        ExecStatusView {
            enabled: true,
            connected: snapshot.fence.is_some(),
            session_id: snapshot.fence.map(|fence| fence.session_id),
            host_generation: snapshot.fence.map(|fence| fence.host_generation),
            taken_over: snapshot.taken_over,
            queued: snapshot.queued,
            live: snapshot.live,
            terminals: snapshot.terminals,
            last_error: lock(&self.failure).clone(),
        }
    }

    /// 状态快照；读取前先收敛超时，避免界面看到“早已过期却仍在运行”。
    pub fn status(&self) -> ExecStatusView {
        let now = unix_ms_now();
        let mut state = lock(&self.state);
        state.tick(now);
        let snapshot = state.snapshot();
        ExecStatusView {
            enabled: true,
            connected: snapshot.fence.is_some(),
            session_id: snapshot.fence.map(|fence| fence.session_id),
            host_generation: snapshot.fence.map(|fence| fence.host_generation),
            taken_over: snapshot.taken_over,
            queued: snapshot.queued,
            live: snapshot.live,
            terminals: snapshot.terminals,
            last_error: lock(&self.failure).clone(),
        }
    }

    /// 取一个终端的当前视图；不存在时返回 `None`。
    pub fn view(&self, terminal: Uuid) -> Option<TerminalView> {
        lock(&self.state).view(terminal)
    }

    /// 受理一条属于 `owner`（控制面客户端 id）的结构化请求。
    ///
    /// 归属由宿主适配器判定：同一终端只允许创建它的客户端写入/关闭/取消，
    /// 其他客户端可以只读观察。规则层只记录归属，不做认证。
    pub fn submit(
        &self,
        request: ExecRequest,
        owner: &str,
    ) -> Result<TerminalView, GuestHostError> {
        if owner.trim().is_empty() {
            return Err(GuestHostError::exec_rejected(
                taovm_guest_exec::error::codes::NOT_OWNER,
            ));
        }
        let mut state = lock(&self.state);
        state
            .submit_as(request, Some(owner), unix_ms_now())
            .map_err(|error| self.reject(&error))
    }

    /// 写入 stdin；只有创建者可以写。
    pub fn write(&self, terminal: Uuid, data: String, actor: &str) -> Result<(), GuestHostError> {
        let mut state = lock(&self.state);
        ensure_actor(&state, terminal, actor).map_err(|error| self.reject(&error))?;
        state
            .write(terminal, data, unix_ms_now())
            .map(|_| ())
            .map_err(|error| self.reject(&error))
    }

    /// 关闭 stdin；只有创建者可以关。
    pub fn close_input(&self, terminal: Uuid, actor: &str) -> Result<(), GuestHostError> {
        let mut state = lock(&self.state);
        ensure_actor(&state, terminal, actor).map_err(|error| self.reject(&error))?;
        state
            .close_input(terminal)
            .map(|_| ())
            .map_err(|error| self.reject(&error))
    }

    /// 取消/关闭终端；`actor = None` 表示用户级操作（接管/撤销）。
    pub fn cancel(&self, terminal: Uuid, actor: Option<&str>) -> Result<(), GuestHostError> {
        let mut state = lock(&self.state);
        if let Some(actor) = actor {
            ensure_actor(&state, terminal, actor).map_err(|error| self.reject(&error))?;
        }
        state
            .cancel(terminal, ExecStopReason::Closed, unix_ms_now())
            .map_err(|error| self.reject(&error))
    }

    /// 停止在跑终端（撤销授权 / 关闭入口 / 关停）：只取消终端，**不**置“用户接管”态。
    ///
    /// 用户接管与其它停止路径必须分开：`taken_over=true` 会阻止新提交，只有用户的
    /// 显式恢复（`resume`）才能解除。若 disable / revoke all 也置位，重新启用或
    /// 重新配对后 AI 会一直收到 `exec_user_takeover`，而控制面却报 `paused=false`、
    /// `available_now=true`，用户没有任何理由去调用恢复。
    ///
    /// 停止后未派发的 Start/写入由规则层丢弃，已派发未确认的 Start 由紧随取消收敛；
    /// 若 Start 已随轮询应答发到网关，来宾可能在一个 RTT 窗口内先 apply 再收到取消，
    /// 所以这里只保证控制面进入终态并排队取消，不承诺来宾进程瞬间消失。
    pub fn stop_client(&self, client: Option<&str>) -> usize {
        let now = unix_ms_now();
        let mut state = lock(&self.state);
        let targets: Vec<Uuid> = state
            .terminals()
            .into_iter()
            .filter(|view| {
                view.phase == TerminalPhase::Running || view.phase == TerminalPhase::Queued
            })
            .filter(|view| client.is_none() || view.owner.as_deref() == client)
            .map(|view| view.terminal)
            .collect();
        for terminal in &targets {
            let _ = state.cancel(*terminal, ExecStopReason::Cancelled, now);
        }
        targets.len()
    }

    /// 用户接管：停止所有终端，并拒绝新的提交直到 [`Self::resume`]。
    pub fn takeover(&self) -> Result<usize, GuestHostError> {
        let mut state = lock(&self.state);
        Ok(state.takeover(unix_ms_now()))
    }

    /// 结束接管。
    pub fn resume(&self) -> bool {
        lock(&self.state).resume()
    }

    /// 增量读取输出。
    pub fn output(
        &self,
        terminal: Uuid,
        after_seq: u64,
        max_chunks: usize,
    ) -> Result<OutputPage, GuestHostError> {
        let state = lock(&self.state);
        state
            .output(terminal, after_seq, max_chunks)
            .map_err(|error| self.reject(&error))
    }

    /// 最近的审计条目（新的在前）。
    pub fn audit(&self, limit: usize) -> Vec<AuditEntry> {
        lock(&self.state).audit(limit)
    }

    /// 把拒绝映射成服务错误，并只把非旧代次原因记为失败。
    fn reject(&self, error: &ExecError) -> GuestHostError {
        if !error.is_stale_rejection() {
            *lock(&self.failure) = Some(ExecFailureView {
                code: error.code().to_owned(),
                action: error.user_action().to_owned(),
                at_unix_ms: unix_ms_now(),
            });
        }
        exec_error(error)
    }

    /// 记录一次协议层失败（例如载荷不是合法 `exec_poll`）。
    fn record_failure(&self, error: &ExecError) {
        *lock(&self.failure) = Some(ExecFailureView {
            code: error.code().to_owned(),
            action: error.user_action().to_owned(),
            at_unix_ms: unix_ms_now(),
        });
    }

    /// 记录“来宾没有协商命令能力”。
    ///
    /// 这是能力缺失，不是命令失败：不断开会话（文本同步可能仍然可用），但
    /// 不绑定执行围栏，因此任何执行帧都会被明确拒绝而不是被当成当前会话。
    fn record_missing_capability(&self) {
        *lock(&self.failure) = Some(ExecFailureView {
            code: taovm_guest_exec::error::codes::CAPABILITY_MISSING.to_owned(),
            action: "在来宾 Tools 中启用命令数据面并重新连接；未协商时不接受执行帧".to_owned(),
            at_unix_ms: unix_ms_now(),
        });
    }
}

/// 执行面错误 → 服务错误。
///
/// `NotConnected` 单独映射：它不是“命令被拒”，而是“还没有会话”，用户要做的是
/// 等 Tools 连上，而不是改命令。
fn exec_error(error: &ExecError) -> GuestHostError {
    match error {
        ExecError::NotConnected => GuestHostError::exec_not_connected(),
        other => GuestHostError::exec_rejected(other.code()).with_hint(other.user_action()),
    }
}

/// 校验调用方是否是终端的创建者。
///
/// 未知终端交给规则层给出 `exec_unknown_terminal`；无归属的终端（内部受理）
/// 不允许被任意客户端写入，宁可直接拒绝也不默默放开。
fn ensure_actor(state: &ExecPlane, terminal: Uuid, actor: &str) -> Result<(), ExecError> {
    let Some(view) = state.view(terminal) else {
        return Err(ExecError::UnknownTerminal);
    };
    match view.owner.as_deref() {
        Some(owner) if owner == actor && !actor.trim().is_empty() => Ok(()),
        _ => Err(ExecError::NotOwner),
    }
}

/// 判断一个应用数据载荷是否属于执行面。
///
/// 按 `type` 前缀路由，而不是“先试执行再试文本”：两个数据面都 `deny_unknown_fields`，
/// 试错式解析会把一个真实的文本请求误报成执行错误。
pub fn is_exec_payload(payload: &Value) -> bool {
    is_exec_frame(payload)
}

/// 单条连接上的执行面处理器；只处理执行帧。
pub struct HostExecHandler {
    plane: HostExecPlane,
    /// 本连接绑定的围栏；`on_close` 只解绑自己那一代。
    ///
    /// 不加这道判断，一条刚建立的辅助连接关闭时会把当前会话的执行面解绑，
    /// 连带把正在运行的终端标成取代——那不是“连接结束”，而是别人的会话结束。
    bound: Option<ExecFence>,
}

impl HostExecHandler {
    /// 用共享执行面创建。
    pub fn new(plane: HostExecPlane) -> Self {
        Self { plane, bound: None }
    }
}

impl DataHandler for HostExecHandler {
    /// 绑定本连接的围栏；绑定失败说明会话事实不可用，此时不发送 SessionAccept。
    ///
    /// 绑定会取代上一代仍在运行的终端：重连之后旧终端的动作不能再落地。
    /// 对端没有协商 `guest_exec` 时不绑定，但也不断开会话：文本同步仍然可用，
    /// 只是这台来宾不能执行命令。
    fn on_open(&mut self, context: &SessionDataContext) -> Result<(), ProtocolError> {
        if !context
            .capabilities
            .iter()
            .any(|name| name == guest_protocol::capability::Capability::GuestExec.as_str())
        {
            self.plane.record_missing_capability();
            return Ok(());
        }
        let fence = ExecFence::new(context.session_id, context.host_generation).map_err(|_| {
            ProtocolError::ProtocolViolation {
                reason: "exec session fence is not usable",
            }
        })?;
        let now = unix_ms_now();
        if lock(&self.plane.state).bind(fence, now).is_err() {
            return Err(ProtocolError::ProtocolViolation {
                reason: "exec session binding rejected",
            });
        }
        self.bound = Some(fence);
        Ok(())
    }

    /// 分发一次轮询；执行面错误以应答里的稳定码返回，不关闭整条 TLS。
    ///
    /// 关闭整条通道会让一条被拒绝的旧代次请求连带打掉配对/心跳，而来宾只需要
    /// 重建执行面状态即可恢复。
    fn on_data(&mut self, payload: &Value) -> Result<Option<Value>, ProtocolError> {
        let Some(request) = decode_poll(payload) else {
            return reply(ExecDirective::ExecError {
                code: taovm_guest_exec::error::codes::INVALID_REQUEST.to_owned(),
            });
        };
        let now = unix_ms_now();
        let directive = match lock(&self.plane.state).poll(&request, now) {
            Ok(directive) => directive,
            Err(error) => {
                self.plane.record_failure(&error);
                ExecDirective::ExecError {
                    code: error.code().to_owned(),
                }
            }
        };
        reply(directive)
    }

    /// 会话结束：只解绑本连接绑定过的围栏。
    ///
    /// 解绑会把仍在运行的终端标成取代；如果一条辅助连接也能解绑别人的围栏，
    /// 一次无关的断开就会让当前会话丢掉全部终端。
    fn on_close(&mut self) {
        let Some(bound) = self.bound.take() else {
            return;
        };
        let mut state = lock(&self.plane.state);
        if state.fence() == Some(bound) {
            state.unbind(unix_ms_now());
        }
    }
}

/// 把应答序列化成帧；序列化失败属于内部不一致，按协议错误关闭。
fn reply(directive: ExecDirective) -> Result<Option<Value>, ProtocolError> {
    serde_json::to_value(directive)
        .map(Some)
        .map_err(|_| ProtocolError::FrameInvalid {
            reason: "exec reply serialization failed",
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use serde_json::json;
    use taovm_guest_exec::{ExecMode, ExecPoll};

    /// 执行帧按 `type` 前缀识别；文本/文件帧保持走原来的数据面。
    #[test]
    fn routing_only_claims_exec_frames() {
        assert!(is_exec_payload(&json!({"type": "exec_poll"})));
        assert!(!is_exec_payload(&json!({"type": "poll", "ack": null})));
        assert!(!is_exec_payload(&json!({"type": "clipboard"})));
        assert!(!is_exec_payload(&json!("exec_poll")));
    }

    /// 未配置允许列表时拒绝一切程序；错误里带下一动作。
    #[test]
    fn empty_allow_list_rejects_every_program() {
        let plane = HostExecPlane::new(ExecPolicy::default()).unwrap();
        // 未连接时先被会话门槛拦住，不会产生“已排队”的假状态。
        let unbound = plane
            .submit(
                ExecRequest {
                    request_id: None,
                    program: "uname".to_owned(),
                    args: Vec::new(),
                    cwd: None,
                    env: Vec::new(),
                    timeout_ms: None,
                    max_output_bytes: None,
                    label: None,
                    mode: ExecMode::OneShot,
                },
                "client-a",
            )
            .unwrap_err();
        assert_eq!(unbound.code(), "exec_not_connected");
        assert!(!plane.status().connected);

        // 绑定会话后，空允许列表仍然是全拒绝。
        lock(&plane.state)
            .bind(ExecFence::new(Uuid::from_u128(1), 1).unwrap(), 1_000)
            .unwrap();
        let rejected = plane
            .submit(
                ExecRequest {
                    request_id: None,
                    program: "uname".to_owned(),
                    args: Vec::new(),
                    cwd: None,
                    env: Vec::new(),
                    timeout_ms: None,
                    max_output_bytes: None,
                    label: None,
                    mode: ExecMode::OneShot,
                },
                "client-a",
            )
            .unwrap_err();
        assert_eq!(rejected.code(), "exec_rejected");
        assert!(
            rejected.message().contains("exec_program_not_allowed"),
            "{}",
            rejected.message()
        );
        assert!(rejected.hint().is_some());
    }

    /// 旧代次的拒绝不应污染“最近错误”：一次正常重连不是故障。
    #[test]
    fn stale_rejections_do_not_become_failures() {
        let plane = HostExecPlane::new(ExecPolicy::restricted(&["uname"])).unwrap();
        let fence = ExecFence::new(Uuid::from_u128(1), 3).unwrap();
        lock(&plane.state).bind(fence, 1_000).unwrap();
        let stale = ExecFence::new(Uuid::from_u128(2), 3).unwrap();
        let error = lock(&plane.state)
            .poll(
                &ExecPoll {
                    fence: stale,
                    ack: None,
                    event: None,
                },
                1_001,
            )
            .unwrap_err();
        let mapped = plane.reject(&error);
        assert_eq!(mapped.code(), "exec_rejected");
        assert!(plane.status().last_error.is_none());
    }

    /// 未绑定过围栏的处理器关闭时不能解绑别人的执行面。
    ///
    /// 一次辅助连接结束不是“当前会话结束”：它不该让正在运行的终端变成取代，
    /// 否则一个无关的断开就会把别人的命令全部停掉。
    #[test]
    fn closing_an_unbound_handler_keeps_the_current_session() {
        let plane = HostExecPlane::new(ExecPolicy::restricted(&["uname"])).unwrap();
        let fence = ExecFence::new(Uuid::from_u128(7), 2).unwrap();
        lock(&plane.state).bind(fence, 1_000).unwrap();
        let mut handler = HostExecHandler::new(plane.clone());
        handler.on_close();
        assert_eq!(lock(&plane.state).fence(), Some(fence));
    }

    /// 宿主适配器源码里不能出现派生进程的入口。
    ///
    /// 这是本阶段的硬约束：命令只能在来宾里执行，宿主即使被完全控制也只能
    /// 排队与拒绝。“以后加一个本地回退”这类改动会在这里失败，提醒先改设计。
    #[test]
    fn host_adapter_never_spawns_processes() {
        // 探测词在运行期拼接：否则本测试自己的字面量会让断言永远失败。
        let spawn_prefix = format!("std::{}::Command", "process");
        let constructor = format!("{}::new", "Command");
        let shorthand = format!("{}::Command", "process");
        for source in [include_str!("exec.rs"), include_str!("lib.rs")] {
            for forbidden in [&spawn_prefix, &constructor, &shorthand] {
                assert!(
                    !source.contains(forbidden.as_str()),
                    "host exec adapter must not contain {forbidden}"
                );
            }
        }
    }

    /// 终端只允许创建它的客户端写入/关闭/取消；其他客户端仍可只读观察。
    #[test]
    fn only_the_creating_client_may_operate_a_terminal() {
        let plane = HostExecPlane::new(ExecPolicy::restricted(&["cat"])).unwrap();
        let fence = ExecFence::new(Uuid::from_u128(0x71), 2).unwrap();
        lock(&plane.state).bind(fence, 1_000).unwrap();
        let view = plane
            .submit(
                ExecRequest {
                    request_id: None,
                    program: "cat".to_owned(),
                    args: Vec::new(),
                    cwd: None,
                    env: Vec::new(),
                    timeout_ms: Some(30_000),
                    max_output_bytes: None,
                    label: None,
                    mode: ExecMode::Terminal,
                },
                "client-a",
            )
            .unwrap();
        assert_eq!(view.owner.as_deref(), Some("client-a"));

        // 另一客户端能观察，但不能写入、关闭或取消。
        assert!(
            plane
                .status()
                .terminals
                .iter()
                .any(|t| t.terminal == view.terminal)
        );
        for error in [
            plane
                .write(view.terminal, "hi\n".to_owned(), "client-b")
                .unwrap_err(),
            plane.close_input(view.terminal, "client-b").unwrap_err(),
            plane.cancel(view.terminal, Some("client-b")).unwrap_err(),
        ] {
            assert_eq!(error.code(), "exec_rejected", "{}", error.message());
            assert!(
                error.message().contains("exec_not_owner"),
                "{}",
                error.message()
            );
        }
        // 创建者自己可以写（排队阶段会被规则层拒绝为“未运行”，但不是归属拒绝）。
        let input_error = plane
            .write(view.terminal, "hi\n".to_owned(), "client-a")
            .unwrap_err();
        assert!(
            !input_error.message().contains("exec_not_owner"),
            "{}",
            input_error.message()
        );
    }

    /// 用户接管停全部并阻止新提交；按客户端停止只停自己的在跑终端。
    #[test]
    fn takeover_stops_all_while_client_stop_is_scoped() {
        let policy = ExecPolicy::restricted(&["cat"]).with_max_terminals(4);
        let make = || HostExecPlane::new(policy.clone()).unwrap();
        let request = |program: &str| ExecRequest {
            request_id: None,
            program: program.to_owned(),
            args: Vec::new(),
            cwd: None,
            env: Vec::new(),
            timeout_ms: Some(30_000),
            max_output_bytes: None,
            label: None,
            mode: ExecMode::Terminal,
        };
        let fence = || ExecFence::new(Uuid::from_u128(0x72), 2).unwrap();

        // 按客户端：只停 client-b 的；client-a 的仍在。
        let plane = make();
        lock(&plane.state).bind(fence(), 1_000).unwrap();
        let owned_a = plane.submit(request("cat"), "client-a").unwrap();
        let owned_b = plane.submit(request("cat"), "client-b").unwrap();
        assert_eq!(plane.stop_client(Some("client-b")), 1);
        let status = plane.status();
        let view = |id| {
            status
                .terminals
                .iter()
                .find(|t| t.terminal == id)
                .unwrap()
                .phase
        };
        assert_eq!(view(owned_a.terminal), TerminalPhase::Queued);
        assert_eq!(view(owned_b.terminal), TerminalPhase::Cancelled);
        // queued 状态也会被停掉：取消动作排在待发启动之后，不会留下“待发启动”。
        assert!(!status.taken_over);

        // 停全部（disable / revoke all / 关闭入口）只取消终端，不得置“用户接管”：
        // 否则用户重新启用或重新配对后，AI 会持续收到 exec_user_takeover，而控制面
        // 仍报告 paused=false、available_now=true。
        let plane = make();
        lock(&plane.state).bind(fence(), 1_000).unwrap();
        plane.submit(request("cat"), "client-a").unwrap();
        plane.submit(request("cat"), "client-b").unwrap();
        assert_eq!(plane.stop_client(None), 2);
        let status = plane.status();
        assert!(!status.taken_over, "stopping all is not a user takeover");
        assert!(
            status
                .terminals
                .iter()
                .all(|t| t.phase == TerminalPhase::Cancelled)
        );
        // 重新启用/重新配对后的第一次提交必须能受理，不得被遗留的接管态拦住。
        let again = plane.submit(request("cat"), "client-a").unwrap();
        assert_eq!(again.phase, TerminalPhase::Queued);

        // 真正的用户接管：停全部并置位，新提交被拒，恢复后才能继续。
        let plane = make();
        lock(&plane.state).bind(fence(), 1_000).unwrap();
        plane.submit(request("cat"), "client-a").unwrap();
        plane.submit(request("cat"), "client-b").unwrap();
        assert_eq!(plane.takeover().unwrap(), 2);
        let status = plane.status();
        assert!(status.taken_over);
        assert!(
            status
                .terminals
                .iter()
                .all(|t| t.phase == TerminalPhase::TakenOver)
        );
        let blocked = plane.submit(request("cat"), "client-a").unwrap_err();
        assert!(
            blocked.message().contains("exec_user_takeover"),
            "{}",
            blocked.message()
        );
        assert!(plane.resume());
        assert!(!plane.status().taken_over);
        assert_eq!(
            plane.submit(request("cat"), "client-a").unwrap().phase,
            TerminalPhase::Queued
        );
    }
}
