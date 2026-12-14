// @author kongweiguang
//! 宿主侧执行面：受理、排队、状态收敛与审计。
//!
//! 这里没有任何“执行”能力：`ExecPlane` 只产生 [`ExecAction`] 队列，等来宾在
//! 下一次轮询里取走。因此宿主进程即使被完全控制，也无法直接派生进程——能做的
//! 只有“请求来宾执行”，而请求还要通过来宾侧的同一份策略校验。
//!
//! 状态收敛的触发点是三个：来宾轮询（最频繁）、显式查询视图、以及受理/取消等
//! 动作。没有独立定时线程是有意的：轮询在命令运行期间持续发生，超时会在下一次
//! 轮询前被 `tick` 收敛，而多一条后台线程只会引入“谁先看到超时”的竞态。
//!
//! 围栏规则（“重连拒绝旧代次”）：
//! - `bind` 只接受不低代的围栏；同代换会话视为重连，旧终端全部 `Superseded`；
//! - 每次轮询都核对来宾自报的围栏与本端已认证围栏，不一致直接拒绝，绝不因为
//!   “序号看起来对”就当作当前会话的事实；
//! - 进入终态的终端不再接受输出，迟到的事件被忽略而不是把状态改回去。

use std::collections::{BTreeMap, VecDeque};

use uuid::Uuid;

use crate::audit::{AuditEntry, AuditLog};
use crate::error::{ExecError, codes};
use crate::policy::ExecPolicy;
use crate::request::{
    ExecAck, ExecAction, ExecActionKind, ExecDirective, ExecFence, ExecMode, ExecPoll, ExecRequest,
    ExecStopReason, OutputPage, TerminalEvent,
};
use crate::terminal::{OutputVerdict, Terminal, TerminalPhase, TerminalView, apply_exit};

/// 执行面快照；供界面/CLI 展示，不包含任何可执行入口。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecPlaneSnapshot {
    /// 当前绑定的围栏。
    pub fence: Option<ExecFence>,
    /// 用户是否已接管。
    pub taken_over: bool,
    /// 排队中等待派发的动作数。
    pub queued: usize,
    /// 仍在排队/运行中的终端数。
    pub live: usize,
    /// 全部终端视图（新的在前）。
    pub terminals: Vec<TerminalView>,
}

/// 宿主侧执行面。
#[derive(Debug)]
pub struct ExecPlane {
    policy: ExecPolicy,
    fence: Option<ExecFence>,
    terminals: BTreeMap<Uuid, Terminal>,
    queue: VecDeque<ExecAction>,
    audit: AuditLog,
    next_action_seq: u64,
    taken_over: bool,
}

impl ExecPlane {
    /// 用策略创建执行面；策略自身先自检，配置错误不会留到运行期。
    pub fn new(policy: ExecPolicy) -> Result<Self, ExecError> {
        policy.validate()?;
        let audit = AuditLog::new(policy.audit_entries);
        Ok(Self {
            policy,
            fence: None,
            terminals: BTreeMap::new(),
            queue: VecDeque::new(),
            audit,
            next_action_seq: 0,
            taken_over: false,
        })
    }

    /// 当前策略。
    pub fn policy(&self) -> &ExecPolicy {
        &self.policy
    }

    /// 当前围栏。
    pub fn fence(&self) -> Option<ExecFence> {
        self.fence
    }

    /// 是否已被用户接管。
    pub fn taken_over(&self) -> bool {
        self.taken_over
    }

    /// 绑定一条已认证会话。
    ///
    /// 返回值是被取代的终端数。同代换会话（重连）与换代都会取代旧终端：
    /// 旧终端绑定的围栏已经不再等于当前围栏，继续接受它们的输出会让“上一代”
    /// 的数据混进当前视图。
    pub fn bind(&mut self, fence: ExecFence, now_ms: u64) -> Result<usize, ExecError> {
        if let Some(current) = self.fence {
            if fence.host_generation < current.host_generation {
                return Err(ExecError::StaleGeneration);
            }
            if fence == current {
                return Ok(0);
            }
        }
        let superseded = self.supersede_live(now_ms);
        self.queue.clear();
        self.fence = Some(fence);
        Ok(superseded)
    }

    /// 会话结束：取代仍在运行的终端，清空队列，解除围栏。
    pub fn unbind(&mut self, now_ms: u64) -> usize {
        let superseded = self.supersede_live(now_ms);
        self.queue.clear();
        self.fence = None;
        superseded
    }

    /// 收敛超时：排队超时 → 未开始；运行超时 → 超时并派发取消。
    pub fn tick(&mut self, now_ms: u64) {
        let queue_deadline = self.policy.queue_deadline_ms;
        let mut expired: Vec<(Uuid, TerminalPhase, &'static str)> = Vec::new();
        let mut timed_out: Vec<Uuid> = Vec::new();
        for (id, terminal) in &self.terminals {
            match terminal.phase() {
                TerminalPhase::Queued
                    if now_ms.saturating_sub(terminal.view().created_at_ms) > queue_deadline =>
                {
                    expired.push((*id, TerminalPhase::Failed, codes::NOT_STARTED));
                }
                TerminalPhase::Running
                    if terminal
                        .view()
                        .deadline_ms
                        .is_some_and(|deadline| now_ms >= deadline) =>
                {
                    timed_out.push(*id);
                }
                _ => {}
            }
        }
        for (id, phase, code) in expired {
            // 未派发的启动动作必须一起撤掉，否则来宾会在终端已判失败后又
            // 开始一个没人跟踪的进程。
            self.queue.retain(|action| {
                action.terminal != id || !matches!(action.kind, ExecActionKind::Start { .. })
            });
            // 已经派发出去、只是确认没回来的启动动作：来宾可能已经真的在跑。
            // 判失败的同时补一个取消，它会排在那个待确认动作后面，等确认到达
            // （或不再轮询）才下发；没有这段，进程会留在来宾里没人跟踪。
            let start_unconfirmed = self
                .terminals
                .get(&id)
                .is_some_and(|terminal| terminal.pending_action().is_some());
            self.finish(id, phase, Some(code.to_owned()), None, now_ms);
            if start_unconfirmed {
                self.enqueue(
                    id,
                    ExecActionKind::Cancel {
                        reason: ExecStopReason::Cancelled,
                    },
                );
            }
        }
        for id in timed_out {
            self.finish(
                id,
                TerminalPhase::TimedOut,
                Some(codes::TIMEOUT.to_owned()),
                None,
                now_ms,
            );
            self.enqueue(
                id,
                ExecActionKind::Cancel {
                    reason: ExecStopReason::Timeout,
                },
            );
        }
    }

    /// 受理一条结构化请求。
    ///
    /// 幂等键复用同一终端时，请求内容必须一致：同一个 id 指向两条不同命令
    /// 只能是调用方的 bug，静默返回旧终端会让调用方确信新命令已生效。
    /// 受理一条结构化请求（无归属标识，供规则层单测与内部调用使用）。
    pub fn submit(&mut self, request: ExecRequest, now_ms: u64) -> Result<TerminalView, ExecError> {
        self.submit_as(request, None, now_ms)
    }

    /// 受理一条属于 `owner` 的请求。
    ///
    /// 归属只用于“同一终端只允许创建者写入/关闭/取消”：幂等重试必须来自同一
    /// 调用方，否则另一客户端可以拿别人的 `request_id` 读出终端视图。
    pub fn submit_as(
        &mut self,
        request: ExecRequest,
        owner: Option<&str>,
        now_ms: u64,
    ) -> Result<TerminalView, ExecError> {
        let fence = self.fence.ok_or(ExecError::NotConnected)?;
        if self.taken_over {
            return Err(ExecError::UserTakeover);
        }
        let plan = self.policy.validate_request(&request)?;
        let terminal_id = request.request_id.unwrap_or_else(Uuid::new_v4);
        if let Some(existing) = self.terminals.get(&terminal_id) {
            // 幂等键对应的是整条已归一化的计划：程序、参数、工作目录、环境变量名、
            // 超时、输出上限、模式与标签任一不同都是另一条命令，必须拒绝而不是
            // 静默返回旧终端（调用方会以为新限制/新参数生效了）。
            if existing.plan() != &plan {
                return Err(ExecError::InvalidRequest {
                    reason: "request id reused for a different request",
                });
            }
            if existing.owner() != owner {
                return Err(ExecError::NotOwner);
            }
            return Ok(existing.view());
        }
        let live = self.terminals.values().filter(|t| t.live()).count();
        if live >= self.policy.max_terminals {
            return Err(ExecError::TooManyTerminals {
                limit: self.policy.max_terminals,
            });
        }
        let mut terminal = Terminal::new(terminal_id, fence, plan, now_ms);
        if let Some(owner) = owner {
            terminal.assign_owner(owner);
        }
        let spec = crate::request::StartSpec {
            terminal: terminal_id,
            plan: terminal.plan().clone(),
        };
        // 帧预算：一个启动动作必须能装进一帧。不在这里拦，协议层会以“应用负载
        // 超过上限”关掉整条会话，把一条写错的请求变成一次断连。
        ensure_action_fits(&self.policy, terminal_id, &spec)?;
        // 历史终端有界：输出与状态只在队列里保留有限条，否则长期运行的会话
        // 会把每条命令的输出都留在内存里。只淘汰旧终态，不动仍在跑的。
        self.prune_history();
        let view = terminal.view();
        let audit_id = self.audit.record_command(&view);
        terminal.set_audit_id(audit_id);
        self.terminals.insert(terminal_id, terminal);
        self.enqueue(terminal_id, ExecActionKind::Start { spec });
        self.view(terminal_id).ok_or(ExecError::UnknownTerminal)
    }

    /// 写入 stdin。
    ///
    /// 字节数在受理时就计入限额：如果等来宾确认后才计数，一个不断写入的调用方
    /// 可以在确认到达前塞进任意多的数据。
    pub fn write(&mut self, terminal: Uuid, data: String, _now_ms: u64) -> Result<u64, ExecError> {
        self.require_live(terminal)?;
        let bytes = data.len();
        let (mode, chunk_limit, total_limit) = {
            let terminal = self
                .terminals
                .get(&terminal)
                .ok_or(ExecError::UnknownTerminal)?;
            (
                terminal.plan().mode,
                self.policy.max_stdin_chunk,
                self.policy.max_stdin_bytes,
            )
        };
        if mode != ExecMode::Terminal {
            return Err(ExecError::InputNotAccepted);
        }
        if bytes > chunk_limit {
            return Err(ExecError::InvalidRequest {
                reason: "stdin chunk exceeds the policy limit",
            });
        }
        // 转义后可能膨胀到 6 倍：写入动作也必须装进一帧。
        if crate::request::escaped_len(&data).saturating_add(crate::request::FRAME_ENVELOPE_BYTES)
            > self.policy.max_payload_bytes
        {
            return Err(ExecError::InvalidRequest {
                reason: "stdin chunk does not fit one data frame",
            });
        }
        {
            let terminal = self
                .terminals
                .get_mut(&terminal)
                .ok_or(ExecError::UnknownTerminal)?;
            terminal.accept_stdin(bytes, total_limit, chunk_limit)?;
        }
        Ok(self.enqueue(terminal, ExecActionKind::Write { data }))
    }

    /// 关闭 stdin，让进程自然结束。
    ///
    /// 和写入一样要求终端已 `running`：排队中的终端可能还没开始，此时只能保证
    /// “关闭输入”排在启动确认之后；一旦与未确认的启动动作堆在同一个待确认槽里，
    /// 确认就会对不上号。真要提前结束就直接取消（`cancel`），它会排在启动之后。
    pub fn close_input(&mut self, terminal: Uuid) -> Result<u64, ExecError> {
        self.require_live(terminal)?;
        let (mode, phase) = {
            let terminal = self
                .terminals
                .get(&terminal)
                .ok_or(ExecError::UnknownTerminal)?;
            (terminal.plan().mode, terminal.phase())
        };
        if mode != ExecMode::Terminal || phase != TerminalPhase::Running {
            return Err(ExecError::InputNotAccepted);
        }
        Ok(self.enqueue(terminal, ExecActionKind::CloseInput))
    }

    /// 取消或关闭终端。
    ///
    /// 已经结束的终端返回成功（幂等），但仍会补一次取消动作：来宾可能还没杀掉
    /// 进程（例如输出上限触发后），这次取消是它唯一的停止信号。
    ///
    /// 停止后尚未派发的 Start/写入会因终端已终态而被丢弃；已派发动作仍受单确认
    /// 槽串行约束。注意已经随轮询应答发到网关的 `Start` 可能在来宾下一轮轮询取得
    /// Cancel 前先行 `apply`，存在一个 RTT 的启动窗口；本层只保证终端状态已是
    /// 终态且取消紧随其后下发，不能宣称撤销瞬间来宾进程尚未存在。
    pub fn cancel(
        &mut self,
        terminal: Uuid,
        reason: ExecStopReason,
        now_ms: u64,
    ) -> Result<(), ExecError> {
        let Some(entry) = self.terminals.get(&terminal) else {
            return Err(ExecError::UnknownTerminal);
        };
        if entry.live() {
            let (phase, code) = stop_phase(reason);
            if reason == ExecStopReason::OutputLimit
                && let Some(entry) = self.terminals.get_mut(&terminal)
            {
                entry.mark_truncated();
            }
            self.finish(terminal, phase, code, None, now_ms);
        }
        self.enqueue(terminal, ExecActionKind::Cancel { reason });
        Ok(())
    }

    /// 用户接管：停止在跑的终端并拒绝新请求，直到 [`Self::resume`]。
    ///
    /// 接管必须“先改状态再排队取消”：如果只排队取消，界面在取消确认到达前
    /// 仍会显示 AI 可以继续写入，用户看到的“已接管”就不是事实。
    pub fn takeover(&mut self, now_ms: u64) -> usize {
        self.taken_over = true;
        let live: Vec<Uuid> = self
            .terminals
            .values()
            .filter(|terminal| terminal.live())
            .map(Terminal::id)
            .collect();
        for id in &live {
            self.finish(
                *id,
                TerminalPhase::TakenOver,
                Some(codes::USER_TAKEOVER.to_owned()),
                None,
                now_ms,
            );
            self.enqueue(
                *id,
                ExecActionKind::Cancel {
                    reason: ExecStopReason::Takeover,
                },
            );
        }
        live.len()
    }

    /// 结束接管，允许重新提交；返回是否真的改变了状态。
    pub fn resume(&mut self) -> bool {
        let was = self.taken_over;
        self.taken_over = false;
        was
    }

    /// 处理一次来宾轮询：核对围栏、收敛超时、应用确认与事件、返回下一个动作。
    pub fn poll(&mut self, poll: &ExecPoll, now_ms: u64) -> Result<ExecDirective, ExecError> {
        let bound = self.fence.ok_or(ExecError::NotConnected)?;
        if poll.fence.host_generation != bound.host_generation {
            return Err(ExecError::StaleGeneration);
        }
        if poll.fence.session_id != bound.session_id {
            return Err(ExecError::SessionSuperseded);
        }
        // 先应用事实，再收敛超时：在截止时间同一刻到达的退出事件是真结果，
        // 不能被“恰好到点”的超时判断覆盖。反过来，来宾沉默超过截止时间时
        // 这一步会立即把它收敛为 `timed_out`。
        if let Some(ack) = &poll.ack {
            self.apply_ack(ack, now_ms);
        }
        if let Some(event) = &poll.event {
            self.apply_event(event, now_ms)?;
        }
        self.tick(now_ms);
        Ok(self.next_action())
    }

    /// 终端视图。
    pub fn view(&self, terminal: Uuid) -> Option<TerminalView> {
        self.terminals.get(&terminal).map(Terminal::view)
    }

    /// 全部终端视图（新的在前）。
    pub fn terminals(&self) -> Vec<TerminalView> {
        let mut views: Vec<TerminalView> =
            self.terminals.values().rev().map(Terminal::view).collect();
        views.sort_by(|left, right| {
            right
                .created_at_ms
                .cmp(&left.created_at_ms)
                .then_with(|| right.terminal.cmp(&left.terminal))
        });
        views
    }

    /// 增量读取输出。
    pub fn output(
        &self,
        terminal: Uuid,
        after_seq: u64,
        max_chunks: usize,
    ) -> Result<OutputPage, ExecError> {
        let terminal = self
            .terminals
            .get(&terminal)
            .ok_or(ExecError::UnknownTerminal)?;
        Ok(terminal.output_page(after_seq, max_chunks.min(self.policy.max_read_chunks)))
    }

    /// 最近的审计条目（新的在前）。
    pub fn audit(&self, limit: usize) -> Vec<AuditEntry> {
        self.audit.recent(limit)
    }

    /// 快照。
    pub fn snapshot(&self) -> ExecPlaneSnapshot {
        ExecPlaneSnapshot {
            fence: self.fence,
            taken_over: self.taken_over,
            queued: self.queue.len(),
            live: self
                .terminals
                .values()
                .filter(|terminal| terminal.live())
                .count(),
            terminals: self.terminals(),
        }
    }

    /// 应用来宾确认。
    ///
    /// 只接受与“已派发序号”一致的确认；重复确认、旧终端确认都是空操作。
    /// 来宾返回的原因码经过白名单化，避免把对端提供的任意文本写进审计与界面。
    fn apply_ack(&mut self, ack: &ExecAck, now_ms: u64) {
        match ack {
            ExecAck::Applied {
                terminal,
                action_seq,
            } => {
                if let Some(entry) = self.terminals.get_mut(terminal)
                    && entry.pending_action() == Some(*action_seq)
                {
                    // 失败只可能来自不可能的时钟回退；此时保持排队状态，下一次
                    // 轮询会重试，不把终端判死。
                    let _ = entry.confirm_started(now_ms);
                }
            }
            ExecAck::Rejected {
                terminal,
                action_seq,
                code,
            } => {
                let matches_pending = self
                    .terminals
                    .get(terminal)
                    .is_some_and(|entry| entry.pending_action() == Some(*action_seq));
                if matches_pending {
                    // 先清待确认：终端可能已经结束（例如排队超时后确认迟到），
                    // `finish` 不会改终态，但槽位必须腾出来，否则排在后头的取消动作
                    // 永远轮不到。
                    if let Some(entry) = self.terminals.get_mut(terminal) {
                        entry.clear_pending();
                    }
                    let code = sanitize_remote_code(code);
                    self.finish(*terminal, TerminalPhase::Failed, Some(code), None, now_ms);
                }
            }
        }
    }

    /// 应用来宾事件。
    ///
    /// 先在一段可变借用里只改终端本身（输出入账、终态、编码标记），借用结束后
    /// 再做派发与审计：这两步都要访问执行面的其他字段，混在一起会形成自相
    /// 矛盾的借用，也会让“谁负责收尾”变得模糊。
    fn apply_event(&mut self, event: &TerminalEvent, now_ms: u64) -> Result<(), ExecError> {
        let terminal_id = event.terminal();
        let mut truncated = false;
        let mut exited = false;
        let mut failed_code: Option<String> = None;
        {
            let Some(terminal) = self.terminals.get_mut(&terminal_id) else {
                return Err(ExecError::UnknownTerminal);
            };
            if terminal.phase().is_terminal() {
                // 取消/接管之后仍在路上的输出属于正常现象：进程被杀之前写出的
                // 字节已经发出。静默丢弃，不把终态改回去。
                return Ok(());
            }
            let cap = terminal.plan().max_output_bytes;
            match event {
                TerminalEvent::Output {
                    seq,
                    stream,
                    data,
                    truncated: chunk_truncated,
                    ..
                } => {
                    if data.len() > self.policy.max_output_chunk_bytes {
                        return Err(ExecError::InvalidRequest {
                            reason: "output chunk exceeds the policy limit",
                        });
                    }
                    if data.contains('\u{FFFD}') {
                        terminal.mark_encoding_recovered();
                    }
                    let verdict = terminal.accept_output(*seq, *stream, data.clone(), cap)?;
                    if *chunk_truncated {
                        terminal.mark_truncated();
                    }
                    truncated = verdict == OutputVerdict::Overflow;
                }
                TerminalEvent::Exited {
                    exit_code,
                    truncated: exit_truncated,
                    timed_out,
                    ..
                } => {
                    apply_exit(terminal, *exit_code, *exit_truncated, *timed_out, now_ms);
                    exited = true;
                }
                TerminalEvent::Failed { code, .. } => {
                    failed_code = Some(sanitize_remote_code(code));
                }
            }
        }
        if let Some(code) = failed_code {
            self.finish(terminal_id, TerminalPhase::Failed, Some(code), None, now_ms);
        } else if truncated {
            if let Some(entry) = self.terminals.get_mut(&terminal_id) {
                entry.mark_truncated();
            }
            self.finish(
                terminal_id,
                TerminalPhase::Truncated,
                Some(codes::TRUNCATED.to_owned()),
                None,
                now_ms,
            );
            self.enqueue(
                terminal_id,
                ExecActionKind::Cancel {
                    reason: ExecStopReason::OutputLimit,
                },
            );
        } else if exited {
            self.sync_audit(terminal_id);
        }
        Ok(())
    }

    /// 取下一个动作。
    ///
    /// 同一终端至多只能有一个未确认动作：`pending_action` 还被占着的终端，其后续
    /// 动作（写入/关闭输入/取消）继续排队，不覆盖上一个确认。不同终端的动作
    /// 互不阻塞，所以被挡住的队列项轮转到队尾，不卡住其他终端。
    ///
    /// 已结束终端的非取消动作直接丢弃；取消一定要发，因为它是来宾停掉可能仍在
    /// 运行的进程的唯一信号。
    fn next_action(&mut self) -> ExecDirective {
        let queued = self.queue.len();
        for _ in 0..queued {
            let Some(action) = self.queue.pop_front() else {
                break;
            };
            let is_cancel = matches!(action.kind, ExecActionKind::Cancel { .. });
            let dispatch = match self.terminals.get(&action.terminal) {
                None => false,
                Some(terminal) => {
                    if terminal.phase().is_terminal() && !is_cancel {
                        false
                    } else if terminal.pending_action().is_some() {
                        // 轮转到队尾，等那个确认回来后再发。
                        self.queue.push_back(action);
                        continue;
                    } else {
                        true
                    }
                }
            };
            if !dispatch {
                continue;
            }
            if let Some(terminal) = self.terminals.get_mut(&action.terminal) {
                terminal.dispatch(action.seq);
            }
            return ExecDirective::ExecAction { action };
        }
        ExecDirective::ExecIdle
    }

    /// 只保留有限条终端历史：满额时从最旧的终态开始淘汰。
    ///
    /// 仍在排队/运行的终端永不被淘汰；它们至多 `max_terminals` 条。历史上限取
    /// 审计容量，使“终端列表”与“审计列表”的时间窗口大致一致。没有这条，长期
    /// 运行的会话会把每条命令的输出都留在内存里。
    fn prune_history(&mut self) {
        let cap = self.policy.audit_entries;
        while self.terminals.len() >= cap {
            let oldest_finished = self
                .terminals
                .iter()
                .filter(|(_, terminal)| !terminal.live())
                .min_by_key(|(_, terminal)| terminal.view().created_at_ms)
                .map(|(id, _)| *id);
            match oldest_finished {
                Some(id) => {
                    self.terminals.remove(&id);
                    // 它可能还有排队的取消动作；终端记录已经不在了，动作也作废。
                    self.queue.retain(|action| action.terminal != id);
                }
                None => break,
            }
        }
    }

    /// 入队一个动作并返回动作序号。
    fn enqueue(&mut self, terminal: Uuid, kind: ExecActionKind) -> u64 {
        self.next_action_seq = self.next_action_seq.saturating_add(1);
        let seq = self.next_action_seq;
        self.queue.push_back(ExecAction {
            seq,
            terminal,
            kind,
        });
        seq
    }

    /// 结束终端并刷新审计。
    fn finish(
        &mut self,
        terminal: Uuid,
        phase: TerminalPhase,
        code: Option<String>,
        exit_code: Option<i32>,
        now_ms: u64,
    ) {
        if let Some(entry) = self.terminals.get_mut(&terminal) {
            if entry.phase().is_terminal() {
                return;
            }
            entry.finish(phase, code, exit_code, now_ms);
        }
        self.sync_audit(terminal);
    }

    /// 把终端当前状态写回它的审计条目。
    fn sync_audit(&mut self, terminal: Uuid) {
        let Some(entry) = self.terminals.get(&terminal) else {
            return;
        };
        let Some(audit_id) = entry.audit_id() else {
            return;
        };
        let view = entry.view();
        self.audit.record_finish(audit_id, &view);
    }

    /// 取代所有仍在运行的终端。
    fn supersede_live(&mut self, now_ms: u64) -> usize {
        let ids: Vec<Uuid> = self
            .terminals
            .values()
            .filter(|terminal| terminal.live())
            .map(Terminal::id)
            .collect();
        for id in &ids {
            self.finish(
                *id,
                TerminalPhase::Superseded,
                Some(codes::SESSION_SUPERSEDED.to_owned()),
                None,
                now_ms,
            );
        }
        ids.len()
    }

    /// 要求终端存在且仍在排队/运行。
    fn require_live(&self, terminal: Uuid) -> Result<(), ExecError> {
        let entry = self
            .terminals
            .get(&terminal)
            .ok_or(ExecError::UnknownTerminal)?;
        if !entry.live() {
            return Err(ExecError::TerminalFinished);
        }
        Ok(())
    }
}

/// 校验一个启动动作能装进单帧。
fn ensure_action_fits(
    policy: &ExecPolicy,
    terminal: Uuid,
    spec: &crate::request::StartSpec,
) -> Result<(), ExecError> {
    let probe = ExecAction {
        seq: 0,
        terminal,
        kind: ExecActionKind::Start { spec: spec.clone() },
    };
    let size = serde_json::to_vec(&probe)
        .map_err(|_| ExecError::InvalidState {
            reason: "request is not serializable",
        })?
        .len();
    if size > policy.max_payload_bytes {
        return Err(ExecError::InvalidRequest {
            reason: "request does not fit one data frame",
        });
    }
    Ok(())
}

/// 停止原因 → 终态相位与稳定码。
fn stop_phase(reason: ExecStopReason) -> (TerminalPhase, Option<String>) {
    let phase = match reason {
        ExecStopReason::Cancelled | ExecStopReason::Closed => TerminalPhase::Cancelled,
        ExecStopReason::Timeout => TerminalPhase::TimedOut,
        ExecStopReason::Takeover => TerminalPhase::TakenOver,
        ExecStopReason::OutputLimit => TerminalPhase::Truncated,
        ExecStopReason::Superseded => TerminalPhase::Superseded,
    };
    (phase, Some(reason.code().to_owned()))
}

/// 来宾提供的原因码只接受 `[a-z0-9_]` 且长度有界，否则替换为通用码。
///
/// 来宾是实现方，不是信任方：它的错误文本会进入宿主审计与界面，不能直接落盘。
pub fn sanitize_remote_code(code: &str) -> String {
    let valid = !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    if valid {
        code.to_owned()
    } else {
        codes::RUNNER_FAILED.to_owned()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::request::{ExecAck, OutputStream};

    const SESSION: u128 = 0x51_0551;
    const GENERATION: u64 = 7;

    fn policy() -> ExecPolicy {
        ExecPolicy::restricted(&["uname", "echo", "cat"])
            .with_max_output_bytes(64)
            .with_max_terminals(2)
    }

    fn plane() -> (ExecPlane, ExecFence) {
        let mut plane = ExecPlane::new(policy()).unwrap();
        let fence = ExecFence::new(Uuid::from_u128(SESSION), GENERATION).unwrap();
        plane.bind(fence, 1_000).unwrap();
        (plane, fence)
    }

    fn request(program: &str, mode: ExecMode) -> ExecRequest {
        ExecRequest {
            request_id: None,
            program: program.to_owned(),
            args: vec!["-a".to_owned()],
            cwd: None,
            env: Vec::new(),
            timeout_ms: Some(1_000),
            max_output_bytes: None,
            label: Some("test".to_owned()),
            mode,
        }
    }

    fn poll(fence: ExecFence) -> ExecPoll {
        ExecPoll {
            fence,
            ack: None,
            event: None,
        }
    }

    /// 取下一个动作；空闲时返回 None。
    fn next(plane: &mut ExecPlane, fence: ExecFence, now_ms: u64) -> Option<ExecAction> {
        match plane.poll(&poll(fence), now_ms).unwrap() {
            ExecDirective::ExecAction { action } => Some(action),
            ExecDirective::ExecIdle => None,
            ExecDirective::ExecError { code } => panic!("unexpected error reply: {code}"),
        }
    }

    /// 运行中推进：确认开始、给一段输出、结束。
    fn run_to_exit(plane: &mut ExecPlane, fence: ExecFence, terminal: Uuid, output: &str) {
        let action = next(plane, fence, 2_000).unwrap();
        assert!(matches!(action.kind, ExecActionKind::Start { .. }));
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Applied {
                        terminal,
                        action_seq: action.seq,
                    }),
                    event: None,
                },
                2_001,
            )
            .unwrap();
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: None,
                    event: Some(TerminalEvent::Output {
                        terminal,
                        seq: 1,
                        stream: OutputStream::Stdout,
                        data: output.to_owned(),
                        truncated: false,
                    }),
                },
                2_002,
            )
            .unwrap();
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: None,
                    event: Some(TerminalEvent::Exited {
                        terminal,
                        seq: 2,
                        exit_code: Some(0),
                        truncated: false,
                        timed_out: false,
                    }),
                },
                2_003,
            )
            .unwrap();
    }

    /// 受理后必须先经来宾确认才开始；确认前没有开始时间与截止时间。
    #[test]
    fn submit_queues_until_the_guest_confirms() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("uname", ExecMode::OneShot), 1_000)
            .unwrap();
        assert_eq!(view.phase, TerminalPhase::Queued);
        assert!(view.started_at_ms.is_none());
        let action = next(&mut plane, fence, 1_000).unwrap();
        assert_eq!(action.terminal, view.terminal);
        let confirmed = plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Applied {
                        terminal: view.terminal,
                        action_seq: action.seq,
                    }),
                    event: None,
                },
                1_010,
            )
            .unwrap();
        assert!(matches!(confirmed, ExecDirective::ExecIdle));
        let running = plane.view(view.terminal).unwrap();
        assert_eq!(running.phase, TerminalPhase::Running);
        assert_eq!(running.started_at_ms, Some(1_010));
        assert_eq!(running.deadline_ms, Some(2_010));
    }

    /// 正常路径：输出入账、退出码落盘、审计条目被刷新。
    #[test]
    fn output_and_exit_are_recorded() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("uname", ExecMode::OneShot), 1_000)
            .unwrap();
        run_to_exit(&mut plane, fence, view.terminal, "Darwin guest\n");
        let finished = plane.view(view.terminal).unwrap();
        assert_eq!(finished.phase, TerminalPhase::Exited);
        assert_eq!(finished.exit_code, Some(0));
        assert_eq!(finished.ended_at_ms, Some(2_003));
        assert_eq!(finished.stdout_bytes, 13);
        let page = plane.output(view.terminal, 0, 8).unwrap();
        assert_eq!(page.chunks.len(), 1);
        assert!(page.finished);

        let audit = plane.audit(4);
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].phase, TerminalPhase::Exited);
        assert_eq!(audit[0].stdout_bytes, 13);
        assert_eq!(audit[0].exit_code, Some(0));
    }

    /// 输出超限：终端立即截断、派发取消，解码替换被标记。
    #[test]
    fn output_overflow_truncates_and_cancels() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("uname", ExecMode::OneShot), 1_000)
            .unwrap();
        let action = next(&mut plane, fence, 2_000).unwrap();
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Applied {
                        terminal: view.terminal,
                        action_seq: action.seq,
                    }),
                    event: None,
                },
                2_001,
            )
            .unwrap();
        let overflow_reply = plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: None,
                    event: Some(TerminalEvent::Output {
                        terminal: view.terminal,
                        seq: 1,
                        stream: OutputStream::Stdout,
                        data: "x".repeat(80),
                        truncated: false,
                    }),
                },
                2_002,
            )
            .unwrap();
        let truncated = plane.view(view.terminal).unwrap();
        assert_eq!(truncated.phase, TerminalPhase::Truncated);
        assert!(truncated.truncated);
        // 取消动作在同一次应答里下发：宿主不会因为“终端已判截断”就把还要
        // 杀掉的那个进程留在来宾里。
        match overflow_reply {
            ExecDirective::ExecAction { action } => assert!(matches!(
                action.kind,
                ExecActionKind::Cancel {
                    reason: ExecStopReason::OutputLimit
                }
            )),
            other => panic!("expected the cancel action, got {other:?}"),
        }
        assert!(matches!(
            plane.poll(&poll(fence), 2_003).unwrap(),
            ExecDirective::ExecIdle
        ));
    }

    /// 编码替换由 U+FFFD 的事实触发；宿主不猜来宾用了哪种编码。
    #[test]
    fn replacement_characters_mark_the_encoding_flag() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("echo", ExecMode::OneShot), 1_000)
            .unwrap();
        let action = next(&mut plane, fence, 2_000).unwrap();
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Applied {
                        terminal: view.terminal,
                        action_seq: action.seq,
                    }),
                    event: Some(TerminalEvent::Output {
                        terminal: view.terminal,
                        seq: 1,
                        stream: OutputStream::Stderr,
                        data: "bad \u{FFFD}".to_owned(),
                        truncated: false,
                    }),
                },
                2_001,
            )
            .unwrap();
        assert!(plane.view(view.terminal).unwrap().encoding_recovered);
    }

    /// 运行超时：tick 收敛为 TimedOut 并派发取消；迟到事件不会改写终态。
    #[test]
    fn running_past_the_deadline_times_out() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("cat", ExecMode::OneShot), 1_000)
            .unwrap();
        let action = next(&mut plane, fence, 2_000).unwrap();
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Applied {
                        terminal: view.terminal,
                        action_seq: action.seq,
                    }),
                    event: None,
                },
                2_001,
            )
            .unwrap();
        // 截止时间 = 2_001 + 1_000。
        let directive = plane.poll(&poll(fence), 3_500).unwrap();
        assert!(matches!(
            directive,
            ExecDirective::ExecAction { action } if matches!(action.kind, ExecActionKind::Cancel { reason: ExecStopReason::Timeout })
        ));
        assert_eq!(
            plane.view(view.terminal).unwrap().phase,
            TerminalPhase::TimedOut
        );
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: None,
                    event: Some(TerminalEvent::Exited {
                        terminal: view.terminal,
                        seq: 1,
                        exit_code: Some(137),
                        truncated: false,
                        timed_out: false,
                    }),
                },
                3_600,
            )
            .unwrap();
        assert_eq!(
            plane.view(view.terminal).unwrap().phase,
            TerminalPhase::TimedOut
        );
    }

    /// 排队超时：来宾从未确认，终端判为未开始，启动动作被撤掉。
    #[test]
    fn queued_requests_expire_when_the_guest_never_starts() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("uname", ExecMode::OneShot), 1_000)
            .unwrap();
        plane.tick(1_000 + policy().queue_deadline_ms + 1);
        let expired = plane.view(view.terminal).unwrap();
        assert_eq!(expired.phase, TerminalPhase::Failed);
        assert_eq!(expired.code.as_deref(), Some(codes::NOT_STARTED));
        assert!(matches!(
            plane.poll(&poll(fence), 20_000).unwrap(),
            ExecDirective::ExecIdle
        ));
    }

    /// 用户接管：终端被停止并派发取消，新请求被拒绝，恢复后可以继续。
    #[test]
    fn takeover_stops_everything_and_blocks_new_requests() {
        let (mut plane, fence) = plane();
        let first = plane
            .submit(request("cat", ExecMode::Terminal), 1_000)
            .unwrap();
        let action = next(&mut plane, fence, 2_000).unwrap();
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Applied {
                        terminal: first.terminal,
                        action_seq: action.seq,
                    }),
                    event: None,
                },
                2_001,
            )
            .unwrap();
        assert_eq!(plane.takeover(2_002), 1);
        assert_eq!(
            plane.view(first.terminal).unwrap().phase,
            TerminalPhase::TakenOver
        );
        assert_eq!(
            plane
                .submit(request("uname", ExecMode::OneShot), 2_003)
                .unwrap_err(),
            ExecError::UserTakeover
        );
        let cancel = next(&mut plane, fence, 2_004).unwrap();
        assert!(matches!(
            cancel.kind,
            ExecActionKind::Cancel {
                reason: ExecStopReason::Takeover
            }
        ));
        assert!(plane.resume());
        assert!(!plane.resume());
        assert!(
            plane
                .submit(request("uname", ExecMode::OneShot), 2_005)
                .is_ok()
        );
    }

    /// 同代换会话（重连）取代旧终端；旧会话的轮询被明确拒绝。
    #[test]
    fn reconnect_supersedes_the_previous_session() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("cat", ExecMode::Terminal), 1_000)
            .unwrap();
        let action = next(&mut plane, fence, 2_000).unwrap();
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Applied {
                        terminal: view.terminal,
                        action_seq: action.seq,
                    }),
                    event: None,
                },
                2_001,
            )
            .unwrap();

        let reconnected = ExecFence::new(Uuid::from_u128(SESSION + 1), GENERATION).unwrap();
        assert_eq!(plane.bind(reconnected, 2_100).unwrap(), 1);
        let superseded = plane.view(view.terminal).unwrap();
        assert_eq!(superseded.phase, TerminalPhase::Superseded);
        assert_eq!(superseded.code.as_deref(), Some(codes::SESSION_SUPERSEDED));
        assert_eq!(
            plane.poll(&poll(fence), 2_101).unwrap_err(),
            ExecError::SessionSuperseded
        );
        // 旧终端的事件不能在当前会话里被接受。
        assert_eq!(
            plane
                .poll(
                    &ExecPoll {
                        fence: reconnected,
                        ack: None,
                        event: Some(TerminalEvent::Output {
                            terminal: view.terminal,
                            seq: 1,
                            stream: OutputStream::Stdout,
                            data: "late".to_owned(),
                            truncated: false,
                        }),
                    },
                    2_102,
                )
                .unwrap(),
            ExecDirective::ExecIdle
        );
        // 旧会话的新请求也不再被受理：绑定已换成新围栏。
        let fresh = plane
            .submit(request("uname", ExecMode::OneShot), 2_103)
            .unwrap();
        assert_eq!(fresh.session_id, reconnected.session_id);
    }

    /// 宿主代次回滚必须拒绝：低代次意味着旧运行凭据或旧库恢复。
    #[test]
    fn lower_generation_binding_is_rejected() {
        let (mut plane, _) = plane();
        let stale = ExecFence::new(Uuid::from_u128(SESSION + 2), GENERATION - 1).unwrap();
        assert_eq!(
            plane.bind(stale, 2_000).unwrap_err(),
            ExecError::StaleGeneration
        );
        assert_eq!(plane.fence().unwrap().session_id, Uuid::from_u128(SESSION));
    }

    /// 同一幂等键必须对应同一条命令；换成别的程序是调用方错误。
    #[test]
    fn request_ids_are_idempotent_only_for_the_same_command() {
        let (mut plane, _) = plane();
        let id = Uuid::from_u128(0xabc);
        let mut first = request("uname", ExecMode::OneShot);
        first.request_id = Some(id);
        let created = plane.submit(first.clone(), 1_000).unwrap();
        assert_eq!(created.terminal, id);
        assert_eq!(plane.submit(first, 1_001).unwrap(), created);
        let mut conflicting = request("echo", ExecMode::OneShot);
        conflicting.request_id = Some(id);
        assert_eq!(
            plane.submit(conflicting, 1_002).unwrap_err(),
            ExecError::InvalidRequest {
                reason: "request id reused for a different request"
            }
        );
    }

    /// 并发上限与一次性命令的输入限制都在受理阶段拒绝，不浪费一次往返。
    #[test]
    fn concurrency_and_input_limits_reject_early() {
        let (mut plane, _) = plane();
        plane
            .submit(request("cat", ExecMode::Terminal), 1_000)
            .unwrap();
        plane
            .submit(request("cat", ExecMode::Terminal), 1_001)
            .unwrap();
        assert_eq!(
            plane
                .submit(request("uname", ExecMode::OneShot), 1_002)
                .unwrap_err(),
            ExecError::TooManyTerminals { limit: 2 }
        );

        // 一次性命令不接受输入：stdin 已经关闭，写入只会静默丢失。
        let mut one_shot_plane = ExecPlane::new(policy()).unwrap();
        one_shot_plane
            .bind(
                ExecFence::new(Uuid::from_u128(SESSION), GENERATION).unwrap(),
                1_000,
            )
            .unwrap();
        let one_shot = one_shot_plane
            .submit(request("echo", ExecMode::OneShot), 1_000)
            .unwrap();
        assert_eq!(
            one_shot_plane
                .write(one_shot.terminal, "x".to_owned(), 1_001)
                .unwrap_err(),
            ExecError::InputNotAccepted
        );
    }

    /// 拒绝原因来自来宾时必须白名单化，不能被写进审计。
    #[test]
    fn remote_codes_are_sanitized() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("uname", ExecMode::OneShot), 1_000)
            .unwrap();
        let action = next(&mut plane, fence, 2_000).unwrap();
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Rejected {
                        terminal: view.terminal,
                        action_seq: action.seq,
                        code: "evil code with spaces".to_owned(),
                    }),
                    event: None,
                },
                2_001,
            )
            .unwrap();
        let failed = plane.view(view.terminal).unwrap();
        assert_eq!(failed.phase, TerminalPhase::Failed);
        assert_eq!(failed.code.as_deref(), Some(codes::RUNNER_FAILED));
    }

    /// 审计与视图都不含原始参数：秘密只在来宾的内存里。
    #[test]
    fn audit_and_views_never_expose_secret_arguments() {
        let (mut plane, _) = plane();
        let mut request = request("echo", ExecMode::OneShot);
        request.args = vec!["--token".to_owned(), "abcd-secret".to_owned()];
        let view = plane.submit(request, 1_000).unwrap();
        let audit = plane.audit(1);
        let json = serde_json::to_string(&audit).unwrap();
        assert!(!json.contains("abcd-secret"), "{json}");
        assert_eq!(view.args, vec!["--token".to_owned(), "***".to_owned()]);
    }

    /// 在截止时间同一刻到达的真实退出不能被超时覆盖。
    #[test]
    fn a_real_exit_at_the_deadline_wins_over_the_timeout() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("uname", ExecMode::OneShot), 1_000)
            .unwrap();
        let action = next(&mut plane, fence, 1_000).unwrap();
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Applied {
                        terminal: view.terminal,
                        action_seq: action.seq,
                    }),
                    event: None,
                },
                1_010,
            )
            .unwrap();
        // 截止时间 = 2_010；退出事件带同一个时间戳到达。
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: None,
                    event: Some(TerminalEvent::Exited {
                        terminal: view.terminal,
                        seq: 1,
                        exit_code: Some(0),
                        truncated: false,
                        timed_out: false,
                    }),
                },
                2_010,
            )
            .unwrap();
        assert_eq!(
            plane.view(view.terminal).unwrap().phase,
            TerminalPhase::Exited
        );
    }

    /// 装不进一帧的请求在受理阶段就被拒：不能让协议层因“应用负载超限”
    /// 把整条会话关掉。
    #[test]
    fn oversized_requests_are_rejected_before_the_wire() {
        let (mut plane, _) = plane();
        let mut request = request("echo", ExecMode::OneShot);
        request.args = vec!["x".repeat(4096); 20];
        let error = plane.submit(request, 1_000).unwrap_err();
        assert_eq!(
            error,
            ExecError::InvalidRequest {
                reason: "request does not fit one data frame"
            }
        );
        assert!(plane.terminals().is_empty(), "nothing may be queued");
    }

    /// 幂等键比的是整条计划：只改超时/环境/上限也是另一条命令，必须拒绝。
    #[test]
    fn request_ids_cover_the_whole_normalized_plan() {
        let (mut plane, _) = plane();
        let id = Uuid::from_u128(0xabd);
        let mut first = request("uname", ExecMode::OneShot);
        first.request_id = Some(id);
        plane.submit(first.clone(), 1_000).unwrap();

        let mut longer_timeout = first.clone();
        longer_timeout.timeout_ms = Some(2_000);
        let mut other_env = first.clone();
        other_env.env = vec!["LANG".to_owned()];
        let mut smaller_output = first.clone();
        smaller_output.max_output_bytes = Some(32);
        let mut other_label = first.clone();
        other_label.label = Some("另一条".to_owned());
        for conflicting in [longer_timeout, other_env, smaller_output, other_label] {
            assert_eq!(
                plane.submit(conflicting, 1_001).unwrap_err(),
                ExecError::InvalidRequest {
                    reason: "request id reused for a different request"
                }
            );
        }
        assert_eq!(
            plane.terminals().len(),
            1,
            "no extra terminal may be created"
        );
    }

    /// 关闭 stdin 需要终端已在运行：排队阶段只能取消，不能提前插入关闭动作。
    #[test]
    fn close_input_requires_a_running_terminal() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("cat", ExecMode::Terminal), 1_000)
            .unwrap();
        assert_eq!(
            plane.close_input(view.terminal).unwrap_err(),
            ExecError::InputNotAccepted
        );
        let action = next(&mut plane, fence, 1_000).unwrap();
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Applied {
                        terminal: view.terminal,
                        action_seq: action.seq,
                    }),
                    event: None,
                },
                1_001,
            )
            .unwrap();
        assert!(plane.close_input(view.terminal).is_ok());
    }

    /// 同一终端未确认的动作不能被后一个动作覆盖：先开始的确认，再轮到关闭输入。
    #[test]
    fn actions_for_one_terminal_wait_for_acknowledgement() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("cat", ExecMode::Terminal), 1_000)
            .unwrap();
        let start = next(&mut plane, fence, 1_000).unwrap();
        // 队列里再排一个关闭输入（且确认不会在下一轮到达）。
        let running_ack = ExecPoll {
            fence,
            ack: Some(ExecAck::Applied {
                terminal: view.terminal,
                action_seq: start.seq,
            }),
            event: None,
        };
        // 未确认前再轮询两次：不得下发任何动作，也不得丢掉启动确认。
        for _ in 0..2 {
            assert!(matches!(
                plane.poll(&poll(fence), 1_001).unwrap(),
                ExecDirective::ExecIdle
            ));
        }
        assert_eq!(
            plane.view(view.terminal).unwrap().phase,
            TerminalPhase::Queued,
            "the start must stay awaiting its own ack"
        );
        // 确认到达，终端进入运行；随后才能关闭 stdin。
        plane.poll(&running_ack, 1_002).unwrap();
        assert_eq!(
            plane.view(view.terminal).unwrap().phase,
            TerminalPhase::Running
        );
        plane.close_input(view.terminal).unwrap();
        let close = next(&mut plane, fence, 1_003).unwrap();
        assert!(matches!(close.kind, ExecActionKind::CloseInput));
        assert!(close.seq > start.seq);

        // 第二次关闭输入（或写入）在确认到达前不得抢占待确认槽。
        plane
            .write(view.terminal, "hi\n".to_owned(), 1_004)
            .unwrap();
        assert!(matches!(
            plane.poll(&poll(fence), 1_005).unwrap(),
            ExecDirective::ExecIdle
        ));
        let write_ack = ExecAck::Applied {
            terminal: view.terminal,
            action_seq: close.seq,
        };
        let reply = plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(write_ack),
                    event: None,
                },
                1_006,
            )
            .unwrap();
        match reply {
            ExecDirective::ExecAction { action } => {
                assert!(matches!(action.kind, ExecActionKind::Write { .. }));
                assert!(action.seq > close.seq);
            }
            other => panic!("expected the queued write, got {other:?}"),
        }
    }

    /// 序号不对的确认既不能确认开始，也不能清掉待确认槽。
    #[test]
    fn a_mismatched_ack_keeps_the_pending_action() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("uname", ExecMode::OneShot), 1_000)
            .unwrap();
        let start = next(&mut plane, fence, 1_000).unwrap();
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Applied {
                        terminal: view.terminal,
                        action_seq: start.seq + 7,
                    }),
                    event: None,
                },
                1_001,
            )
            .unwrap();
        assert_eq!(
            plane.view(view.terminal).unwrap().phase,
            TerminalPhase::Queued
        );
        // 正确序号仍然能确认并进入运行。
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Applied {
                        terminal: view.terminal,
                        action_seq: start.seq,
                    }),
                    event: None,
                },
                1_002,
            )
            .unwrap();
        assert_eq!(
            plane.view(view.terminal).unwrap().phase,
            TerminalPhase::Running
        );
    }

    /// 排队超时：已派发但未确认的启动在确认迟到后仍会收到取消。
    ///
    /// 复现审查反例：submit → 取走 Start（不确认）→ 等排队超时 → 确认到达。
    /// 没有“过期也补取消”的路径时，来宾已经起来的进程永远没人停。
    #[test]
    fn queued_expiry_after_a_dispatched_start_still_cancels() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("cat", ExecMode::Terminal), 1_000)
            .unwrap();
        let start = next(&mut plane, fence, 1_000).unwrap();
        plane.tick(1_000 + policy().queue_deadline_ms + 1);
        let expired = plane.view(view.terminal).unwrap();
        assert_eq!(expired.phase, TerminalPhase::Failed);
        assert_eq!(expired.code.as_deref(), Some(codes::NOT_STARTED));
        // 确认还没回来：取消必须继续排在启动后面，不能抢跑。
        assert!(matches!(
            plane.poll(&poll(fence), 20_000).unwrap(),
            ExecDirective::ExecIdle
        ));
        // 迟到的 Applied 确认到达：终态保持 Failed，但待确认槽腾出，取消下发。
        let after_ack = plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Applied {
                        terminal: view.terminal,
                        action_seq: start.seq,
                    }),
                    event: None,
                },
                20_001,
            )
            .unwrap();
        assert_eq!(
            plane.view(view.terminal).unwrap().phase,
            TerminalPhase::Failed
        );
        match after_ack {
            ExecDirective::ExecAction { action } => {
                assert!(matches!(
                    action.kind,
                    ExecActionKind::Cancel {
                        reason: ExecStopReason::Cancelled
                    }
                ));
                assert_eq!(action.terminal, view.terminal);
            }
            other => panic!("expected a cleanup cancel, got {other:?}"),
        }
    }

    /// 终端历史有界，且只淘汰已结束的；运行中的终端不受影响。
    #[test]
    fn terminal_history_is_bounded_without_evicting_live_terminals() {
        let mut policy = policy();
        policy.audit_entries = 4;
        policy.max_terminals = 2;
        let mut plane = ExecPlane::new(policy).unwrap();
        let fence = ExecFence::new(Uuid::from_u128(SESSION), GENERATION).unwrap();
        plane.bind(fence, 1_000).unwrap();
        // 运行中的终端用长超时，避开后续 tick 的超时收敛。
        let mut running = request("cat", ExecMode::Terminal);
        running.timeout_ms = Some(600_000);
        let live = plane.submit(running, 1_000).unwrap();
        let start = next(&mut plane, fence, 1_000).unwrap();
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Applied {
                        terminal: live.terminal,
                        action_seq: start.seq,
                    }),
                    event: None,
                },
                1_001,
            )
            .unwrap();
        assert_eq!(
            plane.view(live.terminal).unwrap().phase,
            TerminalPhase::Running
        );
        for index in 0..8u64 {
            let mut one_shot = request("uname", ExecMode::OneShot);
            one_shot.request_id = Some(Uuid::from_u128(0x9000 + u128::from(index)));
            plane.submit(one_shot, 2_000 + index).unwrap();
            plane.tick(2_000 + index + policy_finished_delay());
        }
        let views = plane.terminals();
        assert!(
            views.len() <= 4,
            "history must stay bounded: {}",
            views.len()
        );
        assert!(
            views.iter().any(|view| view.terminal == live.terminal),
            "a running terminal must never be evicted"
        );
        assert_eq!(
            plane.view(live.terminal).unwrap().phase,
            TerminalPhase::Running
        );
    }

    /// 等待排队超时的保守时长（比策略的排队期限多 1 ms）。
    fn policy_finished_delay() -> u64 {
        ExecPolicy::restricted(&[]).queue_deadline_ms + 1
    }

    /// 标签与参数一样要脱敏：审计与视图都不能出现凭据形状的标签值。
    #[test]
    fn labels_are_redacted_in_views_and_audit() {
        let (mut plane, _) = plane();
        let mut request = request("uname", ExecMode::OneShot);
        request.label = Some("token sk-live-abcdefghijklmnop".to_owned());
        let view = plane.submit(request, 1_000).unwrap();
        assert!(!view.label.as_deref().unwrap().contains("sk-live"));
        let audit = serde_json::to_string(&plane.audit(1)).unwrap();
        assert!(!audit.contains("sk-live"), "{audit}");
    }

    /// 归属只属于创建者：别的调用方拿同一个幂等键只会得到 NotOwner，
    /// 不会读到别人的终端视图；审计带上创建者便于“当前操作目标”。
    #[test]
    fn terminal_ownership_is_recorded_and_reuse_is_refused() {
        let (mut plane, _) = plane();
        let mut first = request("uname", ExecMode::OneShot);
        first.request_id = Some(Uuid::from_u128(0xb01));
        let view = plane
            .submit_as(first.clone(), Some("client-a"), 1_000)
            .unwrap();
        assert_eq!(view.owner.as_deref(), Some("client-a"));
        assert_eq!(
            plane.submit_as(first, Some("client-b"), 1_001).unwrap_err(),
            ExecError::NotOwner
        );
        let audit = plane.audit(1);
        assert_eq!(audit[0].owner.as_deref(), Some("client-a"));
    }

    /// 停止路径必须拦住尚未派发的启动：取消/接管/撤销扫描把终端置终态后，
    /// 下一次轮询只能派发取消，绝不能把队列里的 Start 先送到来宾派生进程。
    #[test]
    fn cancelling_a_queued_terminal_discards_its_undelivered_start() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("uname", ExecMode::OneShot), 1_000)
            .unwrap();
        plane
            .cancel(view.terminal, ExecStopReason::Cancelled, 1_001)
            .unwrap();
        assert_eq!(
            plane.view(view.terminal).unwrap().phase,
            TerminalPhase::Cancelled
        );
        let action = next(&mut plane, fence, 1_002).unwrap();
        assert_eq!(action.terminal, view.terminal);
        assert!(
            matches!(
                action.kind,
                ExecActionKind::Cancel {
                    reason: ExecStopReason::Cancelled
                }
            ),
            "cancelled terminal must never receive its undelivered start: {action:?}"
        );
    }

    /// 尚未派发的 stdin 写入在终端停止后也必须丢弃：不能在撤销/接管/取消之后
    /// 才把写入送入来宾，只允许下发收尾取消。
    #[test]
    fn stopping_a_queued_write_discards_it_before_delivery() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("cat", ExecMode::Terminal), 1_000)
            .unwrap();
        let start = next(&mut plane, fence, 1_001).unwrap();
        plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Applied {
                        terminal: view.terminal,
                        action_seq: start.seq,
                    }),
                    event: None,
                },
                1_002,
            )
            .unwrap();
        plane
            .write(view.terminal, "late".to_owned(), 1_003)
            .unwrap();
        plane
            .cancel(view.terminal, ExecStopReason::Cancelled, 1_004)
            .unwrap();
        let action = next(&mut plane, fence, 1_005).unwrap();
        assert_eq!(action.terminal, view.terminal);
        assert!(
            matches!(
                action.kind,
                ExecActionKind::Cancel {
                    reason: ExecStopReason::Cancelled
                }
            ),
            "queued stdin write must be discarded after stop: {action:?}"
        );
    }

    /// 已派发但尚未确认的启动属于在途动作：停止路径先把终端置终态，取消排在
    /// 该动作之后；迟到确认清空待确认槽位后，下一轮轮询立即下发取消，来宾据此
    /// 杀掉可能已经起来的进程，不会留下无人跟踪的执行。
    #[test]
    fn stopping_a_dispatched_start_sends_cancel_after_the_late_ack() {
        let (mut plane, fence) = plane();
        let view = plane
            .submit(request("cat", ExecMode::Terminal), 1_000)
            .unwrap();
        let start = next(&mut plane, fence, 1_001).unwrap();
        plane
            .cancel(view.terminal, ExecStopReason::Takeover, 1_002)
            .unwrap();
        assert_eq!(
            plane.view(view.terminal).unwrap().phase,
            TerminalPhase::TakenOver
        );
        assert!(matches!(
            plane.poll(&poll(fence), 1_003).unwrap(),
            ExecDirective::ExecIdle
        ));
        let after_ack = plane
            .poll(
                &ExecPoll {
                    fence,
                    ack: Some(ExecAck::Applied {
                        terminal: view.terminal,
                        action_seq: start.seq,
                    }),
                    event: None,
                },
                1_004,
            )
            .unwrap();
        match after_ack {
            ExecDirective::ExecAction { action } => {
                assert_eq!(action.terminal, view.terminal);
                assert!(
                    matches!(
                        action.kind,
                        ExecActionKind::Cancel {
                            reason: ExecStopReason::Takeover
                        }
                    ),
                    "late ack must be followed by cancel: {action:?}"
                );
            }
            other => panic!("expected cancel after late ack, got {other:?}"),
        }
    }
}
