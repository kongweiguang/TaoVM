// @author kongweiguang
//! 终端状态机与输出记账。
//!
//! 一个终端从 `Queued` 开始，只有在来宾**确认开始**之后才进入 `Running`；
//! 这一步是刻意的：宿主把帧写进 TLS 不等于命令已经开始（来宾可能拒绝程序、
//! 派生失败、或干脆没有轮询），把“已派发”当成“已运行”会让界面给出一个假的
//! 开始时间，也让超时从错误的时刻开始计算。
//!
//! 结束相位是互斥的：`Exited`（正常退出，含非零码）、`Failed`（来宾侧错误）、
//! `Cancelled`（调用方取消/关闭）、`TimedOut`、`Truncated`（输出超限）、
//! `TakenOver`（用户接管）、`Superseded`（旧会话被取代）。进入终态后不再接受
//! 输出或输入，只能查询。
//!
//! 输出记账有三个独立维度，缺一不可：
//! - 序号（`seq`）防重复与丢块；
//! - 字节数（stdout/stderr 分开）用于限额与展示；
//! - `truncated` / `encoding_recovered` 标记“这段输出不完整”，让调用方不会把
//!   截断的输出当成完整结果。

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::audit::{redact_args, redact_display};
use crate::error::ExecError;
use crate::policy::ExecPlan;
use crate::request::{ExecFence, ExecMode, OutputChunk, OutputPage, OutputStream, TerminalEvent};

/// 终端相位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalPhase {
    /// 已受理，等待来宾确认开始。
    Queued,
    /// 来宾已确认开始。
    Running,
    /// 正常退出（退出码可能非零）。
    Exited,
    /// 来宾侧失败。
    Failed,
    /// 调用方取消或关闭。
    Cancelled,
    /// 超时。
    TimedOut,
    /// 输出超限被截断。
    Truncated,
    /// 用户接管。
    TakenOver,
    /// 被新会话取代。
    Superseded,
}

impl TerminalPhase {
    /// 是否已经结束（不再接受输出、输入或再次结束）。
    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::Queued | Self::Running)
    }

    /// 线上名称；与 serde 序列化结果一致，便于日志与视图对齐。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Exited => "exited",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::Truncated => "truncated",
            Self::TakenOver => "taken_over",
            Self::Superseded => "superseded",
        }
    }
}

/// 接收输出的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputVerdict {
    /// 已记录。
    Stored,
    /// 重复分块（序号小于期望值），无副作用。
    Duplicate,
    /// 记录后总字节数超过上限。
    Overflow,
}

/// 对外视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct TerminalView {
    /// 终端标识。
    pub terminal: Uuid,
    /// 所属 P12 会话。
    pub session_id: Uuid,
    /// 宿主权威运行代次。
    pub host_generation: u64,
    /// 程序（已脱敏）。
    pub program: String,
    /// 参数（已脱敏）。
    pub args: Vec<String>,
    /// 工作目录（已脱敏）。
    pub cwd: Option<String>,
    /// 调用方标签。
    pub label: Option<String>,
    /// 执行模式。
    pub mode: ExecMode,
    /// 相位。
    pub phase: TerminalPhase,
    /// 稳定结束码。
    pub code: Option<String>,
    /// 退出码。
    pub exit_code: Option<i32>,
    /// 受理时间。
    pub created_at_ms: u64,
    /// 开始时间（来宾确认后）。
    pub started_at_ms: Option<u64>,
    /// 结束时间。
    pub ended_at_ms: Option<u64>,
    /// 超时截止时间（开始后计算）。
    pub deadline_ms: Option<u64>,
    /// 已接受的 stdout 字节数。
    pub stdout_bytes: u64,
    /// 已接受的 stderr 字节数。
    pub stderr_bytes: u64,
    /// 是否输出被截断。
    pub truncated: bool,
    /// 是否发生过编码替换（非法字节）。
    pub encoding_recovered: bool,
    /// 创建这个终端的调用方标识（控制面客户端 id）；只用于归属校验与展示。
    ///
    /// 它不参与任何认证：归属校验只在宿主适配器里用它与请求方比较。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

impl TerminalView {
    /// 只有终态才是“结果”；排队/运行中不能当作成功或失败。
    pub fn finished(&self) -> bool {
        self.phase.is_terminal()
    }

    /// 测试夹具：构造一个已结束的视图，用于审计脱敏断言。
    ///
    /// 只在测试构建出现：产品路径必须由真实状态机产出视图，避免出现一条
    /// 绕过状态与围栏的“手工视图”入口。
    #[cfg(any(test, feature = "test-runner"))]
    pub fn fixture_for_audit(program: &str, args: &[&str], cwd: Option<&str>) -> Self {
        Self {
            terminal: Uuid::from_u128(0x7e57),
            session_id: Uuid::from_u128(0x5e55),
            host_generation: 3,
            program: program.to_owned(),
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            cwd: cwd.map(str::to_owned),
            label: None,
            mode: ExecMode::OneShot,
            phase: TerminalPhase::Running,
            code: None,
            exit_code: None,
            created_at_ms: 1_000,
            started_at_ms: Some(1_001),
            ended_at_ms: None,
            deadline_ms: Some(5_000),
            stdout_bytes: 0,
            stderr_bytes: 0,
            truncated: false,
            encoding_recovered: false,
            owner: None,
        }
    }
}

/// 一个终端。
#[derive(Debug, Clone)]
pub struct Terminal {
    view: TerminalView,
    plan: ExecPlan,
    fence: ExecFence,
    /// 已派发但尚未确认的动作序号。
    pending_action: Option<u64>,
    /// 期望的下一个输出序号（从 1 开始）。
    next_seq: u64,
    /// 已接受的输出分块（受输出上限约束）。
    output: VecDeque<OutputChunk>,
    /// 已累计输出字节（stdout + stderr）。
    output_bytes: u64,
    /// 已累计 stdin 字节。
    stdin_bytes: usize,
    /// 审计条目标识。
    audit_id: Option<u64>,
    /// 创建者标识（控制面客户端 id），由宿主适配器在受理后写入。
    owner: Option<String>,
}

impl Terminal {
    /// 受理一个已归一化的计划；此时还没有派发，也没有开始时间。
    pub fn new(terminal: Uuid, fence: ExecFence, plan: ExecPlan, now_ms: u64) -> Self {
        let view = TerminalView {
            terminal,
            session_id: fence.session_id,
            host_generation: fence.host_generation,
            program: plan.program.clone(),
            args: plan.args.clone(),
            cwd: plan.cwd.clone(),
            label: plan.label.clone(),
            mode: plan.mode,
            phase: TerminalPhase::Queued,
            code: None,
            exit_code: None,
            created_at_ms: now_ms,
            started_at_ms: None,
            ended_at_ms: None,
            deadline_ms: None,
            stdout_bytes: 0,
            stderr_bytes: 0,
            truncated: false,
            encoding_recovered: false,
            owner: None,
        };
        Self {
            view,
            plan,
            fence,
            pending_action: None,
            next_seq: 1,
            output: VecDeque::new(),
            output_bytes: 0,
            stdin_bytes: 0,
            audit_id: None,
            owner: None,
        }
    }

    /// 终端标识。
    pub fn id(&self) -> Uuid {
        self.view.terminal
    }

    /// 归属围栏。
    pub fn fence(&self) -> ExecFence {
        self.fence
    }

    /// 当前相位。
    pub fn phase(&self) -> TerminalPhase {
        self.view.phase
    }

    /// 是否仍可操作（排队或运行中）。
    pub fn live(&self) -> bool {
        !self.view.phase.is_terminal()
    }

    /// 归一化后的计划（派发与执行使用）。
    pub fn plan(&self) -> &ExecPlan {
        &self.plan
    }

    /// 记录派发的动作序号。
    ///
    /// 调用方（`ExecPlane::next_action`）保证同一终端至多只有一个未确认动作；
    /// 这里用 `debug_assert` 把“覆盖待确认序号”这种错在开发/测试构建里变成
    /// 明确失败，而不是静默丢掉一个确认。
    pub fn dispatch(&mut self, action_seq: u64) {
        debug_assert!(
            self.pending_action.is_none(),
            "a terminal may have at most one unacknowledged action"
        );
        self.pending_action = Some(action_seq);
    }

    /// 待确认的动作序号。
    pub fn pending_action(&self) -> Option<u64> {
        self.pending_action
    }

    /// 来宾确认开始：从 `Queued` 进入 `Running`，此时才开始计超时。
    ///
    /// 重复确认（同一个或更旧的动作序号）不改变状态，也不推迟截止时间。
    pub fn confirm_started(&mut self, now_ms: u64) -> Result<(), ExecError> {
        // 先清待确认：取消/接管之后送到的不再需要确认，残留会让下一次确认
        // 与旧序号“配不上”，看起来像丢了动作。
        self.pending_action = None;
        if self.view.phase != TerminalPhase::Queued {
            return Ok(());
        }
        self.view.phase = TerminalPhase::Running;
        self.view.started_at_ms = Some(now_ms);
        self.view.deadline_ms = Some(now_ms.saturating_add(self.plan.timeout_ms));
        Ok(())
    }

    /// 清除待确认动作（动作被拒绝或已处理完）。
    pub fn clear_pending(&mut self) {
        self.pending_action = None;
    }

    /// 累计 stdin 字节并校验上限；一次性命令不接受输入。
    pub fn accept_stdin(
        &mut self,
        bytes: usize,
        limit: usize,
        chunk_limit: usize,
    ) -> Result<(), ExecError> {
        if self.view.mode == ExecMode::OneShot {
            return Err(ExecError::InputNotAccepted);
        }
        if self.view.phase != TerminalPhase::Running {
            return Err(ExecError::InputNotAccepted);
        }
        if bytes > chunk_limit {
            return Err(ExecError::InvalidRequest {
                reason: "stdin chunk exceeds the policy limit",
            });
        }
        if self.stdin_bytes.saturating_add(bytes) > limit {
            return Err(ExecError::StdinLimitExceeded { limit });
        }
        self.stdin_bytes += bytes;
        Ok(())
    }

    /// 接受到达的输出分块。
    ///
    /// - 序号小于期望值：重复（重放/重试），直接忽略，不重复计数。
    /// - 序号大于期望值：中间丢了一块，返回 `SequenceGap`；拼接残缺输出比报错
    ///   更危险，调用方会以为拿到的是一份完整结果。
    /// - 超过上限：仍然记录这一块（让用户看到最后一个片段），但返回 `Overflow`，
    ///   由调用方把终端置为 `Truncated`。
    pub fn accept_output(
        &mut self,
        seq: u64,
        stream: OutputStream,
        data: String,
        cap: u64,
    ) -> Result<OutputVerdict, ExecError> {
        if self.view.phase.is_terminal() {
            return Err(ExecError::TerminalFinished);
        }
        if seq < self.next_seq {
            return Ok(OutputVerdict::Duplicate);
        }
        if seq > self.next_seq {
            return Err(ExecError::SequenceGap);
        }
        let bytes = data.len() as u64;
        self.next_seq = self.next_seq.saturating_add(1);
        match stream {
            OutputStream::Stdout => {
                self.view.stdout_bytes = self.view.stdout_bytes.saturating_add(bytes)
            }
            OutputStream::Stderr => {
                self.view.stderr_bytes = self.view.stderr_bytes.saturating_add(bytes)
            }
        }
        self.output_bytes = self.output_bytes.saturating_add(bytes);
        self.output.push_back(OutputChunk { seq, stream, data });
        Ok(if self.output_bytes > cap {
            OutputVerdict::Overflow
        } else {
            OutputVerdict::Stored
        })
    }

    /// 标记发生过编码替换。
    pub fn mark_encoding_recovered(&mut self) {
        self.view.encoding_recovered = true;
    }

    /// 结束终端；已是终态时保持第一次结果（幂等）。
    ///
    /// 这里刻意**不清除** `pending_action`：启动动作已经发给来宾但确认还没回来时，
    /// 终端可能已经真的在跑（例如排队超时后确认迟到）。保留待确认序号，才能让
    /// 确认到达后按顺序派发已经排队的取消动作；提前清掉会让取消被当成“新动作”
    /// 立即下发，或让迟到的确认被当成无效确认而永远不会停下来宾进程。
    pub fn finish(
        &mut self,
        phase: TerminalPhase,
        code: Option<String>,
        exit_code: Option<i32>,
        now_ms: u64,
    ) {
        if self.view.phase.is_terminal() {
            return;
        }
        self.view.phase = phase;
        self.view.code = code;
        self.view.exit_code = exit_code;
        self.view.ended_at_ms = Some(now_ms);
    }

    /// 标记输出截断。
    pub fn mark_truncated(&mut self) {
        self.view.truncated = true;
    }

    /// 绑定审计条目标识。
    pub fn set_audit_id(&mut self, audit_id: u64) {
        self.audit_id = Some(audit_id);
    }

    /// 写入并返回创建者标识；只允许写一次，避免中途被改成别的客户端。
    ///
    /// 返回 `false` 表示之前已经绑定过不同的值：归属不能被后来者改写。
    pub fn assign_owner(&mut self, owner: &str) -> bool {
        match &self.owner {
            Some(existing) => existing == owner,
            None => {
                self.owner = Some(owner.to_owned());
                true
            }
        }
    }

    /// 创建者标识。
    pub fn owner(&self) -> Option<&str> {
        self.owner.as_deref()
    }

    /// 审计条目标识。
    pub fn audit_id(&self) -> Option<u64> {
        self.audit_id
    }

    /// 对外视图；参数与工作目录在生成视图时脱敏，调用方拿不到原始值。
    pub fn view(&self) -> TerminalView {
        let mut view = self.view.clone();
        view.program = redact_display(&self.plan.program);
        view.args = redact_args(&self.plan.args);
        view.cwd = self
            .plan
            .cwd
            .as_ref()
            .map(|cwd| crate::audit::redact_value(cwd));
        // 标签完全由调用方提供，可能把凭据形状的值写进去（例如 “token=sk-…”）。
        // 视图与审计面向同一批读者（界面/MCP/诊断），必须用同一条脱敏规则。
        view.label = self
            .plan
            .label
            .as_ref()
            .map(|label| crate::audit::redact_value(label));
        view.owner = self.owner.clone();
        view
    }

    /// 已接受的输出字节总数。
    pub fn output_bytes(&self) -> u64 {
        self.output_bytes
    }

    /// 增量读取输出；游标是分块序号（从 1 开始）。
    pub fn output_page(&self, after_seq: u64, max_chunks: usize) -> OutputPage {
        let chunks: Vec<OutputChunk> = self
            .output
            .iter()
            .filter(|chunk| chunk.seq > after_seq)
            .take(max_chunks.max(1))
            .cloned()
            .collect();
        let next_seq = chunks.last().map(|chunk| chunk.seq).unwrap_or(after_seq);
        OutputPage {
            terminal: self.view.terminal,
            chunks,
            next_seq,
            finished: self.view.phase.is_terminal(),
            truncated: self.view.truncated,
        }
    }
}

/// 把一个已结束事件应用到终端。
///
/// 单独成函数是为了让宿主（收到事件）与来宾（本地状态）用同一套映射：
/// `timed_out` 优先于退出码，`truncated` 只有在没有更具体原因时才成为终态。
pub fn apply_exit(
    terminal: &mut Terminal,
    exit_code: Option<i32>,
    truncated: bool,
    timed_out: bool,
    now_ms: u64,
) {
    if truncated || terminal.view.truncated {
        terminal.mark_truncated();
    }
    let (phase, code) = if timed_out {
        (
            TerminalPhase::TimedOut,
            Some(crate::error::codes::TIMEOUT.to_owned()),
        )
    } else if terminal.view.truncated {
        (
            TerminalPhase::Truncated,
            Some(crate::error::codes::TRUNCATED.to_owned()),
        )
    } else {
        (TerminalPhase::Exited, None)
    };
    terminal.finish(phase, code, exit_code, now_ms);
}

/// 从一个事件读取输出分块（宿主侧分发用）。
pub fn event_output(event: &TerminalEvent) -> Option<(u64, OutputStream, String, bool)> {
    match event {
        TerminalEvent::Output {
            seq,
            stream,
            data,
            truncated,
            ..
        } => Some((*seq, *stream, data.clone(), *truncated)),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::policy::ExecPolicy;
    use crate::request::{ExecMode, ExecRequest};

    fn plan(mode: ExecMode) -> ExecPlan {
        ExecPolicy::restricted(&["uname"])
            .validate_request(&ExecRequest {
                request_id: None,
                program: "uname".to_owned(),
                args: vec!["-a".to_owned()],
                cwd: None,
                env: Vec::new(),
                timeout_ms: Some(1_000),
                max_output_bytes: Some(16),
                label: None,
                mode,
            })
            .unwrap()
    }

    fn fence() -> ExecFence {
        ExecFence::new(Uuid::from_u128(1), 2).unwrap()
    }

    /// 开始时先排队，确认后才进入运行并开始计超时。
    #[test]
    fn start_requires_guest_confirmation() {
        let mut terminal = Terminal::new(Uuid::from_u128(9), fence(), plan(ExecMode::OneShot), 100);
        assert_eq!(terminal.phase(), TerminalPhase::Queued);
        assert!(terminal.view().started_at_ms.is_none());
        terminal.dispatch(1);
        assert_eq!(terminal.pending_action(), Some(1));
        terminal.confirm_started(150).unwrap();
        let view = terminal.view();
        assert_eq!(view.phase, TerminalPhase::Running);
        assert_eq!(view.started_at_ms, Some(150));
        assert_eq!(view.deadline_ms, Some(1_150));
        assert!(terminal.pending_action().is_none());
    }

    /// 重复输出被忽略，序号跳跃被拒绝：宁可报错也不拼接残缺输出。
    #[test]
    fn output_sequence_is_monotonic() {
        let mut terminal = Terminal::new(Uuid::from_u128(9), fence(), plan(ExecMode::OneShot), 0);
        terminal.confirm_started(1).unwrap();
        assert_eq!(
            terminal
                .accept_output(1, OutputStream::Stdout, "ab".to_owned(), 16)
                .unwrap(),
            OutputVerdict::Stored
        );
        assert_eq!(
            terminal
                .accept_output(1, OutputStream::Stdout, "ab".to_owned(), 16)
                .unwrap(),
            OutputVerdict::Duplicate
        );
        assert_eq!(terminal.view().stdout_bytes, 2);
        assert_eq!(
            terminal
                .accept_output(3, OutputStream::Stderr, "x".to_owned(), 16)
                .unwrap_err(),
            ExecError::SequenceGap
        );
    }

    /// 输出上限按 stdout+stderr 合计计算，超限返回 Overflow 供调用方截断。
    #[test]
    fn output_cap_counts_both_streams() {
        let mut terminal = Terminal::new(Uuid::from_u128(9), fence(), plan(ExecMode::OneShot), 0);
        terminal.confirm_started(1).unwrap();
        assert_eq!(
            terminal
                .accept_output(1, OutputStream::Stdout, "0123456789".to_owned(), 16)
                .unwrap(),
            OutputVerdict::Stored
        );
        assert_eq!(
            terminal
                .accept_output(2, OutputStream::Stderr, "0123456789".to_owned(), 16)
                .unwrap(),
            OutputVerdict::Overflow
        );
        assert_eq!(
            terminal.view().stdout_bytes + terminal.view().stderr_bytes,
            20
        );
    }

    /// 一次性命令不接受 stdin；终端模式受累计与单块上限约束。
    #[test]
    fn stdin_limits_are_enforced_per_mode() {
        let mut one_shot = Terminal::new(Uuid::from_u128(9), fence(), plan(ExecMode::OneShot), 0);
        one_shot.confirm_started(1).unwrap();
        assert_eq!(
            one_shot.accept_stdin(1, 16, 8).unwrap_err(),
            ExecError::InputNotAccepted
        );

        let mut terminal = Terminal::new(Uuid::from_u128(10), fence(), plan(ExecMode::Terminal), 0);
        terminal.confirm_started(1).unwrap();
        assert!(terminal.accept_stdin(8, 16, 8).is_ok());
        assert_eq!(
            terminal.accept_stdin(9, 16, 16).unwrap_err(),
            ExecError::StdinLimitExceeded { limit: 16 }
        );
        assert_eq!(
            terminal.accept_stdin(17, 16, 8).unwrap_err(),
            ExecError::InvalidRequest {
                reason: "stdin chunk exceeds the policy limit"
            }
        );
    }

    /// 结束是幂等的：第一次结果不会被后来的事件覆盖。
    #[test]
    fn finishing_is_idempotent() {
        let mut terminal = Terminal::new(Uuid::from_u128(9), fence(), plan(ExecMode::OneShot), 0);
        terminal.confirm_started(1).unwrap();
        terminal.finish(
            TerminalPhase::Failed,
            Some("exec_runner_failed".to_owned()),
            None,
            5,
        );
        terminal.finish(TerminalPhase::Exited, None, Some(0), 6);
        let view = terminal.view();
        assert_eq!(view.phase, TerminalPhase::Failed);
        assert_eq!(view.ended_at_ms, Some(5));
        assert_eq!(
            terminal
                .accept_output(1, OutputStream::Stdout, "x".to_owned(), 16)
                .unwrap_err(),
            ExecError::TerminalFinished
        );
    }

    /// 超时优先于退出码，截断作为次一级原因；两者都要留下稳定码。
    #[test]
    fn exit_mapping_prefers_timeout_then_truncation() {
        let mut terminal = Terminal::new(Uuid::from_u128(9), fence(), plan(ExecMode::OneShot), 0);
        terminal.confirm_started(1).unwrap();
        apply_exit(&mut terminal, Some(137), false, true, 9);
        assert_eq!(terminal.phase(), TerminalPhase::TimedOut);

        let mut truncated = Terminal::new(Uuid::from_u128(11), fence(), plan(ExecMode::OneShot), 0);
        truncated.confirm_started(1).unwrap();
        apply_exit(&mut truncated, Some(0), true, false, 9);
        let view = truncated.view();
        assert_eq!(view.phase, TerminalPhase::Truncated);
        assert!(view.truncated);
        assert_eq!(view.code.as_deref(), Some(crate::error::codes::TRUNCATED));
    }

    /// 视图中的参数已脱敏；增量读取按游标返回并给出是否有后续。
    #[test]
    fn views_redact_and_pages_advance() {
        let mut terminal = Terminal::new(Uuid::from_u128(9), fence(), plan(ExecMode::OneShot), 0);
        terminal.confirm_started(1).unwrap();
        terminal
            .accept_output(1, OutputStream::Stdout, "one".to_owned(), 32)
            .unwrap();
        terminal
            .accept_output(2, OutputStream::Stdout, "two".to_owned(), 32)
            .unwrap();
        let page = terminal.output_page(0, 1);
        assert_eq!(page.chunks.len(), 1);
        assert_eq!(page.next_seq, 1);
        assert!(!page.finished);
        let next = terminal.output_page(page.next_seq, 8);
        assert_eq!(next.chunks.len(), 1);
        assert_eq!(next.chunks[0].data, "two");
        assert_eq!(next.next_seq, 2);

        let view = terminal.view();
        assert_eq!(view.program, "uname");
        assert_eq!(view.args, vec!["-a".to_owned()]);
    }

    /// 终端视图与审计共用脱敏：Windows `/p` 及其分隔符/空白形式不泄露合成密码。
    #[test]
    fn terminal_views_mask_windows_password_flags_and_delimiters() {
        let mut windows_plan = plan(ExecMode::OneShot);
        windows_plan.args = vec![
            "/p".to_owned(),
            "synthetic-view-password".to_owned(),
            "/p:synthetic-view-two".to_owned(),
            "/password=synthetic-view-three".to_owned(),
            "/rp".to_owned(),
            "synthetic-view-four".to_owned(),
            "/p synthetic-view-five".to_owned(),
        ];
        windows_plan.label = Some("runas /p synthetic-view-label".to_owned());
        windows_plan.cwd = Some("/tmp/runas /p synthetic-view-cwd".to_owned());
        let mut terminal = Terminal::new(Uuid::from_u128(10), fence(), windows_plan, 0);
        terminal.confirm_started(1).unwrap();

        let view = terminal.view();
        assert_eq!(
            view.args,
            vec![
                "/p",
                "***",
                "/p:***",
                "/password=***",
                "/rp",
                "***",
                "/p ***",
            ]
        );
        assert_eq!(view.label.as_deref(), Some("***"));
        assert_eq!(view.cwd.as_deref(), Some("***"));
        let json = serde_json::to_string(&view).unwrap();
        assert!(!json.contains("synthetic-view"), "{json}");
    }
}
