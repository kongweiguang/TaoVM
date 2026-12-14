// @author kongweiguang
//! 来宾侧执行宿主：把宿主动作变成运行中的进程，把输出变成事件。
//!
//! 这里是整条链路上唯一“能真的派生进程”的位置，因此它只认一个可注入端口
//! [`ProcessRunner`]：产品里的实现位于来宾工具 `taovm-tools`（结构化 argv、
//! 不经过 shell、不继承调用方的完整环境），验收里的实现是脚本化夹具，返回
//! 固定输出而**从不派生任何进程**。宿主进程里没有任何 `ProcessRunner` 实现。
//!
//! 三条与宿主侧对称的规则：
//! 1. 收到动作后用同一份 [`crate::policy::ExecPolicy`] 再校验一次；
//! 2. 每个终端有独立截止时间，到点自己杀进程并上报 `timed_out`，不等宿主；
//! 3. 会话被取代（`rebind`）或关闭（`shutdown`）时立刻杀掉所有本地进程——
//!    断开后没人能再观察或取消它们，放着不管就是泄漏。

use std::collections::{BTreeMap, VecDeque};

use uuid::Uuid;

use crate::encoding::Utf8Carry;
use crate::error::{ExecError, codes};
use crate::policy::ExecPlan;
use crate::policy::ExecPolicy;
use crate::request::{
    ExecAck, ExecAction, ExecActionKind, ExecFence, ExecMode, ExecPoll, OutputStream, TerminalEvent,
};

/// 一次 `pump` 里每个终端最多读取的分块数。
///
/// 有界是为了让轮询循环保持公平：一个疯狂输出的进程不能占满整轮，把其他
/// 终端的取消/超时处理饿死。
const MAX_READS_PER_PUMP: usize = 8;

/// 来宾执行器错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunnerError {
    /// 执行器拒绝该程序（允许列表不一致、策略拒绝）。
    NotAllowed {
        /// 静态原因。
        reason: &'static str,
    },
    /// 执行器失败（派生失败、管道错误、进程不存在）。
    Failed {
        /// 静态原因。
        reason: &'static str,
    },
}

impl RunnerError {
    /// 稳定原因码。
    pub fn code(self) -> &'static str {
        match self {
            Self::NotAllowed { .. } => codes::RUNNER_NOT_ALLOWED,
            Self::Failed { .. } => codes::RUNNER_FAILED,
        }
    }
}

/// 一个已派生的来宾进程。
///
/// 所有方法都必须**非阻塞**：轮询驱动的循环没有额外线程去等待子进程，任何
/// 阻塞读都会让整条通道停在一条命令上。
pub trait GuestProcess {
    /// 读取当前可读的一块输出；`Ok(None)` 表示暂时没有数据。
    fn read(&mut self, max: usize) -> Result<Option<(OutputStream, Vec<u8>)>, RunnerError>;

    /// 写入 stdin，返回写入字节数。
    fn write_stdin(&mut self, data: &str) -> Result<usize, RunnerError>;

    /// 关闭 stdin（发送 EOF）。
    fn close_stdin(&mut self) -> Result<(), RunnerError>;

    /// 终止进程；重复调用必须幂等。
    fn kill(&mut self) -> Result<(), RunnerError>;

    /// 非阻塞取退出码；仍在运行返回 `None`。
    fn try_wait(&mut self) -> Result<Option<i32>, RunnerError>;
}

/// 来宾执行器端口。
pub trait ProcessRunner {
    /// 派生一个进程。只有通过策略校验的计划才会被送进来。
    fn start(&mut self, plan: &ExecPlan) -> Result<Box<dyn GuestProcess>, RunnerError>;
}

/// 来宾本地终端。
struct LocalTerminal {
    process: Box<dyn GuestProcess>,
    mode: ExecMode,
    deadline_ms: u64,
    seq: u64,
    /// stdout/stderr 各一份解码器：两个流的分块边界互不相干，共用一个缓冲
    /// 会把 stdout 的半个字符与 stderr 的字节拼成错字。
    carries: [Utf8Carry; 2],
    output_bytes: u64,
    cap: u64,
    stdin_bytes: usize,
    truncated: bool,
    encoding_recovered: bool,
}

impl LocalTerminal {
    /// 事件序号递增。
    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    /// 取某个流的解码器。
    fn carry(&mut self, stream: OutputStream) -> &mut Utf8Carry {
        match stream {
            OutputStream::Stdout => &mut self.carries[0],
            OutputStream::Stderr => &mut self.carries[1],
        }
    }
}

/// 把文本切成不超过 `limit` 字节、且 JSON 转义后不超过 `escaped_budget` 的片段。
///
/// 存在的理由有两个：解码结果可能比读到的字节更长（非法字节 → 3 字节 U+FFFD），
/// 而 JSON 转义会把控制字符膨胀到 6 倍。只按原始字节切分，一个全是控制字符的
/// 分块仍能把帧撑过协议上限，让整条会话被关闭。单个字符本身超过任一上限时
/// 仍然单独成一个片段（否则永远无法前进）。
fn split_text(text: &str, limit: usize, escaped_budget: usize) -> Vec<String> {
    let limit = limit.max(1);
    if text.len() <= limit && crate::request::escaped_len(text) <= escaped_budget {
        return vec![text.to_owned()];
    }
    let mut pieces = Vec::new();
    let mut current = String::new();
    let mut escaped = 0usize;
    for ch in text.chars() {
        let char_bytes = ch.len_utf8();
        let char_escaped = crate::request::escaped_char_len(ch);
        if !current.is_empty()
            && (current.len() + char_bytes > limit || escaped + char_escaped > escaped_budget)
        {
            pieces.push(std::mem::take(&mut current));
            escaped = 0;
        }
        current.push(ch);
        escaped += char_escaped;
    }
    if !current.is_empty() {
        pieces.push(current);
    }
    pieces
}

/// 来宾侧执行宿主。
pub struct GuestExecHost {
    fence: ExecFence,
    policy: ExecPolicy,
    runner: Box<dyn ProcessRunner>,
    terminals: BTreeMap<Uuid, LocalTerminal>,
    events: VecDeque<TerminalEvent>,
    ack: Option<ExecAck>,
}

impl GuestExecHost {
    /// 以已认证围栏与策略创建；策略先自检。
    pub fn new(
        fence: ExecFence,
        policy: ExecPolicy,
        runner: Box<dyn ProcessRunner>,
    ) -> Result<Self, ExecError> {
        policy.validate()?;
        Ok(Self {
            fence,
            policy,
            runner,
            terminals: BTreeMap::new(),
            events: VecDeque::new(),
            ack: None,
        })
    }

    /// 当前围栏。
    pub fn fence(&self) -> ExecFence {
        self.fence
    }

    /// 本地仍在跟踪的终端数。
    pub fn local_terminals(&self) -> usize {
        self.terminals.len()
    }

    /// 是否还有待上报的确认或事件（决定是否值得再轮询一次）。
    pub fn has_pending(&self) -> bool {
        self.ack.is_some() || !self.events.is_empty()
    }

    /// 换一条新会话的围栏：旧终端全部杀掉。
    ///
    /// 重连后旧终端不可能再被观察或取消，保留它们只会让“还在跑”的进程失去
    /// 任何控制入口。
    pub fn rebind(&mut self, fence: ExecFence) {
        if fence == self.fence {
            return;
        }
        self.shutdown();
        self.fence = fence;
    }

    /// 杀掉所有本地进程并清空待上报内容。
    pub fn shutdown(&mut self) {
        for (_, mut local) in std::mem::take(&mut self.terminals) {
            let _ = local.process.kill();
        }
        self.events.clear();
        self.ack = None;
    }

    /// 应用一个宿主动作。
    ///
    /// 无论成功与否都会产生一个确认：宿主把确认当成“动作已了结”，不确认会让
    /// 它一直等在“已派发”状态。错误以稳定码回传给宿主，由宿主决定呈现方式。
    pub fn apply(&mut self, action: &ExecAction, now_ms: u64) {
        let terminal = action.terminal;
        match &action.kind {
            ExecActionKind::Start { spec } => {
                if spec.terminal != terminal {
                    self.reject(action, codes::INVALID_REQUEST);
                    return;
                }
                if let Err(error) = self.policy.validate_plan(&spec.plan) {
                    self.reject(action, error.code());
                    return;
                }
                match self.runner.start(&spec.plan) {
                    Ok(mut process) => {
                        if spec.plan.mode == ExecMode::OneShot
                            && let Err(error) = process.close_stdin()
                        {
                            // 一次性命令必须立刻得到 EOF；关不掉就说明管道已经
                            // 坏了，继续跑只会得到一个永远不结束的进程。
                            let _ = process.kill();
                            self.reject(action, error.code());
                            return;
                        }
                        let deadline = now_ms.saturating_add(spec.plan.timeout_ms);
                        let cap = spec.plan.max_output_bytes;
                        self.terminals.insert(
                            terminal,
                            LocalTerminal {
                                process,
                                mode: spec.plan.mode,
                                deadline_ms: deadline,
                                seq: 0,
                                carries: [Utf8Carry::new(), Utf8Carry::new()],
                                output_bytes: 0,
                                cap,
                                stdin_bytes: 0,
                                truncated: false,
                                encoding_recovered: false,
                            },
                        );
                        self.acknowledge(action);
                    }
                    Err(error) => self.reject(action, error.code()),
                }
            }
            ExecActionKind::Write { data } => {
                let bytes = data.len();
                let limit = self.policy.max_stdin_bytes;
                let chunk = self.policy.max_stdin_chunk;
                let Some(local) = self.terminals.get_mut(&terminal) else {
                    self.reject(action, codes::UNKNOWN_TERMINAL);
                    return;
                };
                if local.mode != ExecMode::Terminal {
                    self.reject(action, codes::INPUT_NOT_ACCEPTED);
                    return;
                }
                if bytes > chunk || local.stdin_bytes.saturating_add(bytes) > limit {
                    self.reject(action, codes::STDIN_LIMIT_EXCEEDED);
                    return;
                }
                match local.process.write_stdin(data) {
                    Ok(written) => {
                        local.stdin_bytes = local.stdin_bytes.saturating_add(written);
                        self.acknowledge(action);
                    }
                    Err(error) => {
                        // 写失败后这个终端已经无法交互；宿主会把它判为失败，
                        // 来宾不能留下一个没人控制的本地进程。
                        let _ = local.process.kill();
                        self.terminals.remove(&terminal);
                        self.reject(action, error.code());
                    }
                }
            }
            ExecActionKind::CloseInput => {
                let outcome = match self.terminals.get_mut(&terminal) {
                    None => Err(codes::UNKNOWN_TERMINAL),
                    Some(local) => local
                        .process
                        .close_stdin()
                        .map_err(|_| codes::RUNNER_FAILED),
                };
                match outcome {
                    Ok(()) => self.acknowledge(action),
                    Err(code) => {
                        // 关不掉 stdin 同样不能留下进程：杀掉并让宿主 Fail。
                        if let Some(mut local) = self.terminals.remove(&terminal) {
                            let _ = local.process.kill();
                        }
                        self.reject(action, code);
                    }
                }
            }
            ExecActionKind::Cancel { .. } => {
                if let Some(mut local) = self.terminals.remove(&terminal) {
                    let _ = local.process.kill();
                }
                self.acknowledge(action);
            }
        }
    }

    /// 读取输出、检查超时与退出；把所有可上报的事实放进事件队列。
    pub fn pump(&mut self, now_ms: u64) {
        let ids: Vec<Uuid> = self.terminals.keys().copied().collect();
        for id in ids {
            let Some(mut local) = self.terminals.remove(&id) else {
                continue;
            };
            let mut keep = true;
            let mut failure: Option<&'static str> = None;
            let limit = self.policy.max_output_chunk_bytes;
            let budget = self
                .policy
                .max_payload_bytes
                .saturating_sub(crate::request::FRAME_ENVELOPE_BYTES);
            for _ in 0..MAX_READS_PER_PUMP {
                match local.process.read(limit) {
                    Ok(Some((stream, bytes))) => {
                        let decoded = local.carry(stream).push(&bytes);
                        if decoded.replaced_bytes > 0 {
                            local.encoding_recovered = true;
                        }
                        if decoded.text.is_empty() {
                            // 整个分块都只是半个字符，等下一块补齐。
                            continue;
                        }
                        // 非法字节会被替换成 3 字节的 U+FFFD，解码后可能比读到的
                        // 原始字节更长；必须按线上单块上限重新切分，不能把一块
                        // 解码结果直接当作一个事件。
                        for piece in split_text(&decoded.text, limit, budget) {
                            local.output_bytes =
                                local.output_bytes.saturating_add(piece.len() as u64);
                            let seq = local.next_seq();
                            let truncated = local.output_bytes > local.cap;
                            self.events.push_back(TerminalEvent::Output {
                                terminal: id,
                                seq,
                                stream,
                                data: piece,
                                truncated,
                            });
                            if truncated {
                                local.truncated = true;
                                let _ = local.process.kill();
                                keep = false;
                                break;
                            }
                        }
                        if !keep {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(error) => {
                        failure = Some(error.code());
                        keep = false;
                        break;
                    }
                }
            }

            if keep && now_ms >= local.deadline_ms {
                let _ = local.process.kill();
                // 截止时间之后仍然可读的字节已经被丢弃：标成截断而不是假装完整。
                let seq = local.next_seq();
                self.events.push_back(TerminalEvent::Exited {
                    terminal: id,
                    seq,
                    exit_code: None,
                    truncated: true,
                    timed_out: true,
                });
                keep = false;
            }

            if keep {
                match local.process.try_wait() {
                    Ok(None) => {}
                    Ok(Some(code)) => {
                        // 两个流的残留半个字符各自收尾，流归属不能混。
                        for (index, stream) in [OutputStream::Stdout, OutputStream::Stderr]
                            .into_iter()
                            .enumerate()
                        {
                            let tail = local.carries[index].finish();
                            if tail.text.is_empty() {
                                continue;
                            }
                            let seq = local.next_seq();
                            let truncated = local.output_bytes > local.cap;
                            self.events.push_back(TerminalEvent::Output {
                                terminal: id,
                                seq,
                                stream,
                                data: tail.text,
                                truncated,
                            });
                        }
                        let seq = local.next_seq();
                        self.events.push_back(TerminalEvent::Exited {
                            terminal: id,
                            seq,
                            exit_code: Some(code),
                            truncated: local.truncated,
                            timed_out: false,
                        });
                        keep = false;
                    }
                    Err(error) => {
                        failure = Some(error.code());
                        keep = false;
                    }
                }
            }

            if let Some(code) = failure {
                let seq = local.next_seq();
                self.events.push_back(TerminalEvent::Failed {
                    terminal: id,
                    seq,
                    code: code.to_owned(),
                });
                let _ = local.process.kill();
                keep = false;
            }

            if keep {
                self.terminals.insert(id, local);
            }
        }
    }

    /// 取一次轮询帧：一个确认 + 至多一个事件。
    ///
    /// 一次只发一个事件，是因为宿主的应答本身就是“下一个动作”；把一批事件
    /// 塞进一帧会让帧大小与处理时间随输出速度失控，而输出上限是按终端累计的。
    pub fn poll(&mut self) -> ExecPoll {
        ExecPoll {
            fence: self.fence,
            ack: self.ack.take(),
            event: self.events.pop_front(),
        }
    }

    /// 记录确认。
    fn acknowledge(&mut self, action: &ExecAction) {
        self.ack = Some(ExecAck::Applied {
            terminal: action.terminal,
            action_seq: action.seq,
        });
    }

    /// 记录拒绝。
    fn reject(&mut self, action: &ExecAction, code: &str) {
        self.ack = Some(ExecAck::Rejected {
            terminal: action.terminal,
            action_seq: action.seq,
            code: code.to_owned(),
        });
    }
}

impl Drop for GuestExecHost {
    /// 宿主对象离开作用域时杀掉所有本地进程。
    ///
    /// 轮询循环里有太多提前 `?` 返回的路径（帧解码失败、会话被取代、宿主重启）；
    /// 依赖调用方在每条路径上都记得调 `shutdown()` 是不现实的。析构时再收一次
    /// 尾（`shutdown` 幂等），保证“工具进程退出”与“子进程退出”不会脱节。
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    use crate::request::{ExecRequest, StartSpec};
    use crate::scripted::{ScriptedRunner, ScriptedScript};

    fn fence() -> ExecFence {
        ExecFence::new(Uuid::from_u128(0xA11), 4).unwrap()
    }

    fn policy() -> ExecPolicy {
        ExecPolicy::restricted(&["uname", "cat", "yes"]).with_max_output_bytes(48)
    }

    fn host(script: ScriptedScript) -> GuestExecHost {
        GuestExecHost::new(
            fence(),
            policy(),
            Box::new(ScriptedRunner::new().on("uname", &["-a"], script)),
        )
        .unwrap()
    }

    fn start_action(seq: u64, terminal: Uuid, mode: ExecMode) -> ExecAction {
        let request = ExecRequest {
            request_id: None,
            program: "uname".to_owned(),
            args: vec!["-a".to_owned()],
            cwd: None,
            env: Vec::new(),
            timeout_ms: Some(1_000),
            max_output_bytes: Some(48),
            label: None,
            mode,
        };
        let plan = policy().validate_request(&request).unwrap();
        ExecAction {
            seq,
            terminal,
            kind: ExecActionKind::Start {
                spec: StartSpec { terminal, plan },
            },
        }
    }

    /// 脚本化执行器：固定输出、固定退出码，绝不派生真实进程。
    fn script_ok() -> ScriptedScript {
        ScriptedScript::new().stdout(b"Darwin guest 24\n").exit(0)
    }

    /// 开始 → 输出 → 退出：确认与事件都能按序取出。
    #[test]
    fn start_output_and_exit_are_reported() {
        let terminal = Uuid::from_u128(0x7e01);
        let mut host = host(script_ok());
        host.apply(&start_action(1, terminal, ExecMode::OneShot), 1_000);
        let poll = host.poll();
        assert!(matches!(
            poll.ack,
            Some(ExecAck::Applied { action_seq: 1, .. })
        ));
        assert!(poll.event.is_none());
        host.pump(1_001);
        let output = host.poll();
        match output.event.unwrap() {
            TerminalEvent::Output { seq, data, .. } => {
                assert_eq!(seq, 1);
                assert_eq!(data, "Darwin guest 24\n");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        host.pump(1_002);
        match host.poll().event.unwrap() {
            TerminalEvent::Exited { exit_code, .. } => assert_eq!(exit_code, Some(0)),
            other => panic!("unexpected event: {other:?}"),
        }
        assert_eq!(host.local_terminals(), 0);
        assert!(!host.has_pending());
    }

    /// 拒绝执行：非法程序由本地策略再拦一次，宿主得到专门的原因码。
    #[test]
    fn local_policy_rejects_programs_the_host_should_not_have_sent() {
        let terminal = Uuid::from_u128(0x7e02);
        let mut host = host(script_ok());
        let mut action = start_action(1, terminal, ExecMode::OneShot);
        if let ExecActionKind::Start { spec } = &mut action.kind {
            spec.plan.program = "sudo".to_owned();
        }
        host.apply(&action, 1_000);
        match host.poll().ack.unwrap() {
            ExecAck::Rejected { code, .. } => assert_eq!(code, codes::ELEVATION_DENIED),
            other => panic!("unexpected ack: {other:?}"),
        }
        assert_eq!(host.local_terminals(), 0);
    }

    /// 超时在来宾侧自己收敛：杀进程并上报 `timed_out`，不等宿主提醒。
    #[test]
    fn guest_side_timeout_kills_the_process() {
        let terminal = Uuid::from_u128(0x7e03);
        let mut host = host(ScriptedScript::new().stdout(b"partial").never_exits());
        host.apply(&start_action(1, terminal, ExecMode::OneShot), 1_000);
        let _ = host.poll();
        host.pump(1_500);
        let _ = host.poll();
        host.pump(2_001);
        let mut timed_out = false;
        while let Some(event) = host.poll().event {
            if let TerminalEvent::Exited {
                timed_out: flag, ..
            } = event
            {
                timed_out = flag;
            }
        }
        assert!(timed_out, "deadline must produce a timed_out exit");
        assert_eq!(host.local_terminals(), 0);
    }

    /// 输出上限：截断并杀掉进程，事件的 `truncated` 让宿主不会当成完整结果。
    #[test]
    fn output_cap_truncates_and_kills() {
        let terminal = Uuid::from_u128(0x7e04);
        let mut host = host(ScriptedScript::new().stdout(&[b'x'; 200]).never_exits());
        host.apply(&start_action(1, terminal, ExecMode::OneShot), 1_000);
        let _ = host.poll();
        host.pump(1_001);
        let mut truncated = false;
        while let Some(event) = host.poll().event {
            match event {
                TerminalEvent::Output {
                    truncated: flag, ..
                } => truncated |= flag,
                TerminalEvent::Exited {
                    truncated: flag, ..
                } => {
                    truncated |= flag;
                    break;
                }
                TerminalEvent::Failed { code, .. } => panic!("unexpected failure: {code}"),
            }
        }
        assert!(truncated);
        assert_eq!(host.local_terminals(), 0);
    }

    /// 非法 UTF-8 被替换并计数，后面的有效文本继续输出。
    #[test]
    fn invalid_utf8_is_replaced_without_losing_text() {
        let terminal = Uuid::from_u128(0x7e05);
        let mut host = host(
            ScriptedScript::new()
                .stdout(&[0xff, 0xfe])
                .stdout(b"ok\n")
                .exit(0),
        );
        host.apply(&start_action(1, terminal, ExecMode::OneShot), 1_000);
        let _ = host.poll();
        host.pump(1_001);
        let mut text = String::new();
        while let Some(event) = host.poll().event {
            match event {
                TerminalEvent::Output { data, .. } => text.push_str(&data),
                TerminalEvent::Exited { .. } => break,
                TerminalEvent::Failed { code, .. } => panic!("unexpected failure: {code}"),
            }
        }
        assert_eq!(text, "\u{FFFD}\u{FFFD}ok\n");
    }

    /// 终端模式可以写 stdin 与关闭输入；一次性命令直接拒绝写。
    #[test]
    fn terminal_mode_accepts_stdin() {
        let terminal = Uuid::from_u128(0x7e06);
        let mut host = GuestExecHost::new(
            fence(),
            policy(),
            Box::new(ScriptedRunner::new().on(
                "cat",
                &["-a"],
                ScriptedScript::new().echo_stdin().exit(0),
            )),
        )
        .unwrap();
        let request = ExecRequest {
            request_id: None,
            program: "cat".to_owned(),
            args: vec!["-a".to_owned()],
            cwd: None,
            env: Vec::new(),
            timeout_ms: Some(5_000),
            max_output_bytes: Some(48),
            label: None,
            mode: ExecMode::Terminal,
        };
        let plan = policy().validate_request(&request).unwrap();
        let start = ExecAction {
            seq: 1,
            terminal,
            kind: ExecActionKind::Start {
                spec: StartSpec { terminal, plan },
            },
        };
        host.apply(&start, 1_000);
        assert!(matches!(
            host.poll().ack,
            Some(ExecAck::Applied { action_seq: 1, .. })
        ));
        host.apply(
            &ExecAction {
                seq: 2,
                terminal,
                kind: ExecActionKind::Write {
                    data: "hi\n".to_owned(),
                },
            },
            1_001,
        );
        assert!(matches!(
            host.poll().ack,
            Some(ExecAck::Applied { action_seq: 2, .. })
        ));
        host.apply(
            &ExecAction {
                seq: 3,
                terminal,
                kind: ExecActionKind::CloseInput,
            },
            1_002,
        );
        assert!(matches!(
            host.poll().ack,
            Some(ExecAck::Applied { action_seq: 3, .. })
        ));
        host.pump(1_003);
        let mut text = String::new();
        while let Some(event) = host.poll().event {
            match event {
                TerminalEvent::Output { data, .. } => text.push_str(&data),
                TerminalEvent::Exited { .. } => break,
                other => panic!("unexpected event: {other:?}"),
            }
        }
        assert_eq!(text, "hi\n");
    }

    /// 换围栏（重连）会杀掉旧进程：断线后没人能再观察它，留着就是泄漏。
    #[test]
    fn rebind_kills_processes_of_the_previous_session() {
        let terminal = Uuid::from_u128(0x7e07);
        let mut host = host(ScriptedScript::new().never_exits());
        host.apply(&start_action(1, terminal, ExecMode::OneShot), 1_000);
        let _ = host.poll();
        assert_eq!(host.local_terminals(), 1);
        let next = ExecFence::new(Uuid::from_u128(0xA12), 4).unwrap();
        host.rebind(next);
        assert_eq!(host.local_terminals(), 0);
        assert_eq!(host.fence(), next);
        assert!(!host.has_pending());
    }

    /// 未知终端的动作被明确拒绝，不会悄悄丢失。
    #[test]
    fn unknown_terminal_actions_are_rejected() {
        let mut host = host(script_ok());
        host.apply(
            &ExecAction {
                seq: 9,
                terminal: Uuid::from_u128(0xdead),
                kind: ExecActionKind::CloseInput,
            },
            1_000,
        );
        match host.poll().ack.unwrap() {
            ExecAck::Rejected { code, .. } => assert_eq!(code, codes::UNKNOWN_TERMINAL),
            other => panic!("unexpected ack: {other:?}"),
        }
    }

    /// 一次性命令开始即关闭 stdin：不会出现“命令在等输入”的死锁。
    #[test]
    fn one_shot_commands_get_eof_immediately() {
        let terminal = Uuid::from_u128(0x7e08);
        let script = ScriptedScript::new().needs_eof().stdout(b"done\n").exit(0);
        let mut host = GuestExecHost::new(
            fence(),
            policy(),
            Box::new(ScriptedRunner::new().on("uname", &["-a"], script)),
        )
        .unwrap();
        host.apply(&start_action(1, terminal, ExecMode::OneShot), 1_000);
        let _ = host.poll();
        host.pump(1_001);
        let mut exited = false;
        while let Some(event) = host.poll().event {
            if let TerminalEvent::Exited { exit_code, .. } = event {
                exited = true;
                assert_eq!(exit_code, Some(0));
            }
        }
        assert!(exited, "one-shot command must observe EOF and exit");
    }

    /// 解码结果可能比读到的字节更长（非法字节 → 3 字节 U+FFFD），事件必须按
    /// 线上单块上限重新切分，否则宿主会以 `exec_invalid_request` 拒绝。
    #[test]
    fn decoded_text_is_split_to_the_wire_chunk_limit() {
        let terminal = Uuid::from_u128(0x7e09);
        let mut policy = ExecPolicy::restricted(&["uname"]).with_max_output_bytes(4096);
        policy.max_output_chunk_bytes = 7;
        let mut host = GuestExecHost::new(
            fence(),
            policy.clone(),
            Box::new(ScriptedRunner::new().on(
                "uname",
                &["-a"],
                ScriptedScript::new().stdout(&[0xff; 100]).exit(0),
            )),
        )
        .unwrap();
        let plan = policy
            .validate_request(&ExecRequest {
                request_id: None,
                program: "uname".to_owned(),
                args: vec!["-a".to_owned()],
                cwd: None,
                env: Vec::new(),
                timeout_ms: Some(5_000),
                max_output_bytes: Some(4096),
                label: None,
                mode: ExecMode::OneShot,
            })
            .unwrap();
        host.apply(
            &ExecAction {
                seq: 1,
                terminal,
                kind: ExecActionKind::Start {
                    spec: StartSpec { terminal, plan },
                },
            },
            1_000,
        );
        let _ = host.poll();
        let mut pieces = 0;
        let mut bytes = 0;
        for _ in 0..4 {
            host.pump(1_001);
            while let Some(event) = host.poll().event {
                match event {
                    TerminalEvent::Output { data, .. } => {
                        assert!(
                            data.len() <= 7,
                            "an event exceeded the wire chunk limit: {} bytes",
                            data.len()
                        );
                        pieces += 1;
                        bytes += data.len();
                    }
                    TerminalEvent::Exited { .. } => {}
                    TerminalEvent::Failed { code, .. } => panic!("unexpected failure: {code}"),
                }
            }
        }
        assert!(
            pieces > 1,
            "100 replacement characters must be split into several events"
        );
        assert_eq!(bytes, 300, "each invalid byte becomes one 3-byte U+FFFD");
        assert_eq!(host.local_terminals(), 0);
    }

    /// 写入 stdin 失败后，来宾必须杀掉并忘掉这个进程：宿主已经把它判为失败，
    /// 留着一个没人控制的子进程就是泄漏。
    #[test]
    fn a_rejected_stdin_write_removes_the_local_process() {
        let terminal = Uuid::from_u128(0x7e0a);
        let mut host = GuestExecHost::new(
            fence(),
            policy(),
            Box::new(ScriptedRunner::new().on(
                "cat",
                &["-a"],
                ScriptedScript::new().echo_stdin().fail_writes(),
            )),
        )
        .unwrap();
        let plan = policy()
            .validate_request(&ExecRequest {
                request_id: None,
                program: "cat".to_owned(),
                args: vec!["-a".to_owned()],
                cwd: None,
                env: Vec::new(),
                timeout_ms: Some(5_000),
                max_output_bytes: Some(48),
                label: None,
                mode: ExecMode::Terminal,
            })
            .unwrap();
        host.apply(
            &ExecAction {
                seq: 1,
                terminal,
                kind: ExecActionKind::Start {
                    spec: StartSpec { terminal, plan },
                },
            },
            1_000,
        );
        let _ = host.poll();
        host.apply(
            &ExecAction {
                seq: 2,
                terminal,
                kind: ExecActionKind::Write {
                    data: "hi\n".to_owned(),
                },
            },
            1_001,
        );
        match host.poll().ack.unwrap() {
            ExecAck::Rejected { code, .. } => assert_eq!(code, codes::RUNNER_FAILED),
            other => panic!("unexpected ack: {other:?}"),
        }
        assert_eq!(host.local_terminals(), 0, "the process must be dropped");
    }

    /// 控制字符密集的输出经 JSON 转义会膨胀 6 倍；事件必须按帧预算再切开。
    #[test]
    fn control_heavy_output_fits_the_frame_budget() {
        let terminal = Uuid::from_u128(0x7e0b);
        let mut policy = ExecPolicy::restricted(&["uname"]).with_max_output_bytes(4096);
        policy.max_payload_bytes = 1024;
        policy.max_output_chunk_bytes = 4096;
        let mut host = GuestExecHost::new(
            fence(),
            policy.clone(),
            Box::new(ScriptedRunner::new().on(
                "uname",
                &["-a"],
                ScriptedScript::new().stdout(&[0x01; 400]).exit(0),
            )),
        )
        .unwrap();
        let plan = policy
            .validate_request(&ExecRequest {
                request_id: None,
                program: "uname".to_owned(),
                args: vec!["-a".to_owned()],
                cwd: None,
                env: Vec::new(),
                timeout_ms: Some(5_000),
                max_output_bytes: Some(4096),
                label: None,
                mode: ExecMode::OneShot,
            })
            .unwrap();
        host.apply(
            &ExecAction {
                seq: 1,
                terminal,
                kind: ExecActionKind::Start {
                    spec: StartSpec { terminal, plan },
                },
            },
            1_000,
        );
        let _ = host.poll();
        let budget = policy
            .max_payload_bytes
            .saturating_sub(crate::request::FRAME_ENVELOPE_BYTES);
        let mut pieces = 0;
        let mut chars = 0;
        for _ in 0..4 {
            host.pump(1_001);
            while let Some(event) = host.poll().event {
                match event {
                    TerminalEvent::Output { data, .. } => {
                        assert!(
                            crate::request::escaped_len(&data) <= budget,
                            "escaped event exceeded the frame budget"
                        );
                        pieces += 1;
                        chars += data.chars().count();
                    }
                    TerminalEvent::Exited { .. } => {}
                    TerminalEvent::Failed { code, .. } => panic!("unexpected failure: {code}"),
                }
            }
        }
        assert!(pieces > 1, "control characters must force several events");
        assert_eq!(chars, 400);
        assert_eq!(host.local_terminals(), 0);
    }

    /// 宿主对象被丢弃时，本地进程必须被杀掉。
    ///
    /// 轮询循环里有很多提前 `?` 返回的路径（帧解码失败、会话被取代、宿主重启）；
    /// 只要其中任何一条没有显式 `shutdown`，进程就会成为孤儿。析构时的清理是
    /// 这道回归要固定的最后一道闸。
    #[test]
    fn dropping_the_host_kills_local_processes() {
        use std::sync::atomic::Ordering;

        let terminal = Uuid::from_u128(0x7e0c);
        let script = ScriptedScript::new().never_exits();
        let flag = script.kill_flag();
        let mut host = GuestExecHost::new(
            fence(),
            policy(),
            Box::new(ScriptedRunner::new().on("cat", &["-a"], script)),
        )
        .unwrap();
        let plan = policy()
            .validate_request(&ExecRequest {
                request_id: None,
                program: "cat".to_owned(),
                args: vec!["-a".to_owned()],
                cwd: None,
                env: Vec::new(),
                timeout_ms: Some(30_000),
                max_output_bytes: Some(48),
                label: None,
                mode: ExecMode::Terminal,
            })
            .unwrap();
        host.apply(
            &ExecAction {
                seq: 1,
                terminal,
                kind: ExecActionKind::Start {
                    spec: StartSpec { terminal, plan },
                },
            },
            1_000,
        );
        let _ = host.poll();
        host.pump(1_001);
        assert_eq!(host.local_terminals(), 1);
        assert!(!flag.load(Ordering::SeqCst));
        drop(host);
        assert!(
            flag.load(Ordering::SeqCst),
            "dropping the host must kill the local process"
        );
    }
}
