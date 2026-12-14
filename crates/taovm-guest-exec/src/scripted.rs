// @author kongweiguang
//! 脚本化来宾执行器：只对**已登记**的固定测试命令返回固定输出。
//!
//! 为什么要有它：验收必须在没有真实来宾的机器上跑通“开始 → 输出 → 结束 →
//! 取消 → 超时 → 截断”这些路径，而真派生子进程会执行到宿主上的任意程序。
//! 因此这里的 `start` 只认登记过的 `(程序, 参数)` 组合，未登记就返回拒绝——
//! 它不是一个“假 shell”，也不能被配置成执行用户命令。
//!
//! 它由 `test-runner` feature 或本 crate 的测试构建引入；产品二进制里不存在。

use std::collections::VecDeque;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::guest::{GuestProcess, ProcessRunner, RunnerError};
use crate::policy::ExecPlan;
use crate::request::OutputStream;

/// 一条固定测试命令的行为脚本。
#[derive(Debug, Clone, Default)]
pub struct ScriptedScript {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit: Option<i32>,
    hang: bool,
    chunk: usize,
    echo_stdin: bool,
    needs_eof: bool,
    pending_rounds: usize,
    fail_writes: bool,
    /// 被 `kill` 时置位的旗帜；验收用它断言“宿主被丢弃后进程真的被杀了”。
    /// 不派生真实进程，所以“杀”只能靠这个可观察的标记。
    killed: Arc<AtomicBool>,
}

impl ScriptedScript {
    /// 空脚本：立即退出 0，没有任何输出。
    pub fn new() -> Self {
        Self {
            chunk: 4096,
            ..Self::default()
        }
    }

    /// 追加 stdout 字节。
    pub fn stdout(mut self, bytes: &[u8]) -> Self {
        self.stdout.extend_from_slice(bytes);
        self
    }

    /// 追加 stderr 字节。
    pub fn stderr(mut self, bytes: &[u8]) -> Self {
        self.stderr.extend_from_slice(bytes);
        self
    }

    /// 以给定退出码结束。
    pub fn exit(mut self, code: i32) -> Self {
        self.exit = Some(code);
        self
    }

    /// 永不自行退出（用于超时/取消/接管验收）。
    pub fn never_exits(mut self) -> Self {
        self.hang = true;
        self.exit = None;
        self
    }

    /// 回显写入的 stdin（用于终端写入验收）。
    pub fn echo_stdin(mut self) -> Self {
        self.echo_stdin = true;
        self
    }

    /// 必须收到 stdin EOF 才产出输出（用于验证一次性命令立即关闭 stdin）。
    pub fn needs_eof(mut self) -> Self {
        self.needs_eof = true;
        self
    }

    /// 单个读取分块的最大字节数。
    pub fn chunk(mut self, size: usize) -> Self {
        self.chunk = size.max(1);
        self
    }

    /// 前若干次读取返回“暂无数据”（用于验证轮询不会把空读当成结束）。
    pub fn pending_rounds(mut self, rounds: usize) -> Self {
        self.pending_rounds = rounds;
        self
    }

    /// 写入 stdin 一律失败（用于验证来宾不留失控进程）。
    pub fn fail_writes(mut self) -> Self {
        self.fail_writes = true;
        self
    }

    /// 共享的“被杀过”标记；可先取再登记脚本，用于在宿主析构后断言。
    pub fn kill_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.killed)
    }
}

/// 脚本化执行器。
#[derive(Debug, Default)]
pub struct ScriptedRunner {
    programs: Vec<(String, Vec<String>, ScriptedScript)>,
}

impl ScriptedRunner {
    /// 空执行器：拒绝任何未登记的命令。
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记一条固定测试命令。
    pub fn on(mut self, program: &str, args: &[&str], script: ScriptedScript) -> Self {
        self.programs.push((
            program.to_owned(),
            args.iter().map(|arg| (*arg).to_owned()).collect(),
            script,
        ));
        self
    }
}

impl ProcessRunner for ScriptedRunner {
    /// 只派生登记过的固定组合；其余一律拒绝，绝不回退到真实进程。
    fn start(&mut self, plan: &ExecPlan) -> Result<Box<dyn GuestProcess>, RunnerError> {
        let script = self
            .programs
            .iter()
            .find(|(program, args, _)| program == &plan.program && args == &plan.args)
            .map(|(_, _, script)| script.clone())
            .ok_or(RunnerError::NotAllowed {
                reason: "scripted runner only serves registered fixed test commands",
            })?;
        Ok(Box::new(ScriptedProcess::new(script)))
    }
}

/// 一个脚本化进程。
pub struct ScriptedProcess {
    stdout: Vec<u8>,
    stdout_pos: usize,
    stderr: Vec<u8>,
    stderr_pos: usize,
    exit: Option<i32>,
    hang: bool,
    chunk: usize,
    echo_stdin: bool,
    needs_eof: bool,
    pending_rounds: usize,
    eof: bool,
    echo: VecDeque<u8>,
    fail_writes: bool,
    killed: bool,
    killed_flag: Arc<AtomicBool>,
    exited_reported: bool,
}

impl ScriptedProcess {
    /// 从脚本构造；不涉及任何系统调用。
    fn new(script: ScriptedScript) -> Self {
        Self {
            stdout: script.stdout,
            stdout_pos: 0,
            stderr: script.stderr,
            stderr_pos: 0,
            exit: script.exit,
            hang: script.hang,
            chunk: script.chunk,
            echo_stdin: script.echo_stdin,
            needs_eof: script.needs_eof,
            pending_rounds: script.pending_rounds,
            eof: false,
            echo: VecDeque::new(),
            fail_writes: script.fail_writes,
            killed: false,
            killed_flag: script.killed,
            exited_reported: false,
        }
    }

    /// 取下一段可读字节（stdout 优先，其次 stderr）。
    fn next_chunk(&mut self, max: usize) -> Option<(OutputStream, Vec<u8>)> {
        let limit = max.max(1).min(self.chunk);
        if !self.echo.is_empty() {
            let take = limit.min(self.echo.len());
            let bytes: Vec<u8> = self.echo.drain(..take).collect();
            return Some((OutputStream::Stdout, bytes));
        }
        if self.stdout_pos < self.stdout.len() {
            let take = limit.min(self.stdout.len() - self.stdout_pos);
            let bytes = self.stdout[self.stdout_pos..self.stdout_pos + take].to_vec();
            self.stdout_pos += take;
            return Some((OutputStream::Stdout, bytes));
        }
        if self.stderr_pos < self.stderr.len() {
            let take = limit.min(self.stderr.len() - self.stderr_pos);
            let bytes = self.stderr[self.stderr_pos..self.stderr_pos + take].to_vec();
            self.stderr_pos += take;
            return Some((OutputStream::Stderr, bytes));
        }
        None
    }

    /// 输出是否已经全部读走。
    fn drained(&self) -> bool {
        self.stdout_pos >= self.stdout.len()
            && self.stderr_pos >= self.stderr.len()
            && self.echo.is_empty()
    }
}

impl GuestProcess for ScriptedProcess {
    /// 非阻塞读取：先兑现“暂无数据”轮次，再按脚本给出分块。
    fn read(&mut self, max: usize) -> Result<Option<(OutputStream, Vec<u8>)>, RunnerError> {
        if self.pending_rounds > 0 {
            self.pending_rounds -= 1;
            return Ok(None);
        }
        if self.needs_eof && !self.eof {
            return Ok(None);
        }
        Ok(self.next_chunk(max))
    }

    /// 写入 stdin；回显模式下把内容排进输出队列。
    fn write_stdin(&mut self, data: &str) -> Result<usize, RunnerError> {
        if self.fail_writes {
            return Err(RunnerError::Failed {
                reason: "scripted stdin failure",
            });
        }
        if self.echo_stdin {
            self.echo.extend(data.as_bytes().iter().copied());
        }
        Ok(data.len())
    }

    /// 关闭 stdin：这是 `needs_eof` 脚本开始产出的唯一条件。
    fn close_stdin(&mut self) -> Result<(), RunnerError> {
        self.eof = true;
        Ok(())
    }

    /// 终止：标记后立即表现为已退出。
    fn kill(&mut self) -> Result<(), RunnerError> {
        self.killed = true;
        self.killed_flag.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// 退出码：被杀或脚本声明退出且输出读完后给出。
    fn try_wait(&mut self) -> Result<Option<i32>, RunnerError> {
        if self.killed {
            return Ok(Some(-1));
        }
        if self.hang {
            return Ok(None);
        }
        let Some(code) = self.exit else {
            return Ok(None);
        };
        if self.needs_eof && !self.eof {
            return Ok(None);
        }
        if !self.drained() {
            return Ok(None);
        }
        if self.exited_reported {
            return Ok(Some(code));
        }
        self.exited_reported = true;
        Ok(Some(code))
    }
}

/// 便于单元测试检查脚本化进程的 UTF-8 行为。
///
/// 不对外提供 `ProcessRunner` 之外的入口：验收必须走真实的动作/事件路径。
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::encoding::Utf8Carry;
    use crate::request::ExecMode;

    fn plan() -> ExecPlan {
        ExecPlan {
            program: "uname".to_owned(),
            args: vec!["-a".to_owned()],
            cwd: None,
            env: Vec::new(),
            timeout_ms: 1_000,
            max_output_bytes: 1024,
            mode: ExecMode::OneShot,
            label: None,
        }
    }

    /// 未登记的命令一律拒绝，且错误码是“执行器不允许”。
    #[test]
    fn unregistered_commands_are_refused() {
        let mut runner = ScriptedRunner::new();
        let mut unknown = plan();
        unknown.program = "rm".to_owned();
        match runner.start(&unknown) {
            Err(error) => assert_eq!(error.code(), crate::error::codes::RUNNER_NOT_ALLOWED),
            Ok(_) => panic!("scripted runner must refuse unregistered commands"),
        }
    }

    /// 登记的命令按分块上限输出，最后一并给出退出码。
    #[test]
    fn registered_commands_stream_then_exit() {
        let mut runner = ScriptedRunner::new().on(
            "uname",
            &["-a"],
            ScriptedScript::new().stdout(b"abcdef").chunk(2).exit(0),
        );
        let mut process = runner.start(&plan()).unwrap();
        let mut text = String::new();
        let mut carry = Utf8Carry::new();
        while let Some((_, bytes)) = process.read(16).unwrap() {
            text.push_str(&carry.push(&bytes).text);
        }
        assert_eq!(text, "abcdef");
        assert_eq!(process.try_wait().unwrap(), Some(0));
    }

    /// `pending_rounds` 让空读不结束命令：空读不等于 EOF。
    #[test]
    fn empty_reads_do_not_end_the_process() {
        let mut runner = ScriptedRunner::new().on(
            "uname",
            &["-a"],
            ScriptedScript::new()
                .stdout(b"late")
                .pending_rounds(1)
                .exit(0),
        );
        let mut process = runner.start(&plan()).unwrap();
        assert!(process.read(8).unwrap().is_none());
        assert_eq!(process.try_wait().unwrap(), None);
        assert!(process.read(8).unwrap().is_some());
    }
}
