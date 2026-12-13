// @author kongweiguang
//! 真实 QMP 客户端：有界长度、握手、id 匹配、事件、错误、超时与"未发出/已发出未确认"区分。
//!
//! 依据（只读核对，未复制代码）：`ref/Reims-Go/internal/qmp/client.go` 用 scanner 读一行
//! JSON、用 `id` 之外只认 `return`/`error`、并用 `unsentCommandError` 区分"未发出"；
//! `watcher.go` 证明 SHUTDOWN 事件带 `data.reason`。本实现独立重写，并补上三点：
//! 1. 单行长度上限（参考实现是 1 MiB），超限即判畸形而不是继续吃内存；
//! 2. 必须匹配 `id`；没有 id 或 id 不符的回包一律按协议错乱处理并作废会话；
//! 3. `quit` 的成功判据以**进程退出**为主：实测 preview.3 只回 SHUTDOWN 事件、
//!    不返回 `return`，把它当失败会产生假阴性。
//!
//! 传输只允许子进程 stdio：不监听 TCP/命名管道，来宾与其它本机进程都无法接入。

use crate::cancel::{CANCEL_POLL, CancelToken};
use crate::error::{Error, QmpFail, Result};
use crate::json;
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::process::{ChildStdin, ChildStdout};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::{Duration, Instant};

/// 单帧上限，与参考实现一致（1 MiB）。QMP 帧都是小对象，超限只可能是异常输入。
pub const DEFAULT_MAX_LINE_BYTES: usize = 1024 * 1024;
/// 保留的事件条数上限。事件只作证据，不参与控制流，丢弃最旧的即可。
pub const MAX_EVENTS: usize = 256;
/// 内部队列容量：阻塞式发送形成背压，避免子进程刷屏时内存无界增长。
const FRAME_QUEUE: usize = 64;

#[derive(Debug, Clone)]
pub struct QmpOptions {
    pub max_line_bytes: usize,
    pub handshake_timeout: Duration,
    pub command_timeout: Duration,
    /// 外部取消标志。放在选项里而不是每个方法多一个参数，是为了让所有等待点
    /// （握手、命令、quit）自动获得同一份取消语义，不会漏掉某一条路径。
    pub cancel: Option<CancelToken>,
}

impl Default for QmpOptions {
    fn default() -> Self {
        QmpOptions {
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            handshake_timeout: Duration::from_secs(5),
            command_timeout: Duration::from_secs(5),
            cancel: None,
        }
    }
}

/// QMP greeting。字段保留原始值，报告里直接引用，不做"归一到某个版本"的处理。
#[derive(Debug, Clone)]
pub struct Greeting {
    pub qemu_major: Option<u64>,
    pub qemu_minor: Option<u64>,
    pub qemu_micro: Option<u64>,
    pub package: String,
    pub capabilities: Vec<String>,
    pub raw: String,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub struct QmpEvent {
    pub name: String,
    pub reason: Option<String>,
    /// 原始帧（截断到 512 字符），用于报告里保留现场而不无限增长。
    pub raw: String,
}

#[derive(Debug, Clone)]
pub struct QueryStatus {
    pub status: String,
    pub running: bool,
    pub raw: Value,
}

/// `quit` 的观测结果。为什么不统一成 `Result<()>`：真实后端可能"只发事件就退出"，
/// 这不是错误；把它当成错误会让探测结论失真。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuitOutcome {
    /// 收到明确的 `{"return":{}}`。
    Replied,
    /// 收到 `SHUTDOWN` 事件（携带 reason），未见 return。
    ShutdownEvent(String),
    /// 未收到任何应答，连接已 EOF。
    Eof,
    /// 超时且未收到应答；结果未知，需以进程退出状态为准。
    Ambiguous(String),
}

impl QuitOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            QuitOutcome::Replied => "replied",
            QuitOutcome::ShutdownEvent(_) => "shutdown_event",
            QuitOutcome::Eof => "eof",
            QuitOutcome::Ambiguous(_) => "ambiguous",
        }
    }
}

enum Frame {
    Line(String),
    Eof,
    Io(String),
    TooLong,
}

enum WaitError {
    Timeout,
    Cancelled,
}

/// QMP 会话。一次只服务一个调用者：QEMU 的 QMP chardev 是单客户端协议。
pub struct QmpClient {
    writer: Option<ChildStdin>,
    frames: Receiver<Frame>,
    options: QmpOptions,
    next_id: u64,
    events: Vec<QmpEvent>,
    /// 一旦出现 id 不符/超时/畸形帧，后续命令都不可信，必须整段作废。
    poisoned: Option<String>,
}

impl QmpClient {
    /// 启动读线程并返回客户端。读线程与写端分离，避免"读等待"阻塞"发送"。
    pub fn start(stdout: ChildStdout, writer: ChildStdin, options: QmpOptions) -> Self {
        let (tx, rx) = sync_channel(FRAME_QUEUE);
        let max_line = options.max_line_bytes;
        std::thread::spawn(move || reader_thread(stdout, max_line, tx));
        QmpClient {
            writer: Some(writer),
            frames: rx,
            options,
            next_id: 1,
            events: Vec::new(),
            poisoned: None,
        }
    }

    pub fn events(&self) -> &[QmpEvent] {
        &self.events
    }

    pub fn poisoned_reason(&self) -> Option<&str> {
        self.poisoned.as_deref()
    }

    /// 会话是否仍可发送命令。poisoned 或写端已关闭时必须重建（P09 只能在
    /// 新进程上重建，不能在同一 stdio 上重连）。
    pub fn is_usable(&self) -> bool {
        self.poisoned.is_none() && self.writer.is_some()
    }

    /// 握手：先读 greeting，再发 `qmp_capabilities` 并等到同 id 的 return。
    pub fn handshake(&mut self) -> Result<Greeting> {
        let started = Instant::now();
        let deadline = started + self.options.handshake_timeout;
        let raw = loop {
            match self.wait_frame(deadline) {
                Ok(Frame::Line(text)) => {
                    if text.trim().is_empty() {
                        continue;
                    }
                    if json::parse_strict(text.as_bytes(), "qmp").is_err() {
                        return Err(Error::qmp(
                            "handshake",
                            QmpFail::Malformed,
                            None,
                            None,
                            format!("greeting is not JSON: {}", truncate(&text, 200)),
                        ));
                    }
                    break text;
                }
                Ok(Frame::Eof) => {
                    // 握手阶段客户端一个字节都没写出去，因此这是"未发出"，可安全重试；
                    // 把它标成已发出未确认会让调用方丢失"其实什么都没发"这一事实。
                    return Err(Error::qmp(
                        "handshake",
                        QmpFail::NotSent,
                        None,
                        None,
                        "engine closed QMP before sending a greeting",
                    ));
                }
                Ok(Frame::TooLong) => {
                    return Err(Error::qmp(
                        "handshake",
                        QmpFail::Malformed,
                        None,
                        None,
                        format!("greeting exceeded {} bytes", self.options.max_line_bytes),
                    ));
                }
                Ok(Frame::Io(detail)) => {
                    return Err(Error::qmp(
                        "handshake",
                        QmpFail::Transport,
                        None,
                        None,
                        detail,
                    ));
                }
                Err(WaitError::Timeout) => {
                    // 握手前什么都没发出去，因此这是明确“没发生”的超时，不是"结果未知"。
                    return Err(Error::Timeout {
                        phase: "handshake".to_owned(),
                        waited_ms: self.options.handshake_timeout.as_millis() as u64,
                    });
                }
                Err(WaitError::Cancelled) => {
                    return Err(Error::Cancelled {
                        phase: "handshake".to_owned(),
                    });
                }
            }
        };

        let greeting = parse_greeting(&raw, started.elapsed().as_millis())?;
        self.execute_inner(
            "qmp_capabilities",
            None,
            Some(self.options.handshake_timeout),
        )?;
        Ok(greeting)
    }

    /// 发一条无参数命令并等待匹配 id 的回包。
    pub fn execute(&mut self, command: &str) -> Result<Value> {
        self.execute_inner(command, None, None)
    }

    /// 发一条带参数命令。参数由调用方用 `serde_json` 构造，避免手拼字符串；
    /// 控制台的 `screendump`/`input-send-event` 都走这里。
    pub fn execute_with(&mut self, command: &str, arguments: Value) -> Result<Value> {
        self.execute_inner(command, Some(arguments), None)
    }

    pub fn query_status(&mut self) -> Result<QueryStatus> {
        let raw = self.execute_inner("query-status", None, None)?;
        let status = raw
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                self.poisoned = Some("query-status reply has no status field".to_owned());
                Error::qmp(
                    "query-status",
                    QmpFail::Malformed,
                    Some("query-status"),
                    None,
                    "reply has no status field",
                )
            })?
            .to_owned();
        let running = raw.get("running").and_then(Value::as_bool).unwrap_or(false);
        Ok(QueryStatus {
            status,
            running,
            raw,
        })
    }

    /// 发送 `quit` 并按"事件/回包/EOF"三种真实可能收尾。超时不代表失败：
    /// 调用方随后用进程退出状态判定，这里只把不确定性如实回报。
    pub fn quit(&mut self) -> Result<QuitOutcome> {
        let id = self.send_command("quit", None)?;
        let deadline = Instant::now() + self.options.command_timeout;
        loop {
            match self.wait_frame(deadline) {
                Ok(Frame::Eof) => return Ok(QuitOutcome::Eof),
                Ok(Frame::TooLong) => {
                    self.poisoned = Some("oversized frame after quit".to_owned());
                    return Err(Error::qmp(
                        "quit",
                        QmpFail::Malformed,
                        Some("quit"),
                        Some(&id),
                        "frame exceeded the line length limit",
                    ));
                }
                Ok(Frame::Io(detail)) => {
                    return Err(Error::qmp(
                        "quit",
                        QmpFail::Transport,
                        Some("quit"),
                        Some(&id),
                        detail,
                    ));
                }
                Ok(Frame::Line(text)) => {
                    let value = match json::parse_strict(text.as_bytes(), "qmp") {
                        Ok(value) => value,
                        Err(err) => {
                            self.poisoned = Some(format!("malformed frame after quit: {err}"));
                            return Err(Error::qmp(
                                "quit",
                                QmpFail::Malformed,
                                Some("quit"),
                                Some(&id),
                                err.to_string(),
                            ));
                        }
                    };
                    if let Some(event) = json::str_field(&value, "event") {
                        self.record_event(event, &value, &text);
                        if event == "SHUTDOWN" {
                            let reason = value
                                .get("data")
                                .and_then(|data| json::str_field(data, "reason"))
                                .unwrap_or("unknown")
                                .to_owned();
                            return Ok(QuitOutcome::ShutdownEvent(reason));
                        }
                        continue;
                    }
                    let reply_id = value.get("id").and_then(Value::as_str);
                    if reply_id != Some(id.as_str()) {
                        self.poisoned = Some("reply id mismatch after quit".to_owned());
                        return Err(Error::qmp(
                            "quit",
                            QmpFail::Malformed,
                            Some("quit"),
                            Some(&id),
                            format!("reply id {reply_id:?} does not match"),
                        ));
                    }
                    if let Some(err) = value.get("error") {
                        return Err(command_rejected("quit", Some(&id), err));
                    }
                    return Ok(QuitOutcome::Replied);
                }
                Err(WaitError::Timeout) => {
                    self.poisoned = Some("no quit acknowledgement".to_owned());
                    return Ok(QuitOutcome::Ambiguous(format!(
                        "no quit acknowledgement within {} ms",
                        self.options.command_timeout.as_millis()
                    )));
                }
                Err(WaitError::Cancelled) => {
                    self.poisoned = Some("cancelled while waiting for quit".to_owned());
                    return Ok(QuitOutcome::Ambiguous(
                        "cancelled before quit was acknowledged".to_owned(),
                    ));
                }
            }
        }
    }

    fn execute_inner(
        &mut self,
        command: &str,
        args: Option<Value>,
        timeout: Option<Duration>,
    ) -> Result<Value> {
        let id = self.send_command(command, args)?;
        let timeout = timeout.unwrap_or(self.options.command_timeout);
        let deadline = Instant::now() + timeout;
        loop {
            match self.wait_frame(deadline) {
                Ok(Frame::Line(text)) => {
                    let value = match json::parse_strict(text.as_bytes(), "qmp") {
                        Ok(value) => value,
                        Err(err) => {
                            self.poisoned = Some(format!("malformed frame for {command}"));
                            return Err(Error::qmp(
                                "command",
                                QmpFail::Malformed,
                                Some(command),
                                Some(&id),
                                err.to_string(),
                            ));
                        }
                    };
                    if let Some(event) = json::str_field(&value, "event") {
                        // 事件不是回包：记录后继续等同 id 的 return/error。
                        self.record_event(event, &value, &text);
                        continue;
                    }
                    let reply_id = value.get("id").and_then(Value::as_str);
                    if reply_id != Some(id.as_str()) {
                        self.poisoned = Some(format!("reply id mismatch for {command}"));
                        return Err(Error::qmp(
                            "command",
                            QmpFail::Malformed,
                            Some(command),
                            Some(&id),
                            format!(
                                "reply id {reply_id:?} does not match; QMP session is no longer trustworthy"
                            ),
                        ));
                    }
                    if let Some(err) = value.get("error") {
                        return Err(command_rejected(command, Some(&id), err));
                    }
                    return match value.get("return") {
                        Some(ret) => Ok(ret.clone()),
                        None => {
                            self.poisoned = Some(format!("reply for {command} has no return"));
                            Err(Error::qmp(
                                "command",
                                QmpFail::Malformed,
                                Some(command),
                                Some(&id),
                                "reply contains neither return nor error",
                            ))
                        }
                    };
                }
                Ok(Frame::Eof) => {
                    self.poisoned = Some(format!("EOF while waiting for {command}"));
                    return Err(Error::qmp(
                        "command",
                        QmpFail::SentUnacknowledged,
                        Some(command),
                        Some(&id),
                        "engine closed QMP before replying",
                    ));
                }
                Ok(Frame::TooLong) => {
                    self.poisoned = Some(format!("oversized frame while waiting for {command}"));
                    return Err(Error::qmp(
                        "command",
                        QmpFail::Malformed,
                        Some(command),
                        Some(&id),
                        format!("frame exceeded {} bytes", self.options.max_line_bytes),
                    ));
                }
                Ok(Frame::Io(detail)) => {
                    self.poisoned = Some(format!("read error while waiting for {command}"));
                    return Err(Error::qmp(
                        "command",
                        QmpFail::Transport,
                        Some(command),
                        Some(&id),
                        detail,
                    ));
                }
                Err(WaitError::Timeout) => {
                    // 已发出但未确认：结果未知，不能让调用方重试。
                    self.poisoned = Some(format!("no reply for {command}"));
                    return Err(Error::qmp_timeout(
                        "command",
                        Some(command),
                        Some(&id),
                        format!("no reply within {} ms", timeout.as_millis()),
                    ));
                }
                Err(WaitError::Cancelled) => {
                    // 命令已经写出去了，取消不能抹掉“可能已生效”这个事实。
                    self.poisoned = Some(format!("cancelled while waiting for {command}"));
                    return Err(Error::qmp(
                        "command",
                        QmpFail::SentUnacknowledged,
                        Some(command),
                        Some(&id),
                        "cancelled by caller after the command was sent",
                    ));
                }
            }
        }
    }

    /// 构造并写出请求，返回本次命令的 id。写失败按"是否写出过字节"分类。
    fn send_command(&mut self, command: &str, args: Option<Value>) -> Result<String> {
        if let Some(reason) = &self.poisoned {
            return Err(Error::qmp(
                "command",
                QmpFail::NotSent,
                Some(command),
                None,
                format!("QMP session is unusable: {reason}"),
            ));
        }
        let id = format!("taovm-{}", self.next_id);
        self.next_id += 1;
        // 用 Map 构造请求：字段值全部来自内部常量与本函数生成的 id，不拼接字符串。
        let mut request = serde_json::Map::new();
        request.insert("execute".to_owned(), Value::String(command.to_owned()));
        if let Some(args) = args {
            request.insert("arguments".to_owned(), args);
        }
        request.insert("id".to_owned(), Value::String(id.clone()));
        let mut line = Value::Object(request).to_string();
        line.push('\n');

        let writer = match self.writer.as_mut() {
            Some(writer) => writer,
            None => {
                return Err(Error::qmp(
                    "write",
                    QmpFail::NotSent,
                    Some(command),
                    Some(&id),
                    "QMP write end is already closed",
                ));
            }
        };
        use std::io::Write;
        let mut written = 0usize;
        while written < line.len() {
            match writer.write(&line.as_bytes()[written..]) {
                Ok(0) => {
                    return Err(Error::qmp(
                        "write",
                        if written == 0 {
                            QmpFail::NotSent
                        } else {
                            QmpFail::SentUnacknowledged
                        },
                        Some(command),
                        Some(&id),
                        "engine stdin accepted zero bytes",
                    ));
                }
                Ok(n) => written += n,
                Err(err) => {
                    self.poisoned = Some(format!("write failed for {command}"));
                    return Err(Error::qmp(
                        "write",
                        if written == 0 {
                            QmpFail::NotSent
                        } else {
                            QmpFail::SentUnacknowledged
                        },
                        Some(command),
                        Some(&id),
                        format!("write failed after {written} byte(s): {err}"),
                    ));
                }
            }
        }
        if let Err(err) = writer.flush() {
            self.poisoned = Some(format!("flush failed for {command}"));
            return Err(Error::qmp(
                "write",
                QmpFail::SentUnacknowledged,
                Some(command),
                Some(&id),
                format!("flush failed: {err}"),
            ));
        }
        Ok(id)
    }

    /// 等待下一帧。按 `CANCEL_POLL` 切片轮询，使取消响应不受命令超时长短影响；
    /// 同时保留整体 deadline，避免分片把超时无限推后。
    fn wait_frame(&mut self, deadline: Instant) -> std::result::Result<Frame, WaitError> {
        loop {
            if self
                .options
                .cancel
                .as_ref()
                .is_some_and(CancelToken::is_cancelled)
            {
                return Err(WaitError::Cancelled);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(WaitError::Timeout);
            }
            let slice = (deadline - now).min(CANCEL_POLL);
            match self.frames.recv_timeout(slice) {
                Ok(frame) => return Ok(frame),
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return Ok(Frame::Eof),
            }
        }
    }

    fn record_event(&mut self, name: &str, value: &Value, raw: &str) {
        let reason = value
            .get("data")
            .and_then(|data| json::str_field(data, "reason"))
            .map(str::to_owned);
        if self.events.len() >= MAX_EVENTS {
            self.events.remove(0);
        }
        self.events.push(QmpEvent {
            name: name.to_owned(),
            reason,
            raw: truncate(raw, 512),
        });
    }
}

impl Drop for QmpClient {
    /// 关闭写端让对端看到 EOF；读线程会在子进程退出后自行结束。
    /// 这里不做 join：join 可能被未退出的子进程拖住，清理由 `EngineProcess` 负责。
    fn drop(&mut self) {
        self.writer = None;
    }
}

fn command_rejected(command: &str, id: Option<&str>, error: &Value) -> Error {
    let class = json::str_field(error, "class").unwrap_or("Unknown");
    let desc = json::str_field(error, "desc").unwrap_or("");
    Error::qmp(
        "command",
        QmpFail::CommandRejected,
        Some(command),
        id,
        format!("{class}: {desc}"),
    )
}

/// 解析 greeting，并校验它确实是 QMP 应答而不是任意 JSON。
fn parse_greeting(raw: &str, elapsed_ms: u128) -> Result<Greeting> {
    let value = json::parse_strict(raw.as_bytes(), "qmp greeting")
        .map_err(|err| Error::qmp("handshake", QmpFail::Malformed, None, None, err.to_string()))?;
    let qmp = value.get("QMP").ok_or_else(|| {
        Error::qmp(
            "handshake",
            QmpFail::Malformed,
            None,
            None,
            "greeting has no QMP field",
        )
    })?;
    let version = qmp.get("version");
    let qemu = version.and_then(|v| v.get("qemu"));
    let field = |key: &str| qemu.and_then(|q| q.get(key)).and_then(Value::as_u64);
    Ok(Greeting {
        qemu_major: field("major"),
        qemu_minor: field("minor"),
        qemu_micro: field("micro"),
        package: version
            .and_then(|v| json::str_field(v, "package"))
            .unwrap_or("")
            .to_owned(),
        capabilities: json::str_list(qmp, "capabilities"),
        raw: truncate(raw, 512),
        elapsed_ms,
    })
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    let head: String = text.chars().take(max_chars).collect();
    format!("{head}…")
}

fn reader_thread(stdout: ChildStdout, max_line: usize, tx: SyncSender<Frame>) {
    let mut reader = BufReader::new(stdout);
    let mut line = Vec::new();
    loop {
        line.clear();
        match read_line_bounded(&mut reader, &mut line, max_line) {
            Ok(0) => {
                let _ = tx.send(Frame::Eof);
                return;
            }
            Ok(_) => {
                let text = String::from_utf8_lossy(&line).into_owned();
                if tx.send(Frame::Line(text)).is_err() {
                    return;
                }
            }
            Err(LineError::TooLong) => {
                let _ = tx.send(Frame::TooLong);
                return;
            }
            Err(LineError::Io(detail)) => {
                let _ = tx.send(Frame::Io(detail));
                return;
            }
        }
    }
}

#[derive(Debug)]
enum LineError {
    TooLong,
    Io(String),
}

/// 有界读一行：按 `fill_buf` 分块累积，超过 `max` 立即失败。
/// 为什么不用 `read_until`：它在读满换行之前没有上限，畸形输入可以直接吃光内存。
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max: usize,
) -> std::result::Result<usize, LineError> {
    let mut total = 0usize;
    loop {
        let buf = reader
            .fill_buf()
            .map_err(|err| LineError::Io(err.to_string()))?;
        if buf.is_empty() {
            return Ok(total);
        }
        let (take, found_newline) = match buf.iter().position(|b| *b == b'\n') {
            Some(idx) => (idx + 1, true),
            None => (buf.len(), false),
        };
        if out.len() + take > max {
            return Err(LineError::TooLong);
        }
        out.extend_from_slice(&buf[..take]);
        reader.consume(take);
        total += take;
        if found_newline {
            if out.last() == Some(&b'\n') {
                out.pop();
            }
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(total);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 有界读取必须在超限处失败，而不是先把整行读进内存。
    #[test]
    fn bounded_line_reader_rejects_oversized_line() {
        let data = vec![b'x'; 4096];
        let mut reader = BufReader::new(&data[..]);
        let mut out = Vec::new();
        assert!(matches!(
            read_line_bounded(&mut reader, &mut out, 1024),
            Err(LineError::TooLong)
        ));
    }

    #[test]
    fn bounded_line_reader_handles_crlf_and_partial_tail() {
        let data = b"{\"a\":1}\r\n{\"b\":2}";
        let mut reader = BufReader::new(&data[..]);
        let mut out = Vec::new();
        read_line_bounded(&mut reader, &mut out, 1024).expect("first line");
        assert_eq!(String::from_utf8_lossy(&out), "{\"a\":1}");
        out.clear();
        read_line_bounded(&mut reader, &mut out, 1024).expect("tail line");
        assert_eq!(String::from_utf8_lossy(&out), "{\"b\":2}");
        out.clear();
        assert_eq!(
            read_line_bounded(&mut reader, &mut out, 1024).expect("eof"),
            0
        );
    }

    #[test]
    fn greeting_requires_qmp_field() {
        assert!(parse_greeting("{\"hello\":1}", 0).is_err());
        let greeting = parse_greeting(
            "{\"QMP\":{\"version\":{\"qemu\":{\"major\":11,\"minor\":1,\"micro\":90},\"package\":\"\"},\"capabilities\":[]}}",
            3,
        )
        .expect("greeting");
        assert_eq!(greeting.qemu_major, Some(11));
        assert_eq!(greeting.qemu_micro, Some(90));
        assert_eq!(greeting.elapsed_ms, 3);
    }
}
