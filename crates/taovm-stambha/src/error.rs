// @author kongweiguang
//! 统一错误类型。
//!
//! 为什么不用 `anyhow`/`thiserror`：本组件的失败必须保留阶段、命令 id 与 QMP
//! 类别这类**语义**差异，把所有失败压成一个字符串会丢掉“未发出”与“已发出未确认”
//! 的区分，因此错误按变体保留细节，报告层再映射成 JSON。

use std::fmt;

/// 构造结果别名，避免每个模块重复写 `std::result::Result<T, Error>`。
pub type Result<T> = std::result::Result<T, Error>;

/// QMP 失败的类别。与参考实现 `internal/qmp/client.go` 的 `unsentCommandError`
/// 对应：请求是否真的写进了传输通道，决定能否安全重试。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QmpFail {
    /// 请求没有写进通道（校验失败、发送前已取消、连接已关）——重试不会产生重复副作用。
    NotSent,
    /// 请求已写出，但没拿到匹配 id 的回包（超时、EOF、取消）——结果未知，不可重试。
    SentUnacknowledged,
    /// 请求已写出并被 QEMU 明确拒绝（`{"error":{...}}`）。
    CommandRejected,
    /// 传输层读写失败。
    Transport,
    /// 收到的帧不是合法 QMP JSON，或超出长度上限。
    Malformed,
    /// 对端不支持该能力（例如握手以外的命令）。
    Unsupported,
}

impl QmpFail {
    /// 稳定机器可读标签，写进 JSON 报告后供主控与后续阶段比对。
    pub fn as_str(self) -> &'static str {
        match self {
            QmpFail::NotSent => "not_sent",
            QmpFail::SentUnacknowledged => "sent_unacknowledged",
            QmpFail::CommandRejected => "command_rejected",
            QmpFail::Transport => "transport",
            QmpFail::Malformed => "malformed",
            QmpFail::Unsupported => "unsupported",
        }
    }
}

/// 组件内全部失败。变体只携带定位问题所需的最少信息，绝不包含凭据或用户数据。
#[derive(Debug)]
pub enum Error {
    Io {
        context: String,
        message: String,
    },
    Json {
        context: String,
        message: String,
    },
    Manifest {
        message: String,
    },
    /// 清单里的相对路径不安全：绝对路径、盘符、`..`、控制字符、重解析点逃逸等。
    PathUnsafe {
        path: String,
        reason: String,
    },
    MissingFile {
        path: String,
    },
    /// 输入超过显式上限。宁可拒绝，也不把不受信任的大文件读进内存。
    TooLarge {
        path: String,
        limit: u64,
        actual: Option<u64>,
    },
    HashMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    Verification {
        message: String,
    },
    Plan {
        message: String,
    },
    Process {
        context: String,
        message: String,
    },
    Qmp {
        phase: String,
        kind: QmpFail,
        command: Option<String>,
        id: Option<String>,
        detail: String,
        /// `true` 表示失败由"等待超时"引起。与 `kind` 正交：已发出且超时的命令
        /// 既是 `SentUnacknowledged`，又是 `timeout`，报告需要同时表达两件事。
        timed_out: bool,
    },
    Timeout {
        phase: String,
        waited_ms: u64,
    },
    Cancelled {
        phase: String,
    },
    Lock {
        message: String,
    },
    /// 已批准清单（approval policy）不认可本次运行时/引擎。
    Policy {
        message: String,
    },
}

impl Error {
    /// 便捷构造：统一包住 `std::io::Error`，但保留调用点语境以便定位是哪个文件/管道。
    pub fn io(context: impl Into<String>, err: &std::io::Error) -> Self {
        Error::Io {
            context: context.into(),
            message: err.to_string(),
        }
    }

    pub fn json(context: impl Into<String>, message: impl Into<String>) -> Self {
        Error::Json {
            context: context.into(),
            message: message.into(),
        }
    }

    pub fn manifest(message: impl Into<String>) -> Self {
        Error::Manifest {
            message: message.into(),
        }
    }

    pub fn process(context: impl Into<String>, message: impl Into<String>) -> Self {
        Error::Process {
            context: context.into(),
            message: message.into(),
        }
    }

    pub fn plan(message: impl Into<String>) -> Self {
        Error::Plan {
            message: message.into(),
        }
    }

    pub fn verification(message: impl Into<String>) -> Self {
        Error::Verification {
            message: message.into(),
        }
    }

    pub fn policy(message: impl Into<String>) -> Self {
        Error::Policy {
            message: message.into(),
        }
    }

    /// QMP 错误统一从这一处构造，保证报告里 phase/kind/command/id 四项齐全。
    pub fn qmp(
        phase: impl Into<String>,
        kind: QmpFail,
        command: Option<&str>,
        id: Option<&str>,
        detail: impl Into<String>,
    ) -> Self {
        Error::Qmp {
            phase: phase.into(),
            kind,
            command: command.map(str::to_owned),
            id: id.map(str::to_owned),
            detail: detail.into(),
            timed_out: false,
        }
    }

    /// 已发出但等不到回包。`timed_out` 为真，供报告把"超时"与"连接断开"分开。
    pub fn qmp_timeout(
        phase: impl Into<String>,
        command: Option<&str>,
        id: Option<&str>,
        detail: impl Into<String>,
    ) -> Self {
        Error::Qmp {
            phase: phase.into(),
            kind: QmpFail::SentUnacknowledged,
            command: command.map(str::to_owned),
            id: id.map(str::to_owned),
            detail: detail.into(),
            timed_out: true,
        }
    }

    /// `true` 表示"等超时了"，无论触发点是在握手还是命令回包。
    pub fn is_timeout(&self) -> bool {
        matches!(
            self,
            Error::Timeout { .. }
                | Error::Qmp {
                    timed_out: true,
                    ..
                }
        )
    }

    /// 机器可读错误码：报告与回归断言都依赖它，改名视为契约变更。
    pub fn code(&self) -> &'static str {
        match self {
            Error::Io { .. } => "io",
            Error::Json { .. } => "json",
            Error::Manifest { .. } => "manifest",
            Error::PathUnsafe { .. } => "path_unsafe",
            Error::MissingFile { .. } => "missing_file",
            Error::TooLarge { .. } => "too_large",
            Error::HashMismatch { .. } => "hash_mismatch",
            Error::Verification { .. } => "verification",
            Error::Plan { .. } => "plan",
            Error::Process { .. } => "process",
            Error::Qmp { kind, .. } => match kind {
                QmpFail::NotSent => "qmp_not_sent",
                QmpFail::SentUnacknowledged => "qmp_sent_unacknowledged",
                QmpFail::CommandRejected => "qmp_command_rejected",
                QmpFail::Transport => "qmp_transport",
                QmpFail::Malformed => "qmp_malformed",
                QmpFail::Unsupported => "qmp_unsupported",
            },
            Error::Timeout { .. } => "timeout",
            Error::Cancelled { .. } => "cancelled",
            Error::Lock { .. } => "lock",
            Error::Policy { .. } => "policy",
        }
    }

    /// `true` 表示失败发生在"请求已写出之后"，调用方不得自动重放该命令。
    pub fn is_ambiguous(&self) -> bool {
        matches!(
            self,
            Error::Qmp {
                kind: QmpFail::SentUnacknowledged,
                ..
            }
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io { context, message } => write!(f, "io: {context}: {message}"),
            Error::Json { context, message } => write!(f, "json: {context}: {message}"),
            Error::Manifest { message } => write!(f, "manifest: {message}"),
            Error::PathUnsafe { path, reason } => {
                write!(f, "unsafe runtime path {path:?}: {reason}")
            }
            Error::MissingFile { path } => write!(f, "missing file: {path}"),
            Error::TooLarge {
                path,
                limit,
                actual,
            } => match actual {
                Some(size) => write!(f, "{path} is {size} bytes, limit is {limit}"),
                None => write!(f, "{path} exceeds the {limit}-byte limit"),
            },
            Error::HashMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "sha256 mismatch for {path}: expected {expected}, got {actual}"
            ),
            Error::Verification { message } => write!(f, "verification: {message}"),
            Error::Plan { message } => write!(f, "plan: {message}"),
            Error::Process { context, message } => write!(f, "process: {context}: {message}"),
            Error::Qmp {
                phase,
                kind,
                command,
                id,
                detail,
                ..
            } => {
                write!(f, "qmp[{phase}] {}: {detail}", kind.as_str())?;
                if let Some(command) = command {
                    write!(f, " (command={command})")?;
                }
                if let Some(id) = id {
                    write!(f, " (id={id})")?;
                }
                Ok(())
            }
            Error::Timeout { phase, waited_ms } => {
                write!(f, "timeout after {waited_ms} ms during {phase}")
            }
            Error::Cancelled { phase } => write!(f, "cancelled during {phase}"),
            Error::Lock { message } => write!(f, "runtime lock: {message}"),
            Error::Policy { message } => write!(f, "approval policy: {message}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    /// 报告依赖 `code()` 与 `is_ambiguous()` 的稳定语义；这里锁定它们，
    /// 避免以后有人把"已发出未确认"并入普通失败而使上层误重试。
    #[test]
    fn ambiguous_only_for_sent_unacknowledged() {
        let sent = Error::qmp(
            "query-status",
            QmpFail::SentUnacknowledged,
            Some("query-status"),
            Some("1"),
            "eof",
        );
        assert_eq!(sent.code(), "qmp_sent_unacknowledged");
        assert!(sent.is_ambiguous());
        let unsent = Error::qmp(
            "query-status",
            QmpFail::NotSent,
            Some("query-status"),
            None,
            "closed",
        );
        assert_eq!(unsent.code(), "qmp_not_sent");
        assert!(!unsent.is_ambiguous());
        assert_eq!(QmpFail::CommandRejected.as_str(), "command_rejected");
    }
}
