// @author kongweiguang
//! 统一错误类型：保留"请求是否真的写进了通道"与"输入闸门拒绝原因"两类语义。
//!
//! 为什么不用 `anyhow`：验收要求区分「未发出（可安全重试）」与「已发出未确认（不可重放）」，
//! 以及区分「用户接管」与「帧过期」。把失败压成一个字符串会丢掉这些差异，上层就会误重试
//! 或把过期帧当成新画面继续点击。错误码与 P09 驱动使用的 `qmp_*` 命名保持一致，
//! 便于 Manager 按同一套分支决定是否重试，而不是解析错误文本。

use std::fmt;

/// 结果别名，避免每个模块重复书写完整类型。
pub type Result<T> = std::result::Result<T, ConsoleError>;

/// QMP 请求的失败类别。决定"能否安全重试"，与错误原因正交。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QmpFail {
    /// 请求没写进通道（会话已作废、写端已关、发送前失败）：重试不会产生重复副作用。
    NotSent,
    /// 请求已写出但没有拿到匹配 id 的回包（超时、EOF、取消）：结果未知，禁止自动重放。
    SentUnacknowledged,
    /// 引擎明确拒绝（`{"error":{...}}`）：已生效判断由调用方按命令语义决定。
    CommandRejected,
    /// 传输层读写失败。
    Transport,
    /// 收到的帧不是合法 QMP JSON、id 不匹配或超出长度上限。
    Malformed,
}

impl QmpFail {
    /// 稳定的机器可读标签，写进证据 JSON 后供主控与后续阶段比对。
    pub fn as_str(self) -> &'static str {
        match self {
            QmpFail::NotSent => "not_sent",
            QmpFail::SentUnacknowledged => "sent_unacknowledged",
            QmpFail::CommandRejected => "command_rejected",
            QmpFail::Transport => "transport",
            QmpFail::Malformed => "malformed",
        }
    }
}

/// 截图链路失败类别。与 QMP 失败分开，是为了让 UI 能区分"引擎没回话"与"回了但内容不可用"。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameFail {
    /// 落盘文件不存在或不可读。
    Missing,
    /// PPM 文件头不合法（magic 不是 P6、maxval 不是 255、字段缺失）。
    HeaderInvalid,
    /// 声明的尺寸或文件体积超过上限。宁可拒绝，也不把它读进内存。
    TooLarge,
    /// 像素数据长度与声明的宽高不一致（截断或多余数据都算）。
    SizeMismatch,
    /// 生成的截图路径逃出了允许目录。
    PathUnsafe,
}

impl FrameFail {
    /// 机器可读标签；改名视为契约变更（测试与证据都依赖它）。
    pub fn as_str(self) -> &'static str {
        match self {
            FrameFail::Missing => "missing",
            FrameFail::HeaderInvalid => "header_invalid",
            FrameFail::TooLarge => "too_large",
            FrameFail::SizeMismatch => "size_mismatch",
            FrameFail::PathUnsafe => "path_unsafe",
        }
    }
}

/// 会话门面拒绝类别。与 QMP/输入错误分开，UI 据此决定是重开窗口、重新截图还是等待状态写回。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubFail {
    /// 当前没有 QMP 控制台会话（QEMU 未启动、阶段切换或已停止）。
    NotAttached,
    /// 调用方的会话代次已经过期；新会话不会复用旧帧与旧坐标。
    StaleSession,
    /// 待处理请求达到上限；调用方应合并输入或稍后重试。
    Busy,
    /// 会话已结束（进程退出或阶段切换）。
    Ended,
    /// 尚未采集到可用帧。
    NoFrame,
    /// 调用方在等待回复期间取消了请求；执行线程会跳过尚未开始的控制。
    Cancelled,
}

impl HubFail {
    /// 机器可读标签；改名视为接入契约变更。
    pub fn as_str(self) -> &'static str {
        match self {
            HubFail::NotAttached => "not_attached",
            HubFail::StaleSession => "stale_session",
            HubFail::Busy => "busy",
            HubFail::Ended => "ended",
            HubFail::NoFrame => "no_frame",
            HubFail::Cancelled => "cancelled",
        }
    }
}

/// 输入被拒绝的原因。前四类属"调用方/环境不满足"，后六类属"闸门主动停止旧输入"。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputFail {
    /// 当前 US 布局无法模拟该字符（中文、输入法字符、控制字符等）。
    Unsupported,
    /// 文本长度或单次事件数量超过显式上限。
    TooLarge,
    /// 空文本：调用方显然算错了内容，静默成功会掩盖缺陷。
    EmptyText,
    /// `query-mice` 报告该机没有绝对指针设备，只能键盘操作。
    NotAbsolutePointer,
    /// 窗口里落在留白（letterbox）区域，来宾没有对应像素。
    OutsideGuestArea,
    /// 未设置视口尺寸，无法把窗口坐标换算成来宾坐标。
    NoViewport,
    /// 还没有采集到帧，或绑定已被失焦/接管丢弃。
    NoFrame,
    /// 目标是旧会话的帧：重绑之后旧坐标一律作废。
    SessionMismatch,
    /// 目标是旧帧：截图之后画面可能已经变了。
    FrameMismatch,
    /// 帧超过新鲜度窗口。
    StaleFrame,
    /// 控制台不再持有焦点（用户切走或窗口失焦）。
    FocusLost,
    /// 当前来源没有写入权（AI 未申请，或写入权已被本地操作收回）。
    NoWriteAuthority,
    /// 用户已接管键鼠。
    TakenOver,
    /// 分批文本被更新的本地输入、接管或调用方超时取消；已发送部分不可重放。
    Cancelled,
    /// 传输已断开，必须先重新绑定。
    SessionDead,
    /// 引擎明确拒绝了输入事件（例如缺输入设备）。与坐标问题分开，避免把设备缺失
    /// 伪装成换算缺陷。
    EngineRejected,
}

impl InputFail {
    /// 机器可读标签；UI 与 MCP 依据它决定提示文案与下一步动作。
    pub fn as_str(self) -> &'static str {
        match self {
            InputFail::Unsupported => "unsupported",
            InputFail::TooLarge => "too_large",
            InputFail::EmptyText => "empty_text",
            InputFail::NotAbsolutePointer => "not_absolute_pointer",
            InputFail::OutsideGuestArea => "outside_guest_area",
            InputFail::NoViewport => "no_viewport",
            InputFail::NoFrame => "no_frame",
            InputFail::SessionMismatch => "session_mismatch",
            InputFail::FrameMismatch => "frame_mismatch",
            InputFail::StaleFrame => "stale_frame",
            InputFail::FocusLost => "focus_lost",
            InputFail::NoWriteAuthority => "no_write_authority",
            InputFail::TakenOver => "taken_over",
            InputFail::Cancelled => "cancelled",
            InputFail::SessionDead => "session_dead",
            InputFail::EngineRejected => "engine_rejected",
        }
    }
}

/// 控制台后端的全部失败。每个变体只带定位所需的最少信息，绝不携带输入正文。
#[derive(Debug, Clone)]
pub enum ConsoleError {
    /// 会话门面拒绝：没有连接、会话代次过期、队列已满或会话已结束。
    /// 这些错误不是引擎协议失败，不能包装成 `qmp_*` 让调用方误以为通道坏了。
    Hub {
        /// 门面拒绝类别。
        kind: HubFail,
        /// 细节说明；不含输入正文。
        detail: String,
    },
    /// 本机 IO 失败（文件、管道）。`context` 标明是在做什么时失败。
    Io {
        /// 失败发生的位置描述。
        context: String,
        /// 底层错误文本；不含用户数据。
        message: String,
    },
    /// 等超时且未发出任何字节（例如 greeting 迟到）。
    Timeout {
        /// 出错的阶段（`handshake` 等）。
        phase: String,
        /// 等了多少毫秒。
        waited_ms: u64,
    },
    /// 绑定/重绑失败：握手没完成，此时没有任何命令作用于引擎。
    Session {
        /// 失败说明。
        detail: String,
    },
    /// QMP 协议/传输失败。保留命令 id 才能定位是哪条请求出的问题。
    Qmp {
        /// 阶段标签（`handshake`/`command`/`write`）。
        phase: String,
        /// 失败类别，决定能否重试。
        kind: QmpFail,
        /// 相关命令名。
        command: Option<String>,
        /// 本次请求的 id。
        id: Option<String>,
        /// 细节说明。
        detail: String,
        /// 是否由等待超时引起（与 `kind` 正交）。
        timed_out: bool,
    },
    /// 截图链路失败（文件、头、尺寸、路径）。
    Frame {
        /// 失败类别。
        kind: FrameFail,
        /// 细节说明。
        detail: String,
    },
    /// 输入被拒绝。`sent` 表示拒绝前是否已经写出去一部分事件。
    Input {
        /// 拒绝原因。
        kind: InputFail,
        /// 是否已有事件写进通道。
        sent: bool,
        /// 细节说明；不含输入正文。
        detail: String,
    },
}

impl ConsoleError {
    /// `io` 构造：保留调用点语境，便于定位是哪个文件或管道。
    pub fn io(context: impl Into<String>, err: &std::io::Error) -> Self {
        ConsoleError::Io {
            context: context.into(),
            message: err.to_string(),
        }
    }

    /// 统一的 QMP 失败构造，保证 phase/kind/command/id 四项齐全。
    pub fn qmp(
        phase: impl Into<String>,
        kind: QmpFail,
        command: Option<&str>,
        id: Option<&str>,
        detail: impl Into<String>,
    ) -> Self {
        ConsoleError::Qmp {
            phase: phase.into(),
            kind,
            command: command.map(str::to_owned),
            id: id.map(str::to_owned),
            detail: detail.into(),
            timed_out: false,
        }
    }

    /// 已发出但没等到回包：`timed_out` 为真，让报告把"超时"与"连接断开"分开。
    pub fn qmp_timeout(
        phase: impl Into<String>,
        command: Option<&str>,
        id: Option<&str>,
        detail: impl Into<String>,
    ) -> Self {
        ConsoleError::Qmp {
            phase: phase.into(),
            kind: QmpFail::SentUnacknowledged,
            command: command.map(str::to_owned),
            id: id.map(str::to_owned),
            detail: detail.into(),
            timed_out: true,
        }
    }

    /// 截图失败构造：把 `FrameFail` 与人类可读细节放在一起，报告层直接引用。
    pub fn frame(kind: FrameFail, detail: impl Into<String>) -> Self {
        ConsoleError::Frame {
            kind,
            detail: detail.into(),
        }
    }

    /// 输入拒绝构造。`sent` 必须如实填写：上层据此决定是否需要补发抬起事件。
    pub fn input(kind: InputFail, sent: bool, detail: impl Into<String>) -> Self {
        ConsoleError::Input {
            kind,
            sent,
            detail: detail.into(),
        }
    }

    /// 会话门面拒绝构造；它不表示 QMP 请求已经写出。
    pub fn hub(kind: HubFail, detail: impl Into<String>) -> Self {
        ConsoleError::Hub {
            kind,
            detail: detail.into(),
        }
    }

    /// 机器可读错误码。测试、证据 JSON 与上层分支都依赖它，改名视为契约变更。
    pub fn code(&self) -> &'static str {
        match self {
            ConsoleError::Hub { kind, .. } => match kind {
                HubFail::NotAttached => "console_not_attached",
                HubFail::StaleSession => "console_stale_session",
                HubFail::Busy => "console_busy",
                HubFail::Ended => "console_ended",
                HubFail::NoFrame => "console_no_frame",
                HubFail::Cancelled => "console_cancelled",
            },
            ConsoleError::Io { .. } => "io",
            ConsoleError::Timeout { .. } => "timeout",
            ConsoleError::Session { .. } => "session_bind",
            ConsoleError::Qmp { kind, .. } => match kind {
                QmpFail::NotSent => "qmp_not_sent",
                QmpFail::SentUnacknowledged => "qmp_sent_unacknowledged",
                QmpFail::CommandRejected => "qmp_command_rejected",
                QmpFail::Transport => "qmp_transport",
                QmpFail::Malformed => "qmp_malformed",
            },
            ConsoleError::Frame { kind, .. } => match kind {
                FrameFail::Missing => "frame_missing",
                FrameFail::HeaderInvalid => "frame_header_invalid",
                FrameFail::TooLarge => "frame_too_large",
                FrameFail::SizeMismatch => "frame_size_mismatch",
                FrameFail::PathUnsafe => "frame_path_unsafe",
            },
            ConsoleError::Input { kind, .. } => match kind {
                InputFail::Unsupported => "input_unsupported",
                InputFail::TooLarge => "input_too_large",
                InputFail::EmptyText => "input_empty_text",
                InputFail::NotAbsolutePointer => "pointer_not_absolute",
                InputFail::OutsideGuestArea => "pointer_outside_guest_area",
                InputFail::NoViewport => "input_no_viewport",
                InputFail::NoFrame => "input_no_frame",
                InputFail::SessionMismatch => "input_session_mismatch",
                InputFail::FrameMismatch => "input_frame_mismatch",
                InputFail::StaleFrame => "input_stale_frame",
                InputFail::FocusLost => "input_focus_lost",
                InputFail::NoWriteAuthority => "input_no_write_authority",
                InputFail::TakenOver => "input_taken_over",
                InputFail::Cancelled => "input_cancelled",
                InputFail::SessionDead => "input_session_dead",
                InputFail::EngineRejected => "input_engine_rejected",
            },
        }
    }

    /// `true` 表示失败发生在请求写出之后：调用方不得自动重放该命令。
    pub fn is_ambiguous(&self) -> bool {
        matches!(
            self,
            ConsoleError::Qmp {
                kind: QmpFail::SentUnacknowledged,
                ..
            } | ConsoleError::Input { sent: true, .. }
        )
    }

    /// `true` 表示引擎明确拒绝了命令（例如不支持 `screendump` 的 device 参数）。
    /// 这类失败可以安全地换一种受控参数重试一次，不会重复副作用。
    pub fn is_command_rejected(&self) -> bool {
        matches!(
            self,
            ConsoleError::Qmp {
                kind: QmpFail::CommandRejected,
                ..
            }
        )
    }

    /// `true` 表示等超时了（握手或回包），与"立即失败"区分。
    pub fn is_timeout(&self) -> bool {
        matches!(
            self,
            ConsoleError::Timeout { .. }
                | ConsoleError::Qmp {
                    timed_out: true,
                    ..
                }
        )
    }

    /// `true` 表示会话已经不可再用，必须重绑；闸门据此拒绝后续输入。
    pub fn is_session_dead(&self) -> bool {
        matches!(
            self,
            ConsoleError::Qmp {
                kind: QmpFail::NotSent | QmpFail::SentUnacknowledged | QmpFail::Transport,
                ..
            } | ConsoleError::Input {
                kind: InputFail::SessionDead,
                ..
            }
        )
    }
}

impl fmt::Display for ConsoleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConsoleError::Hub { kind, detail } => {
                write!(f, "console {}: {detail}", kind.as_str())
            }
            ConsoleError::Io { context, message } => write!(f, "io: {context}: {message}"),
            ConsoleError::Timeout { phase, waited_ms } => {
                write!(f, "timeout after {waited_ms} ms during {phase}")
            }
            ConsoleError::Session { detail } => write!(f, "session: {detail}"),
            ConsoleError::Qmp {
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
            ConsoleError::Frame { kind, detail } => {
                write!(f, "frame {}: {detail}", kind.as_str())
            }
            ConsoleError::Input { kind, sent, detail } => {
                write!(f, "input {} (sent={sent}): {detail}", kind.as_str())
            }
        }
    }
}

impl std::error::Error for ConsoleError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// 上层靠 `is_ambiguous` 决定能否重试，靠 `is_session_dead` 决定是否重绑；
    /// 这两个判定的边界一旦漂移，就会出现"重复点击"或"对死会话继续打字"。
    #[test]
    fn ambiguous_and_dead_classification_is_stable() {
        let sent = ConsoleError::qmp(
            "capture",
            QmpFail::SentUnacknowledged,
            Some("screendump"),
            Some("1"),
            "eof",
        );
        assert_eq!(sent.code(), "qmp_sent_unacknowledged");
        assert!(sent.is_ambiguous());
        assert!(sent.is_session_dead());

        let unsent = ConsoleError::qmp(
            "capture",
            QmpFail::NotSent,
            Some("screendump"),
            None,
            "closed",
        );
        assert_eq!(unsent.code(), "qmp_not_sent");
        assert!(!unsent.is_ambiguous());
        assert!(unsent.is_session_dead());

        let rejected = ConsoleError::qmp(
            "input",
            QmpFail::CommandRejected,
            Some("input-send-event"),
            Some("2"),
            "GenericError: no such device",
        );
        assert!(!rejected.is_ambiguous());
        assert!(!rejected.is_session_dead());

        let gate = ConsoleError::input(InputFail::StaleFrame, false, "age 900 ms");
        assert_eq!(gate.code(), "input_stale_frame");
        assert!(!gate.is_session_dead());

        let cancelled = ConsoleError::input(InputFail::Cancelled, true, "local input");
        assert_eq!(cancelled.code(), "input_cancelled");
        assert!(cancelled.is_ambiguous());
        assert!(!cancelled.is_session_dead());

        let dead_input = ConsoleError::input(InputFail::SessionDead, true, "gone");
        assert!(dead_input.is_session_dead());
    }

    /// 截图错误码必须逐个可读，避免出现"所有截图失败都长一样"。
    #[test]
    fn frame_codes_are_distinct() {
        let codes = [
            FrameFail::Missing,
            FrameFail::HeaderInvalid,
            FrameFail::TooLarge,
            FrameFail::SizeMismatch,
            FrameFail::PathUnsafe,
        ]
        .map(|kind| ConsoleError::frame(kind, "x").code());
        let mut sorted = codes.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), codes.len());
    }
}
