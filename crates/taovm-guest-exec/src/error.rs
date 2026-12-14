// @author kongweiguang
//! 稳定错误码。
//!
//! 错误码是线上契约（宿主回执、MCP 应答、界面阻断提示共用），因此每个变体
//! 只携带**已经过形状校验**的短值：不做 `format!` 拼接用户输入，也不把路径、
//! 参数或环境变量值带进消息。原因很简单：这些码会进入日志、诊断包与 AI 的
//! 上下文中，一旦拼接原始参数，脱敏就失去了唯一入口。

use thiserror::Error;

/// 稳定原因码常量；与 [`ExecError::code`] 一一对应。
pub mod codes {
    /// 请求形状或字段越界。
    pub const INVALID_REQUEST: &str = "exec_invalid_request";
    /// 程序不在允许列表内（默认列表为空，等于拒绝一切）。
    pub const PROGRAM_NOT_ALLOWED: &str = "exec_program_not_allowed";
    /// 请求了提权程序。
    pub const ELEVATION_DENIED: &str = "exec_elevation_denied";
    /// 请求了 shell 解释器但策略未放行。
    pub const SHELL_DENIED: &str = "exec_shell_denied";
    /// 环境变量名不在允许范围（含加载器变量）。
    pub const ENV_DENIED: &str = "exec_env_denied";
    /// 并发终端数超限。
    pub const TOO_MANY_TERMINALS: &str = "exec_too_many_terminals";
    /// 未知终端（已结束、已被取代或从未存在）。
    pub const UNKNOWN_TERMINAL: &str = "exec_unknown_terminal";
    /// 终端已结束，不再接受输出或输入。
    pub const TERMINAL_FINISHED: &str = "exec_terminal_finished";
    /// 终端不接受输入（一次性命令或 stdin 已关闭）。
    pub const INPUT_NOT_ACCEPTED: &str = "exec_input_not_accepted";
    /// stdin 累计字节超限。
    pub const STDIN_LIMIT_EXCEEDED: &str = "exec_stdin_limit_exceeded";
    /// 输出累计字节超限。
    pub const OUTPUT_LIMIT_EXCEEDED: &str = "exec_output_limit_exceeded";
    /// 输出序号不连续。
    pub const SEQUENCE_GAP: &str = "exec_sequence_gap";
    /// 代次低于当前绑定代次（宿主回滚或旧运行）。
    pub const STALE_GENERATION: &str = "exec_stale_generation";
    /// 会话已被新连接取代。
    pub const SESSION_SUPERSEDED: &str = "exec_session_superseded";
    /// 用户已接管，AI 不再能提交或写入。
    pub const USER_TAKEOVER: &str = "exec_user_takeover";
    /// 没有已认证的会话绑定。
    pub const NOT_CONNECTED: &str = "exec_not_connected";
    /// 状态机不接受该转换或该动作。
    pub const INVALID_STATE: &str = "exec_invalid_state";
    /// 来宾执行器拒绝或失败。
    pub const RUNNER_FAILED: &str = "exec_runner_failed";
    /// 来宾执行器拒绝该程序（与宿主策略不一致时的第二道闸）。
    pub const RUNNER_NOT_ALLOWED: &str = "exec_runner_not_allowed";
    /// 请求在排队阶段就超时（来宾从未确认开始）。
    pub const NOT_STARTED: &str = "exec_not_started";
    /// 运行超时。
    pub const TIMEOUT: &str = "exec_timeout";
    /// 被宿主取消/关闭。
    pub const CANCELLED: &str = "exec_cancelled";
    /// 输出被截断。
    pub const TRUNCATED: &str = "exec_truncated";
    /// 终端属于另一个调用方；只能观察，不能写入/关闭/取消。
    pub const NOT_OWNER: &str = "exec_not_owner";
    /// 来宾没有协商命令能力（不是命令失败，是能力缺失）。
    pub const CAPABILITY_MISSING: &str = "exec_capability_missing";
}

/// 规则层错误。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExecError {
    /// 请求形状不合法；`reason` 是静态短句，不含请求内容。
    #[error("invalid exec request: {reason}")]
    InvalidRequest {
        /// 静态原因。
        reason: &'static str,
    },
    /// 程序不在允许列表内；`program` 已由形状校验限制为短 ASCII。
    #[error("program is not allowed: {program}")]
    ProgramNotAllowed {
        /// 被拒的程序名（已校验形状，非原始整行）。
        program: String,
    },
    /// 提权程序。
    #[error("privilege escalation is not available: {program}")]
    ElevationDenied {
        /// 被拒的程序名。
        program: String,
    },
    /// shell 解释器未被策略放行。
    #[error("shell interpreters require an explicit policy: {program}")]
    ShellDenied {
        /// 被拒的程序名。
        program: String,
    },
    /// 环境变量名被拒。
    #[error("environment variable is not allowed: {name}")]
    EnvDenied {
        /// 变量名（已校验字符集）。
        name: String,
    },
    /// 并发终端超限。
    #[error("too many terminals: limit is {limit}")]
    TooManyTerminals {
        /// 策略上限。
        limit: usize,
    },
    /// 未知终端。
    #[error("unknown terminal")]
    UnknownTerminal,
    /// 终端已结束。
    #[error("terminal has already finished")]
    TerminalFinished,
    /// 终端不接受输入。
    #[error("terminal does not accept input")]
    InputNotAccepted,
    /// stdin 超限。
    #[error("stdin limit exceeded: limit is {limit} bytes")]
    StdinLimitExceeded {
        /// 策略上限。
        limit: usize,
    },
    /// 输出超限。
    #[error("output limit exceeded: limit is {limit} bytes")]
    OutputLimitExceeded {
        /// 上限。
        limit: u64,
    },
    /// 输出序号不连续。
    #[error("output sequence gap")]
    SequenceGap,
    /// 代次过旧。
    #[error("session generation is stale")]
    StaleGeneration,
    /// 会话被取代。
    #[error("session was superseded by a new connection")]
    SessionSuperseded,
    /// 用户接管。
    #[error("user has taken over control")]
    UserTakeover,
    /// 终端属于另一个调用方。
    #[error("terminal belongs to another client")]
    NotOwner,
    /// 未连接。
    #[error("no authenticated session is bound")]
    NotConnected,
    /// 状态不允许。
    #[error("invalid exec state: {reason}")]
    InvalidState {
        /// 静态原因。
        reason: &'static str,
    },
    /// 来宾执行器失败。
    #[error("guest runner failed: {reason}")]
    RunnerFailed {
        /// 静态原因。
        reason: &'static str,
    },
    /// 来宾执行器拒绝该程序。
    #[error("guest runner refused the program: {reason}")]
    RunnerNotAllowed {
        /// 静态原因。
        reason: &'static str,
    },
}

impl ExecError {
    /// 稳定原因码；调用方用它映射到用户可见阻断，不解析 `Display` 文本。
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest { .. } => codes::INVALID_REQUEST,
            Self::ProgramNotAllowed { .. } => codes::PROGRAM_NOT_ALLOWED,
            Self::ElevationDenied { .. } => codes::ELEVATION_DENIED,
            Self::ShellDenied { .. } => codes::SHELL_DENIED,
            Self::EnvDenied { .. } => codes::ENV_DENIED,
            Self::TooManyTerminals { .. } => codes::TOO_MANY_TERMINALS,
            Self::UnknownTerminal => codes::UNKNOWN_TERMINAL,
            Self::TerminalFinished => codes::TERMINAL_FINISHED,
            Self::InputNotAccepted => codes::INPUT_NOT_ACCEPTED,
            Self::StdinLimitExceeded { .. } => codes::STDIN_LIMIT_EXCEEDED,
            Self::OutputLimitExceeded { .. } => codes::OUTPUT_LIMIT_EXCEEDED,
            Self::SequenceGap => codes::SEQUENCE_GAP,
            Self::StaleGeneration => codes::STALE_GENERATION,
            Self::SessionSuperseded => codes::SESSION_SUPERSEDED,
            Self::UserTakeover => codes::USER_TAKEOVER,
            Self::NotOwner => codes::NOT_OWNER,
            Self::NotConnected => codes::NOT_CONNECTED,
            Self::InvalidState { .. } => codes::INVALID_STATE,
            Self::RunnerFailed { .. } => codes::RUNNER_FAILED,
            Self::RunnerNotAllowed { .. } => codes::RUNNER_NOT_ALLOWED,
        }
    }

    /// 面向用户的下一步动作；与错误码一起展示，避免只给一个代号。
    ///
    /// 这里刻意给出“改哪里”而不是“重试”：提权、shell、环境变量与允许列表
    /// 都是配置事实，盲目重试不会改变结果。
    pub fn user_action(&self) -> &'static str {
        match self {
            Self::InvalidRequest { .. } => {
                "按结构化请求提供程序、参数与可选工作目录；不要传整行命令"
            }
            Self::ProgramNotAllowed { .. } => {
                "在来宾工具的 exec 允许列表中加入该程序后重新连接受理"
            }
            Self::ElevationDenied { .. } => {
                "TaoVM 不代为提权；需要系统授权的操作由用户在来宾里完成"
            }
            Self::ShellDenied { .. } => {
                "改用结构化程序与参数；确需 shell 时由用户在来宾工具中显式开启 allow_shell_interpreters"
            }
            Self::EnvDenied { .. } => "只请求来宾已存在且未被禁用的环境变量名",
            Self::TooManyTerminals { .. } => "先关闭已结束或不再使用的终端，再提交新请求",
            Self::UnknownTerminal => "重新读取终端列表；旧终端不会在新会话里恢复",
            Self::TerminalFinished => "读取该终端的最终状态与输出，不要继续写入",
            Self::InputNotAccepted => "一次性命令不接受输入；需要交互时创建终端模式",
            Self::StdinLimitExceeded { .. } => "把输入拆成多次，或检查是否把大文件写进 stdin",
            Self::OutputLimitExceeded { .. } => "收窄输出（过滤、分段读取）后重新执行",
            Self::SequenceGap => "重建会话；输出分块丢失时不能继续拼接",
            Self::StaleGeneration | Self::SessionSuperseded => {
                "重新建立连接；旧一代终端的动作不会再被接受"
            }
            Self::UserTakeover => "用户已接管，恢复后由用户决定是否继续",
            Self::NotOwner => "终端只允许创建它的客户端写入或关闭；其他客户端可以只读观察",
            Self::NotConnected => "先完成 Tools 配对并等待会话建立",
            Self::InvalidState { .. } => "读取状态后再操作；状态机不接受该转换",
            Self::RunnerFailed { .. } => "查看来宾侧错误与目标程序是否存在",
            Self::RunnerNotAllowed { .. } => "让宿主与来宾使用同一份允许列表",
        }
    }

    /// 是否属于“旧一代/旧会话”的拒绝。
    ///
    /// 适配器用它把拒绝与真正的失败分开：旧代次的拒绝是预期结果，不应计入
    /// “最近错误”，否则一次正常重连就会在界面上留下一个红色失败。
    pub fn is_stale_rejection(&self) -> bool {
        matches!(
            self,
            Self::StaleGeneration | Self::SessionSuperseded | Self::UnknownTerminal
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 每个错误码都必须唯一且带 `exec_` 前缀：它们会出现在 MCP 应答与诊断里，
    /// 前缀让调用方能把来宾执行错误与其他通道错误分开。
    #[test]
    fn codes_are_unique_and_prefixed() {
        let errors = [
            ExecError::InvalidRequest { reason: "x" },
            ExecError::ProgramNotAllowed {
                program: "x".to_owned(),
            },
            ExecError::ElevationDenied {
                program: "sudo".to_owned(),
            },
            ExecError::ShellDenied {
                program: "sh".to_owned(),
            },
            ExecError::EnvDenied {
                name: "LD_PRELOAD".to_owned(),
            },
            ExecError::TooManyTerminals { limit: 1 },
            ExecError::UnknownTerminal,
            ExecError::TerminalFinished,
            ExecError::InputNotAccepted,
            ExecError::StdinLimitExceeded { limit: 1 },
            ExecError::OutputLimitExceeded { limit: 1 },
            ExecError::SequenceGap,
            ExecError::StaleGeneration,
            ExecError::SessionSuperseded,
            ExecError::UserTakeover,
            ExecError::NotOwner,
            ExecError::NotConnected,
            ExecError::InvalidState { reason: "x" },
            ExecError::RunnerFailed { reason: "x" },
            ExecError::RunnerNotAllowed { reason: "x" },
        ];
        let mut codes: Vec<&'static str> = errors.iter().map(ExecError::code).collect();
        codes.sort_unstable();
        let unique = codes.len();
        codes.dedup();
        assert_eq!(codes.len(), unique, "duplicate reason code");
        for code in codes {
            assert!(code.starts_with("exec_"), "{code}");
        }
        for error in &errors {
            assert!(!error.user_action().is_empty(), "{error:?}");
        }
    }

    /// 旧代次/旧会话的拒绝是预期结果，不能被当成需要用户处理的失败。
    #[test]
    fn stale_rejections_are_classified() {
        assert!(ExecError::StaleGeneration.is_stale_rejection());
        assert!(ExecError::SessionSuperseded.is_stale_rejection());
        assert!(ExecError::UnknownTerminal.is_stale_rejection());
        assert!(!ExecError::RunnerFailed { reason: "x" }.is_stale_rejection());
        assert!(!ExecError::UserTakeover.is_stale_rejection());
        assert!(!ExecError::NotOwner.is_stale_rejection());
    }
}
