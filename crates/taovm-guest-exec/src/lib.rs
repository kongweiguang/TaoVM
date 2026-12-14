// @author kongweiguang
//! 来宾命令与终端生命周期的规则层。
//!
//! 这一层回答的是「什么样的来宾命令请求可以接受、它经过了哪些状态、输出怎么
//! 截断、什么时候必须停止、旧连接还能不能继续操作、日志里留下什么」，而不是
//! 「怎么把命令送到来宾」。传输是已有的 P12 认证会话（`guest-protocol` 的
//! `Data` 帧），派生进程只发生在来宾侧的 `taovm-tools`。
//!
//! 三条不可让步的约束决定了这里的形状：
//! 1. **没有宿主任意命令入口。** 本 crate 不含 `std::process`、不打开套接字；
//!    宿主侧只有 [`plane::ExecPlane`] 这样的排队与状态机。可执行性只存在于
//!    来宾侧的可注入端口 [`guest::ProcessRunner`]，宿主进程里没有任何实现。
//! 2. **请求是结构化的。** 程序与参数分离，从不拼接字符串交给 shell；参数中
//!    的提权程序与 shell 解释器在策略层拒绝，避免把「一条结构化命令」重新变成
//!    「任意脚本」。
//! 3. **旧连接不能操作新终端。** 每个终端都绑定 [`request::ExecFence`]
//!    （P12 会话标识 + 宿主权威代次）。重连会取代旧一代的终端，迟到的确认、
//!    输出与取消都得到稳定拒绝码，而不是被当作当前会话的事实。
//!
//! 时间与随机性都由调用方注入（`now_ms`、`Uuid::new_v4`），使状态机可以在
//! 单进程内确定性验证：测试不需要真的等待超时，也不需要真的运行命令。

#![forbid(unsafe_code)]

pub mod audit;
pub mod encoding;
pub mod error;
pub mod guest;
pub mod plane;
pub mod policy;
pub mod request;
#[cfg(any(test, feature = "test-runner"))]
pub mod scripted;
pub mod terminal;

pub use audit::{AuditEntry, AuditLog, redact_args, redact_value};
pub use encoding::Utf8Carry;
pub use error::ExecError;
pub use guest::{GuestExecHost, GuestProcess, ProcessRunner, RunnerError};
pub use plane::{ExecPlane, ExecPlaneSnapshot};
pub use policy::{ExecPlan, ExecPolicy};
pub use request::{
    ExecAck, ExecAction, ExecActionKind, ExecDirective, ExecFence, ExecMode, ExecPoll, ExecRequest,
    ExecStopReason, OutputChunk, OutputPage, OutputStream, StartSpec, TerminalEvent, decode_poll,
    encode_poll, escaped_char_len, escaped_len, is_exec_frame,
};
pub use terminal::{Terminal, TerminalPhase, TerminalView};

/// 审计与视图里允许出现的最长命令片段（字符数）。
///
/// 取 64 是因为它足够让用户认出「哪条命令」，又不会把长令牌、长 URL 或整段
/// 脚本复制进 UI、MCP 应答与诊断包。超长部分用单字符省略号截断，不保留长度，
/// 避免通过长度侧信道推断原值。
pub const MAX_DISPLAY_CHARS: usize = 64;
