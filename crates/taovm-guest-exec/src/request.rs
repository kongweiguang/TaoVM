// @author kongweiguang
//! 数据面 DTO：结构化请求、动作、确认、事件与轮询帧。
//!
//! 所有类型都 `deny_unknown_fields`：这个数据面能派生进程与写 stdin，多一个
//! 被静默忽略的字段就意味着两端对“这条请求到底要做什么”理解不一致。字段名
//! 与错误码是线上契约，变更必须同步对接文档。
//!
//! 交换形状沿用已有的 P12 数据面：来宾发起一次请求、宿主回一次应答。执行面
//! 因此和文本同步一样是**来宾轮询驱动**的——宿主不能凭空往一条认证连接里塞帧，
//! 它只能把待执行的动作挂在队列上，等下一次 [`ExecPoll`]。

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ExecError;
use crate::policy::ExecPlan;

/// 执行模式。
///
/// 一次性命令在开始后立即关闭 stdin 并等到退出；终端模式保留 stdin，允许
/// `terminal_write` 继续写入。两种模式共用同一套限额与状态机，区别只在输入面，
/// 这样不会出现“一次性命令意外卡在读 stdin”的死锁。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecMode {
    /// 一次性命令：开始后关闭 stdin。
    #[default]
    OneShot,
    /// 交互终端：保留 stdin，直到显式关闭或取消。
    Terminal,
}

/// 输出流。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputStream {
    /// 标准输出。
    Stdout,
    /// 标准错误。
    Stderr,
}

/// 代次围栏：一条终端只属于一个 P12 会话与一个宿主运行代次。
///
/// 两个字段都来自已认证事实（宿主的 `SessionDataContext`、来宾的 `GuestSession`），
/// 不接受任何自报值。重连产生新 `session_id`，重启产生新 `host_generation`；
/// 任一不同就说明“上一代”，旧终端的动作必须被拒。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ExecFence {
    /// P12 会话标识。
    pub session_id: Uuid,
    /// 宿主权威运行代次（从 1 开始）。
    pub host_generation: u64,
}

impl ExecFence {
    /// 用已认证事实构造围栏；空会话标识或 0 代次没有语义，直接拒绝。
    pub fn new(session_id: Uuid, host_generation: u64) -> Result<Self, ExecError> {
        if session_id.is_nil() {
            return Err(ExecError::InvalidRequest {
                reason: "session id must not be nil",
            });
        }
        if host_generation == 0 {
            return Err(ExecError::InvalidRequest {
                reason: "host generation must be at least 1",
            });
        }
        Ok(Self {
            session_id,
            host_generation,
        })
    }
}

/// 宿主接受的执行请求（结构化，不经过 shell）。
///
/// `request_id` 是可选幂等键：宿主在一次重试里看到同一个值就返回已有终端，
/// 不会派生第二个进程。缺省时宿主生成新的终端标识。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ExecRequest {
    /// 幂等键（可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Uuid>,
    /// 程序名或绝对路径。
    pub program: String,
    /// 参数列表；逐项传给子进程，不做 shell 展开。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// 工作目录（必须是绝对路径）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// 允许透传的来宾环境变量**名**；值永不上线。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    /// 超时毫秒数；缺省用策略默认值。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// 输出字节上限；缺省用策略上限。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<u64>,
    /// 人类可读标签，只用于审计与展示（不参与执行）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// 执行模式。
    #[serde(default)]
    pub mode: ExecMode,
}

/// 开始一个终端时交给来宾执行器的规格（已按策略归一化）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct StartSpec {
    /// 终端标识；由宿主生成，后续所有动作与事件都绑定它。
    pub terminal: Uuid,
    /// 归一化后的请求。
    pub plan: ExecPlan,
}

/// 停止原因；进入审计与稳定码，不参与信任判断。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecStopReason {
    /// 调用方取消。
    Cancelled,
    /// 调用方关闭终端。
    Closed,
    /// 超时。
    Timeout,
    /// 用户接管。
    Takeover,
    /// 输出上限。
    OutputLimit,
    /// 旧会话被取代。
    Superseded,
}

impl ExecStopReason {
    /// 结束后写入终端的稳定码。
    pub fn code(self) -> &'static str {
        match self {
            Self::Cancelled => crate::error::codes::CANCELLED,
            Self::Closed => crate::error::codes::CANCELLED,
            Self::Timeout => crate::error::codes::TIMEOUT,
            Self::Takeover => crate::error::codes::USER_TAKEOVER,
            Self::OutputLimit => crate::error::codes::OUTPUT_LIMIT_EXCEEDED,
            Self::Superseded => crate::error::codes::SESSION_SUPERSEDED,
        }
    }
}

/// 宿主 → 来宾的动作内容。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecActionKind {
    /// 派生进程。
    Start {
        /// 执行规格。
        spec: StartSpec,
    },
    /// 写入 stdin。
    Write {
        /// 已校验长度与编码的文本。
        data: String,
    },
    /// 关闭 stdin（不发信号，进程自行结束）。
    CloseInput,
    /// 终止终端。
    Cancel {
        /// 停止原因。
        reason: ExecStopReason,
    },
}

/// 带序号的动作；`seq` 用于确认配对与幂等重放。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ExecAction {
    /// 单调动作序号（每个会话内递增）。
    pub seq: u64,
    /// 目标终端。
    pub terminal: Uuid,
    /// 动作内容。
    pub kind: ExecActionKind,
}

/// 来宾对上一个动作的确认。
///
/// 只有确认才能让宿主把终端从「已派发」推进到「运行中」：宿主不能因为“帧写出去了”
/// 就宣称命令已开始。`action_seq` 让迟到/重复的确认变成无副作用的空操作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecAck {
    /// 动作已执行。
    Applied {
        /// 目标终端。
        terminal: Uuid,
        /// 被确认的动作序号。
        action_seq: u64,
    },
    /// 动作被拒绝；`code` 是来宾侧稳定原因。
    Rejected {
        /// 目标终端。
        terminal: Uuid,
        /// 被拒绝的动作序号。
        action_seq: u64,
        /// 稳定原因码。
        code: String,
    },
}

/// 来宾 → 宿主的终端事件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum TerminalEvent {
    /// 一段输出。
    Output {
        /// 终端。
        terminal: Uuid,
        /// 每个终端内单调递增的序号，从 1 开始。
        seq: u64,
        /// 来源流。
        stream: OutputStream,
        /// UTF-8 文本；非法字节已在来宾侧替换。
        data: String,
        /// 这一段是否因上限被截断。
        #[serde(default)]
        truncated: bool,
    },
    /// 进程结束。
    Exited {
        /// 终端。
        terminal: Uuid,
        /// 序号。
        seq: u64,
        /// 退出码；被信号结束时为空。
        #[serde(default)]
        exit_code: Option<i32>,
        /// 输出是否被截断。
        #[serde(default)]
        truncated: bool,
        /// 是否因超时被来宾侧终止。
        #[serde(default)]
        timed_out: bool,
    },
    /// 来宾侧失败（无法派生、管道错误等）。
    Failed {
        /// 终端。
        terminal: Uuid,
        /// 序号。
        seq: u64,
        /// 稳定原因码。
        code: String,
    },
}

impl TerminalEvent {
    /// 事件所属终端。
    pub fn terminal(&self) -> Uuid {
        match self {
            Self::Output { terminal, .. }
            | Self::Exited { terminal, .. }
            | Self::Failed { terminal, .. } => *terminal,
        }
    }

    /// 事件序号。
    pub fn seq(&self) -> u64 {
        match self {
            Self::Output { seq, .. } | Self::Exited { seq, .. } | Self::Failed { seq, .. } => *seq,
        }
    }
}

/// 来宾的一次轮询：报告一个动作确认与一个事件，并取回下一个动作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct ExecPoll {
    /// 来宾自己视角的围栏；宿主必须与已认证会话一致，否则拒绝。
    pub fence: ExecFence,
    /// 上一个动作的确认（可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack: Option<ExecAck>,
    /// 一个终端事件（可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<TerminalEvent>,
}

/// 宿主 → 来宾的应答。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ExecDirective {
    /// 下一个动作。
    ExecAction {
        /// 动作。
        action: ExecAction,
    },
    /// 当前没有待办。
    ExecIdle,
    /// 拒绝这次轮询；`code` 是宿主侧稳定原因。
    ExecError {
        /// 稳定原因码。
        code: String,
    },
}

/// 一段被接受的输出。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct OutputChunk {
    /// 分块序号。
    pub seq: u64,
    /// 来源流。
    pub stream: OutputStream,
    /// UTF-8 文本。
    pub data: String,
}

/// 增量读取结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct OutputPage {
    /// 终端标识。
    pub terminal: Uuid,
    /// 本次返回的分块（按序号升序）。
    pub chunks: Vec<OutputChunk>,
    /// 下一次读取应使用的游标。
    pub next_seq: u64,
    /// 终端是否已结束（后续不会再有输出）。
    pub finished: bool,
    /// 输出是否因上限被截断。
    pub truncated: bool,
}

/// 来宾执行请求的线上类型名。
///
/// 数据面靠 `type` 前缀路由：执行帧必须以 `exec_` 开头，文本/文件帧没有这个
/// 前缀。这样宿主不需要“先试着解析执行、失败再当文本”，也不会把一条真实的
/// 文本请求误报成执行错误。
pub const POLL_TYPE: &str = "exec_poll";

/// 数据面里所有执行帧共用的类型前缀。
pub const TYPE_PREFIX: &str = "exec_";

/// 单个执行帧的 JSON 预算（序列化后字节数）。
///
/// 必须低于 P12 的应用数据上限（48 KiB）：同一帧里还有围栏、确认与字段名，
/// 而且 JSON 转义会让控制字符膨胀到 6 字节/字节。留 8 KiB 余量后，最坏情况
/// 下也不会被协议层以 `exec_invalid_request` 拒绝并把整条会话关掉。
pub const PAYLOAD_BUDGET_BYTES: usize = 40 * 1024;

/// 帧信封（围栏 + 确认 + 字段名 + 动作序号）的保守开销。
pub const FRAME_ENVELOPE_BYTES: usize = 512;

/// 估算文本序列化为 JSON 字符串时占用的字节数（不含两侧引号）。
///
/// 与 serde_json 的转义规则一致：`"`、`\`、换行/回车/制表符占 2 字节，其它
/// 控制字符写成 `\u00XX` 占 6 字节，其余按 UTF-8 长度。用它来切分输出，
/// 避免二进制/控制字符密集的输出把帧撑过协议上限。
pub fn escaped_len(text: &str) -> usize {
    text.chars().map(escaped_char_len).sum()
}

/// 单个字符的 JSON 转义长度；与 [`escaped_len`] 同一规则。
pub fn escaped_char_len(ch: char) -> usize {
    match ch {
        '"' | '\\' | '\n' | '\r' | '\t' => 2,
        other if other.is_control() => 6,
        other => other.len_utf8(),
    }
}

/// 编码一次轮询：`ExecPoll` 的字段 + 固定 `type` 标签。
///
/// 拆成显式的编解码而不是给 [`ExecPoll`] 加一个 `type` 字段：加入字段后，每个
/// 构造点都要填一个恒等值，而且要防住“结构体里的 type 与服务端不一致”这类
/// 只有一个正确答案的错误。
pub fn encode_poll(poll: &ExecPoll) -> serde_json::Value {
    let mut value = serde_json::to_value(poll).unwrap_or(serde_json::Value::Null);
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "type".to_owned(),
            serde_json::Value::String(POLL_TYPE.to_owned()),
        );
    }
    value
}

/// 解码一次轮询；类型名不对、缺字段或带未知字段都返回 `None`。
///
/// 返回 `Option` 而不是错误枚举：调用方只需要回答“这是一个合法轮询吗”，
/// 具体拒绝理由由它统一映射到 `exec_invalid_request`。
pub fn decode_poll(value: &serde_json::Value) -> Option<ExecPoll> {
    let object = value.as_object()?;
    if object.get("type")?.as_str()? != POLL_TYPE {
        return None;
    }
    let mut fields = object.clone();
    fields.remove("type");
    serde_json::from_value(serde_json::Value::Object(fields)).ok()
}

/// 载荷是否属于执行数据面（按 `type` 前缀，不要求已能解析）。
pub fn is_exec_frame(value: &serde_json::Value) -> bool {
    value
        .get("type")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|kind| kind.starts_with(TYPE_PREFIX))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod frame_tests {
    use super::*;

    /// 编码解码可往返，且 `type` 标签只在线上出现。
    #[test]
    fn poll_frames_round_trip_with_the_type_tag() {
        let poll = ExecPoll {
            fence: ExecFence::new(Uuid::from_u128(3), 2).unwrap(),
            ack: Some(ExecAck::Applied {
                terminal: Uuid::from_u128(9),
                action_seq: 1,
            }),
            event: None,
        };
        let frame = encode_poll(&poll);
        assert_eq!(frame["type"], POLL_TYPE);
        assert_eq!(decode_poll(&frame).unwrap(), poll);
        assert!(is_exec_frame(&frame));
    }

    /// 类型名不对或带未知字段都不能被当成合法轮询。
    #[test]
    fn malformed_frames_are_rejected() {
        let poll = ExecPoll {
            fence: ExecFence::new(Uuid::from_u128(3), 2).unwrap(),
            ack: None,
            event: None,
        };
        let mut wrong_type = encode_poll(&poll);
        wrong_type["type"] = serde_json::Value::String("poll".to_owned());
        assert!(decode_poll(&wrong_type).is_none());
        assert!(!is_exec_frame(&wrong_type));

        let mut extra = encode_poll(&poll);
        extra["sudo"] = serde_json::Value::Bool(true);
        assert!(decode_poll(&extra).is_none());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 线上形状稳定：动作、确认与事件都以 `type` 区分，字段名与对接文档一致。
    #[test]
    fn wire_shapes_are_stable() {
        let action = ExecDirective::ExecAction {
            action: ExecAction {
                seq: 3,
                terminal: Uuid::from_u128(7),
                kind: ExecActionKind::Start {
                    spec: StartSpec {
                        terminal: Uuid::from_u128(7),
                        plan: ExecPlan {
                            program: "uname".to_owned(),
                            args: vec!["-a".to_owned()],
                            cwd: None,
                            env: Vec::new(),
                            timeout_ms: 5_000,
                            max_output_bytes: 1024,
                            mode: ExecMode::OneShot,
                            label: None,
                        },
                    },
                },
            },
        };
        let json = serde_json::to_value(&action).unwrap();
        assert_eq!(json["type"], "exec_action");
        assert_eq!(json["action"]["kind"]["type"], "start");
        assert_eq!(json["action"]["kind"]["spec"]["plan"]["program"], "uname");
        let decoded: ExecDirective = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, action);

        let poll = ExecPoll {
            fence: ExecFence::new(Uuid::from_u128(1), 4).unwrap(),
            ack: Some(ExecAck::Applied {
                terminal: Uuid::from_u128(7),
                action_seq: 3,
            }),
            event: Some(TerminalEvent::Output {
                terminal: Uuid::from_u128(7),
                seq: 1,
                stream: OutputStream::Stdout,
                data: "ok\n".to_owned(),
                truncated: false,
            }),
        };
        let json = serde_json::to_value(&poll).unwrap();
        assert_eq!(json["ack"]["type"], "applied");
        assert_eq!(json["event"]["type"], "output");
        let decoded: ExecPoll = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, poll);
    }

    /// 未知字段必须拒绝：数据面能派发进程，静默忽略字段等于两端理解不一致。
    #[test]
    fn unknown_fields_are_rejected() {
        let json = serde_json::json!({
            "request_id": null,
            "program": "echo",
            "args": [],
            "cwd": null,
            "env": [],
            "timeout_ms": null,
            "max_output_bytes": null,
            "label": null,
            "mode": "one_shot",
            "sudo": true
        });
        assert!(serde_json::from_value::<ExecRequest>(json).is_err());
    }

    /// 围栏不接受空会话或 0 代次：两者都会让“旧一代”判断失效。
    #[test]
    fn fence_rejects_meaningless_values() {
        assert!(ExecFence::new(Uuid::nil(), 1).is_err());
        assert!(ExecFence::new(Uuid::from_u128(1), 0).is_err());
        assert!(ExecFence::new(Uuid::from_u128(1), 1).is_ok());
    }

    /// 转义长度必须与 serde_json 实际写出的字节数一致，否则“按预算切分”
    /// 只会在真正的控制字符上失败。
    #[test]
    fn escaped_len_matches_serde_json() {
        for sample in [
            "",
            "plain text",
            "a\"b\\c",
            "line\nnext\ttab\r",
            "\u{1}\u{2}\u{7}",
            "中文👋",
        ] {
            let actual = serde_json::to_string(sample).unwrap().len() - 2;
            assert_eq!(escaped_len(sample), actual, "{sample:?}");
        }
    }

    /// 停止原因映射到稳定码；接管与取消必须能区分，界面要给出不同动作。
    #[test]
    fn stop_reasons_map_to_stable_codes() {
        assert_eq!(
            ExecStopReason::Takeover.code(),
            crate::error::codes::USER_TAKEOVER
        );
        assert_ne!(
            ExecStopReason::Cancelled.code(),
            ExecStopReason::Timeout.code()
        );
    }
}
