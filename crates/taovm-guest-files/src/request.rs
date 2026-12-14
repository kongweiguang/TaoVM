// @author kongweiguang
//! 数据面 DTO：有界分块、动作、确认、事件与宿主请求。
//!
//! 所有线上类型都 `deny_unknown_fields`。内容只以 base64 分块进入 JSON 帧，
//! 每块原始字节上限 16 KiB（编码后约 22 KiB，低于 40 KiB 帧预算）。宿主只能
//! 提交根标识与相对路径；绝对路径、宿主本地路径不在任何请求字段里。

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::FileError;
#[cfg(test)]
use crate::error::codes;

/// 单个内容分块的原始字节上限。
pub const MAX_CHUNK_BYTES: usize = 16 * 1024;
/// 单次读取返回的原始字节上限。
pub const MAX_READ_BYTES: usize = 16 * 1024;
/// 目录列举最多返回的条目数（与共享目录一致，保证单帧预算）。
pub const MAX_LIST_ENTRIES: usize = 128;
/// 单个文件最大字节数（4 GiB）。
pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// 同时活跃的上传会话数上限。
pub const MAX_ACTIVE_UPLOADS: usize = 4;
/// 宿主排队操作数上限。
pub const MAX_QUEUED_OPERATIONS: usize = 16;
/// 操作默认超时（毫秒）。
pub const DEFAULT_TIMEOUT_MS: u64 = 15_000;
/// 操作超时上限（毫秒）。
pub const MAX_TIMEOUT_MS: u64 = 60_000;
/// 来宾侧上传会话空闲过期时间（毫秒）。
pub const UPLOAD_TTL_MS: u64 = 120_000;
/// 单帧 JSON 预算（低于 P12 的应用数据上限 48 KiB）。
pub const PAYLOAD_BUDGET_BYTES: usize = 40 * 1024;

/// 帧类型前缀：宿主按前缀把来宾文件帧与文本/共享/执行帧分开。
pub const TYPE_PREFIX: &str = "guest_file_";
/// 来宾轮询帧类型名。
pub const POLL_TYPE: &str = "guest_file_poll";

/// 代次围栏：一次文件操作只属于一条已认证 P12 会话与宿主运行代次。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct FileFence {
    /// P12 会话标识。
    pub session_id: Uuid,
    /// 宿主权威运行代次（从 1 开始）。
    pub host_generation: u64,
}

impl FileFence {
    /// 用已认证事实构造围栏；nil 会话语义无效，0 代次没有意义。
    pub fn new(session_id: Uuid, host_generation: u64) -> Result<Self, FileError> {
        if session_id.is_nil() {
            return Err(FileError::InvalidRequest {
                reason: "session id must not be nil",
            });
        }
        if host_generation == 0 {
            return Err(FileError::InvalidRequest {
                reason: "host generation must be at least 1",
            });
        }
        Ok(Self {
            session_id,
            host_generation,
        })
    }
}

/// 宿主 → 来宾动作类型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileActionKind {
    /// 列举目录一层；`path` 省略表示根本身。
    List {
        /// 来宾授权根标识。
        root: String,
        /// 根内相对目录。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    /// 读取一个已存在文件的有界区间。
    Read {
        /// 来宾授权根标识。
        root: String,
        /// 根内相对文件路径。
        path: String,
        /// 起始字节偏移。
        offset: u64,
        /// 最多读取字节数。
        max_bytes: u32,
    },
    /// 一次性原子写入一个不超过分块上限的文件。
    Write {
        /// 来宾授权根标识。
        root: String,
        /// 目标相对路径。
        path: String,
        /// base64 编码内容。
        data_base64: String,
        /// 是否显式允许覆盖既有普通文件。
        #[serde(default)]
        overwrite: bool,
        /// 可选完整内容 SHA-256（小写/大写十六进制）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_sha256: Option<String>,
    },
    /// 追加一段上传分块；首块创建来宾侧临时文件，完成时校验摘要并原子提交。
    UploadChunk {
        /// 调用方选定的上传会话标识。
        upload_id: Uuid,
        /// 来宾授权根标识。
        root: String,
        /// 目标相对路径。
        path: String,
        /// 期望的当前已接收字节数。
        offset: u64,
        /// base64 编码内容。
        data_base64: String,
        /// 本块是否结束并提交。
        finish: bool,
        /// 是否显式允许覆盖既有普通文件。
        #[serde(default)]
        overwrite: bool,
        /// 结束时的完整内容 SHA-256。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_sha256: Option<String>,
    },
    /// 放弃上传会话并删除临时文件（撤销/取消时由宿主排队）。
    AbortUpload {
        /// 上传会话标识。
        upload_id: Uuid,
    },
    /// 同一授权根内原子移动普通文件。
    Move {
        /// 来宾授权根标识。
        root: String,
        /// 源相对路径。
        from: String,
        /// 目标相对路径。
        to: String,
        /// 是否显式允许覆盖既有目标。
        #[serde(default)]
        overwrite: bool,
    },
}

/// 带动作序号、超时与操作标识的动作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct FileAction {
    /// 单调动作序号。
    pub seq: u64,
    /// 操作标识；上传分块多次动作各自有独立操作标识。
    pub operation: Uuid,
    /// 本动作在来宾侧的相对超时毫秒数。
    pub timeout_ms: u64,
    /// 动作内容。
    pub kind: FileActionKind,
}

/// 来宾对上一个动作的确认。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileAck {
    /// 动作已执行（结果在随后的事件里）。
    Applied {
        /// 操作标识。
        operation: Uuid,
        /// 被确认的动作序号。
        action_seq: u64,
    },
    /// 动作被拒绝；不发结果事件。
    Rejected {
        /// 操作标识。
        operation: Uuid,
        /// 被拒绝的动作序号。
        action_seq: u64,
        /// 稳定原因码。
        code: String,
    },
}

/// 目录条目类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileEntryKind {
    /// 普通文件。
    File,
    /// 目录。
    Directory,
    /// 符号链接/重解析点；只报告不跟随。
    Link,
    /// 其他类型（设备、FIFO 等）。
    Other,
}

impl FileEntryKind {
    /// 稳定字符串名。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
            Self::Link => "link",
            Self::Other => "other",
        }
    }
}

/// 单个目录条目，只含单段名称、类型与大小。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct FileEntry {
    /// 单段名称（UTF-8）。
    pub name: String,
    /// 条目类型。
    pub kind: FileEntryKind,
    /// 普通文件大小；其他类型为 0。
    pub size: u64,
}

/// 成功操作结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileResult {
    /// 目录一层列举。
    Listing {
        /// 条目（目录在前，名称排序）。
        entries: Vec<FileEntry>,
        /// 是否因条目上限被截断。
        truncated: bool,
        /// 非 UTF-8/非法名称被跳过的条数。
        skipped: usize,
    },
    /// 读取区间结果。
    Read {
        /// 实际起始偏移。
        offset: u64,
        /// 下次读取游标。
        next_offset: u64,
        /// 是否到达文件末尾。
        eof: bool,
        /// 文件总字节数。
        size: u64,
        /// 本次分块 SHA-256。
        chunk_sha256: String,
        /// base64 编码内容。
        data_base64: String,
    },
    /// 一次性写入回执。
    Written {
        /// 写入字节数。
        bytes: u64,
        /// 完整内容 SHA-256。
        sha256: String,
        /// 是否替换了既有文件。
        overwritten: bool,
    },
    /// 上传分块回执（未提交时 `committed=false`）。
    Uploaded {
        /// 上传会话标识。
        upload_id: Uuid,
        /// 下次应发送的偏移。
        next_offset: u64,
        /// 是否已完成并原子提交。
        committed: bool,
        /// 已接收字节数。
        bytes: u64,
        /// 提交后的完整 SHA-256；未提交为空。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha256: Option<String>,
        /// 是否替换了既有文件。
        overwritten: bool,
    },
    /// 上传会话已放弃。
    Aborted {
        /// 上传会话标识。
        upload_id: Uuid,
    },
    /// 同根移动回执。
    Moved {
        /// 是否替换了既有目标。
        overwritten: bool,
    },
}

/// 来宾 → 宿主事件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileEvent {
    /// 动作执行成功并带结果。
    Result {
        /// 操作标识。
        operation: Uuid,
        /// 操作结果。
        result: FileResult,
    },
    /// 动作在来宾侧失败（保留稳定码；通常拒绝已由 ack 报告）。
    Failed {
        /// 操作标识。
        operation: Uuid,
        /// 稳定原因码。
        code: String,
    },
}

/// 来宾轮询帧：一条确认 + 一条结果/失败事件，取回下一个动作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct FilePoll {
    /// 来宾视角的已认证围栏。
    pub fence: FileFence,
    /// 上一个动作的确认（可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack: Option<FileAck>,
    /// 一个操作结果/失败事件（可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<FileEvent>,
}

/// 宿主 → 来宾应答。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileDirective {
    /// 下一个动作。
    FileAction {
        /// 动作。
        action: FileAction,
    },
    /// 当前没有待办。
    FileIdle,
    /// 拒绝本次轮询；会话保持，双方按稳定码处理。
    FileError {
        /// 稳定原因码。
        code: String,
    },
}

impl FileDirective {
    /// 不是动作时返回稳定错误码（测试与调用方使用）。
    pub fn error_code(&self) -> Option<&str> {
        match self {
            Self::FileAction { .. } | Self::FileIdle => None,
            Self::FileError { code } => Some(code),
        }
    }
}

/// 宿主侧提交的文件请求（纯值，不含宿主路径）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileRequest {
    /// 列举目录。
    List {
        /// 根标识。
        root: String,
        /// 相对目录。
        path: Option<String>,
    },
    /// 读取区间。
    Read {
        /// 根标识。
        root: String,
        /// 相对路径。
        path: String,
        /// 起始偏移。
        offset: u64,
        /// 读取字节数。
        max_bytes: u32,
    },
    /// 一次性写入。
    Write {
        /// 根标识。
        root: String,
        /// 目标相对路径。
        path: String,
        /// 内容字节。
        data: Vec<u8>,
        /// 是否允许覆盖。
        overwrite: bool,
        /// 可选内容摘要。
        sha256: Option<String>,
    },
    /// 上传分块。
    Upload {
        /// 上传会话标识。
        upload_id: Uuid,
        /// 根标识。
        root: String,
        /// 目标相对路径。
        path: String,
        /// 期望偏移。
        offset: u64,
        /// 分块内容字节。
        data: Vec<u8>,
        /// 是否提交。
        finish: bool,
        /// 是否允许覆盖。
        overwrite: bool,
        /// 结束时可选完整摘要。
        sha256: Option<String>,
    },
    /// 同根移动。
    Move {
        /// 根标识。
        root: String,
        /// 源相对路径。
        from: String,
        /// 目标相对路径。
        to: String,
        /// 是否允许覆盖。
        overwrite: bool,
    },
}

/// 操作状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOperationState {
    /// 已受理，等待来宾下一次轮询取走。
    Queued,
    /// 动作已派发，等待确认/结果。
    Dispatched,
    /// 成功完成。
    Completed,
    /// 来宾侧拒绝或失败。
    Failed,
    /// 被调用方撤销/关闭。
    Cancelled,
    /// 超时。
    TimedOut,
    /// 已派发到变更目标的操作在超时/撤销后结果不确定（可能已提交）。
    Uncertain,
    /// 被新会话取代。
    Superseded,
}

impl FileOperationState {
    /// 是否已有终局。
    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::Queued | Self::Dispatched)
    }
}

/// 操作只读视图；宿主侧不保存宿主路径，只保存根标识与相对路径结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOperationView {
    /// 操作标识。
    pub operation: Uuid,
    /// 提交该操作的已配对客户端。
    pub owner: Option<String>,
    /// 当前状态。
    pub state: FileOperationState,
    /// 成功结果（仅 Completed）。
    pub result: Option<FileResult>,
    /// 稳定失败码（仅非 Completed 终态）。
    pub code: Option<String>,
    /// 请求的超时毫秒数。
    pub timeout_ms: u64,
    /// 受理时间。
    pub created_at_ms: u64,
    /// 最近状态变更时间。
    pub updated_at_ms: u64,
}

/// 编码 base64 内容；写线上帧时只接受有界块。
pub fn encode_base64(data: &[u8]) -> String {
    BASE64.encode(data)
}

/// 解码 base64 分块并限制原始字节数。
pub fn decode_chunk(data_base64: &str, max_bytes: usize) -> Result<Vec<u8>, FileError> {
    // 先按编码后的长度做常数式上界检查，避免为超大字符串分配解码缓冲。
    let max_encoded = max_bytes.div_ceil(3).saturating_mul(4);
    if data_base64.len() > max_encoded {
        return Err(FileError::ChunkLimitExceeded);
    }
    let bytes = BASE64
        .decode(data_base64)
        .map_err(|_| FileError::InvalidRequest {
            reason: "data_base64 is not valid base64",
        })?;
    if bytes.len() > max_bytes {
        return Err(FileError::ChunkLimitExceeded);
    }
    Ok(bytes)
}

/// 校验并归一化 SHA-256 十六进制串；接受大小写，输出小写。
pub fn normalize_sha256(raw: &str) -> Result<String, FileError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(FileError::InvalidRequest {
            reason: "sha256 must be 64 hexadecimal characters",
        });
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// 计算一段字节的 SHA-256 十六进制摘要。
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    to_hex(&hasher.finalize())
}

/// 把摘要字节转成小写十六进制。
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// 编码一次轮询帧（加 `type` 标签）。
pub fn encode_poll(poll: &FilePoll) -> serde_json::Value {
    let mut value = serde_json::to_value(poll).unwrap_or(serde_json::Value::Null);
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "type".to_owned(),
            serde_json::Value::String(POLL_TYPE.to_owned()),
        );
    }
    value
}

/// 解码一次轮询帧；类型不对、缺字段或带未知字段返回 `None`。
pub fn decode_poll(value: &serde_json::Value) -> Option<FilePoll> {
    let object = value.as_object()?;
    if object.get("type")?.as_str()? != POLL_TYPE {
        return None;
    }
    let mut fields = object.clone();
    fields.remove("type");
    serde_json::from_value(serde_json::Value::Object(fields)).ok()
}

/// 载荷是否属于来宾文件数据面（按 `guest_file_` 前缀路由）。
pub fn is_file_frame(value: &serde_json::Value) -> bool {
    value
        .get("type")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|kind| kind.starts_with(TYPE_PREFIX))
}

/// 校验基础字符串形状：非空且长度受限；具体路径由 `RelativePath` 在来宾侧再校验。
pub fn require_short_field(value: &str, max: usize, reason: &'static str) -> Result<(), FileError> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(FileError::InvalidRequest { reason });
    }
    Ok(())
}

/// 校验根/路径字段并生成稳定错误码；控制面可作为提前检查复用。
pub fn validate_root_shape(root: &str) -> Result<(), FileError> {
    crate::root::validate_root_id(root)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 轮询帧带上类型标签并且可以往返；未知字段被拒绝。
    #[test]
    fn poll_round_trips_and_rejects_unknown_fields() {
        let poll = FilePoll {
            fence: FileFence::new(Uuid::from_u128(9), 3).unwrap(),
            ack: Some(FileAck::Applied {
                operation: Uuid::from_u128(7),
                action_seq: 1,
            }),
            event: Some(FileEvent::Result {
                operation: Uuid::from_u128(7),
                result: FileResult::Moved { overwritten: false },
            }),
        };
        let frame = encode_poll(&poll);
        assert_eq!(frame["type"], POLL_TYPE);
        assert!(is_file_frame(&frame));
        assert_eq!(decode_poll(&frame).unwrap(), poll);
        let mut extra = frame.clone();
        extra["host_path"] = serde_json::Value::String("C:/secret".to_owned());
        assert!(decode_poll(&extra).is_none());
    }

    /// 分块大小、base64 与摘要格式在解码层就被拒绝，不产生畸形数据。
    #[test]
    fn chunk_and_digest_validation_is_bounded() {
        assert_eq!(decode_chunk(&encode_base64(b"abc"), 3).unwrap(), b"abc");
        assert_eq!(
            decode_chunk(&encode_base64(&[0u8; 17]), 16)
                .unwrap_err()
                .code(),
            codes::CHUNK_LIMIT_EXCEEDED
        );
        assert!(decode_chunk("not base64!!", 16).is_err());
        let digest = sha256_hex(b"taovm");
        assert_eq!(normalize_sha256(&digest).unwrap(), digest);
        assert_eq!(
            normalize_sha256(&digest.to_ascii_uppercase()).unwrap(),
            digest
        );
        assert!(normalize_sha256("xyz").is_err());
        assert_eq!(normalize_sha256("a".repeat(64).as_str()).unwrap().len(), 64);
    }
}
