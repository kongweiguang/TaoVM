// @author kongweiguang
//! 稳定错误码。它们会出现在来宾事件、宿主回执、MCP/CLI 错误与文档里，
//! 因此只携带静态短原因，不拼接会话之外的文件绝对路径或内容。

use thiserror::Error;

/// 稳定原因码常量；与 [`FileError::code`] 一一对应。
pub mod codes {
    /// 请求形状、长度、编码或摘要格式不合法。
    pub const INVALID_REQUEST: &str = "file_invalid_request";
    /// 根标识没有由来宾显式授权，或根身份已失效。
    pub const ROOT_DENIED: &str = "file_root_denied";
    /// 目标根是只读授权，不能写入、上传或移动。
    pub const ROOT_READ_ONLY: &str = "file_root_read_only";
    /// 相对路径被拒绝（绝对、反斜杠、`..`、保留名、越界等）。
    pub const PATH_REJECTED: &str = "file_path_rejected";
    /// 目标不存在。
    pub const NOT_FOUND: &str = "file_not_found";
    /// 目标已存在且调用方未显式允许覆盖。
    pub const ALREADY_EXISTS: &str = "file_already_exists";
    /// 目标不是普通文件。
    pub const NOT_A_FILE: &str = "file_not_a_file";
    /// 目标不是目录。
    pub const NOT_A_DIRECTORY: &str = "file_not_a_directory";
    /// 路径经过符号链接、目录联接或 Windows 重解析点。
    pub const LINK_REJECTED: &str = "file_link_rejected";
    /// 文件有多个硬链接，无法证明它只指向根内内容。
    pub const HARD_LINK_REJECTED: &str = "file_hardlink_rejected";
    /// 根目录身份在访问前后发生变化。
    pub const IDENTITY_CHANGED: &str = "file_identity_changed";
    /// 文件超过大小上限。
    pub const TOO_LARGE: &str = "file_too_large";
    /// 单块内容超过有界帧预算。
    pub const CHUNK_LIMIT_EXCEEDED: &str = "file_chunk_limit_exceeded";
    /// 上传分块偏移与会话已接收字节数不一致。
    pub const OFFSET_MISMATCH: &str = "file_offset_mismatch";
    /// 提交前摘要校验失败。
    pub const DIGEST_MISMATCH: &str = "file_digest_mismatch";
    /// 同时进行的上传会话数超限。
    pub const TOO_MANY_UPLOADS: &str = "file_too_many_uploads";
    /// 文件系统操作失败（不包含路径）。
    pub const IO_FAILED: &str = "file_io_failed";
    /// 没有已认证会话绑定。
    pub const NOT_CONNECTED: &str = "file_not_connected";
    /// 对端未协商 `guest_files` 能力。
    pub const CAPABILITY_MISSING: &str = "file_capability_missing";
    /// 宿主代次低于已绑定代次。
    pub const STALE_GENERATION: &str = "file_stale_generation";
    /// 会话已被更新连接取代。
    pub const SESSION_SUPERSEDED: &str = "file_session_superseded";
    /// 操作超过截止时间。
    pub const TIMEOUT: &str = "file_timeout";
    /// 操作被撤销/关闭。
    pub const CANCELLED: &str = "file_cancelled";
    /// 操作已派发到来宾后超时/撤销：可能已提交，结果不确定。
    pub const OUTCOME_UNKNOWN: &str = "file_outcome_unknown";
    /// 用户接管期间拒绝新的写类文件操作。
    pub const USER_TAKEOVER: &str = "file_user_takeover";
    /// 上传会话属于另一个调用方。
    pub const NOT_OWNER: &str = "file_not_owner";
    /// 排队操作数超限。
    pub const TOO_MANY_OPERATIONS: &str = "file_too_many_operations";
    /// 会话状态或操作标识不一致。
    pub const INVALID_STATE: &str = "file_invalid_state";
}

/// 来宾文件规则层错误。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FileError {
    /// 请求形状不合法；`reason` 为静态短句。
    #[error("invalid file request: {reason}")]
    InvalidRequest {
        /// 静态原因。
        reason: &'static str,
    },
    /// 根未授权或已失效。
    #[error("guest file root is not authorized: {reason}")]
    RootDenied {
        /// 静态原因。
        reason: &'static str,
    },
    /// 根为只读授权。
    #[error("guest file root is read-only")]
    RootReadOnly,
    /// 路径被拒绝。
    #[error("file path rejected: {reason}")]
    PathRejected {
        /// 静态原因。
        reason: &'static str,
    },
    /// 目标不存在。
    #[error("file or directory does not exist")]
    NotFound,
    /// 目标已存在。
    #[error("destination already exists")]
    AlreadyExists,
    /// 目标不是普通文件。
    #[error("target is not a regular file")]
    NotAFile,
    /// 目标不是目录。
    #[error("target is not a directory")]
    NotADirectory,
    /// 路径经过链接或重解析点。
    #[error("symbolic link or reparse point is not allowed")]
    LinkRejected,
    /// 多硬链接文件被拒绝。
    #[error("hard-linked file is not allowed")]
    HardLinkRejected,
    /// 根身份变化。
    #[error("authorized root identity changed")]
    IdentityChanged,
    /// 超过大小上限。
    #[error("file exceeds the allowed size limit")]
    TooLarge,
    /// 分块超过有界帧预算。
    #[error("chunk exceeds the bounded size limit")]
    ChunkLimitExceeded,
    /// 上传偏移不连续。
    #[error("upload offset does not match the received byte count")]
    OffsetMismatch,
    /// 摘要不匹配。
    #[error("file digest does not match")]
    DigestMismatch,
    /// 上传会话过多。
    #[error("too many active upload sessions")]
    TooManyUploads,
    /// I/O 失败（不泄露路径）。
    #[error("guest file operation failed: {reason}")]
    Io {
        /// 静态原因。
        reason: &'static str,
    },
    /// 未连接。
    #[error("no authenticated session is bound")]
    NotConnected,
    /// 能力缺失。
    #[error("guest files capability was not negotiated")]
    CapabilityMissing,
    /// 代次过旧。
    #[error("session generation is stale")]
    StaleGeneration,
    /// 会话被取代。
    #[error("session was superseded by a new connection")]
    SessionSuperseded,
    /// 超时。
    #[error("file operation timed out")]
    Timeout,
    /// 已派发后超时/撤销，提交结果不确定。
    #[error("file operation outcome is unknown")]
    OutcomeUnknown,
    /// 已取消。
    #[error("file operation was cancelled")]
    Cancelled,
    /// 用户接管。
    #[error("user has taken over control")]
    UserTakeover,
    /// 非上传所有者。
    #[error("upload session belongs to another client")]
    NotOwner,
    /// 排队过多。
    #[error("too many queued file operations")]
    TooManyOperations,
    /// 内部状态不一致。
    #[error("invalid file state: {reason}")]
    InvalidState {
        /// 静态原因。
        reason: &'static str,
    },
}

impl FileError {
    /// 稳定原因码；调用方不应解析 `Display` 文本。
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest { .. } => codes::INVALID_REQUEST,
            Self::RootDenied { .. } => codes::ROOT_DENIED,
            Self::RootReadOnly => codes::ROOT_READ_ONLY,
            Self::PathRejected { .. } => codes::PATH_REJECTED,
            Self::NotFound => codes::NOT_FOUND,
            Self::AlreadyExists => codes::ALREADY_EXISTS,
            Self::NotAFile => codes::NOT_A_FILE,
            Self::NotADirectory => codes::NOT_A_DIRECTORY,
            Self::LinkRejected => codes::LINK_REJECTED,
            Self::HardLinkRejected => codes::HARD_LINK_REJECTED,
            Self::IdentityChanged => codes::IDENTITY_CHANGED,
            Self::TooLarge => codes::TOO_LARGE,
            Self::ChunkLimitExceeded => codes::CHUNK_LIMIT_EXCEEDED,
            Self::OffsetMismatch => codes::OFFSET_MISMATCH,
            Self::DigestMismatch => codes::DIGEST_MISMATCH,
            Self::TooManyUploads => codes::TOO_MANY_UPLOADS,
            Self::Io { .. } => codes::IO_FAILED,
            Self::NotConnected => codes::NOT_CONNECTED,
            Self::CapabilityMissing => codes::CAPABILITY_MISSING,
            Self::StaleGeneration => codes::STALE_GENERATION,
            Self::SessionSuperseded => codes::SESSION_SUPERSEDED,
            Self::Timeout => codes::TIMEOUT,
            Self::OutcomeUnknown => codes::OUTCOME_UNKNOWN,
            Self::Cancelled => codes::CANCELLED,
            Self::UserTakeover => codes::USER_TAKEOVER,
            Self::NotOwner => codes::NOT_OWNER,
            Self::TooManyOperations => codes::TOO_MANY_OPERATIONS,
            Self::InvalidState { .. } => codes::INVALID_STATE,
        }
    }

    /// 面向用户的下一步动作，避免只给一个代号。
    pub fn user_action(&self) -> &'static str {
        match self {
            Self::InvalidRequest { .. } => "检查根标识、相对路径、分块大小与摘要格式",
            Self::RootDenied { .. } => {
                "只在来宾 Tools 配置里显式授权真实目录根，再重新连接；宿主不能自行添加根"
            }
            Self::RootReadOnly => "在来宾 Tools 配置里显式授予该根读写权限后再试",
            Self::PathRejected { .. } => "使用根内相对路径；不要使用绝对路径、反斜杠或 ..",
            Self::NotFound => "先列出目录确认目标存在",
            Self::AlreadyExists => "目标已存在；需要替换时显式允许覆盖",
            Self::NotAFile => "该操作只接受普通文件",
            Self::NotADirectory => "目标路径不是目录",
            Self::LinkRejected | Self::HardLinkRejected => {
                "根内不允许符号链接、重解析点或多硬链接文件；改用真实普通文件"
            }
            Self::IdentityChanged => "来宾授权根已被替换；重新确认根配置并重新连接",
            Self::TooLarge => "把文件拆分或使用更小的文件",
            Self::ChunkLimitExceeded => "减小单次分块到协议上限以内",
            Self::OffsetMismatch => "用上次应答的 next_offset 继续上传",
            Self::DigestMismatch => "内容与声明的摘要不一致；重新读取源文件后重试",
            Self::TooManyUploads => "完成或放弃已有的上传会话后再开始新的上传",
            Self::Io { .. } => "检查来宾文件权限与可用空间",
            Self::NotConnected => "先完成 Tools 配对并等待已认证会话建立",
            Self::CapabilityMissing => "在来宾 Tools 配置 files 节并重新连接",
            Self::StaleGeneration | Self::SessionSuperseded => "重新建立连接；旧会话不再被接受",
            Self::Timeout => "检查来宾是否仍在轮询并缩短操作",
            Self::OutcomeUnknown => {
                "操作已派发后超时/撤销，目标可能已被修改；先核对目标状态再决定是否重试"
            }
            Self::Cancelled => "这是被撤销/关闭的操作；需要时重新发起",
            Self::UserTakeover => "等待用户恢复控制后再操作",
            Self::NotOwner => "上传会话只允许创建它的客户端继续写入",
            Self::TooManyOperations => "等待现有文件操作完成",
            Self::InvalidState { .. } => "重新连接并重试",
        }
    }

    /// 旧代次/旧会话的拒绝不应污染“最近错误”。
    pub fn is_stale_rejection(&self) -> bool {
        matches!(
            self,
            Self::StaleGeneration | Self::SessionSuperseded | Self::NotConnected
        )
    }
}

/// 把路径解析用的 `TransferError` 收敛成文件规则错误，不保留底层路径文本。
pub fn path_error(error: taovm_transfer::TransferError) -> FileError {
    use taovm_transfer::TransferError as T;
    match error {
        T::AlreadyExists => FileError::AlreadyExists,
        T::PathRejected { .. } => FileError::PathRejected {
            reason: "path is not allowed",
        },
        T::InvalidInput { .. } => FileError::InvalidRequest {
            reason: "path or identifier is invalid",
        },
        T::Io { .. } => FileError::Io {
            reason: "filesystem operation failed",
        },
        _ => FileError::InvalidRequest {
            reason: "path is not allowed",
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 错误码必须唯一并带 `file_` 前缀；用户动作不能为空。
    #[test]
    fn codes_are_unique_prefixed_and_actionable() {
        let errors = [
            FileError::InvalidRequest { reason: "x" },
            FileError::RootDenied { reason: "x" },
            FileError::RootReadOnly,
            FileError::PathRejected { reason: "x" },
            FileError::NotFound,
            FileError::AlreadyExists,
            FileError::NotAFile,
            FileError::NotADirectory,
            FileError::LinkRejected,
            FileError::HardLinkRejected,
            FileError::IdentityChanged,
            FileError::TooLarge,
            FileError::ChunkLimitExceeded,
            FileError::OffsetMismatch,
            FileError::DigestMismatch,
            FileError::TooManyUploads,
            FileError::Io { reason: "x" },
            FileError::NotConnected,
            FileError::CapabilityMissing,
            FileError::StaleGeneration,
            FileError::SessionSuperseded,
            FileError::Timeout,
            FileError::OutcomeUnknown,
            FileError::Cancelled,
            FileError::UserTakeover,
            FileError::NotOwner,
            FileError::TooManyOperations,
            FileError::InvalidState { reason: "x" },
        ];
        let mut codes: Vec<&'static str> = errors.iter().map(FileError::code).collect();
        codes.sort_unstable();
        let unique = codes.len();
        codes.dedup();
        assert_eq!(codes.len(), unique, "duplicate file error code");
        for code in codes {
            assert!(code.starts_with("file_"), "{code}");
        }
        for error in &errors {
            assert!(!error.user_action().is_empty(), "{error:?}");
        }
    }
}
