// @author kongweiguang
//! 稳定错误分类。
//!
//! 通道层需要把失败映射成可展示、可审计的原因码，因此错误只保存静态原因码
//! 与必要的 UUID，不携带绝对路径、文件内容或对端原始文本。原因码属于对外
//! 契约，修改必须同步对接文档。
//!
//! I/O 错误只保留 [`std::io::ErrorKind`]：底层错误消息通常包含宿主路径，
//! 直接透传会把用户目录写进日志或通道回执。

use std::io;

use uuid::Uuid;

/// 数据面可返回的全部错误。
///
/// 取舍：不使用 `Box<dyn Error>`，避免调用方无法穷举拒绝原因；也不把
/// `io::Error` 作为 source 保留，防止路径随错误链进入通道。
#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    /// 输入形状不合法，例如空文本、越界 UUID 或非法块大小。
    #[error("invalid input: {reason}")]
    InvalidInput { reason: &'static str },

    /// 超过配置上限。`limit` 是稳定的上限名称，不含实际值。
    #[error("limit exceeded: {limit}")]
    LimitExceeded { limit: &'static str },

    /// 会话不存在或已经关闭。
    #[error("session is not open")]
    SessionClosed,

    /// 帧或回执中的会话标识与当前会话不一致。
    #[error("session identifier does not match")]
    SessionMismatch,

    /// 会话授权被拒绝。
    #[error("session grant rejected: {reason}")]
    GrantRejected { reason: &'static str },

    /// 协议主版本不受支持。版本不匹配必须显式拒绝，不做尽力兼容。
    #[error("unsupported protocol major version: {major}")]
    UnsupportedProtocol { major: u16 },

    /// 需要的能力未完成协商。
    #[error("capability is not negotiated: {capability}")]
    UnsupportedCapability { capability: &'static str },

    /// 本地策略拒绝，例如方向关闭或附件类型未启用。
    #[error("policy denied: {reason}")]
    PolicyDenied { reason: &'static str },

    /// 多虚拟机焦点不在该会话对应的来宾上。
    #[error("clipboard focus moved away from this peer")]
    FocusLost,

    /// 重复内容或回环内容，已抑制。
    #[error("duplicate or looped content suppressed")]
    DuplicateContent,

    /// 来源或目标机器与认证会话不一致。
    #[error("peer machine does not match the authenticated session")]
    MachineMismatch,

    /// 运行代次与认证会话不一致；旧代次不得复用。
    #[error("runtime generation does not match the authenticated session")]
    GenerationMismatch,

    /// 相对路径或挂载根被拒绝。
    #[error("path rejected: {reason}")]
    PathRejected { reason: &'static str },

    /// 访问权限不足，例如只读挂载收到上传。
    #[error("access denied: {reason}")]
    AccessDenied { reason: &'static str },

    /// 目标已存在；文件传输从不覆盖同名文件。
    #[error("destination already exists")]
    AlreadyExists,

    /// 传输标识不存在或已结束。
    #[error("transfer not found: {transfer}")]
    TransferNotFound { transfer: Uuid },

    /// 状态机不允许当前操作。
    #[error("invalid transfer state: {reason}")]
    InvalidState { reason: &'static str },

    /// 摘要不一致；数据不得提交。
    #[error("content digest mismatch")]
    DigestMismatch,

    /// I/O 失败；只保留种类，不保留路径。
    #[error("i/o operation failed: {kind:?}")]
    Io { kind: io::ErrorKind },

    /// 操作已取消。
    #[error("operation cancelled")]
    Cancelled,

    /// 操作被用户抢占。
    #[error("operation preempted")]
    Preempted,

    /// 挂载批准无效、已使用或与请求不匹配。
    #[error("mount approval invalid: {reason}")]
    ApprovalInvalid { reason: &'static str },

    /// 同一路径已有待确认请求；必须等它完成/取消后再发起新的确认。
    ///
    /// 不能与“已经授权”共用 `already_exists`：前者可取消，后者只能撤销；
    /// 界面和诊断需要区分，否则用户会误以为目录已共享。
    #[error("share approval is already pending")]
    ApprovalPending,

    /// 序列化失败。
    #[error("frame encoding failed: {reason}")]
    Encode { reason: &'static str },

    /// 暂存目录不可用或发生冲突。
    #[error("staging conflict: {reason}")]
    StagingConflict { reason: &'static str },

    /// 编码后的帧超过通道上限。
    #[error("encoded frame is {encoded} bytes, limit is {limit}")]
    FrameTooLarge { encoded: usize, limit: usize },
}

impl TransferError {
    /// 把任意 I/O 错误压缩成种类；调用方不应依赖底层消息。
    pub(crate) fn io(error: io::Error) -> Self {
        Self::Io { kind: error.kind() }
    }

    /// 对外稳定的原因码。
    ///
    /// 通道层用它生成回执与诊断，因此不能随错误文案变化。
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput { .. } => "invalid_input",
            Self::LimitExceeded { .. } => "limit_exceeded",
            Self::SessionClosed => "session_closed",
            Self::SessionMismatch => "session_mismatch",
            Self::GrantRejected { .. } => "grant_rejected",
            Self::UnsupportedProtocol { .. } => "unsupported_protocol",
            Self::UnsupportedCapability { .. } => "unsupported_capability",
            Self::PolicyDenied { .. } => "policy_denied",
            Self::FocusLost => "focus_lost",
            Self::DuplicateContent => "duplicate_content",
            Self::MachineMismatch => "machine_mismatch",
            Self::GenerationMismatch => "generation_mismatch",
            Self::PathRejected { .. } => "path_rejected",
            Self::AccessDenied { .. } => "access_denied",
            Self::AlreadyExists => "already_exists",
            Self::TransferNotFound { .. } => "transfer_not_found",
            Self::InvalidState { .. } => "invalid_state",
            Self::DigestMismatch => "digest_mismatch",
            Self::Io { .. } => "io_error",
            Self::Cancelled => "cancelled",
            Self::Preempted => "preempted",
            Self::ApprovalInvalid { .. } => "approval_invalid",
            Self::ApprovalPending => "approval_pending",
            Self::Encode { .. } => "encode_error",
            Self::StagingConflict { .. } => "staging_conflict",
            Self::FrameTooLarge { .. } => "frame_too_large",
        }
    }
}
