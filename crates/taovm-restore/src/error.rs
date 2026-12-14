// @author kongweiguang
//!
//! 稳定错误码与可序列化诊断。
//!
//! 恢复链路的失败必须在 UI、工作台与 P08 之间保持同一含义，因此这里用枚举而不是
//! 自由字符串。`retryable` 只表示“允许用户再次发起同阶段尝试”，不表示可以自动
//! 重跑破坏性步骤；拒绝、FDR 拒绝与未知阶段永远是 false。

use serde::{Deserialize, Serialize};
use std::fmt;

/// 全局 Result 别名，避免每个公开 API 重复书写错误类型。
pub type Result<T> = std::result::Result<T, Error>;

/// 对外稳定的错误码。新增值只能追加，不能重命名，否则会破坏已持久化的诊断。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidInput,
    InvalidPath,
    PathEscape,
    PathConflict,
    Io,
    Json,
    RuntimeManifestMissing,
    RuntimeManifestInvalid,
    RuntimeKindMismatch,
    RuntimeApiMismatch,
    RuntimeCapabilityMissing,
    RuntimeFileMissing,
    RuntimeHashMismatch,
    RuntimeManifestMismatch,
    IpswMissing,
    IpswNotRegular,
    IpswExtension,
    IpswTooSmall,
    IpswHashMismatch,
    IpswBindingMissing,
    IpswBindingInvalid,
    IpswBindingDigestMismatch,
    IpswMetadataMismatch,
    IpswArchitectureUnverified,
    IpswManifestWarning,
    MediaAuthorizationRequired,
    IpswBuildMismatch,
    IpswArchiveInvalid,
    DiskSpaceInsufficient,
    CpuUnsupported,
    MemoryUnsupported,
    HostUnverified,
    WhpxUnavailable,
    P04MarkerMissing,
    P04MarkerInvalid,
    P04ProjectionInvalid,
    P04MachineMismatch,
    P04GuestUnsupported,
    P04RecoveryExists,
    P04RevisionChanged,
    P04OperationsPresent,
    P04LinkRejected,
    MachineExists,
    StateMissing,
    StateCorrupt,
    StateIdentityMismatch,
    StateConflict,
    MachineBusy,
    StageTransitionInvalid,
    LaunchAlreadyPending,
    LaunchNotReconciled,
    RetryNotAllowed,
    MediaNotReady,
    MediaExists,
    MediaReceiptMissing,
    MediaReceiptMismatch,
    MediaFileMissing,
    RestoreIncomplete,
    RestoreRefused,
    FdrDenied,
    FirmwareFatal,
    ProcessFailed,
    ProcessTimeout,
    SerialUnreadable,
    Cancelled,
    /// 宿主回环端口被占用或状态无法确认；只在建立端口转发前使用。
    ///
    /// 单独一个错误码是因为调用方必须把它当成“明确未执行”：可以换端口重试，
    /// 不能归入“引擎失败/未知”而把机器留在启动意图里。
    PortUnavailable,
    Unsupported,
}

impl ErrorCode {
    /// 返回持久化与日志使用的稳定短名；UI 不应依赖 `Debug` 输出。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::InvalidPath => "invalid_path",
            Self::PathEscape => "path_escape",
            Self::PathConflict => "path_conflict",
            Self::Io => "io",
            Self::Json => "json",
            Self::RuntimeManifestMissing => "runtime_manifest_missing",
            Self::RuntimeManifestInvalid => "runtime_manifest_invalid",
            Self::RuntimeKindMismatch => "runtime_kind_mismatch",
            Self::RuntimeApiMismatch => "runtime_api_mismatch",
            Self::RuntimeCapabilityMissing => "runtime_capability_missing",
            Self::RuntimeFileMissing => "runtime_file_missing",
            Self::RuntimeHashMismatch => "runtime_hash_mismatch",
            Self::RuntimeManifestMismatch => "runtime_manifest_mismatch",
            Self::IpswMissing => "ipsw_missing",
            Self::IpswNotRegular => "ipsw_not_regular",
            Self::IpswExtension => "ipsw_extension",
            Self::IpswTooSmall => "ipsw_too_small",
            Self::IpswHashMismatch => "ipsw_hash_mismatch",
            Self::IpswBindingMissing => "ipsw_binding_missing",
            Self::IpswBindingInvalid => "ipsw_binding_invalid",
            Self::IpswBindingDigestMismatch => "ipsw_binding_digest_mismatch",
            Self::IpswMetadataMismatch => "ipsw_metadata_mismatch",
            Self::IpswArchitectureUnverified => "ipsw_architecture_unverified",
            Self::IpswManifestWarning => "ipsw_manifest_warning",
            Self::MediaAuthorizationRequired => "media_authorization_required",
            Self::IpswBuildMismatch => "ipsw_build_mismatch",
            Self::IpswArchiveInvalid => "ipsw_archive_invalid",
            Self::DiskSpaceInsufficient => "disk_space_insufficient",
            Self::CpuUnsupported => "cpu_unsupported",
            Self::MemoryUnsupported => "memory_unsupported",
            Self::HostUnverified => "host_unverified",
            Self::WhpxUnavailable => "whpx_unavailable",
            Self::P04MarkerMissing => "p04_marker_missing",
            Self::P04MarkerInvalid => "p04_marker_invalid",
            Self::P04ProjectionInvalid => "p04_projection_invalid",
            Self::P04MachineMismatch => "p04_machine_mismatch",
            Self::P04GuestUnsupported => "p04_guest_unsupported",
            Self::P04RecoveryExists => "p04_recovery_exists",
            Self::P04RevisionChanged => "p04_revision_changed",
            Self::P04OperationsPresent => "p04_operations_present",
            Self::P04LinkRejected => "p04_link_rejected",
            Self::MachineExists => "machine_exists",
            Self::StateMissing => "state_missing",
            Self::StateCorrupt => "state_corrupt",
            Self::StateIdentityMismatch => "state_identity_mismatch",
            Self::StateConflict => "state_conflict",
            Self::MachineBusy => "machine_busy",
            Self::StageTransitionInvalid => "stage_transition_invalid",
            Self::LaunchAlreadyPending => "launch_already_pending",
            Self::LaunchNotReconciled => "launch_not_reconciled",
            Self::RetryNotAllowed => "retry_not_allowed",
            Self::MediaNotReady => "media_not_ready",
            Self::MediaExists => "media_exists",
            Self::MediaReceiptMissing => "media_receipt_missing",
            Self::MediaReceiptMismatch => "media_receipt_mismatch",
            Self::MediaFileMissing => "media_file_missing",
            Self::RestoreIncomplete => "restore_incomplete",
            Self::RestoreRefused => "restore_refused",
            Self::FdrDenied => "fdr_denied",
            Self::FirmwareFatal => "firmware_fatal",
            Self::ProcessFailed => "process_failed",
            Self::ProcessTimeout => "process_timeout",
            Self::SerialUnreadable => "serial_unreadable",
            Self::Cancelled => "cancelled",
            Self::PortUnavailable => "port_unavailable",
            Self::Unsupported => "unsupported",
        }
    }

    /// 只有明确可安全重试的类别默认标记为可重试；其余由具体错误点覆盖。
    pub const fn default_retryable(self) -> bool {
        matches!(self, Self::ProcessTimeout | Self::ProcessFailed)
    }
}

/// 可持久化的失败诊断。消息不包含凭据、令牌或整段串口日志。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: ErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    pub retryable: bool,
}

/// 带诊断的库错误。调用方可以序列化 `diagnostic` 直接放进任务结果或日志。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub diagnostic: Diagnostic,
}

impl Error {
    /// 构造一个只含稳定错误码和原因的失败，避免调用方随手写自由文本错误码。
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            diagnostic: Diagnostic {
                code,
                message: message.into(),
                remediation: None,
                stage: None,
                retryable: code.default_retryable(),
            },
        }
    }

    /// 补充用户可执行的下一步；诊断输出会把它与原因一起展示。
    pub fn with_remediation(mut self, remediation: impl Into<String>) -> Self {
        self.diagnostic.remediation = Some(remediation.into());
        self
    }

    /// 覆盖可重试性。拒绝、FDR 拒绝和未知阶段必须显式设为 false。
    pub fn retryable(mut self, retryable: bool) -> Self {
        self.diagnostic.retryable = retryable;
        self
    }

    /// 标记失败发生的恢复阶段，便于 P08 在重连后恢复上下文。
    pub fn at_stage(mut self, stage: impl Into<String>) -> Self {
        self.diagnostic.stage = Some(stage.into());
        self
    }

    /// 把 I/O 失败转成带操作与路径上下文的诊断，同时保留系统错误号。
    pub fn io(context: impl Into<String>, error: &std::io::Error) -> Self {
        let context = context.into();
        let mut message = format!("{context}: {error}");
        if let Some(code) = error.raw_os_error() {
            message.push_str(&format!(" (os error {code})"));
        }
        Self::new(ErrorCode::Io, message)
    }

    /// JSON 解析错误不携带原始文档，只报告位置与原因，避免把用户数据写进日志。
    pub fn json(context: impl Into<String>, error: &serde_json::Error) -> Self {
        Self::new(
            ErrorCode::Json,
            format!(
                "{}: {:?} at line {} column {}",
                context.into(),
                error.classify(),
                error.line(),
                error.column()
            ),
        )
    }

    /// 返回稳定错误码，方便上层匹配而不比较本地化消息。
    pub const fn code(&self) -> ErrorCode {
        self.diagnostic.code
    }
}

impl fmt::Display for Error {
    /// 只输出错误码与原因；补救建议由调用方决定是否展示，避免日志重复。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {}",
            self.diagnostic.code.as_str(),
            self.diagnostic.message
        )
    }
}

impl std::error::Error for Error {}
