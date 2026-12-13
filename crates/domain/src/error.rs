// @author kongweiguang

//! Structured domain errors.
//!
//! Every rejection a caller can observe carries a stable machine-readable code
//! plus a human message and an optional remedy. The code is what CLI/MCP/UI
//! branch on; the message is Chinese because it reaches users unchanged. Codes
//! are append-only: renaming one is a protocol break for external MCP clients,
//! so new detail goes into `message`/`hint` instead.

use serde::{Deserialize, Serialize};
use std::{error::Error, fmt};

/// Stable classification of every rule the domain can reject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    InvalidId,
    InvalidName,
    InvalidSpec,
    UnsupportedGuest,
    InvalidResource,
    InvalidNetwork,
    InvalidShare,
    StaleRevision,
    StaleGeneration,
    InvalidTransition,
    ImmutableField,
    RequiresStopped,
    LeaseConflict,
    LeaseMissing,
    ObservationRejected,
    RuntimeMissing,
    RuntimeUnknown,
    RuntimeNotVerified,
    RuntimeDuplicate,
    RuntimeLocked,
    RuntimeApiMismatch,
    CapabilityUnverified,
    OperationMissing,
    OperationTransition,
    OperationNotCancellable,
    PendingInvalid,
    CorruptRecord,
}

impl ErrorCode {
    /// The wire form is intentionally distinct from the Rust variant name so a
    /// refactor cannot silently change what MCP clients already match on.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidId => "TAOVM_DOMAIN_INVALID_ID",
            Self::InvalidName => "TAOVM_DOMAIN_INVALID_NAME",
            Self::InvalidSpec => "TAOVM_DOMAIN_INVALID_SPEC",
            Self::UnsupportedGuest => "TAOVM_DOMAIN_UNSUPPORTED_GUEST",
            Self::InvalidResource => "TAOVM_DOMAIN_INVALID_RESOURCE",
            Self::InvalidNetwork => "TAOVM_DOMAIN_INVALID_NETWORK",
            Self::InvalidShare => "TAOVM_DOMAIN_INVALID_SHARE",
            Self::StaleRevision => "TAOVM_DOMAIN_STALE_REVISION",
            Self::StaleGeneration => "TAOVM_DOMAIN_STALE_GENERATION",
            Self::InvalidTransition => "TAOVM_DOMAIN_INVALID_TRANSITION",
            Self::ImmutableField => "TAOVM_DOMAIN_IMMUTABLE_FIELD",
            Self::RequiresStopped => "TAOVM_DOMAIN_REQUIRES_STOPPED",
            Self::LeaseConflict => "TAOVM_DOMAIN_LEASE_CONFLICT",
            Self::LeaseMissing => "TAOVM_DOMAIN_LEASE_MISSING",
            Self::ObservationRejected => "TAOVM_DOMAIN_OBSERVATION_REJECTED",
            Self::RuntimeMissing => "TAOVM_DOMAIN_RUNTIME_MISSING",
            Self::RuntimeUnknown => "TAOVM_DOMAIN_RUNTIME_UNKNOWN",
            Self::RuntimeNotVerified => "TAOVM_DOMAIN_RUNTIME_NOT_VERIFIED",
            Self::RuntimeDuplicate => "TAOVM_DOMAIN_RUNTIME_DUPLICATE",
            Self::RuntimeLocked => "TAOVM_DOMAIN_RUNTIME_LOCKED",
            Self::RuntimeApiMismatch => "TAOVM_DOMAIN_RUNTIME_API_MISMATCH",
            Self::CapabilityUnverified => "TAOVM_DOMAIN_CAPABILITY_UNVERIFIED",
            Self::OperationMissing => "TAOVM_DOMAIN_OPERATION_MISSING",
            Self::OperationTransition => "TAOVM_DOMAIN_OPERATION_TRANSITION",
            Self::OperationNotCancellable => "TAOVM_DOMAIN_OPERATION_NOT_CANCELLABLE",
            Self::PendingInvalid => "TAOVM_DOMAIN_PENDING_INVALID",
            Self::CorruptRecord => "TAOVM_DOMAIN_CORRUPT_RECORD",
        }
    }
}

/// A rule violation with enough context to render it without re-deriving it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainError {
    code: ErrorCode,
    message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
}

impl DomainError {
    /// Construct with the stable code and a user-facing Chinese message.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
        }
    }

    /// Attach the next concrete action. Hints are shown verbatim, so callers
    /// must phrase them as an instruction, not as a restatement of the error.
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// 稳定错误码，调用方按码分支而不是解析消息。
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// 对外协议中的错误码，改名等同破坏兼容。
    pub fn wire_code(&self) -> &'static str {
        self.code.as_str()
    }

    /// 面向用户的中文说明；日志与 MCP 响应复用该文本。
    pub fn message(&self) -> &str {
        &self.message
    }

    /// 可执行的处理建议，没有建议时保持为空。
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }
}

impl fmt::Display for DomainError {
    /// Keep the code in the rendered text: logs and CI output must be enough to
    /// identify the rule without a second lookup table.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code.as_str(), self.message)?;
        if let Some(hint) = &self.hint {
            write!(formatter, "（{hint}）")?;
        }
        Ok(())
    }
}

impl Error for DomainError {}

pub type DomainResult<T> = Result<T, DomainError>;
