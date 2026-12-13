// @author kongweiguang

//! User-facing error shape for the native views.
//!
//! Application and storage errors already carry a stable code and an actionable
//! hint. The UI must preserve both — collapsing them into "操作失败" would hide
//! whether the user needs to retry, pick another name, or wait for an engine.

use ::gpui::SharedString;
use taovm_application::{ServiceError, StoreError};

/// One inline error. It is rendered next to the action that failed and keeps the
/// wire code visible for diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiError {
    pub code: SharedString,
    pub message: SharedString,
    pub hint: Option<SharedString>,
    /// Whether repeating the exact same request can plausibly succeed. A
    /// download uses this to hide "重试" after a digest mismatch or a catalog
    /// commit failure, where the user must change something first.
    pub retryable: bool,
}

impl UiError {
    /// Build from a stable code and already-user-facing text. Manually built
    /// errors are not retryable unless the caller says so.
    pub fn new(
        code: impl Into<SharedString>,
        message: impl Into<SharedString>,
        hint: Option<impl Into<SharedString>>,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            hint: hint.map(Into::into),
            retryable: false,
        }
    }

    /// Marks the error as safe to repeat. Used only where the failure is
    /// transient and the caller keeps the same request.
    pub fn retryable(mut self) -> Self {
        self.retryable = true;
        self
    }
}

impl From<ServiceError> for UiError {
    /// Service errors are already classified; keep the code and hint intact.
    fn from(error: ServiceError) -> Self {
        Self {
            code: error.wire_code().into(),
            message: error.message().to_owned().into(),
            hint: error.hint().map(|hint| hint.to_owned().into()),
            retryable: error.is_retryable(),
        }
    }
}

impl From<StoreError> for UiError {
    /// Storage errors use the same display shape even when they are not service
    /// errors (preferences and diagnostics).
    fn from(error: StoreError) -> Self {
        Self::new(
            format!("{:?}", error.code()),
            error.message().to_owned(),
            error.hint().map(str::to_owned),
        )
    }
}
