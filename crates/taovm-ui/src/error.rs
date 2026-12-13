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
}

impl UiError {
    /// Build from a stable code and already-user-facing text.
    pub fn new(
        code: impl Into<SharedString>,
        message: impl Into<SharedString>,
        hint: Option<impl Into<SharedString>>,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            hint: hint.map(Into::into),
        }
    }
}

impl From<ServiceError> for UiError {
    /// Service errors are already classified; keep the code and hint intact.
    fn from(error: ServiceError) -> Self {
        Self::new(
            error.wire_code(),
            error.message().to_owned(),
            error.hint().map(str::to_owned),
        )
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
