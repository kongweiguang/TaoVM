// @author kongweiguang

//! Errors for the app catalog, launch groups and proxy sessions.
//!
//! Messages are fixed text plus an optional actionable hint. They never embed
//! a guest path, a window title or raw helper output: the UI must be able to
//! show every failure without turning untrusted catalog content into dialog
//! text. A stable code is included for tests and diagnostics.

use std::fmt;

/// Stable failure classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppErrorCode {
    InvalidName,
    InvalidQuery,
    InvalidSize,
    InvalidIcon,
    DuplicateApp,
    UnknownApp,
    CatalogFull,
    GroupFull,
    UnknownGroup,
    SessionNotActive,
    DuplicateWindow,
    DuplicateStream,
    StreamLimit,
    WindowNotFound,
    InvalidWindow,
    DialogParentMismatch,
    ProxyAlreadyOpen,
    ProxyNotClosed,
    ProxyClosed,
    StaleGeneration,
    InputNotReady,
    InputNotFocused,
    StreamFailed,
    StreamNotFailed,
}

impl AppErrorCode {
    /// 稳定代码用于日志、验收记录与 UI 分支，不随文案调整变化。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidName => "invalid_name",
            Self::InvalidQuery => "invalid_query",
            Self::InvalidSize => "invalid_size",
            Self::InvalidIcon => "invalid_icon",
            Self::DuplicateApp => "duplicate_app",
            Self::UnknownApp => "unknown_app",
            Self::CatalogFull => "catalog_full",
            Self::GroupFull => "group_full",
            Self::UnknownGroup => "unknown_group",
            Self::SessionNotActive => "session_not_active",
            Self::DuplicateWindow => "duplicate_window",
            Self::DuplicateStream => "duplicate_stream",
            Self::StreamLimit => "stream_limit",
            Self::WindowNotFound => "window_not_found",
            Self::InvalidWindow => "invalid_window",
            Self::DialogParentMismatch => "dialog_parent_mismatch",
            Self::ProxyAlreadyOpen => "proxy_already_open",
            Self::ProxyNotClosed => "proxy_not_closed",
            Self::ProxyClosed => "proxy_closed",
            Self::StaleGeneration => "stale_generation",
            Self::InputNotReady => "input_not_ready",
            Self::InputNotFocused => "input_not_focused",
            Self::StreamFailed => "stream_failed",
            Self::StreamNotFailed => "stream_not_failed",
        }
    }
}

/// Bounded failure with a user-facing message and a next step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppError {
    code: AppErrorCode,
    message: String,
    hint: Option<String>,
}

impl AppError {
    /// 构造时限制文案长度，避免上层把大段来宾文本塞进错误。
    pub fn new(code: AppErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: bounded(message.into(), 160),
            hint: None,
        }
    }

    /// 附带可执行下一步；同样限制长度，提示必须是固定策略而不是原始日志。
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(bounded(hint.into(), 160));
        self
    }

    /// 只读错误码。
    pub const fn code(&self) -> AppErrorCode {
        self.code
    }

    /// 主提示文本。
    pub fn message(&self) -> &str {
        &self.message
    }

    /// 可操作建议；没有时返回 `None`。
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }
}

/// Truncate on a character boundary; used only for fixed internal messages.
fn bounded(value: String, limit: usize) -> String {
    if value.chars().count() > limit {
        value.chars().take(limit).collect()
    } else {
        value
    }
}

impl fmt::Display for AppError {
    /// 输出「代码: 文案」，便于日志检索与界面共用。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code.as_str(), self.message)?;
        if let Some(hint) = &self.hint {
            write!(formatter, "（{hint}）")?;
        }
        Ok(())
    }
}

impl std::error::Error for AppError {}

/// Crate-wide result alias; validation never panics.
pub type AppResult<T> = std::result::Result<T, AppError>;

/// Convenience constructor shared by validation sites.
pub fn app_error(code: AppErrorCode, message: impl Into<String>) -> AppError {
    AppError::new(code, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Overflowing error text must be truncated, not stored unbounded. This is
    /// the only place where a guest-influenced name could reach a message.
    #[test]
    fn error_text_is_bounded() {
        let error = AppError::new(AppErrorCode::InvalidName, "x".repeat(400));
        assert!(error.message().chars().count() <= 160);
        assert_eq!(error.code(), AppErrorCode::InvalidName);
    }

    /// The hint is part of the rendered error and must also carry a code, so a
    /// UI can act on it without parsing text.
    #[test]
    fn hint_and_code_are_available_for_ui_mapping() {
        let error = AppError::new(AppErrorCode::GroupFull, "分组已满").with_hint("先移除一个条目");
        assert_eq!(error.hint(), Some("先移除一个条目"));
        assert!(error.to_string().contains("group_full"));
    }
}
