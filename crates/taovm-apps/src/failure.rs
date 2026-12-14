// @author kongweiguang

//! Capture failures and their recovery classification.
//!
//! A proxy window has three observable states: waiting for a first frame,
//! streaming, or failed. The failure must carry a stable reason so the UI can
//! explain what happened and offer exactly one next step. Two families exist:
//!
//! * retryable failures (permission, transient capture, budget) can restart on
//!   the same window identity with a new stream id;
//! * identity/window failures require re-reading the window list and rebinding,
//!   because retrying the same stale identity would fail forever.
//!
//! The mapping from helper codes is deliberately total: an unknown code becomes
//! `CaptureFailed`, never "success" and never a silent retry loop.

use taovm_apps_protocol::HelperErrorCode;

/// Stable reason a capture start or an active stream failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptureFailure {
    /// Screen recording is not granted (TCC); the user must act first.
    PermissionDenied,
    /// The bound window no longer exists; identity must be re-read.
    WindowGone,
    /// The window id/pid/bundle no longer match; identity must be rebound.
    IdentityMismatch,
    /// The negotiated frame budget could not be honored.
    BudgetRejected,
    /// Generic ScreenCaptureKit/helper failure; retry once before degrading.
    CaptureFailed,
    /// The helper connection went away during capture.
    TransportLost,
}

impl CaptureFailure {
    /// 稳定代码用于日志、验收记录与 UI 分支。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PermissionDenied => "permission_denied",
            Self::WindowGone => "window_gone",
            Self::IdentityMismatch => "identity_mismatch",
            Self::BudgetRejected => "budget_rejected",
            Self::CaptureFailed => "capture_failed",
            Self::TransportLost => "transport_lost",
        }
    }

    /// 固定展示文本，不含助手原始错误或来宾内容。
    pub const fn label(self) -> &'static str {
        match self {
            Self::PermissionDenied => "屏幕录制未授权",
            Self::WindowGone => "窗口已不存在",
            Self::IdentityMismatch => "窗口身份已变化",
            Self::BudgetRejected => "帧预算无法满足",
            Self::CaptureFailed => "采集启动失败",
            Self::TransportLost => "助手连接已中断",
        }
    }

    /// 固定恢复建议；重试与换绑必须明确区分，避免对失效身份反复重试。
    pub const fn hint(self) -> &'static str {
        match self {
            Self::PermissionDenied => {
                "打开 系统设置 → 隐私与安全性 → 屏幕录制，授权后重启助手并重试"
            }
            Self::WindowGone => "重新读取该应用的窗口列表，选择仍在的窗口换绑",
            Self::IdentityMismatch => "重新读取窗口身份后换绑，不要复用旧窗口号",
            Self::BudgetRejected => "降低窗口尺寸或帧率后重试",
            Self::CaptureFailed => "先重试一次；持续失败时保留完整桌面作为降级",
            Self::TransportLost => "等待助手重连后重试采集",
        }
    }

    /// 是否必须换绑新窗口身份（而不是原窗口重试）。
    pub const fn requires_rebind(self) -> bool {
        matches!(self, Self::WindowGone | Self::IdentityMismatch)
    }

    /// 是否允许同一身份、新流标识重试。
    pub const fn is_retryable(self) -> bool {
        !self.requires_rebind()
    }

    /// 把助手固定错误码收敛到领域失败类型。未知码按通用采集失败处理，
    /// 不能因为“没识别”而放行或自动成功。
    pub const fn from_helper(code: HelperErrorCode) -> Self {
        match code {
            HelperErrorCode::ScreenRecordingNotGranted => Self::PermissionDenied,
            HelperErrorCode::WindowNotFound => Self::WindowGone,
            HelperErrorCode::WindowIdentityMismatch => Self::IdentityMismatch,
            HelperErrorCode::FrameBudgetUnsupported | HelperErrorCode::FrameTooLarge => {
                Self::BudgetRejected
            }
            HelperErrorCode::ShuttingDown | HelperErrorCode::UnsupportedVersion => {
                Self::TransportLost
            }
            HelperErrorCode::BadRequest
            | HelperErrorCode::AppNotFound
            | HelperErrorCode::LaunchFailed
            | HelperErrorCode::AccessibilityNotGranted
            | HelperErrorCode::InputNotFocused
            | HelperErrorCode::CaptureFailed
            | HelperErrorCode::StreamLimit
            | HelperErrorCode::UnsupportedRequest
            | HelperErrorCode::Internal => Self::CaptureFailed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two families drive different UI actions, so the classification must
    /// be exact. A wrong "retryable" bit would either loop forever on a dead
    /// window or force an unnecessary rebind on a transient permission issue.
    #[test]
    fn retry_and_rebind_families_are_explicit() {
        for failure in [
            CaptureFailure::PermissionDenied,
            CaptureFailure::BudgetRejected,
            CaptureFailure::CaptureFailed,
            CaptureFailure::TransportLost,
        ] {
            assert!(failure.is_retryable(), "{failure:?}");
            assert!(!failure.requires_rebind(), "{failure:?}");
        }
        for failure in [CaptureFailure::WindowGone, CaptureFailure::IdentityMismatch] {
            assert!(!failure.is_retryable(), "{failure:?}");
            assert!(failure.requires_rebind(), "{failure:?}");
        }
    }

    /// Every helper code must map to a defined failure; an unknown code must
    /// never become success or an automatic retry of a stale identity.
    #[test]
    fn helper_codes_map_to_defined_failures() {
        assert_eq!(
            CaptureFailure::from_helper(HelperErrorCode::ScreenRecordingNotGranted),
            CaptureFailure::PermissionDenied
        );
        assert_eq!(
            CaptureFailure::from_helper(HelperErrorCode::WindowNotFound),
            CaptureFailure::WindowGone
        );
        assert_eq!(
            CaptureFailure::from_helper(HelperErrorCode::WindowIdentityMismatch),
            CaptureFailure::IdentityMismatch
        );
        assert_eq!(
            CaptureFailure::from_helper(HelperErrorCode::FrameBudgetUnsupported),
            CaptureFailure::BudgetRejected
        );
        assert_eq!(
            CaptureFailure::from_helper(HelperErrorCode::FrameTooLarge),
            CaptureFailure::BudgetRejected
        );
        assert_eq!(
            CaptureFailure::from_helper(HelperErrorCode::ShuttingDown),
            CaptureFailure::TransportLost
        );
        assert_eq!(
            CaptureFailure::from_helper(HelperErrorCode::UnsupportedVersion),
            CaptureFailure::TransportLost
        );
        for code in [
            HelperErrorCode::BadRequest,
            HelperErrorCode::AppNotFound,
            HelperErrorCode::LaunchFailed,
            HelperErrorCode::AccessibilityNotGranted,
            HelperErrorCode::InputNotFocused,
            HelperErrorCode::CaptureFailed,
            HelperErrorCode::StreamLimit,
            HelperErrorCode::UnsupportedRequest,
            HelperErrorCode::Internal,
        ] {
            assert_eq!(
                CaptureFailure::from_helper(code),
                CaptureFailure::CaptureFailed,
                "{code:?}"
            );
        }
    }

    /// Codes and hints are fixed, bounded and path-free; they are rendered
    /// directly by the host UI and must not carry guest content.
    #[test]
    fn failure_text_is_fixed_and_path_free() {
        for failure in [
            CaptureFailure::PermissionDenied,
            CaptureFailure::WindowGone,
            CaptureFailure::IdentityMismatch,
            CaptureFailure::BudgetRejected,
            CaptureFailure::CaptureFailed,
            CaptureFailure::TransportLost,
        ] {
            assert!(!failure.as_str().is_empty());
            assert!(!failure.label().is_empty());
            assert!(!failure.hint().is_empty());
            for text in [failure.label(), failure.hint()] {
                assert!(!text.contains('/'));
                assert!(!text.contains('\\'));
                assert!(!text.contains('\n'));
            }
        }
    }
}
