// @author kongweiguang

//! macOS authorization facts as reported by the helper.
//!
//! TaoVM never requests, resets or bypasses TCC. The helper only *reads* the
//! current state, and `not_determined` is the honest answer whenever the screen
//! recording preflight is false: macOS does not distinguish "never asked" from
//! "denied" through that API, so the protocol must not guess. Every downstream
//! capability is gated on this value instead of optimistically attempting a
//! capture and interpreting a later failure.

use serde::{Deserialize, Serialize};

/// One permission as observed, not as requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionStatus {
    /// Preflight succeeded; the OS confirms the permission is effective.
    Granted,
    /// The user explicitly denied it (reported only when the API can tell).
    Denied,
    /// Not confirmed; the user has to act in System Settings. Also used when the
    /// public preflight cannot distinguish "never asked" from "denied".
    NotDetermined,
    /// Managed by policy (MDM / parental controls); the user may not be able to
    /// change it and the UI must say so.
    Restricted,
    /// The helper could not determine the state, e.g. an unexpected API failure.
    Unknown,
}

impl PermissionStatus {
    /// 只有 `Granted` 允许开始采集或注入；其余状态一律保守处理。
    pub const fn is_granted(self) -> bool {
        matches!(self, Self::Granted)
    }

    /// 界面用固定文案；不拼接系统返回值，避免把权限提示变成不可控文本。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Granted => "已授权",
            Self::Denied => "已拒绝",
            Self::NotDetermined => "待用户授权",
            Self::Restricted => "受管理限制",
            Self::Unknown => "未知",
        }
    }

    /// 稳定代码用于协议映射与诊断。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::Denied => "denied",
            Self::NotDetermined => "not_determined",
            Self::Restricted => "restricted",
            Self::Unknown => "unknown",
        }
    }
}

/// The two privacy gates this milestone observes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionReport {
    pub screen_recording: PermissionStatus,
    pub accessibility: PermissionStatus,
}

impl PermissionReport {
    /// 构造快照；两个字段都必须显式给出，缺失不是“默认已授权”。
    pub const fn new(screen_recording: PermissionStatus, accessibility: PermissionStatus) -> Self {
        Self {
            screen_recording,
            accessibility,
        }
    }

    /// 屏幕录制是单窗口帧的前提；辅助功能是未来输入注入的前提。P17a 只读状态，
    /// 不调用任何请求 API，因此这里只返回事实。
    pub const fn capture_allowed(self) -> bool {
        self.screen_recording.is_granted()
    }
}

impl Default for PermissionReport {
    /// 默认必须是“未知”而不是“已授权”，否则忘记填写的状态会被当成可用。
    fn default() -> Self {
        Self {
            screen_recording: PermissionStatus::Unknown,
            accessibility: PermissionStatus::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only an explicit grant may open the capture gate. This is the single
    /// most important safety assertion in the protocol layer.
    #[test]
    fn capture_requires_granted_screen_recording() {
        for status in [
            PermissionStatus::Denied,
            PermissionStatus::NotDetermined,
            PermissionStatus::Restricted,
            PermissionStatus::Unknown,
        ] {
            let report = PermissionReport::new(status, PermissionStatus::Granted);
            assert!(!report.capture_allowed(), "{status:?}");
        }
        assert!(
            PermissionReport::new(PermissionStatus::Granted, PermissionStatus::Denied)
                .capture_allowed()
        );
    }

    /// Defaults are used when a helper has not answered yet; defaulting to
    /// `Granted` would allow a capture attempt before any authorization fact.
    #[test]
    fn default_report_is_unknown_not_granted() {
        let report = PermissionReport::default();
        assert_eq!(report.screen_recording, PermissionStatus::Unknown);
        assert_eq!(report.accessibility, PermissionStatus::Unknown);
        assert!(!report.capture_allowed());
    }

    /// Wire values are stable snake_case strings that the Swift helper emits.
    #[test]
    fn wire_names_are_stable() {
        assert_eq!(
            serde_json::to_string(&PermissionStatus::NotDetermined).unwrap(),
            "\"not_determined\""
        );
        assert_eq!(
            serde_json::from_str::<PermissionStatus>("\"restricted\"").unwrap(),
            PermissionStatus::Restricted
        );
    }
}
