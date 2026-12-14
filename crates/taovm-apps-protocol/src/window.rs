// @author kongweiguang

//! Window identity and capture roles.
//!
//! A window is identified by three facts that must all agree: the macOS window
//! number, the owning process id and the bundle identifier. The window number
//! alone is recycled by the system and the pid alone does not identify a window,
//! so requiring all three is what prevents a proxy from silently attaching to
//! another app's window after a restart.

use crate::bundle::BundleId;
use crate::error::{ProtocolErrorCode, ProtocolResult, invalid};
use serde::{Deserialize, Serialize};

/// Strict identity of one guest window.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowRef {
    pub window_id: u64,
    pub owner_pid: u32,
    pub bundle_id: BundleId,
}

impl WindowRef {
    /// 三个字段共同构成身份；任何一项缺失都不是可接受的降级。
    pub fn new(window_id: u64, owner_pid: u32, bundle_id: BundleId) -> ProtocolResult<Self> {
        // 构造与反序列化共用同一套校验，避免两条规则漂移。
        let window = Self {
            window_id,
            owner_pid,
            bundle_id,
        };
        window.validate()?;
        Ok(window)
    }

    /// 判断一帧或一次聚焦请求是否仍指向同一窗口。
    pub fn same_window(&self, other: &Self) -> bool {
        self.window_id == other.window_id
            && self.owner_pid == other.owner_pid
            && self.bundle_id.matches(&other.bundle_id)
    }

    /// 反序列化会直接填充公开字段，绕过 `new` 的零值检查；所有消息入口必须
    /// 再调用一次本方法，避免窗口号/pid 为 0 的“通配”身份进入会话。
    pub fn validate(&self) -> ProtocolResult<()> {
        if self.window_id == 0 {
            return Err(invalid(
                ProtocolErrorCode::InvalidWindow,
                "window_id 必须大于 0",
            ));
        }
        if self.owner_pid == 0 {
            return Err(invalid(
                ProtocolErrorCode::InvalidWindow,
                "owner_pid 必须大于 0",
            ));
        }
        Ok(())
    }

    /// 便捷判断，供会话绑定前的快速拒绝。
    pub fn is_well_formed(&self) -> bool {
        self.window_id != 0 && self.owner_pid != 0
    }
}

/// Main window versus app-owned dialog / auxiliary window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowRole {
    Main,
    Dialog,
}

impl WindowRole {
    /// 弹窗与主窗共用应用身份，但预算、标题与关闭语义不同。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::Dialog => "dialog",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bundle case differences between helper and host must not look like a
    /// different window, otherwise focus and frames are rejected spuriously.
    #[test]
    fn identity_compares_bundle_case_insensitively() {
        let window = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let other = WindowRef::new(42, 900, BundleId::parse("com.apple.safari").unwrap()).unwrap();
        assert!(window.same_window(&other));
    }

    /// A recycled window number with a different pid is a different window and
    /// must never be accepted as "the same" proxy target.
    #[test]
    fn recycled_window_number_with_new_pid_is_different() {
        let first = WindowRef::new(42, 900, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        let second = WindowRef::new(42, 901, BundleId::parse("com.apple.Safari").unwrap()).unwrap();
        assert!(!first.same_window(&second));
    }

    /// Zero values cannot come from a real window; rejecting them prevents a
    /// defaulted struct from becoming a wildcard match.
    #[test]
    fn zero_window_and_pid_are_rejected() {
        let bundle = BundleId::parse("com.apple.finder").unwrap();
        assert!(WindowRef::new(0, 1, bundle.clone()).is_err());
        assert!(WindowRef::new(1, 0, bundle).is_err());
    }
}
