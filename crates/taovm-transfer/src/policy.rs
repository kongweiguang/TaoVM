// @author kongweiguang
//! 剪贴板方向与类型策略。
//!
//! 默认只开启可信来宾的双向纯文本；图片与文件是独立开关，避免用户第一次
//! 接入时无意同步大量二进制内容。方向按本端角色判断：Host 的“发送”是
//! 宿主到来宾，Guest 的“发送”是来宾到宿主。

use serde::{Deserialize, Serialize};

use crate::identity::Role;

/// 剪贴板内容类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardKind {
    /// 纯文本。
    Text,
    /// 图片。
    Image,
    /// 文件。
    Files,
}

/// 剪贴板方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardDirection {
    /// 关闭。
    Off,
    /// 仅宿主到来宾。
    HostToGuest,
    /// 仅来宾到宿主。
    GuestToHost,
    /// 双向。
    Both,
}

/// 单会话剪贴板策略。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClipboardPolicy {
    /// 允许的方向。
    pub direction: ClipboardDirection,
    /// 是否允许纯文本。
    pub allow_text: bool,
    /// 是否允许图片。
    pub allow_images: bool,
    /// 是否允许文件。
    pub allow_files: bool,
}

impl Default for ClipboardPolicy {
    /// 默认双向文本，图片与文件关闭。
    fn default() -> Self {
        Self {
            direction: ClipboardDirection::Both,
            allow_text: true,
            allow_images: false,
            allow_files: false,
        }
    }
}

impl ClipboardPolicy {
    /// 判断本端能否发送。
    ///
    /// 方向是用户可见的全局策略；`Off` 同时阻止收发，避免只关一半留下隐式
    /// 回流路径。
    pub fn allows_send(&self, role: Role) -> bool {
        matches!(
            (self.direction, role),
            (ClipboardDirection::Both, _)
                | (ClipboardDirection::HostToGuest, Role::Host)
                | (ClipboardDirection::GuestToHost, Role::Guest)
        )
    }

    /// 判断本端能否接收；与发送方向相反。
    pub fn allows_receive(&self, role: Role) -> bool {
        matches!(
            (self.direction, role),
            (ClipboardDirection::Both, _)
                | (ClipboardDirection::HostToGuest, Role::Guest)
                | (ClipboardDirection::GuestToHost, Role::Host)
        )
    }

    /// 判断某类型是否启用。
    pub fn allows_kind(&self, kind: ClipboardKind) -> bool {
        match kind {
            ClipboardKind::Text => self.allow_text,
            ClipboardKind::Image => self.allow_images,
            ClipboardKind::Files => self.allow_files,
        }
    }

    /// 判断全部方向与类型是否都关闭。
    pub fn is_off(&self) -> bool {
        self.direction == ClipboardDirection::Off
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 方向必须按角色解释，不能只看“发送/接收”字面。
    #[test]
    fn direction_is_role_relative() {
        let policy = ClipboardPolicy {
            direction: ClipboardDirection::HostToGuest,
            allow_text: true,
            allow_images: false,
            allow_files: false,
        };
        assert!(policy.allows_send(Role::Host));
        assert!(!policy.allows_send(Role::Guest));
        assert!(policy.allows_receive(Role::Guest));
        assert!(!policy.allows_receive(Role::Host));
    }

    /// 默认策略只开文本，图片和文件必须显式启用。
    #[test]
    fn defaults_only_enable_text() {
        let policy = ClipboardPolicy::default();
        assert!(policy.allows_kind(ClipboardKind::Text));
        assert!(!policy.allows_kind(ClipboardKind::Image));
        assert!(!policy.allows_kind(ClipboardKind::Files));
    }
}
