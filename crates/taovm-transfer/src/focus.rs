// @author kongweiguang
//! 多虚拟机焦点代次。
//!
//! 剪贴板必须按当前焦点路由，不能按“最近连接”猜测，否则用户切换虚拟机时
//! 会把内容送到后台机器。焦点每次变化都推进单调代次；会话在获得焦点时绑定
//! 代次，过期代次一律拒绝，必须显式重新绑定。

use uuid::Uuid;

/// 单调递增的焦点代次。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct FocusEpoch(u64);

/// 焦点路由器。
///
/// 会话保存打开或重新绑定时的代次。焦点切走再切回会产生新代次，旧会话因此
/// 不会自动复活；这比“按机器 UUID 判断”更严格，能防止后台会话在切换后继续
/// 收到用户抢占前排队的内容。
#[derive(Debug, Default)]
pub struct FocusRouter {
    focused: Option<Uuid>,
    epoch: FocusEpoch,
}

impl FocusRouter {
    /// 创建无焦点的路由器，代次从 0 开始。
    pub fn new() -> Self {
        Self::default()
    }

    /// 当前焦点机器。
    pub fn focused(&self) -> Option<Uuid> {
        self.focused
    }

    /// 当前焦点代次。
    pub fn epoch(&self) -> FocusEpoch {
        self.epoch
    }

    /// 判断会话绑定的焦点是否仍然有效。
    pub fn is_current(&self, machine: Uuid, epoch: FocusEpoch) -> bool {
        self.focused == Some(machine) && self.epoch == epoch
    }

    /// 设置焦点并推进代次；焦点未变化时不推进，避免无意义地让会话失效。
    pub(crate) fn focus(&mut self, machine: Uuid) -> bool {
        if self.focused == Some(machine) {
            return false;
        }
        self.focused = Some(machine);
        self.epoch = FocusEpoch(self.epoch.0.saturating_add(1));
        true
    }

    /// 清空焦点并推进代次。
    pub(crate) fn clear(&mut self) -> bool {
        if self.focused.is_none() {
            return false;
        }
        self.focused = None;
        self.epoch = FocusEpoch(self.epoch.0.saturating_add(1));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 同一焦点重复设置不应让会话失效；切走再切回必须产生新代次。
    #[test]
    fn epoch_only_advances_on_real_changes() {
        let machine = Uuid::from_u128(7);
        let mut router = FocusRouter::new();
        assert!(router.focus(machine));
        let first = router.epoch();
        assert!(!router.focus(machine));
        assert_eq!(router.epoch(), first);
        assert!(router.focus(Uuid::from_u128(8)));
        assert_ne!(router.epoch(), first);
        assert!(!router.is_current(machine, first));
    }
}
