// @author kongweiguang

//! AI 控制策略状态与来宾执行写入的顺序闸门。

use std::sync::{Condvar, Mutex};

/// 控制入口开关、用户接管标志与策略闸门的共享状态。
///
/// 为什么把“策略变更”和“来宾命令提交/写入”放进同一把 FIFO 闸门：`enabled`、
/// `paused`、客户端授权登记与后端终端表分属不同锁；如果请求只读取一次快照或在
/// 调用后端前后补查，仍然存在检查后、投递前的空窗。持闸门覆盖“策略变更 + 停止
/// 扫描”与“活策略/授权复核 + 后端调用”两段临界区后，两者有确定全序：先进入的
/// 写入要么在策略扫描前完成并被随后的扫描停止，要么策略先完成使后进入的写入在
/// 触达后端前被拒。闸门按票号先进先出，避免在途请求与策略变更互相饿死，也让
/// 确定性竞态回归可以按已知顺序排队。
pub(crate) struct ControlPolicy {
    gate: Mutex<GateOrder>,
    gate_ready: Condvar,
    enabled: Mutex<bool>,
    paused: Mutex<bool>,
}

/// 票号闸门的排队状态。
#[derive(Default)]
struct GateOrder {
    next_ticket: u64,
    serving: u64,
}

/// 持有策略闸门的 RAII 凭证；释放时推进下一位等待者。
pub(crate) struct PolicyGateGuard<'a> {
    policy: &'a ControlPolicy,
}

impl Drop for PolicyGateGuard<'_> {
    /// 释放时只推进服务票号并唤醒等待者；等待循环自己核对票号，避免通知丢失
    /// 时出现插队或永久等待。临界区 panic 时 Drop 仍会执行，后续策略操作不会
    /// 因一次异常永久卡死。
    fn drop(&mut self) {
        let mut order = self
            .policy
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        order.serving = order.serving.wrapping_add(1);
        self.policy.gate_ready.notify_all();
    }
}

impl ControlPolicy {
    /// 构造关闭入口、未接管的初始策略状态。
    pub(crate) fn new() -> Self {
        Self {
            gate: Mutex::new(GateOrder::default()),
            gate_ready: Condvar::new(),
            enabled: Mutex::new(false),
            paused: Mutex::new(false),
        }
    }

    /// 取得策略闸门；等待按票号先进先出，不依赖线程调度。
    ///
    /// 锁中毒时恢复内部状态而不是返回无保护路径：策略闸门必须始终可用，否则
    /// 一次 panic 会让撤销/接管无法再阻挡后续写入。
    pub(crate) fn lock_gate(&self) -> PolicyGateGuard<'_> {
        let mut order = self
            .gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let ticket = order.next_ticket;
        order.next_ticket = order.next_ticket.wrapping_add(1);
        while order.serving != ticket {
            order = self
                .gate_ready
                .wait(order)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        drop(order);
        PolicyGateGuard { policy: self }
    }

    /// 入口开关的最近值；锁中毒按关闭处理，避免误放行。
    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled.lock().map(|value| *value).unwrap_or(false)
    }

    /// 用户接管标志的最近值；锁中毒按已接管处理，宁可拒绝写入也不误放行。
    pub(crate) fn is_paused(&self) -> bool {
        self.paused.lock().map(|value| *value).unwrap_or(true)
    }

    /// 设置入口开关并返回此前状态；调用方必须持有 [`Self::lock_gate`] 的凭证，
    /// 这样开关变化与停止扫描和执行面提交处于同一全序。
    pub(crate) fn set_enabled(&self, enabled: bool) -> bool {
        let mut value = self
            .enabled
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = *value;
        *value = enabled;
        previous
    }

    /// 设置用户接管标志并返回此前状态；调用方必须持有策略闸门。
    pub(crate) fn set_paused(&self, paused: bool) -> bool {
        let mut value = self
            .paused
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = *value;
        *value = paused;
        previous
    }
}
