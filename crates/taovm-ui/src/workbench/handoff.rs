// @author kongweiguang

//! Wake-up between the manager's hand-off queue and the workbench view.
//!
//! Why this module exists: a second launch queues one host-shortcut request in the
//! running manager, and the view has to notice it. The first implementation polled
//! the backend from a foreground timer loop; a later native probe showed the request
//! accepted (`已交给正在运行的管理器：Safari`) while the banner never appeared and the
//! window did not change a single pixel for 12 s. Temporary diagnostics traced the
//! real defect to the startup sequence: the render path claimed "already started"
//! before the desktop entry ran `Workbench::start`, so the poll task was never
//! created at all (fixed in `shell.rs`). This module keeps the delivery *event
//! driven* anyway, because a queue that is only read by a timer is both slower and
//! harder to reason about than one that announces itself.
//!
//! The replacement is a one-way wake-up:
//!
//! * the manager calls the notifier once per *newly* queued request;
//! * the notifier is a non-blocking `try_send` on a capacity-1 channel, so several
//!   requests in a burst coalesce into one wake and the control-host thread never
//!   blocks on the UI;
//! * the view parks **one** future on `recv`, so an idle workbench costs no timer
//!   and no periodic work at all, and no frame is scheduled while nothing arrives;
//! * the wake carries no payload: the view still pulls the request from the backend
//!   (the single authority) and still waits for the user's explicit confirmation.
//!
//! A closed receiver (window closed) makes the wake a no-op, and the view also pulls
//! once at startup and whenever the window is activated, so a wake that was lost to
//! a moment of sleeping never hides a request.
//!
//! P19d/P19e：同一条唤醒也服务于 MCP/CLI 的宿主窗口展示请求。管理器只在**新**请求
//! 入队时唤醒一次；工作台收到后同时拉取快捷方式队列与窗口请求队列，两个消费器共用
//! 这一个容量为 1 的通道，因此空闲时没有任何定时器或帧。

use std::sync::Arc;

/// Sending half. Lives in the desktop entry and is handed to the manager.
#[derive(Clone)]
pub struct HandoffWake {
    sender: async_channel::Sender<()>,
}

/// Receiving half. Lives in the view.
#[derive(Clone)]
pub struct HandoffEvents {
    receiver: async_channel::Receiver<()>,
}

/// Create the pair used by the desktop entry: one wake slot, many senders.
pub fn handoff_channel() -> (HandoffWake, HandoffEvents) {
    // Capacity 1 is deliberate: a wake is a "look at the queue again" signal, not a
    // counter. Coalescing a burst keeps a repeated double-click from queueing a
    // frame storm while the user is reading one banner.
    let (sender, receiver) = async_channel::bounded(1);
    (HandoffWake { sender }, HandoffEvents { receiver })
}

impl HandoffWake {
    /// Wake the view once. Never blocks and never panics; a full slot or a closed
    /// receiver is simply a no-op.
    pub fn notify(&self) {
        let _ = self.sender.try_send(());
    }

    /// Adapter for the manager, which must not depend on the UI crate.
    ///
    /// The closure owns its own sender clone, so the manager never holds the wake
    /// object and a closed window cannot keep anything alive.
    pub fn notifier(&self) -> Arc<dyn Fn() + Send + Sync> {
        let sender = self.sender.clone();
        Arc::new(move || {
            let _ = sender.try_send(());
        })
    }
}

impl HandoffEvents {
    /// Wait for the next wake. `false` means the sender side is gone, which can only
    /// happen when the workbench is closing.
    pub async fn recv(&self) -> bool {
        self.receiver.recv().await.is_ok()
    }

    /// Take a wake that is already pending, for the deliberately cheap call sites
    /// (startup and window activation).
    pub fn try_take(&self) -> bool {
        self.receiver.try_recv().is_ok()
    }
}

/// Whether the view may pull one request now.
///
/// Two rules, both about the user rather than the queue:
/// * one banner at a time, so a second request never replaces a request the user is
///   reading (the manager queue keeps the rest in order);
/// * never more than one pull in flight, so two wakes cannot take two requests and
///   show the first one twice.
pub(super) fn should_pull(pending_banner: bool, pull_in_flight: bool) -> bool {
    !pending_banner && !pull_in_flight
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wake is delivered exactly once and coalesces while it is still pending.
    #[test]
    fn handoff_wake_is_coalesced_and_delivered_once() {
        let (wake, events) = handoff_channel();
        assert!(
            !events.try_take(),
            "nothing is pending before the first wake"
        );
        wake.notify();
        wake.notify();
        wake.notify();
        assert!(events.try_take(), "one wake survives a burst");
        assert!(!events.try_take(), "coalesced wakes are not replayed");
    }

    /// The manager's notifier is a plain closure: it must not block and must survive
    /// the wake object being dropped (the manager may outlive a closed window).
    #[test]
    fn notifier_keeps_working_after_the_wake_handle_is_dropped() {
        let (wake, events) = handoff_channel();
        let notifier = wake.notifier();
        drop(wake);
        notifier();
        assert!(events.try_take());
    }

    /// One banner at a time, and never two pulls at once.
    #[test]
    fn only_one_request_is_pulled_at_a_time() {
        assert!(should_pull(false, false));
        assert!(!should_pull(true, false), "a shown banner owns the slot");
        assert!(!should_pull(false, true), "a pull is already in flight");
        assert!(!should_pull(true, true));
    }
}
