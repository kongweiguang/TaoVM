// @author kongweiguang

//! State and rules for the "AI 与 MCP" settings page.
//!
//! The page is the user channel of the control channel: it enables the entry,
//! approves one-time pairing codes, revokes grants and takes over. Keeping the
//! rules here (instead of inside the render functions) means the same rules can be
//! asserted without a GPUI window, and a disabled button always has a reason the
//! page can print.
//!
//! Design constraints:
//!
//! * "Enabled" and "paired" are separate facts. The page must never imply that
//!   opening the entry authorized a client.
//! * A dead channel disables every action; the reason is displayed, not hidden.
//! * Revoking every grant is a two-step action because it affects all clients at
//!   once; the arming flag resets after any completed action.

use super::SettingsSection;
use std::time::Duration;
use taovm_application::{ControlChannelState, ControlFeedback, ControlHostSnapshot};

/// Leave time for rendering inside the one-second pairing visibility target.
pub(super) const REFRESH_INTERVAL: Duration = Duration::from_millis(500);

/// Search renders all matches, regardless of the last selected category.
pub(super) fn mcp_visible(section: SettingsSection, query: &str) -> bool {
    if query.is_empty() {
        section == SettingsSection::Mcp
    } else {
        SettingsSection::Mcp.matches(query)
    }
}

/// Keep at most one task. The view uses the start signal to refresh immediately.
pub(super) fn sync_poll_task<T>(
    handle: &mut Option<T>,
    visible: bool,
    spawn: impl FnOnce() -> T,
) -> bool {
    if !visible {
        *handle = None;
        return false;
    }
    if handle.is_some() {
        return false;
    }
    *handle = Some(spawn());
    true
}

/// Fields the page owns beyond the last host snapshot.
#[derive(Debug)]
pub(super) struct ControlPageState {
    /// Last snapshot read from the host. The default says "not read yet" rather
    /// than showing a fake closed channel.
    pub snapshot: ControlHostSnapshot,
    /// Last action result. Success and refusal are both shown; a silent click is
    /// not allowed.
    pub feedback: Option<ControlFeedback>,
    /// Whether "撤销全部授权" is armed by the first click.
    pub revoke_all_armed: bool,
}

impl Default for ControlPageState {
    /// Start from an explicit "not read yet" value so the first poll is always a
    /// change and the page never shows "已关闭" before it knows the state.
    fn default() -> Self {
        Self {
            snapshot: ControlHostSnapshot::unavailable("尚未读取", "等待控制通道状态"),
            feedback: None,
            revoke_all_armed: false,
        }
    }
}

impl ControlPageState {
    /// Replace the snapshot from the host. Returns whether anything the user can
    /// see changed, so the poll can avoid a needless repaint.
    pub fn apply_snapshot(&mut self, snapshot: ControlHostSnapshot) -> bool {
        if self.snapshot == snapshot {
            return false;
        }
        self.snapshot = snapshot;
        true
    }

    /// Record one action result. A successful action disarms the revoke-all
    /// confirmation; a refusal keeps it armed so the user can retry deliberately.
    pub fn apply_feedback(&mut self, feedback: ControlFeedback) {
        if feedback.ok {
            self.revoke_all_armed = false;
        }
        self.feedback = Some(feedback);
    }
}

/// Whether the user may open the entry. Only a running, closed channel qualifies.
pub(super) fn can_enable(snapshot: &ControlHostSnapshot) -> bool {
    snapshot.is_running() && !snapshot.enabled
}

/// Whether the user may close the entry.
pub(super) fn can_disable(snapshot: &ControlHostSnapshot) -> bool {
    snapshot.is_running() && snapshot.enabled
}

/// Whether the user may take over (one-click stop). Not while already paused.
pub(super) fn can_takeover(snapshot: &ControlHostSnapshot) -> bool {
    snapshot.is_running() && !snapshot.paused
}

/// Whether the user may resume AI writes.
pub(super) fn can_resume(snapshot: &ControlHostSnapshot) -> bool {
    snapshot.is_running() && snapshot.paused
}

/// Whether a pairing code can be approved right now.
///
/// Both gates matter: an entry that is closed cannot accept a client even if a
/// request was displayed before it was closed, and a request must exist so the
/// "批准" button cannot submit an empty code.
pub(super) fn can_approve(snapshot: &ControlHostSnapshot, code: &str) -> bool {
    snapshot.is_running()
        && snapshot.enabled
        && !snapshot.paused
        && snapshot.pending_pairing.is_some()
        && !code.trim().is_empty()
}

/// Whether a pending request can be declined.
pub(super) fn can_deny(snapshot: &ControlHostSnapshot) -> bool {
    snapshot.is_running() && snapshot.pending_pairing.is_some()
}

/// Whether one grant can be revoked. Revocation is a local file write, so it stays
/// possible while the entry is closed or the user has taken over.
pub(super) fn can_revoke(snapshot: &ControlHostSnapshot, client_id: &str) -> bool {
    snapshot.is_running()
        && snapshot
            .clients
            .iter()
            .any(|client| client.client_id == client_id)
}

/// Channel status sentence with the reason when it is not running.
pub(super) fn channel_detail(snapshot: &ControlHostSnapshot) -> String {
    match &snapshot.channel {
        ControlChannelState::Running => {
            if snapshot.paused {
                "用户已接管（AI 写入已暂停），读取仍可用。".to_owned()
            } else if snapshot.enabled {
                format!(
                    "已启用；{} 个已配对客户端，{} 个连接，{} 个在途请求。",
                    snapshot.paired_clients, snapshot.connections, snapshot.inflight
                )
            } else {
                "入口已关闭（每次启动默认关闭）。启用后仍需逐个客户端配对。".to_owned()
            }
        }
        ControlChannelState::Unavailable { message, hint } => {
            format!("控制通道未启动：{message}。{hint}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_application::{PairedClientInfo, PendingPairingInfo};

    /// A running channel whose entry is closed.
    fn closed_running() -> ControlHostSnapshot {
        ControlHostSnapshot {
            channel: ControlChannelState::Running,
            enabled: false,
            paused: false,
            connections: 0,
            inflight: 0,
            paired_clients: 0,
            pending_pairing: None,
            clients: Vec::new(),
        }
    }

    /// A running, enabled channel with one paired client.
    fn enabled_running() -> ControlHostSnapshot {
        let mut snapshot = closed_running();
        snapshot.enabled = true;
        snapshot.paired_clients = 1;
        snapshot.clients.push(PairedClientInfo {
            client_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            label: "TaoVM MCP 服务".to_owned(),
            kind: "mcp".to_owned(),
            paired_at_ms: 1,
        });
        snapshot
    }

    /// No action is allowed on a channel that never started: the buttons must be
    /// disabled instead of silently failing after a click.
    #[test]
    fn unavailable_channel_disables_every_action() {
        let snapshot = ControlHostSnapshot::unavailable("端口被占用", "重启工作台");
        assert!(!can_enable(&snapshot));
        assert!(!can_disable(&snapshot));
        assert!(!can_takeover(&snapshot));
        assert!(!can_resume(&snapshot));
        assert!(!can_approve(&snapshot, "ABCD-EFGH"));
        assert!(!can_deny(&snapshot));
        assert!(!can_revoke(
            &snapshot,
            "11111111-1111-4111-8111-111111111111"
        ));
        assert!(channel_detail(&snapshot).contains("端口被占用"));
        assert_eq!(snapshot.status_label(), "控制通道未启动");
    }

    /// Opening and closing the entry are separate from pairing.
    #[test]
    fn entry_toggle_does_not_imply_authorization() {
        let closed = closed_running();
        assert!(can_enable(&closed));
        assert!(!can_disable(&closed));
        assert_eq!(closed.status_label(), "已关闭");
        assert_eq!(closed.paired_clients, 0);

        let enabled = enabled_running();
        assert!(!can_enable(&enabled));
        assert!(can_disable(&enabled));
        assert!(can_takeover(&enabled));
        assert!(!can_resume(&enabled));
        assert_eq!(enabled.status_label(), "已启用");
    }

    /// Takeover pauses writes; enabling stays on so resume does not reopen the
    /// entry as a side effect.
    #[test]
    fn takeover_and_resume_are_separate_decisions() {
        let mut snapshot = enabled_running();
        snapshot.paused = true;
        assert!(!can_takeover(&snapshot));
        assert!(can_resume(&snapshot));
        assert_eq!(snapshot.status_label(), "用户已接管（AI 写入已暂停）");
        assert!(channel_detail(&snapshot).contains("写入已暂停"));
    }

    /// A pairing code may only be submitted for a pending request on an open
    /// entry, and an empty code never qualifies.
    #[test]
    fn approval_requires_pending_request_and_open_entry() {
        let mut snapshot = enabled_running();
        snapshot.pending_pairing = Some(PendingPairingInfo {
            label: "TaoVM 命令行".to_owned(),
            kind: "cli".to_owned(),
            expires_in_seconds: 60,
        });
        assert!(can_approve(&snapshot, "ABCD-EFGH"));
        assert!(can_deny(&snapshot));
        assert!(!can_approve(&snapshot, "   "));

        let mut closed = snapshot.clone();
        closed.enabled = false;
        assert!(!can_approve(&closed, "ABCD-EFGH"));

        let mut paused = snapshot;
        paused.paused = true;
        assert!(!can_approve(&paused, "ABCD-EFGH"));
    }

    /// Revocation is per client and only for a known id; it stays available while
    /// the entry is closed so a user can remove a grant without reopening AI.
    #[test]
    fn revocation_targets_one_known_client() {
        let mut snapshot = enabled_running();
        snapshot.enabled = false;
        snapshot.paused = true;
        let id = "11111111-1111-4111-8111-111111111111";
        assert!(can_revoke(&snapshot, id));
        assert!(!can_revoke(
            &snapshot,
            "22222222-2222-4222-8222-222222222222"
        ));

        let unavailable = ControlHostSnapshot::unavailable("失败", "重启");
        assert!(!can_revoke(&unavailable, id));
    }

    /// A refused feedback keeps the revoke-all confirmation armed; a successful
    /// one disarms it so a later click cannot revoke by accident.
    #[test]
    fn feedback_controls_revoke_all_arming() {
        let mut state = ControlPageState {
            revoke_all_armed: true,
            ..ControlPageState::default()
        };
        state.apply_feedback(ControlFeedback::refused("撤销失败"));
        assert!(state.revoke_all_armed);
        state.apply_feedback(ControlFeedback::ok("已撤销"));
        assert!(!state.revoke_all_armed);
        assert!(state.feedback.is_some_and(|feedback| feedback.ok));
    }

    /// One task belongs to visible MCP content, including a matching search.
    /// Repeated updates keep the handle, and leaving the page drops it.
    #[test]
    fn poll_task_follows_visible_mcp_content() {
        use std::cell::Cell;

        struct PollHandle<'a>(&'a Cell<u32>);
        impl Drop for PollHandle<'_> {
            /// Record cancellation through the same dropped-handle path as GPUI.
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }
        let stopped = Cell::new(0);
        let mut task = None;
        assert!(!sync_poll_task(
            &mut task,
            mcp_visible(SettingsSection::General, ""),
            || panic!()
        ));
        assert!(sync_poll_task(
            &mut task,
            mcp_visible(SettingsSection::Mcp, ""),
            || PollHandle(&stopped)
        ));
        assert!(!sync_poll_task(
            &mut task,
            mcp_visible(SettingsSection::General, "配对"),
            || panic!()
        ));
        assert_eq!(stopped.get(), 0);
        assert!(!sync_poll_task(
            &mut task,
            mcp_visible(SettingsSection::Mcp, "运行时"),
            || panic!()
        ));
        assert_eq!(stopped.get(), 1);
        assert!(sync_poll_task(
            &mut task,
            mcp_visible(SettingsSection::Mcp, ""),
            || PollHandle(&stopped)
        ));
        drop(task);
        assert_eq!(stopped.get(), 2);
    }

    /// An arriving request changes the visible snapshot and enables the same
    /// controls rendered by the settings page once the user types the code.
    #[test]
    fn poll_snapshot_exposes_an_arriving_pairing_request() {
        let mut state = ControlPageState::default();
        let mut next = enabled_running();
        assert!(state.apply_snapshot(next.clone()));
        assert!(!can_deny(&state.snapshot));
        next.pending_pairing = Some(PendingPairingInfo {
            label: "mcp-poller".to_owned(),
            kind: "mcp".to_owned(),
            expires_in_seconds: 119,
        });
        assert!(state.apply_snapshot(next));
        assert_eq!(
            state.snapshot.pending_pairing.as_ref().unwrap().label,
            "mcp-poller"
        );
        assert!(can_deny(&state.snapshot));
        assert!(!can_approve(&state.snapshot, ""));
        assert!(can_approve(&state.snapshot, "ABCD-EFGH"));
        assert!(state.apply_snapshot(enabled_running()));
        assert!(!can_deny(&state.snapshot));
    }

    /// The page starts as "not read" and only reports a change once.
    #[test]
    fn snapshot_updates_report_only_real_changes() {
        let mut state = ControlPageState::default();
        assert_eq!(state.snapshot.status_label(), "控制通道未启动");
        assert!(state.apply_snapshot(closed_running()));
        assert!(!state.apply_snapshot(closed_running()));
        assert_eq!(state.snapshot.status_label(), "已关闭");
    }

    /// Search follows the trimmed six-section keywords: MCP copy/takeover terms
    /// poll this page, while appearance and storage diagnostics never do.
    #[test]
    fn mcp_search_uses_only_real_mcp_keywords() {
        assert!(mcp_visible(SettingsSection::Mcp, "复制"));
        assert!(mcp_visible(SettingsSection::Mcp, "接管"));
        assert!(!mcp_visible(SettingsSection::Mcp, "诊断"));
        assert!(!mcp_visible(SettingsSection::General, "外观"));
        assert!(!mcp_visible(SettingsSection::Diagnostics, ""));
        assert!(
            mcp_visible(SettingsSection::Diagnostics, "mcp"),
            "search mode follows the matching section, not the previous selection"
        );
    }
}
