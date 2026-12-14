// @author kongweiguang

//! Launch planning: reuse before relaunch.
//!
//! The plan's P19 rule is not a UI preference but a state decision: clicking an
//! app that already has a proxy must focus it, clicking an app whose proxy was
//! closed must reopen that window, and an app that is running without a proxy
//! must be activated rather than started a second time. Only when none of those
//! hold may the host ask the helper to launch the app.
//!
//! This module is pure so the rule can be tested without macOS, a helper or a
//! running guest.

use crate::session::{GuestAppSession, WindowKey};
use taovm_apps_protocol::{BundleId, OpenMode, WindowRef};

/// What the host should do for one "open app" gesture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchPlan {
    /// A live proxy exists; bring that host window to front.
    FocusOpenProxy(WindowKey),
    /// A proxy exists but its capture failed; retry/rebind it before considering
    /// activation or a new launch. Without this branch a failed window would be
    /// silently treated as "open" and only show black.
    RetryFailedProxy(WindowKey),
    /// The proxy was closed but the guest window is retained; reopen it with a
    /// new stream. This is still not a relaunch.
    ReopenClosedProxy(WindowKey),
    /// The app runs in the guest and has a window, but no proxy is attached yet.
    ActivateExisting(WindowRef),
    /// Nothing is running; ask the helper to launch. `mode` decides whether the
    /// host will follow with a detached-window capture.
    LaunchInGuest { mode: OpenMode },
}

impl LaunchPlan {
    /// 稳定文本用于诊断；界面按变体分支而不是解析文本。
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::FocusOpenProxy(_) => "focus_open_proxy",
            Self::RetryFailedProxy(_) => "retry_failed_proxy",
            Self::ReopenClosedProxy(_) => "reopen_closed_proxy",
            Self::ActivateExisting(_) => "activate_existing",
            Self::LaunchInGuest { .. } => "launch_in_guest",
        }
    }

    /// 是否复用了已有实例/窗口；用于“未重复启动”的验收断言。
    pub const fn reuses_existing(&self) -> bool {
        !matches!(self, Self::LaunchInGuest { .. })
    }
}

/// Decide how to satisfy an open-app gesture.
///
/// Order is deliberate: a live proxy is focused, a failed proxy is offered for
/// recovery, a closed proxy is reopened, and only then are observed windows and
/// a real launch considered. `observed_windows` is the helper's current window
/// list; it is consulted only when the session has no proxy record, so a stale
/// helper list cannot override the host's own state. Ties are resolved by the
/// smallest window id, which is stable for the helper's snapshot.
pub fn plan_launch(
    session: &GuestAppSession,
    bundle_id: &BundleId,
    mode: OpenMode,
    observed_windows: &[WindowRef],
) -> LaunchPlan {
    if let Some(key) = session.open_windows_for(bundle_id).first() {
        return LaunchPlan::FocusOpenProxy(*key);
    }
    if let Some(key) = session.failed_windows_for(bundle_id).first() {
        return LaunchPlan::RetryFailedProxy(*key);
    }
    if let Some(key) = session.retained_windows_for(bundle_id).first() {
        return LaunchPlan::ReopenClosedProxy(*key);
    }
    let mut candidates: Vec<&WindowRef> = observed_windows
        .iter()
        .filter(|window| window.is_well_formed() && window.bundle_id.matches(bundle_id))
        .collect();
    candidates.sort_by_key(|window| window.window_id);
    if let Some(window) = candidates.first() {
        return LaunchPlan::ActivateExisting((*window).clone());
    }
    LaunchPlan::LaunchInGuest { mode }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{GuestAppSession, Size};
    use taovm_apps_protocol::{FrameBudget, FrameHeader, Generation, StreamId};

    /// Parses a fixed valid bundle id; the launch tests only vary window facts.
    fn bundle(value: &str) -> BundleId {
        BundleId::parse(value).unwrap()
    }

    /// Builds a window identity without touching a real window server.
    fn window(id: u64, pid: u32, bundle_id: &str) -> WindowRef {
        WindowRef::new(id, pid, bundle(bundle_id)).unwrap()
    }

    /// Builds a valid generation-1 frame header for a bound window.
    fn header(window: &WindowRef, stream_id: StreamId, sequence: u64) -> FrameHeader {
        FrameHeader {
            generation: Generation::new(1).unwrap(),
            stream_id,
            sequence,
            window_id: window.window_id,
            owner_pid: window.owner_pid,
            width: 8,
            height: 4,
            stride: 32,
            timestamp_micros: 0,
        }
    }

    /// A live proxy wins even when the helper also reports the window; launching
    /// again would create a duplicate process or a second window.
    #[test]
    fn live_proxy_is_focused_before_anything_else() {
        let mut session = GuestAppSession::new(FrameBudget::single_app()).unwrap();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session
            .bind_main_window(safari.clone(), StreamId::new(1).unwrap())
            .unwrap();
        let plan = plan_launch(
            &session,
            &bundle("com.apple.Safari"),
            OpenMode::QuickLaunch,
            &[safari],
        );
        assert_eq!(plan, LaunchPlan::FocusOpenProxy(key));
        assert!(plan.reuses_existing());
    }

    /// A closed proxy keeps the guest window; the correct action is reopen, not
    /// launch, because unsaved content lives in the existing window.
    #[test]
    fn closed_proxy_is_reopened_not_relaunched() {
        let mut session = GuestAppSession::new(FrameBudget::single_app()).unwrap();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session
            .bind_main_window(safari.clone(), StreamId::new(1).unwrap())
            .unwrap();
        session.close_proxy(key).unwrap();
        let plan = plan_launch(
            &session,
            &bundle("com.apple.Safari"),
            OpenMode::DetachedWindow,
            &[safari],
        );
        assert_eq!(plan, LaunchPlan::ReopenClosedProxy(key));
        assert!(plan.reuses_existing());
    }

    /// A running app with a window but no proxy is activated, preferring the
    /// smallest window id for a deterministic choice.
    #[test]
    fn running_window_is_activated_without_a_proxy() {
        let session = GuestAppSession::new(FrameBudget::single_app()).unwrap();
        let later = window(30, 100, "com.apple.Safari");
        let earlier = window(20, 100, "com.apple.Safari");
        let plan = plan_launch(
            &session,
            &bundle("com.apple.Safari"),
            OpenMode::DetachedWindow,
            &[later, earlier.clone()],
        );
        assert_eq!(plan, LaunchPlan::ActivateExisting(earlier));
    }

    /// A failed proxy must offer retry before activation/launch; otherwise a
    /// black failed window would be focused and never recovered.
    #[test]
    fn failed_proxy_is_retried_before_activation() {
        let mut session = GuestAppSession::new(FrameBudget::single_app()).unwrap();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session
            .bind_main_window(safari.clone(), StreamId::new(1).unwrap())
            .unwrap();
        session
            .note_capture_failure(key, crate::failure::CaptureFailure::CaptureFailed)
            .unwrap();
        let plan = plan_launch(
            &session,
            &bundle("com.apple.Safari"),
            OpenMode::DetachedWindow,
            &[safari],
        );
        assert_eq!(plan, LaunchPlan::RetryFailedProxy(key));
        assert!(plan.reuses_existing());
    }

    /// Only an app with no proxy and no observed window is launched, and the
    /// requested mode is preserved for the helper call.
    #[test]
    fn missing_app_is_launched_with_requested_mode() {
        let session = GuestAppSession::new(FrameBudget::single_app()).unwrap();
        let plan = plan_launch(
            &session,
            &bundle("com.apple.TextEdit"),
            OpenMode::DetachedWindow,
            &[],
        );
        assert_eq!(
            plan,
            LaunchPlan::LaunchInGuest {
                mode: OpenMode::DetachedWindow
            }
        );
        assert!(!plan.reuses_existing());
    }

    /// Windows of another app must never be activated as this app's window,
    /// even when they are the only candidates.
    #[test]
    fn foreign_windows_are_ignored() {
        let session = GuestAppSession::new(FrameBudget::single_app()).unwrap();
        let terminal = window(10, 200, "com.apple.Terminal");
        let plan = plan_launch(
            &session,
            &bundle("com.apple.Safari"),
            OpenMode::QuickLaunch,
            &[terminal],
        );
        assert_eq!(
            plan,
            LaunchPlan::LaunchInGuest {
                mode: OpenMode::QuickLaunch
            }
        );
    }

    /// The plan is independent of the requested mode when an existing instance
    /// is available; "detached" does not justify relaunching.
    #[test]
    fn mode_does_not_override_reuse() {
        let mut session = GuestAppSession::new(FrameBudget::single_app()).unwrap();
        let safari = window(10, 100, "com.apple.Safari");
        session
            .bind_main_window(safari.clone(), StreamId::new(1).unwrap())
            .unwrap();
        session
            .accept_frame(&header(&safari, StreamId::new(1).unwrap(), 0), 0)
            .is_accepted();
        session
            .request_host_size(10, Size::new(900, 600).unwrap())
            .unwrap();
        for mode in [OpenMode::QuickLaunch, OpenMode::DetachedWindow] {
            assert!(
                plan_launch(&session, &bundle("com.apple.Safari"), mode, &[]).reuses_existing()
            );
        }
    }
}
