// @author kongweiguang

//! P17b/P18 application layer for the guest app catalog and detached windows.
//!
//! Why this module exists and what it deliberately does not do:
//!
//! * The pure rules already live in `taovm-apps` (P17a). This module owns the
//!   *stateful* part the view cannot: the per-machine launcher layout, the
//!   catalog snapshot, the proxy session and the routing keys. Re-implementing
//!   any of those rules here would let the gate and the UI disagree.
//! * The real channel is an adapter over the paired Tools session; this module
//!   never learns a socket, path or helper command. [`GuestAppsChannel`] is the
//!   stable seam. [`UnavailableAppsChannel`] remains a refusing adapter used by
//!   tests/builds without any relay and never fabricates a catalog. A fixture
//!   adapter lives in `taovm-manager` and is reachable only through an explicit
//!   developer flag on a private data root, so no fixture data can enter a normal
//!   user profile.
//! * Routing and capture are keyed by machine *and* engine generation. A window
//!   record opened under generation N is never reused after the machine restarts;
//!   the session is dropped with an explicit notice instead of silently
//!   re-pointing a host window at a different guest process. Binding a window only
//!   records identity; starting/stopping the helper capture is an explicit
//!   lifecycle step so retry/rebind/reconnect can reuse the same guest window.
//! * No screen capture, host input, process control or filesystem access happens
//!   here. Frames are validated and counted for budget/identity decisions; the
//!   pixels come from the adapter and remain "no picture" until a real helper
//!   channel produces them.

use crate::app_shortcuts::{HostShortcut, ShortcutDispatch};
use crate::{ServiceError, ServiceErrorCode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicU64, Ordering},
};
use taovm_apps::{
    AppCatalog, AppError, AppErrorCode, AppGroups, FrameDecision, GroupSort, GuestAppSession,
    InputDecision, InputRejection, LaunchPlan, ProxyClose, SessionState, plan_launch,
};
use taovm_apps_host::{HostPlatform, HostStatus};
use taovm_apps_protocol::{AppListEntry, FrameBudget, FrameHeader, Generation, HelperErrorCode};
// Re-exported so the view names one surface (`taovm_application::apps`) instead of
// importing the rule, protocol and host-status crates directly. That keeps the
// dependency direction checkable, not just conventional.
pub use taovm_apps::{
    AppEntry, CaptureFailure, GroupKind, IconImage, Size, StreamPhase, WindowKey, named_entry,
};
pub use taovm_apps_host::{
    AppCapability, CapabilityEntry, CapabilityReport, CapabilityStatus, Limitation, Readiness,
};
pub use taovm_apps_protocol::{
    BundleId, IconBytes, OpenMode, OpenOutcome, StreamId, WindowRef, WindowRole,
};

/// Host window key named at the backend contract. It is the same value the rule
/// layer uses; the alias exists so a reader of the trait sees the app domain.
pub type AppsWindowKey = WindowKey;
use taovm_domain::MachineId;

/// Mirrors the group ceiling in `taovm-apps`; persisted layouts must obey the
/// same bound so a hand-edited file cannot grow the UI past a reviewable size.
pub const MAX_LAYOUT_ENTRIES: usize = taovm_apps::MAX_GROUP_ENTRIES;
/// Icon requests are one round trip each. A catalog of 512 apps must not turn a
/// single refresh into hundreds of serialized helper calls, so only the first
/// `MAX_ICON_FETCHES` visible entries are enriched; the rest keep the fallback
/// tile until the user opens them.
pub const MAX_ICON_FETCHES: usize = 64;

/// Persisted ordering of one launcher group. `Manual` keeps the stored order;
/// the other modes derive a view order without rewriting it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppsSort {
    #[default]
    Manual,
    DisplayName,
    LastUsed,
    RunningFirst,
}

impl AppsSort {
    /// Menu order shared by the management dialog and persistence.
    pub const ALL: [Self; 4] = [
        Self::Manual,
        Self::DisplayName,
        Self::LastUsed,
        Self::RunningFirst,
    ];

    /// Stable UI text; not a persistence branch.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Manual => "手动",
            Self::DisplayName => "名称",
            Self::LastUsed => "最近使用",
            Self::RunningFirst => "运行中优先",
        }
    }

    /// Map onto the rule-only sort enum.
    pub const fn group_sort(self) -> GroupSort {
        match self {
            Self::Manual => GroupSort::Manual,
            Self::DisplayName => GroupSort::DisplayName,
            Self::LastUsed => GroupSort::LastUsed,
            Self::RunningFirst => GroupSort::RunningFirst,
        }
    }

    /// Reordering is only meaningful while the stored order is what the user
    /// sees; the command layer refuses a move under a derived sort.
    pub const fn is_manual(self) -> bool {
        matches!(self, Self::Manual)
    }
}

/// One persisted launcher entry. The bundle is stored as text because the
/// layout file must stay readable and repairable when a bundle id becomes
/// invalid; `last_used_micros` restores the "recently used" view after a restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppsLayoutEntry {
    pub bundle_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_micros: Option<u64>,
}

/// Persisted per-machine launcher state. Group order is the manual order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppsLayout {
    pub quick_launch: Vec<AppsLayoutEntry>,
    pub detached_window: Vec<AppsLayoutEntry>,
    pub sort: AppsSort,
}

impl AppsLayout {
    /// Repair values that are valid JSON but invalid layout state: unknown
    /// bundle ids, duplicates (case-insensitive), control characters and entries
    /// past the group ceiling are dropped and counted. A damaged file must not
    /// block the machine page, and it must not be silently rewritten either.
    pub fn normalize(&mut self) -> usize {
        let mut dropped = 0;
        for list in [&mut self.quick_launch, &mut self.detached_window] {
            let mut seen: Vec<BundleId> = Vec::new();
            let mut kept: Vec<AppsLayoutEntry> = Vec::new();
            for entry in list.drain(..) {
                if kept.len() >= MAX_LAYOUT_ENTRIES {
                    dropped += 1;
                    continue;
                }
                let trimmed = entry.bundle_id.trim();
                let bundle = match BundleId::parse(trimmed) {
                    Ok(bundle) => bundle,
                    Err(_) => {
                        dropped += 1;
                        continue;
                    }
                };
                if seen.iter().any(|existing| existing.matches(&bundle)) {
                    dropped += 1;
                    continue;
                }
                seen.push(bundle.clone());
                kept.push(AppsLayoutEntry {
                    bundle_id: bundle.as_str().to_owned(),
                    last_used_micros: entry.last_used_micros,
                });
            }
            *list = kept;
        }
        dropped
    }

    /// Total pinned entries across both groups.
    pub fn entry_count(&self) -> usize {
        self.quick_launch.len() + self.detached_window.len()
    }

    /// Rebuild the rule-layer groups. Missing catalog entries are intentionally
    /// kept: the user pinned them, and silently deleting a pin because a guest
    /// app was not installed yet would lose their configuration.
    pub fn groups(&self) -> AppGroups {
        let mut groups = AppGroups::new();
        for (kind, list) in [
            (GroupKind::QuickLaunch, &self.quick_launch),
            (GroupKind::DetachedWindow, &self.detached_window),
        ] {
            for entry in list {
                let Ok(bundle) = BundleId::parse(&entry.bundle_id) else {
                    continue;
                };
                let group = groups.group_mut(kind);
                if group.add(bundle.clone()) != taovm_apps::AddOutcome::Added {
                    continue;
                }
                if let Some(used) = entry.last_used_micros {
                    group.mark_used(&bundle, used);
                }
            }
        }
        groups
    }

    /// Capture the current manual order back into the persisted shape.
    pub fn capture(groups: &AppGroups, sort: AppsSort) -> Self {
        let capture = |kind: GroupKind| {
            groups
                .group(kind)
                .entries()
                .iter()
                .map(|entry| AppsLayoutEntry {
                    bundle_id: entry.bundle_id().as_str().to_owned(),
                    last_used_micros: entry.last_used_micros(),
                })
                .collect::<Vec<_>>()
        };
        Self {
            quick_launch: capture(GroupKind::QuickLaunch),
            detached_window: capture(GroupKind::DetachedWindow),
            sort,
        }
    }
}

/// Which adapter backs the app feature. The workbench must be able to say
/// whether it is showing production state or the isolated fixture, because a
/// fixture channel never represents a real guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppsAdapterKind {
    /// No helper channel in this build.
    Unavailable,
    /// A real macOS helper channel.
    HostHelper,
    /// Developer-only fixture on a private data root.
    Fixture,
}

impl AppsAdapterKind {
    /// Whether this adapter's catalog is synthetic.
    pub const fn is_fixture(self) -> bool {
        matches!(self, Self::Fixture)
    }

    /// Stable label for the page header and diagnostics.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unavailable => "未接入",
            Self::HostHelper => "macOS 应用助手",
            Self::Fixture => "隔离夹具",
        }
    }
}

/// One adapter observation bundle: the capability report plus which adapter
/// produced it. The report is authoritative for gating; the label only explains
/// which implementation answered.
#[derive(Debug, Clone)]
pub struct AppsChannelStatus {
    pub report: CapabilityReport,
    pub adapter: AppsAdapterKind,
    /// Adapter-specific reason shown next to the capability rows. It is a hint,
    /// never a substitute for the report: an adapter cannot talk a row open.
    pub detail: Option<String>,
}

impl AppsChannelStatus {
    /// Adapter-kind shortcut so callers do not compare `report.platform`.
    pub const fn is_fixture(&self) -> bool {
        self.adapter.is_fixture()
    }
}

/// Channel failure categories. They are mapped once, in `channel_to_service`,
/// so the UI sees the same application error shape as every other use case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppsChannelErrorCode {
    NotReady,
    UnsupportedHost,
    Rejected,
    Failed,
    Protocol,
    StaleGeneration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppsChannelError {
    code: AppsChannelErrorCode,
    message: String,
    /// Stable helper error when the failure came from an `error` response. It is
    /// kept separate from `code` so the application can map `permission_denied`
    /// or `window_gone` without parsing the human message.
    helper: Option<HelperErrorCode>,
}

impl AppsChannelError {
    /// Build a bounded error. Messages come from the adapter and are expected to
    /// avoid paths, titles and raw helper output.
    pub fn new(code: AppsChannelErrorCode, message: impl Into<String>) -> Self {
        let mut message = message.into();
        if message.chars().count() > 200 {
            message = message.chars().take(200).collect();
        }
        Self {
            code,
            message,
            helper: None,
        }
    }

    /// Attach the helper's stable code so capture/input gates can choose a
    /// precise failure and next step.
    pub fn with_helper(mut self, helper: HelperErrorCode) -> Self {
        self.helper = Some(helper);
        self
    }

    /// Stable category used for mapping.
    pub const fn code(&self) -> AppsChannelErrorCode {
        self.code
    }

    /// Helper code when the failure originated from an `error` response.
    pub const fn helper(&self) -> Option<HelperErrorCode> {
        self.helper
    }

    /// User-facing text.
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// One launch request handed to the adapter. It carries no paths and no command
/// line: the helper resolves the bundle itself. `machine_generation` is the
/// routing key for the helper connection, never the frame/input session
/// generation.
#[derive(Debug, Clone)]
pub struct AppsOpenRequest<'a> {
    pub machine: MachineId,
    pub machine_generation: u64,
    pub bundle: &'a BundleId,
    pub mode: OpenMode,
}

/// Adapter answer for one open gesture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppsOpenReply {
    pub outcome: OpenOutcome,
    /// Main window identity when the helper launched or found one. `None` keeps
    /// the gesture at "activated in guest" without a proxy window.
    pub window: Option<WindowRef>,
}

/// Pointer button as a stable application value. Platform button enums stay in
/// the view; the transport sees this small set only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppsPointerButton {
    Left,
    Right,
    Middle,
}

/// One input event forwarded to the guest through the authenticated channel.
///
/// It exists so input has exactly one path: the same helper connection that
/// served the window identity. There is no host-level injection API in this
/// crate and no fallback that bypasses the channel.
#[derive(Debug, Clone, PartialEq)]
pub enum AppsInputEvent {
    /// Normalized position inside the guest surface (`0.0..=1.0`). Keeping the
    /// value normalized means the view never has to know guest DPI.
    PointerMove {
        x: f64,
        y: f64,
    },
    PointerButton {
        button: AppsPointerButton,
        pressed: bool,
    },
    Wheel {
        delta_x: f64,
        delta_y: f64,
    },
    Key {
        /// GPUI's normalized key name (`a`, `shift`, `up`, …). The guest maps it
        /// to its own key code; this crate never guesses a platform keycode.
        key: String,
        /// Modifiers that were down for this event.
        ///
        /// Why they are part of the value instead of read from a global: a
        /// keystroke without its modifiers is a different command (`cmd+s` becomes
        /// a literal `s` in the guest). Carrying them per event also lets a
        /// synthesized release on blur report exactly what was pressed.
        modifiers: AppsKeyModifiers,
        pressed: bool,
    },
    Text {
        text: String,
    },
}

/// Modifier state attached to one key event.
///
/// The host reports what the user pressed; translating `platform` to the guest's
/// Command/Meta key belongs to the adapter that owns the helper protocol. Keeping
/// the raw set here means a future mapping cannot be baked into the view.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AppsKeyModifiers {
    pub control: bool,
    pub alt: bool,
    pub shift: bool,
    /// Command on macOS, Windows/Super key on Windows.
    pub platform: bool,
    /// `fn` on Apple keyboards; reported so a future adapter can decide.
    pub function: bool,
}

impl AppsKeyModifiers {
    /// No modifier is held. Used by synthesized events and tests.
    pub const fn none() -> Self {
        Self {
            control: false,
            alt: false,
            shift: false,
            platform: false,
            function: false,
        }
    }

    /// Whether no modifier is held.
    pub const fn is_none(&self) -> bool {
        !(self.control || self.alt || self.shift || self.platform || self.function)
    }

    /// Stable diagnostic form (`shift+platform`). Never parsed back.
    pub fn label(&self) -> String {
        let mut parts = Vec::new();
        if self.control {
            parts.push("control");
        }
        if self.alt {
            parts.push("alt");
        }
        if self.shift {
            parts.push("shift");
        }
        if self.platform {
            parts.push("platform");
        }
        if self.function {
            parts.push("function");
        }
        if parts.is_empty() {
            "none".to_owned()
        } else {
            parts.join("+")
        }
    }
}

impl AppsInputEvent {
    /// Stable code used in diagnostics and tests.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::PointerMove { .. } => "pointer_move",
            Self::PointerButton { .. } => "pointer_button",
            Self::Wheel { .. } => "wheel",
            Self::Key { .. } => "key",
            Self::Text { .. } => "text",
        }
    }

    /// The key/button a press event holds down. `None` means nothing must be
    /// released when focus or the channel disappears.
    pub fn press_target(&self) -> Option<AppsInputHold> {
        match self {
            Self::Key {
                key,
                modifiers,
                pressed: true,
            } => Some(AppsInputHold::Key {
                key: key.clone(),
                modifiers: *modifiers,
            }),
            Self::PointerButton {
                button,
                pressed: true,
            } => Some(AppsInputHold::Button(*button)),
            _ => None,
        }
    }

    /// The key/button a release event clears.
    pub fn release_target(&self) -> Option<AppsInputHold> {
        match self {
            Self::Key {
                key,
                modifiers,
                pressed: false,
            } => Some(AppsInputHold::Key {
                key: key.clone(),
                modifiers: *modifiers,
            }),
            Self::PointerButton {
                button,
                pressed: false,
            } => Some(AppsInputHold::Button(*button)),
            _ => None,
        }
    }
}

/// One pressed key or button, tracked so it can be released when focus, the
/// generation or the channel goes away. A guest that still thinks Shift is down
/// after a disconnect is a real defect, not a cosmetic one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppsInputHold {
    /// A held key remembers the modifiers of its press, so the synthesized
    /// release on blur/reconnect describes the same chord the guest saw.
    Key {
        key: String,
        modifiers: AppsKeyModifiers,
    },
    Button(AppsPointerButton),
}

impl AppsInputHold {
    /// Build the release event for this hold.
    pub fn release_event(&self) -> AppsInputEvent {
        match self {
            Self::Key { key, modifiers } => AppsInputEvent::Key {
                key: key.clone(),
                modifiers: *modifiers,
                pressed: false,
            },
            Self::Button(button) => AppsInputEvent::PointerButton {
                button: *button,
                pressed: false,
            },
        }
    }
}

/// One bounded input request. The window identity, stream and helper session
/// generation travel with every event so a stale send cannot target a different
/// guest window or a previous helper session. `machine_generation` is the
/// routing key; `session_generation` is the frame/input identity.
#[derive(Debug, Clone)]
pub struct AppsInputRequest<'a> {
    pub machine: MachineId,
    pub machine_generation: u64,
    pub session_generation: u64,
    /// Stream that currently owns the window. The helper refuses input for any
    /// other stream of the same app, so a background W2 cannot receive W1 input.
    pub stream_id: StreamId,
    pub window: &'a WindowRef,
    pub event: &'a AppsInputEvent,
}

/// One explicit guest-window focus request.
///
/// The host focus gate already knows the window is live and has a frame. This
/// request is what makes the **guest** app/window frontmost; without it the
/// helper still sees a background app and rejects input even though the host
/// proxy window looks focused.
#[derive(Debug, Clone)]
pub struct AppsFocusRequest<'a> {
    pub machine: MachineId,
    pub machine_generation: u64,
    pub session_generation: u64,
    pub stream_id: StreamId,
    pub window: &'a WindowRef,
}

/// One explicit release of held guest input.
///
/// It is separate from `input` on purpose: after a capture failure, a closed
/// proxy or a lost focus the ordinary input gate must stay closed, but the
/// guest still has to receive the key/button ups. The helper treats this as a
/// recovery operation and releases all held input regardless of focus.
#[derive(Debug, Clone)]
pub struct AppsReleaseInputRequest<'a> {
    pub machine: MachineId,
    pub machine_generation: u64,
    pub session_generation: u64,
    pub stream_id: StreamId,
    pub window: &'a WindowRef,
}

/// One bounded frame poll. `timeout_millis` is observed by the adapter; the
/// application layer never blocks the UI thread waiting for pixels.
#[derive(Debug, Clone)]
pub struct AppsFrameRequest<'a> {
    pub machine: MachineId,
    pub machine_generation: u64,
    pub session_generation: u64,
    pub window: &'a WindowRef,
    pub stream_id: StreamId,
    pub after_sequence: u64,
    pub timeout_millis: u64,
}

/// Pixels as they arrive from the adapter, before identity validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppsRawFrame {
    pub header: FrameHeader,
    pub pixels: Vec<u8>,
}

/// One validated BGRA frame ready for rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppsFrame {
    pub key: WindowKey,
    pub sequence: u64,
    pub width: u32,
    pub height: u32,
    /// BGRA8, exactly `width * height * 4` bytes. The view converts this to its
    /// own image type; this crate never depends on a renderer.
    pub bgra: Vec<u8>,
}

/// Result of one frame poll. The distinction matters to the view: `Idle` keeps
/// polling, `NotStreaming` means reload the session before polling again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppsFramePoll {
    Frame(AppsFrame),
    Idle,
    NotStreaming,
}

/// Everything needed for one frame poll, captured while the service lock is held.
/// The manager releases the lock before waiting on the adapter, so a slow frame
/// poll for one window cannot block focus, input or close for another window of
/// the same machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppsFramePollRequest {
    pub machine: MachineId,
    pub machine_generation: u64,
    pub session_generation: u64,
    pub key: WindowKey,
    pub window: WindowRef,
    pub stream_id: StreamId,
    pub after_sequence: u64,
    pub timeout_millis: u64,
    /// 受控代理帧轮询的原始所有权/代次/实例守护；旧式调用为空。
    pub guard: Option<AppsWindowGuard>,
}

impl AppsFramePollRequest {
    /// Borrow this ticket as the adapter request shape.
    pub fn channel_request(&self) -> AppsFrameRequest<'_> {
        AppsFrameRequest {
            machine: self.machine,
            machine_generation: self.machine_generation,
            session_generation: self.session_generation,
            window: &self.window,
            stream_id: self.stream_id,
            after_sequence: self.after_sequence,
            timeout_millis: self.timeout_millis,
        }
    }
}

/// One bounded reconnect attempt for the helper session.
///
/// The adapter owns the handshake. The application layer has already released the
/// user's input and put the rule session into `Reconnecting`; the adapter must
/// re-open the transport and only return `Ok` once the helper answered again.
/// This ticket carries no paths, secrets or frame pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppsReconnectRequest<'a> {
    pub machine: MachineId,
    pub machine_generation: u64,
    /// Session generation the rule layer assigned to this attempt; a helper that
    /// answered for an older generation must not be treated as reconnected.
    pub session_generation: u64,
    /// Fixed reason text for adapters that log why an attempt was refused.
    pub attempt: &'a str,
}

/// One capture start for a bound proxy stream.
///
/// Binding a window only records identity; the helper must be told which stream
/// to capture. Keeping this a separate request is what lets retry/reopen/rebind
/// keep the same guest window while using a new stream id. `session_generation`
/// is the helper-session identity carried by the frame header, not the engine
/// generation used to route the connection.
#[derive(Debug, Clone)]
pub struct AppsCaptureRequest<'a> {
    pub machine: MachineId,
    pub machine_generation: u64,
    pub session_generation: u64,
    pub window: &'a WindowRef,
    pub stream_id: StreamId,
    pub budget: &'a FrameBudget,
}

/// One capture stop for a proxy stream.
///
/// It is sent on close, retry, reopen, rebind and reattach. The helper treats an
/// unknown stream as already stopped, so a retried close after a helper restart
/// remains idempotent.
#[derive(Debug, Clone)]
pub struct AppsStopCaptureRequest<'a> {
    pub machine: MachineId,
    pub machine_generation: u64,
    pub session_generation: u64,
    pub window: &'a WindowRef,
    pub stream_id: StreamId,
}

/// Stable port between the application service and a guest-side app helper.
///
/// Implementations must not capture or inject anything on their own; every
/// method is one bounded request. `status` is cheap and called for each
/// snapshot, so it must not perform I/O.
pub trait GuestAppsChannel: Send + Sync {
    /// Current capability report and adapter identity.
    fn status(&self, machine: MachineId, generation: u64) -> AppsChannelStatus;
    /// One catalog snapshot. Row validation happens in the application layer.
    /// `machine_generation` is the routing key; the adapter must never substitute
    /// the frame/input session generation here.
    fn list_apps(
        &self,
        machine: MachineId,
        machine_generation: u64,
    ) -> Result<Vec<AppListEntry>, AppsChannelError>;
    /// Current windows for one bundle; used before any launch decision so a
    /// running app is activated instead of started twice and again when a failed
    /// window must be rebound or dialogs adopted. It is a control request, so it
    /// uses the machine generation.
    fn list_windows(
        &self,
        machine: MachineId,
        machine_generation: u64,
        bundle: &BundleId,
    ) -> Result<Vec<WindowRef>, AppsChannelError>;
    /// Launch or activate one app in the guest.
    fn open(&self, request: &AppsOpenRequest<'_>) -> Result<AppsOpenReply, AppsChannelError>;
    /// One PNG icon for a bundle. Bytes are validated by `IconImage`.
    fn icon(
        &self,
        machine: MachineId,
        machine_generation: u64,
        bundle: &BundleId,
    ) -> Result<IconImage, AppsChannelError>;
    /// Start capture for one bound window/stream. The application has already
    /// validated machine/session generations; the adapter must send the exact
    /// stream id and window identity and must not invent a second stream.
    fn start_capture(&self, request: &AppsCaptureRequest<'_>) -> Result<(), AppsChannelError>;
    /// Stop one capture stream. Implementations must make repeated calls
    /// idempotent; a missing helper is an error, not a silent success.
    fn stop_capture(&self, request: &AppsStopCaptureRequest<'_>) -> Result<(), AppsChannelError>;
    /// Make the guest app/window frontmost and bind it as the active input
    /// target. A helper that cannot confirm focus must return an error; the
    /// application then keeps the input gate closed.
    fn focus_window(&self, request: &AppsFocusRequest<'_>) -> Result<(), AppsChannelError>;
    /// Release all held guest input. This must not require host focus and must
    /// remain usable after a capture failure or proxy close; otherwise a held
    /// modifier stays down in the guest.
    fn release_input(&self, request: &AppsReleaseInputRequest<'_>) -> Result<(), AppsChannelError>;
    /// Poll one frame for a bound stream. Implementations must wait up to
    /// `timeout_millis` and must not queue frames: the host keeps only the newest.
    fn next_frame(
        &self,
        request: &AppsFrameRequest<'_>,
    ) -> Result<Option<AppsRawFrame>, AppsChannelError>;
    /// Forward one input event to the guest window. The application layer has
    /// already checked the capability, the focus gate and the generation; the
    /// adapter must not add a second host-level path.
    ///
    /// Contract for `AppsInputEvent::Text`: the text is an already-composed
    /// string (host IME commit), never a key sequence. An adapter whose helper did
    /// not negotiate text injection must refuse it with `Unsupported` instead of
    /// typing the characters one by one, and must never echo a commit back twice.
    fn input(&self, request: &AppsInputRequest<'_>) -> Result<(), AppsChannelError>;

    /// Re-open the helper session after a transport failure.
    ///
    /// Returning `Ok` is a promise that the helper answered and that frames and
    /// input can flow again; the application layer only then leaves
    /// `Reconnecting`. An adapter that has no helper, no channel or an incomplete
    /// handshake must return an error, because the UI shows "已重连" solely on
    /// this answer.
    fn reconnect(&self, _request: &AppsReconnectRequest<'_>) -> Result<(), AppsChannelError> {
        Err(AppsChannelError::new(
            AppsChannelErrorCode::NotReady,
            "当前适配器不支持重新连接应用通道",
        ))
    }

    /// Whether this adapter may serve a synthetic app session while the machine
    /// has no running generation.
    ///
    /// This exists only for the isolated test-build fixture so the native window
    /// layer can be verified on an uninstalled configuration. Every real helper
    /// adapter must keep the default `false`: a stopped machine must never expose
    /// a catalog, a window or a frame. The snapshot still reports
    /// `machine_generation: None`, so no view can claim the machine is running.
    fn allows_offline_session(&self) -> bool {
        false
    }
}

/// Production default until the macOS helper channel is merged.
///
/// The report is built for a macOS guest with a missing helper, which is the
/// true reason: the feature is implemented and gated, but no channel exists in
/// this build. It never fabricates a catalog, a window or a permission state.
pub struct UnavailableAppsChannel {
    reason: String,
}

impl UnavailableAppsChannel {
    /// Reason shown to the user. The text names the blocking phase so the next
    /// step is actionable instead of a generic "unavailable".
    pub const DEFAULT_REASON: &'static str = "本版本尚未合入 macOS 应用助手通道（P12 凭据与工具通道待接）；应用目录与独立窗口不会显示模拟数据";

    /// Build the adapter with an explicit reason.
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }

    /// Stable adapter error.
    fn not_ready(&self) -> AppsChannelError {
        AppsChannelError::new(AppsChannelErrorCode::NotReady, self.reason.clone())
    }
}

impl Default for UnavailableAppsChannel {
    /// Default used by the manager when no flag selects another adapter.
    fn default() -> Self {
        Self::new(Self::DEFAULT_REASON)
    }
}

impl GuestAppsChannel for UnavailableAppsChannel {
    /// Report the whole feature as unavailable with the helper reason. A granted
    /// permission could never open an undeclared capability, and there is no
    /// helper here to grant anything.
    fn status(&self, _machine: MachineId, _generation: u64) -> AppsChannelStatus {
        let mut status = HostStatus::new(HostPlatform::MacOs);
        status.set_helper_missing();
        AppsChannelStatus {
            report: status.report(),
            adapter: AppsAdapterKind::Unavailable,
            detail: Some(self.reason.clone()),
        }
    }

    /// No catalog exists without a helper; an empty list would be mistaken for
    /// "guest has no apps".
    fn list_apps(
        &self,
        _machine: MachineId,
        _generation: u64,
    ) -> Result<Vec<AppListEntry>, AppsChannelError> {
        Err(self.not_ready())
    }

    /// Same rule for windows.
    fn list_windows(
        &self,
        _machine: MachineId,
        _generation: u64,
        _bundle: &BundleId,
    ) -> Result<Vec<WindowRef>, AppsChannelError> {
        Err(self.not_ready())
    }

    /// Never pretend an app was launched.
    fn open(&self, _request: &AppsOpenRequest<'_>) -> Result<AppsOpenReply, AppsChannelError> {
        Err(self.not_ready())
    }

    /// Never return placeholder pixels.
    fn icon(
        &self,
        _machine: MachineId,
        _generation: u64,
        _bundle: &BundleId,
    ) -> Result<IconImage, AppsChannelError> {
        Err(self.not_ready())
    }

    /// No helper exists to capture a stream.
    fn start_capture(&self, _request: &AppsCaptureRequest<'_>) -> Result<(), AppsChannelError> {
        Err(self.not_ready())
    }

    /// No helper exists to stop a stream.
    fn stop_capture(&self, _request: &AppsStopCaptureRequest<'_>) -> Result<(), AppsChannelError> {
        Err(self.not_ready())
    }

    /// No guest app can be focused without a helper.
    fn focus_window(&self, _request: &AppsFocusRequest<'_>) -> Result<(), AppsChannelError> {
        Err(self.not_ready())
    }

    /// No guest input exists to release without a helper.
    fn release_input(
        &self,
        _request: &AppsReleaseInputRequest<'_>,
    ) -> Result<(), AppsChannelError> {
        Err(self.not_ready())
    }

    /// No frame channel exists without a helper; the view must show the reason
    /// instead of a picture.
    fn next_frame(
        &self,
        _request: &AppsFrameRequest<'_>,
    ) -> Result<Option<AppsRawFrame>, AppsChannelError> {
        Err(self.not_ready())
    }

    /// Input has no path without the authenticated channel.
    fn input(&self, _request: &AppsInputRequest<'_>) -> Result<(), AppsChannelError> {
        Err(self.not_ready())
    }

    /// Reconnecting requires a helper to hand-shake with; refusing keeps the
    /// session in `Reconnecting` instead of showing a recovery that did not happen.
    fn reconnect(&self, _request: &AppsReconnectRequest<'_>) -> Result<(), AppsChannelError> {
        Err(self.not_ready())
    }
}

/// One launcher slot as rendered. `present = false` means the pinned app is not
/// in the current catalog; the tile stays visible as a broken entry instead of
/// silently disappearing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppsSlot {
    pub bundle_id: BundleId,
    pub display_name: String,
    pub running: bool,
    pub window_count: u16,
    pub present: bool,
    pub icon: Option<IconImage>,
    pub last_used_micros: Option<u64>,
}

/// One launcher group with its derived order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppsGroupView {
    pub kind: GroupKind,
    pub label: &'static str,
    pub slots: Vec<AppsSlot>,
}

/// One proxy window record. It is a host window plus adapter identity, never a
/// pixel buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppsWindowInfo {
    pub key: WindowKey,
    /// 当前代理流的实例标识：同代次内同键窗口可能被重开/换绑为新 stream，
    /// 延迟关闭必须靠它区分旧宿主窗口与新实例，而不是只看窗口键。
    pub stream_id: StreamId,
    /// 来宾窗口拥有者进程号：与 key/bundle 一起构成完整窗口身份，窗口号复用
    /// 但进程不同的“同号新窗口”不能被当成旧宿主窗口的延续。
    pub owner_pid: u32,
    pub bundle_id: BundleId,
    pub display_name: Option<String>,
    pub role: WindowRole,
    pub phase: StreamPhase,
    pub failure: Option<CaptureFailure>,
    pub first_frame_seen: bool,
    pub size: Option<Size>,
    pub focused: bool,
    /// Input may be sent to this window right now: it owns focus, has a first
    /// frame and its generation is current. The view uses this to show the input
    /// state instead of guessing from focus alone.
    pub input_ready: bool,
}

/// 一次代理流实例的完整关闭身份。
///
/// 只带机器代次和窗口键仍不够：助手重连保留宿主窗口、或同一来宾会话里同键
/// 窗口被重开/换绑时，旧 `Close` 可能晚于新 stream 到达。这里把会话代次之外的
/// `stream_id`、pid、bundle、角色一起固定下来，后端在释放按住输入或停止采集前
/// 必须逐项匹配当前记录，防止旧回调误关同键新窗。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppsWindowInstance {
    pub key: WindowKey,
    pub stream_id: StreamId,
    pub owner_pid: u32,
    pub bundle_id: BundleId,
    pub role: WindowRole,
}

impl AppsWindowInstance {
    /// 从权威窗口记录构造实例身份；调用方必须使用同一会话快照里的记录，
    /// 不能在界面缓存里自行拼接键或代次。
    pub fn from_window_info(info: &AppsWindowInfo) -> Self {
        Self {
            key: info.key,
            stream_id: info.stream_id,
            owner_pid: info.owner_pid,
            bundle_id: info.bundle_id.clone(),
            role: info.role,
        }
    }
}

/// 一次宿主代理窗口实例的唯一所有权标识。
///
/// 为什么不能只比 stream：同一宿主窗口的 Reopen/Retry/Rebind/Reattach 会换
/// stream，但关闭与显式恢复类命令仍属于同一窗口所有权；而同键新开的宿主窗口
/// 必须能拒绝旧窗口迟到的命令。每个新建宿主窗口领一个新标识，后端据此把
/// 命令与关闭都收敛到新所有者，旧所有者不能漏流或改写新窗。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppsWindowOwnerId(u64);

static NEXT_APP_WINDOW_OWNER: AtomicU64 = AtomicU64::new(1);

impl AppsWindowOwnerId {
    /// 生成进程内单调递增的所有权标识；较新的标识可以接管同键窗口，旧标识
    /// 随后到达的恢复/关闭命令会被拒绝。
    pub fn generate() -> Self {
        Self(NEXT_APP_WINDOW_OWNER.fetch_add(1, Ordering::Relaxed))
    }

    /// 读取原始值，供诊断与测试断言使用。
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// 每个运行时一份的唯一所有权表，由管理器登记、应用服务在服务锁内复验。
///
/// 为什么不保存在服务结构体内部：建窗登记发生在 UI 线程，不能去等可能正阻塞在
/// 远程 stop_capture 的服务锁；把同一份 `Arc` 共享给两端后，UI 只短暂锁表，
/// 所有窗口写回则在服务锁内与这张唯一表做线性化判定，不再有锁外检查/第二张表。
pub type AppsWindowOwners = Arc<Mutex<BTreeMap<WindowKey, AppsWindowOwnerId>>>;

/// 在建窗路径登记较新的所有权；较旧的令牌不能回退覆盖同键新窗口。
pub fn claim_window_owner_in(
    owners: &AppsWindowOwners,
    key: WindowKey,
    owner: AppsWindowOwnerId,
) -> bool {
    let mut owners = lock_owner_map(owners);
    match owners.get(&key) {
        Some(current) if *current > owner => false,
        _ => {
            owners.insert(key, owner);
            true
        }
    }
}

/// 锁内读取唯一所有权表；毒化只来自测试/外部 panic，恢复以避免永久拒绝。
fn lock_owner_map(
    owners: &AppsWindowOwners,
) -> MutexGuard<'_, BTreeMap<WindowKey, AppsWindowOwnerId>> {
    owners
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 一次受控窗口写回的统一身份快照。
///
/// 所有异步代理操作（焦点/输入/尺寸/恢复/重连/重附着/关闭/帧轮询）都带
/// 同一组原引擎代次、会话代次、窗口所有权与 stream 实例；服务锁内由同一个
/// 检查函数线性化复验，避免每个入口各写一套判断。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppsWindowGuard {
    pub machine_generation: Option<u64>,
    pub session_generation: u64,
    pub owner: AppsWindowOwnerId,
    pub instance: AppsWindowInstance,
}

/// Everything the overview and the proxy windows render in one value.
#[derive(Debug, Clone, PartialEq)]
pub struct AppsSnapshot {
    pub machine: MachineId,
    /// Engine generation used for routing; `None` when the machine is stopped.
    pub machine_generation: Option<u64>,
    /// Helper session generation used for frame identity.
    pub session_generation: u64,
    pub session_state: SessionState,
    pub readiness: Readiness,
    pub readiness_label: &'static str,
    pub adapter: AppsAdapterKind,
    pub adapter_label: &'static str,
    /// Adapter reason when the feature is not ready (never fabricated success).
    pub adapter_detail: Option<String>,
    pub report: CapabilityReport,
    pub entries: Vec<AppEntry>,
    pub groups: Vec<AppsGroupView>,
    pub sort: AppsSort,
    pub windows: Vec<AppsWindowInfo>,
    pub focused: Option<WindowKey>,
    pub notice: Option<String>,
    /// Number of malformed catalog rows that were dropped this refresh.
    pub rejected_rows: u16,
}

impl AppsSnapshot {
    /// Whether any real helper evidence exists. The overview must show
    /// "未实机验证" whenever this is false, even if every gate is open.
    pub fn is_verified(&self) -> bool {
        self.report.readiness == Readiness::AvailableVerified
    }

    /// Look up one window record for a proxy window view.
    pub fn window(&self, key: WindowKey) -> Option<&AppsWindowInfo> {
        self.windows.iter().find(|window| window.key == key)
    }
}

/// Result of mutating a launcher group. `applied` is false when the requested
/// entry was already absent or did not move, so the UI can distinguish "nothing
/// changed" from a failed command.
#[derive(Debug, Clone, PartialEq)]
pub struct AppsMutation {
    pub added: usize,
    pub skipped: usize,
    pub overflow: usize,
    pub applied: bool,
    pub snapshot: AppsSnapshot,
}

/// What the host must do after an open gesture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppsOpenStep {
    /// A live proxy exists; raise that host window.
    Focus { key: WindowKey },
    /// Attach (or re-attach) a proxy window to this guest window identity.
    Attach {
        key: WindowKey,
        window: WindowRef,
        launched: bool,
    },
    /// Activated in the guest without a proxy (desktop-mode quick launch).
    Activated { window: Option<WindowRef> },
}

/// One open gesture plus the snapshot after it.
#[derive(Debug, Clone, PartialEq)]
pub struct AppsOpenResult {
    pub step: AppsOpenStep,
    pub notice: Option<String>,
    pub snapshot: AppsSnapshot,
    /// True when a concurrent request for the same machine/app/mode was
    /// coalesced with an in-flight activation and this call reused its result
    /// instead of issuing a second adapter open. The follower never launches a
    /// second process.
    pub deduplicated: bool,
}

/// Window-level command from a proxy window or the overview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppsWindowCommand {
    /// Host window became active: hand input focus to this proxy.
    Focus,
    /// Host window lost activation: release focus without closing. The command is
    /// ignored unless this window still owns focus, so a late deactivation from
    /// window A cannot clear window B's focus.
    FocusLost,
    /// Close the host window only; the guest app keeps running.
    Close,
    /// Reopen a retained proxy with a new stream.
    Reopen,
    /// Retry a failed capture with a new stream.
    Retry,
    /// Bind a new guest window identity after `window_gone` or
    /// `identity_mismatch`. The old stream is retired; the app is not relaunched.
    Rebind,
    /// The host window is gone while the session still holds a live record (for
    /// example the OS closed it before `Close` landed). Retire the old stream
    /// and reopen the same guest window with a new one.
    Reattach,
    /// Ask the adapter for app-owned child windows and bind the new ones as
    /// dialogs of this main proxy.
    AdoptDialogs,
}

/// One held key/button plus the identity and stream it was sent to.
///
/// The identity is retained because a capture failure or proxy close removes the
/// live session entry; releasing then must still name the guest window that is
/// holding input. Falling back to the current session record would skip exactly
/// the failed window the release is meant to recover.
struct HeldInput {
    hold: AppsInputHold,
    window: WindowRef,
    stream_id: StreamId,
}

/// Per-machine app state machine around the verified P17a rules.
///
/// The caller owns persistence: [`AppsService::layout`] must be saved after a
/// launcher mutation, and the loaded layout is passed back through
/// [`AppsService::replace_layout`]. Keeping the file out of this layer preserves
/// the rule that the application layer never touches the filesystem.
pub struct AppsService {
    channel: Arc<dyn GuestAppsChannel>,
    layout: AppsLayout,
    machine: MachineId,
    machine_generation: Option<u64>,
    session: GuestAppSession,
    catalog: AppCatalog,
    groups: AppGroups,
    next_stream: u64,
    notice: Option<String>,
    rejected_rows: u16,
    /// 每个窗口键当前所属宿主代理窗口所有权；与管理器共享同一张唯一表。
    window_owners: AppsWindowOwners,
    /// Keys and buttons that were pressed through this service and have not been
    /// released yet, with the identity and stream they were sent to. They are
    /// released on focus loss, close, rebind, reconnect or an input failure.
    held: Vec<(WindowKey, HeldInput)>,
}

impl AppsService {
    /// Create the service for one machine, adapter and persisted layout. One
    /// service per machine keeps the routing key explicit and prevents a view
    /// from accidentally reading another machine's catalog. The session starts
    /// empty; no catalog is fetched until the caller asks for a refresh.
    pub fn new(
        machine: MachineId,
        channel: Arc<dyn GuestAppsChannel>,
        mut layout: AppsLayout,
    ) -> Self {
        layout.normalize();
        let groups = layout.groups();
        Self {
            channel,
            layout,
            machine,
            machine_generation: None,
            session: fresh_session(),
            catalog: AppCatalog::empty(),
            groups,
            next_stream: 1,
            notice: None,
            rejected_rows: 0,
            window_owners: Arc::new(Mutex::new(BTreeMap::new())),
            held: Vec::new(),
        }
    }

    /// 使用运行时共享的唯一所有权表；管理器创建服务时调用，使建窗登记与
    /// 服务锁内的写回判定看到同一份状态。
    pub fn with_window_owners(mut self, owners: AppsWindowOwners) -> Self {
        self.window_owners = owners;
        self
    }

    /// Current layout, ready to persist.
    pub fn layout(&self) -> &AppsLayout {
        &self.layout
    }

    /// Replace the layout after the caller loaded a newer file.
    pub fn replace_layout(&mut self, mut layout: AppsLayout) {
        layout.normalize();
        self.groups = layout.groups();
        self.layout = layout;
    }

    /// Bind the service to the machine's current engine generation.
    ///
    /// A changed or lost generation drops the proxy records: windows from the
    /// previous guest process cannot receive frames or input, and reusing them
    /// would show a stale window as if it were live. The launcher layout is kept
    /// because it is user configuration, not guest state.
    pub fn bind(&mut self, machine_generation: Option<u64>) -> Result<(), ServiceError> {
        if self.machine_generation != machine_generation {
            let previous = self.machine_generation;
            self.machine_generation = machine_generation;
            self.reset_session(previous);
        }
        Ok(())
    }

    /// Drop guest-side state and record why, without touching the layout.
    fn reset_session(&mut self, previous: Option<u64>) {
        let had_windows = !self.session.is_empty();
        self.release_held();
        self.session = fresh_session();
        self.catalog = AppCatalog::empty();
        self.next_stream = 1;
        self.rejected_rows = 0;
        lock_owner_map(&self.window_owners).clear();
        if had_windows {
            let reason = match (previous, self.machine_generation) {
                (Some(old), Some(new)) => {
                    format!("虚拟机已重新启动（代次 {old} → {new}）；上一代会话的应用窗口不会复用")
                }
                (Some(_), None) => {
                    "虚拟机已停止；代理窗口记录已重置，应用不会在来宾侧被自动退出".to_owned()
                }
                (None, Some(generation)) => {
                    format!("已绑定虚拟机运行代次 {generation}；应用窗口尚未打开")
                }
                (None, None) => "虚拟机未运行；应用窗口暂不可用".to_owned(),
            };
            self.notice = Some(reason);
        }
    }

    /// Invalidate every guest-side fact after a panic poisoned the service lock.
    ///
    /// The panicking operation may have reached the adapter and returned an
    /// unknown result, so its window and stream records are untrustworthy. Drop
    /// them, release any held input and leave the session in `Reconnecting`: the
    /// next open is refused until the helper handshake completes, which prevents
    /// an unknown-result app from being started a second time. The launcher
    /// layout survives because it is user configuration.
    pub fn invalidate_after_panic(&mut self) {
        // Do not call the adapter to release held input here: the panic may have
        // come from that adapter, and a second panic during recovery would poison
        // the lock again. The helper's disconnect contract releases held keys; the
        // host discards its own record and never sends input into a dead session.
        self.held.clear();
        let mut session = fresh_session();
        // A fresh session starts Active with generation 1. Bumping the generation
        // makes every old frame/stream identity stale, and `reconnect` leaves the
        // state Reconnecting so no open can launch before an explicit handshake.
        let _ = session.reconnect();
        self.session = session;
        self.catalog = AppCatalog::empty();
        self.next_stream = 1;
        self.rejected_rows = 0;
        self.notice =
            Some("上次应用操作异常终止，来宾会话已作废；请重新连接，不会自动重启应用".to_owned());
    }

    /// Helper session generation for frame identity checks.
    pub const fn session_generation(&self) -> u64 {
        self.session.generation().get()
    }

    /// Build the view snapshot. This never performs adapter I/O except the
    /// cheap capability report, so it is safe to call on every render.
    pub fn snapshot(&self) -> AppsSnapshot {
        let status = self
            .channel
            .status(self.machine, self.machine_generation.unwrap_or(0));
        let groups = [GroupKind::QuickLaunch, GroupKind::DetachedWindow]
            .into_iter()
            .map(|kind| self.group_view(kind))
            .collect::<Vec<_>>();
        AppsSnapshot {
            machine: self.machine,
            machine_generation: self.machine_generation,
            session_generation: self.session.generation().get(),
            session_state: self.session.state(),
            readiness: status.report.readiness,
            readiness_label: status.report.readiness.label(),
            adapter: status.adapter,
            adapter_label: status.adapter.label(),
            adapter_detail: status.detail,
            report: status.report,
            entries: self.catalog.entries().to_vec(),
            groups,
            sort: self.layout.sort,
            windows: self.window_infos(),
            focused: self.session.focused(),
            notice: self.notice.clone(),
            rejected_rows: self.rejected_rows,
        }
    }

    /// One group with its derived order and per-slot catalog facts.
    fn group_view(&self, kind: GroupKind) -> AppsGroupView {
        let group = self.groups.group(kind);
        let slots = group
            .ordered(self.layout.sort.group_sort(), &self.catalog)
            .into_iter()
            .map(|bundle| {
                let entry = self.catalog.get(&bundle);
                let last_used = group
                    .entries()
                    .iter()
                    .find(|candidate| candidate.bundle_id().matches(&bundle))
                    .and_then(|candidate| candidate.last_used_micros());
                AppsSlot {
                    display_name: entry
                        .map(|entry| entry.display_name().as_str().to_owned())
                        .unwrap_or_else(|| bundle.as_str().to_owned()),
                    bundle_id: bundle.clone(),
                    running: entry.is_some_and(AppEntry::is_running),
                    window_count: entry.map(AppEntry::window_count).unwrap_or(0),
                    present: entry.is_some(),
                    icon: entry.and_then(|entry| entry.icon().cloned()),
                    last_used_micros: last_used,
                }
            })
            .collect();
        AppsGroupView {
            kind,
            label: kind.label(),
            slots,
        }
    }

    /// Proxy window records for the page and the window registry.
    fn window_infos(&self) -> Vec<AppsWindowInfo> {
        let focused = self.session.focused();
        let generation = Generation::new(self.session.generation().get()).ok();
        // The header may only claim "input handed over" when the capability is
        // actually usable; a focus + first frame alone is not enough when the
        // helper did not declare input or accessibility is missing.
        let input_capable = self
            .channel
            .status(self.machine, self.machine_generation.unwrap_or(0))
            .report
            .entry(AppCapability::InputInjection)
            .is_some_and(|entry| entry.status.is_usable());
        self.session
            .windows()
            .map(|(key, stream)| {
                let input_ready = input_capable
                    && focused == Some(key)
                    && generation.is_some_and(|generation| {
                        matches!(
                            self.session.route_input(key, generation),
                            InputDecision::Accepted
                        )
                    });
                AppsWindowInfo {
                    key,
                    stream_id: stream.stream_id(),
                    owner_pid: stream.window().owner_pid,
                    bundle_id: stream.window().bundle_id.clone(),
                    display_name: self
                        .catalog
                        .get(&stream.window().bundle_id)
                        .map(|entry| entry.display_name().as_str().to_owned()),
                    role: stream.role(),
                    phase: stream.phase(),
                    failure: stream.failure(),
                    first_frame_seen: stream.first_frame_seen(),
                    size: stream.size().effective(),
                    focused: focused == Some(key),
                    input_ready,
                }
            })
            .collect()
    }

    /// 当前应用服务绑定的引擎代次；受控关闭在没有代次解析器的隔离测试里
    /// 用它核对调用方带来的原代次，不依赖界面重新猜测当前代次。
    pub const fn machine_generation(&self) -> Option<u64> {
        self.machine_generation
    }

    /// Requirement for any operation that needs a live guest: a bound machine
    /// with a known engine generation. A stopped machine keeps the launcher
    /// configuration visible but refuses guest operations.
    fn require_live(&self) -> Result<(MachineId, u64), ServiceError> {
        let Some(generation) = self.machine_generation else {
            return Err(ServiceError::new(
                ServiceErrorCode::CapabilityUnverified,
                "虚拟机未运行，无法读取应用目录或打开应用窗口",
            )
            .with_hint("先启动虚拟机并完成来宾初始化"));
        };
        Ok((self.machine, generation))
    }

    /// Requirement for control and session operations.
    ///
    /// A real adapter needs a live machine generation. The isolated fixture may
    /// opt into an offline synthetic session (`allows_offline_session`), in which
    /// case the routing generation is 0. The snapshot still carries
    /// `machine_generation: None`, so no view can present the machine as running;
    /// the test-only path is confined to the adapter that opts in.
    fn require_routing(&self) -> Result<(MachineId, u64), ServiceError> {
        match self.machine_generation {
            Some(generation) => Ok((self.machine, generation)),
            None if self.channel.allows_offline_session() => Ok((self.machine, 0)),
            None => self.require_live(),
        }
    }

    /// Capability gate: `Ready` and `Degraded` are usable (degraded with a
    /// reason), `Unavailable` is refused. A permission can never open a
    /// capability the helper did not declare, because the report already folded
    /// the declaration into the status.
    fn gate(&self, capability: AppCapability) -> Result<(), ServiceError> {
        let status = self
            .channel
            .status(self.machine, self.machine_generation.unwrap_or(0));
        let Some(entry) = status.report.entry(capability) else {
            return Err(ServiceError::new(
                ServiceErrorCode::CapabilityUnverified,
                format!("{} 能力未报告", capability.label()),
            )
            .with_hint("升级应用助手后重新握手"));
        };
        if entry.status.is_usable() {
            return Ok(());
        }
        let hint = entry.action.unwrap_or("重新握手或安装应用助手后再试");
        Err(ServiceError::new(
            ServiceErrorCode::CapabilityUnverified,
            format!("{} 当前不可用", capability.label()),
        )
        .with_hint(hint))
    }

    /// Parse a user-facing bundle id with a bounded error.
    fn bundle(&self, value: &str) -> Result<BundleId, ServiceError> {
        BundleId::parse(value).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                format!("应用标识无效：{}", error.code().as_str()),
            )
            .with_hint("使用反向域名形式的 bundle id，例如 com.apple.Safari")
        })
    }

    /// Refresh the catalog from the adapter. Icons are fetched only when the
    /// report allows it and at most [`MAX_ICON_FETCHES`] times; a failed icon is
    /// a per-tile fallback, not a failed refresh.
    pub fn refresh(&mut self) -> Result<AppsSnapshot, ServiceError> {
        let (machine, generation) = self.require_routing()?;
        self.gate(AppCapability::AppCatalog)?;
        let rows = self
            .channel
            .list_apps(machine, generation)
            .map_err(channel_to_service)?;
        let icons_usable = self
            .channel
            .status(machine, generation)
            .report
            .entry(AppCapability::Icons)
            .is_some_and(|entry| entry.status.is_usable());

        let mut entries = Vec::with_capacity(rows.len());
        let mut rejected: u16 = 0;
        for row in &rows {
            match AppEntry::from_wire(row) {
                Ok(mut entry) => {
                    if icons_usable && entries.len() < MAX_ICON_FETCHES {
                        let bundle = entry.bundle_id().clone();
                        if let Ok(icon) = self.channel.icon(machine, generation, &bundle) {
                            entry.attach_icon(icon);
                        }
                    }
                    entries.push(entry);
                }
                // One malformed row must not hide the rest of the catalog; the
                // count is reported so the user is not told the list is complete.
                Err(_) => rejected = rejected.saturating_add(1),
            }
        }
        let built = AppCatalog::build(entries);
        self.catalog = built.catalog;
        self.rejected_rows = rejected;
        self.notice = match (built.duplicates, built.overflow, rejected) {
            (0, 0, 0) => None,
            (duplicates, overflow, rejected) => Some(format!(
                "应用目录有 {duplicates} 个重复、{overflow} 个超出上限、{rejected} 个无效条目已跳过"
            )),
        };
        Ok(self.snapshot())
    }

    /// Add bundles to one group. Unknown bundles are rejected before mutating so
    /// a partially applied multi-select cannot appear successful.
    pub fn add(
        &mut self,
        kind: GroupKind,
        bundles: &[String],
    ) -> Result<AppsMutation, ServiceError> {
        let mut parsed = Vec::with_capacity(bundles.len());
        for value in bundles {
            parsed.push(self.bundle(value)?);
        }
        let report = self.groups.add_many(kind, &parsed);
        let added = report.added_count();
        let skipped = report.duplicates.len();
        let overflow = report.overflow.len();
        self.store_layout();
        let snapshot = self.snapshot();
        if added > 0 {
            self.notice = Some(format!("已添加 {added} 个应用到{}", kind.label()));
        }
        Ok(AppsMutation {
            added,
            skipped,
            overflow,
            applied: added > 0,
            snapshot,
        })
    }

    /// Remove one pinned entry.
    pub fn remove(&mut self, kind: GroupKind, bundle: &str) -> Result<AppsMutation, ServiceError> {
        let bundle = self.bundle(bundle)?;
        let removed = self.groups.remove(kind, &bundle);
        if removed {
            self.store_layout();
            self.notice = Some(format!("已从{}移除", kind.label()));
        }
        Ok(AppsMutation {
            added: 0,
            skipped: 0,
            overflow: 0,
            applied: removed,
            snapshot: self.snapshot(),
        })
    }

    /// Move one entry to an absolute manual position. The UI computes the target
    /// from the visible manual order; a derived sort refuses the move with a
    /// reason instead of silently rewriting the order the user cannot see.
    pub fn move_to(
        &mut self,
        kind: GroupKind,
        bundle: &str,
        target: usize,
    ) -> Result<AppsMutation, ServiceError> {
        self.require_manual_sort()?;
        let bundle = self.bundle(bundle)?;
        let moved = self.groups.group_mut(kind).move_to(&bundle, target);
        if moved {
            self.store_layout();
        }
        Ok(AppsMutation {
            added: 0,
            skipped: 0,
            overflow: 0,
            applied: moved,
            snapshot: self.snapshot(),
        })
    }

    /// Persisted sort mode. Changing it never rewrites manual order.
    pub fn set_sort(&mut self, sort: AppsSort) -> Result<AppsSnapshot, ServiceError> {
        if self.layout.sort != sort {
            self.layout.sort = sort;
        }
        Ok(self.snapshot())
    }

    /// Reject a reorder when the visible order is derived; the caller gets a
    /// stable reason instead of a move that would rewrite an unseen order.
    fn require_manual_sort(&self) -> Result<(), ServiceError> {
        if self.layout.sort.is_manual() {
            return Ok(());
        }
        Err(ServiceError::new(
            ServiceErrorCode::InvalidState,
            "当前排序方式不是手动，不能调整顺序",
        )
        .with_hint("先把排序方式改为“手动”，再调整位置"))
    }

    /// Refresh the persisted layout from the rule-layer groups.
    fn store_layout(&mut self) {
        self.layout = AppsLayout::capture(&self.groups, self.layout.sort);
    }

    /// Resolve one open gesture. The plan order comes from the verified P17a
    /// rules; this method only applies it and translates the result into a host
    /// window instruction. A shortcut or MCP caller goes through
    /// [`Self::activate_shortcut`], which adds the pinned-entry and confirmation
    /// checks before reaching the same plan.
    pub fn open(&mut self, bundle: &str, mode: OpenMode) -> Result<AppsOpenResult, ServiceError> {
        let bundle = self.bundle(bundle)?;
        self.open_inner(bundle, mode, true, true)
    }

    /// 附着宿主独立窗口到已在来宾中运行的应用，绝不启动新进程。
    ///
    /// 为什么需要独立用例：`app_attach` 是 P19d 控制接口对“为正在运行的应用打开
    /// 宿主窗口”的承诺。如果它复用 [`Self::open`]，一个拼错的应用名或一个未运行
    /// 的应用就会被“顺手”启动，MCP 也就获得了计划未授权的隐式启动路径。这里在打开
    /// 计划落到 `LaunchInGuest` 时明确拒绝，让调用方改用 `app_launch`。
    ///
    /// 已存在代理窗口、失败窗口或已关闭代理时仍走同一条复用路径：附着不是重启。
    pub fn attach(&mut self, bundle: &str) -> Result<AppsOpenResult, ServiceError> {
        let bundle = self.bundle(bundle)?;
        self.open_inner(bundle, OpenMode::DetachedWindow, true, false)
    }

    /// Shared open plan. `require_catalog` is false only for a validated host
    /// shortcut that is already pinned in the target group; the caller refreshed
    /// the catalog first, so skipping the second membership test cannot launch an
    /// unknown bundle.
    ///
    /// `allow_launch` is false for `app_attach`: the plan may focus, reopen or
    /// attach to an observed window, but a missing app is refused instead of
    /// started. Both switches are explicit so no caller silently inherits
    /// "launch whatever the plan says".
    fn open_inner(
        &mut self,
        bundle: BundleId,
        mode: OpenMode,
        require_catalog: bool,
        allow_launch: bool,
    ) -> Result<AppsOpenResult, ServiceError> {
        let (machine, generation) = self.require_routing()?;
        self.notice = None;
        let capability = match mode {
            OpenMode::QuickLaunch => AppCapability::QuickLaunch,
            OpenMode::DetachedWindow => AppCapability::DetachedWindowCapture,
        };
        self.gate(capability)?;
        // A disconnected or panic-invalidated session has no trustworthy window
        // set. Refuse before consulting the adapter; otherwise a launch plan with
        // no records would start the app again while the outcome of the previous
        // request is still unknown.
        if self.session.state() != SessionState::Active {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "应用会话正在重连或上次操作已作废",
            )
            .with_hint("先完成应用助手重连；不会自动重启不明结果的应用"));
        }
        if require_catalog && !self.catalog.contains(&bundle) {
            return Err(ServiceError::new(
                ServiceErrorCode::NotFound,
                format!("应用目录中不存在 {}", bundle.as_str()),
            )
            .with_hint("先刷新应用目录，或从来宾确认该应用已安装"));
        }

        // The window list is consulted before any launch decision. A failed
        // lookup aborts instead of falling through to "launch", which would
        // duplicate a running app.
        let observed = self
            .channel
            .list_windows(machine, generation, &bundle)
            .map_err(channel_to_service)?;
        let plan = plan_launch(&self.session, &bundle, mode, &observed);
        let mut notice = None;
        let step = match plan {
            LaunchPlan::FocusOpenProxy(key) => {
                // A proxy can exist without a first frame yet; raising the host
                // window is still correct, but input focus stays closed until a
                // frame proves the window is really drawing.
                let mut host_focused = false;
                match self.session.focus(key) {
                    Ok(_) => host_focused = true,
                    Err(error) if error.code() == AppErrorCode::InputNotReady => {
                        if let Some(stream) = self.session.window(key) {
                            notice = Some(format!(
                                "窗口已打开；{} 之前不会交接输入",
                                if stream.first_frame_seen() {
                                    "采集就绪"
                                } else {
                                    "尚未收到首帧"
                                }
                            ));
                        }
                    }
                    Err(error) => return Err(app_error_to_service(error)),
                }
                if host_focused {
                    self.focus_guest_window(key)?;
                }
                AppsOpenStep::Focus { key }
            }
            LaunchPlan::RetryFailedProxy(key) => {
                self.stop_capture_for(key);
                let stream_id = self.alloc_stream()?;
                let ticket = self
                    .session
                    .retry_capture(key, stream_id)
                    .map_err(app_error_to_service)?;
                if let Err(error) = self.begin_capture(key, &ticket.window, stream_id) {
                    notice = Some(format!(
                        "上次采集失败，重试未启动：{}；{}",
                        error.message(),
                        error.hint().unwrap_or("检查屏幕录制权限后重试")
                    ));
                } else {
                    notice = Some("上次采集失败，正在重试同一窗口".to_owned());
                }
                AppsOpenStep::Attach {
                    key,
                    window: ticket.window,
                    launched: false,
                }
            }
            LaunchPlan::ReopenClosedProxy(key) => {
                self.stop_capture_for(key);
                let stream_id = self.alloc_stream()?;
                let ticket = self
                    .session
                    .reopen_proxy(key, stream_id)
                    .map_err(app_error_to_service)?;
                if let Err(error) = self.begin_capture(key, &ticket.window, stream_id) {
                    notice = Some(format!(
                        "窗口代理已重开，但采集未启动：{}；{}",
                        error.message(),
                        error.hint().unwrap_or("检查屏幕录制权限后重试")
                    ));
                } else {
                    notice = Some("已重新附着先前关闭的窗口；来宾应用没有被重新启动".to_owned());
                }
                AppsOpenStep::Attach {
                    key,
                    window: ticket.window,
                    launched: false,
                }
            }
            LaunchPlan::ActivateExisting(window) => {
                let reply = self
                    .channel
                    .open(&AppsOpenRequest {
                        machine,
                        machine_generation: generation,
                        bundle: &bundle,
                        mode,
                    })
                    .map_err(channel_to_service)?;
                if mode == OpenMode::DetachedWindow {
                    let main = reply.window.clone().unwrap_or(window);
                    let key = self.bind_main(main.clone())?;
                    // A freshly attached main proxy may already own child windows
                    // (for example a save dialog). Adopt them now; a missing
                    // dialog capability simply yields none.
                    let _ = self.adopt_dialogs(key);
                    AppsOpenStep::Attach {
                        key,
                        window: main,
                        // 适配器仍可能报告“启动了”：激活请求与观测之间存在竞态，
                        // 此时必须把真实结果告诉控制通道，而不是固定写成复用。
                        launched: reply.outcome == OpenOutcome::Launched,
                    }
                } else {
                    self.mark_used(&bundle);
                    AppsOpenStep::Activated {
                        window: reply.window,
                    }
                }
            }
            LaunchPlan::LaunchInGuest { mode } => {
                if !allow_launch {
                    // 附着请求不能变成启动请求：这里在调用适配器之前拒绝，来宾里
                    // 不会多出一个进程，调用方也能按码改走 app_launch。
                    return Err(ServiceError::new(
                        ServiceErrorCode::NotFound,
                        format!("{} 未在来宾中运行，没有可附着的窗口", bundle.as_str()),
                    )
                    .with_hint(
                        "先用 app_launch 启动应用；app_attach 只附着已运行窗口，不启动新进程",
                    ));
                }
                let reply = self
                    .channel
                    .open(&AppsOpenRequest {
                        machine,
                        machine_generation: generation,
                        bundle: &bundle,
                        mode,
                    })
                    .map_err(channel_to_service)?;
                self.mark_used(&bundle);
                match (mode, reply.window) {
                    (OpenMode::DetachedWindow, Some(window)) => {
                        let key = self.bind_main(window.clone())?;
                        let _ = self.adopt_dialogs(key);
                        AppsOpenStep::Attach {
                            key,
                            window,
                            launched: reply.outcome == OpenOutcome::Launched,
                        }
                    }
                    (_, window) => AppsOpenStep::Activated { window },
                }
            }
        };
        self.notice = notice.clone().or_else(|| self.notice.take());
        Ok(AppsOpenResult {
            step,
            notice,
            snapshot: self.snapshot(),
            deduplicated: false,
        })
    }

    /// Export one pinned app as a host shortcut descriptor.
    ///
    /// Export is explicit and host-only: it needs no running guest and starts
    /// nothing. It refuses a bundle that is not pinned in the group selected by
    /// `mode`, because a shortcut must not outlive the user's decision to keep the
    /// entry. The label falls back to the bundle id when the catalog has not been
    /// read, so a stopped machine can still export its saved entries.
    pub fn export_shortcut(
        &mut self,
        bundle: &str,
        mode: OpenMode,
    ) -> Result<HostShortcut, ServiceError> {
        let bundle = self.bundle(bundle)?;
        let kind = group_for_mode(mode);
        if !self.groups.group(kind).contains(&bundle) {
            return Err(ServiceError::new(
                ServiceErrorCode::NotFound,
                format!(
                    "{} 不在{}分组中，不能导出快捷方式",
                    bundle.as_str(),
                    kind.label()
                ),
            )
            .with_hint("先把应用添加到该分组，再从“管理应用”导出"));
        }
        let label = self
            .catalog
            .get(&bundle)
            .map(|entry| entry.display_name().as_str().to_owned())
            .unwrap_or_else(|| bundle.as_str().to_owned());
        HostShortcut::new(self.machine, bundle, mode, label)
    }

    /// Activate a validated host shortcut through the same open plan as a tile.
    ///
    /// The confirmation gate is deliberate: a cold start constructs
    /// [`ShortcutDispatch::PendingUserConfirmation`] and this method refuses it,
    /// so no startup path can open an app before the user sees and accepts the
    /// request. The pinned-group check also means removing the entry invalidates
    /// old shortcut files instead of leaving a permanent launch handle.
    pub fn activate_shortcut(
        &mut self,
        shortcut: &HostShortcut,
        dispatch: ShortcutDispatch,
    ) -> Result<AppsOpenResult, ServiceError> {
        if dispatch != ShortcutDispatch::Confirmed {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "快捷方式在冷启动后需要用户在工作台确认",
            )
            .with_hint("打开工作台，确认“快捷方式请求”后再激活；不会自动跳过授权"));
        }
        if shortcut.machine() != self.machine {
            return Err(
                ServiceError::new(ServiceErrorCode::NotFound, "快捷方式指向另一台虚拟机")
                    .with_hint("快捷方式只在本机记录中激活；重新导出当前机器的入口"),
            );
        }
        let mode = shortcut.mode();
        let kind = group_for_mode(mode);
        let bundle = shortcut.bundle().clone();
        if !self.groups.group(kind).contains(&bundle) {
            return Err(ServiceError::new(
                ServiceErrorCode::NotFound,
                format!("{} 已不在{}分组中", bundle.as_str(), kind.label()),
            )
            .with_hint("重新添加到该分组，或删除这个旧快捷方式"));
        }
        let _ = self.require_routing()?;
        if !self.catalog.contains(&bundle) {
            // A cold start has not read the catalog yet. Refresh once so a
            // removed or renamed bundle cannot be launched from a stale file.
            self.refresh()?;
            if !self.catalog.contains(&bundle) {
                return Err(ServiceError::new(
                    ServiceErrorCode::NotFound,
                    format!("应用目录中不存在 {}", bundle.as_str()),
                )
                .with_hint("该应用可能已卸载；移除快捷方式或重新安装后再试"));
            }
        }
        self.open_inner(bundle, mode, false, true)
    }

    /// Attach one dialog window to its main proxy. A dialog is never a separate
    /// launch; the rule layer enforces parent ownership and bundle identity.
    pub fn attach_dialog(
        &mut self,
        parent: WindowKey,
        window: WindowRef,
    ) -> Result<WindowKey, ServiceError> {
        let _ = self.require_routing()?;
        self.gate(AppCapability::DialogWindows)?;
        let stream_id = self.alloc_stream()?;
        let key = self
            .session
            .bind_dialog(parent, window.clone(), stream_id)
            .map_err(app_error_to_service)?;
        if let Err(error) = self.begin_capture(key, &window, stream_id) {
            self.notice = Some(format!(
                "对话框已附着，但采集未启动：{}；{}",
                error.message(),
                error.hint().unwrap_or("检查屏幕录制权限后重试")
            ));
        }
        Ok(key)
    }

    /// Apply one window command from the proxy window or the overview.
    pub fn window_command(
        &mut self,
        key: WindowKey,
        command: AppsWindowCommand,
    ) -> Result<AppsSnapshot, ServiceError> {
        match command {
            AppsWindowCommand::Focus => {
                let _ = self.require_routing()?;
                self.gate(AppCapability::WindowFocus)?;
                let outcome = self.session.focus(key).map_err(app_error_to_service)?;
                if outcome.released_previous {
                    // Focus moved away from another proxy: everything held for
                    // the old window must be released before the new one takes
                    // over, otherwise the guest keeps a modifier or button down.
                    self.release_held();
                }
                self.focus_guest_window(key)?;
            }
            AppsWindowCommand::FocusLost => {
                // Only the window that still owns focus may release it. Focus
                // commands travel asynchronously, so a late deactivation from
                // window A must not clear the focus window B just acquired.
                if self.session.focused() == Some(key) {
                    self.session.note_focus_lost();
                    self.release_held();
                }
            }
            AppsWindowCommand::Close => {
                self.close_proxy_now(key)?;
            }
            AppsWindowCommand::Reopen => {
                let _ = self.require_routing()?;
                self.gate(AppCapability::DetachedWindowCapture)?;
                self.stop_capture_for(key);
                let stream_id = self.alloc_stream()?;
                let ticket = self
                    .session
                    .reopen_proxy(key, stream_id)
                    .map_err(app_error_to_service)?;
                if let Err(error) = self.begin_capture(key, &ticket.window, stream_id) {
                    self.notice = Some(format!(
                        "窗口代理已重开，但采集未启动：{}；{}",
                        error.message(),
                        error.hint().unwrap_or("检查屏幕录制权限后重试")
                    ));
                } else {
                    self.notice = Some("已重新附着窗口；来宾应用没有被重新启动".to_owned());
                }
                self.release_held();
            }
            AppsWindowCommand::Retry => {
                let _ = self.require_routing()?;
                self.gate(AppCapability::DetachedWindowCapture)?;
                self.stop_capture_for(key);
                let stream_id = self.alloc_stream()?;
                let ticket = self
                    .session
                    .retry_capture(key, stream_id)
                    .map_err(app_error_to_service)?;
                if let Err(error) = self.begin_capture(key, &ticket.window, stream_id) {
                    self.notice = Some(format!(
                        "采集重试未启动：{}；{}",
                        error.message(),
                        error.hint().unwrap_or("检查屏幕录制权限后重试")
                    ));
                } else {
                    self.notice = Some("正在重试采集；应用不会被再次启动".to_owned());
                }
                self.release_held();
            }
            AppsWindowCommand::Rebind => {
                self.rebind_window(key)?;
            }
            AppsWindowCommand::Reattach => {
                self.reattach(key)?;
            }
            AppsWindowCommand::AdoptDialogs => {
                let adopted = self.adopt_dialogs(key)?;
                if adopted.is_empty() {
                    // The button must never look like it did nothing. An empty
                    // result is a real answer, not an error.
                    self.notice =
                        Some("没有发现新的对话框；已附着的对话框列在窗口列表中".to_owned());
                }
            }
        }
        Ok(self.snapshot())
    }

    /// 受控关闭一个代理流：只有调用方带来的原引擎代次、原会话代次与完整
    /// `AppsWindowInstance` 仍对应当前记录时才释放输入、停止采集并关闭。
    ///
    /// 为什么把复验放在应用层：旧宿主窗口的异步关闭可能与重启、重连或同键
    /// 重开并发；若只按 `(machine, key)` 命中当前记录，迟到的旧回调会把刚绑定
    /// 的新代理置为 `ProxyClosed`。不匹配时返回当前快照但绝不产生远程副作用，
    /// 已关闭的同一实例也不重复发送停止采集。
    pub fn close_window_if_current(
        &mut self,
        expected_machine_generation: Option<u64>,
        expected_session_generation: u64,
        expected: &AppsWindowInstance,
    ) -> Result<AppsSnapshot, ServiceError> {
        let (matches, already_closed) = match self.session.window(expected.key) {
            Some(stream) => (
                self.machine_generation == expected_machine_generation
                    && self.session.generation().get() == expected_session_generation
                    && stream.stream_id() == expected.stream_id
                    && stream.role() == expected.role
                    && stream.window().owner_pid == expected.owner_pid
                    && stream.window().bundle_id.matches(&expected.bundle_id),
                stream.phase() == StreamPhase::ProxyClosed,
            ),
            None => (false, false),
        };
        if !matches || already_closed {
            return Ok(self.snapshot());
        }
        self.close_proxy_now(expected.key)?;
        Ok(self.snapshot())
    }

    /// 登记一个新建宿主窗口的所有权；较旧的令牌不能回退覆盖较新的同键窗口。
    /// 服务与管理器共享同一张唯一表；UI 建窗只短暂锁表，服务锁内的所有窗口
    /// 写回都在这张表上做线性化判定。
    pub fn claim_window_owner(&mut self, key: WindowKey, owner: AppsWindowOwnerId) -> bool {
        claim_window_owner_in(&self.window_owners, key, owner)
    }

    /// 服务锁内核对窗口写回的唯一守护：原引擎/会话代次、当前登记所有权与
    /// 完整 stream 实例必须同时匹配。所有旧窗口的焦点、输入、尺寸、恢复、
    /// 重连与重附着都先经过这里，任何一项不匹配都不产生副作用。
    fn check_window_write(
        &self,
        expected_machine_generation: Option<u64>,
        expected_session_generation: u64,
        owner: AppsWindowOwnerId,
        expected: &AppsWindowInstance,
    ) -> Result<(), ServiceError> {
        if self.machine_generation != expected_machine_generation
            || self.session.generation().get() != expected_session_generation
        {
            return Err(ServiceError::new(
                ServiceErrorCode::StaleGeneration,
                "代理窗口写回属于旧引擎或会话代次；当前窗口未被改动",
            ));
        }
        if lock_owner_map(&self.window_owners)
            .get(&expected.key)
            .is_none_or(|current| *current != owner)
        {
            return Err(ServiceError::new(
                ServiceErrorCode::StaleGeneration,
                "代理窗口所有权已变化；旧窗口写回已忽略",
            ));
        }
        let matches = self.session.window(expected.key).is_some_and(|stream| {
            stream.stream_id() == expected.stream_id
                && stream.role() == expected.role
                && stream.window().owner_pid == expected.owner_pid
                && stream.window().bundle_id.matches(&expected.bundle_id)
        });
        if !matches {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "代理窗口实例已变化；旧窗口写回已忽略",
            ));
        }
        Ok(())
    }

    /// 按宿主窗口所有权执行写回类命令（焦点、显式恢复与重附着）。
    ///
    /// 只有唯一所有权表仍登记这份所有权且当前记录仍是调用时观察到的原 stream
    /// 实例时，命令才能改变代理状态；旧窗口命令不能命中同键新窗口或新流。
    pub fn window_command_owned(
        &mut self,
        expected_machine_generation: Option<u64>,
        expected_session_generation: u64,
        owner: AppsWindowOwnerId,
        expected: &AppsWindowInstance,
        command: AppsWindowCommand,
    ) -> Result<AppsSnapshot, ServiceError> {
        self.check_window_write(
            expected_machine_generation,
            expected_session_generation,
            owner,
            expected,
        )?;
        self.window_command(expected.key, command)
    }

    /// 受控关闭：同一引擎代次下，所有权仍属于该宿主窗口时直接关闭它当前
    /// 拥有的代理流（包括系统重连推进会话代次后重启的流）；会话代次不参与
    /// 关闭拒绝，避免其他窗口未刷新快照时 Close 被静默忽略而遗留活动流。
    /// 同键新窗口已登记新所有权或引擎换代时不产生远程副作用。
    pub fn close_window_owned(
        &mut self,
        expected_machine_generation: Option<u64>,
        expected_session_generation: u64,
        owner: AppsWindowOwnerId,
        expected: &AppsWindowInstance,
    ) -> Result<AppsSnapshot, ServiceError> {
        let _ = expected_session_generation;
        if self.machine_generation != expected_machine_generation {
            return Ok(self.snapshot());
        }
        if lock_owner_map(&self.window_owners)
            .get(&expected.key)
            .is_none_or(|current| *current != owner)
        {
            return Ok(self.snapshot());
        }
        let (matches_guest, already_closed) = match self.session.window(expected.key) {
            Some(stream) => (
                stream.role() == expected.role
                    && stream.window().owner_pid == expected.owner_pid
                    && stream.window().bundle_id.matches(&expected.bundle_id),
                stream.phase() == StreamPhase::ProxyClosed,
            ),
            None => (false, false),
        };
        if !matches_guest || already_closed {
            return Ok(self.snapshot());
        }
        self.close_proxy_now(expected.key)?;
        Ok(self.snapshot())
    }

    /// 受控输入：旧窗口或旧 stream 的输入事件不得命中同键新窗口的新流。
    pub fn send_input_owned(
        &mut self,
        expected_machine_generation: Option<u64>,
        expected_session_generation: u64,
        owner: AppsWindowOwnerId,
        expected: &AppsWindowInstance,
        event: AppsInputEvent,
    ) -> Result<(), ServiceError> {
        self.check_window_write(
            expected_machine_generation,
            expected_session_generation,
            owner,
            expected,
        )?;
        self.send_input(expected.key, event)
    }

    /// 受控尺寸上报：旧窗口的迟到尺寸不能改写同键新窗口的尺寸账本。
    pub fn request_size_owned(
        &mut self,
        expected_machine_generation: Option<u64>,
        expected_session_generation: u64,
        owner: AppsWindowOwnerId,
        expected: &AppsWindowInstance,
        width: u32,
        height: u32,
    ) -> Result<(), ServiceError> {
        self.check_window_write(
            expected_machine_generation,
            expected_session_generation,
            owner,
            expected,
        )?;
        let _ = self.request_size(expected.key, width, height)?;
        Ok(())
    }

    /// 真正执行一次代理关闭的公共路径；调用前由命令或受控关闭完成身份核对。
    /// 先释放按住输入再停止采集，失败也继续关闭代理，避免死 helper 阻断退场。
    fn close_proxy_now(&mut self, key: WindowKey) -> Result<(), ServiceError> {
        self.release_held();
        // Stop capture before the rule layer retires the stream. A failed stop
        // is ignored on purpose: the proxy must still close, and a dead helper
        // has no stream left to leak.
        self.stop_capture_for(key);
        let close: ProxyClose = self
            .session
            .close_proxy(key)
            .map_err(app_error_to_service)?;
        if close.retained {
            self.notice =
                Some("已关闭宿主窗口；来宾应用与未保存内容保留，重新打开会复用同一窗口".to_owned());
        }
        Ok(())
    }

    /// Record an adapter-reported capture failure against a window. Late
    /// failures for an already closed proxy are acknowledged but do not revive
    /// the window.
    pub fn note_capture_failure(
        &mut self,
        key: WindowKey,
        failure: CaptureFailure,
    ) -> Result<AppsSnapshot, ServiceError> {
        self.session
            .note_capture_failure(key, failure)
            .map_err(app_error_to_service)?;
        self.release_held();
        Ok(self.snapshot())
    }

    /// 在窗口所有权内开始通道重连：旧引擎/会话/所有权或窗口记录失效时
    /// 不触碰新会话；成功后同窗口恢复类命令与关闭都由同一协调器收敛。
    pub fn reconnect_owned(
        &mut self,
        expected_machine_generation: Option<u64>,
        expected_session_generation: u64,
        owner: AppsWindowOwnerId,
        expected: &AppsWindowInstance,
    ) -> Result<AppsSnapshot, ServiceError> {
        self.check_window_write(
            expected_machine_generation,
            expected_session_generation,
            owner,
            expected,
        )?;
        self.reconnect()
    }

    /// Begin reconnect and let the adapter re-establish the helper session.
    ///
    /// Order matters: the user's held input is released and the rule session
    /// enters `Reconnecting` first, so no event can slip into the dying channel
    /// while the adapter handshake runs. Frames and input stay refused until the
    /// adapter answers `Ok`; a refusal leaves the session in `Reconnecting` and is
    /// returned to the caller as an error, so the UI can never show "已重连" for a
    /// handshake that did not happen.
    ///
    /// Why `require_routing` and not `require_live`: the isolated fixture runs an
    /// offline synthetic session on a stopped machine (`machine_generation: None`),
    /// and its window offers the same "重新连接" button. Requiring a live machine
    /// made that button permanently fail with "虚拟机未运行", which contradicted
    /// the documented fixture path. Real adapters still need a machine generation
    /// because they are the ones that answer the handshake; the offline sentinel
    /// (generation 0) is the same one every other fixture control request uses.
    pub fn reconnect(&mut self) -> Result<AppsSnapshot, ServiceError> {
        let (machine, machine_generation) = self.require_routing()?;
        self.release_held();
        let plan = self.session.reconnect().map_err(app_error_to_service)?;
        let request = AppsReconnectRequest {
            machine,
            machine_generation,
            session_generation: plan.generation.get(),
            attempt: "用户请求重新连接应用通道",
        };
        match self.channel.reconnect(&request) {
            Ok(()) => {
                self.session
                    .mark_reconnected()
                    .map_err(app_error_to_service)?;
                // The helper restarted, so every previous capture stream is gone.
                // Restart only the windows the rule layer said were live; closed
                // and failed windows stay explicit.
                let mut restart_failures = 0usize;
                for ticket in &plan.restart {
                    if self
                        .begin_capture(ticket.window.window_id, &ticket.window, ticket.stream_id)
                        .is_err()
                    {
                        restart_failures = restart_failures.saturating_add(1);
                    }
                }
                self.notice = Some(if restart_failures == 0 {
                    "应用通道已重连；已关闭与失败的窗口保持原状，需显式恢复".to_owned()
                } else {
                    format!("应用通道已重连；{restart_failures} 个窗口采集未恢复，可在窗口内重试")
                });
                Ok(self.snapshot())
            }
            Err(error) => {
                // The rule session stays in `Reconnecting`: that is the truthful
                // state, and it keeps routing and frames closed until a real
                // handshake succeeds. The reason is kept for the next snapshot so
                // the window header does not claim "就绪".
                let service = channel_to_service(error);
                self.notice = Some(format!("本次没有完成重连：{}", service.message()));
                Err(service)
            }
        }
    }

    /// Host-side size request. The rule layer keeps the monotonic ledger so a
    /// late guest report cannot shrink a window the user just resized.
    pub fn request_size(
        &mut self,
        key: WindowKey,
        width: u32,
        height: u32,
    ) -> Result<AppsSnapshot, ServiceError> {
        let size = Size::new(width, height).map_err(app_error_to_service)?;
        self.session
            .request_host_size(key, size)
            .map_err(app_error_to_service)?;
        Ok(self.snapshot())
    }

    /// Guest-reported content size, recorded even while a proxy is closed.
    pub fn observe_guest_size(
        &mut self,
        key: WindowKey,
        width: u32,
        height: u32,
    ) -> Result<AppsSnapshot, ServiceError> {
        let size = Size::new(width, height).map_err(app_error_to_service)?;
        self.session
            .observe_guest_size(key, size)
            .map_err(app_error_to_service)?;
        Ok(self.snapshot())
    }

    /// Input gate. This is the decision a real send must pass: live session,
    /// current generation, bound window, first frame, not closed/failed/occluded
    /// and currently focused. It is a pure rule check; the actual send lives in
    /// [`AppsService::send_input`].
    pub fn route_input(&self, key: WindowKey, generation: u64) -> InputDecision {
        let Ok(generation) = Generation::new(generation) else {
            return InputDecision::Rejected(taovm_apps::InputRejection::StaleGeneration);
        };
        self.session.route_input(key, generation)
    }

    /// Send the explicit guest focus request for a window the rule session has
    /// already accepted.
    ///
    /// Focus is not just host-side state: the helper must activate the owning app
    /// and bind the exact stream/window before it will accept input. On failure
    /// the host focus is rolled back so the next input is refused locally too.
    fn focus_guest_window(&mut self, key: WindowKey) -> Result<(), ServiceError> {
        let (machine, machine_generation) = self.require_routing()?;
        let Some(stream) = self.session.window(key) else {
            return Err(ServiceError::new(
                ServiceErrorCode::NotFound,
                "窗口记录不存在，无法聚焦来宾窗口",
            ));
        };
        let window = stream.window().clone();
        let stream_id = stream.stream_id();
        let request = AppsFocusRequest {
            machine,
            machine_generation,
            session_generation: self.session.generation().get(),
            stream_id,
            window: &window,
        };
        if let Err(error) = self.channel.focus_window(&request) {
            self.session.note_focus_lost();
            self.release_held();
            return Err(channel_to_service(error));
        }
        Ok(())
    }

    /// Forward one input event to the focused proxy window.
    ///
    /// Order is the contract: validate the value, require the declared+granted
    /// input capability, require a bound window that currently owns focus with a
    /// first frame, track the press, then call the adapter. Any refusal releases
    /// everything this service holds, so the guest never keeps a key down after a
    /// rejected event, a focus change or a lost channel.
    pub fn send_input(
        &mut self,
        key: WindowKey,
        event: AppsInputEvent,
    ) -> Result<(), ServiceError> {
        validate_input_event(&event)?;
        let (machine, machine_generation) = self.require_live()?;
        let Some(stream) = self.session.window(key) else {
            self.release_held();
            return Err(ServiceError::new(
                ServiceErrorCode::NotFound,
                "窗口记录不存在，输入未发送",
            )
            .with_hint("重新附着窗口后再试"));
        };
        let window = stream.window().clone();
        let stream_id = stream.stream_id();
        let session_generation = self.session.generation().get();

        if let Err(error) = self.gate(AppCapability::InputInjection) {
            self.release_held();
            return Err(error);
        }
        let decision = self.session.route_input(
            key,
            Generation::new(session_generation)
                .map_err(|_| ServiceError::new(ServiceErrorCode::Internal, "会话代次无效"))?,
        );
        if let InputDecision::Rejected(reason) = decision {
            self.release_held();
            return Err(input_rejected(reason));
        }

        // Track the press only after the gate accepted it: a refused event was
        // never sent, so synthesizing a release for it would be misleading.
        if let Some(hold) = event.press_target()
            && !self
                .held
                .iter()
                .any(|(held_key, held)| *held_key == key && held.hold == hold)
        {
            self.held.push((
                key,
                HeldInput {
                    hold,
                    window: window.clone(),
                    stream_id,
                },
            ));
        }

        let result = self.channel.input(&AppsInputRequest {
            machine,
            machine_generation,
            session_generation,
            stream_id,
            window: &window,
            event: &event,
        });
        match &result {
            Ok(()) => {
                if let Some(hold) = event.release_target() {
                    self.held
                        .retain(|(held_key, held)| !(*held_key == key && held.hold == hold));
                }
            }
            Err(error) => {
                // The release was not delivered: keep the hold so the recovery
                // request below can still clear it. On success we only now drop
                // the local record.
                if error.helper() == Some(HelperErrorCode::InputNotFocused) {
                    // The guest app may have left the foreground even though the
                    // host proxy window still looks active. Clear host focus so
                    // later events are refused locally instead of repeating the
                    // same guest refusal.
                    self.session.note_focus_lost();
                }
                // The transport failed mid-gesture; release locally so a
                // recovered channel cannot inherit a stuck modifier.
                self.release_held();
            }
        }
        result.map_err(channel_to_service)
    }

    /// Poll one frame for a proxy window and validate it before exposing pixels.
    ///
    /// This convenience wrapper holds the service lock across the adapter wait.
    /// The manager uses [`AppsService::frame_poll_request`] /
    /// [`AppsService::frame_poll_result`] so focus, input and close for other
    /// windows are not blocked behind a frame timeout.
    pub fn next_frame(
        &mut self,
        key: WindowKey,
        after_sequence: u64,
        timeout_millis: u64,
    ) -> Result<AppsFramePoll, ServiceError> {
        let Some(request) = self.frame_poll_request(key, after_sequence, timeout_millis)? else {
            return Ok(AppsFramePoll::NotStreaming);
        };
        let raw = match self.channel.next_frame(&request.channel_request()) {
            Ok(raw) => raw,
            Err(error) => return self.frame_poll_failed(&request, &error),
        };
        self.frame_poll_result(&request, raw)
    }

    /// Phase 1 of a frame poll: capture the bound stream while the lock is held.
    /// `None` means there is nothing to poll (unknown, closed or failed window).
    pub fn frame_poll_request(
        &self,
        key: WindowKey,
        after_sequence: u64,
        timeout_millis: u64,
    ) -> Result<Option<AppsFramePollRequest>, ServiceError> {
        let (machine, machine_generation) = self.require_routing()?;
        let Some(stream) = self.session.window(key) else {
            return Ok(None);
        };
        if !matches!(
            stream.phase(),
            StreamPhase::AwaitingFirstFrame | StreamPhase::Streaming
        ) || stream.failure().is_some()
        {
            return Ok(None);
        }
        Ok(Some(AppsFramePollRequest {
            machine,
            machine_generation,
            session_generation: self.session.generation().get(),
            key,
            window: stream.window().clone(),
            stream_id: stream.stream_id(),
            after_sequence,
            timeout_millis: timeout_millis.clamp(50, 5_000),
            guard: None,
        }))
    }

    /// 受控帧轮询：先用统一窗口守护核对所有权与当前 stream，再把同一守护
    /// 写进请求票据；结果或失败回写时仍会再次校验，旧帧/旧失败不能污染新流。
    pub fn frame_poll_request_owned(
        &self,
        guard: &AppsWindowGuard,
        after_sequence: u64,
        timeout_millis: u64,
    ) -> Result<Option<AppsFramePollRequest>, ServiceError> {
        self.check_window_write(
            guard.machine_generation,
            guard.session_generation,
            guard.owner,
            &guard.instance,
        )?;
        let Some(mut request) =
            self.frame_poll_request(guard.instance.key, after_sequence, timeout_millis)?
        else {
            return Ok(None);
        };
        request.guard = Some(guard.clone());
        Ok(Some(request))
    }

    /// 帧轮询等待结束后的票据复验：代次、所有权与当前 stream 必须仍是原值。
    fn frame_poll_ticket_is_current(&self, request: &AppsFramePollRequest) -> bool {
        if let Some(guard) = &request.guard {
            return self
                .check_window_write(
                    guard.machine_generation,
                    guard.session_generation,
                    guard.owner,
                    &guard.instance,
                )
                .is_ok();
        }
        request.session_generation == self.session.generation().get()
            && self.session.window(request.key).is_some_and(|stream| {
                stream.stream_id() == request.stream_id && stream.window() == &request.window
            })
    }

    /// Phase 3: validate one polled frame. A ticket whose session or stream
    /// changed while the adapter waited is rejected by the rule layer, so a late
    /// frame becomes `Idle` instead of a visible glitch.
    pub fn frame_poll_result(
        &mut self,
        request: &AppsFramePollRequest,
        raw: Option<AppsRawFrame>,
    ) -> Result<AppsFramePoll, ServiceError> {
        if !self.frame_poll_ticket_is_current(request) {
            return Ok(AppsFramePoll::Idle);
        }
        let Some(raw) = raw else {
            return Ok(AppsFramePoll::Idle);
        };
        if request.session_generation != self.session.generation().get() {
            return Ok(AppsFramePoll::Idle);
        }
        let header = &raw.header;
        let expected = (header.width as usize)
            .checked_mul(header.height as usize)
            .and_then(|pixels| pixels.checked_mul(4));
        // A payload that does not match the header is never handed to a renderer;
        // the rule layer would otherwise see a "valid" header with short pixels.
        if header.stride != header.width.saturating_mul(4)
            || expected != Some(raw.pixels.len())
            || header.width < 1
            || header.height < 1
        {
            return Ok(AppsFramePoll::Idle);
        }
        match self.session.accept_frame(header, now_micros()) {
            FrameDecision::Accepted(_) => Ok(AppsFramePoll::Frame(AppsFrame {
                key: request.key,
                sequence: header.sequence,
                width: header.width,
                height: header.height,
                bgra: raw.pixels,
            })),
            // Stale generation, late sequence, closed window, failed stream or
            // exhausted budget: the frame is simply not shown. The next snapshot
            // carries any state change the rule layer made.
            FrameDecision::Rejected(_) => Ok(AppsFramePoll::Idle),
        }
    }

    /// Phase 2 failure: a transport failure is a capture failure with a stable
    /// reason, not an empty frame. It also releases held input.
    pub fn frame_poll_failed(
        &mut self,
        request: &AppsFramePollRequest,
        error: &AppsChannelError,
    ) -> Result<AppsFramePoll, ServiceError> {
        if !self.frame_poll_ticket_is_current(request) {
            // 旧代次/旧所有权/旧 stream 的失败只让旧请求退场，不标记当前流
            // 失败，也不释放新窗口按住的输入。
            return Ok(AppsFramePoll::NotStreaming);
        }
        if matches!(error.code(), AppsChannelErrorCode::Failed) || error.helper().is_some() {
            let failure = capture_failure_from_error(error);
            let _ = self.session.note_capture_failure(request.key, failure);
            self.release_held();
        }
        Err(channel_to_service(error.clone()))
    }

    /// Retire a live stream and reopen the same guest window with a new stream.
    ///
    /// This exists for the "host window disappeared without a close" case (OS
    /// close, crash of the proxy window). It never relaunches the app and never
    /// changes the guest window identity.
    pub fn reattach(&mut self, key: WindowKey) -> Result<WindowKey, ServiceError> {
        let _ = self.require_routing()?;
        self.gate(AppCapability::DetachedWindowCapture)?;
        let (phase, window) = {
            let stream = self
                .session
                .window(key)
                .ok_or_else(|| ServiceError::new(ServiceErrorCode::NotFound, "窗口记录不存在"))?;
            (stream.phase(), stream.window().clone())
        };
        if let StreamPhase::Failed(failure) = phase {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                format!("窗口处于失败状态（{}），需先重试或换绑", failure.label()),
            )
            .with_hint(failure.hint()));
        }
        self.release_held();
        self.stop_capture_for(key);
        if phase != StreamPhase::ProxyClosed {
            self.session
                .close_proxy(key)
                .map_err(app_error_to_service)?;
        }
        let stream_id = self.alloc_stream()?;
        self.session
            .reopen_proxy(key, stream_id)
            .map_err(app_error_to_service)?;
        if let Err(error) = self.begin_capture(key, &window, stream_id) {
            self.notice = Some(format!(
                "宿主窗口已重新附着，但采集未启动：{}；{}",
                error.message(),
                error.hint().unwrap_or("检查屏幕录制权限后重试")
            ));
        } else {
            self.notice =
                Some("宿主窗口已重新附着；来宾应用与未保存内容保留，应用未被重新启动".to_owned());
        }
        Ok(key)
    }

    /// Bind a new guest window identity after a failure that requires rebinding.
    ///
    /// The candidate identity comes from the adapter's current window list, never
    /// from the user or a guessed number. If the guest has no other window the
    /// command fails with an actionable reason instead of reusing the stale id.
    pub fn rebind_window(&mut self, key: WindowKey) -> Result<WindowKey, ServiceError> {
        let (machine, machine_generation) = self.require_routing()?;
        self.gate(AppCapability::DetachedWindowCapture)?;
        let (bundle, old) = {
            let stream = self
                .session
                .window(key)
                .ok_or_else(|| ServiceError::new(ServiceErrorCode::NotFound, "窗口记录不存在"))?;
            let failure = stream.failure().ok_or_else(|| {
                ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    "窗口不在采集失败状态，无需换绑",
                )
            })?;
            if !failure.requires_rebind() {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    "该失败可直接重试，不需要换绑",
                )
                .with_hint(failure.hint()));
            }
            (stream.window().bundle_id.clone(), stream.window().clone())
        };
        let candidates = self
            .channel
            .list_windows(machine, machine_generation, &bundle)
            .map_err(channel_to_service)?;
        let candidate = candidates
            .into_iter()
            .find(|candidate| candidate.is_well_formed() && !candidate.same_window(&old))
            .ok_or_else(|| {
                ServiceError::new(ServiceErrorCode::NotFound, "来宾中没有可重新绑定的窗口")
                    .with_hint("在来宾中重新打开该应用窗口后再试")
            })?;
        let stream_id = self.alloc_stream()?;
        self.stop_capture_for(key);
        self.session
            .rebind_window(key, candidate.clone(), stream_id)
            .map_err(app_error_to_service)?;
        if let Err(error) = self.begin_capture(key, &candidate, stream_id) {
            self.notice = Some(format!(
                "已换绑到新的来宾窗口，但采集未启动：{}；{}",
                error.message(),
                error.hint().unwrap_or("检查屏幕录制权限后重试")
            ));
        } else {
            self.notice = Some("已换绑到新的来宾窗口；应用没有被再次启动".to_owned());
        }
        self.release_held();
        Ok(key)
    }

    /// Ask the adapter for app-owned child windows and bind the new ones as
    /// dialogs of this main proxy.
    ///
    /// A dialog is never launched by the host: it must already exist in the guest
    /// and belong to the same bundle. When the capability is unavailable the call
    /// returns an empty list instead of an error, because the capability rows
    /// already explain the limitation.
    pub fn adopt_dialogs(&mut self, parent: WindowKey) -> Result<Vec<WindowKey>, ServiceError> {
        let (machine, machine_generation) = self.require_routing()?;
        if self.gate(AppCapability::DialogWindows).is_err() {
            return Ok(Vec::new());
        }
        let (bundle, role, closed) = {
            let stream = self
                .session
                .window(parent)
                .ok_or_else(|| ServiceError::new(ServiceErrorCode::NotFound, "父窗口记录不存在"))?;
            (
                stream.window().bundle_id.clone(),
                stream.role(),
                stream.phase() == StreamPhase::ProxyClosed,
            )
        };
        if role != WindowRole::Main {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "只能从主窗口查找所属对话框",
            ));
        }
        if closed {
            return Ok(Vec::new());
        }
        let observed = self
            .channel
            .list_windows(machine, machine_generation, &bundle)
            .map_err(channel_to_service)?;
        let bound: Vec<WindowRef> = self
            .session
            .windows()
            .map(|(_, stream)| stream.window().clone())
            .collect();
        let mut adopted = Vec::new();
        let mut capture_failures = 0usize;
        for candidate in observed {
            if !candidate.is_well_formed()
                || !candidate.bundle_id.matches(&bundle)
                || bound
                    .iter()
                    .any(|existing| existing.same_window(&candidate))
            {
                continue;
            }
            let stream_id = self.alloc_stream()?;
            match self
                .session
                .bind_dialog(parent, candidate.clone(), stream_id)
            {
                Ok(key) => {
                    if self.begin_capture(key, &candidate, stream_id).is_err() {
                        capture_failures = capture_failures.saturating_add(1);
                    }
                    adopted.push(key);
                }
                // Stream limit or identity conflict: stop; the capability row and
                // the window state already explain why no more dialogs attach.
                Err(_) => break,
            }
        }
        if !adopted.is_empty() {
            self.notice = Some(if capture_failures == 0 {
                format!("已附着 {} 个所属对话框", adopted.len())
            } else {
                format!(
                    "已附着 {} 个所属对话框；{} 个采集未启动，可在窗口内重试",
                    adopted.len(),
                    capture_failures
                )
            });
        }
        Ok(adopted)
    }

    /// Release every held key and button through the dedicated release port.
    ///
    /// Why this does not reuse ordinary input: the normal input gate requires a
    /// live, focused, unfailed stream. The whole point of a release is to run
    /// after focus loss, close or a capture failure, so routing it through that
    /// gate would skip exactly the keys that can stay stuck. The helper's
    /// `release_input` is a recovery operation and releases all held input.
    ///
    /// One request is enough because the helper clears its whole held-state set;
    /// the stored window/stream only proves the request belongs to this session.
    /// A failed request is not retried; a lost transport makes the helper clear
    /// state on EOF.
    fn release_held(&mut self) {
        if self.held.is_empty() {
            return;
        }
        let held = std::mem::take(&mut self.held);
        let Some(machine_generation) = self.machine_generation else {
            return;
        };
        let Some((_, first)) = held.into_iter().next() else {
            return;
        };
        let session_generation = self.session.generation().get();
        let _ = self.channel.release_input(&AppsReleaseInputRequest {
            machine: self.machine,
            machine_generation,
            session_generation,
            stream_id: first.stream_id,
            window: &first.window,
        });
    }

    /// Offer one frame header to the session without pixels. [`AppsService::next_frame`]
    /// uses it internally after validating the payload; tests use it to exercise
    /// the identity and budget rules directly.
    pub fn accept_frame(&mut self, header: &FrameHeader, now_micros: u64) -> FrameDecision {
        self.session.accept_frame(header, now_micros)
    }

    /// Allocate the next stream id. Ids are host-chosen and never reused inside
    /// one session generation.
    fn alloc_stream(&mut self) -> Result<StreamId, ServiceError> {
        let value = self.next_stream;
        self.next_stream = self.next_stream.checked_add(1).ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::Internal,
                "应用窗口流标识已耗尽；重新连接后可继续",
            )
        })?;
        StreamId::new(value)
            .map_err(|_| ServiceError::new(ServiceErrorCode::Internal, "无法分配应用窗口流标识"))
    }

    /// Bind one main window after the adapter returned its identity.
    fn bind_main(&mut self, window: WindowRef) -> Result<WindowKey, ServiceError> {
        let stream_id = self.alloc_stream()?;
        let key = self
            .session
            .bind_main_window(window.clone(), stream_id)
            .map_err(app_error_to_service)?;
        if let Err(error) = self.begin_capture(key, &window, stream_id) {
            // Binding succeeded, so the window remains visible with an explicit
            // capture failure. Returning an error here would make the caller
            // think no proxy was created and invite a second launch.
            self.notice = Some(format!(
                "窗口已附着，但采集未启动：{}；{}",
                error.message(),
                error.hint().unwrap_or("检查屏幕录制权限后重试")
            ));
        }
        Ok(key)
    }

    /// Ask the adapter to start capture for a bound stream.
    ///
    /// The rule layer deliberately does not start capture on bind: a retry,
    /// reopen or rebind reuses the same guest window with a new stream id, and
    /// only the application knows when that identity is ready. A failed start is
    /// recorded against the window as a precise capture failure (permission,
    /// window gone, transport) instead of surfacing as "no picture".
    ///
    /// A start error can also be a host-side timeout after the helper actually
    /// began ScreenCaptureKit; therefore every error path sends a best-effort
    /// `stop_capture` for the same stream before recording the failure. Without
    /// it a late helper success would keep sending frames for a stream the host
    /// already abandoned; a stop error never masks the original failure.
    fn begin_capture(
        &mut self,
        key: WindowKey,
        window: &WindowRef,
        stream_id: StreamId,
    ) -> Result<(), ServiceError> {
        let Some(machine_generation) = self.machine_generation else {
            // The isolated fixture serves synthetic frames without a live engine
            // generation; there is no adapter capture to start.
            return Ok(());
        };
        let budget = self.session.budget();
        let request = AppsCaptureRequest {
            machine: self.machine,
            machine_generation,
            session_generation: self.session.generation().get(),
            window,
            stream_id,
            budget: &budget,
        };
        match self.channel.start_capture(&request) {
            Ok(()) => Ok(()),
            Err(error) => {
                let stop_request = AppsStopCaptureRequest {
                    machine: self.machine,
                    machine_generation,
                    session_generation: self.session.generation().get(),
                    window,
                    stream_id,
                };
                let _ = self.channel.stop_capture(&stop_request);
                let failure = capture_failure_from_error(&error);
                let _ = self.session.note_capture_failure(key, failure);
                self.release_held();
                Err(channel_to_service(error))
            }
        }
    }

    /// Ask the adapter to stop capture for a stream that is about to be closed,
    /// retried or rebound. Errors are intentionally ignored: the host window
    /// must still close, and a helper that is already gone has no stream left.
    fn stop_capture_for(&mut self, key: WindowKey) {
        let Some(stream) = self.session.window(key) else {
            return;
        };
        let window = stream.window().clone();
        let stream_id = stream.stream_id();
        let Some(machine_generation) = self.machine_generation else {
            return;
        };
        let request = AppsStopCaptureRequest {
            machine: self.machine,
            machine_generation,
            session_generation: self.session.generation().get(),
            window: &window,
            stream_id,
        };
        let _ = self.channel.stop_capture(&request);
    }

    /// Remember the last use for the "recently used" view.
    ///
    /// A wall clock is used on purpose: the value only orders launcher tiles and
    /// is persisted next to them, so it cannot influence a session, a budget or
    /// a gate. Injecting the application `Clock` here would thread a dependency
    /// through every UI command for presentation ordering only.
    fn mark_used(&mut self, bundle: &BundleId) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_micros().min(u128::from(u64::MAX)) as u64)
            .unwrap_or(0);
        for kind in [GroupKind::QuickLaunch, GroupKind::DetachedWindow] {
            self.groups.group_mut(kind).mark_used(bundle, now);
        }
        self.store_layout();
    }
}

/// Build a fresh helper session. The budget is a validated constant for a single
/// app window; a failure here means the protocol constants changed, which is a
/// programming error, not a user-visible state.
fn fresh_session() -> GuestAppSession {
    GuestAppSession::new(FrameBudget::single_app()).expect("单应用帧预算常量必须通过校验")
}

/// Map a channel failure to a capture failure for the rule layer. A helper code
/// is authoritative; otherwise a transport failure stays transport and every
/// other refusal is a generic capture failure. Never returns success.
fn capture_failure_from_error(error: &AppsChannelError) -> CaptureFailure {
    error
        .helper()
        .map(CaptureFailure::from_helper)
        .unwrap_or(match error.code() {
            AppsChannelErrorCode::Failed => CaptureFailure::TransportLost,
            _ => CaptureFailure::CaptureFailed,
        })
}

/// Validate one host input event before it can reach the channel. Bounds are
/// checked here so a view bug cannot forward a NaN coordinate or a huge text
/// payload into the guest.
fn validate_input_event(event: &AppsInputEvent) -> Result<(), ServiceError> {
    let invalid = |message: &str| ServiceError::new(ServiceErrorCode::InvalidRequest, message);
    match event {
        AppsInputEvent::PointerMove { x, y } => {
            if !x.is_finite()
                || !y.is_finite()
                || !(0.0..=1.0).contains(x)
                || !(0.0..=1.0).contains(y)
            {
                return Err(invalid("指针坐标必须位于窗口内的归一化范围"));
            }
        }
        AppsInputEvent::Wheel { delta_x, delta_y } => {
            if !delta_x.is_finite()
                || !delta_y.is_finite()
                || delta_x.abs() > 100.0
                || delta_y.abs() > 100.0
            {
                return Err(invalid("滚轮增量超出允许范围"));
            }
        }
        AppsInputEvent::Key { key, .. } => {
            if key.is_empty()
                || key.chars().count() > 32
                || !key
                    .chars()
                    .all(|value| value.is_ascii_graphic() || value == ' ')
            {
                return Err(invalid("按键名称无效"));
            }
        }
        AppsInputEvent::Text { text } => {
            let count = text.chars().count();
            if count == 0 || count > 1024 || text.chars().any(char::is_control) {
                return Err(invalid("输入文本为空、超长或包含控制字符"));
            }
        }
        AppsInputEvent::PointerButton { .. } => {}
    }
    Ok(())
}

/// Translate a rule-layer input refusal into a message the user can act on while
/// making clear that nothing was sent.
fn input_rejected(reason: InputRejection) -> ServiceError {
    let (message, hint) = match reason {
        InputRejection::NotActive => (
            "应用通道正在重连，输入已释放".to_owned(),
            "等重连完成后再输入",
        ),
        InputRejection::StaleGeneration => (
            "输入所属的会话代次已过期，已释放".to_owned(),
            "重新聚焦窗口后再输入",
        ),
        InputRejection::WindowNotFound => (
            "窗口记录不存在，输入未发送".to_owned(),
            "重新附着窗口后再试",
        ),
        InputRejection::ProxyClosed => (
            "窗口代理已关闭，输入未发送".to_owned(),
            "重新打开窗口后再输入",
        ),
        InputRejection::StreamFailed(failure) => (
            format!("窗口采集失败（{}），输入已释放", failure.label()),
            failure.hint(),
        ),
        InputRejection::NotReady => (
            "窗口尚未收到首帧，输入未交接".to_owned(),
            "等画面出现后再输入",
        ),
        InputRejection::NotFocused => ("窗口没有焦点，输入未发送".to_owned(), "点击窗口后再输入"),
        InputRejection::Suspended => (
            "窗口已失活或被遮挡，输入已释放".to_owned(),
            "重新激活窗口后再输入",
        ),
    };
    ServiceError::new(ServiceErrorCode::InvalidState, message).with_hint(hint)
}

/// Host wall clock in microseconds for the rule layer's budget ledger. The value
/// only orders frames against each other; it is never persisted or compared
/// across processes.
fn now_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_micros().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

/// Translate a rule-layer error into the shared application error shape.
fn app_error_to_service(error: AppError) -> ServiceError {
    let code = match error.code() {
        AppErrorCode::SessionNotActive | AppErrorCode::StaleGeneration => {
            ServiceErrorCode::StaleGeneration
        }
        AppErrorCode::WindowNotFound | AppErrorCode::UnknownApp => ServiceErrorCode::NotFound,
        AppErrorCode::InvalidName
        | AppErrorCode::InvalidQuery
        | AppErrorCode::InvalidSize
        | AppErrorCode::InvalidIcon
        | AppErrorCode::InvalidWindow
        | AppErrorCode::DuplicateApp
        | AppErrorCode::CatalogFull
        | AppErrorCode::GroupFull
        | AppErrorCode::UnknownGroup => ServiceErrorCode::InvalidRequest,
        AppErrorCode::DuplicateWindow
        | AppErrorCode::DuplicateStream
        | AppErrorCode::StreamLimit
        | AppErrorCode::DialogParentMismatch
        | AppErrorCode::ProxyAlreadyOpen
        | AppErrorCode::ProxyNotClosed
        | AppErrorCode::ProxyClosed
        | AppErrorCode::InputNotReady
        | AppErrorCode::InputNotFocused
        | AppErrorCode::StreamFailed
        | AppErrorCode::StreamNotFailed => ServiceErrorCode::InvalidState,
    };
    let mut mapped = ServiceError::new(code, error.message().to_owned());
    if let Some(hint) = error.hint() {
        mapped = mapped.with_hint(hint);
    }
    mapped
}

/// Translate an adapter failure. `NotReady`/`UnsupportedHost` are capability
/// problems the user can act on; protocol failures are not retried blindly.
fn channel_to_service(error: AppsChannelError) -> ServiceError {
    let code = match error.code() {
        AppsChannelErrorCode::NotReady | AppsChannelErrorCode::UnsupportedHost => {
            ServiceErrorCode::CapabilityUnverified
        }
        AppsChannelErrorCode::StaleGeneration => ServiceErrorCode::StaleGeneration,
        AppsChannelErrorCode::Rejected => ServiceErrorCode::InvalidRequest,
        AppsChannelErrorCode::Failed => ServiceErrorCode::EngineFailed,
        AppsChannelErrorCode::Protocol => ServiceErrorCode::EngineProtocol,
    };
    ServiceError::new(code, error.message().to_owned())
        .with_hint("应用通道未就绪时不会回退到模拟数据；接入 macOS 应用助手后重试")
}

/// Launcher group implied by an open mode. The shortcut's mode is its group:
/// removing the entry from that group invalidates the exported file.
pub(crate) const fn group_for_mode(mode: OpenMode) -> GroupKind {
    match mode {
        OpenMode::QuickLaunch => GroupKind::QuickLaunch,
        OpenMode::DetachedWindow => GroupKind::DetachedWindow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use taovm_apps::{MAX_GROUP_ENTRIES, named_entry};
    use taovm_apps_protocol::{AppDisplayName, PROTOCOL_VERSION, PermissionStatus, RequestId};

    /// Deterministic adapter used by the application tests. It lives in this
    /// test module only: production never constructs it, so a synthetic catalog
    /// cannot leak into a user profile. Cloning shares the state so a test can
    /// keep a handle for assertions and still hand one to the service.
    #[derive(Clone)]
    struct TestChannel {
        state: std::sync::Arc<Mutex<TestChannelState>>,
    }

    #[derive(Default)]
    struct TestChannelState {
        entries: Vec<AppListEntry>,
        windows: Vec<WindowRef>,
        open_calls: u32,
        fail_list_windows: bool,
        report: Option<CapabilityReport>,
        frames: std::collections::VecDeque<AppsRawFrame>,
        input_calls: Vec<AppsInputEvent>,
        /// Machine generation seen by each control-channel window listing. The
        /// routing regression asserts this is never the frame session generation.
        list_windows_generations: Vec<u64>,
        /// `(machine_generation, session_generation)` for each polled frame.
        frame_generations: Vec<(u64, u64)>,
        /// `(machine_generation, session_generation)` for each input request.
        input_generations: Vec<(u64, u64)>,
        /// Whether this test adapter claims the test-only offline session. The
        /// production adapters never set this.
        offline: bool,
        /// Refuse the adapter handshake so the reconnect failure path is covered.
        fail_reconnect: bool,
        /// Attempts forwarded to the adapter; proves a refusal is not retried
        /// inside the application layer.
        reconnect_calls: u32,
        /// Capture lifecycle observed by the adapter. The application must ask
        /// for a stream only after binding, and must stop it before closing or
        /// rebinding; a view-only test cannot prove that.
        capture_starts: Vec<(u64, StreamId)>,
        capture_stops: Vec<(u64, StreamId)>,
        /// Force `start_capture` to fail with a permission code so the window
        /// failure path is exercised without a real helper.
        fail_start_capture: bool,
        /// When failing, emulate a transport timeout instead of a helper
        /// permission refusal so cleanup is tested on the timeout path too.
        fail_start_transport: bool,
        /// Focus requests forwarded to the adapter; the application must not
        /// only update its own focus flag.
        focus_calls: Vec<(u64, StreamId)>,
        /// Explicit release requests. They must still be sent after a capture
        /// failure or proxy close, unlike ordinary input.
        release_calls: Vec<(u64, StreamId)>,
        /// Force the adapter focus request to fail.
        fail_focus: bool,
        /// Force ordinary input to fail with this helper code.
        fail_input: Option<HelperErrorCode>,
    }

    impl TestChannel {
        /// Empty adapter: the test decides which rows and windows it reports.
        fn new() -> Self {
            Self {
                state: std::sync::Arc::new(Mutex::new(TestChannelState::default())),
            }
        }

        /// Adapter pre-filled from validated bundle/name pairs.
        fn with_catalog(apps: &[(&str, &str)]) -> Self {
            let channel = Self::new();
            for (bundle, name) in apps {
                let entry = named_entry(bundle, name).unwrap();
                channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
            }
            channel
        }

        /// Add one catalog row without touching a real application directory.
        fn push_entry(&self, bundle: BundleId, name: AppDisplayName) {
            let mut state = self.state.lock().unwrap();
            state
                .entries
                .push(AppListEntry::new(bundle, name, false, 0).unwrap());
        }

        /// Guest windows the adapter reports for the next lookup.
        fn set_windows(&self, windows: Vec<WindowRef>) {
            self.state.lock().unwrap().windows = windows;
        }

        /// Force the window-list failure path.
        fn fail_windows(&self, fail: bool) {
            self.state.lock().unwrap().fail_list_windows = fail;
        }

        /// Number of real open requests forwarded to the adapter.
        fn open_calls(&self) -> u32 {
            self.state.lock().unwrap().open_calls
        }

        /// Replace the capability report (used to close a specific gate).
        fn with_report(&self, report: CapabilityReport) {
            self.state.lock().unwrap().report = Some(report);
        }

        /// Queue one raw frame for the next poll.
        fn push_frame(&self, header: FrameHeader, pixels: Vec<u8>) {
            self.state
                .lock()
                .unwrap()
                .frames
                .push_back(AppsRawFrame { header, pixels });
        }

        /// Input events the adapter actually received.
        fn input_calls(&self) -> Vec<AppsInputEvent> {
            self.state.lock().unwrap().input_calls.clone()
        }

        /// Machine generations passed to the control-channel window listing.
        fn list_windows_generations(&self) -> Vec<u64> {
            self.state.lock().unwrap().list_windows_generations.clone()
        }

        /// `(machine_generation, session_generation)` pairs seen by frame polls.
        fn frame_generations(&self) -> Vec<(u64, u64)> {
            self.state.lock().unwrap().frame_generations.clone()
        }

        /// `(machine_generation, session_generation)` pairs seen by input sends.
        fn input_generations(&self) -> Vec<(u64, u64)> {
            self.state.lock().unwrap().input_generations.clone()
        }

        /// Opt into the test-only offline synthetic session.
        fn set_offline(&self, offline: bool) {
            self.state.lock().unwrap().offline = offline;
        }

        /// Make the next adapter handshakes fail or succeed.
        fn fail_reconnect(&self, fail: bool) {
            self.state.lock().unwrap().fail_reconnect = fail;
        }

        /// Number of reconnect handshakes forwarded to the adapter.
        fn reconnect_calls(&self) -> u32 {
            self.state.lock().unwrap().reconnect_calls
        }

        /// `(session_generation, stream_id)` for each capture start.
        fn capture_starts(&self) -> Vec<(u64, StreamId)> {
            self.state.lock().unwrap().capture_starts.clone()
        }

        /// `(session_generation, stream_id)` for each capture stop.
        fn capture_stops(&self) -> Vec<(u64, StreamId)> {
            self.state.lock().unwrap().capture_stops.clone()
        }

        /// Make the next capture start fail with a permission refusal.
        fn fail_start_capture(&self, fail: bool) {
            let mut state = self.state.lock().unwrap();
            state.fail_start_capture = fail;
            state.fail_start_transport = false;
        }

        /// Make the next capture start fail like a host-side transport timeout.
        fn fail_start_capture_transport(&self, fail: bool) {
            let mut state = self.state.lock().unwrap();
            state.fail_start_capture = fail;
            state.fail_start_transport = fail;
        }

        /// Focus requests forwarded to the adapter.
        fn focus_calls(&self) -> Vec<(u64, StreamId)> {
            self.state.lock().unwrap().focus_calls.clone()
        }

        /// Explicit release requests forwarded to the adapter.
        fn release_calls(&self) -> Vec<(u64, StreamId)> {
            self.state.lock().unwrap().release_calls.clone()
        }

        /// Make the adapter focus request fail.
        fn fail_focus(&self, fail: bool) {
            self.state.lock().unwrap().fail_focus = fail;
        }

        /// Make ordinary input fail with a helper code such as `input_not_focused`.
        fn fail_input_with(&self, code: HelperErrorCode) {
            self.state.lock().unwrap().fail_input = Some(code);
        }
    }

    /// A ready macOS report that additionally declares input injection. The
    /// permission is granted so the input row is `Ready`; tests that need the
    /// declared-but-denied state build their own report.
    fn ready_report_with_input() -> CapabilityReport {
        let mut status = HostStatus::new(HostPlatform::MacOs);
        let mut capabilities = taovm_apps_protocol::HelperCapabilities::p17a();
        capabilities.input_injection = true;
        status
            .apply_welcome(&taovm_apps_protocol::HelperResponse::Welcome {
                request_id: RequestId::new(1).unwrap(),
                protocol_version: PROTOCOL_VERSION,
                helper_version: taovm_apps_protocol::HelperVersion::parse("1.0.0").unwrap(),
                capabilities,
            })
            .unwrap();
        status
            .apply_permissions(&taovm_apps_protocol::HelperResponse::PermissionReport {
                request_id: RequestId::new(2).unwrap(),
                screen_recording: PermissionStatus::Granted,
                accessibility: PermissionStatus::Granted,
            })
            .unwrap();
        status.report()
    }

    /// A ready macOS report with every P17a capability declared and screen
    /// recording granted, used to open the gate in tests.
    fn ready_report() -> CapabilityReport {
        let mut status = HostStatus::new(HostPlatform::MacOs);
        let mut capabilities = taovm_apps_protocol::HelperCapabilities::p17a();
        capabilities.input_injection = false;
        status
            .apply_welcome(&taovm_apps_protocol::HelperResponse::Welcome {
                request_id: RequestId::new(1).unwrap(),
                protocol_version: PROTOCOL_VERSION,
                helper_version: taovm_apps_protocol::HelperVersion::parse("1.0.0").unwrap(),
                capabilities,
            })
            .unwrap();
        status
            .apply_permissions(&taovm_apps_protocol::HelperResponse::PermissionReport {
                request_id: RequestId::new(2).unwrap(),
                screen_recording: PermissionStatus::Granted,
                accessibility: PermissionStatus::Denied,
            })
            .unwrap();
        status.report()
    }

    impl GuestAppsChannel for TestChannel {
        /// Report the synthetic ready matrix unless a test overrode it.
        fn status(&self, _machine: MachineId, _generation: u64) -> AppsChannelStatus {
            let report = self
                .state
                .lock()
                .unwrap()
                .report
                .clone()
                .unwrap_or_else(ready_report);
            AppsChannelStatus {
                report,
                adapter: AppsAdapterKind::Fixture,
                detail: None,
            }
        }

        /// Return the configured rows.
        fn list_apps(
            &self,
            _machine: MachineId,
            _generation: u64,
        ) -> Result<Vec<AppListEntry>, AppsChannelError> {
            Ok(self.state.lock().unwrap().entries.clone())
        }

        /// Return windows of the requested bundle, honouring the failure switch.
        fn list_windows(
            &self,
            _machine: MachineId,
            machine_generation: u64,
            bundle: &BundleId,
        ) -> Result<Vec<WindowRef>, AppsChannelError> {
            let mut state = self.state.lock().unwrap();
            state.list_windows_generations.push(machine_generation);
            if state.fail_list_windows {
                return Err(AppsChannelError::new(
                    AppsChannelErrorCode::Failed,
                    "测试：窗口列表失败",
                ));
            }
            Ok(state
                .windows
                .iter()
                .filter(|window| window.bundle_id.matches(bundle))
                .cloned()
                .collect())
        }

        /// Act on the configured windows and remember that a real launch was
        /// requested; the test asserts duplicate gestures do not reach here.
        fn open(&self, request: &AppsOpenRequest<'_>) -> Result<AppsOpenReply, AppsChannelError> {
            let mut state = self.state.lock().unwrap();
            state.open_calls += 1;
            let window = state
                .windows
                .iter()
                .find(|window| window.bundle_id.matches(request.bundle))
                .cloned();
            Ok(AppsOpenReply {
                outcome: if window.is_some() {
                    OpenOutcome::ActivatedExisting
                } else {
                    OpenOutcome::Launched
                },
                window,
            })
        }

        /// Always reject the icon: the refresh path must degrade per tile.
        fn icon(
            &self,
            _machine: MachineId,
            _generation: u64,
            bundle: &BundleId,
        ) -> Result<IconImage, AppsChannelError> {
            Err(AppsChannelError::new(
                AppsChannelErrorCode::Rejected,
                format!("{} 没有图标", bundle.as_str()),
            ))
        }

        /// Pop one queued frame; no waiting is needed for the synthetic tests.
        fn next_frame(
            &self,
            request: &AppsFrameRequest<'_>,
        ) -> Result<Option<AppsRawFrame>, AppsChannelError> {
            let mut state = self.state.lock().unwrap();
            state
                .frame_generations
                .push((request.machine_generation, request.session_generation));
            Ok(state.frames.pop_front())
        }

        /// Record the event so tests can assert exactly what reached the channel.
        fn input(&self, request: &AppsInputRequest<'_>) -> Result<(), AppsChannelError> {
            let mut state = self.state.lock().unwrap();
            state
                .input_generations
                .push((request.machine_generation, request.session_generation));
            state.input_calls.push(request.event.clone());
            if let Some(code) = state.fail_input {
                return Err(AppsChannelError::new(
                    AppsChannelErrorCode::Rejected,
                    "测试：输入被拒绝",
                )
                .with_helper(code));
            }
            Ok(())
        }

        /// Only the test adapter may serve an offline synthetic session.
        fn allows_offline_session(&self) -> bool {
            self.state.lock().unwrap().offline
        }

        /// Answer the handshake according to the configured failure switch and
        /// count every attempt so a refusal cannot be retried silently.
        fn reconnect(&self, request: &AppsReconnectRequest<'_>) -> Result<(), AppsChannelError> {
            let mut state = self.state.lock().unwrap();
            state.reconnect_calls += 1;
            if state.fail_reconnect {
                return Err(AppsChannelError::new(
                    AppsChannelErrorCode::NotReady,
                    format!(
                        "测试：助手没有回应握手（会话代次 {}）",
                        request.session_generation
                    ),
                ));
            }
            Ok(())
        }

        /// Record a start and optionally refuse it with the permission code.
        fn start_capture(&self, request: &AppsCaptureRequest<'_>) -> Result<(), AppsChannelError> {
            let mut state = self.state.lock().unwrap();
            state
                .capture_starts
                .push((request.session_generation, request.stream_id));
            if state.fail_start_capture {
                if state.fail_start_transport {
                    return Err(AppsChannelError::new(
                        AppsChannelErrorCode::Failed,
                        "测试：采集启动超时",
                    ));
                }
                return Err(AppsChannelError::new(
                    AppsChannelErrorCode::Rejected,
                    "测试：屏幕录制未授权",
                )
                .with_helper(HelperErrorCode::ScreenRecordingNotGranted));
            }
            Ok(())
        }

        /// Record the stop; repeated stops are allowed and idempotent.
        fn stop_capture(
            &self,
            request: &AppsStopCaptureRequest<'_>,
        ) -> Result<(), AppsChannelError> {
            self.state
                .lock()
                .unwrap()
                .capture_stops
                .push((request.session_generation, request.stream_id));
            Ok(())
        }

        /// Record a guest focus request; optionally refuse it.
        fn focus_window(&self, request: &AppsFocusRequest<'_>) -> Result<(), AppsChannelError> {
            let mut state = self.state.lock().unwrap();
            state
                .focus_calls
                .push((request.session_generation, request.stream_id));
            if state.fail_focus {
                return Err(AppsChannelError::new(
                    AppsChannelErrorCode::Rejected,
                    "测试：来宾窗口未获得焦点",
                )
                .with_helper(HelperErrorCode::InputNotFocused));
            }
            Ok(())
        }

        /// Record an explicit release even when the stream is failed/closed.
        fn release_input(
            &self,
            request: &AppsReleaseInputRequest<'_>,
        ) -> Result<(), AppsChannelError> {
            self.state
                .lock()
                .unwrap()
                .release_calls
                .push((request.session_generation, request.stream_id));
            Ok(())
        }
    }

    /// A machine id that is stable inside one test.
    fn machine() -> MachineId {
        MachineId::new_v4()
    }

    /// Build a service bound to a running machine with a ready adapter.
    fn service(channel: TestChannel) -> AppsService {
        let mut service = AppsService::new(machine(), Arc::new(channel), AppsLayout::default());
        service.bind(Some(7)).unwrap();
        service
    }

    /// A window identity without a real window server.
    fn window(id: u64, pid: u32, bundle: &str) -> WindowRef {
        WindowRef::new(id, pid, BundleId::parse(bundle).unwrap()).unwrap()
    }

    /// A frame header for the currently bound stream, used by gate tests.
    fn header(generation: u64, stream: u64) -> FrameHeader {
        FrameHeader {
            generation: Generation::new(generation).unwrap(),
            stream_id: StreamId::new(stream).unwrap(),
            sequence: 0,
            window_id: 21,
            owner_pid: 4242,
            width: 8,
            height: 4,
            stride: 32,
            timestamp_micros: 0,
        }
    }

    /// Open Safari in detached mode and return the main proxy key.
    fn open_safari(service: &mut AppsService) -> WindowKey {
        match service
            .open("com.apple.Safari", OpenMode::DetachedWindow)
            .unwrap()
            .step
        {
            AppsOpenStep::Attach { key, .. } => key,
            other => panic!("期望附着窗口，实际 {other:?}"),
        }
    }

    /// Layout normalization drops invalid ids and duplicates and keeps order.
    #[test]
    fn layout_normalize_drops_invalid_and_duplicate_entries() {
        let mut layout = AppsLayout {
            quick_launch: vec![
                AppsLayoutEntry {
                    bundle_id: " com.apple.Safari ".to_owned(),
                    last_used_micros: Some(5),
                },
                AppsLayoutEntry {
                    bundle_id: "COM.APPLE.SAFARI".to_owned(),
                    last_used_micros: None,
                },
                AppsLayoutEntry {
                    bundle_id: "not a bundle".to_owned(),
                    last_used_micros: None,
                },
            ],
            detached_window: Vec::new(),
            sort: AppsSort::LastUsed,
        };
        let dropped = layout.normalize();
        assert_eq!(dropped, 2);
        assert_eq!(layout.quick_launch.len(), 1);
        assert_eq!(layout.quick_launch[0].bundle_id, "com.apple.Safari");
        assert_eq!(layout.quick_launch[0].last_used_micros, Some(5));
        assert_eq!(layout.sort, AppsSort::LastUsed);
    }

    /// A layout captured from groups round-trips manual order and recent use.
    #[test]
    fn layout_round_trips_manual_order() {
        let mut groups = AppGroups::new();
        let safari = BundleId::parse("com.apple.Safari").unwrap();
        let terminal = BundleId::parse("com.apple.Terminal").unwrap();
        groups
            .group_mut(GroupKind::DetachedWindow)
            .add_many(&[terminal, safari.clone()]);
        groups
            .group_mut(GroupKind::DetachedWindow)
            .mark_used(&safari, 42);
        let captured = AppsLayout::capture(&groups, AppsSort::Manual);
        assert_eq!(captured.detached_window.len(), 2);
        assert_eq!(captured.detached_window[0].bundle_id, "com.apple.Terminal");
        assert_eq!(captured.detached_window[1].last_used_micros, Some(42));

        let mut normalized = captured.clone();
        assert_eq!(normalized.normalize(), 0);
        assert_eq!(normalized, captured);
        let rebuilt = normalized.groups();
        assert_eq!(rebuilt.group(GroupKind::DetachedWindow).len(), 2);
    }

    /// Without a helper channel the page still shows the saved pins but the
    /// whole feature is unavailable and no operation pretends to work.
    #[test]
    fn unavailable_channel_reports_reason_and_refuses_open() {
        let mut layout = AppsLayout::default();
        layout.quick_launch.push(AppsLayoutEntry {
            bundle_id: "com.apple.Safari".to_owned(),
            last_used_micros: None,
        });
        let mut service = AppsService::new(
            machine(),
            Arc::new(UnavailableAppsChannel::default()),
            layout,
        );
        service.bind(None).unwrap();
        let snapshot = service.snapshot();
        assert_eq!(snapshot.adapter, AppsAdapterKind::Unavailable);
        assert_eq!(snapshot.readiness, Readiness::Unavailable);
        assert!(snapshot.adapter_detail.is_some());
        assert!(snapshot.groups[0].slots.iter().all(|slot| !slot.present));
        assert!(snapshot.windows.is_empty());

        let error = service.refresh().unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::CapabilityUnverified);
        let error = service
            .open("com.apple.Safari", OpenMode::DetachedWindow)
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::CapabilityUnverified);
        assert!(error.hint().is_some());
    }

    /// A stopped machine refuses guest operations but keeps the layout visible.
    #[test]
    fn stopped_machine_refuses_guest_access() {
        let channel = TestChannel::with_catalog(&[("com.apple.Safari", "Safari")]);
        let mut layout = AppsLayout::default();
        layout.quick_launch.push(AppsLayoutEntry {
            bundle_id: "com.apple.Safari".to_owned(),
            last_used_micros: None,
        });
        let mut service = AppsService::new(machine(), Arc::new(channel), layout);
        service.bind(None).unwrap();
        assert_eq!(service.snapshot().groups[0].slots.len(), 1);
        let error = service.refresh().unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::CapabilityUnverified);
    }

    /// A declared capability cannot be opened by permissions alone; the report
    /// gate is what refuses the action and keeps its reason.
    #[test]
    fn declared_capability_gate_refuses_detached_open() {
        let channel = TestChannel::with_catalog(&[("com.apple.Safari", "Safari")]);
        let mut report = ready_report();
        for entry in &mut report.entries {
            if entry.capability == AppCapability::DetachedWindowCapture {
                entry.status = taovm_apps_host::CapabilityStatus::Unavailable(
                    taovm_apps_host::Limitation::CapabilityNotDeclared,
                );
                entry.action = Some(taovm_apps_host::Limitation::CapabilityNotDeclared.action());
            }
        }
        channel.with_report(report);
        let mut service = service(channel);
        service.refresh().unwrap();
        let error = service
            .open("com.apple.Safari", OpenMode::DetachedWindow)
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::CapabilityUnverified);
        assert!(
            error
                .hint()
                .is_some_and(|hint| hint.contains("未在握手声明"))
        );
    }

    /// Refresh builds the catalog, keeps unknown pins and reports rejected rows.
    #[test]
    fn refresh_builds_catalog_and_keeps_unknown_pins() {
        let channel = TestChannel::with_catalog(&[
            ("com.apple.Safari", "Safari"),
            ("com.apple.Terminal", "终端"),
        ]);
        let mut layout = AppsLayout::default();
        layout.detached_window.push(AppsLayoutEntry {
            bundle_id: "com.example.Missing".to_owned(),
            last_used_micros: None,
        });
        let mut service = AppsService::new(machine(), Arc::new(channel), layout);
        service.bind(Some(3)).unwrap();
        let snapshot = service.refresh().unwrap();
        assert_eq!(snapshot.entries.len(), 2);
        assert_eq!(snapshot.groups[1].slots.len(), 1);
        assert!(!snapshot.groups[1].slots[0].present);
        assert_eq!(
            snapshot.groups[1].slots[0].display_name,
            "com.example.Missing"
        );
    }

    /// Adding is bounded per group, reports duplicates and persists order.
    #[test]
    fn add_is_bounded_and_reports_duplicates() {
        let channel = TestChannel::with_catalog(&[("com.apple.Safari", "Safari")]);
        let mut service = service(channel);
        let first = service
            .add(GroupKind::QuickLaunch, &["com.apple.Safari".to_owned()])
            .unwrap();
        assert_eq!(first.added, 1);
        assert!(first.applied);
        let again = service
            .add(GroupKind::QuickLaunch, &["com.apple.Safari".to_owned()])
            .unwrap();
        assert_eq!(again.added, 0);
        assert_eq!(again.skipped, 1);
        assert!(!again.applied);

        let many = (0..(MAX_GROUP_ENTRIES + 2))
            .map(|index| format!("com.example.app{index}"))
            .collect::<Vec<_>>();
        let filled = service.add(GroupKind::QuickLaunch, &many).unwrap();
        assert_eq!(filled.added, MAX_GROUP_ENTRIES - 1);
        assert_eq!(filled.overflow, 3);
        assert_eq!(service.layout().quick_launch.len(), MAX_GROUP_ENTRIES);
    }

    /// Moving requires manual sort; under a derived sort the command fails with
    /// a stable reason instead of a silent no-op.
    #[test]
    fn move_requires_manual_sort() {
        let channel = TestChannel::with_catalog(&[("com.apple.Safari", "Safari")]);
        let mut service = service(channel);
        service
            .add(
                GroupKind::DetachedWindow,
                &[
                    "com.apple.Safari".to_owned(),
                    "com.apple.Terminal".to_owned(),
                ],
            )
            .unwrap();
        service.set_sort(AppsSort::DisplayName).unwrap();
        let error = service
            .move_to(GroupKind::DetachedWindow, "com.apple.Terminal", 0)
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
        service.set_sort(AppsSort::Manual).unwrap();
        let moved = service
            .move_to(GroupKind::DetachedWindow, "com.apple.Terminal", 0)
            .unwrap();
        assert!(moved.applied);
        assert_eq!(
            service.layout().detached_window[0].bundle_id,
            "com.apple.Terminal"
        );
        let removed = service
            .remove(GroupKind::DetachedWindow, "com.apple.Terminal")
            .unwrap();
        assert!(removed.applied);
        assert_eq!(service.layout().detached_window.len(), 1);
        let again = service
            .remove(GroupKind::DetachedWindow, "com.apple.Terminal")
            .unwrap();
        assert!(!again.applied);
    }

    /// Export is explicit and tied to the pinned group; the label comes from the
    /// read catalog when available and falls back to the bundle id otherwise.
    #[test]
    fn shortcut_export_uses_the_pinned_group_and_catalog_label() {
        let channel = TestChannel::with_catalog(&[("com.apple.Safari", "Safari")]);
        let mut service = service(channel);
        let error = service
            .export_shortcut("com.apple.Safari", OpenMode::DetachedWindow)
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::NotFound);

        service
            .add(GroupKind::DetachedWindow, &["com.apple.Safari".to_owned()])
            .unwrap();
        service.refresh().unwrap();
        let shortcut = service
            .export_shortcut("com.apple.Safari", OpenMode::DetachedWindow)
            .unwrap();
        assert_eq!(shortcut.label(), "Safari");
        assert_eq!(shortcut.mode(), OpenMode::DetachedWindow);
        assert_eq!(shortcut.bundle().as_str(), "com.apple.Safari");
    }

    /// A cold-start dispatch is refused before any adapter call, and removing
    /// the pinned entry invalidates the previously exported shortcut.
    #[test]
    fn shortcut_activation_requires_confirmation_and_a_live_pin() {
        let channel = TestChannel::new();
        channel.push_entry(
            BundleId::parse("com.apple.Safari").unwrap(),
            AppDisplayName::parse("Safari").unwrap(),
        );
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        let channel = Arc::new(channel);
        let mut service = AppsService::new(machine(), channel.clone(), AppsLayout::default());
        service.bind(Some(7)).unwrap();
        service.refresh().unwrap();
        service
            .add(GroupKind::DetachedWindow, &["com.apple.Safari".to_owned()])
            .unwrap();
        let shortcut = service
            .export_shortcut("com.apple.Safari", OpenMode::DetachedWindow)
            .unwrap();

        let before = channel.open_calls();
        let error = service
            .activate_shortcut(&shortcut, ShortcutDispatch::PendingUserConfirmation)
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
        assert_eq!(channel.open_calls(), before, "未确认时不得触达适配器");

        let opened = service
            .activate_shortcut(&shortcut, ShortcutDispatch::Confirmed)
            .unwrap();
        assert!(matches!(
            opened.step,
            AppsOpenStep::Attach {
                launched: false,
                ..
            }
        ));
        assert!(!opened.deduplicated);

        service
            .remove(GroupKind::DetachedWindow, "com.apple.Safari")
            .unwrap();
        let stale = service
            .activate_shortcut(&shortcut, ShortcutDispatch::Confirmed)
            .unwrap_err();
        assert_eq!(stale.code(), ServiceErrorCode::NotFound);
        assert!(stale.hint().is_some());
    }

    /// A saved entry that is missing from the catalog can still be removed; the
    /// view must not disable cleanup just because an app was uninstalled.
    #[test]
    fn removing_a_missing_pin_is_allowed() {
        let channel = TestChannel::with_catalog(&[("com.apple.Safari", "Safari")]);
        let mut service = service(channel);
        service.refresh().unwrap();
        service
            .add(
                GroupKind::DetachedWindow,
                &["com.apple.Terminal".to_owned()],
            )
            .unwrap();
        let snapshot = service.snapshot();
        let slot = snapshot.groups[1]
            .slots
            .iter()
            .find(|slot| slot.bundle_id.as_str() == "com.apple.Terminal")
            .expect("未安装的固定项仍应显示");
        assert!(!slot.present);
        let removed = service
            .remove(GroupKind::DetachedWindow, "com.apple.Terminal")
            .unwrap();
        assert!(removed.applied);
        assert!(service.layout().detached_window.is_empty());
    }

    /// Detached open binds the helper window exactly once and never launches a
    /// second process for a repeated gesture.
    #[test]
    fn detached_open_binds_and_second_gesture_focuses() {
        let channel = TestChannel::new();
        channel.push_entry(
            BundleId::parse("com.apple.Safari").unwrap(),
            AppDisplayName::parse("Safari").unwrap(),
        );
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        let channel = Arc::new(channel);
        let mut service = AppsService::new(machine(), channel.clone(), AppsLayout::default());
        service.bind(Some(7)).unwrap();
        service.refresh().unwrap();

        let opened = service
            .open("com.apple.Safari", OpenMode::DetachedWindow)
            .unwrap();
        let key = match opened.step {
            AppsOpenStep::Attach { key, launched, .. } => {
                assert!(!launched);
                key
            }
            other => panic!("期望附着窗口，实际 {other:?}"),
        };
        assert_eq!(opened.snapshot.windows.len(), 1);
        assert_eq!(opened.snapshot.windows[0].key, key);
        assert!(!opened.snapshot.windows[0].first_frame_seen);

        // A second gesture on a live proxy must focus it, and the adapter must
        // not receive another launch request.
        let calls = channel.open_calls();
        let second = service
            .open("com.apple.Safari", OpenMode::DetachedWindow)
            .unwrap();
        assert!(matches!(second.step, AppsOpenStep::Focus { .. }));
        assert_eq!(channel.open_calls(), calls);
        assert_eq!(service.snapshot().windows.len(), 1);
    }

    /// `attach` 只附着已运行窗口：应用没运行时必须拒绝，且适配器一次 open 都
    /// 不应该收到。
    #[test]
    fn attach_refuses_to_launch_an_app_that_is_not_running() {
        let channel = TestChannel::with_catalog(&[("com.apple.Safari", "Safari")]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let error = service.attach("com.apple.Safari").unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::NotFound);
        assert!(
            error.message().contains("未在来宾中运行"),
            "{}",
            error.message()
        );
        assert_eq!(channel.open_calls(), 0);
        assert!(service.snapshot().windows.is_empty());
    }

    /// 来宾里已有窗口时，`attach` 绑定代理窗口但不会启动；真实 mac 助手接入后
    /// 这就是“只开宿主窗口”的路径。
    #[test]
    fn attach_binds_a_running_window_without_a_launch() {
        let channel = TestChannel::with_catalog(&[("com.apple.Safari", "Safari")]);
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let attached = service.attach("com.apple.Safari").unwrap();
        match &attached.step {
            AppsOpenStep::Attach { launched, .. } => {
                // 适配器报告的是“激活已有窗口”，不是启动。
                assert!(!launched, "已有窗口时 attach 不得报告启动");
            }
            other => panic!("attach 必须附着已有窗口，实际 {other:?}"),
        }
        // 一次激活请求是允许的（把窗口带到前台），但它不是启动。
        assert_eq!(channel.open_calls(), 1);
        let calls = channel.open_calls();
        let again = service.attach("com.apple.Safari").unwrap();
        assert!(matches!(again.step, AppsOpenStep::Focus { .. }));
        assert_eq!(channel.open_calls(), calls);
        assert_eq!(service.snapshot().windows.len(), 1);
    }

    /// Closing a proxy keeps the guest window record; reopen reuses the same
    /// identity with a new stream and never restarts the app.
    #[test]
    fn close_retains_and_reopen_reuses_window() {
        let channel = TestChannel::new();
        channel.push_entry(
            BundleId::parse("com.apple.Safari").unwrap(),
            AppDisplayName::parse("Safari").unwrap(),
        );
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_safari(&mut service);
        assert_eq!(channel.capture_starts().len(), 1);
        let closed = service
            .window_command(key, AppsWindowCommand::Close)
            .unwrap();
        assert_eq!(closed.windows.len(), 1);
        assert_eq!(closed.windows[0].phase, StreamPhase::ProxyClosed);
        assert_eq!(channel.capture_stops().len(), 1);

        let reopened = service
            .window_command(key, AppsWindowCommand::Reopen)
            .unwrap();
        assert_eq!(reopened.windows[0].phase, StreamPhase::AwaitingFirstFrame);
        assert_eq!(channel.capture_starts().len(), 2);
    }

    /// 受控关闭必须用原引擎代次、会话代次与完整窗口实例复验：旧窗口的迟到
    /// Close 在重启/重连或同键重开后到达时不得关闭新代理，也不能重复停止采集。
    #[test]
    fn guarded_close_rejects_stale_generation_and_same_key_new_instance() {
        let channel = TestChannel::new();
        channel.with_report(ready_report_with_input());
        channel.push_entry(
            BundleId::parse("com.apple.Safari").unwrap(),
            AppDisplayName::parse("Safari").unwrap(),
        );
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_safari(&mut service);
        let generation = service.session_generation();
        assert!(
            service
                .accept_frame(&frame_header(&safari, generation, 1, 0, 32, 16), 0)
                .is_accepted()
        );
        service
            .window_command(key, AppsWindowCommand::Focus)
            .unwrap();
        service
            .send_input(
                key,
                AppsInputEvent::Key {
                    key: "shift".to_owned(),
                    modifiers: AppsKeyModifiers {
                        shift: true,
                        ..AppsKeyModifiers::none()
                    },
                    pressed: true,
                },
            )
            .unwrap();
        let snapshot = service.snapshot();
        let original = AppsWindowInstance::from_window_info(snapshot.window(key).unwrap());
        let live_phase = snapshot.window(key).unwrap().phase;
        let machine_generation = service.machine_generation();
        let session_generation = service.session_generation();
        let wrong_stream = AppsWindowInstance {
            stream_id: StreamId::new(999).unwrap(),
            ..original.clone()
        };
        let wrong_owner = AppsWindowInstance {
            owner_pid: 9999,
            ..original.clone()
        };

        for (machine, session, instance) in [
            (Some(6), session_generation, &original),
            (machine_generation, session_generation + 1, &original),
            (machine_generation, session_generation, &wrong_stream),
            (machine_generation, session_generation, &wrong_owner),
        ] {
            let unchanged = service
                .close_window_if_current(machine, session, instance)
                .unwrap();
            assert_eq!(
                unchanged.windows[0].phase, live_phase,
                "过期关闭不得改动当前代理"
            );
            assert!(
                channel.capture_stops().is_empty(),
                "身份不匹配时不得停止当前 stream"
            );
            assert!(
                channel.release_calls().is_empty(),
                "身份不匹配时不得释放当前窗口按住的输入"
            );
        }

        let closed = service
            .close_window_if_current(machine_generation, session_generation, &original)
            .unwrap();
        assert_eq!(closed.windows[0].phase, StreamPhase::ProxyClosed);
        assert_eq!(channel.capture_stops().len(), 1);
        assert_eq!(channel.release_calls().len(), 1);
        // 同一实例的重复关闭是幂等的，不再向助手发送第二次 stop_capture。
        service
            .close_window_if_current(machine_generation, session_generation, &original)
            .unwrap();
        assert_eq!(channel.capture_stops().len(), 1);
        assert_eq!(channel.release_calls().len(), 1);

        // 同为机器代次/会话代次/窗口键，但重开得到新 stream：旧 Close 必须失效。
        let reopened = service
            .window_command(key, AppsWindowCommand::Reopen)
            .unwrap();
        let new_instance = AppsWindowInstance::from_window_info(reopened.window(key).unwrap());
        assert_ne!(new_instance.stream_id, original.stream_id);
        let stops_after_reopen = channel.capture_stops().len();
        let unchanged = service
            .close_window_if_current(machine_generation, session_generation, &original)
            .unwrap();
        assert_eq!(unchanged.windows[0].phase, StreamPhase::AwaitingFirstFrame);
        assert_eq!(channel.capture_stops().len(), stops_after_reopen);
        let closed = service
            .close_window_if_current(machine_generation, session_generation, &new_instance)
            .unwrap();
        assert_eq!(closed.windows[0].phase, StreamPhase::ProxyClosed);
        assert_eq!(channel.capture_stops().len(), stops_after_reopen + 1);
    }

    /// 同一窗口所有权在 Reopen 换新 stream 后仍由它关闭当前流；新开的同键
    /// 宿主窗口取得更新所有权后，旧窗口的迟到 Close/恢复命令既不关闭也不
    /// 重开或改写新实例。
    #[test]
    fn owned_close_converges_recovery_and_new_owner_rejects_stale_commands() {
        let channel = TestChannel::new();
        channel.push_entry(
            BundleId::parse("com.apple.Safari").unwrap(),
            AppDisplayName::parse("Safari").unwrap(),
        );
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_safari(&mut service);
        let machine_generation = service.machine_generation();
        let session_generation = service.session_generation();
        let snapshot = service.snapshot();
        let first = AppsWindowInstance::from_window_info(snapshot.window(key).unwrap());
        let owner = AppsWindowOwnerId::generate();
        assert!(service.claim_window_owner(key, owner));

        let closed = service
            .close_window_owned(machine_generation, session_generation, owner, &first)
            .unwrap();
        assert_eq!(closed.windows[0].phase, StreamPhase::ProxyClosed);
        let reopened = service
            .window_command_owned(
                machine_generation,
                session_generation,
                owner,
                &first,
                AppsWindowCommand::Reopen,
            )
            .unwrap();
        let reopened_instance = AppsWindowInstance::from_window_info(reopened.window(key).unwrap());
        assert_ne!(reopened_instance.stream_id, first.stream_id);
        let stops_before_close = channel.capture_stops().len();
        let closed = service
            .close_window_owned(machine_generation, session_generation, owner, &first)
            .unwrap();
        assert_eq!(
            closed.windows[0].phase,
            StreamPhase::ProxyClosed,
            "同一所有权应关闭 Reopen 后的当前流，而不是被旧 stream 拒绝"
        );
        assert_eq!(channel.capture_stops().len(), stops_before_close + 1);

        // 新建同键宿主窗口：更新的所有权栅栏拒绝旧窗口的一切恢复与关闭。
        let new_owner = AppsWindowOwnerId::generate();
        assert!(service.claim_window_owner(key, new_owner));
        assert!(!service.claim_window_owner(key, owner));
        let reopened_again = service
            .window_command_owned(
                machine_generation,
                session_generation,
                new_owner,
                &reopened_instance,
                AppsWindowCommand::Reopen,
            )
            .unwrap();
        let new_instance =
            AppsWindowInstance::from_window_info(reopened_again.window(key).unwrap());
        let live_phase = reopened_again.window(key).unwrap().phase;
        let stops_after_reopen = channel.capture_stops().len();
        let unchanged = service
            .close_window_owned(machine_generation, session_generation, owner, &first)
            .unwrap();
        assert_eq!(unchanged.window(key).unwrap().phase, live_phase);
        assert_eq!(channel.capture_stops().len(), stops_after_reopen);
        let stale = service
            .window_command_owned(
                machine_generation,
                session_generation,
                owner,
                &new_instance,
                AppsWindowCommand::Retry,
            )
            .unwrap_err();
        assert_eq!(stale.code(), ServiceErrorCode::StaleGeneration);
        let closed_new = service
            .close_window_owned(
                machine_generation,
                session_generation,
                new_owner,
                &new_instance,
            )
            .unwrap();
        assert_eq!(closed_new.windows[0].phase, StreamPhase::ProxyClosed);
    }

    /// 显式重连也必须绑定原窗口所有权：成功推进会话代次后同所有权仍能关闭
    /// 当前流，而新同键窗口登记所有权后旧重连被拒绝、不影响新实例。
    #[test]
    fn owned_reconnect_tracks_session_generation_and_rejects_stale_owner() {
        let channel = TestChannel::new();
        channel.push_entry(
            BundleId::parse("com.apple.Safari").unwrap(),
            AppDisplayName::parse("Safari").unwrap(),
        );
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        let mut service = service(channel);
        service.refresh().unwrap();
        let key = open_safari(&mut service);
        let machine_generation = service.machine_generation();
        let before = service.session_generation();
        let snapshot = service.snapshot();
        let instance = AppsWindowInstance::from_window_info(snapshot.window(key).unwrap());
        let owner = AppsWindowOwnerId::generate();
        assert!(service.claim_window_owner(key, owner));
        let reconnected = service
            .reconnect_owned(machine_generation, before, owner, &instance)
            .unwrap();
        assert!(reconnected.session_generation > before);

        let new_owner = AppsWindowOwnerId::generate();
        assert!(service.claim_window_owner(key, new_owner));
        let stale = service
            .reconnect_owned(
                machine_generation,
                reconnected.session_generation,
                owner,
                &instance,
            )
            .unwrap_err();
        assert_eq!(stale.code(), ServiceErrorCode::StaleGeneration);
        let closed = service
            .close_window_owned(
                machine_generation,
                reconnected.session_generation,
                owner,
                &instance,
            )
            .unwrap();
        assert_eq!(
            closed.window(key).unwrap().phase,
            StreamPhase::AwaitingFirstFrame,
            "旧所有权关闭不得影响新实例"
        );
        let closed = service
            .close_window_owned(
                machine_generation,
                reconnected.session_generation,
                new_owner,
                &instance,
            )
            .unwrap();
        assert_eq!(closed.windows[0].phase, StreamPhase::ProxyClosed);
    }

    /// 旧窗口的迟到 FocusLost、输入、尺寸与重连写回都被服务锁内的唯一所有权
    /// 守护拒绝：既不清掉同键新窗口的焦点/按住状态，也不改写其尺寸或会话代次。
    #[test]
    fn stale_window_callbacks_cannot_touch_same_key_new_window() {
        let channel = TestChannel::new();
        channel.with_report(ready_report_with_input());
        channel.push_entry(
            BundleId::parse("com.apple.Safari").unwrap(),
            AppDisplayName::parse("Safari").unwrap(),
        );
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_safari(&mut service);
        let machine_generation = service.machine_generation();
        let session_generation = service.session_generation();
        let snapshot = service.snapshot();
        let instance = AppsWindowInstance::from_window_info(snapshot.window(key).unwrap());
        let old_owner = AppsWindowOwnerId::generate();
        assert!(service.claim_window_owner(key, old_owner));

        assert!(
            service
                .accept_frame(&frame_header(&safari, session_generation, 1, 0, 32, 16), 0)
                .is_accepted()
        );
        service
            .window_command_owned(
                machine_generation,
                session_generation,
                old_owner,
                &instance,
                AppsWindowCommand::Focus,
            )
            .unwrap();
        service
            .send_input_owned(
                machine_generation,
                session_generation,
                old_owner,
                &instance,
                AppsInputEvent::Key {
                    key: "shift".to_owned(),
                    modifiers: AppsKeyModifiers {
                        shift: true,
                        ..AppsKeyModifiers::none()
                    },
                    pressed: true,
                },
            )
            .unwrap();
        service
            .request_size_owned(
                machine_generation,
                session_generation,
                old_owner,
                &instance,
                800,
                600,
            )
            .unwrap();
        let input_calls = channel.input_calls().len();
        let snapshot = service.snapshot();
        assert!(snapshot.window(key).unwrap().focused);
        assert_eq!(
            snapshot.window(key).unwrap().size,
            Some(Size::new(800, 600).unwrap())
        );

        // 新窗口复用同一个活动 stream：唯一所有权表切到新窗口。
        let new_owner = AppsWindowOwnerId::generate();
        assert!(service.claim_window_owner(key, new_owner));
        let stale_focus = service
            .window_command_owned(
                machine_generation,
                session_generation,
                old_owner,
                &instance,
                AppsWindowCommand::FocusLost,
            )
            .unwrap_err();
        assert_eq!(stale_focus.code(), ServiceErrorCode::StaleGeneration);
        let stale_input = service
            .send_input_owned(
                machine_generation,
                session_generation,
                old_owner,
                &instance,
                AppsInputEvent::Key {
                    key: "a".to_owned(),
                    modifiers: AppsKeyModifiers::none(),
                    pressed: true,
                },
            )
            .unwrap_err();
        assert_eq!(stale_input.code(), ServiceErrorCode::StaleGeneration);
        let stale_size = service
            .request_size_owned(
                machine_generation,
                session_generation,
                old_owner,
                &instance,
                1024,
                768,
            )
            .unwrap_err();
        assert_eq!(stale_size.code(), ServiceErrorCode::StaleGeneration);
        let stale_reconnect = service
            .reconnect_owned(machine_generation, session_generation, old_owner, &instance)
            .unwrap_err();
        assert_eq!(stale_reconnect.code(), ServiceErrorCode::StaleGeneration);
        let unchanged = service.snapshot();
        assert!(unchanged.window(key).unwrap().focused);
        assert_eq!(
            unchanged.window(key).unwrap().size,
            Some(Size::new(800, 600).unwrap())
        );
        assert_eq!(channel.input_calls().len(), input_calls);
        assert!(channel.release_calls().is_empty());
        assert_eq!(unchanged.session_generation, session_generation);

        // 新所有权保有同一活动流上的正常焦点/尺寸写回。
        service
            .request_size_owned(
                machine_generation,
                session_generation,
                new_owner,
                &instance,
                900,
                600,
            )
            .unwrap();
        service
            .window_command_owned(
                machine_generation,
                session_generation,
                new_owner,
                &instance,
                AppsWindowCommand::FocusLost,
            )
            .unwrap();
        let updated = service.snapshot();
        assert!(!updated.window(key).unwrap().focused);
        assert_eq!(
            updated.window(key).unwrap().size,
            Some(Size::new(900, 600).unwrap())
        );
        assert_eq!(channel.release_calls().len(), 1);
    }

    /// 两窗口同一会话：A 重连推进代次后，B 的迟到帧失败/陈旧帧不得污染 B 的
    /// 新代次 stream，也不释放 B 的按住输入；B 用旧会话代次的 Close 仍应关闭
    /// 自己当前拥有的代理，新窗口重开后的流不受旧所有权/旧请求影响。
    #[test]
    fn two_windows_reconnect_close_and_stale_frame_failure_converge() {
        let channel = TestChannel::new();
        channel.with_report(ready_report_with_input());
        for (bundle, name) in [
            ("com.apple.Safari", "Safari"),
            ("com.apple.TextEdit", "文本编辑"),
        ] {
            channel.push_entry(
                BundleId::parse(bundle).unwrap(),
                AppDisplayName::parse(name).unwrap(),
            );
        }
        let safari = window(21, 4242, "com.apple.Safari");
        let editor = window(22, 4242, "com.apple.TextEdit");
        channel.set_windows(vec![safari, editor.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key_a = open_safari(&mut service);
        let key_b = open_detached(&mut service, "com.apple.TextEdit");
        let machine_generation = service.machine_generation();
        let session1 = service.session_generation();
        let snapshot = service.snapshot();
        let instance_a = AppsWindowInstance::from_window_info(snapshot.window(key_a).unwrap());
        let instance_b = AppsWindowInstance::from_window_info(snapshot.window(key_b).unwrap());
        let owner_a = AppsWindowOwnerId::generate();
        let owner_b = AppsWindowOwnerId::generate();
        assert!(service.claim_window_owner(key_a, owner_a));
        assert!(service.claim_window_owner(key_b, owner_b));

        // B 在重连前发出的帧轮询票据绑定旧会话代次与旧 stream。
        let guard_b_old = AppsWindowGuard {
            machine_generation,
            session_generation: session1,
            owner: owner_b,
            instance: instance_b.clone(),
        };
        let stale_poll = service
            .frame_poll_request_owned(&guard_b_old, 0, 100)
            .unwrap()
            .expect("B 应能发出受控帧轮询");

        let reconnected = service
            .reconnect_owned(machine_generation, session1, owner_a, &instance_a)
            .unwrap();
        let session2 = reconnected.session_generation;
        assert!(session2 > session1);
        assert_eq!(
            reconnected.window(key_b).unwrap().phase,
            StreamPhase::AwaitingFirstFrame,
            "A 重连重启整机存活窗口的采集流"
        );
        assert!(
            service
                .accept_frame(
                    &frame_header(&editor, session2, instance_b.stream_id.get(), 0, 32, 16),
                    0,
                )
                .is_accepted()
        );
        service
            .window_command_owned(
                machine_generation,
                session2,
                owner_b,
                &instance_b,
                AppsWindowCommand::Focus,
            )
            .unwrap();
        service
            .send_input_owned(
                machine_generation,
                session2,
                owner_b,
                &instance_b,
                AppsInputEvent::Key {
                    key: "shift".to_owned(),
                    modifiers: AppsKeyModifiers {
                        shift: true,
                        ..AppsKeyModifiers::none()
                    },
                    pressed: true,
                },
            )
            .unwrap();
        let input_calls = channel.input_calls().len();
        let release_calls = channel.release_calls().len();
        let late_failure = AppsChannelError::new(AppsChannelErrorCode::Failed, "迟到帧失败");
        assert_eq!(
            service
                .frame_poll_failed(&stale_poll, &late_failure)
                .unwrap(),
            AppsFramePoll::NotStreaming
        );
        let unchanged = service.snapshot();
        let b = unchanged.window(key_b).unwrap();
        assert_eq!(b.phase, StreamPhase::Streaming);
        assert!(b.focused);
        assert_eq!(channel.input_calls().len(), input_calls);
        assert_eq!(channel.release_calls().len(), release_calls);
        let stale_frame = AppsRawFrame {
            header: frame_header(&editor, session1, instance_b.stream_id.get(), 1, 32, 16),
            pixels: vec![0u8; 32 * 16 * 4],
        };
        assert_eq!(
            service
                .frame_poll_result(&stale_poll, Some(stale_frame))
                .unwrap(),
            AppsFramePoll::Idle
        );

        // 新窗口尚未刷新 B 快照时（仍携带旧会话代次），关闭仍必须命中
        // B 当前拥有的代理，而不是被会话代次静默拒绝而遗留采集流。
        let closed = service
            .close_window_owned(machine_generation, session1, owner_b, &instance_b)
            .unwrap();
        assert_eq!(
            closed.window(key_b).unwrap().phase,
            StreamPhase::ProxyClosed
        );

        // 同键新窗口重开：新所有权/新 stream 不受旧 Close、旧请求失败影响。
        let new_owner = AppsWindowOwnerId::generate();
        assert!(service.claim_window_owner(key_b, new_owner));
        let reopened = service
            .window_command_owned(
                machine_generation,
                session2,
                new_owner,
                &instance_b,
                AppsWindowCommand::Reopen,
            )
            .unwrap();
        let new_info = reopened.window(key_b).unwrap();
        assert_eq!(new_info.phase, StreamPhase::AwaitingFirstFrame);
        let new_instance = AppsWindowInstance::from_window_info(new_info);
        assert_ne!(new_instance.stream_id, instance_b.stream_id);
        let unchanged = service
            .close_window_owned(machine_generation, session2, owner_b, &instance_b)
            .unwrap();
        assert_eq!(
            unchanged.window(key_b).unwrap().phase,
            StreamPhase::AwaitingFirstFrame
        );
        assert_eq!(
            service
                .frame_poll_failed(&stale_poll, &late_failure)
                .unwrap(),
            AppsFramePoll::NotStreaming
        );
        let unchanged = service.snapshot();
        assert_eq!(
            unchanged.window(key_b).unwrap().phase,
            StreamPhase::AwaitingFirstFrame
        );
        let closed = service
            .close_window_owned(machine_generation, session2, new_owner, &new_instance)
            .unwrap();
        assert_eq!(
            closed.window(key_b).unwrap().phase,
            StreamPhase::ProxyClosed
        );
    }

    /// A permission refusal from the capture start is a visible window failure,
    /// not a proxy that silently waits for a frame that will never arrive.
    #[test]
    fn capture_start_failure_is_recorded_as_permission_denied() {
        let channel = TestChannel::new();
        channel.push_entry(
            BundleId::parse("com.apple.Safari").unwrap(),
            AppDisplayName::parse("Safari").unwrap(),
        );
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        channel.fail_start_capture(true);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let snapshot = service.snapshot();
        let window = snapshot.window(key).expect("proxy window remains visible");
        assert_eq!(window.failure, Some(CaptureFailure::PermissionDenied));
        assert!(
            snapshot
                .notice
                .as_deref()
                .is_some_and(|notice| notice.contains("采集未启动")),
            "notice must explain the blocked capture: {:?}",
            snapshot.notice
        );
        assert_eq!(channel.capture_starts().len(), 1);
    }

    /// A timed-out/failed start must still send stop_capture for the same stream
    /// so a late ScreenCaptureKit success cannot leave an orphan stream sending
    /// frames after the host dropped the stream expectation.
    #[test]
    fn failed_capture_start_sends_stop_for_the_same_stream() {
        let channel = TestChannel::new();
        channel.push_entry(
            BundleId::parse("com.apple.Safari").unwrap(),
            AppDisplayName::parse("Safari").unwrap(),
        );
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        channel.fail_start_capture_transport(true);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let starts = channel.capture_starts();
        assert_eq!(starts.len(), 1);
        assert_eq!(
            channel.capture_stops(),
            vec![(starts[0].0, starts[0].1)],
            "failed/timed-out start must clean up the stream it staged"
        );
        let snapshot = service.snapshot();
        let window = snapshot.window(key).expect("proxy window remains visible");
        assert_eq!(window.failure, Some(CaptureFailure::TransportLost));
    }

    /// Reconnect restarts capture for live proxies but never relaunches an app.
    #[test]
    fn reconnect_restarts_capture_without_relaunching() {
        let channel = TestChannel::new();
        channel.push_entry(
            BundleId::parse("com.apple.Safari").unwrap(),
            AppDisplayName::parse("Safari").unwrap(),
        );
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let _ = open_detached(&mut service, "com.apple.Safari");
        assert_eq!(channel.open_calls(), 1);
        assert_eq!(channel.capture_starts().len(), 1);

        service.reconnect().unwrap();
        assert_eq!(
            channel.open_calls(),
            1,
            "reconnect must not open the app again"
        );
        assert_eq!(channel.capture_starts().len(), 2);
    }

    /// A generation change drops proxy records with a notice and keeps pins.
    #[test]
    fn machine_generation_change_resets_windows_not_layout() {
        let channel = TestChannel::new();
        channel.push_entry(
            BundleId::parse("com.apple.Safari").unwrap(),
            AppDisplayName::parse("Safari").unwrap(),
        );
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        let mut service = service(channel);
        service.refresh().unwrap();
        service
            .add(GroupKind::QuickLaunch, &["com.apple.Safari".to_owned()])
            .unwrap();
        open_safari(&mut service);
        assert_eq!(service.snapshot().windows.len(), 1);

        service.bind(Some(8)).unwrap();
        let snapshot = service.snapshot();
        assert!(snapshot.windows.is_empty());
        assert_eq!(snapshot.machine_generation, Some(8));
        assert_eq!(snapshot.groups[0].slots.len(), 1);
        assert!(
            snapshot
                .notice
                .as_deref()
                .is_some_and(|notice| notice.contains("代次"))
        );
    }

    /// Reconnect keeps window identity, releases focus and refuses frames from
    /// the previous generation. A refused handshake must not report success: the
    /// session stays `Reconnecting` until the adapter answers.
    #[test]
    fn reconnect_keeps_windows_and_rejects_old_frames() {
        let channel = TestChannel::new();
        channel.push_entry(
            BundleId::parse("com.apple.Safari").unwrap(),
            AppDisplayName::parse("Safari").unwrap(),
        );
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let _key = open_safari(&mut service);
        let first_generation = service.session_generation();
        let frame = header(first_generation, 1);
        assert!(service.accept_frame(&frame, 0).is_accepted());

        // The adapter cannot complete the handshake: the request fails, the
        // session stays in `Reconnecting`, and frames from either generation are
        // refused until a real handshake succeeds.
        channel.fail_reconnect(true);
        let error = service.reconnect().unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::CapabilityUnverified);
        assert_eq!(channel.reconnect_calls(), 1);
        let pending = service.snapshot();
        assert_eq!(pending.session_state, SessionState::Reconnecting);
        assert_eq!(pending.windows.len(), 1);
        assert!(
            pending
                .notice
                .as_deref()
                .is_some_and(|notice| notice.contains("没有完成重连")),
            "the notice must name the failure: {:?}",
            pending.notice
        );
        assert!(!service.accept_frame(&frame, 1_000).is_accepted());

        // The adapter answers: only now is the session active and the generation
        // advanced, so the pre-reconnect frame stays invalid.
        channel.fail_reconnect(false);
        let done = service.reconnect().unwrap();
        assert_eq!(done.session_state, SessionState::Active);
        assert!(done.session_generation > first_generation);
        assert_eq!(channel.reconnect_calls(), 2);
        assert!(!service.accept_frame(&frame, 2_000).is_accepted());
    }

    /// The isolated fixture serves a stopped machine offline; the same
    /// "重新连接" button must complete through the adapter instead of failing on a
    /// missing machine generation (offline uses the sentinel generation other
    /// fixture control requests already use).
    #[test]
    fn offline_fixture_reconnect_completes_through_the_adapter() {
        let channel = TestChannel::new();
        channel.set_offline(true);
        let mut service =
            AppsService::new(machine(), Arc::new(channel.clone()), AppsLayout::default());
        service.bind(None).unwrap();
        service.refresh().unwrap();
        let before = service.session_generation();

        let done = service.reconnect().unwrap();
        assert_eq!(done.session_state, SessionState::Active);
        assert_eq!(done.machine_generation, None);
        assert!(done.session_generation > before);
        assert_eq!(channel.reconnect_calls(), 1);

        // The refusal path still leaves the session in `Reconnecting`.
        channel.fail_reconnect(true);
        assert!(service.reconnect().is_err());
        assert_eq!(service.snapshot().session_state, SessionState::Reconnecting);
    }

    /// Input routing is generation-bound and never accepted before a first frame.
    #[test]
    fn input_gate_requires_current_generation_and_first_frame() {
        let channel = TestChannel::new();
        channel.push_entry(
            BundleId::parse("com.apple.Safari").unwrap(),
            AppDisplayName::parse("Safari").unwrap(),
        );
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        let mut service = service(channel);
        service.refresh().unwrap();
        let key = open_safari(&mut service);
        let generation = service.session_generation();
        assert!(matches!(
            service.route_input(key, generation),
            InputDecision::Rejected(_)
        ));
        let frame = header(generation, 1);
        assert!(service.accept_frame(&frame, 0).is_accepted());
        service.session.focus(key).unwrap();
        assert_eq!(
            service.route_input(key, generation),
            InputDecision::Accepted
        );
        assert!(matches!(
            service.route_input(key, generation + 1),
            InputDecision::Rejected(taovm_apps::InputRejection::StaleGeneration)
        ));
    }

    /// A dialog must belong to a main proxy of the same app; a wrong parent is a
    /// stable error and does not create a window record.
    #[test]
    fn dialog_requires_a_main_parent() {
        let channel = TestChannel::new();
        channel.push_entry(
            BundleId::parse("com.apple.TextEdit").unwrap(),
            AppDisplayName::parse("文本编辑").unwrap(),
        );
        channel.set_windows(vec![window(31, 5000, "com.apple.TextEdit")]);
        let mut service = service(channel);
        service.refresh().unwrap();
        let key = match service
            .open("com.apple.TextEdit", OpenMode::DetachedWindow)
            .unwrap()
            .step
        {
            AppsOpenStep::Attach { key, .. } => key,
            other => panic!("期望附着窗口，实际 {other:?}"),
        };
        let error = service
            .attach_dialog(999, window(32, 5000, "com.apple.TextEdit"))
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::NotFound);
        let dialog = service
            .attach_dialog(key, window(32, 5000, "com.apple.TextEdit"))
            .unwrap();
        assert_ne!(dialog, key);
        assert_eq!(service.snapshot().windows.len(), 2);
        assert_eq!(service.snapshot().windows[1].role, WindowRole::Dialog);
    }

    /// Host and guest size reports keep the monotonic ledger; a late guest report
    /// cannot overwrite a newer host resize.
    #[test]
    fn size_ledger_prefers_the_newest_report() {
        let channel = TestChannel::new();
        channel.push_entry(
            BundleId::parse("com.apple.Safari").unwrap(),
            AppDisplayName::parse("Safari").unwrap(),
        );
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        let mut service = service(channel);
        service.refresh().unwrap();
        let key = open_safari(&mut service);
        service.request_size(key, 900, 600).unwrap();
        service.observe_guest_size(key, 640, 480).unwrap();
        assert_eq!(
            service.snapshot().windows[0].size,
            Some(Size::new(640, 480).unwrap())
        );
        service.request_size(key, 1000, 700).unwrap();
        assert_eq!(
            service.snapshot().windows[0].size,
            Some(Size::new(1000, 700).unwrap())
        );
        assert_eq!(
            service.request_size(key, 0, 700).unwrap_err().code(),
            ServiceErrorCode::InvalidRequest
        );
    }

    /// A failed window list must abort the gesture instead of launching again.
    #[test]
    fn open_aborts_when_window_list_fails() {
        let channel = TestChannel::new();
        channel.push_entry(
            BundleId::parse("com.apple.Safari").unwrap(),
            AppDisplayName::parse("Safari").unwrap(),
        );
        channel.fail_windows(true);
        let mut service = service(channel);
        service.refresh().unwrap();
        let error = service
            .open("com.apple.Safari", OpenMode::QuickLaunch)
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::EngineFailed);
        assert!(service.snapshot().windows.is_empty());
    }

    /// Icon failures must not fail the whole refresh; the tile keeps no icon.
    #[test]
    fn icon_failure_degrades_per_tile() {
        let channel = TestChannel::with_catalog(&[("com.apple.Safari", "Safari")]);
        let mut service = service(channel);
        let snapshot = service.refresh().unwrap();
        assert_eq!(snapshot.entries.len(), 1);
        assert!(snapshot.entries[0].icon().is_none());
    }

    /// A bundle that is not in the catalog is refused before any adapter call.
    #[test]
    fn unknown_app_is_refused_before_launch() {
        let channel = Arc::new(TestChannel::with_catalog(&[("com.apple.Safari", "Safari")]));
        let mut service = AppsService::new(machine(), channel.clone(), AppsLayout::default());
        service.bind(Some(7)).unwrap();
        service.refresh().unwrap();
        let error = service
            .open("com.apple.Terminal", OpenMode::QuickLaunch)
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::NotFound);
        assert_eq!(channel.open_calls(), 0);
    }

    // ---------------------------------------------------------------------
    // P18: frames, input, dialogs, rebind, reattach and late events.
    // ---------------------------------------------------------------------

    /// Build a frame header for one bound window and stream.
    fn frame_header(
        window: &WindowRef,
        generation: u64,
        stream: u64,
        sequence: u64,
        width: u32,
        height: u32,
    ) -> FrameHeader {
        FrameHeader {
            generation: Generation::new(generation).unwrap(),
            stream_id: StreamId::new(stream).unwrap(),
            sequence,
            window_id: window.window_id,
            owner_pid: window.owner_pid,
            width,
            height,
            stride: width * 4,
            timestamp_micros: 0,
        }
    }

    /// Deterministic BGRA bytes; the value does not matter, the length does.
    fn bgra(width: u32, height: u32) -> Vec<u8> {
        vec![7u8; (width * height * 4) as usize]
    }

    /// Open one app in detached mode and return the main proxy key.
    fn open_detached(service: &mut AppsService, bundle: &str) -> WindowKey {
        match service.open(bundle, OpenMode::DetachedWindow).unwrap().step {
            AppsOpenStep::Attach { key, .. } => key,
            other => panic!("期望附着窗口，实际 {other:?}"),
        }
    }

    /// Two main windows plus one adopted dialog share one session, and the
    /// dialog is bound to the main window of the same app only.
    #[test]
    fn two_windows_and_one_dialog_share_one_session() {
        let channel = TestChannel::new();
        for (bundle, name) in [
            ("com.apple.Safari", "Safari"),
            ("com.apple.TextEdit", "文本编辑"),
        ] {
            let entry = named_entry(bundle, name).unwrap();
            channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        }
        channel.set_windows(vec![
            window(21, 4242, "com.apple.Safari"),
            window(31, 5000, "com.apple.TextEdit"),
            window(32, 5000, "com.apple.TextEdit"),
        ]);
        let mut service = service(channel);
        service.refresh().unwrap();

        let safari = open_detached(&mut service, "com.apple.Safari");
        let textedit = open_detached(&mut service, "com.apple.TextEdit");
        let snapshot = service.snapshot();
        assert_eq!(snapshot.windows.len(), 3);
        assert_eq!(
            snapshot
                .windows
                .iter()
                .filter(|window| window.role == WindowRole::Main)
                .count(),
            2
        );
        let dialog = snapshot
            .windows
            .iter()
            .find(|window| window.role == WindowRole::Dialog)
            .expect("文本编辑应有对话框代理");
        assert_eq!(dialog.bundle_id.as_str(), "com.apple.TextEdit");
        assert_ne!(dialog.key, safari);
        assert_ne!(dialog.key, textedit);
        // A dialog is never a separate launch; the adapter saw two opens only.
        assert_eq!(service.snapshot().windows.len(), 3);
    }

    /// A late deactivation from window A must not clear the focus window B just
    /// acquired. This is the async two-window switching race.
    #[test]
    fn late_focus_lost_does_not_release_newer_focus() {
        let channel = TestChannel::new();
        for (bundle, name) in [
            ("com.apple.Safari", "Safari"),
            ("com.apple.Terminal", "终端"),
        ] {
            let entry = named_entry(bundle, name).unwrap();
            channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        }
        let safari = window(21, 4242, "com.apple.Safari");
        let terminal = window(22, 4243, "com.apple.Terminal");
        channel.set_windows(vec![safari.clone(), terminal.clone()]);
        let mut service = service(channel);
        service.refresh().unwrap();
        let first = open_detached(&mut service, "com.apple.Safari");
        let second = open_detached(&mut service, "com.apple.Terminal");
        let generation = service.session_generation();
        assert!(
            service
                .accept_frame(&frame_header(&safari, generation, 1, 0, 32, 16), 0)
                .is_accepted()
        );
        assert!(
            service
                .accept_frame(&frame_header(&terminal, generation, 2, 0, 32, 16), 10)
                .is_accepted()
        );
        service
            .window_command(first, AppsWindowCommand::Focus)
            .unwrap();
        service
            .window_command(second, AppsWindowCommand::Focus)
            .unwrap();
        // A's deactivation arrives after B is focused.
        let snapshot = service
            .window_command(first, AppsWindowCommand::FocusLost)
            .unwrap();
        assert_eq!(snapshot.focused, Some(second));
        assert_eq!(
            service.route_input(second, generation),
            InputDecision::Accepted
        );
    }

    /// Closing a proxy and immediately opening the same app must reopen the
    /// retained window, not claim to focus a window that no longer exists.
    #[test]
    fn async_close_then_open_reopens_without_relaunch() {
        let channel = Arc::new(TestChannel::new());
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        let mut service = AppsService::new(machine(), channel.clone(), AppsLayout::default());
        service.bind(Some(7)).unwrap();
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        assert_eq!(channel.open_calls(), 1);
        service
            .window_command(key, AppsWindowCommand::Close)
            .unwrap();

        let reopened = service
            .open("com.apple.Safari", OpenMode::DetachedWindow)
            .unwrap();
        match reopened.step {
            AppsOpenStep::Attach {
                key: reopened_key,
                window,
                launched,
            } => {
                assert_eq!(reopened_key, key);
                assert!(!launched);
                assert_eq!(window.window_id, 21);
            }
            other => panic!("期望重开同一窗口，实际 {other:?}"),
        }
        assert_eq!(channel.open_calls(), 1, "重新打开不得再次启动应用");
    }

    /// The host window can disappear before the close command lands. Reattach
    /// retires the live stream and reopens the same guest window.
    #[test]
    fn reattach_retires_live_stream_without_relaunch() {
        let channel = Arc::new(TestChannel::new());
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        let mut service = AppsService::new(machine(), channel.clone(), AppsLayout::default());
        service.bind(Some(7)).unwrap();
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let snapshot = service
            .window_command(key, AppsWindowCommand::Reattach)
            .unwrap();
        assert_eq!(snapshot.windows.len(), 1);
        assert_eq!(snapshot.windows[0].phase, StreamPhase::AwaitingFirstFrame);
        assert_eq!(channel.open_calls(), 1);

        // A failed window is not silently reattached.
        service
            .note_capture_failure(key, CaptureFailure::WindowGone)
            .unwrap();
        let error = service
            .window_command(key, AppsWindowCommand::Reattach)
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
    }

    /// A rebind failure adopts the adapter's new window identity and rejects the
    /// old one, closing the recovery loop.
    #[test]
    fn rebind_uses_the_new_window_identity() {
        let channel = Arc::new(TestChannel::new());
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let old = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![old.clone()]);
        let mut service = AppsService::new(machine(), channel.clone(), AppsLayout::default());
        service.bind(Some(7)).unwrap();
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        service
            .note_capture_failure(key, CaptureFailure::CaptureFailed)
            .unwrap();

        // A retryable failure must not be rebound.
        let retryable = service.window_command(key, AppsWindowCommand::Rebind);
        assert_eq!(
            retryable.unwrap_err().code(),
            ServiceErrorCode::InvalidState
        );

        service
            .note_capture_failure(key, CaptureFailure::WindowGone)
            .unwrap();

        let new_window = window(41, 9000, "com.apple.Safari");
        channel.set_windows(vec![new_window.clone()]);
        let snapshot = service
            .window_command(key, AppsWindowCommand::Rebind)
            .unwrap();
        assert_eq!(snapshot.windows[0].phase, StreamPhase::AwaitingFirstFrame);

        let generation = service.session_generation();
        assert!(
            service
                .accept_frame(&frame_header(&new_window, generation, 2, 0, 32, 16), 0)
                .is_accepted(),
            "换绑后的新窗口应接受帧"
        );
        // The old identity is not accepted any more; it fails the stream instead
        // of showing pixels in a proxy that no longer matches the guest window.
        assert!(
            !service
                .accept_frame(&frame_header(&old, generation, 2, 1, 32, 16), 10)
                .is_accepted()
        );
        assert_eq!(
            service.snapshot().windows[0].failure,
            Some(CaptureFailure::IdentityMismatch)
        );
    }

    /// Dialog adoption refuses to invent a dialog when the capability was not
    /// declared; the main window still works.
    #[test]
    fn dialog_adoption_requires_the_declared_capability() {
        let channel = TestChannel::new();
        let entry = named_entry("com.apple.TextEdit", "文本编辑").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        channel.set_windows(vec![
            window(31, 5000, "com.apple.TextEdit"),
            window(32, 5000, "com.apple.TextEdit"),
        ]);
        let mut report = ready_report();
        for entry in &mut report.entries {
            if entry.capability == AppCapability::DialogWindows {
                entry.status = taovm_apps_host::CapabilityStatus::Unavailable(
                    taovm_apps_host::Limitation::CapabilityNotDeclared,
                );
                entry.action = Some(taovm_apps_host::Limitation::CapabilityNotDeclared.action());
            }
        }
        channel.with_report(report);
        let mut service = service(channel);
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.TextEdit");
        assert_eq!(key, 31);
        assert_eq!(service.snapshot().windows.len(), 1);
    }

    /// An accepted frame carries pixels; the next poll is idle.
    #[test]
    fn accepted_frame_returns_bgra_pixels() {
        let channel = TestChannel::new();
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let generation = service.session_generation();
        channel.push_frame(
            frame_header(&safari, generation, 1, 0, 32, 16),
            bgra(32, 16),
        );
        match service.next_frame(key, 0, 100).unwrap() {
            AppsFramePoll::Frame(frame) => {
                assert_eq!(frame.width, 32);
                assert_eq!(frame.height, 16);
                assert_eq!(frame.bgra.len(), 32 * 16 * 4);
                assert_eq!(service.snapshot().windows[0].phase, StreamPhase::Streaming);
            }
            other => panic!("期望有效帧，实际 {other:?}"),
        }
        assert_eq!(
            service.next_frame(key, 0, 100).unwrap(),
            AppsFramePoll::Idle
        );
    }

    /// A payload shorter than the header claims is dropped, not rendered.
    #[test]
    fn malformed_frame_payload_is_dropped() {
        let channel = TestChannel::new();
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let generation = service.session_generation();
        channel.push_frame(frame_header(&safari, generation, 1, 0, 32, 16), vec![0; 8]);
        assert_eq!(
            service.next_frame(key, 0, 100).unwrap(),
            AppsFramePoll::Idle
        );
        assert_eq!(
            service.snapshot().windows[0].phase,
            StreamPhase::AwaitingFirstFrame
        );
    }

    /// A frame from another window identity fails the stream instead of showing
    /// pixels in the wrong proxy.
    #[test]
    fn identity_mismatch_frame_fails_the_stream() {
        let channel = TestChannel::new();
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let generation = service.session_generation();
        let mut header = frame_header(&safari, generation, 1, 0, 32, 16);
        header.window_id = 999;
        channel.push_frame(header, bgra(32, 16));
        assert_eq!(
            service.next_frame(key, 0, 100).unwrap(),
            AppsFramePoll::Idle
        );
        assert_eq!(
            service.snapshot().windows[0].failure,
            Some(CaptureFailure::IdentityMismatch)
        );
    }

    /// Frames from the previous helper generation are dropped after reconnect.
    #[test]
    fn late_frame_from_previous_generation_is_dropped() {
        let channel = TestChannel::new();
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let generation = service.session_generation();
        service.reconnect().unwrap();
        channel.push_frame(
            frame_header(&safari, generation, 1, 0, 32, 16),
            bgra(32, 16),
        );
        assert_eq!(
            service.next_frame(key, 0, 100).unwrap(),
            AppsFramePoll::Idle
        );
        let snapshot = service.snapshot();
        assert_eq!(snapshot.windows[0].phase, StreamPhase::AwaitingFirstFrame);
        assert!(!snapshot.windows[0].first_frame_seen);
    }

    /// Input cannot be sent when the helper did not declare injection.
    #[test]
    fn input_requires_the_declared_capability() {
        let channel = TestChannel::new();
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let generation = service.session_generation();
        service
            .accept_frame(&frame_header(&safari, generation, 1, 0, 32, 16), 0)
            .is_accepted();
        service
            .window_command(key, AppsWindowCommand::Focus)
            .unwrap();
        let error = service
            .send_input(
                key,
                AppsInputEvent::Key {
                    key: "a".to_owned(),
                    modifiers: AppsKeyModifiers::none(),
                    pressed: true,
                },
            )
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::CapabilityUnverified);
        assert!(channel.input_calls().is_empty());
    }

    /// Input is forwarded only when the window has focus and a first frame; a
    /// press is followed by a release when focus is lost.
    #[test]
    fn focus_loss_releases_held_input() {
        let channel = TestChannel::new();
        channel.with_report(ready_report_with_input());
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let generation = service.session_generation();

        // Before the first frame the input gate refuses without sending.
        let error = service
            .send_input(
                key,
                AppsInputEvent::Key {
                    key: "a".to_owned(),
                    modifiers: AppsKeyModifiers::none(),
                    pressed: true,
                },
            )
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
        assert!(channel.input_calls().is_empty());

        service
            .accept_frame(&frame_header(&safari, generation, 1, 0, 32, 16), 0)
            .is_accepted();
        service
            .window_command(key, AppsWindowCommand::Focus)
            .unwrap();
        service
            .send_input(
                key,
                AppsInputEvent::Key {
                    key: "a".to_owned(),
                    modifiers: AppsKeyModifiers::none(),
                    pressed: true,
                },
            )
            .unwrap();
        assert_eq!(channel.input_calls().len(), 1);
        assert!(service.snapshot().windows[0].input_ready);

        service
            .window_command(key, AppsWindowCommand::FocusLost)
            .unwrap();
        assert_eq!(channel.input_calls().len(), 1, "no synthetic key event");
        assert_eq!(
            channel.release_calls().len(),
            1,
            "explicit release must be sent after focus loss"
        );
        assert!(!service.snapshot().windows[0].input_ready);
    }

    /// A chord keeps its modifiers end to end, and a composed text commit is a
    /// single `Text` event — never a burst of key events plus the text.
    #[test]
    fn modifier_chords_and_text_commits_reach_the_adapter() {
        let channel = TestChannel::new();
        channel.with_report(ready_report_with_input());
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let generation = service.session_generation();
        assert!(
            service
                .accept_frame(&frame_header(&safari, generation, 1, 0, 32, 16), 0)
                .is_accepted()
        );
        service
            .window_command(key, AppsWindowCommand::Focus)
            .unwrap();

        let chord = AppsKeyModifiers {
            shift: true,
            platform: true,
            ..AppsKeyModifiers::none()
        };
        service
            .send_input(
                key,
                AppsInputEvent::Key {
                    key: "s".to_owned(),
                    modifiers: chord,
                    pressed: true,
                },
            )
            .unwrap();
        service
            .send_input(
                key,
                AppsInputEvent::Text {
                    text: "中文".to_owned(),
                },
            )
            .unwrap();
        let calls = channel.input_calls();
        assert_eq!(calls.len(), 2, "one chord and one commit: {calls:?}");
        assert_eq!(
            calls[0],
            AppsInputEvent::Key {
                key: "s".to_owned(),
                modifiers: chord,
                pressed: true,
            }
        );
        assert_eq!(
            calls[1],
            AppsInputEvent::Text {
                text: "中文".to_owned()
            }
        );

        // An empty commit is refused before reaching the adapter; a failed text
        // validation must not release the held chord either.
        let error = service
            .send_input(
                key,
                AppsInputEvent::Text {
                    text: String::new(),
                },
            )
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert_eq!(channel.input_calls().len(), 2);

        // Losing focus releases the chord with the modifiers it was pressed with,
        // so the guest cannot keep a half-pressed `shift+cmd` behind.
        service
            .window_command(key, AppsWindowCommand::FocusLost)
            .unwrap();
        assert_eq!(channel.input_calls().len(), 2);
        assert_eq!(
            channel.release_calls().len(),
            1,
            "a chord release is one explicit recovery request"
        );
    }

    /// A modifier pressed on its own is tracked like any other key, so blur
    /// releases it even when no chord followed.
    #[test]
    fn a_held_modifier_is_released_on_blur() {
        let channel = TestChannel::new();
        channel.with_report(ready_report_with_input());
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let generation = service.session_generation();
        assert!(
            service
                .accept_frame(&frame_header(&safari, generation, 1, 0, 32, 16), 0)
                .is_accepted()
        );
        service
            .window_command(key, AppsWindowCommand::Focus)
            .unwrap();
        let shift = AppsKeyModifiers {
            shift: true,
            ..AppsKeyModifiers::none()
        };
        service
            .send_input(
                key,
                AppsInputEvent::Key {
                    key: "shift".to_owned(),
                    modifiers: shift,
                    pressed: true,
                },
            )
            .unwrap();
        service
            .window_command(key, AppsWindowCommand::FocusLost)
            .unwrap();
        assert_eq!(channel.input_calls().len(), 1);
        assert_eq!(
            channel.release_calls().len(),
            1,
            "a modifier pressed alone must still be released"
        );
    }

    /// A text commit needs the declared+granted input capability as much as a
    /// key does: typing composed characters into an undeclared helper would be a
    /// fabricated capability.
    #[test]
    fn text_commit_requires_the_declared_capability() {
        let channel = TestChannel::new();
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let generation = service.session_generation();
        assert!(
            service
                .accept_frame(&frame_header(&safari, generation, 1, 0, 32, 16), 0)
                .is_accepted()
        );
        service
            .window_command(key, AppsWindowCommand::Focus)
            .unwrap();
        let error = service
            .send_input(
                key,
                AppsInputEvent::Text {
                    text: "终端".to_owned(),
                },
            )
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::CapabilityUnverified);
        assert!(channel.input_calls().is_empty());
    }

    /// Reconnect releases held input and refuses further sends until focus is
    /// handed over again.
    #[test]
    fn reconnect_releases_input_and_refuses_until_refocused() {
        let channel = TestChannel::new();
        channel.with_report(ready_report_with_input());
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let generation = service.session_generation();
        service
            .accept_frame(&frame_header(&safari, generation, 1, 0, 32, 16), 0)
            .is_accepted();
        service
            .window_command(key, AppsWindowCommand::Focus)
            .unwrap();
        service
            .send_input(
                key,
                AppsInputEvent::PointerButton {
                    button: AppsPointerButton::Left,
                    pressed: true,
                },
            )
            .unwrap();
        service.reconnect().unwrap();
        assert_eq!(channel.release_calls().len(), 1);
        // The press itself stays in the input history; no synthesized key-up is
        // expected because release is its own recovery request now.
        assert_eq!(channel.input_calls().len(), 1);
        let error = service
            .send_input(
                key,
                AppsInputEvent::Key {
                    key: "b".to_owned(),
                    modifiers: AppsKeyModifiers::none(),
                    pressed: true,
                },
            )
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
        let presses = channel
            .input_calls()
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    AppsInputEvent::Key { pressed: true, .. }
                        | AppsInputEvent::PointerButton { pressed: true, .. }
                )
            })
            .count();
        assert_eq!(presses, 1, "重连后不得再发送新的按下事件");
    }

    /// Out-of-range input values are refused before the channel sees them.
    #[test]
    fn input_values_are_validated_before_dispatch() {
        let channel = TestChannel::new();
        channel.with_report(ready_report_with_input());
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let generation = service.session_generation();
        service
            .accept_frame(&frame_header(&safari, generation, 1, 0, 32, 16), 0)
            .is_accepted();
        service
            .window_command(key, AppsWindowCommand::Focus)
            .unwrap();
        for event in [
            AppsInputEvent::PointerMove {
                x: f64::NAN,
                y: 0.5,
            },
            AppsInputEvent::PointerMove { x: 1.5, y: 0.5 },
            AppsInputEvent::Wheel {
                delta_x: 0.0,
                delta_y: 1_000.0,
            },
            AppsInputEvent::Key {
                key: String::new(),
                modifiers: AppsKeyModifiers::none(),
                pressed: true,
            },
            AppsInputEvent::Text {
                text: "bad\u{0}".to_owned(),
            },
        ] {
            let error = service.send_input(key, event).unwrap_err();
            assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        }
        assert!(channel.input_calls().is_empty());
    }

    /// A second click while a retry is already in flight returns the stable
    /// "not failed" refusal instead of a false success.
    #[test]
    fn retry_twice_is_refused_after_the_stream_leaves_failure() {
        let channel = TestChannel::new();
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        channel.set_windows(vec![window(21, 4242, "com.apple.Safari")]);
        let mut service = service(channel);
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        service
            .note_capture_failure(key, CaptureFailure::CaptureFailed)
            .unwrap();
        service
            .window_command(key, AppsWindowCommand::Retry)
            .unwrap();
        let error = service
            .window_command(key, AppsWindowCommand::Retry)
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
        assert!(error.message().contains("失败"));
    }

    /// Control requests (catalog, windows, open, icon) route by machine
    /// generation; only frame and input tickets carry the helper session
    /// generation. This is the regression for the mixed-key defect.
    #[test]
    fn control_requests_use_machine_generation_not_session_generation() {
        let channel = TestChannel::new();
        channel.with_report(ready_report_with_input());
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let session_generation = service.session_generation();

        // Open, planning and automatic dialog discovery are control requests.
        assert!(
            !channel.list_windows_generations().is_empty(),
            "至少发生一次控制请求"
        );
        assert!(
            channel
                .list_windows_generations()
                .iter()
                .all(|generation| *generation == 7),
            "控制请求必须带机器代次 7，实际 {:?}",
            channel.list_windows_generations()
        );

        // Frame and input tickets carry both keys and never the reverse.
        channel.push_frame(
            frame_header(&safari, session_generation, 1, 0, 32, 16),
            bgra(32, 16),
        );
        assert!(matches!(
            service.next_frame(key, 0, 100).unwrap(),
            AppsFramePoll::Frame(_)
        ));
        assert_eq!(channel.frame_generations(), vec![(7, session_generation)]);
        service
            .window_command(key, AppsWindowCommand::Focus)
            .unwrap();
        service
            .send_input(
                key,
                AppsInputEvent::Key {
                    key: "a".to_owned(),
                    modifiers: AppsKeyModifiers::none(),
                    pressed: true,
                },
            )
            .unwrap();
        assert_eq!(channel.input_generations(), vec![(7, session_generation)]);

        // Rebind is a control request even though it follows a failed stream.
        service
            .note_capture_failure(key, CaptureFailure::WindowGone)
            .unwrap();
        channel.set_windows(vec![window(41, 9000, "com.apple.Safari")]);
        service
            .window_command(key, AppsWindowCommand::Rebind)
            .unwrap();
        assert_eq!(
            channel.list_windows_generations().last().copied(),
            Some(7),
            "换绑也要用机器代次查询窗口"
        );
    }

    /// Moving focus from A to B must release keys held for A before B takes over.
    #[test]
    fn focus_switch_releases_held_input() {
        let channel = TestChannel::new();
        channel.with_report(ready_report_with_input());
        for (bundle, name) in [
            ("com.apple.Safari", "Safari"),
            ("com.apple.Terminal", "终端"),
        ] {
            let entry = named_entry(bundle, name).unwrap();
            channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        }
        let safari = window(21, 4242, "com.apple.Safari");
        let terminal = window(22, 4243, "com.apple.Terminal");
        channel.set_windows(vec![safari.clone(), terminal.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let first = open_detached(&mut service, "com.apple.Safari");
        let second = open_detached(&mut service, "com.apple.Terminal");
        let generation = service.session_generation();
        assert!(
            service
                .accept_frame(&frame_header(&safari, generation, 1, 0, 32, 16), 0)
                .is_accepted()
        );
        assert!(
            service
                .accept_frame(&frame_header(&terminal, generation, 2, 0, 32, 16), 10)
                .is_accepted()
        );
        service
            .window_command(first, AppsWindowCommand::Focus)
            .unwrap();
        service
            .send_input(
                first,
                AppsInputEvent::Key {
                    key: "a".to_owned(),
                    modifiers: AppsKeyModifiers::none(),
                    pressed: true,
                },
            )
            .unwrap();
        assert_eq!(channel.input_calls().len(), 1);

        // Focusing the other window releases A's held key.
        let snapshot = service
            .window_command(second, AppsWindowCommand::Focus)
            .unwrap();
        assert_eq!(snapshot.focused, Some(second));
        assert_eq!(channel.input_calls().len(), 1);
        assert_eq!(
            channel.release_calls().len(),
            1,
            "切到另一窗口前必须释放旧窗口按下的键"
        );
        let focuses = channel.focus_calls();
        assert_eq!(
            focuses.len(),
            2,
            "both focus gestures must reach the helper"
        );
        assert_ne!(focuses[0].1, focuses[1].1, "each window has its own stream");
    }

    /// A failed or closed stream must still receive the explicit release. The
    /// ordinary input gate would skip it, which is exactly how a held modifier
    /// survives a capture failure.
    #[test]
    fn release_survives_capture_failure_and_proxy_close() {
        let channel = TestChannel::new();
        channel.with_report(ready_report_with_input());
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let generation = service.session_generation();
        assert!(
            service
                .accept_frame(&frame_header(&safari, generation, 1, 0, 32, 16), 0)
                .is_accepted()
        );
        service
            .window_command(key, AppsWindowCommand::Focus)
            .unwrap();
        let shift = AppsKeyModifiers {
            shift: true,
            ..AppsKeyModifiers::none()
        };
        service
            .send_input(
                key,
                AppsInputEvent::Key {
                    key: "shift".to_owned(),
                    modifiers: shift,
                    pressed: true,
                },
            )
            .unwrap();

        service
            .note_capture_failure(key, CaptureFailure::CaptureFailed)
            .unwrap();
        assert_eq!(
            channel.release_calls().len(),
            1,
            "failed stream must still release held input"
        );

        service
            .window_command(key, AppsWindowCommand::Close)
            .unwrap();
        // The first release already cleared held state; closing a failed proxy
        // must not invent a second release, but the stop must still be sent.
        assert_eq!(channel.release_calls().len(), 1);
        assert_eq!(channel.capture_stops().len(), 1);
    }

    /// Focus is not complete until the adapter confirms the guest window. A
    /// refusal rolls the host focus back rather than pretending input is ready.
    #[test]
    fn focus_requires_adapter_confirmation_and_rolls_back_on_failure() {
        let channel = TestChannel::new();
        channel.with_report(ready_report_with_input());
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let generation = service.session_generation();
        assert!(
            service
                .accept_frame(&frame_header(&safari, generation, 1, 0, 32, 16), 0)
                .is_accepted()
        );

        channel.fail_focus(true);
        let error = service
            .window_command(key, AppsWindowCommand::Focus)
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert_eq!(service.snapshot().focused, None);
        assert_eq!(channel.focus_calls().len(), 1);

        channel.fail_focus(false);
        service
            .window_command(key, AppsWindowCommand::Focus)
            .unwrap();
        assert_eq!(service.snapshot().focused, Some(key));
        assert_eq!(channel.focus_calls().len(), 2);
    }

    /// An input rejection caused by the guest app leaving the foreground must
    /// clear host focus; otherwise every later event repeats the same refusal.
    #[test]
    fn guest_focus_refusal_clears_host_focus() {
        let channel = TestChannel::new();
        channel.with_report(ready_report_with_input());
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let generation = service.session_generation();
        assert!(
            service
                .accept_frame(&frame_header(&safari, generation, 1, 0, 32, 16), 0)
                .is_accepted()
        );
        service
            .window_command(key, AppsWindowCommand::Focus)
            .unwrap();
        channel.fail_input_with(HelperErrorCode::InputNotFocused);
        let error = service
            .send_input(
                key,
                AppsInputEvent::Key {
                    key: "a".to_owned(),
                    modifiers: AppsKeyModifiers::none(),
                    pressed: true,
                },
            )
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert_eq!(service.snapshot().focused, None);
        assert_eq!(channel.release_calls().len(), 1);
    }

    /// If the key-up itself is refused, the local hold must remain long enough
    /// for the recovery request to clear it. Dropping the hold before the send
    /// would leave exactly the key that failed stuck in the guest.
    #[test]
    fn failed_release_event_still_triggers_recovery_release() {
        let channel = TestChannel::new();
        channel.with_report(ready_report_with_input());
        let entry = named_entry("com.apple.Safari", "Safari").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        let safari = window(21, 4242, "com.apple.Safari");
        channel.set_windows(vec![safari.clone()]);
        let mut service = service(channel.clone());
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.Safari");
        let generation = service.session_generation();
        assert!(
            service
                .accept_frame(&frame_header(&safari, generation, 1, 0, 32, 16), 0)
                .is_accepted()
        );
        service
            .window_command(key, AppsWindowCommand::Focus)
            .unwrap();
        service
            .send_input(
                key,
                AppsInputEvent::Key {
                    key: "a".to_owned(),
                    modifiers: AppsKeyModifiers::none(),
                    pressed: true,
                },
            )
            .unwrap();
        channel.fail_input_with(HelperErrorCode::InputNotFocused);
        let error = service
            .send_input(
                key,
                AppsInputEvent::Key {
                    key: "a".to_owned(),
                    modifiers: AppsKeyModifiers::none(),
                    pressed: false,
                },
            )
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert_eq!(
            channel.release_calls().len(),
            1,
            "the undelivered key-up must be retried through release_input"
        );
    }

    /// An explicit dialog search that finds nothing must say so instead of
    /// looking like a dead button.
    #[test]
    fn explicit_dialog_discovery_reports_empty_result() {
        let channel = TestChannel::new();
        let entry = named_entry("com.apple.TextEdit", "文本编辑").unwrap();
        channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        channel.set_windows(vec![
            window(31, 5000, "com.apple.TextEdit"),
            window(32, 5000, "com.apple.TextEdit"),
        ]);
        let mut service = service(channel);
        service.refresh().unwrap();
        let key = open_detached(&mut service, "com.apple.TextEdit");
        // The automatic adoption already bound the dialog.
        assert_eq!(service.snapshot().windows.len(), 2);
        let snapshot = service
            .window_command(key, AppsWindowCommand::AdoptDialogs)
            .unwrap();
        assert_eq!(snapshot.windows.len(), 2);
        assert!(
            snapshot
                .notice
                .as_deref()
                .is_some_and(|notice| notice.contains("没有发现新的对话框"))
        );
    }

    /// The isolated fixture may serve a synthetic session on a stopped,
    /// uninstalled machine so the native window layer can be verified: refresh,
    /// add two apps, open two windows and adopt one dialog all work while the
    /// snapshot still reports no machine generation and input stays refused.
    #[test]
    fn offline_fixture_session_supports_two_apps_and_a_dialog() {
        let channel = Arc::new(TestChannel::new());
        channel.set_offline(true);
        for (bundle, name) in [
            ("com.apple.Safari", "Safari"),
            ("com.apple.TextEdit", "文本编辑"),
        ] {
            let entry = named_entry(bundle, name).unwrap();
            channel.push_entry(entry.bundle_id().clone(), entry.display_name().clone());
        }
        let safari = window(21, 4242, "com.apple.Safari");
        let textedit = window(31, 5000, "com.apple.TextEdit");
        let dialog = window(32, 5000, "com.apple.TextEdit");
        channel.set_windows(vec![safari.clone(), textedit, dialog]);

        let mut service = AppsService::new(machine(), channel.clone(), AppsLayout::default());
        service.bind(None).unwrap();
        let snapshot = service.refresh().unwrap();
        assert_eq!(snapshot.entries.len(), 2, "夹具目录应可用");
        assert_eq!(
            snapshot.machine_generation, None,
            "停止的机器不得被报告为运行中"
        );
        assert!(snapshot.adapter.is_fixture());

        let added = service
            .add(
                GroupKind::DetachedWindow,
                &[
                    "com.apple.Safari".to_owned(),
                    "com.apple.TextEdit".to_owned(),
                ],
            )
            .unwrap();
        assert_eq!(added.added, 2);

        let first = open_detached(&mut service, "com.apple.Safari");
        let second = open_detached(&mut service, "com.apple.TextEdit");
        assert_ne!(first, second);
        let snapshot = service.snapshot();
        assert_eq!(snapshot.windows.len(), 3, "两个主窗加一个对话框");
        assert_eq!(
            snapshot
                .windows
                .iter()
                .filter(|window| window.role == WindowRole::Dialog)
                .count(),
            1
        );
        assert_eq!(snapshot.machine_generation, None);

        // Synthetic frames flow through the real validation/render path.
        let generation = service.session_generation();
        channel.push_frame(
            frame_header(&safari, generation, 1, 0, 32, 16),
            bgra(32, 16),
        );
        assert!(matches!(
            service.next_frame(first, 0, 100).unwrap(),
            AppsFramePoll::Frame(_)
        ));

        // Input needs a live machine and a declared capability; neither holds.
        service
            .window_command(first, AppsWindowCommand::Focus)
            .unwrap();
        assert!(!service.snapshot().windows[0].input_ready);
        let error = service
            .send_input(
                first,
                AppsInputEvent::Key {
                    key: "a".to_owned(),
                    modifiers: AppsKeyModifiers::none(),
                    pressed: true,
                },
            )
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::CapabilityUnverified);
        assert!(!service.snapshot().window(first).unwrap().input_ready);
    }
}
