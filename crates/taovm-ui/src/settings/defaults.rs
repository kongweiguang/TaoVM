// @author kongweiguang

//! State and persistence channel for the settings "默认配置" page.
//!
//! The settings window never writes `ui-state.json` itself: the workbench owns
//! the single preferences file and coalesces writes. This module therefore keeps
//! the editable draft and the pure parsing/feedback rules testable, and defines
//! two GPUI globals that carry a save request from settings to the workbench and
//! the durable result back. Keeping the request id monotonic across reopened
//! settings windows prevents an old feedback frame from overwriting a newer save.

use crate::error::UiError;
use ::gpui::Global;
use std::sync::atomic::{AtomicU64, Ordering};
use taovm_application::{NetworkScope, NewMachineDefaults, WorkbenchBackend};
use taovm_domain::{
    GuestArch, GuestFamily, GuestProfile, HostPlatform, MachineSpec, NetworkMode, SupportLevel,
};

static NEXT_DEFAULTS_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// Generate a process-wide monotonic id for one explicit save/retry attempt.
/// A per-window counter would collide when the settings window is closed and
/// reopened while the workbench keeps its last handled id.
fn next_request_id() -> u64 {
    NEXT_DEFAULTS_REQUEST_ID.fetch_add(1, Ordering::Relaxed)
}

/// Result of the most recent explicit defaults save. `Failed` keeps the full
/// classified error so the page can show code, reason and hint next to Retry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DefaultsSaveState {
    #[default]
    Idle,
    Saving,
    Saved,
    Failed(UiError),
}

/// Published by the workbench after the preferences writer settles a request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DefaultsSaveFeedback {
    pub request_id: u64,
    pub state: DefaultsSaveState,
}

impl Global for DefaultsSaveFeedback {}

/// Published by the settings window when the user clicks Save or Retry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DefaultsSaveRequest {
    pub request_id: u64,
    pub defaults: NewMachineDefaults,
}

impl Global for DefaultsSaveRequest {}

/// One defaults save waiting for the shared preferences queue. The value is
/// deliberately kept outside `WorkbenchPreferences`/`PreferencesSnapshot` until
/// a write carrying it succeeds: a wizard or reopened settings window must never
/// observe an uncommitted default during a slow or failing save.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDefaultsSave {
    pub request_id: u64,
    pub defaults: NewMachineDefaults,
}

/// Pure state for the durable defaults across coalesced preferences writes.
///
/// Workbench owns the real preferences file; this state only tracks what is
/// committed versus pending. A successful write carrying the pending value
/// promotes it immediately, even if another coalesced write is still queued, so
/// a later failure can never roll back a value that is already on disk. A final
/// failure clears only the pending request and leaves committed defaults intact.
pub struct DefaultsPersistence {
    committed: NewMachineDefaults,
    pending: Option<PendingDefaultsSave>,
}

impl DefaultsPersistence {
    /// Start from the defaults already loaded from `ui-state.json`.
    pub fn new(mut committed: NewMachineDefaults) -> Self {
        committed.normalize();
        Self {
            committed,
            pending: None,
        }
    }

    /// Last value whose containing write returned success.
    #[cfg(test)]
    pub fn committed(&self) -> &NewMachineDefaults {
        &self.committed
    }

    /// Request currently waiting for the writer, if any.
    #[cfg(test)]
    pub fn pending(&self) -> Option<&PendingDefaultsSave> {
        self.pending.as_ref()
    }

    /// Accept one explicit save. Overlapping requests are refused so a slow
    /// write cannot mix two pending values; the settings UI also disables Save
    /// while saving, making refusal a defensive boundary only.
    pub fn accept(&mut self, request_id: u64, mut defaults: NewMachineDefaults) -> bool {
        if self.pending.is_some() {
            return false;
        }
        defaults.normalize();
        self.pending = Some(PendingDefaultsSave {
            request_id,
            defaults,
        });
        true
    }

    /// Apply the pending defaults as a write overlay without changing committed
    /// state. The returned metadata travels with that write's completion so the
    /// caller can promote exactly what was durably written.
    pub fn overlay_for_write(
        &self,
        snapshot: &mut taovm_application::WorkbenchPreferences,
    ) -> Option<(u64, NewMachineDefaults)> {
        let pending = self.pending.as_ref()?;
        snapshot.new_machine_defaults = pending.defaults.clone();
        Some((pending.request_id, pending.defaults.clone()))
    }

    /// Promote the pending defaults after a successful write carrying them.
    /// Stale metadata or a write started before the request is ignored.
    pub fn on_write_succeeded(
        &mut self,
        included: Option<(u64, NewMachineDefaults)>,
    ) -> Option<(u64, NewMachineDefaults)> {
        let (request_id, _) = included?;
        let pending = self.pending.as_ref()?;
        if pending.request_id != request_id {
            return None;
        }
        let committed = pending.defaults.clone();
        self.committed = committed.clone();
        self.pending = None;
        Some((request_id, committed))
    }

    /// Called only when the queue has no further coalesced write left. Failure
    /// discards the pending request without touching the committed defaults.
    pub fn on_queue_failed(&mut self) -> Option<u64> {
        self.pending.take().map(|pending| pending.request_id)
    }
}

/// One editable defaults form. Network is a mode choice while CPU/memory/disk
/// stay as text until Save so invalid characters produce a specific field error
/// instead of silently clamping while the user types.
#[derive(Debug, Clone)]
pub(super) struct DefaultsEditor {
    pub baseline: NewMachineDefaults,
    pub network: NetworkMode,
    pub save_state: DefaultsSaveState,
    pub request_id: u64,
    pub last_submitted: Option<NewMachineDefaults>,
    /// Set when an older stored network is unavailable on the current host and
    /// the draft was moved to a supported fallback. The page must explain the
    /// upgrade; the original value stays untouched until the user saves.
    pub network_upgraded_from: Option<NetworkMode>,
}

impl DefaultsEditor {
    /// Build the form from persisted defaults. `available` comes from the
    /// backend's per-family network scope; an unavailable stored mode is shown
    /// as upgraded in the draft rather than silently kept as a dead selection.
    pub(super) fn new(persisted: NewMachineDefaults, available: &[NetworkMode]) -> Self {
        let mut baseline = persisted;
        baseline.normalize();
        let mut network = baseline.network.clone();
        let mut network_upgraded_from = None;
        if !available.is_empty()
            && !available.iter().any(|mode| same_mode(mode, &network))
            && let Some(fallback) = fallback_network(available)
        {
            network_upgraded_from = Some(network);
            network = fallback;
        }
        Self {
            baseline,
            network,
            save_state: DefaultsSaveState::Idle,
            request_id: 0,
            last_submitted: None,
            network_upgraded_from,
        }
    }

    /// Parse and validate the three text fields against the same ranges the
    /// domain enforces. Memory is stored in MiB but edited in whole GiB to match
    /// the wizard and config editor.
    pub(super) fn parse(
        &self,
        cpu: &str,
        memory_gb: &str,
        disk_gb: &str,
    ) -> Result<NewMachineDefaults, UiError> {
        let cpu = parse_whole::<u16>(cpu).map_err(|_| {
            UiError::new(
                "TAOVM_DEFAULTS_CPU",
                "处理器需要整数",
                Some(format!(
                    "允许范围 {} 至 {} 核",
                    MachineSpec::MIN_CPU,
                    MachineSpec::MAX_CPU
                )),
            )
        })?;
        if !(MachineSpec::MIN_CPU..=MachineSpec::MAX_CPU).contains(&cpu) {
            return Err(UiError::new(
                "TAOVM_DEFAULTS_CPU",
                format!(
                    "处理器需要在 {} 至 {} 核之间",
                    MachineSpec::MIN_CPU,
                    MachineSpec::MAX_CPU
                ),
                Some("与虚拟机配置的领域限制一致"),
            ));
        }

        let memory_gb = parse_whole::<u64>(memory_gb).map_err(|_| {
            UiError::new(
                "TAOVM_DEFAULTS_MEMORY",
                "内存需要整数",
                Some("按整 GiB 保存；macOS ARM 至少需要 12 GiB"),
            )
        })?;
        let max_memory_gb = MachineSpec::MAX_MEMORY_MIB / 1024;
        if !(1..=max_memory_gb).contains(&memory_gb) {
            return Err(UiError::new(
                "TAOVM_DEFAULTS_MEMORY",
                format!("内存需要在 1 至 {max_memory_gb} GiB 之间"),
                Some("按整 GiB 保存；macOS ARM 至少需要 12 GiB"),
            ));
        }

        let disk_gb = parse_whole::<u64>(disk_gb).map_err(|_| {
            UiError::new(
                "TAOVM_DEFAULTS_DISK",
                "磁盘需要整数",
                Some(format!(
                    "允许范围 {} 至 {} GB",
                    MachineSpec::MIN_DISK_GIB,
                    MachineSpec::MAX_DISK_GIB
                )),
            )
        })?;
        if !(MachineSpec::MIN_DISK_GIB..=MachineSpec::MAX_DISK_GIB).contains(&disk_gb) {
            return Err(UiError::new(
                "TAOVM_DEFAULTS_DISK",
                format!(
                    "磁盘需要在 {} 至 {} GB 之间",
                    MachineSpec::MIN_DISK_GIB,
                    MachineSpec::MAX_DISK_GIB
                ),
                Some("仅记录配额；当前不会创建虚拟磁盘"),
            ));
        }

        let mut defaults = NewMachineDefaults {
            cpu_count: cpu,
            memory_mib: memory_gb * 1024,
            disk_gib: disk_gb,
            network: self.network.clone(),
        };
        defaults.normalize();
        Ok(defaults)
    }

    /// Whether the parsed draft differs from the last durably saved value.
    pub(super) fn is_dirty(&self, draft: &NewMachineDefaults) -> bool {
        draft != &self.baseline
    }

    /// Register a new explicit save attempt and return its request id. The
    /// workbench observer receives the request through [`DefaultsSaveRequest`].
    pub(super) fn begin_save(&mut self, draft: NewMachineDefaults) -> u64 {
        let request_id = next_request_id();
        self.request_id = request_id;
        self.last_submitted = Some(draft);
        self.save_state = DefaultsSaveState::Saving;
        request_id
    }

    /// Retry the exact last submitted defaults. Retrying is separate from the
    /// draft parser so a transient storage failure can be repeated even after
    /// the user edited the form to an invalid or different value.
    pub(super) fn retry(&mut self) -> Option<(u64, NewMachineDefaults)> {
        let defaults = self.last_submitted.clone()?;
        let request_id = next_request_id();
        self.request_id = request_id;
        self.save_state = DefaultsSaveState::Saving;
        Some((request_id, defaults))
    }

    /// Apply one feedback frame if it belongs to the current request. Stale
    /// frames from an older request id are ignored. `current_draft` is the form
    /// at the moment the durable result arrives: success is reported as `Saved`
    /// only when the visible draft still matches what was written, otherwise the
    /// draft stays dirty instead of falsely claiming it was saved.
    pub(super) fn apply_feedback(
        &mut self,
        feedback: &DefaultsSaveFeedback,
        current_draft: Option<&NewMachineDefaults>,
    ) -> bool {
        if feedback.request_id == 0 || feedback.request_id != self.request_id {
            return false;
        }
        match &feedback.state {
            DefaultsSaveState::Idle | DefaultsSaveState::Saving => false,
            DefaultsSaveState::Saved => {
                if let Some(saved) = self.last_submitted.clone() {
                    self.baseline = saved.clone();
                    self.save_state = if current_draft == Some(&saved) {
                        DefaultsSaveState::Saved
                    } else {
                        DefaultsSaveState::Idle
                    };
                } else {
                    self.save_state = DefaultsSaveState::Idle;
                }
                true
            }
            DefaultsSaveState::Failed(error) => {
                self.save_state = DefaultsSaveState::Failed(error.clone());
                true
            }
        }
    }

    /// Reconcile with a committed defaults value published by the workbench,
    /// e.g. after a save that completed while another settings window was open.
    /// Returns true when the draft should be replaced by the new committed value;
    /// this only happens when the user had no unsaved edits and was not saving.
    pub(super) fn sync_from_store(
        &mut self,
        mut committed: NewMachineDefaults,
        current_draft: Option<&NewMachineDefaults>,
    ) -> bool {
        committed.normalize();
        if committed == self.baseline {
            return false;
        }
        let old = std::mem::replace(&mut self.baseline, committed.clone());
        if self.save_state == DefaultsSaveState::Saving {
            return false;
        }
        if current_draft == Some(&old) {
            self.network = committed.network;
            self.network_upgraded_from = None;
            self.save_state = DefaultsSaveState::Idle;
            true
        } else {
            false
        }
    }

    /// Clear a success receipt after the draft changes; a failure stays visible
    /// until the next explicit save or retry so the user does not lose the reason.
    pub(super) fn on_edit(&mut self) {
        if self.save_state == DefaultsSaveState::Saved {
            self.save_state = DefaultsSaveState::Idle;
        }
    }

    /// Restore the durable baseline after an explicit Discard action. Rebuilding
    /// through `new` reapplies host network availability instead of restoring an
    /// unsupported saved mode into the editable draft.
    pub(super) fn discard_changes(&mut self, available: &[NetworkMode]) {
        *self = Self::new(self.baseline.clone(), available);
    }

    /// Select a network mode in the draft, clearing the upgrade notice because
    /// the user has now seen and decided the value.
    pub(super) fn choose_network(&mut self, network: NetworkMode) {
        self.network = network;
        self.network_upgraded_from = None;
        self.on_edit();
    }
}

/// Parse a trimmed whole-number input without accepting signs or decimals.
fn parse_whole<T>(value: &str) -> Result<T, ()>
where
    T: std::str::FromStr,
{
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    value.parse::<T>().map_err(|_| ())
}

/// Stable label for one network mode choice; bridged carries no interface on
/// the global defaults page, so it is shown as the mode name only.
pub(super) fn mode_label(mode: &NetworkMode) -> &'static str {
    match mode {
        NetworkMode::Nat => "NAT",
        NetworkMode::Bridged { .. } => "桥接",
        NetworkMode::HostOnly => "仅主机",
        NetworkMode::Disconnected => "断开",
    }
}

/// Network choice labels shared by the settings buttons. Bridged is a mode
/// placeholder here; the concrete interface is chosen in the wizard.
pub(super) fn network_choices() -> [(NetworkMode, &'static str); 4] {
    [
        (NetworkMode::Nat, "NAT"),
        (
            NetworkMode::Bridged {
                interface: String::new(),
            },
            "桥接",
        ),
        (NetworkMode::HostOnly, "仅主机"),
        (NetworkMode::Disconnected, "断开"),
    ]
}

/// Compare network modes by variant; interface text is per-machine, never part
/// of a global mode choice.
pub(super) fn same_mode(left: &NetworkMode, right: &NetworkMode) -> bool {
    std::mem::discriminant(left) == std::mem::discriminant(right)
}

/// Compute which network choices the current host/backend can ever offer for a
/// supported guest family. A global default may still fall back for a specific
/// family; this list only removes choices that are dead on every family here.
pub(super) fn available_networks(
    host: HostPlatform,
    scopes: &[(GuestProfile, NetworkScope)],
) -> Vec<NetworkMode> {
    let mut available = Vec::new();
    for (mode, _) in network_choices() {
        let usable = scopes.iter().any(|(guest, scope)| {
            host.support_level(*guest) != SupportLevel::Unsupported && scope.supports(&mode)
        });
        if usable {
            available.push(mode);
        }
    }
    available
}

/// Build the per-family scope list from the backend once for the settings view.
/// The representative profiles cover every family/architecture combination the
/// product matrix can expose; unsupported ones are filtered by the caller.
pub(super) fn host_guest_scopes(
    backend: &dyn WorkbenchBackend,
) -> Vec<(GuestProfile, NetworkScope)> {
    [
        GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64),
        GuestProfile::new(GuestFamily::Windows, GuestArch::Aarch64),
        GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
        GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64),
        GuestProfile::new(GuestFamily::Linux, GuestArch::Aarch64),
    ]
    .into_iter()
    .map(|guest| (guest, backend.network_scope_for(guest)))
    .collect()
}

/// Pick a stable fallback from the supported choices: NAT first, then host-only,
/// disconnected and bridged. Returning the first available if none match keeps
/// the UI deterministic for unusual backend scopes.
fn fallback_network(available: &[NetworkMode]) -> Option<NetworkMode> {
    for candidate in [
        NetworkMode::Nat,
        NetworkMode::HostOnly,
        NetworkMode::Disconnected,
        NetworkMode::Bridged {
            interface: String::new(),
        },
    ] {
        if available.iter().any(|mode| same_mode(mode, &candidate)) {
            return Some(candidate);
        }
    }
    available.first().cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Old saved defaults whose network is no longer offered must be explained
    /// and moved to a usable fallback in the draft, not kept as a dead choice.
    #[test]
    fn unsupported_saved_network_is_upgraded_in_the_draft() {
        let persisted = NewMachineDefaults {
            network: NetworkMode::HostOnly,
            ..NewMachineDefaults::default()
        };
        let editor = DefaultsEditor::new(
            persisted.clone(),
            &[NetworkMode::Nat, NetworkMode::Disconnected],
        );
        assert_eq!(editor.network, NetworkMode::Nat);
        assert_eq!(editor.network_upgraded_from, Some(NetworkMode::HostOnly));
        assert_eq!(
            editor.baseline, persisted,
            "loading must not silently rewrite the stored value"
        );
        assert!(editor.is_dirty(&editor.parse("4", "8", "64").unwrap()));

        let supported = DefaultsEditor::new(
            NewMachineDefaults {
                network: NetworkMode::Disconnected,
                ..NewMachineDefaults::default()
            },
            &[NetworkMode::Nat, NetworkMode::Disconnected],
        );
        assert_eq!(supported.network, NetworkMode::Disconnected);
        assert_eq!(supported.network_upgraded_from, None);
    }

    /// Parsing uses the domain ranges and returns field-specific codes without
    /// clamping invalid user text silently.
    #[test]
    fn parsing_rejects_out_of_range_values_and_normalizes_valid_ones() {
        let editor = DefaultsEditor::new(NewMachineDefaults::default(), &[]);
        assert!(editor.parse("0", "8", "64").is_err());
        assert!(editor.parse("65", "8", "64").is_err());
        assert!(editor.parse("4", "0", "64").is_err());
        assert!(editor.parse("4", "1025", "64").is_err());
        assert!(editor.parse("4", "8", "7").is_err());
        assert!(editor.parse("4", "8", "64").is_ok());
        assert!(editor.parse("4x", "8", "64").is_err());
        let parsed = editor.parse(" 6 ", " 12 ", " 128 ").unwrap();
        assert_eq!(parsed.cpu_count, 6);
        assert_eq!(parsed.memory_mib, 12 * 1024);
        assert_eq!(parsed.disk_gib, 128);
    }

    /// A failed save keeps the classified error; retry repeats the exact last
    /// submitted value with a new request id; success updates the baseline.
    #[test]
    fn failure_is_visible_and_retry_uses_the_last_submitted_value() {
        let mut editor = DefaultsEditor::new(NewMachineDefaults::default(), &[]);
        let draft = editor.parse("6", "12", "128").unwrap();
        let first = editor.begin_save(draft.clone());
        assert_eq!(editor.save_state, DefaultsSaveState::Saving);

        // A stale frame cannot overwrite the current attempt.
        assert!(!editor.apply_feedback(
            &DefaultsSaveFeedback {
                request_id: first + 99,
                state: DefaultsSaveState::Failed(UiError::new("X", "stale", None::<String>)),
            },
            Some(&draft),
        ));
        assert_eq!(editor.save_state, DefaultsSaveState::Saving);

        let error = UiError::new("Io", "写入工作台偏好失败", Some("检查数据目录权限后重试"));
        assert!(editor.apply_feedback(
            &DefaultsSaveFeedback {
                request_id: first,
                state: DefaultsSaveState::Failed(error.clone()),
            },
            Some(&draft),
        ));
        assert_eq!(editor.save_state, DefaultsSaveState::Failed(error));
        assert_ne!(editor.baseline, draft);

        let (retry_id, retried) = editor.retry().expect("last draft can be retried");
        assert_ne!(retry_id, first);
        assert_eq!(retried, draft);
        assert_eq!(editor.save_state, DefaultsSaveState::Saving);

        assert!(editor.apply_feedback(
            &DefaultsSaveFeedback {
                request_id: retry_id,
                state: DefaultsSaveState::Saved,
            },
            Some(&draft),
        ));
        assert_eq!(editor.save_state, DefaultsSaveState::Saved);
        assert_eq!(editor.baseline, draft);
        assert!(!editor.is_dirty(&draft));

        editor.on_edit();
        assert_eq!(editor.save_state, DefaultsSaveState::Idle);
    }

    /// Discard restores both text and network drafts to the durable baseline and
    /// clears transient feedback without changing the persisted value.
    #[test]
    fn discard_restores_the_durable_baseline() {
        let baseline = NewMachineDefaults {
            cpu_count: 6,
            network: NetworkMode::Disconnected,
            ..NewMachineDefaults::default()
        };
        let mut editor = DefaultsEditor::new(
            baseline.clone(),
            &[NetworkMode::Nat, NetworkMode::Disconnected],
        );
        let edited = editor.parse("12", "16", "256").unwrap();
        editor.begin_save(edited);
        editor.choose_network(NetworkMode::Nat);
        assert!(editor.is_dirty(&editor.parse("12", "16", "256").unwrap()));

        editor.discard_changes(&[NetworkMode::Nat, NetworkMode::Disconnected]);

        assert_eq!(editor.baseline, baseline);
        assert_eq!(editor.network, NetworkMode::Disconnected);
        assert_eq!(editor.save_state, DefaultsSaveState::Idle);
        assert!(!editor.is_dirty(&editor.parse("6", "8", "64").unwrap()));
    }

    /// A success frame for D1 must not mark D2 as saved when the form was edited
    /// while the write was in flight. The baseline moves to the durable D1 while
    /// the visible D2 stays dirty.
    #[test]
    fn saved_feedback_does_not_claim_a_newer_draft_was_saved() {
        let mut editor = DefaultsEditor::new(NewMachineDefaults::default(), &[]);
        let first = editor.parse("6", "12", "128").unwrap();
        let second = editor.parse("8", "16", "256").unwrap();
        let request_id = editor.begin_save(first.clone());
        editor.on_edit();
        assert!(editor.apply_feedback(
            &DefaultsSaveFeedback {
                request_id,
                state: DefaultsSaveState::Saved,
            },
            Some(&second),
        ));
        assert_eq!(editor.baseline, first);
        assert_eq!(editor.save_state, DefaultsSaveState::Idle);
        assert!(
            editor.is_dirty(&second),
            "the newer visible draft is still unsaved"
        );
        // Re-saving the unchanged visible draft then reports success normally.
        let retry = editor.begin_save(second.clone());
        assert!(editor.apply_feedback(
            &DefaultsSaveFeedback {
                request_id: retry,
                state: DefaultsSaveState::Saved,
            },
            Some(&second),
        ));
        assert_eq!(editor.baseline, second);
        assert_eq!(editor.save_state, DefaultsSaveState::Saved);
    }

    /// A window opened with stale baseline D0 synchronizes to durable D1 only
    /// when the user has no local edits; edited drafts keep their values while
    /// the baseline still advances.
    #[test]
    fn committed_store_changes_sync_only_unmodified_drafts() {
        let d0 = NewMachineDefaults::default();
        let d1 = NewMachineDefaults {
            cpu_count: 8,
            network: NetworkMode::Disconnected,
            ..NewMachineDefaults::default()
        };
        let mut editor = DefaultsEditor::new(d0.clone(), &[]);
        assert!(editor.sync_from_store(d1.clone(), Some(&d0)));
        assert_eq!(editor.baseline, d1);
        assert_eq!(editor.network, NetworkMode::Disconnected);

        let mut local = d1.clone();
        local.cpu_count = 12;
        let mut editor = DefaultsEditor::new(d0.clone(), &[]);
        assert!(!editor.sync_from_store(d1.clone(), Some(&local)));
        assert_eq!(editor.baseline, d1);
        assert_eq!(editor.network, NetworkMode::Nat);
    }

    /// The durable/pending split keeps uncommitted defaults out of the committed
    /// snapshot; a write started before the request cannot promote it.
    #[test]
    fn pending_defaults_stay_out_of_committed_state_until_written() {
        let d0 = NewMachineDefaults::default();
        let d1 = NewMachineDefaults {
            cpu_count: 6,
            ..d0.clone()
        };
        let mut state = DefaultsPersistence::new(d0.clone());
        assert!(state.accept(10, d1.clone()));
        assert_eq!(state.committed(), &d0);
        assert!(!state.accept(11, d0.clone()), "overlap is refused");

        // A write started before the request carries no pending metadata.
        assert!(state.on_write_succeeded(None).is_none());
        assert_eq!(state.committed(), &d0);
        assert!(state.pending().is_some());

        let mut snapshot = taovm_application::WorkbenchPreferences::default();
        let included = state.overlay_for_write(&mut snapshot).unwrap();
        assert_eq!(snapshot.new_machine_defaults, d1);
        assert_eq!(state.committed(), &d0, "overlay is not committed yet");
        let (request_id, committed) = state.on_write_succeeded(Some(included)).unwrap();
        assert_eq!(request_id, 10);
        assert_eq!(committed, d1);
        assert_eq!(state.committed(), &d1);
        assert!(state.pending().is_none());
    }

    /// Final failure leaves committed defaults untouched, so a wizard or reopened
    /// settings window always saw the old durable value during the slow save.
    #[test]
    fn final_failure_never_exposes_or_commits_pending_defaults() {
        let d0 = NewMachineDefaults::default();
        let d1 = NewMachineDefaults {
            disk_gib: 256,
            ..d0.clone()
        };
        let mut state = DefaultsPersistence::new(d0.clone());
        assert!(state.accept(20, d1.clone()));
        let mut snapshot = taovm_application::WorkbenchPreferences::default();
        let included = state.overlay_for_write(&mut snapshot);
        assert_eq!(state.pending().unwrap().defaults, d1);
        assert_eq!(state.committed(), &d0);
        assert_eq!(state.on_queue_failed(), Some(20));
        assert_eq!(state.committed(), &d0);
        assert!(state.pending().is_none());
        let _ = included;
    }

    /// Success on the first write commits D1 immediately even when a coalesced
    /// follow-up write fails; the later failure cannot roll back durable value.
    #[test]
    fn success_then_coalesced_failure_keeps_committed_defaults() {
        let d0 = NewMachineDefaults::default();
        let d1 = NewMachineDefaults {
            memory_mib: 12 * 1024,
            ..d0.clone()
        };
        let mut state = DefaultsPersistence::new(d0.clone());
        assert!(state.accept(30, d1.clone()));
        let mut snapshot = taovm_application::WorkbenchPreferences::default();
        let included = state.overlay_for_write(&mut snapshot);
        let (request_id, committed) = state.on_write_succeeded(included).unwrap();
        assert_eq!(request_id, 30);
        assert_eq!(committed, d1);
        assert_eq!(state.committed(), &d1);
        assert!(state.pending().is_none());

        // A later coalesced write fails with no pending defaults request; the
        // failure must not revert what the earlier successful write committed.
        assert!(state.on_queue_failed().is_none());
        assert_eq!(state.committed(), &d1);
    }

    /// A failed first attempt followed by a queued retry that succeeds commits
    /// the pending value exactly once; only an idle failure reports the request.
    #[test]
    fn queued_retry_after_failed_write_commits_when_second_write_succeeds() {
        let d0 = NewMachineDefaults::default();
        let d1 = NewMachineDefaults {
            disk_gib: 300,
            ..d0.clone()
        };
        let mut state = DefaultsPersistence::new(d0.clone());
        assert!(state.accept(40, d1.clone()));
        let mut first = taovm_application::WorkbenchPreferences::default();
        let included = state.overlay_for_write(&mut first);
        // First write failed while a coalesced second write remained queued:
        // caller does not call on_queue_failed yet and keeps the pending request.
        assert!(state.pending().is_some());
        assert_eq!(state.committed(), &d0);

        let mut second = taovm_application::WorkbenchPreferences::default();
        let retry_included = state.overlay_for_write(&mut second);
        assert_eq!(included, retry_included);
        let (request_id, committed) = state.on_write_succeeded(retry_included).unwrap();
        assert_eq!(request_id, 40);
        assert_eq!(committed, d1);
        assert_eq!(state.committed(), &d1);
    }

    /// The settings choices reflect the union of supported guest scopes and
    /// ignore guest combinations the host matrix marks unsupported.
    #[test]
    fn available_networks_union_skips_unsupported_host_guests() {
        let windows = GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64);
        let linux = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
        let macos = GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64);
        let scopes = [
            (windows, NetworkScope::nat_only()),
            (linux, NetworkScope::disconnected_only()),
            (macos, NetworkScope::nat_only()),
        ];
        let available = available_networks(HostPlatform::WindowsX64, &scopes);
        assert!(same_mode(&available[0], &NetworkMode::Nat));
        assert!(
            available
                .iter()
                .any(|mode| same_mode(mode, &NetworkMode::Disconnected))
        );
        assert!(
            !available
                .iter()
                .any(|mode| same_mode(mode, &NetworkMode::HostOnly))
        );
        assert!(!available.iter().any(|mode| same_mode(
            mode,
            &NetworkMode::Bridged {
                interface: String::new()
            }
        )));

        // On Apple Silicon x86_64 guests are unsupported, so only the ARM64
        // scopes may contribute choices.
        let available = available_networks(HostPlatform::MacOsAppleSilicon, &scopes);
        assert!(
            !available
                .iter()
                .any(|mode| same_mode(mode, &NetworkMode::Disconnected))
        );
    }
}
