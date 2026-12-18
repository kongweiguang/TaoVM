// @author kongweiguang

//! Presentation state for Stambha runtime inspection and import.
//!
//! The view never touches the filesystem: it hands an explicit directory to the
//! background executor and applies the result here. Inspection and import use
//! generations so late workers cannot overwrite newer state. Approval is bound
//! to the normalized runtime and firmware paths; editing either path invalidates
//! it immediately, including while an inspection is still running.

use crate::error::UiError;
use gpui_kit::component::input::InputEvent;
use std::path::{Component, Path, PathBuf};
use taovm_application::runtime::{RuntimeInspection, RuntimeRegistration, RuntimeStage};

/// Which background operation owns the state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RuntimeTask {
    Idle,
    Inspecting,
    Importing,
}

/// Runtime setup state. It holds no paths from disk beyond what the backend
/// returned, and no filesystem handle.
#[derive(Debug)]
pub(super) struct RuntimeSetupState {
    pub(super) task: RuntimeTask,
    pub(super) stage: RuntimeStage,
    pub(super) inspection: Option<RuntimeInspection>,
    pub(super) registration: Option<RuntimeRegistration>,
    pub(super) error: Option<UiError>,
    pub(super) generation: u64,
    /// Normalized runtime path from the exact inspection, plus the firmware path
    /// bound to that approval. The backend re-hashes firmware at import; editing
    /// either value invalidates approval instead of reusing directory evidence.
    inspected_source: Option<String>,
    inspected_firmware: Option<String>,
}

impl Default for RuntimeSetupState {
    fn default() -> Self {
        Self {
            task: RuntimeTask::Idle,
            stage: RuntimeStage::NotChecked,
            inspection: None,
            registration: None,
            error: None,
            generation: 0,
            inspected_source: None,
            inspected_firmware: None,
        }
    }
}

impl RuntimeSetupState {
    /// Start one inspection. A previous registration stays visible until the new
    /// inspection replaces it, so a refresh does not make the page look uninstalled.
    pub(super) fn begin_inspect(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.task = RuntimeTask::Inspecting;
        self.inspection = None;
        self.inspected_source = None;
        self.inspected_firmware = None;
        self.error = None;
        self.generation
    }

    /// Apply an inspection result together with the exact request paths. A stale
    /// generation is ignored before any path or approval state can be changed.
    pub(super) fn apply_inspection(
        &mut self,
        generation: u64,
        source: String,
        firmware: String,
        result: Result<RuntimeInspection, UiError>,
    ) -> bool {
        if generation != self.generation {
            return false;
        }
        self.task = RuntimeTask::Idle;
        self.inspected_source = None;
        self.inspected_firmware = None;
        match result {
            Ok(inspection) => {
                self.stage = if inspection.approved {
                    RuntimeStage::Checked
                } else {
                    RuntimeStage::NotChecked
                };
                if inspection.approved {
                    self.inspected_source = Some(source);
                    self.inspected_firmware = Some(firmware);
                }
                self.inspection = Some(inspection);
                self.error = None;
            }
            Err(error) if error.code.as_ref() == "TAOVM_APP_CANCELLED" => {
                self.inspection = None;
                if self.stage != RuntimeStage::Registered {
                    self.stage = RuntimeStage::NotChecked;
                }
                self.error = None;
            }
            Err(error) => {
                self.stage = RuntimeStage::NotChecked;
                self.inspection = None;
                self.error = Some(error);
            }
        }
        true
    }

    /// Invalidate approval as soon as either source field changes. An in-flight
    /// inspection becomes stale and returns to Idle so its late result cannot
    /// strand the page or approve a different directory; an active import keeps
    /// its own generation and captured request so its result remains recoverable.
    pub(super) fn invalidate_inspection(&mut self) {
        self.inspection = None;
        self.inspected_source = None;
        self.inspected_firmware = None;
        self.error = None;
        if self.stage != RuntimeStage::Registered {
            self.stage = RuntimeStage::NotChecked;
        }
        if self.task != RuntimeTask::Importing {
            self.generation = self.generation.wrapping_add(1);
        }
        if self.task == RuntimeTask::Inspecting {
            self.task = RuntimeTask::Idle;
        }
    }

    /// Apply the shared input-event rule used by both runtime path subscriptions.
    /// Returning whether invalidation occurred keeps non-change events harmless.
    pub(super) fn invalidate_on_input_event(&mut self, event: &InputEvent) -> bool {
        if !matches!(event, InputEvent::Change) {
            return false;
        }
        self.invalidate_inspection();
        true
    }

    /// Start an import. The caller must have an approved inspection for the
    /// current normalized paths; `can_import` is checked again at the action boundary.
    pub(super) fn begin_import(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.task = RuntimeTask::Importing;
        self.error = None;
        self.generation
    }

    /// Apply an import result. `Registered` is not `已安装`; the view says so.
    pub(super) fn apply_import(
        &mut self,
        generation: u64,
        result: Result<RuntimeRegistration, UiError>,
    ) -> bool {
        if generation != self.generation {
            return false;
        }
        self.task = RuntimeTask::Idle;
        match result {
            Ok(registration) => {
                self.stage = RuntimeStage::Registered;
                self.registration = Some(registration);
                self.error = None;
            }
            Err(error) if error.code.as_ref() == "TAOVM_APP_CANCELLED" => {
                self.error = None;
            }
            Err(error) => self.error = Some(error),
        }
        true
    }

    /// Whether the current paths exactly match the approved inspection. This
    /// comparison is repeated at import time rather than trusting only a button's
    /// disabled state or an input subscription.
    pub(super) fn can_import(&self, source: &str, firmware: &str) -> bool {
        self.task == RuntimeTask::Idle
            && self
                .inspection
                .as_ref()
                .is_some_and(|inspection| inspection.approved)
            && self.inspected_source.as_deref().is_some_and(|inspected| {
                normalized_path_key(inspected) == normalized_path_key(source)
            })
            && self.inspected_firmware.as_deref().is_some_and(|inspected| {
                normalized_path_key(inspected) == normalized_path_key(firmware)
            })
    }

    /// Human status, including the explicit "not installed" boundary.
    pub(super) fn status_label(&self) -> &'static str {
        match self.task {
            RuntimeTask::Inspecting => "正在检查",
            RuntimeTask::Importing => "正在导入",
            RuntimeTask::Idle => self.stage.label(),
        }
    }
}

/// Lexically normalize a user path without filesystem access. The same normalized
/// value is sent to inspection and import, while the comparison key also handles
/// Windows case-insensitivity; symlink resolution remains the backend's job.
pub(super) fn normalize_source_path(value: &str) -> String {
    let mut normalized = PathBuf::new();
    for component in Path::new(value.trim()).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() && !normalized.has_root() {
                    normalized.push(component.as_os_str());
                }
            }
            _ => normalized.push(component.as_os_str()),
        }
    }
    normalized.to_string_lossy().into_owned()
}

/// Comparison key for approval binding. No filesystem canonicalization is done
/// on the UI thread, and non-Windows paths remain case-sensitive.
fn normalized_path_key(value: &str) -> String {
    let normalized = normalize_source_path(value);
    #[cfg(windows)]
    {
        normalized.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        normalized
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_application::runtime::RuntimeFirmware;

    /// Build the smallest approved inspection needed by the state tests.
    fn inspection(source: &str) -> RuntimeInspection {
        RuntimeInspection {
            source: source.to_owned(),
            kind: "stambha".to_owned(),
            version: "preview.3".to_owned(),
            commit: "preview.3".to_owned(),
            full_commit: "preview.3-commit".to_owned(),
            runtime_api: "1".to_owned(),
            manifest_sha256: "manifest".to_owned(),
            engine_sha256: "engine".to_owned(),
            engine_path: "qemu".to_owned(),
            firmware: RuntimeFirmware {
                stambha_efi: "efi".to_owned(),
                edk2_code: "code".to_owned(),
                edk2_vars: "vars".to_owned(),
                official_efi: true,
            },
            verified_files: 1,
            total_bytes: 1,
            warnings: Vec::new(),
            approved: true,
            notes: Vec::new(),
        }
    }

    /// A stale inspection result must be ignored after a new import starts.
    #[test]
    fn stale_inspection_does_not_overwrite_import_generation() {
        let mut state = RuntimeSetupState::default();
        let stale = state.begin_inspect();
        let fresh = state.begin_import();
        assert_ne!(stale, fresh);
        assert!(!state.apply_inspection(
            stale,
            "D:\\runtime-a".to_owned(),
            String::new(),
            Err(UiError::new("X", "stale", None::<&str>)),
        ));
        assert!(state.task == RuntimeTask::Importing);
    }

    /// Editing directory A after its approval must not leave import available for
    /// directory B (or for A with different firmware). Normalization is shared by
    /// inspection and the final action-boundary comparison.
    #[test]
    fn editing_source_invalidates_approval_for_another_directory() {
        let mut state = RuntimeSetupState::default();
        let source_a = normalize_source_path(" D:\\runtime-a\\.\\ ");
        let firmware = normalize_source_path(" D:\\firmware\\stambha.efi ");
        let generation = state.begin_inspect();
        assert!(state.apply_inspection(
            generation,
            source_a.clone(),
            firmware.clone(),
            Ok(inspection(&source_a)),
        ));
        assert!(state.can_import(&source_a, &firmware));

        assert!(state.invalidate_on_input_event(&InputEvent::Change));

        assert!(!state.can_import("D:\\runtime-b", &firmware));
        assert!(!state.can_import(&source_a, &firmware));
        assert!(!state.can_import(&source_a, "D:\\firmware\\other.efi"));
        assert_eq!(normalize_source_path("D:\\a\\.\\b\\..\\c"), "D:\\a\\c");
    }

    /// Editing while inspection is in flight invalidates its generation and
    /// approval immediately; the late success cannot make a new directory importable.
    #[test]
    fn editing_during_inspection_rejects_the_late_result() {
        let mut state = RuntimeSetupState::default();
        let stale = state.begin_inspect();
        assert!(state.invalidate_on_input_event(&InputEvent::Change));
        assert_eq!(state.task, RuntimeTask::Idle);
        assert!(!state.apply_inspection(
            stale,
            "D:\\runtime-a".to_owned(),
            String::new(),
            Ok(inspection("D:\\runtime-a")),
        ));
        assert!(!state.can_import("D:\\runtime-b", ""));
        assert!(state.inspection.is_none());
    }

    /// Cancelling a fresh inspection cannot leave the previous approval's stage
    /// or import permission behind after the old inspection was cleared.
    #[test]
    fn cancelled_reinspection_clears_stale_checked_state() {
        let mut state = RuntimeSetupState::default();
        let source = normalize_source_path("D:\\runtime-a");
        let approved = state.begin_inspect();
        assert!(state.apply_inspection(
            approved,
            source.clone(),
            String::new(),
            Ok(inspection(&source)),
        ));
        assert_eq!(state.stage, RuntimeStage::Checked);

        let cancelled = state.begin_inspect();
        assert!(state.apply_inspection(
            cancelled,
            source.clone(),
            String::new(),
            Err(UiError::new(
                "TAOVM_APP_CANCELLED",
                "cancelled",
                None::<String>,
            )),
        ));

        assert_eq!(state.stage, RuntimeStage::NotChecked);
        assert!(!state.can_import(&source, ""));
        assert!(state.inspection.is_none());
    }

    /// A firmware-only edit also revokes an otherwise unchanged directory approval.
    #[test]
    fn firmware_change_invalidates_directory_approval() {
        let mut state = RuntimeSetupState::default();
        let source = normalize_source_path("D:\\runtime-a");
        let firmware = normalize_source_path("D:\\firmware\\stambha.efi");
        let generation = state.begin_inspect();
        assert!(state.apply_inspection(
            generation,
            source.clone(),
            firmware.clone(),
            Ok(inspection(&source)),
        ));
        assert!(state.can_import(&source, &firmware));

        assert!(state.invalidate_on_input_event(&InputEvent::Change));

        assert!(!state.can_import(&source, &firmware));
        assert!(!state.can_import(&source, "D:\\firmware\\other.efi"));
    }

    /// The stage label never claims an installation.
    #[test]
    fn registered_is_not_installed() {
        let state = RuntimeSetupState {
            stage: RuntimeStage::Registered,
            ..RuntimeSetupState::default()
        };
        assert_eq!(state.status_label(), "已注册");
        assert_ne!(state.status_label(), "已安装");
    }
}
