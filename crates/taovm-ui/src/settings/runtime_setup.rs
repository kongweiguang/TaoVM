// @author kongweiguang

//! Presentation state for Stambha runtime inspection and import.
//!
//! The view never touches the filesystem: it hands an explicit directory to the
//! background executor and applies the result here. Inspection and import are
//! separate generations, so a late inspection cannot overwrite a completed
//! import. The two operations are not cancellable: inspection hashes a bounded
//! package and import must finish its copy before registering.

use crate::error::UiError;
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
        }
    }
}

impl RuntimeSetupState {
    /// Start one inspection. A previous registration stays visible until the new
    /// inspection replaces it, so a refresh does not make the page look uninstalled.
    pub(super) fn begin_inspect(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.task = RuntimeTask::Inspecting;
        self.error = None;
        self.generation
    }

    /// Apply an inspection result. Success sets `Checked`; a non-approved package
    /// is still a successful read, but the view must not offer import.
    pub(super) fn apply_inspection(
        &mut self,
        generation: u64,
        result: Result<RuntimeInspection, UiError>,
    ) -> bool {
        if generation != self.generation {
            return false;
        }
        self.task = RuntimeTask::Idle;
        match result {
            Ok(inspection) => {
                self.stage = if inspection.approved {
                    RuntimeStage::Checked
                } else {
                    RuntimeStage::NotChecked
                };
                self.inspection = Some(inspection);
                self.error = None;
            }
            Err(error) if error.code.as_ref() == "TAOVM_APP_CANCELLED" => {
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

    /// Start an import. The caller must have an approved inspection.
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

    /// Whether the import action is allowed right now.
    pub(super) fn can_import(&self) -> bool {
        self.task == RuntimeTask::Idle
            && self
                .inspection
                .as_ref()
                .is_some_and(|inspection| inspection.approved)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A stale inspection result must be ignored after a new import starts.
    #[test]
    fn stale_inspection_does_not_overwrite_import_generation() {
        let mut state = RuntimeSetupState::default();
        let stale = state.begin_inspect();
        let fresh = state.begin_import();
        assert_ne!(stale, fresh);
        assert!(!state.apply_inspection(stale, Err(UiError::new("X", "stale", None::<&str>)),));
        assert!(state.task == RuntimeTask::Importing);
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
