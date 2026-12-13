// @author kongweiguang

//! Machine-page installation and restore readiness.
//!
//! The view reads status from the backend and renders it; it never hashes a
//! file, opens a machine directory or starts a process. Runtime binding is
//! explicit: an existing lock is shown, never replaced from this page. The
//! restore buttons call real P09 preflight/prepare use cases, and a passing
//! preflight is still labeled "未安装".

use super::Workbench;
use crate::error::UiError;
use ::gpui::AppContext;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU8, AtomicU64, Ordering},
};
use std::time::Duration;
use taovm_application::CancelToken;
use taovm_application::restore::{
    RestoreMode, RestorePreflightRequest, RestorePreflightResult, RestorePreparationStatus,
    RestorePrepareObserver, RestorePreparePhase, RestorePrepareResult,
};
use taovm_application::runtime::{DisklessCheckResult, MachineRuntimeStatus, RuntimeRegistration};
use taovm_domain::MachineId;

/// Lock-free prepare progress shared by the worker and the view. The observer
/// runs on the worker between bounded reads; the view polls a consistent pair.
#[derive(Debug, Default)]
pub(super) struct PrepareProgressSnapshot {
    phase: AtomicU8,
    processed: AtomicU64,
    total: AtomicU64,
}

impl PrepareProgressSnapshot {
    /// Read the current phase and byte counts. `total == 0` means unknown.
    pub(super) fn snapshot(&self) -> (RestorePreparePhase, u64, Option<u64>) {
        let phase = match self.phase.load(Ordering::Relaxed) {
            1 => RestorePreparePhase::VerifyingRuntime,
            2 => RestorePreparePhase::CreatingRecovery,
            _ => RestorePreparePhase::VerifyingIpsw,
        };
        let total = self.total.load(Ordering::Relaxed);
        (
            phase,
            self.processed.load(Ordering::Relaxed),
            (total > 0).then_some(total),
        )
    }
}

impl RestorePrepareObserver for PrepareProgressSnapshot {
    fn observe(&self, phase: RestorePreparePhase, processed: u64, total: Option<u64>) {
        let code = match phase {
            RestorePreparePhase::VerifyingIpsw => 0,
            RestorePreparePhase::VerifyingRuntime => 1,
            RestorePreparePhase::CreatingRecovery => 2,
        };
        self.phase.store(code, Ordering::Relaxed);
        self.processed.store(processed, Ordering::Relaxed);
        self.total.store(total.unwrap_or(0), Ordering::Relaxed);
    }
}

/// Lifecycle for one background task. Cancellation is a request until the
/// worker returns; the view must not claim it already stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TaskStatus {
    Idle,
    Running,
    Ready,
    Failed,
    Cancelled,
}

/// One asynchronous action's state. The generic value is the last successful
/// result; a new run keeps it only for the diskless/preflight cards where the
/// previous result is explicitly labeled as stale elsewhere.
#[derive(Debug)]
pub(super) struct Task<T> {
    pub status: TaskStatus,
    pub value: Option<T>,
    pub error: Option<UiError>,
    pub cancel: Option<CancelToken>,
    pub cancel_requested: bool,
    pub generation: u64,
}

impl<T> Default for Task<T> {
    fn default() -> Self {
        Self {
            status: TaskStatus::Idle,
            value: None,
            error: None,
            cancel: None,
            cancel_requested: false,
            generation: 0,
        }
    }
}

impl<T> Task<T> {
    /// Start a new generation and keep the previous value for context. The
    /// caller renders "正在..." next to it instead of pretending the old result
    /// is current.
    pub(super) fn begin(&mut self, cancel: CancelToken) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.status = TaskStatus::Running;
        self.error = None;
        self.cancel = Some(cancel);
        self.cancel_requested = false;
        self.generation
    }

    /// Apply a worker result for this generation.
    pub(super) fn apply(&mut self, generation: u64, result: Result<T, UiError>) -> bool {
        if generation != self.generation {
            return false;
        }
        self.cancel = None;
        self.cancel_requested = false;
        match result {
            Ok(value) => {
                self.value = Some(value);
                self.error = None;
                self.status = TaskStatus::Ready;
            }
            Err(error) if error.code.as_ref() == "TAOVM_APP_CANCELLED" => {
                self.error = None;
                self.status = TaskStatus::Cancelled;
            }
            Err(error) => {
                self.error = Some(error);
                self.status = TaskStatus::Failed;
            }
        }
        true
    }

    /// Ask the worker to stop. Repeated clicks do nothing.
    pub(super) fn request_cancel(&mut self) -> bool {
        if self.status != TaskStatus::Running || self.cancel_requested {
            return false;
        }
        if let Some(cancel) = &self.cancel {
            cancel.cancel();
            self.cancel_requested = true;
            return true;
        }
        false
    }
}

/// Everything the machine overview needs for installation readiness.
#[derive(Debug, Default)]
pub(super) struct InstallationPanel {
    pub runtime_status: Option<MachineRuntimeStatus>,
    pub runtime_status_for: Option<MachineId>,
    pub runtime_loading: bool,
    pub runtime_error: Option<UiError>,
    pub runtime_generation: u64,
    pub registered: Option<Vec<RuntimeRegistration>>,
    pub registered_loading: bool,
    pub registered_attempted: bool,
    pub registered_error: Option<UiError>,
    pub bind_open: bool,
    pub use_user_firmware: bool,
    pub mode: Option<RestoreMode>,
    /// Technical hashes, backend notes and check lists stay collapsed by default.
    pub show_details: bool,
    pub preflight: Task<RestorePreflightResult>,
    pub prepare: Task<RestorePrepareResult>,
    pub prepare_progress: Option<Arc<PrepareProgressSnapshot>>,
    /// Read-only existing recovery state. Loaded once per selection so a
    /// preparation made before the workbench reopened is visible with its mode
    /// and stage instead of only a "directory exists" error.
    pub prepared: Task<RestorePreparationStatus>,
    pub diskless: Task<DisklessCheckResult>,
}

impl InstallationPanel {
    /// Drop per-machine results when the selection changes. Registered runtimes
    /// are global and stay cached.
    pub(super) fn select_machine(&mut self, id: MachineId) {
        if self.runtime_status_for == Some(id) {
            return;
        }
        self.runtime_status = None;
        self.runtime_status_for = Some(id);
        self.runtime_loading = false;
        self.runtime_error = None;
        self.bind_open = false;
        self.use_user_firmware = false;
        self.mode = None;
        self.show_details = false;
        self.preflight = Task::default();
        self.prepare = Task::default();
        self.prepare_progress = None;
        // Keep the generation monotonic across selections. The automatic
        // status read may still be in flight when the user switches machines;
        // resetting the counter to zero would let its late result match the new
        // machine's first request (generation 1).
        let prepared_generation = self.prepared.generation;
        self.prepared = Task {
            generation: prepared_generation,
            ..Task::default()
        };
        self.diskless = Task::default();
    }
}

impl Workbench {
    /// Load the machine's runtime status once per selection. Called from the
    /// mutable render path so the status refresh does not run inside a pure view
    /// function. Nothing is written.
    pub(super) fn ensure_installation_status(
        &mut self,
        machine: &taovm_domain::Machine,
        cx: &mut gpui::Context<Self>,
    ) {
        self.installation.select_machine(machine.id());
        if self.installation.prepared.status == TaskStatus::Idle
            && self.installation.prepared.value.is_none()
            && self.installation.prepared.error.is_none()
        {
            self.request_prepared_status(machine.id(), cx);
        }
        if self.installation.runtime_status.is_none()
            && !self.installation.runtime_loading
            && self.installation.runtime_error.is_none()
        {
            self.request_runtime_status(machine.id(), cx);
        }
        if self.installation.registered.is_none()
            && !self.installation.registered_loading
            && !self.installation.registered_attempted
        {
            self.request_registered_runtimes(cx);
        }
    }

    /// Read-only existing recovery status. It must be available even before the
    /// runtime status finishes, because it explains why a prepared machine no
    /// longer offers "准备恢复目录".
    fn request_prepared_status(&mut self, id: MachineId, cx: &mut gpui::Context<Self>) {
        if self.installation.prepared.status == TaskStatus::Running {
            return;
        }
        let generation = self.installation.prepared.begin(CancelToken::new());
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.restore_preparation(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this
                    .installation
                    .prepared
                    .apply(generation, result.map_err(UiError::from))
                {
                    // Adopt the persisted mode only when the user has not made an
                    // explicit choice in this session; the recovery directory is
                    // never rewritten by this read.
                    if let Some(status) = this.installation.prepared.value.as_ref()
                        && status.recovery_exists
                        && this.installation.mode.is_none()
                    {
                        this.installation.mode = status.mode;
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Explicit retry after a status read failed. The automatic path does not
    /// loop on an unreadable recovery directory.
    pub(super) fn retry_prepared_status(&mut self, cx: &mut gpui::Context<Self>) {
        let Some(machine) = self.selected_machine() else {
            return;
        };
        self.installation.prepared = Task::default();
        self.request_prepared_status(machine.id(), cx);
        cx.notify();
    }

    /// Spawn one status read. A generation makes a late result from the previous
    /// selection harmless.
    fn request_runtime_status(&mut self, id: MachineId, cx: &mut gpui::Context<Self>) {
        self.installation.runtime_generation = self.installation.runtime_generation.wrapping_add(1);
        let generation = self.installation.runtime_generation;
        self.installation.runtime_loading = true;
        self.installation.runtime_error = None;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.machine_runtime_status(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.installation.runtime_generation != generation {
                    return;
                }
                this.installation.runtime_loading = false;
                match result {
                    Ok(status) => this.installation.runtime_status = Some(status),
                    Err(error) => this.installation.runtime_error = Some(UiError::from(error)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Registered runtimes for the bind list. The list is small and read once.
    fn request_registered_runtimes(&mut self, cx: &mut gpui::Context<Self>) {
        if self.installation.registered_attempted {
            return;
        }
        self.installation.registered_loading = true;
        self.installation.registered_attempted = true;
        self.installation.registered_error = None;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.registered_runtimes() })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.installation.registered_loading = false;
                match result {
                    Ok(list) => this.installation.registered = Some(list),
                    Err(error) => this.installation.registered_error = Some(UiError::from(error)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Explicit retry after a status read failed. The automatic path stops on
    /// error so a broken database cannot create a render/request loop.
    pub(super) fn retry_runtime_status(&mut self, cx: &mut gpui::Context<Self>) {
        let Some(machine) = self.selected_machine() else {
            return;
        };
        self.installation.runtime_error = None;
        self.installation.runtime_status = None;
        self.request_runtime_status(machine.id(), cx);
        cx.notify();
    }

    /// Explicit retry for the registered-runtime list.
    pub(super) fn retry_registered_runtimes(&mut self, cx: &mut gpui::Context<Self>) {
        self.installation.registered_attempted = false;
        self.installation.registered_error = None;
        self.request_registered_runtimes(cx);
        cx.notify();
    }

    /// Bind a registered runtime to the selected machine. No rebind path is
    /// offered: an existing lock is shown as final for this phase.
    pub(super) fn bind_runtime(
        &mut self,
        machine: &taovm_domain::Machine,
        runtime_id: taovm_domain::RuntimeId,
        cx: &mut gpui::Context<Self>,
    ) {
        if self.busy.is_some() {
            return;
        }
        let user_firmware = if self.installation.use_user_firmware {
            let request = cx.global::<crate::settings::HostProbeInputs>().0.clone();
            match request.firmware_paths.first() {
                Some(path) if !path.trim().is_empty() => Some(path.clone()),
                _ => {
                    self.installation.runtime_error = Some(UiError::new(
                        "TAOVM_UI_FIRMWARE_PATH",
                        "启用 AMD wire3 样本前，请先在设置 → 运行环境填写固件文件",
                        Some("TaoVM 只按哈希记录已知样本，不会复制或替换它"),
                    ));
                    cx.notify();
                    return;
                }
            }
        } else {
            None
        };
        let backend = self.backend.clone();
        let id = machine.id();
        let revision = machine.revision();
        self.busy = Some(super::BusyKind::Mutation);
        self.installation.bind_open = false;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    backend.bind_machine_runtime(id, revision, runtime_id, user_firmware, false)
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                match result {
                    Ok(_) => {
                        this.installation.runtime_status = None;
                        this.reload_machines(cx, Some(id));
                        this.show_toast("已绑定运行环境；系统仍未安装", super::ToastKind::Info, cx);
                    }
                    Err(error) => {
                        this.installation.runtime_error = Some(UiError::from(error));
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Diskless QMP check on the approved staged runtime. Cancellation is passed
    /// all the way to the probe; the UI waits for `cleaned_up`.
    pub(super) fn start_diskless_check(
        &mut self,
        machine: &taovm_domain::Machine,
        cx: &mut gpui::Context<Self>,
    ) {
        if self.installation.diskless.status == TaskStatus::Running {
            return;
        }
        let id = machine.id();
        let backend = self.backend.clone();
        let cancel = CancelToken::new();
        let generation = self.installation.diskless.begin(cancel.clone());
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.run_diskless_qmp_check(id, &cancel) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this
                    .installation
                    .diskless
                    .apply(generation, result.map_err(UiError::from))
                {
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    /// Read-only restore preflight for the selected mode.
    pub(super) fn start_restore_preflight(
        &mut self,
        machine: &taovm_domain::Machine,
        cx: &mut gpui::Context<Self>,
    ) {
        let Some(mode) = self.installation.mode else {
            return;
        };
        if self.installation.preflight.status == TaskStatus::Running {
            return;
        }
        let request = RestorePreflightRequest {
            machine_id: machine.id(),
            mode,
        };
        let backend = self.backend.clone();
        let cancel = CancelToken::new();
        self.installation.preflight.value = None;
        let generation = self.installation.preflight.begin(cancel.clone());
        self.installation.prepare = Task::default();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.restore_preflight(request, &cancel) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this
                    .installation
                    .preflight
                    .apply(generation, result.map_err(UiError::from))
                {
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    /// Create P09's recovery directory after a passing preflight. This is not an
    /// install and not a media build; the button label says so.
    pub(super) fn start_prepare_restore(
        &mut self,
        machine: &taovm_domain::Machine,
        cx: &mut gpui::Context<Self>,
    ) {
        let Some(mode) = self.installation.mode else {
            return;
        };
        let allowed = self
            .installation
            .preflight
            .value
            .as_ref()
            .is_some_and(|value| value.prepare_allowed);
        if !allowed || self.installation.prepare.status == TaskStatus::Running {
            return;
        }
        let request = RestorePreflightRequest {
            machine_id: machine.id(),
            mode,
        };
        let machine_id = machine.id();
        let backend = self.backend.clone();
        let cancel = CancelToken::new();
        self.installation.prepare.value = None;
        let generation = self.installation.prepare.begin(cancel.clone());
        let progress = Arc::new(PrepareProgressSnapshot::default());
        self.installation.prepare_progress = Some(progress.clone());
        let slot: Arc<
            Mutex<Option<Result<RestorePrepareResult, taovm_application::ServiceError>>>,
        > = Arc::new(Mutex::new(None));
        let worker_slot = slot.clone();
        cx.spawn(async move |this, cx| {
            let observer: Arc<dyn RestorePrepareObserver> = progress.clone();
            cx.background_spawn(async move {
                let result = backend.prepare_restore(request, &cancel, observer);
                *worker_slot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(result);
            })
            .detach();
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(120))
                    .await;
                let finished = slot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();
                let keep_running = this
                    .update(cx, |this, cx| match finished {
                        Some(result) => {
                            this.installation.prepare_progress = None;
                            if this
                                .installation
                                .prepare
                                .apply(generation, result.map_err(UiError::from))
                            {
                                // The recovery directory may now exist; re-read it
                                // so the visible state is the persisted one, not a
                                // locally assembled copy.
                                this.request_prepared_status(machine_id, cx);
                                cx.notify();
                            }
                            false
                        }
                        None => {
                            cx.notify();
                            true
                        }
                    })
                    .unwrap_or(false);
                if !keep_running {
                    break;
                }
            }
        })
        .detach();
        cx.notify();
    }

    /// Cancel one of the three real tasks.
    pub(super) fn cancel_installation_task(
        &mut self,
        which: InstallationTask,
        cx: &mut gpui::Context<Self>,
    ) {
        let changed = match which {
            InstallationTask::Diskless => self.installation.diskless.request_cancel(),
            InstallationTask::Preflight => self.installation.preflight.request_cancel(),
            InstallationTask::Prepare => {
                // Once the publish phase starts, recovery is atomic; a cancel
                // click is not accepted here. The manager reports a late request
                // on the returned result instead of silently deleting files.
                let publishing = self
                    .installation
                    .prepare_progress
                    .as_ref()
                    .is_some_and(|snapshot| !snapshot.snapshot().0.cancellable());
                if publishing {
                    false
                } else {
                    self.installation.prepare.request_cancel()
                }
            }
        };
        if changed {
            cx.notify();
        }
    }
}

/// Which task a cancel button targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InstallationTask {
    Diskless,
    Preflight,
    Prepare,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A late result from a previous run must not overwrite the current task.
    #[test]
    fn stale_task_result_is_ignored() {
        let mut task: Task<u32> = Task::default();
        let first = task.begin(CancelToken::new());
        let second = task.begin(CancelToken::new());
        assert!(!task.apply(first, Ok(1)));
        assert!(task.apply(second, Ok(2)));
        assert_eq!(task.value, Some(2));
    }

    /// A selection change clears per-machine results but keeps registered
    /// runtimes, which are global.
    #[test]
    fn selection_change_resets_machine_results() {
        let first = MachineId::new_v4();
        let second = MachineId::new_v4();
        let mut panel = InstallationPanel {
            registered: Some(Vec::new()),
            ..InstallationPanel::default()
        };
        panel.select_machine(first);
        panel.diskless.status = TaskStatus::Ready;
        panel.select_machine(second);
        assert_eq!(panel.diskless.status, TaskStatus::Idle);
        assert!(panel.registered.is_some());
    }

    /// The automatic prepared-status read can outlive a selection change. Its
    /// generation must stay monotonic so a late result cannot be applied to the
    /// next machine.
    #[test]
    fn prepared_status_generation_survives_selection_change() {
        let first = MachineId::new_v4();
        let second = MachineId::new_v4();
        let mut panel = InstallationPanel::default();
        panel.select_machine(first);
        let stale = panel.prepared.begin(CancelToken::new());
        panel.select_machine(second);
        let fresh = panel.prepared.begin(CancelToken::new());
        assert!(fresh > stale);
        assert!(!panel.prepared.apply(
            stale,
            Ok(taovm_application::RestorePreparationStatus::absent(second))
        ));
    }
}
