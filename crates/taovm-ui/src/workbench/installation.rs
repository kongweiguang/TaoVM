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
use taovm_application::install::{
    InstallConsent, RestoreInstallObserver, RestoreInstallProgress, RestoreInstallRequest,
    RestoreInstallResult, RestoreInstallStatus, RestoreRetryOffer,
};
use taovm_application::restore::{
    RestoreMode, RestorePreflightRequest, RestorePreflightResult, RestorePreparationState,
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

/// 三项介质确认的界面草稿。只有用户在本次页面逐一勾选后才构造真实
/// [`InstallConsent`]；切换机器或重新预检会清空，避免继承上一次授权。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct ConsentDraft {
    pub apple_terms: bool,
    pub network_signing: bool,
    pub trusted_source: bool,
}

impl ConsentDraft {
    /// 三项都勾选才允许点击开始；与 `missing` 共享同一判定，避免两处组合
    /// 条件漂移。后端仍会再次校验。
    pub(super) fn all(self) -> bool {
        self.missing().is_empty()
    }

    /// 当前尚未确认的项目，供界面明确提示禁用原因，避免静默失败。
    pub(super) fn missing(self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if !self.apple_terms {
            missing.push("Apple 授权与条款");
        }
        if !self.network_signing {
            missing.push("联网使用签名服务");
        }
        if !self.trusted_source {
            missing.push("IPSW 与运行环境来源可信");
        }
        missing
    }

    /// 转成应用层值；未齐时也保留真实布尔值，便于后端给出明确拒绝而不是
    /// 让界面吞掉请求。
    pub(super) fn consent(self) -> InstallConsent {
        InstallConsent::new(self.apple_terms, self.network_signing, self.trusted_source)
    }
}

/// 后台安装的轻量进度快照。observer 在 worker 上更新；视图轮询它而不等待
/// 磁盘/哈希。使用 Mutex 保存一个短结构，避免多字段原子量的撕裂。
#[derive(Debug, Default)]
pub(super) struct InstallProgressSnapshot {
    latest: Mutex<Option<RestoreInstallProgress>>,
}

impl InstallProgressSnapshot {
    /// 读取当前进度；没有观察时返回 None，界面显示阶段兜底文案。
    pub(super) fn snapshot(&self) -> Option<RestoreInstallProgress> {
        self.latest
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl RestoreInstallObserver for InstallProgressSnapshot {
    fn observe(&self, progress: RestoreInstallProgress) {
        *self
            .latest
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(progress);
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

/// Per-machine installation view. Keeping one entry per machine prevents a
/// completion from A from being applied to the currently selected B, and keeps
/// A's progress/cancel handle alive after switching away.
#[derive(Debug, Default)]
pub(super) struct MachineInstallView {
    pub status: Task<RestoreInstallStatus>,
    pub install: Task<RestoreInstallResult>,
    pub progress: Option<Arc<InstallProgressSnapshot>>,
    pub mode: Option<RestoreMode>,
    pub preflight: Task<RestorePreflightResult>,
    pub prepare: Task<RestorePrepareResult>,
    pub prepare_progress: Option<Arc<PrepareProgressSnapshot>>,
    pub diskless: Task<DisklessCheckResult>,
    pub consent: ConsentDraft,
    /// 已确认的重试提议（含准备修订、阶段、尝试号）。状态刷新、切机、
    /// 运行时变化或新目标都会清空；不能把上次勾选用到新尝试上。
    pub retry_confirmed_for: Option<RestoreRetryOffer>,
    pub abandon: Task<RestoreInstallStatus>,
    pub abandon_confirmed: bool,
}

/// Everything the machine overview needs for installation readiness.
#[derive(Debug, Default)]
pub(super) struct InstallationPanel {
    pub selected: Option<MachineId>,
    pub sessions: std::collections::HashMap<MachineId, MachineInstallView>,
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
    /// Technical hashes, backend notes and check lists stay collapsed by default.
    pub show_details: bool,
}

impl InstallationPanel {
    /// 取/建一台机器的安装视图；切换机器不会删除已有任务。
    pub(super) fn ensure_view(&mut self, id: MachineId) -> &mut MachineInstallView {
        self.sessions.entry(id).or_default()
    }

    /// 当前选中机器的安装视图；没有选择时为 None。
    pub(super) fn current_view(&self) -> Option<&MachineInstallView> {
        self.selected.and_then(|id| self.sessions.get(&id))
    }

    /// 当前选中机器的可变视图。
    pub(super) fn current_view_mut(&mut self) -> Option<&mut MachineInstallView> {
        let id = self.selected?;
        self.sessions.get_mut(&id)
    }

    /// 指定机器的只读视图。
    pub(super) fn view(&self, id: MachineId) -> Option<&MachineInstallView> {
        self.sessions.get(&id)
    }

    /// 任一机器的预检/准备/无盘/安装/放弃任务是否仍在运行；关窗保护不能
    /// 依赖当前选中。
    pub(super) fn any_work_running(&self) -> bool {
        self.sessions.values().any(|view| {
            view.install.status == TaskStatus::Running
                || view.abandon.status == TaskStatus::Running
                || view.preflight.status == TaskStatus::Running
                || view.prepare.status == TaskStatus::Running
                || view.diskless.status == TaskStatus::Running
        })
    }

    /// 当前机器的恢复模式。
    pub(super) fn current_mode(&self) -> Option<RestoreMode> {
        self.current_view()?.mode
    }

    /// 当前机器的预检任务。
    pub(super) fn current_preflight(&self) -> Option<&Task<RestorePreflightResult>> {
        Some(&self.current_view()?.preflight)
    }

    /// 当前机器的准备任务。
    pub(super) fn current_prepare(&self) -> Option<&Task<RestorePrepareResult>> {
        Some(&self.current_view()?.prepare)
    }

    /// 当前机器的准备进度。
    pub(super) fn current_prepare_progress(&self) -> Option<&Arc<PrepareProgressSnapshot>> {
        self.current_view()?.prepare_progress.as_ref()
    }

    /// 当前机器的无盘检查任务。
    pub(super) fn current_diskless(&self) -> Option<&Task<DisklessCheckResult>> {
        Some(&self.current_view()?.diskless)
    }

    /// 当前机器的状态任务；没有选择时为 None。
    pub(super) fn current_status(&self) -> Option<&Task<RestoreInstallStatus>> {
        Some(&self.current_view()?.status)
    }

    /// 当前机器的安装结果任务。
    pub(super) fn current_install(&self) -> Option<&Task<RestoreInstallResult>> {
        Some(&self.current_view()?.install)
    }

    /// 当前机器的进度快照。
    pub(super) fn current_progress(&self) -> Option<&Arc<InstallProgressSnapshot>> {
        self.current_view()?.progress.as_ref()
    }

    /// 当前机器的授权草稿。
    pub(super) fn current_consent(&self) -> ConsentDraft {
        self.current_view()
            .map(|view| view.consent)
            .unwrap_or_default()
    }

    /// 当前机器是否已对“这一份具体重试提议”做过二次确认。
    pub(super) fn current_retry_confirmed(&self, offer: RestoreRetryOffer) -> bool {
        self.current_view()
            .and_then(|view| view.retry_confirmed_for)
            .is_some_and(|confirmed| confirmed == offer)
    }

    /// 当前机器的放弃启动确认。
    pub(super) fn current_abandon_confirmed(&self) -> bool {
        self.current_view()
            .is_some_and(|view| view.abandon_confirmed)
    }
}

impl InstallationPanel {
    /// Drop per-selection diagnostics when the selection changes. Registered
    /// runtimes and per-machine installation tasks stay alive; switching away must
    /// not lose A's background task or let A write into B's card.
    pub(super) fn select_machine(&mut self, id: MachineId) {
        if self.runtime_status_for == Some(id) {
            self.selected = Some(id);
            return;
        }
        // Leaving a machine clears its one-shot confirmations immediately; a
        // background result may still finish, but a stale checkbox cannot be
        // reused when the user returns.
        if let Some(previous) = self.selected
            && previous != id
            && let Some(view) = self.sessions.get_mut(&previous)
        {
            view.consent = ConsentDraft::default();
            view.retry_confirmed_for = None;
            view.abandon_confirmed = false;
        }
        self.selected = Some(id);
        self.runtime_status = None;
        self.runtime_status_for = Some(id);
        self.runtime_loading = false;
        self.runtime_error = None;
        self.bind_open = false;
        self.use_user_firmware = false;
        self.show_details = false;
        let view = self.ensure_view(id);
        // Restore the per-machine mode and in-flight tasks; a running preflight,
        // prepare or diskless check must survive A -> B -> A.
        view.consent = ConsentDraft::default();
        view.retry_confirmed_for = None;
        view.abandon_confirmed = false;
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
        if !super::macos_installation_only(machine.spec().guest.family) {
            // Do not read P09 recovery or Stambha runtime status for Linux/Windows:
            // P04 binding validation is macOS-only and would surface a red
            // "P09 only adopts macOS ARM64 machines" error in an unrelated card.
            self.installation.runtime_loading = false;
            self.installation.runtime_error = None;
            self.installation.runtime_status = None;
            return;
        }
        let status_idle = self.installation.view(machine.id()).is_none_or(|view| {
            view.status.status == TaskStatus::Idle
                && view.status.value.is_none()
                && view.status.error.is_none()
        });
        if status_idle {
            self.request_restore_status(machine.id(), cx);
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

    /// Read-only single recovery status. It must be available even before the
    /// runtime status finishes, because it explains why a prepared machine no
    /// longer offers "准备恢复目录".
    fn request_restore_status(&mut self, id: MachineId, cx: &mut gpui::Context<Self>) {
        if self
            .installation
            .view(id)
            .is_some_and(|view| view.status.status == TaskStatus::Running)
        {
            return;
        }
        let generation = {
            let view = self.installation.ensure_view(id);
            // 刷新状态开始即作废旧授权/重试与放弃批准；即使读取失败，旧确认
            // 也不能在目标可能已变化时继续使用。
            view.consent = ConsentDraft::default();
            view.retry_confirmed_for = None;
            view.abandon_confirmed = false;
            view.status.begin(CancelToken::new())
        };
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.restore_install_status(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                let Some(view) = this.installation.sessions.get_mut(&id) else {
                    return;
                };
                if !view.status.apply(generation, result.map_err(UiError::from)) {
                    return;
                }
                // A refreshed status invalidates one-shot confirmations; the
                // user must re-check the currently displayed values.
                view.consent = ConsentDraft::default();
                view.retry_confirmed_for = None;
                view.abandon_confirmed = false;
                let persisted_mode = view
                    .status
                    .value
                    .as_ref()
                    .filter(|status| status.recovery_exists)
                    .and_then(|status| status.mode);
                if view.mode.is_none() {
                    view.mode = persisted_mode;
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Explicit retry after a status read failed. The automatic path does not
    /// loop on an unreadable recovery directory.
    pub(super) fn retry_restore_status(&mut self, cx: &mut gpui::Context<Self>) {
        let Some(machine) = self.selected_machine() else {
            return;
        };
        if let Some(view) = self.installation.sessions.get_mut(&machine.id()) {
            view.status = Task::default();
            view.consent = ConsentDraft::default();
            view.retry_confirmed_for = None;
            view.abandon_confirmed = false;
        }
        self.request_restore_status(machine.id(), cx);
        cx.notify();
    }

    /// Spawn one status read. A generation makes a late result from the previous
    /// selection harmless.
    fn request_runtime_status(&mut self, id: MachineId, cx: &mut gpui::Context<Self>) {
        self.installation.runtime_generation = self.installation.runtime_generation.wrapping_add(1);
        let generation = self.installation.runtime_generation;
        self.installation.runtime_loading = true;
        self.installation.runtime_error = None;
        if self.installation.runtime_status_for == Some(id)
            && let Some(view) = self.installation.sessions.get_mut(&id)
        {
            // Runtime facts are being re-read; old consent/retry/abandon approvals
            // must not survive a possible runtime change.
            view.consent = ConsentDraft::default();
            view.retry_confirmed_for = None;
            view.abandon_confirmed = false;
        }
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
                        if let Some(view) = this.installation.sessions.get_mut(&id) {
                            // 运行时绑定改变后，之前的确认与旧恢复状态都不能复用。
                            view.consent = ConsentDraft::default();
                            view.retry_confirmed_for = None;
                            view.abandon_confirmed = false;
                            view.status = Task::default();
                        }
                        this.reload_machines(cx, Some(id));
                        this.request_restore_status(id, cx);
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
        if self
            .installation
            .view(machine.id())
            .is_some_and(|view| view.diskless.status == TaskStatus::Running)
        {
            return;
        }
        let id = machine.id();
        let backend = self.backend.clone();
        let cancel = CancelToken::new();
        let generation = self
            .installation
            .ensure_view(id)
            .diskless
            .begin(cancel.clone());
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.run_diskless_qmp_check(id, &cancel) })
                .await;
            let _ = this.update(cx, |this, cx| {
                let applied = this.installation.sessions.get_mut(&id).is_some_and(|view| {
                    view.diskless
                        .apply(generation, result.map_err(UiError::from))
                });
                if applied {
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
        let machine_id = machine.id();
        let Some(mode) = self
            .installation
            .view(machine_id)
            .and_then(|view| view.mode)
        else {
            return;
        };
        if self.installation.view(machine_id).is_some_and(|view| {
            view.preflight.status == TaskStatus::Running
                || view.prepare.status == TaskStatus::Running
        }) {
            return;
        }
        let request = RestorePreflightRequest { machine_id, mode };
        let backend = self.backend.clone();
        let cancel = CancelToken::new();
        let generation = {
            let view = self.installation.ensure_view(machine_id);
            view.preflight.value = None;
            view.prepare = Task::default();
            view.prepare_progress = None;
            view.preflight.begin(cancel.clone())
        };
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.restore_preflight(request, &cancel) })
                .await;
            let _ = this.update(cx, |this, cx| {
                let applied = this
                    .installation
                    .sessions
                    .get_mut(&machine_id)
                    .is_some_and(|view| {
                        view.preflight
                            .apply(generation, result.map_err(UiError::from))
                    });
                if applied {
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
        let machine_id = machine.id();
        let Some(view) = self.installation.view(machine_id) else {
            return;
        };
        let Some(mode) = view.mode else {
            return;
        };
        let allowed = view
            .preflight
            .value
            .as_ref()
            .is_some_and(|value| value.prepare_allowed);
        if !allowed
            || view.prepare.status == TaskStatus::Running
            || view.preflight.status == TaskStatus::Running
        {
            return;
        }
        let request = RestorePreflightRequest { machine_id, mode };
        let backend = self.backend.clone();
        let cancel = CancelToken::new();
        let progress = Arc::new(PrepareProgressSnapshot::default());
        let generation = {
            let view = self.installation.ensure_view(machine_id);
            view.prepare.value = None;
            view.prepare_progress = Some(progress.clone());
            view.prepare.begin(cancel.clone())
        };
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
                            let applied =
                                this.installation.sessions.get_mut(&machine_id).is_some_and(
                                    |view| {
                                        view.prepare_progress = None;
                                        view.prepare
                                            .apply(generation, result.map_err(UiError::from))
                                    },
                                );
                            if applied {
                                // The recovery directory may now exist; re-read it
                                // so the visible state is the persisted one, not a
                                // locally assembled copy. This is per-machine, so
                                // finishing A while B is selected still updates A.
                                this.request_restore_status(machine_id, cx);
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

    /// Start the background media + staged restore operation after the user has
    /// explicitly confirmed all three media items for this machine/mode.
    ///
    /// The confirmation is cleared as soon as the request is accepted: it is a
    /// single-use action for this run, not a saved setting. The manager still
    /// re-checks every gate immediately before writing/spawning.
    pub(super) fn start_restore_install(
        &mut self,
        machine: &taovm_domain::Machine,
        cx: &mut gpui::Context<Self>,
    ) {
        let machine_id = machine.id();
        let Some(view) = self.installation.view(machine_id) else {
            return;
        };
        let Some(mode) = view.mode else {
            return;
        };
        let Some(status) = view.status.value.clone() else {
            return;
        };
        if view.install.status == TaskStatus::Running {
            return;
        }
        if !status.recovery_exists || !status.may_launch || status.active {
            return;
        }
        if status.preparation_state != RestorePreparationState::Current {
            return;
        }
        if let Some(offer) = status.retry
            && view.retry_confirmed_for != Some(offer)
        {
            return;
        }
        let consent = view.consent.consent();
        if !consent.all_confirmed() {
            return;
        }
        let retry = status
            .retry
            .map(|offer| offer.confirmation(machine_id, mode));
        let request = RestoreInstallRequest::new(machine_id, mode, consent, retry);
        let backend = self.backend.clone();
        let cancel = CancelToken::new();
        let progress = Arc::new(InstallProgressSnapshot::default());
        let generation = {
            let view = self.installation.ensure_view(machine_id);
            view.install.value = None;
            view.install.error = None;
            view.progress = Some(progress.clone());
            view.consent = ConsentDraft::default();
            view.retry_confirmed_for = None;
            view.abandon_confirmed = false;
            view.install.begin(cancel.clone())
        };
        let slot: Arc<
            Mutex<Option<Result<RestoreInstallResult, taovm_application::ServiceError>>>,
        > = Arc::new(Mutex::new(None));
        let worker_slot = slot.clone();
        let worker_progress = progress.clone();
        cx.spawn(async move |this, cx| {
            cx.background_spawn(async move {
                let observer: Arc<dyn RestoreInstallObserver> = worker_progress;
                let result = backend.run_restore_install(request, &cancel, observer);
                *worker_slot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(result);
            })
            .detach();
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(150))
                    .await;
                let finished = slot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();
                let keep_running = this
                    .update(cx, |this, cx| match finished {
                        Some(result) => {
                            let applied =
                                this.installation.sessions.get_mut(&machine_id).is_some_and(
                                    |view| {
                                        view.progress = None;
                                        view.install
                                            .apply(generation, result.map_err(UiError::from))
                                    },
                                );
                            if applied {
                                // Refresh only the machine that finished; never the
                                // currently selected one unless it is the same id.
                                this.request_restore_status(machine_id, cx);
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

    /// 用户显式放弃无法证明的启动许可。与重试一样绑定当前展示的机器、模式、
    /// 准备修订与 permit；成功后直接采用返回的持久化状态。
    pub(super) fn abandon_restore_launch(
        &mut self,
        machine: &taovm_domain::Machine,
        cx: &mut gpui::Context<Self>,
    ) {
        let machine_id = machine.id();
        let Some(view) = self.installation.view(machine_id) else {
            return;
        };
        let Some(status) = view.status.value.as_ref() else {
            return;
        };
        let Some(pending) = status.pending_launch.as_ref() else {
            return;
        };
        let Some(revision) = status.preparation_revision else {
            return;
        };
        let Some(mode) = status.mode else {
            return;
        };
        if !pending.can_abandon || !view.abandon_confirmed {
            return;
        }
        let request = taovm_application::RestoreLaunchAbandonRequest {
            machine_id,
            mode,
            preparation_revision: revision,
            permit_id: pending.permit_id.clone(),
            confirmed: true,
        };
        let backend = self.backend.clone();
        let cancel = CancelToken::new();
        let generation = {
            let view = self.installation.ensure_view(machine_id);
            view.abandon_confirmed = false;
            view.abandon.begin(cancel.clone())
        };
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.abandon_restore_launch(request, &cancel) })
                .await;
            let _ = this.update(cx, |this, cx| {
                let Some(view) = this.installation.sessions.get_mut(&machine_id) else {
                    return;
                };
                if view
                    .abandon
                    .apply(generation, result.map_err(UiError::from))
                {
                    if let Some(status) = view.abandon.value.clone() {
                        view.status.value = Some(status);
                    }
                    view.consent = ConsentDraft::default();
                    view.retry_confirmed_for = None;
                    view.abandon_confirmed = false;
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    /// Cancel one of the real tasks. During restore the adapter records the
    // request, stops the child by handle and writes `Stopped`; the UI keeps the
    // task running until that write-back returns.
    pub(super) fn cancel_installation_task(
        &mut self,
        which: InstallationTask,
        cx: &mut gpui::Context<Self>,
    ) {
        let changed = match which {
            InstallationTask::Diskless => self
                .installation
                .current_view_mut()
                .is_some_and(|view| view.diskless.request_cancel()),
            InstallationTask::Preflight => self
                .installation
                .current_view_mut()
                .is_some_and(|view| view.preflight.request_cancel()),
            InstallationTask::Prepare => {
                let Some(view) = self.installation.current_view_mut() else {
                    return;
                };
                // Once the publish phase starts, recovery is atomic; a cancel
                // click is not accepted here. The manager reports a late request
                // on the returned result instead of silently deleting files.
                let publishing = view
                    .prepare_progress
                    .as_ref()
                    .is_some_and(|snapshot| !snapshot.snapshot().0.cancellable());
                !publishing && view.prepare.request_cancel()
            }
            InstallationTask::Install => self
                .installation
                .current_view_mut()
                .is_some_and(|view| view.install.request_cancel()),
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
    Install,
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

    /// 切换机器只清除当前选择态，不能删除另一台机器仍在运行的安装任务或状态。
    #[test]
    fn selection_change_keeps_per_machine_install_state() {
        let first = MachineId::new_v4();
        let second = MachineId::new_v4();
        let mut panel = InstallationPanel {
            registered: Some(Vec::new()),
            ..InstallationPanel::default()
        };
        panel.select_machine(first);
        panel.ensure_view(first).diskless.status = TaskStatus::Ready;
        panel.ensure_view(first).status.value =
            Some(taovm_application::RestoreInstallStatus::absent(first));
        panel.select_machine(second);
        assert_eq!(
            panel
                .view(second)
                .map(|view| view.diskless.status)
                .unwrap_or(TaskStatus::Idle),
            TaskStatus::Idle
        );
        assert_eq!(
            panel.view(first).map(|view| view.diskless.status),
            Some(TaskStatus::Ready)
        );
        assert!(panel.registered.is_some());
        assert!(
            panel
                .view(first)
                .and_then(|view| view.status.value.as_ref())
                .is_some()
        );
        assert!(
            panel
                .view(second)
                .and_then(|view| view.status.value.as_ref())
                .is_none()
        );
    }

    /// A's completion must be stored under A's id; switching to B must not apply
    /// A's status or mode to B. The per-machine generation is independent.
    #[test]
    fn cross_machine_completion_never_writes_selected_machine() {
        let first = MachineId::new_v4();
        let second = MachineId::new_v4();
        let mut panel = InstallationPanel::default();
        panel.select_machine(first);
        let generation = panel.ensure_view(first).status.begin(CancelToken::new());
        panel.select_machine(second);
        assert!(panel.ensure_view(first).status.apply(
            generation,
            Ok(taovm_application::RestoreInstallStatus::absent(first))
        ));
        assert!(
            panel
                .view(second)
                .and_then(|view| view.status.value.as_ref())
                .is_none()
        );
        assert_eq!(
            panel
                .view(first)
                .and_then(|view| view.status.value.as_ref())
                .map(|status| status.machine_id),
            Some(first)
        );
    }

    /// 准备/预检在 A 运行中切到 B，完成后仍写回 A；返回 A 时任务与模式可见。
    #[test]
    fn prepare_completion_is_per_machine_and_survives_switch() {
        let first = MachineId::new_v4();
        let second = MachineId::new_v4();
        let mut panel = InstallationPanel::default();
        panel.select_machine(first);
        panel.ensure_view(first).mode = Some(RestoreMode::Standard);
        let generation = panel.ensure_view(first).prepare.begin(CancelToken::new());
        panel.select_machine(second);
        assert!(panel.ensure_view(first).prepare.apply(
            generation,
            Ok(taovm_application::RestorePrepareResult {
                prepared: true,
                stage: "prepared".to_owned(),
                next_action: "等待介质".to_owned(),
                installation_label: "未安装".to_owned(),
                cancellation_ignored: false,
            })
        ));
        assert!(
            panel
                .view(first)
                .and_then(|view| view.prepare.value.as_ref())
                .is_some()
        );
        assert!(
            panel
                .view(second)
                .and_then(|view| view.prepare.value.as_ref())
                .is_none()
        );
        panel.select_machine(first);
        assert_eq!(panel.current_mode(), Some(RestoreMode::Standard));
        assert!(
            panel
                .current_prepare()
                .and_then(|task| task.value.as_ref())
                .is_some()
        );
    }

    /// 取消按钮只作用于当前展示的机器；A 的任务在切到 B 后仍保留，切回 A 仍可取消。
    #[test]
    fn cancel_is_per_machine_and_survives_switch() {
        let first = MachineId::new_v4();
        let second = MachineId::new_v4();
        let mut panel = InstallationPanel::default();
        panel.select_machine(first);
        panel.ensure_view(first).install.begin(CancelToken::new());
        panel.select_machine(second);
        assert!(
            !panel
                .current_view_mut()
                .is_some_and(|view| view.install.request_cancel())
        );
        panel.select_machine(first);
        assert!(
            panel
                .current_view_mut()
                .is_some_and(|view| view.install.request_cancel())
        );
    }

    /// 关窗保护必须看到非当前选中的后台任务。
    #[test]
    fn any_install_running_includes_unselected_machine() {
        let first = MachineId::new_v4();
        let second = MachineId::new_v4();
        let mut panel = InstallationPanel::default();
        panel.select_machine(first);
        panel.ensure_view(first).install.begin(CancelToken::new());
        panel.select_machine(second);
        assert!(panel.any_work_running());
    }

    /// 三项确认草稿缺一不可；开始后应清空，避免下一次静默复用。
    #[test]
    fn consent_draft_requires_all_items() {
        assert!(!ConsentDraft::default().all());
        assert_eq!(ConsentDraft::default().missing().len(), 3);
        let partial = ConsentDraft {
            apple_terms: true,
            network_signing: false,
            trusted_source: true,
        };
        assert!(!partial.all());
        assert_eq!(partial.missing(), vec!["联网使用签名服务"]);
        let full = ConsentDraft {
            apple_terms: true,
            network_signing: true,
            trusted_source: true,
        };
        assert!(full.all());
        assert!(full.missing().is_empty());
        assert!(full.consent().all_confirmed());
    }

    /// 重试二次确认绑定到具体 offer；尝试号/修订变化或切机后旧确认都不可复用，
    /// 三项授权也在离开/返回时清空。
    #[test]
    fn retry_confirmation_is_offer_specific_and_cleared_on_switch() {
        use taovm_application::RestoreInstallPhase;
        let offer = RestoreRetryOffer {
            phase: RestoreInstallPhase::Restore,
            next_attempt: 3,
            preparation_revision: 5,
        };
        let changed_attempt = RestoreRetryOffer {
            next_attempt: 4,
            ..offer
        };
        let changed_revision = RestoreRetryOffer {
            preparation_revision: 6,
            ..offer
        };
        let first = MachineId::new_v4();
        let second = MachineId::new_v4();
        let mut panel = InstallationPanel::default();
        panel.select_machine(first);
        {
            let view = panel.ensure_view(first);
            view.consent = ConsentDraft {
                apple_terms: true,
                network_signing: true,
                trusted_source: true,
            };
            view.retry_confirmed_for = Some(offer);
        }
        assert!(panel.current_retry_confirmed(offer));
        assert!(!panel.current_retry_confirmed(changed_attempt));
        assert!(!panel.current_retry_confirmed(changed_revision));

        panel.select_machine(second);
        panel.select_machine(first);
        assert_eq!(panel.current_consent(), ConsentDraft::default());
        assert!(!panel.current_retry_confirmed(offer));
    }
}
