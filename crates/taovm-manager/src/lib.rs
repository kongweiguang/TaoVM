// @author kongweiguang

//! TaoVM desktop assembly layer.
//!
//! This crate is the only place where the workbench view is wired to concrete
//! infrastructure. `taovm-ui` depends on the application API, not on SQLite; the
//! desktop binary depends on this manager. Keeping the composition here preserves
//! the P04 rule that UI/desktop code never imports the storage layer directly.

#![forbid(unsafe_code)]

mod console;
mod guest;
mod image_download;
pub mod images;
pub mod install;
mod managed;
pub mod paths;
pub mod preferences;
mod restore;
mod runtime;

#[cfg(test)]
mod tests;

use crate::images::{ImageWorkspace, current_binding_in};
use crate::paths::{VolumeKey, volume_key};
use crate::preferences::PreferencesFile;
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use taovm_application::{
    CancelToken, ConsoleControl, ConsoleControlResult, ConsoleFrame, ConsoleSessionStatus,
    ControlResult, CreateMachineRequest, DisklessCheckResult, GuestInteropService,
    GuestInteropSnapshot, GuestPairingStarted, GuestRevokeResult, ImageDownloadObserver,
    ImageDownloadOutcome, ImageDownloadRequest, ImageDownloadStatus, ImageImportObserver,
    ImageImportRequest, ImageImportResult, ImageLibrary, ImageLibraryView, ImageRecord,
    ImageScanResult, ImageUsage, MachineList, MachineRuntimeStatus, MachineService,
    ObservationResult, OperationResult, PreservedDownload, RestoreInstallObserver,
    RestoreInstallRequest, RestoreInstallResult, RestoreInstallStatus, RestoreLaunchAbandonRequest,
    RestorePreflightRequest, RestorePreflightResult, RestorePreparationStatus,
    RestorePrepareObserver, RestorePrepareResult, RunSessionCredentialLedger,
    RunSessionCredentialSink, RuntimeImportRequest, RuntimeInspection, RuntimeRegistration,
    ServiceError, ServiceErrorCode, StartResult, StoreError, UpdateResult, WorkbenchBackend,
    WorkbenchPreferences, WorkspaceDiagnostics,
    host::{HostProbeRequest, HostReport, MAX_FIRMWARE_PATHS},
};
use taovm_domain::{
    ClientHolder, ClientKind, ConfigChange, ConfigField, ConfigValue, HostPlatform, LifecycleState,
    Machine, MachineId, MachineName, MachineSpec, OperationId, RuntimeId,
};
use taovm_guest_host::{GuestChannelService, GuestChannelSettings, PlatformStoreFactory};
use taovm_infrastructure::{FileOperationLock, NoEngine, SqliteStore, SystemClock};

/// Fatal startup failure. The desktop entry prints this and exits non-zero before
/// opening a window, so a broken data root cannot look like an empty workbench.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagerError {
    message: String,
    hint: Option<String>,
}

impl ManagerError {
    /// Build a user-facing startup failure with an optional next step.
    pub fn new(message: impl Into<String>, hint: Option<String>) -> Self {
        Self {
            message: message.into(),
            hint,
        }
    }

    /// 面向启动日志的中文说明；不包含凭据。
    pub fn message(&self) -> &str {
        &self.message
    }

    /// 可执行的处理建议。
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }
}

impl std::fmt::Display for ManagerError {
    /// Startup errors are printed verbatim by the desktop entry; keep the hint in
    /// the same line so a terminal-only acceptance run sees it once.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.message)?;
        if let Some(hint) = &self.hint {
            write!(formatter, "（{hint}）")?;
        }
        Ok(())
    }
}

impl std::error::Error for ManagerError {}

impl From<StoreError> for ManagerError {
    /// Storage failures already carry a hint; pass them through unchanged.
    fn from(error: StoreError) -> Self {
        Self::new(error.message().to_owned(), error.hint().map(str::to_owned))
    }
}

impl From<ServiceError> for ManagerError {
    /// Application failures during recovery are startup failures here, not a
    /// silently ignored workbench issue.
    fn from(error: ServiceError) -> Self {
        Self::new(error.message().to_owned(), error.hint().map(str::to_owned))
    }
}

/// Open manager. The backend is `Arc`-shared with child windows (wizard and
/// settings) so they all use the same service and preferences path.
pub struct Manager {
    backend: Arc<ManagerBackend>,
    data_root: PathBuf,
    /// 引擎交付运行秘密的账本；与后端共用同一实例，供未来引擎适配器接线。
    run_credentials: Arc<RunSessionCredentialLedger>,
}

impl Manager {
    /// Open the data root, repair derived projections, and run machine recovery.
    ///
    /// Recovery converts active sessions to "waiting for observation" and
    /// interrupts running tasks. It never starts an engine or auto-continues a
    /// task, which is what makes opening the workbench safe.
    pub fn open(data_root: PathBuf) -> Result<Self, ManagerError> {
        let host = current_host_platform()?;
        let (store, projection_report) =
            SqliteStore::open_with_recovery(&data_root).map_err(ManagerError::from)?;
        let store = Arc::new(store);
        let data_root = store.data_root().root().to_path_buf();

        let service = Arc::new(MachineService::new(
            store.clone(),
            store.clone(),
            Arc::new(NoEngine),
            Arc::new(SystemClock),
            Arc::new(FileOperationLock::new(store.data_root().clone())),
            host,
        ));

        // 运行秘密账本：引擎适配器在会话开始/结束时调用 sink；产品当前仍是
        // `NoEngine`，所以配对前会因“没有交付的运行秘密”而阻断。
        let ledger = Arc::new(RunSessionCredentialLedger::new());

        let recovery = service
            .recover(&CancelToken::new())
            .map_err(ManagerError::from)?;
        let mut notices = Vec::new();
        for repair in &projection_report.repairs {
            notices.push(format!(
                "已修复虚拟机 {} 的派生文件（{}）",
                repair.machine_id,
                projection_reason(repair.reason)
            ));
        }
        for issue in &projection_report.issues {
            notices.push(format!("恢复未处理：{}", issue.message));
        }
        for entry in &recovery.entries {
            if entry.outcome.needs_observation() {
                notices.push(format!(
                    "「{}」的活动会话需要重新观测确认；启动前不会假定它仍在运行",
                    entry.name
                ));
            }
            if entry.outcome.interrupted_operations > 0 {
                notices.push(format!(
                    "「{}」有 {} 个任务已中断，可在任务中心查看",
                    entry.name, entry.outcome.interrupted_operations
                ));
            }
        }
        for issue in recovery.issues {
            notices.push(format!("恢复跳过了损坏或有冲突的记录：{}", issue.message));
        }

        let guest = build_guest_service(&data_root, store.clone(), ledger.clone())?;
        let backend = Arc::new(ManagerBackend {
            service,
            store,
            images: ImageWorkspace::new(data_root.clone()),
            preferences: PreferencesFile::in_root(&data_root),
            preferences_lock: Mutex::new(()),
            data_root: data_root.clone(),
            host,
            notices,
            active_installs: install::sessions(),
            active_downloads: Arc::new(Mutex::new(Vec::new())),
            coordination: Mutex::new(()),
            guest,
        });
        Ok(Self {
            backend,
            data_root,
            run_credentials: ledger,
        })
    }

    /// Backend shared by the main window and child windows.
    pub fn backend(&self) -> Arc<dyn WorkbenchBackend> {
        self.backend.clone()
    }

    /// Concrete backend for tests and diagnostics that need manager-only data.
    pub fn backend_handle(&self) -> Arc<ManagerBackend> {
        self.backend.clone()
    }

    /// Startup findings captured during open. Empty when everything was clean.
    pub fn startup_notices(&self) -> Vec<String> {
        self.backend.notices.clone()
    }

    /// Actual data root used by this process. Printed by `--check` only if the
    /// caller supplied one; the UI shows it in storage diagnostics.
    pub fn data_root(&self) -> &PathBuf {
        &self.data_root
    }

    /// 引擎交付运行秘密的窄接口。
    ///
    /// 只应由引擎适配器在会话开始（`begin`）与结束（`end`）时调用；UI、CLI、
    /// MCP 不得持有它。当前引擎是 `NoEngine`，不会交付任何秘密，配对因此保持
    /// 禁用；这条接口就是接入真实引擎的唯一入口。
    pub fn run_session_credential_sink(&self) -> Arc<dyn RunSessionCredentialSink> {
        self.run_credentials.clone()
    }
}

// In `Manager::open` above the guest service is built before the backend; the
// helper stays next to the assembly so the data-root layout and the port wiring
// cannot drift apart.
fn build_guest_service(
    data_root: &Path,
    store: Arc<SqliteStore>,
    ledger: Arc<RunSessionCredentialLedger>,
) -> Result<Arc<GuestInteropService>, ManagerError> {
    let settings = GuestChannelSettings::in_data_root(data_root);
    // 通道根目录同时是每台机器的平台安全存储目录的父目录（`guest/<uuid>/`）。
    let channel_root = settings.channel_root.clone();
    let channels =
        GuestChannelService::new(settings, Arc::new(PlatformStoreFactory::new(channel_root)))
            .map_err(|error| {
                ManagerError::new(error.to_string(), error.hint().map(str::to_owned))
            })?;
    let credentials = crate::guest::ManagerRunCredentials::new(store.clone(), ledger);
    Ok(Arc::new(GuestInteropService::new(
        store,
        Arc::new(crate::guest::ManagerGuestHost::new(channels)),
        Arc::new(credentials),
    )))
}

/// Concrete backend. It is public so tests can inspect startup notices without
/// adding test-only methods to the UI contract.
pub struct ManagerBackend {
    service: Arc<MachineService>,
    store: Arc<SqliteStore>,
    images: ImageWorkspace,
    preferences: PreferencesFile,
    preferences_lock: Mutex<()>,
    data_root: PathBuf,
    host: HostPlatform,
    notices: Vec<String>,
    /// 本进程内正在运行的安装会话；用于阻止并发启动、并发改配置，并为状态卡
    /// 提供实时进度。recovery OS 锁仍是跨进程的最后一道防线。
    active_installs: install::InstallSessions,
    /// 本进程内正在写盘的下载/托管复制会话。只用于同卷互斥：与安装同时写同一
    /// 个卷会互相抢空间，但读写其他卷或只读查询不受影响。
    active_downloads: Arc<Mutex<Vec<ActiveDownload>>>,
    /// 串行化“检查另一类会话 + 登记自己”的组合。
    ///
    /// 两个互斥锁分开持有会留下一个窗口：下载先看到“无安装”、再登记之前，
    /// 安装完成自己的检查并插入，两边就同时写同一个卷。本锁只包住这条短临界区，
    /// 不跨越任何 I/O 或哈希；获取顺序固定为 gate → installs/downloads，不会反向。
    coordination: Mutex<()>,
    /// 来宾互通用例：只在用户打开互通页或点击按钮时读取/启动通道。
    guest: Arc<GuestInteropService>,
}

/// One download or managed copy that is currently writing to disk.
///
/// The lease records the volumes, not a machine or an image: the conflict this
/// prevents is disk contention with an installation, and nothing else. It is
/// process-local for the same reason the install session is: the recovery OS lock
/// and the partial-file lock are the cross-process guards.
pub(crate) struct ActiveDownload {
    id: u64,
    volumes: Vec<VolumeKey>,
    label: &'static str,
}

/// Removes one download lease on every exit path, including an early error.
pub(crate) struct ActiveDownloadGuard {
    sessions: Arc<Mutex<Vec<ActiveDownload>>>,
    id: u64,
}

impl Drop for ActiveDownloadGuard {
    /// Removes only this lease; other tasks keep theirs.
    fn drop(&mut self) {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sessions.retain(|entry| entry.id != self.id);
    }
}

impl ManagerBackend {
    /// Desktop actions all use the desktop holder. A future second window can
    /// pass a distinct label without changing the lease rule.
    fn holder() -> Result<ClientHolder, ServiceError> {
        ClientHolder::new(ClientKind::Desktop, "TaoVM 工作台").map_err(ServiceError::from)
    }

    /// 后台线程每次操作使用独立取消令牌；P05 的调用都可快速完成。
    fn cancel() -> CancelToken {
        CancelToken::new()
    }

    /// Fresh machine list for cross-store usage checks. The image adapter must not
    /// hold a stale view while a binding is created or removed.
    pub(crate) fn machine_list_for_usage(&self) -> Result<Vec<Machine>, ServiceError> {
        Ok(self.service.list_machines_report()?.machines)
    }

    /// 机器是否仍处于能拥有来宾通道的状态；读不到记录时返回 `None`。
    ///
    /// 只在停止请求被拒绝后使用：调用方仅当结果为 `Some(false)`（确认机器已
    /// 不在运行/暂停）时才继续处理遗留通道；`None` 表示无法确认，按“可能仍在
    /// 跑”处理，避免一次瞬时读失败就把一台正在运行的机器对应的通道关掉。
    fn machine_running_state(&self, id: MachineId) -> Option<bool> {
        self.machine_list_for_usage()
            .ok()
            .and_then(|machines| machines.into_iter().find(|machine| machine.id() == id))
            .map(|machine| {
                matches!(
                    machine.state(),
                    LifecycleState::Running | LifecycleState::Paused
                )
            })
    }

    /// Volume the machine database and every installation write to.
    ///
    /// P09 keeps media, recovery state and the installed system disk under the
    /// machine directory, so the data root is the install volume. The download
    /// lease compares against it instead of blocking every download.
    pub(crate) fn install_volume(&self) -> VolumeKey {
        volume_key(&self.data_root)
    }

    /// Registers a writing download/managed copy on the given volumes.
    ///
    /// The install check and the lease insert happen under the coordination
    /// lock, so an installation cannot pass its own check between them. An
    /// installation already writing one of the volumes is refused: the install
    /// preflight measured free space before the transfer, and letting a 25 GB
    /// download start afterwards can make the installation fail halfway through.
    /// Other volumes and every read-only query stay available.
    pub(crate) fn begin_download_session(
        &self,
        volumes: Vec<VolumeKey>,
        label: &'static str,
    ) -> Result<ActiveDownloadGuard, ServiceError> {
        let _coordination = self
            .coordination
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for volume in &volumes {
            let install_writes_volume = *volume == self.install_volume()
                && !self
                    .active_installs
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .is_empty();
            if install_writes_volume {
                return Err(ServiceError::new(
                    ServiceErrorCode::OperationInProgress,
                    "同一磁盘上正在制作安装介质或恢复系统，不能再开始下载或复制镜像",
                )
                .with_hint(
                    "等待安装任务结束或在另一块磁盘上选择保存文件夹；只读浏览与其他磁盘不受影响",
                ));
            }
        }
        let mut sessions = self
            .active_downloads
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let id = sessions.iter().map(|entry| entry.id).max().unwrap_or(0) + 1;
        sessions.push(ActiveDownload { id, volumes, label });
        Ok(ActiveDownloadGuard {
            sessions: self.active_downloads.clone(),
            id,
        })
    }

    /// Refuses an installation start while a download writes the same volume.
    ///
    /// An installation always writes the data root, so only a lease that includes
    /// that volume is a conflict; a download to another disk proceeds. The
    /// message names the task so the user knows what to pause or cancel.
    pub(crate) fn ensure_no_download_on_install_volume(&self) -> Result<(), ServiceError> {
        let volume = self.install_volume();
        let sessions = self
            .active_downloads
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(active) = sessions
            .iter()
            .find(|entry| entry.volumes.contains(&volume))
        {
            return Err(ServiceError::new(
                ServiceErrorCode::OperationInProgress,
                format!("{}正在写入同一块磁盘，不能开始安装任务", active.label),
            )
            .with_hint(
                "先暂停或取消下载（临时文件会保留），或等下载完成后重试；其他任务不受影响",
            ));
        }
        Ok(())
    }
}

impl WorkbenchBackend for ManagerBackend {
    /// The host matrix is a compile/product decision; it does not claim that an
    /// engine exists.
    fn host_platform(&self) -> HostPlatform {
        self.host
    }

    /// Display-only path. The UI never appends machine ids or writes here.
    fn data_root_display(&self) -> String {
        self.data_root.display().to_string()
    }

    /// Recovery findings remain visible in diagnostics instead of being lost.
    fn startup_notices(&self) -> Vec<String> {
        self.notices.clone()
    }

    /// List healthy records and decode issues together.
    fn list_machines(&self) -> Result<MachineList, ServiceError> {
        self.service.list_machines_report()
    }

    /// Persist a new machine configuration. No installation task is created.
    ///
    /// A binding is checked against the live catalog and refreshed from it before
    /// the insert. This is the cross-store guard: a wizard that stayed open while
    /// the reference was removed or re-imported cannot create a machine pointing
    /// at content the user did not choose.
    fn create_machine(&self, mut spec: MachineSpec) -> Result<Machine, ServiceError> {
        let Some(binding) = spec.image.clone() else {
            return self
                .service
                .create_machine(CreateMachineRequest::new(spec), &Self::cancel());
        };
        let guest = spec.guest;
        // Hold the catalog write lock across the binding validation and the
        // state.db insert. Remove/import-replace use the same short lock, so they
        // cannot interleave between "reference is valid" and "machine is saved".
        self.images.with_catalog_write_guard(|catalog| {
            let fresh = current_binding_in(catalog, &binding)?;
            if !fresh.supports(guest) {
                return Err(ServiceError::new(
                    ServiceErrorCode::ImageStaleBinding,
                    format!(
                        "镜像「{}」不适用于 {} {}",
                        fresh.display_name,
                        guest.family,
                        guest.arch.label()
                    ),
                )
                .with_hint("返回第二步重新选择与系统家族和架构匹配的镜像"));
            }
            spec.image = Some(fresh);
            self.service
                .create_machine(CreateMachineRequest::new(spec.clone()), &Self::cancel())
        })
    }

    /// Immediate rename through the shared config use case.
    fn rename_machine(
        &self,
        id: MachineId,
        expected_revision: u64,
        name: MachineName,
    ) -> Result<UpdateResult, ServiceError> {
        self.ensure_no_install_session(id, "重命名")?;
        self.service
            .rename_machine(id, expected_revision, name, &Self::cancel())
    }

    /// Batch config edit; the domain decides pending vs applied. An explicit image
    /// change is validated against the live catalog under the same short write
    /// lock as create/remove, so a stop-only rebind cannot race a removal.
    fn update_config(
        &self,
        id: MachineId,
        expected_revision: u64,
        mut changes: Vec<ConfigChange>,
    ) -> Result<UpdateResult, ServiceError> {
        self.ensure_no_install_session(id, "修改配置")?;
        let image_index = changes
            .iter()
            .rposition(|change| change.field == ConfigField::Image);
        let Some(index) = image_index else {
            return self
                .service
                .update_config(id, expected_revision, changes, &Self::cancel());
        };
        let image = match &changes[index].value {
            ConfigValue::Image(image) => image.clone(),
            // Let the application/domain report the type mismatch instead of
            // guessing here.
            _ => {
                return self
                    .service
                    .update_config(id, expected_revision, changes, &Self::cancel());
            }
        };
        let Some(binding) = image else {
            // Clearing a binding needs no catalog read; remove can only proceed
            // after this state.db write is visible, and its check runs under the
            // catalog lock.
            return self
                .service
                .update_config(id, expected_revision, changes, &Self::cancel());
        };
        let machine = self.service.get_machine(id)?;
        if machine.state().is_active() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "虚拟机运行中不能更换安装镜像",
            )
            .with_hint("先正常关机，再更换或移除安装镜像"));
        }
        let guest = machine.spec().guest;
        let service = self.service.clone();
        self.images.with_catalog_write_guard(move |catalog| {
            let fresh = current_binding_in(catalog, &binding)?;
            if !fresh.supports(guest) {
                return Err(ServiceError::new(
                    ServiceErrorCode::ImageStaleBinding,
                    format!(
                        "镜像「{}」不适用于 {} {}",
                        fresh.display_name,
                        guest.family,
                        guest.arch.label()
                    ),
                )
                .with_hint("选择与系统家族和架构匹配的镜像"));
            }
            changes[index] = ConfigChange::image(Some(fresh));
            service.update_config(id, expected_revision, changes, &CancelToken::new())
        })
    }

    /// Start is blocked by `NoEngine` capability before any process call, so the
    /// returned error is a truthful "not available", not a failed simulation.
    fn start_machine(
        &self,
        id: MachineId,
        expected_revision: u64,
    ) -> Result<StartResult, ServiceError> {
        self.ensure_no_install_session(id, "启动虚拟机")?;
        self.service
            .start_machine(id, expected_revision, Self::holder()?, &Self::cancel())
    }

    /// Stop requires a generation so a stale window cannot stop a later boot.
    ///
    /// 来宾通道跟随虚拟机停止：机器已经不在运行时，继续抱着监听与会话会让
    /// 界面显示“已连接”（应用用例对非运行状态也做了同样的抑制，这里是实际
    /// 关掉端口与会话线程的地方）。
    ///
    /// 通道关不掉必须让调用方知道：这里不能吞掉 `channel_busy`。调用顺序仍是
    /// 先停机器再停通道，所以错误文案要说清“虚拟机已停止、互通仍需处理”，并
    /// 指向仍在持有端口的另一个 TaoVM 进程。
    ///
    /// 重复 stop（机器已不在运行）也在同一路径处理：只有确认机器已不在运行/
    /// 暂停时才关闭遗留通道；停止被引擎拒绝但机器仍在跑时，关掉它正在用的
    /// 通道会造成真正的断连。读不到记录时按“可能仍在跑”处理。
    fn stop_machine(
        &self,
        id: MachineId,
        expected_generation: u64,
    ) -> Result<ControlResult, ServiceError> {
        match self
            .service
            .stop_machine(id, expected_generation, Self::holder()?, &Self::cancel())
        {
            Ok(result) => {
                if let Err(error) = self.guest.stop(id) {
                    return Err(crate::guest::channel_stop_failed(error));
                }
                Ok(result)
            }
            Err(error) => {
                // 重复 stop（机器已不在运行）也要把互通说清楚。只有确认机器已不在
                // 运行/暂停时才触碰通道：停止被引擎拒绝但机器仍在跑时，关掉它正在
                // 使用的通道会造成真正的断连。读不到记录时按“可能仍在跑”处理。
                if self.machine_running_state(id) == Some(false)
                    && let Err(channel_error) = self.guest.stop(id)
                {
                    return Err(crate::guest::channel_stop_failed(channel_error));
                }
                Err(error)
            }
        }
    }

    /// Pause hides reservation generation behind the application use case.
    fn pause_machine(&self, id: MachineId) -> Result<ControlResult, ServiceError> {
        self.service
            .pause_machine(id, Self::holder()?, &Self::cancel())
    }

    /// Resume uses the same holder and generation rules as pause.
    fn resume_machine(&self, id: MachineId) -> Result<ControlResult, ServiceError> {
        self.service
            .resume_machine(id, Self::holder()?, &Self::cancel())
    }

    /// Reconcile with the engine; no engine means a structured unavailable error.
    fn observe_machine(&self, id: MachineId) -> Result<ObservationResult, ServiceError> {
        self.service.observe_machine(id, &Self::cancel())
    }

    /// Request cancellation only; the task remains running until a checkpoint.
    fn request_cancel_operation(
        &self,
        id: MachineId,
        expected_revision: u64,
        operation: OperationId,
    ) -> Result<OperationResult, ServiceError> {
        self.service
            .request_cancel_operation(id, expected_revision, operation, &Self::cancel())
    }

    /// Missing preferences are first-run defaults; corrupt files report an error.
    fn load_preferences(&self) -> Result<WorkbenchPreferences, StoreError> {
        self.preferences.load()
    }

    /// Atomic save on a background thread.
    fn save_preferences(&self, preferences: &WorkbenchPreferences) -> Result<(), StoreError> {
        let _guard = self
            .preferences_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.preferences.save(preferences)
    }

    /// Storage facts without absolute paths or credentials.
    fn diagnostics(&self) -> Result<WorkspaceDiagnostics, StoreError> {
        let diagnostics = self.store.diagnostics()?;
        Ok(WorkspaceDiagnostics {
            schema_version: diagnostics.schema_version,
            journal_mode: diagnostics.journal_mode,
            machine_count: diagnostics.machine_count,
            runtime_count: diagnostics.runtime_count,
            quick_check: diagnostics.quick_check,
        })
    }

    /// Read-only runtime inspection. Nothing is copied or registered.
    fn inspect_runtime_source(&self, source_dir: &str) -> Result<RuntimeInspection, ServiceError> {
        ManagerBackend::inspect_runtime_source(self, source_dir)
    }

    /// Verify and stage a runtime into a new data-root directory, then register
    /// it. Existing directories and registry rows are never replaced.
    fn import_runtime(
        &self,
        request: RuntimeImportRequest,
        cancel: &CancelToken,
    ) -> Result<RuntimeRegistration, ServiceError> {
        ManagerBackend::import_runtime(self, request, cancel)
    }

    /// Registered Stambha runtimes for the settings page.
    fn registered_runtimes(&self) -> Result<Vec<RuntimeRegistration>, ServiceError> {
        ManagerBackend::registered_runtimes(self)
    }

    /// Compare the machine lock with the staged copy and actual firmware.
    fn machine_runtime_status(&self, id: MachineId) -> Result<MachineRuntimeStatus, ServiceError> {
        ManagerBackend::machine_runtime_status(self, id)
    }

    /// Explicit binding; `allow_rebind` is never set by the view without a
    /// separate confirmation and the domain still refuses running machines.
    fn bind_machine_runtime(
        &self,
        id: MachineId,
        expected_revision: u64,
        runtime_id: RuntimeId,
        user_firmware_path: Option<String>,
        allow_rebind: bool,
    ) -> Result<Machine, ServiceError> {
        self.ensure_no_install_session(id, "更换运行时绑定")?;
        ManagerBackend::bind_machine_runtime(
            self,
            id,
            expected_revision,
            runtime_id,
            user_firmware_path,
            allow_rebind,
        )
    }

    /// The only engine execution: diskless QMP over stdio on the approved copy.
    fn run_diskless_qmp_check(
        &self,
        id: MachineId,
        cancel: &CancelToken,
    ) -> Result<DisklessCheckResult, ServiceError> {
        ManagerBackend::run_diskless_qmp_check(self, id, cancel)
    }

    /// Read-only P09 preflight; no recovery directory is created.
    fn restore_preflight(
        &self,
        request: RestorePreflightRequest,
        cancel: &CancelToken,
    ) -> Result<RestorePreflightResult, ServiceError> {
        ManagerBackend::restore_preflight(self, request, cancel)
    }

    /// Create P09's recovery directory only after a passing preflight.
    fn prepare_restore(
        &self,
        request: RestorePreflightRequest,
        cancel: &CancelToken,
        observer: std::sync::Arc<dyn RestorePrepareObserver>,
    ) -> Result<RestorePrepareResult, ServiceError> {
        ManagerBackend::prepare_restore(self, request, cancel, observer)
    }

    /// Read-only existing preparation for the machine overview. No lock is taken
    /// and no recovery file is created, so reopening the workbench can show the
    /// persisted mode and stage instead of only "already exists".
    fn restore_preparation(&self, id: MachineId) -> Result<RestorePreparationStatus, ServiceError> {
        ManagerBackend::restore_preparation(self, id)
    }

    /// One recovery status: prepared files, media receipt and process
    /// reconciliation. Read-only except for the honest "process gone" write-back.
    fn restore_install_status(&self, id: MachineId) -> Result<RestoreInstallStatus, ServiceError> {
        ManagerBackend::restore_install_status(self, id)
    }

    /// Background media creation plus staged restore supervision. The caller must
    /// run this on GPUI's background executor and let the observer update the
    /// view through cheap snapshots. Consent is validated before any side effect.
    fn run_restore_install(
        &self,
        request: RestoreInstallRequest,
        cancel: &CancelToken,
        observer: Arc<dyn RestoreInstallObserver>,
    ) -> Result<RestoreInstallResult, ServiceError> {
        ManagerBackend::run_restore_install(self, request, cancel, observer)
    }

    /// Explicit abandonment of a launch permit that cannot be proven. It writes
    /// back only after checking the permit/revision and seeing no approved QEMU
    /// process in the system table; it never kills by PID or deletes media.
    fn abandon_restore_launch(
        &self,
        request: RestoreLaunchAbandonRequest,
        cancel: &CancelToken,
    ) -> Result<RestoreInstallStatus, ServiceError> {
        ManagerBackend::abandon_restore_launch(self, request, cancel)
    }

    /// P10：读取同一台机器的 QMP 控制台状态；没有活动会话时给出原因。
    fn console_status(&self, id: MachineId) -> Result<ConsoleSessionStatus, ServiceError> {
        ManagerBackend::console_status(self, id)
    }

    /// P10：等待最新一帧。只在后台执行器调用；不建立第二路 QMP。
    fn console_frame(
        &self,
        id: MachineId,
        expected_session: u64,
        after_seq: u64,
        timeout_ms: u64,
    ) -> Result<Option<ConsoleFrame>, ServiceError> {
        ManagerBackend::console_frame(self, id, expected_session, after_seq, timeout_ms)
    }

    /// P10：把纯值控制命令交给唯一会话；闸门与代次在门面内再次校验。
    fn console_control(
        &self,
        id: MachineId,
        expected_session: u64,
        control: ConsoleControl,
    ) -> Result<ConsoleControlResult, ServiceError> {
        ManagerBackend::console_control(self, id, expected_session, control)
    }

    /// P10：用户显式停止走 P09 取消路径，不是窗口关闭的副作用。
    fn console_request_stop(
        &self,
        id: MachineId,
        expected_session: u64,
    ) -> Result<ConsoleSessionStatus, ServiceError> {
        ManagerBackend::console_request_stop(self, id, expected_session)
    }

    /// Read-only host probe. The caller runs this on a background executor; the
    /// probe has its own deadline and checks the shared cancellation token
    /// between stages and hashing chunks.
    ///
    /// Constraints: the data directory is always this manager's data root (never
    /// the process working directory), and only explicitly supplied runtime and
    /// firmware paths are read. No directory is scanned, no binary is executed
    /// and no administrator call is made.
    fn probe_host_environment(
        &self,
        request: HostProbeRequest,
        cancel: &CancelToken,
    ) -> Result<HostReport, ServiceError> {
        let options = probe_options(&self.data_root, &request)?;
        taovm_host::HostProbe::new(options)
            .probe_with_cancel(cancel)
            .map_err(map_probe_error)
    }

    /// Image library snapshot. Only stat-level checks run; the UI page already
    /// exists and must show a library error rather than an empty list.
    fn image_library(&self) -> Result<ImageLibraryView, ServiceError> {
        ImageLibrary::list(self)
    }

    /// Usage derived from the current machine records.
    fn image_usage(&self) -> Result<Vec<ImageUsage>, ServiceError> {
        let machines = self.machine_list_for_usage()?;
        Ok(crate::images::machine_usage(&machines))
    }

    /// Long-running import; the caller runs it on the GPUI background executor.
    fn import_image(
        &self,
        request: ImageImportRequest,
        cancel: &CancelToken,
        observer: Arc<dyn ImageImportObserver>,
    ) -> Result<ImageImportResult, ServiceError> {
        ImageLibrary::import(self, &request, cancel, observer)
    }

    /// Explicit directory scan; no recursion and no hashing.
    fn scan_image_directory(&self, directory: &str) -> Result<ImageScanResult, ServiceError> {
        ImageLibrary::scan_directory(self, directory)
    }

    /// Relocate one missing reference after an identity check.
    fn relocate_image(
        &self,
        reference_id: i64,
        new_path: &str,
    ) -> Result<ImageRecord, ServiceError> {
        self.ensure_image_not_in_active_install(reference_id)?;
        ImageLibrary::relocate(self, reference_id, new_path)
    }

    /// Explicit re-hash; the UI warns about the cost before calling it.
    fn verify_image(
        &self,
        reference_id: i64,
        expected_sha256: Option<String>,
        cancel: &CancelToken,
        observer: Arc<dyn ImageImportObserver>,
    ) -> Result<ImageRecord, ServiceError> {
        self.ensure_image_not_in_active_install(reference_id)?;
        ImageLibrary::verify(self, reference_id, expected_sha256, cancel, observer)
    }

    /// Remove the reference only. Usage is re-read from fresh machine records.
    fn remove_image(&self, reference_id: i64) -> Result<(), ServiceError> {
        self.ensure_image_not_in_active_install(reference_id)?;
        ImageLibrary::remove(self, reference_id)
    }

    /// Stat-only probe for resumable bytes; no socket is opened.
    fn image_download_partial(
        &self,
        request: &ImageDownloadRequest,
    ) -> Result<Option<u64>, ServiceError> {
        ManagerBackend::image_download_partial(self, request)
    }

    /// Stat-only ownership probe for the pause/cancel entry.
    fn image_download_status(
        &self,
        request: &ImageDownloadRequest,
    ) -> Result<Option<ImageDownloadStatus>, ServiceError> {
        ManagerBackend::image_download_status(self, request)
    }

    /// Explicit, user-confirmed HTTPS download followed by a catalog import.
    ///
    /// Runs on the caller's worker thread. Pause keeps the partial file; cancel
    /// removes only the partial state and never a final image. The URL is not
    /// persisted, logged or returned in any error.
    fn download_image(
        &self,
        request: &ImageDownloadRequest,
        pause: &CancelToken,
        cancel: &CancelToken,
        observer: Arc<dyn ImageDownloadObserver>,
    ) -> Result<ImageDownloadOutcome, ServiceError> {
        ManagerBackend::download_image(self, request, pause, cancel, observer)
    }

    /// Delete only the `.part` files after the caller confirmed the action.
    fn discard_image_download(&self, request: &ImageDownloadRequest) -> Result<(), ServiceError> {
        ManagerBackend::discard_image_download(self, request)
    }

    /// Keep an unverifiable partial under recovery names after confirmation.
    ///
    /// Ownership is proven from the pasted link; a foreign partial is refused and
    /// left in place. Nothing is deleted or truncated, and an existing recovery
    /// name is never overwritten.
    fn preserve_image_download(
        &self,
        request: &ImageDownloadRequest,
    ) -> Result<Option<PreservedDownload>, ServiceError> {
        ManagerBackend::preserve_image_download(self, request)
    }

    /// 来宾互通快照：只读机器记录与通道内存状态，不启动任何东西。
    fn guest_interop(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        self.guest.snapshot(id)
    }

    /// 用户主动发起的首次配对。前置条件（已观测运行 + 真实运行秘密）由应用层
    /// 检查；这里不再放宽。
    fn guest_begin_pairing(&self, id: MachineId) -> Result<GuestPairingStarted, ServiceError> {
        self.guest.begin_pairing(id)
    }

    /// 关闭配对窗口；未启动时返回未启动快照而不是错误。
    fn guest_cancel_pairing(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        self.guest.cancel_pairing(id)
    }

    /// 撤销来宾指纹；返回是否实际移除（已撤销时为 no-op 结果）。
    fn guest_revoke(
        &self,
        id: MachineId,
        fingerprint: &str,
    ) -> Result<GuestRevokeResult, ServiceError> {
        self.guest.revoke(id, fingerprint)
    }

    /// 断线重连：恢复监听并沿用当前运行绑定。
    fn guest_reconnect(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        self.guest.reconnect(id)
    }

    /// 停止通道；持久身份保留。
    fn guest_stop(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        self.guest.stop(id)
    }

    /// 重置本机通道身份；需要用户确认，且通道必须先停止。
    fn guest_reset_identity(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        self.guest.reset_identity(id)
    }
}

/// Turn an explicit probe request into adapter options.
///
/// The adapter accepts relative paths (they are joined to its working directory),
/// but the workbench must not depend on a process CWD the user cannot see, so
/// every supplied path is required to be absolute here. Empty entries are
/// dropped; the request is normalized in place on a copy so the persisted
/// preferences keep what the user typed.
fn probe_options(
    data_root: &Path,
    request: &HostProbeRequest,
) -> Result<taovm_host::ProbeOptions, ServiceError> {
    let mut normalized = request.clone();
    normalized.normalize();
    if normalized.firmware_paths.len() > MAX_FIRMWARE_PATHS {
        return Err(ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            format!(
                "一次最多核验 {MAX_FIRMWARE_PATHS} 个固件文件，当前为 {} 个",
                normalized.firmware_paths.len()
            ),
        )
        .with_hint("在设置 → 运行环境中只保留需要核对的固件路径"));
    }

    let mut options = taovm_host::ProbeOptions::new().with_data_dir(data_root.to_path_buf());
    if let Some(runtime_dir) = normalized.runtime_dir.as_deref() {
        options = options.with_runtime_dir(absolute_asset_path(runtime_dir, "运行时目录")?);
    }
    for firmware in &normalized.firmware_paths {
        options = options.with_firmware(absolute_asset_path(firmware, "固件文件")?);
    }
    Ok(options)
}

/// Require an absolute path from the UI/CLI.
///
/// Returning `InvalidRequest` (instead of letting the adapter join the process
/// working directory) keeps an unqualified lookup from reading a different path
/// than the one the user sees in the settings window.
fn absolute_asset_path(value: &str, label: &str) -> Result<PathBuf, ServiceError> {
    let path = Path::new(value);
    if !path.is_absolute() {
        return Err(ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            format!("{label}必须是绝对路径：{value}"),
        )
        .with_hint(
            "填写完整路径（如 D:\\TaoVM\\...）；TaoVM 不会相对当前工作目录猜测，也不会扫描旧环境",
        ));
    }
    Ok(path.to_path_buf())
}

/// Classify a probe failure for the workbench.
///
/// Cancellation is not retryable on its own (the user asked for it), while a
/// timeout and an entry I/O failure are safe to repeat because the probe is
/// read-only. Invalid options are never retryable until the path is corrected.
fn map_probe_error(error: taovm_host::ProbeError) -> ServiceError {
    use taovm_host::ProbeError;
    let message = error.to_string();
    match error {
        ProbeError::Cancelled => ServiceError::cancelled(),
        ProbeError::TimedOut { .. } => {
            ServiceError::new(ServiceErrorCode::HostProbeTimedOut, message)
                .with_hint("缩小显式运行时/固件范围或稍后重试；探测没有修改任何系统设置")
                .retryable(true)
        }
        ProbeError::InvalidOptions(_) => {
            ServiceError::new(ServiceErrorCode::InvalidRequest, message)
                .with_hint("检查设置 → 运行环境中的绝对路径")
        }
        ProbeError::Io { .. } => ServiceError::new(ServiceErrorCode::HostProbeFailed, message)
            .with_hint("确认数据目录可读后重试")
            .retryable(true),
    }
}

/// Map the reviewed desktop hosts onto the domain matrix. Other targets are
/// refused instead of silently claiming a support level that was never reviewed.
fn current_host_platform() -> Result<HostPlatform, ManagerError> {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Ok(HostPlatform::WindowsX64)
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Ok(HostPlatform::MacOsAppleSilicon)
    } else {
        Err(ManagerError::new(
            "当前宿主尚未纳入 TaoVM 工作台验收范围",
            Some("使用 Windows x64 或 macOS Apple Silicon；Linux 适配属于后续阶段".to_owned()),
        ))
    }
}

/// User-facing projection repair reason. Internal enum names are not shown.
fn projection_reason(reason: taovm_infrastructure::ProjectionRepairReason) -> &'static str {
    use taovm_infrastructure::ProjectionRepairReason;
    match reason {
        ProjectionRepairReason::Missing => "文件缺失，已从数据库重建",
        ProjectionRepairReason::Corrupt => "文件损坏，已从数据库重建",
        ProjectionRepairReason::Drift => "文件落后于数据库，已重写",
        ProjectionRepairReason::DirectoryRecreated => "目录缺失，已重建",
    }
}
