// @author kongweiguang

//! TaoVM desktop assembly layer.
//!
//! This crate is the only place where the workbench view is wired to concrete
//! infrastructure. `taovm-ui` depends on the application API, not on SQLite; the
//! desktop binary depends on this manager. Keeping the composition here preserves
//! the P04 rule that UI/desktop code never imports the storage layer directly.

#![forbid(unsafe_code)]

mod activity;
pub mod apps;
pub mod apps_helper;
mod console;
mod engine;
mod guest;
mod image_download;
pub mod images;
pub mod install;
pub mod macos_tools_bootstrap;
mod managed;
mod management;
// P11 资源监控：引擎已核实身份 → 唯一采样器 → 只读缓存。只在装配层接线，
// 视图与控制通道都经应用层端口读取纯值。
mod metrics;
pub mod paths;
pub mod preferences;
mod remote_login;
mod restore;
mod runtime;
mod shares;
// P20c：Ubuntu x64 安装/试用适配器；只在装配层出现，界面经应用层契约调用。
mod ssh;
mod ubuntu;
// P20win：Windows 11 x64 只读预检与授权门禁；不执行介质、不复用未验证固件。
mod windows;

/// P21b 停机一致性快照适配器：只读来源核对、独立复制、列举与校验。
mod snapshot;

#[cfg(test)]
mod tests;

use crate::apps::{AppsChannelMode, AppsRuntime};
use crate::engine::{RunTerminationListener, WorkbenchEngine, map_run_error};
use crate::images::{ImageWorkspace, current_binding_in};
use crate::paths::{VolumeKey, volume_key};
use crate::preferences::PreferencesFile;
use fs2::FileExt;
use std::{
    fs::{File, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use taovm_application::{
    ActivityEvent, ActivityKind, ActivityRecord, AppAttachCommand, AppControlOutcome,
    AppOpenCommand, AppWindowFocusCommand, AppWindowOutcome, AppWindowRecord, CancelToken,
    ConsoleControl, ConsoleControlResult, ConsoleFrame, ConsoleSessionStatus, ControlResult,
    CreateMachineRequest, DisklessCheckResult, EngineAvailability, GuestDropPreview,
    GuestDropProgress, GuestExecAuditEntry, GuestExecOutput, GuestExecRequest, GuestExecStatus,
    GuestExecTerminal, GuestFileCompletion, GuestFileListing, GuestFileMoveResult,
    GuestFilePending, GuestFileRead, GuestFileStatus, GuestFileUploadResult, GuestFileWriteResult,
    GuestInteropReadOnly, GuestInteropService, GuestInteropSnapshot, GuestPairingStarted,
    GuestRevokeResult, HostShortcut, HostShortcutExport, HostWindowObservation, HostWindowPull,
    ImageDownloadObserver, ImageDownloadOutcome, ImageDownloadRequest, ImageDownloadStatus,
    ImageImportObserver, ImageImportRequest, ImageImportResult, ImageLibrary, ImageLibraryView,
    ImageRecord, ImageScanResult, ImageUsage, MachineList, MachineRuntimeStatus, MachineService,
    ObservationResult, OperationGuard, OperationResult, PreservedDownload, RemoteLoginAdmission,
    RemoteLoginPersistence, RemoteLoginView, RestoreAcceleratorPolicy, RestoreInstallObserver,
    RestoreInstallRequest, RestoreInstallResult, RestoreInstallStatus, RestoreLaunchAbandonRequest,
    RestorePreflightRequest, RestorePreflightResult, RestorePreparationStatus,
    RestorePrepareObserver, RestorePrepareResult, RunSecretIssuer, RunSessionAuthority,
    RuntimeImportRequest, RuntimeInspection, RuntimeRegistration, ServiceError, ServiceErrorCode,
    SharedFolderApprovalView, SharedFolderChange, SharedFolderService, SharedFolderView,
    ShortcutDispatch, SnapshotCloneObserver, SnapshotCloneReadiness, SnapshotCloneReport,
    SnapshotCloneRequest, SnapshotCloneStatus, SnapshotCreateRequest, SnapshotDeleteReport,
    SnapshotDeleteRequest, SnapshotEntry, SnapshotLibrary, SnapshotObservation, SnapshotObserver,
    SnapshotOrigin, SnapshotPortableExportReadiness, SnapshotPortableExportReport,
    SnapshotPortableExportRequest, SnapshotPortableImportReadiness, SnapshotPortableImportReport,
    SnapshotPortableImportRequest, SnapshotPortableImportStatus, SnapshotReadiness,
    SnapshotRestoreReport, SnapshotRestoreRequest, SnapshotRestoreStatus, SnapshotRunId,
    SnapshotService, SnapshotTaskStatus, SnapshotVerifyReport, SnapshotWorkspace, StartResult,
    StoreError, UbuntuInstallStatus, UbuntuStartRequest, UpdateResult, WindowsInstallRequest,
    WindowsPreflightResult, WorkbenchBackend, WorkbenchPreferences, WorkspaceDiagnostics,
    apps::{
        AppsFramePoll, AppsInputEvent, AppsMutation, AppsOpenResult, AppsSnapshot, AppsSort,
        AppsWindowCommand, AppsWindowGuard, AppsWindowInstance, AppsWindowKey, AppsWindowOwnerId,
        GroupKind, OpenMode,
    },
    host::{HostProbeRequest, HostReport, MAX_FIRMWARE_PATHS},
};
use taovm_domain::{
    ClientHolder, ClientKind, ConfigChange, ConfigField, ConfigValue, HostPlatform, LifecycleState,
    Machine, MachineId, MachineName, MachineSpec, OperationId, RuntimeId, SnapshotId,
};
use taovm_guest_host::{
    ExecSettings, FileSettings, GuestChannelService, GuestChannelSettings, PlatformStoreFactory,
    ShareServiceSettings, TextSyncSettings,
};
use taovm_infrastructure::{DataRoot, FileOperationLock, NoEngine, SqliteStore, SystemClock};
use taovm_transfer::{ClipboardPolicy, TransferLimits};
use taovm_transfer_session::SharedTextClipboard;

/// Why [`Manager`] could not open. The desktop entry needs to tell "this data root
/// is already open" from a real startup failure: only the first case may be turned
/// into a hand-off to the running workbench.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManagerErrorKind {
    /// Any other startup problem (storage, recovery, guest service).
    Startup,
    /// The data-root instance lock is held by another process.
    InstanceBusy,
}

/// Fatal startup failure. The desktop entry prints this and exits non-zero before
/// opening a window, so a broken data root cannot look like an empty workbench.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagerError {
    message: String,
    hint: Option<String>,
    kind: ManagerErrorKind,
}

impl ManagerError {
    /// Build a user-facing startup failure with an optional next step.
    pub fn new(message: impl Into<String>, hint: Option<String>) -> Self {
        Self {
            message: message.into(),
            hint,
            kind: ManagerErrorKind::Startup,
        }
    }

    /// The data root is already owned by another manager process.
    ///
    /// Kept as a typed reason instead of a string comparison so the desktop entry
    /// cannot mistake a different storage failure for a running workbench and
    /// silently drop the user's shortcut request.
    fn instance_busy(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            hint: Some(hint.into()),
            kind: ManagerErrorKind::InstanceBusy,
        }
    }

    /// True only when another process holds this data root's manager lock.
    pub fn is_instance_busy(&self) -> bool {
        self.kind == ManagerErrorKind::InstanceBusy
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

/// One manager per data root, enforced with an OS file lock.
///
/// The control channel (P15b) routes every CLI/MCP request into exactly one
/// process, so two managers opening the same `state.db` would either interleave
/// use cases or let a client talk to a manager the user is not looking at. The
/// lock is an advisory OS lock instead of a PID file: the operating system
/// releases it when the process exits, including a crash, so no stale-lock
/// timeout is needed. The lock file itself is never deleted, because unlinking a
/// lock that another process may be waiting on would allow a second owner.
struct ManagerInstance {
    file: File,
}

impl ManagerInstance {
    /// Try once, never wait: a busy data root is reported as a startup failure
    /// the supervisor can show, not as a silent second manager.
    ///
    /// Windows reports a held byte-range lock as `ERROR_LOCK_VIOLATION` (33) and
    /// Unix as `EWOULDBLOCK`; neither is an I/O fault, so both are mapped to the
    /// "already running" message instead of a generic open error.
    fn acquire(data: &DataRoot) -> Result<Self, ManagerError> {
        let path = data.locks_dir().join("manager-instance.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|error| {
                ManagerError::new(
                    format!("无法打开管理器实例锁：{error}"),
                    Some("确认数据目录可写后重试".to_owned()),
                )
            })?;
        match file.try_lock_exclusive() {
            Ok(()) => Ok(Self { file }),
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.raw_os_error() == Some(33)
                    || error.raw_os_error() == Some(11) =>
            {
                Err(ManagerError::instance_busy(
                    "该数据目录已有 TaoVM 管理器在运行",
                    "同一个数据目录只允许一个管理器；先关闭正在运行的工作台或管理器，再重试",
                ))
            }
            Err(error) => Err(ManagerError::new(
                format!("无法占用管理器实例锁：{error}"),
                Some("关闭占用该文件的程序后重试".to_owned()),
            )),
        }
    }
}

impl Drop for ManagerInstance {
    /// Unlock before the handle closes so the intent is explicit; closing the
    /// file would also release the lock.
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Open manager. The backend is `Arc`-shared with child windows (wizard and
/// settings) so they all use the same service and preferences path.
pub struct Manager {
    backend: Arc<ManagerBackend>,
    data_root: PathBuf,
    /// Held for the whole lifetime of this manager; see [`ManagerInstance`].
    _instance: ManagerInstance,
    /// 引擎确认的受控存活代次与内存中的运行秘密；与后端共用同一发放器。
    run_credentials: Arc<RunSecretIssuer>,
}

impl Manager {
    /// Open the data root, claim it for this process, repair derived projections,
    /// and run machine recovery.
    ///
    /// The instance lock is taken before SQLite is opened so a second manager
    /// fails with a clear message instead of racing storage writes. Recovery
    /// converts active sessions to "waiting for observation" and interrupts
    /// running tasks. It never starts an engine or auto-continues a task, which
    /// is what makes opening the workbench safe.
    ///
    /// A `Manager` is a process-local composition root: P19's activation
    /// single-flight is **not** a cross-process authority. P15c owns the single
    /// manager host and restricted IPC, so MCP/CLI processes and a second desktop
    /// launch must reach the running manager instead of opening a second one.
    pub fn open(data_root: PathBuf) -> Result<Self, ManagerError> {
        // 默认不注入平台剪贴板：测试、无图形会话和未适配平台必须保持文本同步
        // 关闭。桌面入口通过 `open_with_apps_and_text_clipboard` 显式注入真实适配器。
        Self::open_with_apps_and_text_clipboard(data_root, AppsChannelMode::Production, None)
    }

    /// Open with an explicit app adapter mode.
    ///
    /// `Production` is used by every normal launch. `Fixture` exists only for the
    /// isolated native-window verification path and must be paired with a private
    /// data root by the desktop entry; this function itself performs no I/O for
    /// the fixture beyond the same JSON layout file.
    pub fn open_with_apps(
        data_root: PathBuf,
        apps_mode: AppsChannelMode,
    ) -> Result<Self, ManagerError> {
        Self::open_with_apps_and_text_clipboard(data_root, apps_mode, None)
    }

    /// 打开管理器并注入可选的平台文本剪贴板（应用通道按生产模式装配）。
    ///
    /// 只有桌面入口会传入真实适配器；适配器只负责读写系统剪贴板，是否就绪
    /// 仍由宿主适配器在通道启动时检查。`None` 表示不启用文本同步。
    pub fn open_with_text_clipboard(
        data_root: PathBuf,
        text_clipboard: Option<SharedTextClipboard>,
    ) -> Result<Self, ManagerError> {
        Self::open_with_apps_and_text_clipboard(
            data_root,
            AppsChannelMode::Production,
            text_clipboard,
        )
    }

    /// 同时装配应用通道与文本剪贴板的唯一入口。
    ///
    /// 为什么只有一个内部函数：两个可选能力都在 `open` 的同一段装配代码里
    /// 决定端口与适配器；分开复制会让“桌面注入了文本适配器却忘记应用模式”
    /// 这类接线错误只能靠运行期发现。桌面入口走这里，测试与 CLI 只传默认值。
    pub fn open_with_apps_and_text_clipboard(
        data_root: PathBuf,
        apps_mode: AppsChannelMode,
        text_clipboard: Option<SharedTextClipboard>,
    ) -> Result<Self, ManagerError> {
        let host = current_host_platform()?;
        let root = DataRoot::open(&data_root).map_err(ManagerError::from)?;
        let instance = ManagerInstance::acquire(&root)?;
        // 先打开数据库但不立即修复投影：未完成的永久删除可能已把机器目录改名为
        // 隔离目录；先按删除日志恢复/续清，再运行普通投影恢复，避免把缺失目录
        // 误认为丢失并重建成空壳。
        let store = Arc::new(SqliteStore::open(root.root()).map_err(ManagerError::from)?);
        let data_root = store.data_root().root().to_path_buf();
        // 每机锁适配器：与 MachineService 内部实例指向同一锁文件，Ubuntu 会话与
        // 快照/生命周期操作因此互斥。
        let machine_locks = Arc::new(FileOperationLock::new(store.data_root().clone()));
        let deletion_notices = management::reconcile_pending_deletions(&store, &machine_locks)?;
        let projection_report = store.recover().map_err(ManagerError::from)?;

        // 正常运行引擎总是被构造（控制台路由需要它），但只有已审核宿主才会成为
        // 应用层的引擎端口。其它宿主保持 `NoEngine`：拒绝启动，而不是假装有一个
        // 未验收的后端。引擎适配器不持有秘密账本：运行秘密由宿主在引擎
        // `confirm_live` 确认过受控存活后按代次签发（见 `guest` 模块与
        // `RunSessionAuthority`）。因此互通是否就绪取决于“已确认的受控存活代次”，
        // 不取决于引擎能向真实来宾注入什么。
        let runtime_engine = Arc::new(WorkbenchEngine::new(data_root.clone(), host));
        let engine: Arc<dyn taovm_application::EngineGateway> = if host == HostPlatform::WindowsX64
        {
            runtime_engine.clone()
        } else {
            Arc::new(NoEngine)
        };
        // 网络范围跟“实际接进服务的引擎”走：NoEngine 不缩小可保存范围，
        // WorkbenchEngine 只支持 NAT。
        let network_scope = taovm_application::EngineGateway::network_scope(engine.as_ref());

        let service = Arc::new(MachineService::new(
            store.clone(),
            store.clone(),
            engine,
            Arc::new(SystemClock),
            Arc::new(FileOperationLock::new(store.data_root().clone())),
            host,
        ));

        // 运行秘密发放器：引擎适配器通过 `RunSessionAuthority` 确认受控存活，
        // 用户在互通页主动开始配对时才按代次用 CSPRNG 签发。构造本身不生成秘密；
        // 没被引擎确认的代次一律不签发（fail closed）。
        let (guest_credentials, run_authority) =
            crate::guest::system_run_credentials(store.clone());

        // P21b：快照适配器需要在同一把机器锁与 recovery 锁下复制系统盘，因此它拿到
        // 与应用服务相同的存储、锁适配器和进程探测。应用层只负责策略与同进程单飞。
        let snapshot_store: Arc<dyn SnapshotWorkspace> = Arc::new(snapshot::SnapshotStore::new(
            store.data_root().clone(),
            service.clone(),
            Arc::new(SystemClock),
        ));
        let snapshots = Arc::new(SnapshotService::new(snapshot_store, Arc::new(SystemClock)));
        // P21b：控制通道不能在一次 30 秒请求里跑完一张整盘副本，因此后台任务另记一张
        // 进程内登记表；它与上面同一个 `SnapshotService`，所以同机单飞仍然只有一份事实。
        let snapshot_runs = Arc::new(snapshot::tasks::SnapshotRuns::new_with_activity(
            Arc::new(SystemClock),
            activity::store_activity_sink(store.clone()),
        ));

        let recovery = service
            .recover(&CancelToken::new())
            .map_err(ManagerError::from)?;
        // 重开管理器时把恢复出来的活动会话与中断任务写入同一时间线：这是真实
        // 的“接管”事实，且写入失败不能阻断启动。
        for entry in &recovery.entries {
            // 只在本次恢复真的把一个非 Unknown 活动状态转成待确认时记录“接管”。
            // 已处于 Unknown 的机器再次重开时仅清除失效会话标记，不再重复写事件
            // 挤掉真实历史。
            let newly_unconfirmed = entry.outcome.changed
                && entry.outcome.needs_observation()
                && entry
                    .outcome
                    .previous_state
                    .is_some_and(|state| state != LifecycleState::Unknown);
            if newly_unconfirmed {
                activity::record_activity_in_store(
                    store.as_ref(),
                    ActivityEvent::new(entry.machine_id, ActivityKind::Takeover),
                );
            }
            if entry.outcome.interrupted_operations > 0 {
                activity::record_activity_in_store(
                    store.as_ref(),
                    ActivityEvent::new(entry.machine_id, ActivityKind::TaskInterrupted),
                );
            }
        }
        // 被恢复置为“待观测”的机器可能还抱着上一代（或已失效）的互通监听与
        // 运行秘密；打开工作台时就按代次收敛一次，不要求用户先打开互通页。
        let stale_guest_machines: Vec<MachineId> = recovery
            .entries
            .iter()
            .filter(|entry| entry.outcome.needs_observation())
            .map(|entry| entry.machine_id)
            .collect();
        let mut notices = deletion_notices;
        // 克隆现场是持久事实：上次进程在克隆中退出时，后台线程已经不在了。
        // 在打开工作台时把仍为 running 的现场收敛为 failed，否则目标机器的启动
        // 门禁会永远把它当成“正在克隆”。只改状态，不删除任何磁盘或机器。
        for machine in service.list_machines().map_err(ManagerError::from)? {
            let now = taovm_domain::Timestamp::from_millis(
                taovm_application::Clock::now(&SystemClock).millis(),
            );
            match snapshot::reconcile_interrupted(store.data_root(), machine.id(), now) {
                Ok(true) => {
                    activity::record_activity_in_store(
                        store.as_ref(),
                        ActivityEvent::new(machine.id(), ActivityKind::TaskInterrupted),
                    );
                    notices.push(format!(
                        "「{}」上次从快照克隆时被中断；目标机器与已写出的内容已保留，可检查后重新克隆",
                        machine.name().as_str()
                    ));
                }
                Ok(false) => {}
                // 收敛失败不能把整个工作台堵在启动阶段：保留原现场并在启动通知里
                // 说明；目标机器的启动门禁仍会按 running 现场拒绝启动。
                Err(error) => notices.push(format!(
                    "「{}」的克隆现场未能收敛：{}",
                    machine.name().as_str(),
                    error.message()
                )),
            }
            match snapshot::reconcile_import_interrupted(store.data_root(), machine.id(), now) {
                Ok(true) => {
                    activity::record_activity_in_store(
                        store.as_ref(),
                        ActivityEvent::new(machine.id(), ActivityKind::TaskInterrupted),
                    );
                    notices.push(format!(
                        "「{}」上次便携导入时被中断；目标机器与已写出的内容已保留，可检查后重新导入",
                        machine.name().as_str()
                    ));
                }
                Ok(false) => {}
                Err(error) => notices.push(format!(
                    "「{}」的便携导入现场未能收敛：{}",
                    machine.name().as_str(),
                    error.message()
                )),
            }
        }
        // 快照恢复/删除事务的重开收敛：重置进程后，活动机器与已移除机器目录里
        // 都可能留有未结算日志；先按持久日志安全回退/续清，再继续启动。失败只
        // 保留现场并给出可执行通知，启动门禁仍会阻断未结算现场。
        for machine in service.list_all_machines().map_err(ManagerError::from)? {
            let now = taovm_domain::Timestamp::from_millis(
                taovm_application::Clock::now(&SystemClock).millis(),
            );
            match snapshot::reconcile_restore_at_start(store.data_root(), machine.id(), now) {
                Ok(Some(status)) => {
                    activity::record_activity_in_store(
                        store.as_ref(),
                        ActivityEvent::with_detail_code(
                            machine.id(),
                            ActivityKind::TaskInterrupted,
                            "SNAPSHOT_RESTORE_RECOVERED",
                        ),
                    );
                    notices.push(format!(
                        "「{}」上次快照恢复已收敛为{}：{}",
                        machine.name().as_str(),
                        status.state.label(),
                        status.message.as_deref().unwrap_or("现场已保留")
                    ));
                }
                Ok(None) => {}
                Err(error) => {
                    activity::record_activity_in_store(
                        store.as_ref(),
                        ActivityEvent::with_detail_code(
                            machine.id(),
                            ActivityKind::TaskInterrupted,
                            "SNAPSHOT_RESTORE_RECONCILE_FAILED",
                        ),
                    );
                    notices.push(format!(
                        "「{}」的快照恢复现场未能收敛：{}",
                        machine.name().as_str(),
                        error.message()
                    ));
                }
            }
            match snapshot::reconcile_delete_at_start(store.data_root(), machine.id(), now) {
                Ok(Some(notice)) => {
                    activity::record_activity_in_store(
                        store.as_ref(),
                        ActivityEvent::with_detail_code(
                            machine.id(),
                            ActivityKind::TaskInterrupted,
                            "SNAPSHOT_DELETE_RECOVERED",
                        ),
                    );
                    notices.push(format!("「{}」{}", machine.name().as_str(), notice));
                }
                Ok(None) => {}
                Err(error) => {
                    activity::record_activity_in_store(
                        store.as_ref(),
                        ActivityEvent::with_detail_code(
                            machine.id(),
                            ActivityKind::TaskInterrupted,
                            "SNAPSHOT_DELETE_RECONCILE_FAILED",
                        ),
                    );
                    notices.push(format!(
                        "「{}」的快照删除现场未能收敛：{}",
                        machine.name().as_str(),
                        error.message()
                    ));
                }
            }
        }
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
                    "「{}」有 {} 个任务已中断，可在顶部任务面板查看",
                    entry.name, entry.outcome.interrupted_operations
                ));
            }
        }
        for issue in recovery.issues {
            notices.push(format!("恢复跳过了损坏或有冲突的记录：{}", issue.message));
        }

        // 共享目录台账与暂存都在数据根内，不随机器配置或快照复制。
        let share_staging = data_root.join("share-staging");
        std::fs::create_dir_all(&share_staging).map_err(|error| {
            ManagerError::new(
                format!("共享目录暂存无法创建：{}", error.kind()),
                Some("检查数据根可写性后重试；不会自动改到其它目录".to_owned()),
            )
        })?;
        let shares = Arc::new(SharedFolderService::new(
            Arc::new(shares::ShareRecordFile::in_root(&data_root)),
            share_staging,
        ));
        let apps_relay = taovm_apps_host::AppsRelayHub::new();
        // 受控 Ubuntu Continue+Tools 登记必须在后端与宿主通道适配器之间共享：
        // 停止通道后的重连要靠同一份权威运行事实证明仍属 guestfwd，停机/失败/
        // 新代次/普通直连则必须在每次启动时重新判定并自然失效。
        let ubuntu_tools_sessions = crate::guest::UbuntuToolsSessions::new();
        let guest = build_guest_service(
            &data_root,
            store.clone(),
            Arc::new(guest_credentials),
            text_clipboard,
            shares.clone(),
            Some(apps_relay.clone()),
            ubuntu_tools_sessions.clone(),
        )?;
        // P14c 连接区域：每机一份 SSH 连接记录与单点服务检测。记录文件在数据根内，
        // 检测适配器只连用户在表单里填写的单个端点。
        let ssh = Arc::new(taovm_application::SshConnectionService::new(
            Arc::new(ssh::SshRecordFile::in_root(&data_root)),
            Arc::new(ssh::TcpSshProbe::default()),
            Arc::new(SystemClock),
        ));
        // Ubuntu 执行引擎与 macOS 运行引擎并列存在：两者共享受信运行时与 QMP
        // 客户端实现，但各自持有会话表，不把某一系统的状态机当成另一系统的默认值。
        let ubuntu_engine = ubuntu::build_engine(data_root.clone());
        let run_authority_port: Arc<dyn RunSessionAuthority> = run_authority.clone();
        let backend = Arc::new(ManagerBackend {
            service,
            store,
            shares,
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
            text_focus: Mutex::new(None),
            text_locked: Mutex::new(None),
            runtime_engine: runtime_engine.clone(),
            ubuntu_engine,
            run_authority: run_authority_port,
            ubuntu_writers: Mutex::new(std::collections::BTreeSet::new()),
            ubuntu_locks: Mutex::new(std::collections::BTreeMap::new()),
            ubuntu_tools_sessions,
            ubuntu_starting: Mutex::new(std::collections::BTreeSet::new()),
            ubuntu_tools_media_locks: Mutex::new(std::collections::BTreeMap::new()),
            machine_locks,
            ssh,
            network_scope,
            snapshots,
            snapshot_runs,
            apps: if apps_mode.is_fixture() {
                AppsRuntime::new(&data_root, apps_mode)
            } else {
                AppsRuntime::with_relay(&data_root, apps_relay)
            },
            metrics: metrics::MetricsRuntime::new(Arc::new(SystemClock)),
            management_plans: management::empty_management_plans(),
        });
        // 应用代次在服务锁内现读：装配进去的解析器捕获同一份 MachineService；
        // 避免先读仓储再调用应用服务的竞态（例如停机前读到的 None 晚于启动
        // 代次 Some(N) 到达，把应用会话回退/永久拒绝）。
        let generation_service = backend.service.clone();
        backend.apps.set_generation_resolver(Arc::new(move |id| {
            read_apps_generation(&generation_service, id)
        }));
        // 引擎唯一的存活接线：启动成功确认受控存活代次，终止/失接/被取代时
        // 废止授权；同一份终态事实同时关闭该代次的旧监听（不依赖界面刷新）。
        // 必须在 backend 建好之后接：终态回调要用互通适配器关端口。
        //
        // 桥里对 backend 只存弱引用：`ManagerBackend → WorkbenchEngine →
        // RuntimeEngine → TerminalBridge → ManagerBackend` 若用强引用就会成为
        // Arc 环，`Manager` 析构后通道服务、回环监听与 owner 锁永不释放。
        let termination: Arc<dyn RunTerminationListener> = backend.clone();
        runtime_engine.attach_run_session(run_authority.clone(), termination);
        // Ubuntu Continue+Tools 的会话也接入同一份 RunSessionAuthority：
        // 监督线程进入终态或无法确认退出时直接废止授权、关闭该代次通道并
        // 结算领域会话，不依赖用户刷新界面。桥只持 backend 弱引用，避免 Arc 环。
        ubuntu::attach_terminal_observer(&backend, run_authority.clone());
        // 恢复期收敛失败不回滚恢复结果：旧监听仍会在互通页显示为阻断，下一次
        // 快照或生命周期动作会再按代次重试。收敛后为已确认的运行立即监听，
        // 让后台代理在应用重开后也能连上。
        for id in stale_guest_machines {
            backend.reconcile_guest_generation(id);
        }
        Ok(Self {
            backend,
            data_root,
            _instance: instance,
            run_credentials: run_authority,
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

    /// 引擎适配器唯一的存活接线点。
    ///
    /// 只应由引擎适配器在真实启动/接管成功（`confirm_live`）与会话停止/
    /// 崩溃/被取代（`terminate`）时调用；UI、CLI、MCP 不得持有它。仓储里的
    /// 会话记录不是存活证明，当前 `NoEngine` 不会确认任何代次，配对因此保持
    /// 禁用。
    pub fn run_session_authority(&self) -> Arc<dyn RunSessionAuthority> {
        self.run_credentials.clone()
    }
}

// In `Manager::open` above the guest service is built before the backend; the
// helper stays next to the assembly so the data-root layout and the port wiring
// cannot drift apart.
fn build_guest_service(
    data_root: &Path,
    store: Arc<SqliteStore>,
    credentials: Arc<crate::guest::ManagerRunCredentials>,
    text_clipboard: Option<SharedTextClipboard>,
    shares: Arc<SharedFolderService>,
    apps_relay: Option<taovm_apps_host::AppsRelayHub>,
    ubuntu_tools_sessions: crate::guest::UbuntuToolsSessions,
) -> Result<Arc<GuestInteropService>, ManagerError> {
    let mut settings =
        GuestChannelSettings::in_data_root(data_root).with_shares(ShareServiceSettings {
            staging_root: data_root.join("share-staging"),
            limits: TransferLimits::default(),
        });
    if let Some(clipboard) = text_clipboard {
        let staging_root = settings.channel_root.join("text-sync");
        settings = settings.with_text_sync(TextSyncSettings {
            // 每台机器在 `text_data_plane` 里再分自己的子目录；这里只提供
            // 同一数据根下的隔离父目录。
            staging_root,
            clipboard,
            policy: ClipboardPolicy::default(),
            limits: TransferLimits::default(),
            // 每次读写前由 TextSync 重新查询 WTS/CGSession，而不是只靠 UI tick。
            lock_probe: taovm_platform_clipboard::platform_session_lock_probe(),
            // 产品宿主不接受“嵌入方自报解锁”：没有平台探测就保持锁定。
            caller_lock_evidence: false,
        });
    }
    // 来宾命令执行面：由装配层显式给出允许列表（只读诊断命令），未配置即不
    // 声明 `guest_exec`，控制面与 MCP 也拿不到执行能力。
    settings = settings.with_exec(ExecSettings::new(
        crate::guest::product_exec_channel_policy(),
    ));
    // 来宾文件面：宿主只排队，不持有任何根路径；根由来宾 Tools 配置显式授权。
    settings = settings.with_files(FileSettings::new());
    // 通道根目录同时是每台机器的平台安全存储目录的父目录（`guest/<uuid>/`）。
    let channel_root = settings.channel_root.clone();
    let channels =
        GuestChannelService::new(settings, Arc::new(PlatformStoreFactory::new(channel_root)))
            .map_err(|error| {
                ManagerError::new(error.to_string(), error.hint().map(str::to_owned))
            })?;
    // 应用助手中继与文本/共享/命令共享同一注册表与同一条已认证连接；
    // 只有已配对会话协商 `apps` 后才登记，不新开监听。
    let channels = match apps_relay {
        Some(relay) => channels.with_apps_relay(relay),
        None => channels,
    };
    Ok(Arc::new(GuestInteropService::new(
        store.clone(),
        Arc::new(
            crate::guest::ManagerGuestHost::new(channels, shares, ubuntu_tools_sessions)
                .with_machines(store),
        ),
        credentials,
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
    /// 来宾互通用例：只在用户打开互通页或点击按钮时读取/启动通道；启停/观察/
    /// 恢复时也会用它按代次收敛旧监听与旧秘密。
    guest: Arc<GuestInteropService>,
    /// 受限共享目录用例：授权台账与运行中通道的同步入口。
    shares: Arc<SharedFolderService>,
    /// P14c：每机 SSH 连接记录与单点检测。会话事实只在内存里，不落盘。
    ssh: Arc<taovm_application::SshConnectionService>,
    /// 当前由工作台窗口聚焦并允许文本同步的机器。
    ///
    /// 剪贴板轮询只读这一台；切换/失焦会先清掉它，避免历史内容被送去新机器。
    text_focus: Mutex<Option<MachineId>>,
    /// 上一次系统锁屏状态；只用于避免重复刷新界面，实际锁屏调用每 tick 都执行。
    text_locked: Mutex<Option<bool>>,
    /// 正常运行引擎；控制台路由与引擎端口共用同一份会话表。
    runtime_engine: Arc<WorkbenchEngine>,
    /// Ubuntu x64 安装/试用引擎；控制台路由也会查它。
    ubuntu_engine: Arc<taovm_install::ubuntu::UbuntuEngine>,
    /// 引擎确认受控存活的唯一授权端口；仅由引擎适配器在真实启动/终止时
    /// 写入，Ubuntu Continue+Tools 与 macOS 引擎共用同一份发放器。
    run_authority: Arc<dyn RunSessionAuthority>,
    /// Ubuntu 会话持有的数据根写入登记。
    ///
    /// 与下载/托管复制、macOS 安装互斥：三者都向数据根写 GB 级文件，同时进行
    /// 会让安装与下载互相抢空间。登记的是机器集合（不需要额外句柄），会话结束
    /// 时由下一次状态读取或控制动作移除；在此之前同卷写入会被拒绝（fail closed）。
    ubuntu_writers: Mutex<std::collections::BTreeSet<MachineId>>,
    /// Ubuntu 会话持有的每机 OS 锁（与 P04 机器锁、P21b 快照复制同一把锁）。
    ///
    /// 为什么必须持到会话结束：快照创建、生命周期操作与另一个 Ubuntu 实例都靠
    /// 这把锁互斥；只靠“许可 + 进程身份”能拦住第二个 QEMU，却拦不住“复制盘”的
    /// 快照任务。锁随会话结束（状态读取/停止/放弃）释放，进程退出时由 OS 释放。
    ubuntu_locks: Mutex<std::collections::BTreeMap<MachineId, Box<dyn OperationGuard>>>,
    /// 当前本进程已接入领域授权与受限 Tools 通道的 Ubuntu Continue 会话。
    /// 只有登记在此表中的会话终态才会废止运行授权；试用/安装以及未启用
    /// Tools 的旧路径不上报，避免代次水位误伤其它路径。
    /// 与 `ManagerGuestHost` 共享同一登记表，用作每次启动/重连选择传输模式的
    /// 权威运行事实：精确匹配 `(machine, generation)` 才使用 guestfwd。
    ubuntu_tools_sessions: crate::guest::UbuntuToolsSessions,
    /// 本进程内正在执行 Ubuntu 启动（领域已预留 Starting 但引擎尚未返回）的机器。
    /// 状态刷新/观测/恢复必须识别该预留，不能把正在启动的会话当作重启遗留回滚。
    ubuntu_starting: Mutex<std::collections::BTreeSet<MachineId>>,
    /// 按机器串行化 Tools 只读 ISO 的选择/移除与启动读取。
    ///
    /// 为什么不用全局锁：完整 ISO 哈希可能耗时，全局锁会让一台机器的选择阻塞
    /// 其他机器的介质操作。每台机器独立持锁即可保证同机记录与启动读取一致；
    /// 表项保留到进程结束，避免移除仍在等待/持有的锁造成后来者另建锁而并发。
    ubuntu_tools_media_locks: Mutex<std::collections::BTreeMap<MachineId, Arc<Mutex<()>>>>,
    /// 构造每机锁的适配器；与 `MachineService` 内部那个实例指向同一锁文件。
    machine_locks: Arc<FileOperationLock>,
    /// 实际接入服务的引擎网络范围；配置保存与界面选项共用。
    network_scope: taovm_application::NetworkScope,
    /// P21b 快照用例：同进程单飞 + 适配器。界面只通过它读写快照。
    snapshots: Arc<SnapshotService>,
    /// P21b 快照运行登记：本进程内“这台机器正在拍快照”的唯一事实，供启动/安装互斥
    /// 与控制通道的状态查询、取消使用。
    snapshot_runs: Arc<snapshot::tasks::SnapshotRuns>,
    /// P17b：每台虚拟机的来宾应用目录、启动器布局与代理会话。每次调用都重新
    /// 解析引擎代次，所以停在旧代次上的视图无法把窗口路由进重启后的来宾。
    /// P19b：同一份运行时还保存“第二次启动交接过来、等待用户确认”的快捷方式
    /// 队列；它只排队，从不自行激活。
    apps: AppsRuntime,
    /// P11 资源监控：本进程唯一的采样器与缓存。采样由工作台心跳驱动，
    /// 管理器不另起线程；关闭窗口后心跳停止，缓存随进程退出。
    metrics: metrics::MetricsRuntime,
    /// 永久删除的一次性预检令牌与目录指纹；只存在本进程内，重开后必须重新
    /// 预检确认，避免旧页面/旧令牌跨重启生效。
    management_plans: Mutex<std::collections::BTreeMap<MachineId, management::PendingDeletePlan>>,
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

/// 把同一帧进度同时推给两个观察者（界面视图 + 登记表）。
///
/// 为什么需要：工作台的复制是在 GPUI 后台执行器上同步跑的，而控制通道的状态查询
/// 读的是登记表里的进度。两者必须看到同一帧，否则“AI 看到的进度”与“用户看到的
/// 进度”会不一致，而它们描述的是同一次复制。
struct TeeSnapshotObserver {
    first: Arc<dyn SnapshotObserver>,
    second: Arc<dyn SnapshotObserver>,
}

impl SnapshotObserver for TeeSnapshotObserver {
    /// 两个实现都只存最后一帧（无 I/O），因此这里直接顺序转发。
    fn observe(&self, progress: taovm_application::SnapshotProgress) {
        self.first.observe(progress);
        self.second.observe(progress);
    }
}

/// 克隆进度的同帧转发器；与快照复制同样的理由。
struct TeeCloneObserver {
    first: Arc<dyn SnapshotCloneObserver>,
    second: Arc<dyn SnapshotCloneObserver>,
}

impl SnapshotCloneObserver for TeeCloneObserver {
    /// 两个实现都只存最后一帧（无 I/O），因此这里直接顺序转发。
    fn observe(&self, progress: taovm_application::SnapshotCloneProgress) {
        self.first.observe(progress);
        self.second.observe(progress);
    }
}

impl ManagerBackend {
    /// The locally owned CLI host supplies the CLI lease identity for an explicit
    /// one-shot media start. This path has no shared CLI/MCP operation.
    pub fn start_macos_tools_local(
        &self,
        machine: &str,
        input: taovm_application::MacosToolsInput,
    ) -> Result<StartResult, ServiceError> {
        let id = MachineId::parse(machine).map_err(ServiceError::from)?;
        let holder =
            ClientHolder::new(ClientKind::Cli, "taovm-cli host").map_err(ServiceError::from)?;
        self.start_macos_tools_for_holder(id, input, holder)
    }

    /// A cold workbench launch has the same lease identity as its power button.
    pub fn start_macos_tools_from_desktop(
        &self,
        id: MachineId,
        input: taovm_application::MacosToolsInput,
    ) -> Result<StartResult, ServiceError> {
        self.start_macos_tools_for_holder(id, input, Self::holder()?)
    }

    /// Read the current revision in the owning manager. Both local entries use
    /// the same lifecycle gates, endpoint reservation and failure cleanup.
    fn start_macos_tools_for_holder(
        &self,
        id: MachineId,
        input: taovm_application::MacosToolsInput,
        holder: ClientHolder,
    ) -> Result<StartResult, ServiceError> {
        let revision = self.service.get_machine(id)?.revision();
        self.start_machine_with_macos_tools_cancellable(
            id,
            revision,
            holder,
            &Self::cancel(),
            input,
        )
    }

    /// Desktop actions all use the desktop holder. A future second window can
    /// pass a distinct label without changing the lease rule.
    fn holder() -> Result<ClientHolder, ServiceError> {
        ClientHolder::new(ClientKind::Desktop, "TaoVM 工作台").map_err(ServiceError::from)
    }

    /// 后台线程每次操作使用独立取消令牌；P05 的调用都可快速完成。
    fn cancel() -> CancelToken {
        CancelToken::new()
    }

    /// 把共享授权变更同步到正在监听的通道。
    ///
    /// 未启动时保存成功就是完整结果；已监听时同步失败会关闭通道并上抛，
    /// 不能留下“台账已撤销、旧挂载仍可写”的状态。
    fn apply_share_change(
        &self,
        id: MachineId,
        change: &SharedFolderChange,
    ) -> Result<(), ServiceError> {
        let snapshot = self.guest.snapshot(id)?;
        if !snapshot.channel.listening {
            return Ok(());
        }
        if let Err(error) = self.guest.apply_share_grants(id, &change.active) {
            let _ = self.guest.stop(id);
            return Err(error);
        }
        Ok(())
    }

    /// Fresh machine list for cross-store usage checks. The image adapter must not
    /// hold a stale view while a binding is created or removed.
    pub(crate) fn machine_list_for_usage(&self) -> Result<Vec<Machine>, ServiceError> {
        // 已移除机器仍保留配置与磁盘绑定；镜像占用检查必须看见它们，
        // 否则删除镜像引用会让可恢复的机器失去安装介质。
        Ok(self.service.list_all_machines_report()?.machines)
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

    /// 按机器当前代次收敛互通：清理上一代监听与秘密，不要求先打开互通页。
    ///
    /// 为什么吞掉错误：启动/观察/放弃的主事实已由引擎确认，把整个操作回滚成失败
    /// 会让界面以为虚拟机没动。旧监听未关闭不会被隐藏：互通页继续报
    /// `ChannelBindingStale`，且下一次生命周期或快照会再按代次重试。
    fn reconcile_guest_generation(&self, id: MachineId) {
        let _ = self.guest.reconcile_run(id);
        // 引擎确认的运行一旦成立就立即监听：后台代理在来宾登录时就能连上，
        // 不必等用户点“重新连接”。监听不授权新设备：配对窗口仍由用户开启，
        // 同代次连接仍需运行证明，跨代次仍需用户在互通页批准续接。
        let _ = self.guest.ensure_listening(id);
    }

    /// 停机后的互通收敛：旧监听关不掉时必须明确报错。
    ///
    /// 与启动/观察不同，停止的调用方会看到“虚拟机已停、互通仍需处理”：另一个
    /// 进程可能仍在用旧秘密接受来宾，这件事不能静默。
    fn ensure_guest_reconciled(&self, id: MachineId) -> Result<(), ServiceError> {
        match self.guest.reconcile_run(id) {
            Ok(result) if !result.unclosed_stale => Ok(()),
            Ok(_) => Err(crate::guest::channel_stop_failed(ServiceError::new(
                ServiceErrorCode::GuestChannelUnavailable,
                "上一个运行代次的来宾通道未能关闭",
            ))),
            Err(error) => Err(crate::guest::channel_stop_failed(error)),
        }
    }

    /// 快照来源的进程内互斥：安装会话正在写同一块系统盘时不允许复制。
    ///
    /// 为什么需要：P09 的安装器不长期持有 `recovery/restore.lock`，因此仅靠 OS 锁
    /// 无法证明“安装已经停下”；本进程的安装会话才是那条事实。跨进程的重复管理器
    /// 由数据根实例锁拦住，两边合起来才是完整的停机证据。
    fn ensure_snapshot_source_quiet(&self, id: MachineId) -> Result<(), ServiceError> {
        if let Some(active) = self.active_install(id) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!(
                    "这台机器的安装任务仍在进行（{}），无法保证系统盘静止",
                    active.progress.snapshot().phase.label()
                ),
            )
            .retryable(true)
            .with_hint("等安装任务结束（或先停止它）后再创建快照"));
        }
        // Ubuntu 是另一条写本机系统盘的路径：内存会话与未结算许可都必须先证明静止。
        // 快照服务本身只认 P09 安装记录，Linux 机器会被“未安装”拦住；这里补上
        // 准确原因，并防止将来 Linux 快照接入时绕过这条事实。
        self.ensure_ubuntu_quiet_for_snapshot(id)?;
        Ok(())
    }

    /// 快照复制/恢复/删除前的 Ubuntu 静止闸门。
    ///
    /// 为什么委托 Ubuntu 适配器：启动标记、Tools 会话登记、领域状态、引擎观测与
    /// 持久许可分别覆盖不同中断窗口，只有同一处实现才能保证页面、创建、克隆、
    /// 恢复与删除使用同一判定；任何启动中/运行中/未确认状态都失败关闭。
    fn ensure_ubuntu_quiet_for_snapshot(&self, id: MachineId) -> Result<(), ServiceError> {
        self.ubuntu_snapshot_gate(id)
    }

    /// 启动/安装前的反向互斥：这台机器正在拍快照时不启动、不改写系统盘。
    ///
    /// 为什么在应用层提前拒绝：机器锁已经能拦住（快照从检查一直持到发布），但它的
    /// 错误只会说一句“有其他操作进行中”；这里给出“正在拍快照”与下一步，避免用户
    /// 把它当成一次随机失败。
    fn ensure_no_snapshot_run(&self, id: MachineId, action: &str) -> Result<(), ServiceError> {
        if let Some(status) = self.snapshot_runs.observe(id)?.running {
            let activity = match status.task_kind {
                taovm_application::SnapshotTaskKind::Create => "正在创建快照",
                taovm_application::SnapshotTaskKind::Clone => "正在克隆虚拟机",
                taovm_application::SnapshotTaskKind::Restore => "正在恢复快照",
                taovm_application::SnapshotTaskKind::Delete => "正在删除快照",
            };
            return Err(ServiceError::new(
                ServiceErrorCode::OperationInProgress,
                format!(
                    "这台机器{activity}（{}），不能{action}",
                    status.phase.label()
                ),
            )
            .retryable(true)
            .with_hint("等快照任务结束或先在快照页取消它；写盘任务期间不会同时启动或安装"));
        }
        if let Some(reason) = snapshot::restore_start_blocker(self.store.data_root(), id)? {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("不能{action}：{reason}"),
            )
            .with_hint("保留现场；重开管理器会先收敛快照恢复事务，未结算前不会启动或覆盖磁盘"));
        }
        if let Some(reason) = snapshot::delete_start_blocker(self.store.data_root(), id)? {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("不能{action}：{reason}"),
            )
            .with_hint("保留现场；重开管理器会先收敛快照删除事务，未结算前不会启动或安装"));
        }
        Ok(())
    }

    /// 启动前的克隆门禁：目标机器仍在复制/发布时不得启动。
    ///
    /// 安装记录只在发布阶段最后写入；如果只依赖“记录不存在”会允许用户在复制完成前
    /// 启动目标，QEMU 可能读到半份磁盘。这里读取目标机器的持久 `clone/clone.json`，
    /// 只有 `complete` 或没有克隆现场才放行。失败/取消的现场也不会被当成可启动。
    fn ensure_clone_complete(&self, id: MachineId, action: &str) -> Result<(), ServiceError> {
        if let Some(reason) = snapshot::clone_start_blocker(self.store.data_root(), id)? {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("不能{action}：{reason}"),
            )
            .with_hint("保留克隆现场并重新克隆；半成品不会作为启动来源"));
        }
        if let Some(reason) = snapshot::import_start_blocker(self.store.data_root(), id)? {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("不能{action}：{reason}"),
            )
            .with_hint("保留便携导入现场并重新导入；半成品不会作为启动来源"));
        }
        Ok(())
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
        // 先回收已结束的 Ubuntu 写入登记：不能因为用户没再打开状态页而把
        // 同卷下载永久拒掉（审阅 E）。
        self.prune_ubuntu_writers();
        for volume in &volumes {
            let install_writes_volume = *volume == self.install_volume()
                && (!self
                    .active_installs
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .is_empty()
                    || !self
                        .ubuntu_writers
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .is_empty());
            if install_writes_volume {
                return Err(ServiceError::new(
                    ServiceErrorCode::OperationInProgress,
                    "同一磁盘上正在制作安装介质、恢复系统或运行 Ubuntu 安装会话，不能再开始下载或复制镜像",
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
        // 同卷写入检查前先回收已结束的 Ubuntu 登记，避免误报“正在运行”。
        self.prune_ubuntu_writers();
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
        drop(sessions);
        // Ubuntu 安装会话也写同一个数据根；两者不能同时进行。
        if !self
            .ubuntu_writers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty()
        {
            return Err(ServiceError::new(
                ServiceErrorCode::OperationInProgress,
                "同一磁盘上正在运行 Ubuntu 安装会话，不能再开始安装任务",
            )
            .with_hint("等待 Ubuntu 会话停止后重试；只读浏览不受影响"));
        }
        Ok(())
    }
}

impl RunTerminationListener for ManagerBackend {
    /// 引擎确认的终态 → 关掉绑定该代次的回环监听。
    ///
    /// 为什么不以仓储状态作为授权依据：进程退出与状态写回之间有一个窗口，
    /// `Running` 记录会短暂地仍指向已死会话；引擎给出的代次是唯一权威事实，
    /// `stop_if_generation` 在适配器同一把锁内比较代次，因此既不用等界面刷新，
    /// 也不会误关同机新一代。
    ///
    /// 为什么仍然会有一次读盘：应用层的凭据端口（`ManagerRunCredentials::state`）
    /// 会先做一次**只读**的仓储一致性检查，用来回答“这台机器当前会话代次是多少”。
    /// 这次读不能省（否则只能信任调用方代次，无法识破已换代/已删除的机器），但也
    /// 不能当成存活证明；本回调不写盘、不获取跨进程锁、不等待界面。
    ///
    /// 关不掉时不在这里阻塞监督线程：当前适配器只在“本进程根本没有该代次通道”时
    /// 返回未关闭，而真正的残留（另一个进程仍持有端口）会在观察结算后、状态不再是
    /// 运行中时被快照报成 `ChannelBindingStale`。
    fn run_terminated(&self, id: MachineId, generation: u64) {
        self.apps.invalidate_frame_generation(id);
        let _ = self.guest.run_terminated(id, generation);
    }
}

impl WorkbenchBackend for ManagerBackend {
    /// The host matrix is a compile/product decision; it does not claim that an
    /// engine exists.
    fn host_platform(&self) -> HostPlatform {
        self.host
    }

    /// 配置保存、向导与配置页共用同一网络范围。
    ///
    /// 返回的是“实际接进服务的引擎”的范围：Non-Windows 宿主装配 `NoEngine`
    /// 时不会凭占位适配器缩小可保存范围，Windows 上的正常运行引擎只支持 NAT。
    fn network_scope(&self) -> taovm_application::NetworkScope {
        self.network_scope
    }

    /// 按来宾家族解释的网络范围。Ubuntu x64 只支持「断开」，其它家族沿用引擎范围。
    ///
    /// 这是建机、配置页与向导的共同门禁；不能用全局范围代替，否则 Ubuntu 的
    /// 断开不会被允许、macOS 的 NAT 也会被 Ubuntu 的限定误伤。
    fn network_scope_for(
        &self,
        guest: taovm_domain::GuestProfile,
    ) -> taovm_application::NetworkScope {
        self.service.network_scope_for(guest)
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

    /// 按机器读取活动时间线；SQLite 只返回映射后的安全类型与稳定结果码。
    fn machine_activity(&self, id: MachineId) -> Result<Vec<ActivityRecord>, ServiceError> {
        self.store.machine_activity(id).map_err(ServiceError::from)
    }

    /// 已移除、仍保留配置与磁盘的机器；来自同一权威仓储，重开后仍可恢复。
    fn list_removed_machines(&self) -> Result<Vec<Machine>, ServiceError> {
        self.service.list_removed_machines()
    }

    /// 活跃与已移除机器共用一次全表读取与解码，侧栏刷新不再做双份 O(n) 工作，
    /// 也保证两个分组来自同一个 SQLite 写事务边界。
    fn list_machines_and_removed(&self) -> Result<(MachineList, Vec<Machine>), ServiceError> {
        self.service.list_machines_and_removed_report()
    }

    /// 无损从列表移除；只写聚合标记，不移动或删除磁盘。
    fn remove_machine_from_list(
        &self,
        id: MachineId,
        expected_revision: u64,
    ) -> Result<Machine, ServiceError> {
        ManagerBackend::remove_machine_from_list(self, id, expected_revision)
    }

    /// 从已移除列表恢复；只清标记，不改磁盘。
    fn restore_machine_to_list(
        &self,
        id: MachineId,
        expected_revision: u64,
    ) -> Result<Machine, ServiceError> {
        ManagerBackend::restore_machine_to_list(self, id, expected_revision)
    }

    /// 打开受管机器所在目录；目录归属在启动文件管理器前再次核对。
    fn open_machine_directory(
        &self,
        id: MachineId,
    ) -> Result<taovm_application::MachineDirectoryOpen, ServiceError> {
        ManagerBackend::open_machine_directory(self, id)
    }

    /// 永久删除只读预检：返回阻断与一次性确认令牌，不修改任何内容。
    fn prepare_machine_deletion(
        &self,
        id: MachineId,
    ) -> Result<taovm_application::MachineDeletionPlan, ServiceError> {
        ManagerBackend::prepare_machine_deletion(self, id)
    }

    /// 永久删除只接受工作台确认框产生的请求；控制通道与 MCP 不调用此方法。
    fn delete_machine_permanently(
        &self,
        request: taovm_application::MachineDeletionRequest,
    ) -> Result<taovm_application::MachineDeletionReceipt, ServiceError> {
        ManagerBackend::permanently_delete_machine(self, request, &Self::cancel())
    }

    /// Persist a new machine configuration. No installation task is created.
    ///
    /// A binding is checked against the live catalog and refreshed from it before
    /// the insert. This is the cross-store guard: a wizard that stayed open while
    /// the reference was removed or re-imported cannot create a machine pointing
    /// at content the user did not choose. The caller's token is forwarded
    /// unchanged: the use case checks it before the insert, so a cancellation
    /// that arrives first prevents the commit.
    fn create_machine_cancellable(
        &self,
        mut spec: MachineSpec,
        cancel: &CancelToken,
    ) -> Result<Machine, ServiceError> {
        let Some(binding) = spec.image.clone() else {
            return self
                .service
                .create_machine(CreateMachineRequest::new(spec), cancel);
        };
        let guest = spec.guest;
        // Hold the catalog write lock across the binding validation and the
        // state.db insert. Remove/import-replace use the same short lock, so they
        // cannot interleave between "reference is valid" and "machine is saved".
        self.images.with_catalog_write_guard(|catalog| {
            cancel.check()?;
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
                .create_machine(CreateMachineRequest::new(spec.clone()), cancel)
        })
    }

    /// Immediate rename through the shared config use case.
    fn rename_machine(
        &self,
        id: MachineId,
        expected_revision: u64,
        name: MachineName,
    ) -> Result<UpdateResult, ServiceError> {
        let result = self.ensure_no_install_session(id, "重命名").and_then(|()| {
            self.service
                .rename_machine(id, expected_revision, name, &Self::cancel())
        });
        if let Err(error) = &result {
            self.record_activity_error(id, ActivityKind::ConfigFailed, error);
        }
        result
    }

    /// Batch config edit; the domain decides pending vs applied. An explicit image
    /// change is validated against the live catalog under the same short write
    /// lock as create/remove, so a stop-only rebind cannot race a removal. The
    /// caller's token is forwarded so a cancelled edit stops before the save.
    fn update_config_cancellable(
        &self,
        id: MachineId,
        expected_revision: u64,
        mut changes: Vec<ConfigChange>,
        cancel: &CancelToken,
    ) -> Result<UpdateResult, ServiceError> {
        let result = (|| -> Result<UpdateResult, ServiceError> {
            self.ensure_no_install_session(id, "修改配置")?;
            self.ensure_not_ubuntu_starting(id, "修改配置")?;
            let image_index = changes
                .iter()
                .rposition(|change| change.field == ConfigField::Image);
            let Some(index) = image_index else {
                return self
                    .service
                    .update_config(id, expected_revision, changes, cancel);
            };
            let image = match &changes[index].value {
                ConfigValue::Image(image) => image.clone(),
                // Let the application/domain report the type mismatch instead of
                // guessing here.
                _ => {
                    return self
                        .service
                        .update_config(id, expected_revision, changes, cancel);
                }
            };
            let Some(binding) = image else {
                // Clearing a binding needs no catalog read; remove can only proceed
                // after this state.db write is visible, and its check runs under the
                // catalog lock.
                return self
                    .service
                    .update_config(id, expected_revision, changes, cancel);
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
        })();
        if let Err(error) = &result {
            self.record_activity_error(id, ActivityKind::ConfigFailed, error);
        } else if let Err(error) = self.guest.clipboard_policy_changed(id) {
            // 配置写入成功后立即把剪贴板方向/图片开关同步到已运行通道；关闭
            // 授权必须及时生效，不能只等下次重连或重启虚拟机。同步失败同样
            // 进入活动日志，避免保留“配置已保存但运行通道仍开放”的静默差异。
            self.record_activity_error(id, ActivityKind::ConfigFailed, &error);
            return Err(error);
        }
        result
    }

    /// 丢弃待生效更改。与修改配置共用同一道安装会话门禁：安装/恢复正在写这台机器
    /// 时不允许同时改写它记录里的待生效投影，否则界面会把一条已过时的“下次启动
    /// 生效”当真。
    fn discard_pending(
        &self,
        id: MachineId,
        expected_revision: u64,
    ) -> Result<UpdateResult, ServiceError> {
        let result = self
            .ensure_no_install_session(id, "放弃待应用更改")
            .and_then(|()| self.ensure_not_ubuntu_starting(id, "放弃待应用更改"))
            .and_then(|()| {
                self.service
                    .discard_pending(id, expected_revision, &Self::cancel())
            });
        if let Err(error) = &result {
            self.record_activity_error(id, ActivityKind::ConfigFailed, error);
        }
        result
    }

    /// Start is refused by the machine-scoped capability gate before any process
    /// call when the installation/media/runtime evidence is incomplete; the
    /// returned error is a truthful "not available", not a failed simulation.
    ///
    /// 互通收敛：每次启动尝试后都按机器当前代次清理上一代的监听与秘密（不要求
    /// 先打开互通页），失败不回滚启动事实，旧监听会由互通页继续报阻断。
    ///
    /// 快照互斥在这里只是**提示性**的：启动不向协调锁登记任何事实，因此即使持锁
    /// 检查也构不成双向不变量；真正防止“边复制边启动”的是机器 OS 锁。这里提前
    /// 拒绝是为了给出“正在创建快照（阶段）”而不是一句通用的“机器忙”。
    fn start_machine_cancellable(
        &self,
        id: MachineId,
        expected_revision: u64,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<StartResult, ServiceError> {
        let result = (|| -> Result<StartResult, ServiceError> {
            self.ensure_no_snapshot_run(id, "启动虚拟机")?;
            self.ensure_clone_complete(id, "启动虚拟机")?;
            self.ensure_no_install_session(id, "启动虚拟机")?;
            let result = self
                .service
                .start_machine(id, expected_revision, holder, cancel);
            // 启动（无论成败）都可能改变了机器代次/状态：使帧代次缓存失效，
            // 下一次帧轮询重新解析一次，不允许旧会话继续沿用缓存代次。
            self.apps.invalidate_frame_generation(id);
            self.reconcile_guest_generation(id);
            result
        })();
        self.record_activity_result(
            id,
            ActivityKind::PowerStarted,
            ActivityKind::PowerFailed,
            &result,
        );
        result
    }

    /// The manager that will start this machine owns both the reservation and
    /// identity; the returned values contain no pairing or run credentials.
    fn prepare_macos_tools(
        &self,
        id: MachineId,
    ) -> Result<taovm_application::MacosToolsEndpoint, ServiceError> {
        self.ensure_no_snapshot_run(id, "准备 Tools 介质")?;
        self.ensure_clone_complete(id, "准备 Tools 介质")?;
        self.ensure_no_install_session(id, "准备 Tools 介质")?;
        let (host_fingerprint, tools_port) = self.guest.prepare_macos_bootstrap(id)?;
        Ok(taovm_application::MacosToolsEndpoint {
            machine_id: id.as_uuid().to_string(),
            host_fingerprint,
            tools_port,
        })
    }

    /// An unused reservation can be dropped without stopping a running channel.
    fn release_macos_tools(&self, id: MachineId) -> Result<(), ServiceError> {
        self.guest.release_prepared_listener(id)
    }

    /// Re-read the authoritative identity and port before starting. Once a run
    /// is confirmed, reconciliation can adopt the reservation. A failed or
    /// cancelled request releases any reservation still awaiting adoption.
    fn start_machine_with_macos_tools_cancellable(
        &self,
        id: MachineId,
        expected_revision: u64,
        holder: ClientHolder,
        cancel: &CancelToken,
        mut input: taovm_application::MacosToolsInput,
    ) -> Result<StartResult, ServiceError> {
        let result = (|| {
            self.ensure_no_snapshot_run(id, "启动虚拟机")?;
            self.ensure_clone_complete(id, "启动虚拟机")?;
            self.ensure_no_install_session(id, "启动虚拟机")?;
            let endpoint = self.prepare_macos_tools(id)?;
            input.host_fingerprint = endpoint.host_fingerprint;
            input.tools_port = endpoint.tools_port;
            let result = self.service.start_machine_with_macos_tools(
                id,
                expected_revision,
                holder,
                cancel,
                input,
            );
            self.apps.invalidate_frame_generation(id);
            self.reconcile_guest_generation(id);
            result
        })();
        if result.is_err() {
            // macOS uses the persisted NAT endpoint. A later confirmed run
            // can bind it again without changing the installer or run permit.
            let _ = self.guest.release_prepared_listener(id);
        }
        self.record_activity_result(
            id,
            ActivityKind::PowerStarted,
            ActivityKind::PowerFailed,
            &result,
        );
        result
    }

    /// Stop requires a generation so a stale window cannot stop a later boot.
    ///
    /// 来宾通道跟随虚拟机停止：机器已经不在运行时，继续抱着监听与会话会让
    /// 界面显示“已连接”（应用用例对非运行状态也做了同样的抑制，这里是实际
    /// 关掉端口与会话线程的地方）。
    ///
    /// 为什么按代次而不是无条件 `stop`：读取通道状态与停止之间，重连或重新配对
    /// 可能已经为同机建立了新一代通道；只有 `stop_if_generation` 能在适配器同一
    /// 把锁内比较并移除被比较的那条通道，不会误关新一代。
    ///
    /// 通道关不掉必须让调用方知道：这里不能吞掉 `channel_busy`。调用顺序仍是
    /// 先停机器再停通道，所以错误文案要说清“虚拟机已停止、互通仍需处理”，并
    /// 指向仍在持有端口的另一个 TaoVM 进程。
    ///
    /// 重复 stop（机器已不在运行）也在同一路径处理：只有确认机器已不在运行/
    /// 暂停时才收敛通道；停止被引擎拒绝但机器仍在跑时，关掉它正在用的通道会
    /// 造成真正的断连。读不到记录时按“可能仍在跑”处理。
    fn stop_machine_cancellable(
        &self,
        id: MachineId,
        expected_generation: u64,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError> {
        let result = self
            .service
            .stop_machine(id, expected_generation, holder, cancel);
        // 停机后旧窗口帧不存在，缓存失效让下一帧读到新鲜停机/换代状态。
        self.apps.invalidate_frame_generation(id);
        match result {
            Ok(result) => {
                // 虚拟机已真实停止：先记电源终态，再收敛来宾通道。通道收敛失败
                // 是互通异常，不把它误写成“电源操作失败”。
                self.record_activity(id, ActivityKind::PowerStopped);
                if let Err(error) = self.ensure_guest_reconciled(id) {
                    self.record_activity_error(id, ActivityKind::Anomaly, &error);
                    return Err(error);
                }
                Ok(result)
            }
            Err(error) => {
                // 重复 stop（机器已不在运行）也要把互通说清楚。只有确认机器已不在
                // 运行/暂停时才触碰通道：停止被引擎拒绝但机器仍在跑时，关掉它正在
                // 使用的通道会造成真正的断连。读不到记录时按“可能仍在跑”处理。
                if self.machine_running_state(id) == Some(false)
                    && let Err(reconcile_error) = self.ensure_guest_reconciled(id)
                {
                    self.record_activity_error(id, ActivityKind::Anomaly, &reconcile_error);
                    return Err(reconcile_error);
                }
                self.record_activity_error(id, ActivityKind::PowerFailed, &error);
                Err(error)
            }
        }
    }

    /// Pause hides reservation generation behind the application use case.
    fn pause_machine_cancellable(
        &self,
        id: MachineId,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError> {
        let result = self.service.pause_machine(id, holder, cancel);
        // 暂停后立刻停止文本同步并清除滞留；恢复由 resume 重新打开。忽略
        // “通道未启动”等无状态错误，但不会把文本失败伪装成暂停成功。
        if result.is_ok() {
            let _ = self.guest.text_suspend(id, true);
        }
        self.record_activity_result(
            id,
            ActivityKind::PowerPaused,
            ActivityKind::PowerFailed,
            &result,
        );
        result
    }

    /// Resume uses the same holder and generation rules as pause.
    fn resume_machine_cancellable(
        &self,
        id: MachineId,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError> {
        let result = self.service.resume_machine(id, holder, cancel);
        if result.is_ok() {
            let _ = self.guest.text_suspend(id, false);
        }
        self.record_activity_result(
            id,
            ActivityKind::PowerResumed,
            ActivityKind::PowerFailed,
            &result,
        );
        result
    }

    /// 来宾重启保持同一会话/代次；失败时不回退成已关机。
    ///
    /// 无令牌入口保留给工作台与旧调用方：内部仍复用带持有人/取消令牌的共享路径，
    /// 不另外实现第二套重启逻辑。
    fn restart_machine(&self, id: MachineId) -> Result<ControlResult, ServiceError> {
        self.restart_machine_cancellable(id, Self::holder()?, &Self::cancel())
    }

    /// 控制通道（CLI/MCP）使用同一应用用例，但记入已配对客户端持有人并接受请求取消。
    ///
    /// 重启仍由 `MachineService::restart_machine` 校验运行态、受控证明与租约；这里只
    /// 记录结果活动，不会把它改写成 stop+start 或新代次。
    fn restart_machine_cancellable(
        &self,
        id: MachineId,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError> {
        let result = self.service.restart_machine(id, holder, cancel);
        self.record_activity_result(
            id,
            ActivityKind::PowerRestarted,
            ActivityKind::PowerFailed,
            &result,
        );
        result
    }

    /// 转发真实引擎消费的下次启动字段（按来宾家族区分），供工作台列出/拦截未支持字段。
    fn supported_pending_fields(&self) -> &'static [ConfigField] {
        self.service.supported_pending_fields()
    }

    /// 按来宾家族转发家庭级消费契约；Ubuntu 与 macOS 的引擎字段集合不同。
    fn supported_pending_fields_for(
        &self,
        guest: taovm_domain::GuestProfile,
    ) -> &'static [ConfigField] {
        self.service.supported_pending_fields_for(guest)
    }

    /// 关机前的完整启动预检。
    ///
    /// 复用与真正重启相同的快照/克隆/安装互斥门禁和引擎深度预检，但不关机、
    /// 不写状态、不启动进程；失败时虚拟机与待应用配置保持不变。
    fn preflight_restart_apply(
        &self,
        id: MachineId,
        expected_revision: u64,
        expected_generation: u64,
        cancel: &CancelToken,
    ) -> Result<(), ServiceError> {
        self.ensure_no_snapshot_run(id, "重启并应用配置")?;
        self.ensure_clone_complete(id, "重启并应用配置")?;
        self.ensure_no_install_session(id, "重启并应用配置")?;
        self.ensure_not_ubuntu_starting(id, "重启并应用配置")?;
        self.service.preflight_restart_and_apply_pending(
            id,
            expected_revision,
            expected_generation,
            cancel,
        )
    }

    /// 重启并应用待生效配置。
    ///
    /// 先套用与启动相同的快照/克隆/安装/Ubuntu 启动标记门禁，避免关机后才发现
    /// 无法重新启动；修订、代次、有效差异、引擎消费字段、完整启动预检与取消检查
    /// 由应用用例统一完成。失败或取消后待应用配置仍保留；停机路径按旧代次收敛
    /// 来宾通道，成功则按新代次重新收敛且不覆盖原始失败原因。
    fn restart_and_apply_pending(
        &self,
        id: MachineId,
        expected_revision: u64,
        expected_generation: u64,
        cancel: &CancelToken,
    ) -> Result<StartResult, ServiceError> {
        let result = (|| -> Result<StartResult, ServiceError> {
            self.ensure_no_snapshot_run(id, "重启并应用配置")?;
            self.ensure_clone_complete(id, "重启并应用配置")?;
            self.ensure_no_install_session(id, "重启并应用配置")?;
            self.ensure_not_ubuntu_starting(id, "重启并应用配置")?;
            let result = self.service.restart_and_apply_pending(
                id,
                expected_revision,
                expected_generation,
                Self::holder()?,
                cancel,
            );
            match result {
                Ok(started) => {
                    self.reconcile_guest_generation(id);
                    Ok(started)
                }
                Err(error) => {
                    if self.machine_running_state(id) == Some(false)
                        && let Err(cleanup) = self.ensure_guest_reconciled(id)
                    {
                        let base_hint = error
                            .hint()
                            .map(str::to_owned)
                            .unwrap_or_else(|| "待应用配置仍会保留".to_owned());
                        return Err(error.with_hint(format!(
                            "{base_hint}；来宾通道未能关闭：{}",
                            cleanup.message()
                        )));
                    }
                    Err(error)
                }
            }
        })();
        self.record_activity_result(
            id,
            ActivityKind::PowerRestarted,
            ActivityKind::PowerFailed,
            &result,
        );
        result
    }

    /// Reconcile with the engine; no engine means a structured unavailable error.
    ///
    /// 观测到运行/暂停后会按代次收敛互通：重开后旧代次的监听必须关掉，但当前
    /// 代次的通道不能动。收敛失败不改变观测结果——状态事实已经由引擎确认。
    fn observe_machine(&self, id: MachineId) -> Result<ObservationResult, ServiceError> {
        let machine = self.service.get_machine(id)?;
        let result = if crate::ubuntu::supports_guest(&machine) {
            self.observe_ubuntu_machine(id)
        } else {
            self.service.observe_machine(id, &Self::cancel())
        };
        self.apps.invalidate_frame_generation(id);
        self.reconcile_guest_generation(id);
        match &result {
            Ok(observed) if observed.state == LifecycleState::Crashed => {
                self.record_activity_code(id, ActivityKind::Anomaly, "STATE_CRASHED");
            }
            Err(error) => self.record_activity_error(id, ActivityKind::Anomaly, error),
            _ => {}
        }
        result
    }

    /// 资源心跳：在调用方的后台执行器上取目标并采样。
    ///
    /// 目标解析会读仓储与引擎许可，采样会读进程表；两者都在锁外完成，
    /// 避免控制通道的只读查询被一次心跳阻塞。仓储暂时读不到时按“没有目标”
    /// 处理（下一次心跳再收敛），不会把旧值当成这次的新样本。
    fn refresh_machine_metrics(&self, foreground: bool) -> Result<(), ServiceError> {
        self.refresh_metrics(foreground);
        Ok(())
    }

    /// 读取缓存并按当前会话代次/状态过滤；不触发采样，不启动进程。
    fn machine_metrics(
        &self,
        id: MachineId,
    ) -> Result<Option<taovm_application::MachineMetrics>, ServiceError> {
        self.sampled_metrics(id)
    }

    /// 释放无法在界面内结算的意图态，并用权威观测结算。
    ///
    /// 安全边界：安装会话独占机器时不能恢复；本进程引擎仍在执行（`is_finished`
    /// 为 false）的会话必须拒绝，避免把正在执行的启动/暂停/停止抢过来。已结束
    /// 的会话先丢弃，再释放应用层意图与租约，最后按许可 + 进程身份观测：能证明
    /// 已退出就结算到 Stopped/Crashed；证明不了就保持待确认并提示关闭 QEMU。
    fn recover_machine(&self, id: MachineId) -> Result<Machine, ServiceError> {
        let result = (|| -> Result<Machine, ServiceError> {
            self.ensure_no_install_session(id, "恢复状态")?;
            // Ubuntu 机器的领域会话/许可与运行引擎是独立链路，不能落入 macOS
            // 的 WorkbenchEngine 恢复分支（否则领域 Unknown 会永久卡住）。
            if let Ok(machine) = self.service.get_machine(id)
                && crate::ubuntu::supports_guest(&machine)
            {
                let recovered = self.recover_ubuntu_machine(id)?;
                self.reconcile_guest_generation(id);
                return Ok(recovered);
            }
            let runtime = self.runtime_engine().runtime();
            if runtime.active_session(id.as_uuid())
                && !runtime.discard_finished_session(id.as_uuid())
            {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    "引擎仍在执行这台机器的操作，不能抢占恢复",
                )
                .with_hint("等当前操作确认或超时后再刷新；正在执行的会话不会因为恢复而被释放"));
            }
            self.service.recover_machine(id, &Self::cancel())?;
            self.apps.invalidate_frame_generation(id);
            let observed = self.service.observe_machine(id, &Self::cancel());
            self.reconcile_guest_generation(id);
            match observed {
                Ok(result) => Ok(result.machine),
                Err(error) => {
                    Err(error
                        .with_hint("已释放待确认状态；按提示刷新，或在系统中关闭该 QEMU 后再对账"))
                }
            }
        })();
        self.record_activity_result(id, ActivityKind::Takeover, ActivityKind::Anomaly, &result);
        result
    }

    /// 用户显式放弃无法证明的运行许可。
    ///
    /// 顺序是安全边界：
    /// 1. 本进程仍有活会话时必须正常关机，不能用“放弃”绕过；
    /// 2. 引擎先取 recovery 排它锁、排除同映像进程，再区分“许可缺失/可读/无法读取”，
    ///    最后写回退出；失败时保留原意图状态；
    /// 3. 成功后 `recover_machine` 释放意图与租约；
    /// 4. 最后用权威观测写入 `Stopped`，而不是直接改状态。
    fn abandon_unconfirmed_run(
        &self,
        id: MachineId,
        confirmed: bool,
    ) -> Result<Machine, ServiceError> {
        let result = (|| -> Result<Machine, ServiceError> {
            if !confirmed {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidRequest,
                    "放弃未确认运行需要用户显式确认",
                )
                .with_hint("先在任务管理器确认没有该运行时的 QEMU 进程，再勾选确认"));
            }
            self.ensure_no_install_session(id, "放弃未确认运行")?;
            // Ubuntu 机器按自身持久化许可与进程身份对账，不走 macOS 运行许可。
            let ubuntu_machine = self.service.get_machine(id)?;
            if crate::ubuntu::supports_guest(&ubuntu_machine) {
                let abandoned = self.abandon_ubuntu_unconfirmed_run(id, confirmed)?;
                self.reconcile_guest_generation(id);
                return Ok(abandoned);
            }
            let runtime = self.runtime_engine().runtime();
            if runtime.active_session(id.as_uuid())
                && !runtime.discard_finished_session(id.as_uuid())
            {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    "引擎仍在执行这台机器的操作，不能用放弃绕过",
                )
                .with_hint("先等待当前操作确认；有控制句柄时使用机器页的「关机」"));
            }
            let machine = self.service.get_machine(id)?;
            if !machine.state().is_active() {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    format!("虚拟机{}，没有需要放弃的运行许可", machine.state().label()),
                )
                .with_hint("先刷新状态；已结算的机器不需要放弃"));
            }
            // 写入的退出事实必须能在当前会话代次上被观测；没有会话时用机器最近代次。
            let generation = machine
                .session_generation()
                .unwrap_or_else(|| machine.generation());
            self.runtime_engine()
                .runtime()
                .abandon_unconfirmed(id.as_uuid(), generation, true)
                .map_err(map_run_error)?;
            // 释放意图/租约，让权威观测能写入终态。
            self.service.recover_machine(id, &Self::cancel())?;
            self.apps.invalidate_frame_generation(id);
            let observed = self.service.observe_machine(id, &Self::cancel())?.machine;
            // 放弃是“确认进程已不在”的写回，同样要清掉该代次的旧监听与秘密。
            self.reconcile_guest_generation(id);
            Ok(observed)
        })();
        self.record_activity_result(id, ActivityKind::Takeover, ActivityKind::Anomaly, &result);
        result
    }

    /// Request cancellation only; the task remains running until a checkpoint.
    fn request_cancel_operation_cancellable(
        &self,
        id: MachineId,
        expected_revision: u64,
        operation: OperationId,
        cancel: &CancelToken,
    ) -> Result<OperationResult, ServiceError> {
        let result =
            self.service
                .request_cancel_operation(id, expected_revision, operation, cancel);
        self.record_activity_result(
            id,
            ActivityKind::TaskCancelled,
            ActivityKind::Anomaly,
            &result,
        );
        result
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

    /// 报告构建层面接了什么引擎，而不从宿主矩阵推测。
    ///
    /// `NoEngine` 与真实引擎用不同的可用文案：前者说明“没有引擎”，后者说明
    /// “Windows x64 已接入，但每台机器仍需运行时/介质/安装证据”。两者都不自
    /// 行断言某台机器现在可以启动；那个判断只在 `start`/`observe` 的用例门禁
    /// 里发生，因此 CLI/MCP 无法借这条查询绕过预检。
    fn engine_availability(&self) -> EngineAvailability {
        self.service.engine().availability()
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
        self.prepare_restore_with_accelerator(
            request,
            RestoreAcceleratorPolicy::Whpx,
            cancel,
            observer,
        )
    }

    /// Prepare the recovery directory while persisting an explicit accelerator
    /// policy. All existing gates still run unchanged; only the dedicated
    /// isolated acceptance command calls this with TCG compatibility, while the
    /// normal workbench path above always requests the WHPX default.
    fn prepare_restore_with_accelerator(
        &self,
        request: RestorePreflightRequest,
        accelerator: RestoreAcceleratorPolicy,
        cancel: &CancelToken,
        observer: std::sync::Arc<dyn RestorePrepareObserver>,
    ) -> Result<RestorePrepareResult, ServiceError> {
        let machine_id = request.machine_id;
        let result = ManagerBackend::prepare_restore_with_accelerator_inner(
            self,
            request,
            accelerator,
            cancel,
            observer,
        );
        match &result {
            Ok(_) => {
                self.record_activity_code(machine_id, ActivityKind::InstallFinished, "PREPARED");
            }
            Err(error) if error.code() == ServiceErrorCode::Cancelled => {
                self.record_activity(machine_id, ActivityKind::InstallCancelled);
            }
            Err(error) => {
                self.record_activity_error(machine_id, ActivityKind::InstallFailed, error);
            }
        }
        result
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
        let machine_id = request.machine_id;
        let result = ManagerBackend::run_restore_install(self, request, cancel, observer);
        match &result {
            Ok(value) => {
                let (kind, code) = install::restore_install_activity(value);
                if let Some(code) = code {
                    self.record_activity_code(machine_id, kind, code);
                } else {
                    self.record_activity(machine_id, kind);
                }
            }
            Err(error) if error.code() == ServiceErrorCode::Cancelled => {
                self.record_activity(machine_id, ActivityKind::InstallCancelled);
            }
            Err(error) => {
                self.record_activity_error(machine_id, ActivityKind::InstallFailed, error);
            }
        }
        result
    }

    /// Explicit abandonment of a launch permit that cannot be proven. It writes
    /// back only after checking the permit/revision and seeing no approved QEMU
    /// process in the system table; it never kills by PID or deletes media.
    fn abandon_restore_launch(
        &self,
        request: RestoreLaunchAbandonRequest,
        cancel: &CancelToken,
    ) -> Result<RestoreInstallStatus, ServiceError> {
        let machine_id = request.machine_id;
        let result = ManagerBackend::abandon_restore_launch(self, request, cancel);
        self.record_activity_result(
            machine_id,
            ActivityKind::Takeover,
            ActivityKind::Anomaly,
            &result,
        );
        result
    }

    /// 查询工作台入口需要的内存会话标记，完整状态由后台读取。
    fn has_live_console(&self, id: MachineId) -> bool {
        ManagerBackend::has_live_console(self, id)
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

    /// P20c：Ubuntu 安装/试用的只读状态。
    ///
    /// 契约：只读机器记录、运行时锁、已绑定镜像与持久化运行许可；会话对账可能
    /// 写回一条“进程已不在”的退出事实（与 macOS 引擎一致）。不会创建磁盘。
    fn ubuntu_install_status(&self, id: MachineId) -> Result<UbuntuInstallStatus, ServiceError> {
        ManagerBackend::ubuntu_status(self, id)
    }

    /// P20c/P12：显式选择/更换本机 Tools 只读 ISO，完整校验后保存选择记录。
    ///
    /// 失败或取消保留旧选择；不执行介质、不挂载、不生成配对授权，也不影响其他机器。
    fn select_ubuntu_tools_media(
        &self,
        id: MachineId,
        iso_path: String,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        ManagerBackend::select_ubuntu_tools_media(self, id, iso_path, &CancelToken::new())
    }

    /// 可取消的 Tools 只读 ISO 选择；取消发生在写记录前，不替换旧选择。
    fn select_ubuntu_tools_media_cancellable(
        &self,
        id: MachineId,
        iso_path: String,
        cancel: &CancelToken,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        ManagerBackend::select_ubuntu_tools_media(self, id, iso_path, cancel)
    }

    /// 移除本机 Tools 只读介质选择；只删除本机选择记录，不删除用户 ISO 或进程。
    fn clear_ubuntu_tools_media(&self, id: MachineId) -> Result<UbuntuInstallStatus, ServiceError> {
        ManagerBackend::clear_ubuntu_tools_media(self, id)
    }

    /// P20c：启动一次 Ubuntu 会话（试用/安装/从系统盘启动）。
    fn start_ubuntu_session(
        &self,
        request: UbuntuStartRequest,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        let id = request.machine_id;
        let result = ManagerBackend::start_ubuntu(self, request);
        self.record_activity_result(
            id,
            ActivityKind::InstallStarted,
            ActivityKind::InstallFailed,
            &result,
        );
        result
    }

    /// P20c：停止 Ubuntu 会话并等待退出事实。
    fn stop_ubuntu_session(
        &self,
        id: MachineId,
        session: u64,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        let result = ManagerBackend::stop_ubuntu(self, id, session);
        self.record_activity_result(
            id,
            ActivityKind::InstallFinished,
            ActivityKind::InstallFailed,
            &result,
        );
        result
    }

    /// P20c：暂停 Ubuntu 会话（同一 QMP 通道）。
    fn pause_ubuntu_session(
        &self,
        id: MachineId,
        session: u64,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        let result = ManagerBackend::pause_ubuntu(self, id, session);
        self.record_activity_result(
            id,
            ActivityKind::PowerPaused,
            ActivityKind::PowerFailed,
            &result,
        );
        result
    }

    /// P20c：继续 Ubuntu 会话。
    fn resume_ubuntu_session(
        &self,
        id: MachineId,
        session: u64,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        let result = ManagerBackend::resume_ubuntu(self, id, session);
        self.record_activity_result(
            id,
            ActivityKind::PowerResumed,
            ActivityKind::PowerFailed,
            &result,
        );
        result
    }

    /// P20c：用户确认进程已不在后放弃无法证明的许可。
    fn abandon_ubuntu_session(
        &self,
        id: MachineId,
        session: u64,
        confirmed: bool,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        let result = ManagerBackend::abandon_ubuntu(self, id, session, confirmed);
        self.record_activity_result(id, ActivityKind::Takeover, ActivityKind::Anomaly, &result);
        result
    }

    /// P20win：Windows 11 x64 只读预检。只读取机器记录、镜像库元数据与只读宿主
    /// 探测事实，不执行介质、不读用户镜像内容、不写盘。
    fn windows_preflight(&self, id: MachineId) -> Result<WindowsPreflightResult, ServiceError> {
        ManagerBackend::windows_preflight(self, id)
    }

    /// P20win：可取消的只读预检，取消令牌继续传给 HostProbe 子进程。
    fn windows_preflight_cancellable(
        &self,
        id: MachineId,
        cancel: &CancelToken,
    ) -> Result<WindowsPreflightResult, ServiceError> {
        ManagerBackend::windows_preflight_cancellable(self, id, cancel)
    }

    /// P20win：Windows 11 安装授权门禁。授权缺失在任何读取/探测/写入之前拒绝；
    /// 授权齐全后仍补齐经核验组件与执行适配器门禁。
    fn start_windows_install(
        &self,
        request: WindowsInstallRequest,
    ) -> Result<WindowsPreflightResult, ServiceError> {
        ManagerBackend::start_windows_install(self, request)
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
    /// 回环转发报告：只读 + 现场取证，不拿计划/ACK 充当监听。
    fn port_forward_report(
        &self,
        id: MachineId,
    ) -> Result<taovm_application::PortForwardReportView, ServiceError> {
        ManagerBackend::port_forward_report(self, id)
    }

    /// 连接区域快照：只读，地址来源靠引擎确认或用户显式声明。
    fn ssh_connection(
        &self,
        id: MachineId,
    ) -> Result<taovm_application::SshConnectionView, ServiceError> {
        ManagerBackend::ssh_connection(self, id)
    }

    /// 保存连接表单；指纹替换的两个确认由应用层裁决。
    fn save_ssh_connection(
        &self,
        id: MachineId,
        draft: taovm_application::ConnectionDraft,
    ) -> Result<taovm_application::SshConnectionView, ServiceError> {
        ManagerBackend::save_ssh_connection(self, id, draft)
    }

    /// 保存并检测一次 SSH 应答；取消时结果不落盘。
    fn probe_ssh_connection(
        &self,
        id: MachineId,
        draft: taovm_application::ConnectionDraft,
        cancel: &CancelToken,
    ) -> Result<taovm_application::SshConnectionView, ServiceError> {
        ManagerBackend::probe_ssh_connection(self, id, draft, cancel)
    }

    /// 记录一次用户确认（地址归属 / 指纹匹配 / 登录 / 清除登录）。
    fn confirm_ssh_connection(
        &self,
        id: MachineId,
        draft: taovm_application::ConnectionDraft,
        confirmation: taovm_application::SshConfirmation,
    ) -> Result<taovm_application::SshConnectionView, ServiceError> {
        ManagerBackend::confirm_ssh_connection(self, id, draft, confirmation)
    }

    /// 用户显式点击「使用 Kerminal 打开」：重新读取已保存连接并严格校验链接后，
    /// 交给桌面平台适配器交给系统默认处理程序；不写记录、不探测、不代替用户保存连接。
    fn open_kerminal_connection(
        &self,
        id: MachineId,
        opener: &dyn taovm_application::KerminalLinkOpener,
    ) -> Result<(), ServiceError> {
        ManagerBackend::open_kerminal_connection(self, id, opener)
    }

    /// 共享目录页：只读台账与配置候选，不触发任何目录访问。
    fn shared_folders(&self, id: MachineId) -> Result<SharedFolderView, ServiceError> {
        let machine = self.service.get_machine(id)?;
        self.shares.view(&machine)
    }

    /// 登记一次待确认请求；此时尚未授权任何访问。
    /// 共享目录必须位于受管机器目录之外，否则在登记阶段就撤销请求并拒绝。
    fn share_prepare(
        &self,
        id: MachineId,
        host_path: &str,
        label: &str,
    ) -> Result<SharedFolderApprovalView, ServiceError> {
        self.service.get_machine(id)?;
        let preview = self.shares.prepare(id, host_path, label)?;
        if let Err(error) = self.ensure_share_path_safe(&preview.host_path) {
            let _ = self.shares.decline(id, &preview.request_id);
            return Err(error);
        }
        Ok(preview)
    }

    /// 用户确认后保存台账，并在通道已监听时立即同步数据面。
    /// 确认前再次从待确认请求取回规范路径核对受管目录边界；重叠时撤销请求，
    /// 不写入任何授权。
    fn share_confirm(
        &self,
        id: MachineId,
        request_id: &str,
        allow_write: bool,
    ) -> Result<SharedFolderView, ServiceError> {
        let host_path = self.shares.pending_host_path(id, request_id)?;
        if let Err(error) = self.ensure_share_path_safe(&host_path) {
            let _ = self.shares.decline(id, request_id);
            return Err(error);
        }
        let change = self.shares.confirm(id, request_id, allow_write)?;
        self.apply_share_change(id, &change)?;
        let machine = self.service.get_machine(id)?;
        self.shares.view(&machine)
    }

    /// 拒绝待确认请求；只丢弃这次请求，不改变已确认记录。
    fn share_decline(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<SharedFolderView, ServiceError> {
        self.shares.decline(id, request_id)?;
        let machine = self.service.get_machine(id)?;
        self.shares.view(&machine)
    }

    /// 撤销共享；已监听通道会立即取消该目录上的在途传输。
    fn share_revoke(
        &self,
        id: MachineId,
        share_id: &str,
    ) -> Result<SharedFolderView, ServiceError> {
        let change = self.shares.revoke(id, share_id)?;
        self.apply_share_change(id, &change)?;
        let machine = self.service.get_machine(id)?;
        self.shares.view(&machine)
    }

    /// 用户对身份恢复的历史记录再次确认。
    /// 历史记录同样必须通过受管目录边界校验，避免旧台账借此重新激活重叠路径。
    fn share_revalidate(
        &self,
        id: MachineId,
        share_id: &str,
    ) -> Result<SharedFolderView, ServiceError> {
        let host_path = self.shares.recorded_root_for_share(id, share_id)?;
        self.ensure_share_path_safe(&host_path)?;
        let change = self.shares.revalidate(id, share_id)?;
        self.apply_share_change(id, &change)?;
        let machine = self.service.get_machine(id)?;
        self.shares.view(&machine)
    }

    fn guest_interop(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        self.guest.snapshot(id)
    }

    /// 纯读取互通快照：不关闭失效通道，供 `tools_status`/`vm_diagnose` 等只读入口使用。
    fn guest_interop_read_only(&self, id: MachineId) -> Result<GuestInteropReadOnly, ServiceError> {
        self.guest.read_only_status(id)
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

    /// 重置固定回环端口；不删除身份与配对，只让下次启动重新选取。
    fn guest_reset_channel_port(
        &self,
        id: MachineId,
    ) -> Result<GuestInteropSnapshot, ServiceError> {
        self.guest.reset_channel_port(id)
    }

    /// 批准续接请求：只接受互通页当前显示的请求标识。
    fn guest_approve_refresh(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<GuestInteropSnapshot, ServiceError> {
        self.guest.approve_refresh(id, request_id)
    }

    /// 拒绝续接请求：只接受互通页当前显示的请求标识。
    fn guest_reject_refresh(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<GuestInteropSnapshot, ServiceError> {
        self.guest.reject_refresh(id, request_id)
    }

    /// 清除未批准的续接请求，让设备重新发起。
    fn guest_restart_refresh(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<GuestInteropSnapshot, ServiceError> {
        self.guest.restart_refresh(id, request_id)
    }

    /// 只读一致性检查；不登记任务租约，打开页面不会挡住启动。
    ///
    /// 对 Ubuntu 机器先返回启动中/运行中/未确认的具名阻断；只有明确停机的
    /// Ubuntu 才继续落到适配器的“只支持 macOS”说明，避免把正在写盘的机器
    /// 误报成仅仅“不支持家族”。
    fn snapshot_readiness(&self, id: MachineId) -> Result<SnapshotReadiness, ServiceError> {
        let machine = self.service.get_machine(id)?;
        if machine.spec().guest.family == taovm_domain::GuestFamily::Linux
            && let Some(blocker) = self.ubuntu_snapshot_blocker(id)?
        {
            return Ok(SnapshotReadiness {
                ready: false,
                blockers: vec![blocker],
                evidence: Vec::new(),
            });
        }
        self.snapshots.readiness(id)
    }

    /// 磁盘上的快照列表；重启后重开页面就靠它恢复。
    fn snapshot_library(&self, id: MachineId) -> Result<SnapshotLibrary, ServiceError> {
        self.snapshots.library(id)
    }

    /// 创建快照。界面在后台执行器上调用；本方法不触碰视图。
    ///
    /// 为什么在这里登记一次运行：控制通道与安装都要看见“这台机器正在复制”。
    /// 快照与**安装**两个方向在同一把协调锁（`coordination`）内“检查对方 + 登记
    /// 自己”；启动不在这把锁里登记（它没有可登记的内存事实），只在进入用例前做
    /// 一次提示性检查，真正的互斥由机器 OS 锁保证。OS 锁仍是跨进程的最后一道防线。
    fn snapshot_create(
        &self,
        request: SnapshotCreateRequest,
        cancel: &CancelToken,
        observer: Arc<dyn SnapshotObserver>,
    ) -> Result<SnapshotEntry, ServiceError> {
        let machine_id = request.machine_id;
        let progress = Arc::new(snapshot::tasks::ProgressCell::default());
        let begun = {
            // 临界区只包含“查安装 + 登记”，不包含任何磁盘 I/O。
            let _gate = self
                .coordination
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match self.ensure_snapshot_source_quiet(machine_id) {
                Ok(()) => self.snapshot_runs.begin(
                    machine_id,
                    SnapshotOrigin::Desktop,
                    None,
                    &request,
                    cancel,
                    progress.clone(),
                ),
                Err(error) => Err(error),
            }
        };
        let (mut reservation, _status) = match begun {
            Ok(begun) => begun,
            Err(error) => {
                self.record_activity_error(machine_id, ActivityKind::SnapshotFailed, &error);
                return Err(error);
            }
        };
        {
            // 与后台运行的终态共用活动顺序锁，旧终态一定先于新开始写入。
            let order = self.snapshot_runs.activity_order();
            let _order = order
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.record_activity(machine_id, ActivityKind::SnapshotStarted);
        }
        // 界面自己的进度观察者与登记表共用同一帧：控制通道因此能看到工作台正在
        // 复制到哪里，而不是只看到一句“正在创建”。
        let tee = Arc::new(TeeSnapshotObserver {
            first: observer,
            second: progress as Arc<dyn SnapshotObserver>,
        });
        let result = self.snapshots.create(&request, cancel, tee.as_ref());
        // 复制结束（成功/失败/取消）写回终态并撤销登记：列表刷新不应该再看到
        // “正在创建”，控制通道也能查到这次工作台运行的结局。
        reservation.complete(result.clone());
        result
    }

    /// 重新校验一个完整快照。
    fn snapshot_verify(
        &self,
        id: MachineId,
        snapshot: SnapshotId,
        cancel: &CancelToken,
        observer: Arc<dyn SnapshotObserver>,
    ) -> Result<SnapshotVerifyReport, ServiceError> {
        let result = self
            .snapshots
            .verify(id, snapshot, cancel, observer.as_ref());
        match &result {
            Ok(report) if report.ok => {
                self.record_activity(id, ActivityKind::SnapshotVerified);
            }
            Ok(_) => {
                self.record_activity_code(id, ActivityKind::SnapshotFailed, "VERIFY_FAILED");
            }
            Err(error) if error.code() == ServiceErrorCode::Cancelled => {
                self.record_activity(id, ActivityKind::SnapshotCancelled);
            }
            Err(error) => self.record_activity_error(id, ActivityKind::SnapshotFailed, error),
        }
        result
    }

    /// 只读克隆判定：不创建机器、不写快照。
    ///
    /// 启动中/运行中/未确认 Ubuntu 来源先返回统一 Ubuntu 阻断；否则只读判定
    /// 可能穿过尚未落盘的内存启动标记，给出误导的清单错误。
    fn snapshot_clone_readiness(
        &self,
        source: MachineId,
        snapshot: SnapshotId,
    ) -> Result<SnapshotCloneReadiness, ServiceError> {
        let machine = self.service.get_machine(source)?;
        if machine.spec().guest.family == taovm_domain::GuestFamily::Linux
            && let Some(blocker) = self.ubuntu_snapshot_blocker(source)?
        {
            return Ok(SnapshotCloneReadiness {
                ready: false,
                source_name: machine.name().as_str().to_owned(),
                snapshot_label: String::new(),
                disk_bytes: 0,
                boot_volume_bytes: 0,
                blockers: vec![blocker],
                evidence: Vec::new(),
            });
        }
        self.snapshots.clone_readiness(source, snapshot)
    }

    /// 从已核验快照克隆成新机器；工作台在后台执行器上调用。
    ///
    /// 与 `snapshot_create` 一样登记到同一张运行表：控制通道能看到工作台正在克隆，
    /// 来源机器上的启动/安装也会按“正在复制”得到提示性拒绝。
    fn snapshot_clone(
        &self,
        request: SnapshotCloneRequest,
        cancel: &CancelToken,
        observer: Arc<dyn SnapshotCloneObserver>,
    ) -> Result<SnapshotCloneReport, ServiceError> {
        let source = request.source_machine_id;
        let progress = Arc::new(snapshot::tasks::ProgressCell::default());
        let begun = {
            let _gate = self
                .coordination
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match self.ensure_snapshot_source_quiet(source) {
                Ok(()) => self.snapshot_runs.begin_run(
                    source,
                    taovm_application::SnapshotTaskKind::Clone,
                    SnapshotOrigin::Desktop,
                    None,
                    request.name.as_deref(),
                    cancel,
                    progress.clone(),
                ),
                Err(error) => Err(error),
            }
        };
        let (mut reservation, _status) = match begun {
            Ok(begun) => begun,
            Err(error) => {
                self.record_activity_error(source, ActivityKind::SnapshotFailed, &error);
                return Err(error);
            }
        };
        {
            let order = self.snapshot_runs.activity_order();
            let _order = order
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.record_activity(source, ActivityKind::SnapshotStarted);
        }
        let tee = Arc::new(TeeCloneObserver {
            first: observer,
            second: progress as Arc<dyn SnapshotCloneObserver>,
        });
        let result = self
            .snapshots
            .clone_from_snapshot(&request, cancel, tee.as_ref());
        reservation.complete_clone(result.clone());
        result
    }

    /// 目标机器上的持久克隆现场；用于重开后显示“克隆中/失败/完成”。
    fn snapshot_clone_status(
        &self,
        target: MachineId,
    ) -> Result<Option<SnapshotCloneStatus>, ServiceError> {
        self.snapshots.clone_status(target)
    }

    /// 便携导出的只读预检：复用克隆来源检查，不创建文件或机器。
    fn snapshot_portable_export_readiness(
        &self,
        source: MachineId,
        snapshot: SnapshotId,
    ) -> Result<SnapshotPortableExportReadiness, ServiceError> {
        self.snapshots.portable_export_readiness(source, snapshot)
    }

    /// 导出已核验停机快照为单文件便携包。
    ///
    /// 与快照创建/克隆共用同一 `SnapshotService`：来源预检、已校验清单绑定与
    /// 逐块取消只有一份实现；这一步不修改原机、原快照或任何运行会话。
    fn snapshot_portable_export(
        &self,
        request: SnapshotPortableExportRequest,
        cancel: &CancelToken,
        observer: Arc<dyn SnapshotObserver>,
    ) -> Result<SnapshotPortableExportReport, ServiceError> {
        self.snapshots
            .portable_export(&request, cancel, observer.as_ref())
    }

    /// 便携导入的只读预检：不创建机器、不写文件。
    fn snapshot_portable_import_readiness(
        &self,
        package_path: String,
    ) -> Result<SnapshotPortableImportReadiness, ServiceError> {
        self.snapshots.portable_import_readiness(&package_path)
    }

    /// 可取消的便携导入预检；取消在文件/块边界生效且不创建机器。
    fn snapshot_portable_import_readiness_cancellable(
        &self,
        package_path: String,
        cancel: &CancelToken,
    ) -> Result<SnapshotPortableImportReadiness, ServiceError> {
        self.snapshots
            .portable_import_readiness_cancellable(&package_path, cancel)
    }

    /// 从便携包创建新 UUID 机器；失败/取消保留目标机器与持久现场。
    fn snapshot_portable_import(
        &self,
        request: SnapshotPortableImportRequest,
        cancel: &CancelToken,
        observer: Arc<dyn SnapshotObserver>,
    ) -> Result<SnapshotPortableImportReport, ServiceError> {
        self.snapshots
            .portable_import(&request, cancel, observer.as_ref())
    }

    /// 目标机器上的持久便携导入现场；重开后显示导入结果与失败现场。
    fn snapshot_portable_import_status(
        &self,
        target: MachineId,
    ) -> Result<Option<SnapshotPortableImportStatus>, ServiceError> {
        self.snapshots.portable_import_status(target)
    }

    /// 就地恢复一份已核验停机快照；工作台在后台执行器上调用。
    ///
    /// 与创建/克隆共用同一张运行登记表与活动时间线：活动或未结算的恢复会阻断
    /// 整机移除/删除/启动，且本操作自身也会拒绝已移除记录。
    fn snapshot_restore(
        &self,
        request: SnapshotRestoreRequest,
        cancel: &CancelToken,
        observer: Arc<dyn SnapshotObserver>,
    ) -> Result<SnapshotRestoreReport, ServiceError> {
        let machine_id = request.machine_id;
        let progress = Arc::new(snapshot::tasks::ProgressCell::default());
        let begun = {
            let _gate = self
                .coordination
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match self.ensure_snapshot_source_quiet(machine_id) {
                Ok(()) => self.snapshot_runs.begin_run(
                    machine_id,
                    taovm_application::SnapshotTaskKind::Restore,
                    SnapshotOrigin::Desktop,
                    None,
                    None,
                    cancel,
                    progress.clone(),
                ),
                Err(error) => Err(error),
            }
        };
        let (mut reservation, _status) = match begun {
            Ok(begun) => begun,
            Err(error) => {
                self.record_activity_error(machine_id, ActivityKind::SnapshotFailed, &error);
                return Err(error);
            }
        };
        {
            let order = self.snapshot_runs.activity_order();
            let _order = order
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.record_activity(machine_id, ActivityKind::SnapshotStarted);
        }
        let tee = Arc::new(TeeSnapshotObserver {
            first: observer,
            second: progress as Arc<dyn SnapshotObserver>,
        });
        let result = self.snapshots.restore(&request, cancel, tee.as_ref());
        reservation.complete_restore(result.clone());
        result
    }

    /// 最近一次快照恢复事务的持久状态。
    fn snapshot_restore_status(
        &self,
        machine_id: MachineId,
    ) -> Result<Option<SnapshotRestoreStatus>, ServiceError> {
        self.snapshots.restore_status(machine_id)
    }

    /// 删除一份本机快照；与创建/克隆共用同一张运行登记表与活动时间线。
    fn snapshot_delete(
        &self,
        request: SnapshotDeleteRequest,
        cancel: &CancelToken,
        observer: Arc<dyn SnapshotObserver>,
    ) -> Result<SnapshotDeleteReport, ServiceError> {
        let machine_id = request.machine_id;
        let progress = Arc::new(snapshot::tasks::ProgressCell::default());
        let begun = {
            let _gate = self
                .coordination
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match self.ensure_snapshot_source_quiet(machine_id) {
                Ok(()) => self.snapshot_runs.begin_run(
                    machine_id,
                    taovm_application::SnapshotTaskKind::Delete,
                    SnapshotOrigin::Desktop,
                    None,
                    None,
                    cancel,
                    progress.clone(),
                ),
                Err(error) => Err(error),
            }
        };
        let (mut reservation, _status) = match begun {
            Ok(begun) => begun,
            Err(error) => {
                self.record_activity_error(machine_id, ActivityKind::SnapshotFailed, &error);
                return Err(error);
            }
        };
        {
            let order = self.snapshot_runs.activity_order();
            let _order = order
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.record_activity(machine_id, ActivityKind::SnapshotStarted);
        }
        let tee = Arc::new(TeeSnapshotObserver {
            first: observer,
            second: progress as Arc<dyn SnapshotObserver>,
        });
        let result = self.snapshots.delete(&request, cancel, tee.as_ref());
        reservation.complete_delete(result.clone());
        result
    }

    /// 同一瞬间的后台快照事实：当前运行 + 最近一次终态。
    ///
    /// 为什么不在 trait 里拆成两个方法：`running` 与 `last_run` 是同一张登记表的两个
    /// 字段，分两次读会在“上一条结束、下一条受理”的窗口拼出两次不同运行的组合。
    /// 管理器只暴露 `SnapshotRuns::observe` 的成对结果，UI 与控制通道共用同一条路径。
    fn snapshot_observation(&self, id: MachineId) -> Result<SnapshotObservation, ServiceError> {
        self.snapshot_runs.observe(id)
    }

    /// 受理一个后台快照任务并立即返回。
    ///
    /// 与 `snapshot_create` 共用同一个 `SnapshotService`：同机单飞、一致性门禁、
    /// 空间与数量上限全部只实现一次，因此控制入口无法绕过工作台看到的规则。
    ///  `client` 只用于撤销单个客户端时精确停止它自己的运行。
    fn snapshot_start_task(
        &self,
        request: SnapshotCreateRequest,
        client: Option<String>,
    ) -> Result<SnapshotTaskStatus, ServiceError> {
        let machine_id = request.machine_id;
        let (start_tx, start_rx) = std::sync::mpsc::channel();
        // 为什么把登记也放进同一个临界区：只查不登记会留下一个窗口——快照这边
        // 刚确认“没有安装任务”，安装那边就在两步之间完成自己的检查并登记，两边
        // 各自都看到“对方不在”却同时开始。Gated start 只做内存登记和创建工作线程，
        // 工作线程在闸门外等待；SQLite 开始事件在释放此锁后写入。
        let result = {
            let _gate = self
                .coordination
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match self.ensure_snapshot_source_quiet(machine_id) {
                Ok(()) => self.snapshot_runs.start_gated(
                    self.snapshots.clone(),
                    request,
                    client,
                    Some(start_rx),
                ),
                Err(error) => Err(error),
            }
        };
        match &result {
            Ok(_) => {
                let order = self.snapshot_runs.activity_order();
                let _order = order
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                self.record_activity(machine_id, ActivityKind::SnapshotStarted);
                // 开始事件写完后才放行工作线程；即使写库失败也放行，避免挂死线程。
                let _ = start_tx.send(());
            }
            Err(error) => {
                self.record_activity_error(machine_id, ActivityKind::SnapshotFailed, error);
            }
        }
        result
    }

    /// 控制通道受理从已核验快照克隆成新机器。
    ///
    /// 与快照创建共用登记表与协调锁：来源机器正在拍快照/克隆时不会并行开始第二个
    /// 复制；取消与策略停止也走同一套所有权检查。
    fn snapshot_start_clone(
        &self,
        request: SnapshotCloneRequest,
        client: Option<String>,
    ) -> Result<SnapshotTaskStatus, ServiceError> {
        let source = request.source_machine_id;
        let (start_tx, start_rx) = std::sync::mpsc::channel();
        let result = {
            let _gate = self
                .coordination
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match self.ensure_snapshot_source_quiet(source) {
                Ok(()) => self.snapshot_runs.start_clone_gated(
                    self.snapshots.clone(),
                    request,
                    client,
                    Some(start_rx),
                ),
                Err(error) => Err(error),
            }
        };
        match &result {
            Ok(_) => {
                let order = self.snapshot_runs.activity_order();
                let _order = order
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                self.record_activity(source, ActivityKind::SnapshotStarted);
                let _ = start_tx.send(());
            }
            Err(error) => {
                self.record_activity_error(source, ActivityKind::SnapshotFailed, error);
            }
        }
        result
    }

    /// 控制入口取消：只取消同一客户端受理、且调用方刚观察到的那一条运行。
    ///
    /// 三个条件（来源、客户端、`task_id`）在登记表的同一把锁内核对，因此“观察 →
    /// 取消”之间的任何交错都不会把取消落到下一次任务上。
    fn snapshot_cancel_task(
        &self,
        id: MachineId,
        expected: Option<SnapshotRunId>,
        client: &str,
    ) -> Result<SnapshotTaskStatus, ServiceError> {
        self.snapshot_runs.cancel_control(id, expected, client)
    }

    /// 工作台取消：用户拥有这台机器，可以停止任何来源的运行。
    fn snapshot_cancel_run(&self, id: MachineId) -> Result<SnapshotTaskStatus, ServiceError> {
        self.snapshot_runs.cancel(id)
    }

    /// 策略级停止：禁用入口、用户接管、撤销授权时由控制通道调用。
    fn snapshot_stop_control_runs(&self, client: Option<&str>) -> usize {
        self.snapshot_runs.stop_control(client)
    }

    /// P17b：启动器与目录快照。代次在这里现读，不让视图缓存，所以重启前打开的
    /// 窗口不会被当成当前会话。
    fn apps_snapshot(&self, id: MachineId) -> Result<AppsSnapshot, ServiceError> {
        let generation = self.apps_generation(id)?;
        self.apps.snapshot(id, generation)
    }

    /// P17b：经选定的适配器刷新一次目录。
    fn apps_refresh(&self, id: MachineId) -> Result<AppsSnapshot, ServiceError> {
        let generation = self.apps_generation(id)?;
        self.apps.refresh(id, generation)
    }

    /// P17b：加入固定应用并持久化手动顺序。
    fn apps_add(
        &self,
        id: MachineId,
        group: GroupKind,
        bundles: Vec<String>,
    ) -> Result<AppsMutation, ServiceError> {
        let generation = self.apps_generation(id)?;
        self.apps.add(id, generation, group, bundles)
    }

    /// P17b：移除一个固定应用。
    fn apps_remove(
        &self,
        id: MachineId,
        group: GroupKind,
        bundle: String,
    ) -> Result<AppsMutation, ServiceError> {
        let generation = self.apps_generation(id)?;
        self.apps.remove(id, generation, group, bundle)
    }

    /// P17b：在手动顺序内移动一个固定应用。
    fn apps_move(
        &self,
        id: MachineId,
        group: GroupKind,
        bundle: String,
        target: usize,
    ) -> Result<AppsMutation, ServiceError> {
        let generation = self.apps_generation(id)?;
        self.apps.move_to(id, generation, group, bundle, target)
    }

    /// P17b：持久化启动器排序方式。
    fn apps_set_sort(&self, id: MachineId, sort: AppsSort) -> Result<AppsSnapshot, ServiceError> {
        let generation = self.apps_generation(id)?;
        self.apps.set_sort(id, generation, sort)
    }

    /// P17b：把一次打开手势解析为窗口指令。
    fn apps_open(
        &self,
        id: MachineId,
        bundle: String,
        mode: OpenMode,
    ) -> Result<AppsOpenResult, ServiceError> {
        let generation = self.apps_generation(id)?;
        // 工作台磁贴是本地用户手势：成功后登记一条等待主线程真实回报的展示
        // 记录，不在这里猜“已展示”，也不改变控制通道的 app_launch 路径。
        self.apps.open_local(id, generation, bundle, mode)
    }

    /// P19d：启动/复用应用并等待工作台确认宿主窗口。
    ///
    /// 授权已由控制通道的配对与连接检查完成；这里只做使用例需要的代次解析与
    /// 取消传递，不重新解释“谁可以启动应用”。
    fn apps_launch(&self, command: &AppOpenCommand<'_>) -> Result<AppControlOutcome, ServiceError> {
        let generation = self.apps_generation(command.machine)?;
        self.apps.launch(&AppOpenCommand {
            generation,
            ..*command
        })
    }

    /// P19d：为已运行应用附着宿主窗口（不启动）。
    fn apps_attach(
        &self,
        command: &AppAttachCommand<'_>,
    ) -> Result<AppControlOutcome, ServiceError> {
        let generation = self.apps_generation(command.machine)?;
        self.apps.attach(&AppAttachCommand {
            generation,
            ..*command
        })
    }

    /// P19d：聚焦已有代理窗口；窗口不存在时返回结构化拒绝。
    fn apps_window_focus(
        &self,
        command: &AppWindowFocusCommand<'_>,
    ) -> Result<AppControlOutcome, ServiceError> {
        let generation = self.apps_generation(command.machine)?;
        self.apps.focus_window(&AppWindowFocusCommand {
            generation,
            ..*command
        })
    }

    /// P19d：宿主窗口请求记录；只读，供 `window_list` 解释展示状态。
    fn apps_host_window_records(
        &self,
        id: MachineId,
    ) -> Result<Vec<AppWindowRecord>, ServiceError> {
        Ok(self.apps.host_window_records(id))
    }

    /// P19d：工作台取走待处理的宿主窗口请求。
    ///
    /// 当前引擎代次由管理器现读：交接复核必须用**现在**的代次读取快照，否则
    /// 一次停开机会被回绑到旧代次，反而掩盖真正的会话变化。暂时读不到时返回
    /// 有限重试提示，工作台只安排一次重拉，不会空闲轮询。
    fn apps_take_host_window_requests(&self) -> Result<HostWindowPull, ServiceError> {
        Ok(self
            .apps
            .take_host_window_requests(|machine| self.apps_generation(machine)))
    }

    /// P19d：工作台回报一条请求的结果；只唤醒等待者，不触达适配器。
    fn apps_report_host_window(
        &self,
        request_id: u64,
        outcome: AppWindowOutcome,
    ) -> Result<(), ServiceError> {
        self.apps.report_host_window(request_id, outcome);
        Ok(())
    }

    /// 工作台回报真实宿主窗口观察；是否被接受由管理器按当前会话戳与请求终态
    /// 判断并返回。调用方据此拒绝迟到观察，并在请求已取消时销毁刚建出的窗口。
    fn apps_observe_host_window(
        &self,
        observation: HostWindowObservation,
    ) -> Result<bool, ServiceError> {
        Ok(self.apps.observe_host_window(observation))
    }

    /// 工作台确认宿主窗口已销毁，清除当前会话下该窗口的展示记录。
    fn apps_forget_host_window(
        &self,
        id: MachineId,
        machine_generation: Option<u64>,
        session_generation: u64,
        key: AppsWindowKey,
    ) -> Result<(), ServiceError> {
        let _ = self
            .apps
            .forget_host_window(id, machine_generation, session_generation, key);
        Ok(())
    }

    /// P19e：用户接管、关闭入口、全部撤销或关闭宿主时，停止尚未执行的窗口请求。
    fn apps_stop_host_windows(&self) -> usize {
        self.apps
            .stop_host_window_requests("用户接管、关闭入口或撤销全部授权")
    }

    /// P19f：撤销单个客户端时只停止它自己创建、且没有其他客户端在等的请求。
    fn apps_stop_host_windows_for(&self, client_id: &str) -> usize {
        self.apps.stop_host_window_requests_for_client(client_id)
    }

    /// P19：显式导出一个固定应用。目录由管理器拥有，已有文件绝不覆盖。
    fn apps_export_shortcut(
        &self,
        id: MachineId,
        bundle: String,
        mode: OpenMode,
    ) -> Result<HostShortcutExport, ServiceError> {
        let generation = self.apps_generation(id)?;
        self.apps.export_shortcut(id, generation, bundle, mode)
    }

    /// P19：读取冷启动时用户显式指定的快捷方式文件。
    fn apps_read_shortcut(&self, path: String) -> Result<HostShortcut, ServiceError> {
        self.apps.read_shortcut(Path::new(&path))
    }

    /// P19：经与应用磁贴相同的后端与服务激活快捷方式。应用层会拒绝待确认
    /// 的冷启动请求，所以这里不可能“顺手”跳过用户决定。
    fn apps_activate_shortcut(
        &self,
        shortcut: HostShortcut,
        dispatch: ShortcutDispatch,
    ) -> Result<AppsOpenResult, ServiceError> {
        let generation = self.apps_generation(shortcut.machine())?;
        self.apps.activate_shortcut(&shortcut, dispatch, generation)
    }

    /// P19b：把同一数据根第二次启动带来的快捷方式请求排队等待确认。
    ///
    /// 只做三件事：限大小读取、严格解析、入一个去重且有上限的队列。它不激活、
    /// 不启动应用、不修改布局，也不建立任何客户端身份；确认仍必须发生在正在运行
    /// 的工作台里。
    fn apps_queue_shortcut_handoff(&self, path: String) -> Result<HostShortcut, ServiceError> {
        self.apps.accept_handoff(Path::new(&path))
    }

    /// P19b：取走一条等待确认的交接请求；没有则返回 `None`。
    fn apps_take_pending_shortcut(&self) -> Result<Option<HostShortcut>, ServiceError> {
        Ok(self.apps.take_pending_shortcut())
    }

    /// P17b：聚焦/关闭/重开/重试一个代理窗口。
    fn apps_window_command(
        &self,
        id: MachineId,
        key: AppsWindowKey,
        command: AppsWindowCommand,
    ) -> Result<AppsSnapshot, ServiceError> {
        // 输入/焦点/尺寸热路径不逐事件预读仓储；AppsRuntime 在服务锁内使用
        // 权威内存代次缓存，生命周期动作会同步失效该缓存。
        self.apps.window_command(id, None, key, command)
    }

    /// 用原代次与完整窗口实例身份受控关闭代理；旧回调不会命中同键新窗。
    fn apps_claim_window_owner(
        &self,
        id: MachineId,
        key: AppsWindowKey,
        owner: AppsWindowOwnerId,
    ) -> Result<(), ServiceError> {
        let _ = self.apps.claim_window_owner(id, key, owner);
        Ok(())
    }

    /// 显式恢复类命令按窗口所有权与当前实例收敛；旧窗口命令不作用于新实例。
    fn apps_window_command_owned(
        &self,
        id: MachineId,
        machine_generation: Option<u64>,
        session_generation: u64,
        owner: AppsWindowOwnerId,
        expected: AppsWindowInstance,
        command: AppsWindowCommand,
    ) -> Result<AppsSnapshot, ServiceError> {
        self.apps.window_command_owned(
            id,
            machine_generation,
            session_generation,
            owner,
            expected,
            command,
        )
    }

    /// 按窗口所有权受控关闭；同一窗口在途恢复收敛后再关闭当前流。
    fn apps_close_window(
        &self,
        id: MachineId,
        machine_generation: Option<u64>,
        session_generation: u64,
        owner: AppsWindowOwnerId,
        instance: AppsWindowInstance,
    ) -> Result<AppsSnapshot, ServiceError> {
        self.apps
            .close_window_owned(id, machine_generation, session_generation, owner, instance)
    }

    /// P17b：开始通道重连；窗口与来宾应用都保留。只有适配器握手成功才返回 `Ok`。
    fn apps_reconnect_owned(
        &self,
        id: MachineId,
        machine_generation: Option<u64>,
        session_generation: u64,
        owner: AppsWindowOwnerId,
        expected: AppsWindowInstance,
    ) -> Result<AppsSnapshot, ServiceError> {
        self.apps
            .reconnect_owned(id, machine_generation, session_generation, owner, expected)
    }

    fn apps_reconnect(&self, id: MachineId) -> Result<AppsSnapshot, ServiceError> {
        let generation = self.apps_generation(id)?;
        self.apps.reconnect(id, generation)
    }

    /// P17b：记录宿主侧代理尺寸。
    fn apps_request_size(
        &self,
        id: MachineId,
        key: AppsWindowKey,
        width: u32,
        height: u32,
    ) -> Result<AppsSnapshot, ServiceError> {
        self.apps.request_size(id, None, key, width, height)
    }

    /// 受控尺寸上报；唯一所有权与 stream 检查在服务锁内完成。
    #[allow(clippy::too_many_arguments)]
    fn apps_request_size_owned(
        &self,
        id: MachineId,
        machine_generation: Option<u64>,
        session_generation: u64,
        owner: AppsWindowOwnerId,
        expected: AppsWindowInstance,
        width: u32,
        height: u32,
    ) -> Result<(), ServiceError> {
        self.apps.request_size_owned(
            id,
            machine_generation,
            session_generation,
            owner,
            expected,
            width,
            height,
        )
    }

    /// P18：一次已校验的帧轮询。运行时在适配器等待期间释放该机器的服务锁，
    /// 使其他窗口保持响应。
    fn apps_next_frame(
        &self,
        id: MachineId,
        key: AppsWindowKey,
        after_sequence: u64,
        timeout_millis: u64,
    ) -> Result<AppsFramePoll, ServiceError> {
        // 帧热路径不预读仓储；AppsRuntime 使用非帧操作同步的权威代次缓存，
        // 仅在机器生命周期动作使缓存失效后的第一帧解析一次。
        self.apps
            .next_frame(id, None, key, after_sequence, timeout_millis)
    }

    /// 受控帧轮询；旧请求的迟到失败或陈旧帧不污染新窗口/新代次流。
    fn apps_next_frame_owned(
        &self,
        id: MachineId,
        guard: AppsWindowGuard,
        after_sequence: u64,
        timeout_millis: u64,
    ) -> Result<AppsFramePoll, ServiceError> {
        self.apps
            .next_frame_owned(id, guard, after_sequence, timeout_millis)
    }

    /// P18：经绑定的助教通道转发一次输入事件。
    fn apps_send_input(
        &self,
        id: MachineId,
        key: AppsWindowKey,
        event: AppsInputEvent,
    ) -> Result<(), ServiceError> {
        self.apps.send_input(id, None, key, event)
    }

    /// 受控输入；旧窗口或旧 stream 不能命中同键新窗口的新流。
    fn apps_send_input_owned(
        &self,
        id: MachineId,
        machine_generation: Option<u64>,
        session_generation: u64,
        owner: AppsWindowOwnerId,
        expected: AppsWindowInstance,
        event: AppsInputEvent,
    ) -> Result<(), ServiceError> {
        self.apps.send_input_owned(
            id,
            machine_generation,
            session_generation,
            owner,
            expected,
            event,
        )
    }

    /// 焦点转移：先取消旧机器的文本，再只允许当前机器自动读取剪贴板。
    fn guest_text_focus(&self, id: MachineId, focused: bool) -> Result<(), ServiceError> {
        if focused {
            // 先让适配器绑定焦点；失败时不把 manager 的轮询闸门打开。
            self.guest.text_focus(id, true)?;
            let mut current = self
                .text_focus
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *current = Some(id);
            return Ok(());
        }
        {
            let mut current = self
                .text_focus
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *current == Some(id) {
                *current = None;
            }
        }
        self.guest.text_focus(id, false)
    }

    /// 暂停/恢复：暂停同时清掉焦点，避免恢复前自动读取历史剪贴板。
    fn guest_text_suspend(&self, id: MachineId, suspended: bool) -> Result<(), ServiceError> {
        if suspended {
            let mut current = self
                .text_focus
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *current == Some(id) {
                *current = None;
            }
        }
        self.guest.text_suspend(id, suspended)
    }

    /// 只轮询当前焦点机器；没有焦点时不读系统剪贴板。
    fn guest_text_tick(&self, id: MachineId) -> Result<bool, ServiceError> {
        let focused = *self
            .text_focus
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if focused != Some(id) {
            return Ok(false);
        }
        self.guest.text_poll_local(id)
    }

    /// 显式发送文本；应用用例再做一次生命周期与 Tools 开关检查。
    fn guest_send_text(&self, id: MachineId, text: String) -> Result<(), ServiceError> {
        self.guest.text_send(id, text)
    }

    /// 来宾执行面状态：只读。
    fn guest_exec_status(&self, id: MachineId) -> Result<GuestExecStatus, ServiceError> {
        self.guest.exec_status(id)
    }

    /// 来宾文件面状态：只读，用于 tools_status 与 available_now 的能力协商核对。
    fn guest_file_status(&self, id: MachineId) -> Result<GuestFileStatus, ServiceError> {
        self.guest.file_status(id)
    }

    /// 受理一条属于 `owner` 的来宾命令；只代表已受理。
    fn guest_exec_submit(
        &self,
        id: MachineId,
        request: GuestExecRequest,
        owner: &str,
    ) -> Result<GuestExecTerminal, ServiceError> {
        self.guest.exec_submit(id, request, owner)
    }

    /// 写入终端 stdin。
    fn guest_exec_write(
        &self,
        id: MachineId,
        terminal: &str,
        data: String,
        owner: &str,
    ) -> Result<GuestExecTerminal, ServiceError> {
        self.guest.exec_write(id, terminal, data, owner)
    }

    /// 关闭终端 stdin。
    fn guest_exec_close_input(
        &self,
        id: MachineId,
        terminal: &str,
        owner: &str,
    ) -> Result<GuestExecTerminal, ServiceError> {
        self.guest.exec_close_input(id, terminal, owner)
    }

    /// 取消/关闭终端。
    fn guest_exec_cancel(
        &self,
        id: MachineId,
        terminal: &str,
        owner: &str,
    ) -> Result<GuestExecTerminal, ServiceError> {
        self.guest.exec_cancel(id, terminal, owner)
    }

    /// 增量读取终端输出。
    fn guest_exec_read(
        &self,
        id: MachineId,
        terminal: &str,
        after_seq: u64,
        max_chunks: usize,
    ) -> Result<GuestExecOutput, ServiceError> {
        self.guest.exec_read(id, terminal, after_seq, max_chunks)
    }

    /// 最近的执行审计（已脱敏）。
    fn guest_exec_audit(
        &self,
        id: MachineId,
        limit: usize,
    ) -> Result<Vec<GuestExecAuditEntry>, ServiceError> {
        self.guest.exec_audit(id, limit)
    }

    /// 撤销授权/关闭入口/关停时停掉在跑终端（`None` 停全部）；不置“用户接管”态。
    fn guest_exec_stop_client(&self, owner: Option<&str>) -> usize {
        self.guest.exec_stop_client(owner)
    }

    /// 用户显式接管（控制台/桌面 `takeover`）：终端置 `taken_over` 并阻止新提交。
    fn guest_exec_takeover(&self) -> usize {
        self.guest.exec_takeover_all()
    }

    /// 恢复控制时清掉所有机器上的接管阻断。
    fn guest_exec_resume_all(&self) -> usize {
        self.guest.exec_resume_all()
    }

    /// 只读查询 macOS 来宾能力与远程登录服务状态（经已配对 Tools）。
    fn remote_login_status(
        &self,
        id: MachineId,
        owner: &str,
        cancel: &CancelToken,
        admission: &dyn RemoteLoginAdmission,
    ) -> Result<RemoteLoginView, ServiceError> {
        self.guest.remote_login_status(id, owner, cancel, admission)
    }

    /// 按需开启 macOS 远程登录；幂等，缺系统授权时只返回最小用户操作指引。
    fn remote_login_enable(
        &self,
        id: MachineId,
        persistence: RemoteLoginPersistence,
        owner: &str,
        cancel: &CancelToken,
        admission: &dyn RemoteLoginAdmission,
    ) -> Result<RemoteLoginView, ServiceError> {
        self.guest
            .remote_login_enable(id, persistence, owner, cancel, admission)
    }

    /// 验证宿主到目标虚拟机已保存且来源确认端点的 SSH 服务应答。
    fn remote_login_verify(
        &self,
        id: MachineId,
        owner: &str,
        cancel: &CancelToken,
        admission: &dyn RemoteLoginAdmission,
    ) -> Result<RemoteLoginView, ServiceError> {
        ManagerBackend::remote_login_verify(self, id, owner, cancel, admission)
    }

    /// 按需关闭 macOS 远程登录；幂等，关闭不影响已配对 Tools 通道。
    fn remote_login_disable(
        &self,
        id: MachineId,
        persistence: RemoteLoginPersistence,
        owner: &str,
        cancel: &CancelToken,
        admission: &dyn RemoteLoginAdmission,
    ) -> Result<RemoteLoginView, ServiceError> {
        self.guest
            .remote_login_disable(id, persistence, owner, cancel, admission)
    }

    /// 列出来宾显式授权根目录一层。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_list(
        &self,
        id: MachineId,
        root: &str,
        path: Option<&str>,
        timeout_ms: Option<u64>,
        owner: &str,
        cancel: &CancelToken,
    ) -> Result<GuestFileListing, ServiceError> {
        self.guest
            .file_list(id, root, path, timeout_ms, owner, cancel)
    }

    /// 读取来宾受控文件分块。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_read(
        &self,
        id: MachineId,
        root: &str,
        path: &str,
        offset: u64,
        max_bytes: u32,
        timeout_ms: Option<u64>,
        owner: &str,
        cancel: &CancelToken,
    ) -> Result<GuestFileRead, ServiceError> {
        self.guest
            .file_read(id, root, path, offset, max_bytes, timeout_ms, owner, cancel)
    }

    /// 原子写入来宾受控文件。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_write(
        &self,
        id: MachineId,
        root: &str,
        path: &str,
        data: Vec<u8>,
        overwrite: bool,
        sha256: Option<String>,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFileWriteResult, ServiceError> {
        self.guest.file_write(
            id,
            root,
            path,
            &data,
            overwrite,
            sha256.as_deref(),
            owner,
            timeout_ms,
            cancel,
        )
    }

    /// 上传来宾文件分块。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_upload(
        &self,
        id: MachineId,
        root: &str,
        path: &str,
        upload_id: Option<String>,
        offset: u64,
        data: Vec<u8>,
        finish: bool,
        overwrite: bool,
        sha256: Option<String>,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFileUploadResult, ServiceError> {
        self.guest.file_upload(
            id,
            root,
            path,
            upload_id.as_deref(),
            offset,
            &data,
            finish,
            overwrite,
            sha256.as_deref(),
            owner,
            timeout_ms,
            cancel,
        )
    }

    /// 同一来宾授权根内移动文件。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_move(
        &self,
        id: MachineId,
        root: &str,
        from: &str,
        to: &str,
        overwrite: bool,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFileMoveResult, ServiceError> {
        self.guest
            .file_move(id, root, from, to, overwrite, owner, timeout_ms, cancel)
    }

    /// 短提交来宾文件写入并返回等待票面；不等待来宾轮询。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_write_submit(
        &self,
        id: MachineId,
        root: &str,
        path: &str,
        data: Vec<u8>,
        overwrite: bool,
        sha256: Option<String>,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFilePending, ServiceError> {
        self.guest.file_write_submit(
            id,
            root,
            path,
            &data,
            overwrite,
            sha256.as_deref(),
            owner,
            timeout_ms,
            cancel,
        )
    }

    /// 短提交来宾上传分块并返回等待票面；不等待来宾轮询。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_upload_submit(
        &self,
        id: MachineId,
        root: &str,
        path: &str,
        upload_id: Option<String>,
        offset: u64,
        data: Vec<u8>,
        finish: bool,
        overwrite: bool,
        sha256: Option<String>,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFilePending, ServiceError> {
        self.guest.file_upload_submit(
            id,
            root,
            path,
            upload_id.as_deref(),
            offset,
            &data,
            finish,
            overwrite,
            sha256.as_deref(),
            owner,
            timeout_ms,
            cancel,
        )
    }

    /// 短提交来宾文件移动并返回等待票面；不等待来宾轮询。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_move_submit(
        &self,
        id: MachineId,
        root: &str,
        from: &str,
        to: &str,
        overwrite: bool,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFilePending, ServiceError> {
        self.guest
            .file_move_submit(id, root, from, to, overwrite, owner, timeout_ms, cancel)
    }

    /// 在策略闸门外等待已提交文件操作完成。
    fn guest_file_wait(
        &self,
        id: MachineId,
        pending: GuestFilePending,
        cancel: &CancelToken,
    ) -> Result<GuestFileCompletion, ServiceError> {
        self.guest.file_wait(id, pending, cancel)
    }

    /// 停止某客户端（或全部）的活跃文件操作。
    fn guest_file_stop_client(&self, owner: Option<&str>) -> usize {
        self.guest.file_stop_client(owner)
    }

    /// 预检一次用户拖放上传；用户手势直接进入专用口，不经过 AI 控制面策略，
    /// 也不写入或持久化宿主共享授权。
    fn guest_drop_prepare(
        &self,
        id: MachineId,
        paths: Vec<String>,
    ) -> Result<GuestDropPreview, ServiceError> {
        self.guest.drop_prepare(id, &paths)
    }

    /// 确认并开始已预检的拖放作业。
    fn guest_drop_confirm(
        &self,
        id: MachineId,
        job_id: &str,
    ) -> Result<GuestDropProgress, ServiceError> {
        self.guest.drop_confirm(id, job_id)
    }

    /// 读取拖放进度或终态。
    fn guest_drop_progress(
        &self,
        id: MachineId,
        job_id: &str,
    ) -> Result<GuestDropProgress, ServiceError> {
        self.guest.drop_progress(id, job_id)
    }

    /// 取消拖放作业并清理来宾未提交暂存。
    fn guest_drop_cancel(
        &self,
        id: MachineId,
        job_id: &str,
    ) -> Result<GuestDropProgress, ServiceError> {
        self.guest.drop_cancel(id, job_id)
    }

    /// 关闭终态拖放进度面板。
    fn guest_drop_dismiss(&self, id: MachineId, job_id: &str) -> Result<(), ServiceError> {
        self.guest.drop_dismiss(id, job_id)
    }

    /// 独立的系统锁屏探测：与窗口焦点无关，Unknown 也按锁屏停止。
    fn guest_text_session_tick(&self) -> Result<bool, ServiceError> {
        let locked = taovm_platform_clipboard::session_lock_state().blocks_sync();
        let changed = {
            let mut last = self
                .text_locked
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let changed = *last != Some(locked);
            *last = Some(locked);
            changed
        };
        self.guest.text_set_locked(locked)?;
        Ok(changed)
    }
}

impl ManagerBackend {
    /// Install the view wake-up for any newly queued app request.
    ///
    /// The desktop entry creates the channel before the control host starts, so a
    /// request that arrives immediately after the window opens still wakes the view.
    /// P19e：同一个唤醒同时覆盖快捷方式交接与宿主窗口请求，两个消费器都不轮询。
    /// Nothing else in the product calls this: the wake-up is a view concern, and a
    /// headless manager (`taovm-cli host`) simply has none.
    pub fn set_request_notifier(&self, notifier: Arc<dyn Fn() + Send + Sync>) {
        self.apps.set_request_notifier(notifier);
    }

    /// 解析应用操作的路由代次。
    ///
    /// 该值每次调用都从机器记录现读。已关机的虚拟机得到 `None`，启动器页仍可用，
    /// 但每个来宾操作都会以能力错误拒绝；不在仓储中的机器报告“找不到”，不编造
    /// 一个代次。
    fn apps_generation(&self, id: MachineId) -> Result<Option<u64>, ServiceError> {
        read_apps_generation(&self.service, id)
    }
}

/// 从机器记录读取应用路由代次。
///
/// 同时被 ManagerBackend 的锁外预读与安装进 AppsRuntime 的锁内解析器使用；
/// 后者保证真正 bind 时看到的是服务锁内最新代次，防止旧停机快照回写。
fn read_apps_generation(
    service: &MachineService,
    id: MachineId,
) -> Result<Option<u64>, ServiceError> {
    let list = service.list_machines_report()?;
    let machine = list
        .machines
        .into_iter()
        .find(|machine| machine.id() == id)
        .ok_or_else(|| {
            ServiceError::new(ServiceErrorCode::NotFound, "找不到这台虚拟机")
                .with_hint("重新载入列表后再打开应用")
        })?;
    Ok(machine.session_generation())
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
