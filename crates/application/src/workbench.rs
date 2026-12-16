// @author kongweiguang

//! Workbench-facing use cases shared by the native desktop entry.
//!
//! The GPUI view must not reach into SQLite, the filesystem or a process. This
//! module is the single seam: the desktop assembly implements
//! [`WorkbenchBackend`] with `MachineService` and a small preferences store, while
//! the UI only sees domain values and stable application errors. Keeping the
//! trait here (instead of in the UI crate) also keeps the dependency direction
//! one-way: UI -> application, manager -> application + infrastructure.
//!
//! The trait stays synchronous on purpose. The UI runs these calls on GPUI's
//! background executor, so making every method async would force a runtime into
//! the CLI and MCP entry points without adding a capability.

use crate::activity::ActivityRecord;
use crate::app_control::{
    AppAttachCommand, AppControlOutcome, AppOpenCommand, AppWindowFocusCommand, AppWindowOutcome,
    AppWindowRecord, HostWindowObservation, HostWindowPull,
};
use crate::app_shortcuts::{HostShortcut, HostShortcutExport, ShortcutDispatch};
use crate::apps::{
    AppsFramePoll, AppsInputEvent, AppsMutation, AppsOpenResult, AppsSnapshot, AppsSort,
    AppsWindowCommand, AppsWindowGuard, AppsWindowInstance, AppsWindowKey, AppsWindowOwnerId,
    GroupKind, OpenMode,
};
use crate::cancel::CancelToken;
use crate::console::{ConsoleControl, ConsoleControlResult, ConsoleFrame, ConsoleSessionStatus};
use crate::guest::{
    GuestBlocker, GuestBlockerCode, GuestBootstrap, GuestChannelStatus, GuestDropPreview,
    GuestDropProgress, GuestExecAuditEntry, GuestExecOutput, GuestExecRequest, GuestExecStatus,
    GuestExecTerminal, GuestFileCompletion, GuestFileListing, GuestFileMoveResult,
    GuestFilePending, GuestFileRead, GuestFileStatus, GuestFileUploadResult, GuestFileWriteResult,
    GuestImageStatus, GuestInteropReadOnly, GuestInteropSnapshot, GuestPairingStarted,
    GuestRevokeResult, GuestTextStatus,
};
use crate::host::{HostProbeRequest, HostReport};
use crate::image::{
    ImageImportObserver, ImageImportRequest, ImageImportResult, ImageLibraryView, ImageRecord,
    ImageScanResult, ImageUsage,
};
use crate::image_download::{
    ImageDownloadObserver, ImageDownloadOutcome, ImageDownloadRequest, ImageDownloadStatus,
    PausedDownload, PreservedDownload,
};
use crate::install::{
    RestoreInstallObserver, RestoreInstallRequest, RestoreInstallResult, RestoreInstallStatus,
    RestoreLaunchAbandonRequest,
};
use crate::remote_login::{RemoteLoginAdmission, RemoteLoginPersistence, RemoteLoginView};
use crate::restore::{
    RestorePreflightRequest, RestorePreflightResult, RestorePreparationStatus,
    RestorePrepareObserver, RestorePrepareResult,
};
use crate::runtime::{
    DisklessCheckResult, MachineRuntimeStatus, RuntimeImportRequest, RuntimeInspection,
    RuntimeRegistration,
};
use crate::snapshot::{
    SnapshotCloneObserver, SnapshotCloneReadiness, SnapshotCloneReport, SnapshotCloneRequest,
    SnapshotCloneStatus, SnapshotCreateRequest, SnapshotDeleteReport, SnapshotDeleteRequest,
    SnapshotEntry, SnapshotLibrary, SnapshotObservation, SnapshotObserver,
    SnapshotPortableExportReadiness, SnapshotPortableExportReport, SnapshotPortableExportRequest,
    SnapshotPortableImportReadiness, SnapshotPortableImportReport, SnapshotPortableImportRequest,
    SnapshotPortableImportStatus, SnapshotReadiness, SnapshotRestoreReport, SnapshotRestoreRequest,
    SnapshotRestoreStatus, SnapshotRunId, SnapshotTaskStatus, SnapshotVerifyReport,
};
use crate::{
    ControlResult, MachineList, ObservationResult, OperationResult, ServiceError, ServiceErrorCode,
    StartResult, UpdateResult,
};
// Ubuntu 执行契约：界面只拿到可执行动作与事实，不接触 QEMU、磁盘或 QMP。
use crate::ubuntu::{UbuntuInstallStatus, UbuntuStartRequest};
// Windows 11 x64 只读预检与显式授权契约。
use crate::windows::{WindowsInstallRequest, WindowsPreflightResult};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use taovm_domain::{
    ClientHolder, ClientKind, GuestProfile, HostPlatform, Machine, MachineId, MachineName,
    MachineSpec, NetworkMode, OperationId, RuntimeId, SnapshotId,
};

/// Defaults from the reviewed interaction spec. They live here so the wizard,
/// the settings window and persistence agree on one number.
pub const DEFAULT_SIDEBAR_WIDTH: f32 = 236.;
pub const MIN_SIDEBAR_WIDTH: f32 = 204.;
pub const MAX_SIDEBAR_WIDTH: f32 = 320.;
pub const RAIL_SIDEBAR_WIDTH: f32 = 58.;

/// The three appearance choices the product commits to. This is deliberately
/// smaller than GPUI's full mode list: no high-contrast or custom palette option
/// is presented until a real implementation exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppearanceMode {
    #[default]
    System,
    Light,
    Dark,
}

impl AppearanceMode {
    /// 界面文案与持久化解读共用同一组稳定标签。
    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "跟随系统",
            Self::Light => "浅色",
            Self::Dark => "深色",
        }
    }
}

/// Sidebar ordering. `Manual` uses [`WorkbenchPreferences::manual_order`]; the
/// other modes are derived from the machine record so a failed rename cannot
/// leave the persisted list stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineSort {
    Recent,
    #[default]
    Name,
    Created,
    Manual,
}

impl MachineSort {
    /// 菜单顺序与设置页共用，避免两处各写一套排序名称。
    pub const ALL: [Self; 4] = [Self::Recent, Self::Name, Self::Created, Self::Manual];

    /// 界面文案；不参与持久化分支。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Recent => "最近使用",
            Self::Name => "名称",
            Self::Created => "创建时间",
            Self::Manual => "手动",
        }
    }
}

/// Global initial values for newly created machines. This is stored inside
/// [`WorkbenchPreferences`] and read only when the wizard builds a fresh draft;
/// existing machine records are never derived from or rewritten by this value.
///
/// Fields use the same units as [`MachineSpec`] so the wizard can hand them to
/// domain validation without a second unit system. `normalize` keeps a
/// hand-edited preferences file within the domain ranges and whole-GiB memory
/// steps because both the settings page and the wizard edit memory in GB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NewMachineDefaults {
    pub cpu_count: u16,
    pub memory_mib: u64,
    pub disk_gib: u64,
    /// Per-machine bridge interface names are chosen in the wizard; a global
    /// default only carries the mode (an empty bridge still needs an interface).
    pub network: NetworkMode,
}

impl Default for NewMachineDefaults {
    /// Reviewed first-run values: moderate resources and NAT, without assuming
    /// a specific host. Guest-specific floors (macOS memory, Ubuntu network)
    /// are applied later by [`Self::resolved_for`].
    fn default() -> Self {
        Self {
            cpu_count: 4,
            memory_mib: 8 * 1024,
            disk_gib: 64,
            network: NetworkMode::Nat,
        }
    }
}

impl NewMachineDefaults {
    /// Repair values that are valid JSON but not valid machine defaults. This is
    /// deliberately tolerant: the preferences file is presentation state and an
    /// old or hand-edited file must not prevent the workbench from opening. The
    /// domain still re-validates the final draft when the wizard saves.
    pub fn normalize(&mut self) {
        self.cpu_count = self
            .cpu_count
            .clamp(MachineSpec::MIN_CPU, MachineSpec::MAX_CPU);
        self.memory_mib = self
            .memory_mib
            .clamp(MachineSpec::MIN_MEMORY_MIB, MachineSpec::MAX_MEMORY_MIB);
        // The settings page and the wizard both expose memory in whole GB; keep
        // the stored value aligned so reopening the form does not truncate it.
        let gib = self.memory_mib.div_ceil(1024).max(1);
        self.memory_mib = (gib * 1024).min(MachineSpec::MAX_MEMORY_MIB);
        self.disk_gib = self
            .disk_gib
            .clamp(MachineSpec::MIN_DISK_GIB, MachineSpec::MAX_DISK_GIB);
        // A global bridge default cannot name a specific host interface; each
        // new machine asks for it in the wizard. Clear stale interface text so a
        // renamed/removed NIC does not leak into a future draft.
        if matches!(self.network, NetworkMode::Bridged { .. }) {
            self.network = NetworkMode::Bridged {
                interface: String::new(),
            };
        }
    }

    /// Resolve the effective starting values for one concrete guest on this
    /// host and backend network scope.
    ///
    /// Precedence is deliberate: saved global defaults are tried first, then
    /// system/availability constraints override only what would be invalid
    /// (macOS memory floor, unsupported network mode). A host that cannot run
    /// the guest is handled by the wizard's support gate, not by inventing a
    /// different guest; `host` is still part of the signature so callers cannot
    /// forget which compatibility matrix the draft is being created for.
    pub fn resolved_for(
        &self,
        host: HostPlatform,
        guest: GuestProfile,
        scope: crate::NetworkScope,
    ) -> Self {
        let mut resolved = self.clone();
        resolved.normalize();
        let builtin = *self == Self::default();
        let host_supports_guest =
            host.support_level(guest) != taovm_domain::SupportLevel::Unsupported;

        if guest.family == taovm_domain::GuestFamily::Macos {
            // Keep the reviewed macOS recommendation when the user has never
            // customized anything (old ui-state files included). Once the user
            // has an explicit global default, only an invalid memory value is
            // raised to the hard minimum instead of replacing a larger choice.
            if builtin && host_supports_guest {
                resolved.disk_gib = 100;
            }
            if resolved.memory_mib < MachineSpec::MACOS_MIN_MEMORY_MIB {
                resolved.memory_mib = if builtin && host_supports_guest {
                    16 * 1024
                } else {
                    12 * 1024
                };
            }
        }

        if !scope.supports(&resolved.network) {
            resolved.network = scope.preferred_mode();
        }
        resolved
    }
}

/// Persisted window position and logical size. Values are sanitized on load so
/// an unplugged monitor cannot make the main window unreachable.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WindowGeometry {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl WindowGeometry {
    /// Reject non-finite and below-minimum geometry; the caller falls back to a
    /// centered 1280x800 window instead of asking the platform to place an
    /// invisible or unusable window.
    pub fn sanitized(self) -> Option<Self> {
        if !self.x.is_finite() || !self.y.is_finite() {
            return None;
        }
        if !self.width.is_finite() || !self.height.is_finite() {
            return None;
        }
        if self.width < 720. || self.height < 560. {
            return None;
        }
        Some(self)
    }
}

/// Persisted workbench state. The file is small and non-authoritative; if it is
/// missing or damaged, the UI falls back to these defaults instead of refusing
/// to open the machine database.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkbenchPreferences {
    pub appearance: AppearanceMode,
    /// Logical pixels. Clamped on load and before every save so a hand-edited
    /// file cannot produce an off-screen or unclickable sidebar.
    pub sidebar_width: f32,
    pub sidebar_collapsed: bool,
    pub sort: MachineSort,
    pub favorites: Vec<MachineId>,
    pub favorites_collapsed: bool,
    pub machines_collapsed: bool,
    /// Only consulted when `sort` is `Manual`; unknown ids are ignored on load.
    pub manual_order: Vec<MachineId>,
    /// Restored after a restart when the record still exists.
    pub last_selected: Option<MachineId>,
    /// Main window position/size; `None` until the first move or resize.
    pub window: Option<WindowGeometry>,
    /// Monotonic write generation. Older background writes are ignored by the
    /// preferences store so a slow save cannot overwrite a newer close flush.
    pub generation: u64,
    /// Explicit assets the read-only host probe may inspect. Empty by default:
    /// TaoVM never scans a previous Reims-Go directory or guesses a runtime.
    pub host_probe: HostProbeRequest,
    /// Paused downloads remembered across a restart. The URL and every credential
    /// are deliberately absent; the user must paste the same link again, and the
    /// partial file is deleted only after its sidecar proves ownership.
    #[serde(default)]
    pub paused_downloads: Vec<PausedDownload>,
    /// 资源监控卡片是否展开。`None` 表示用户尚未表达偏好：首次打开按窗口尺寸
    /// 自动折叠（窄窗降级为一行摘要）；`Some(true/false)` 是用户显式选择，
    /// 之后无论窗口尺寸如何都以它为准。不能用普通布尔值加布局重算来区分
    /// 默认值和显式展开，那会把窄窗里的用户选择覆盖掉。
    #[serde(default)]
    pub metrics_expanded: Option<bool>,
    /// 设置·默认配置保存的全局新建默认值。旧 `ui-state.json` 没有该字段时
    /// 由 serde 使用内置默认升级，不阻止工作台打开；已有机器不读取这一项。
    #[serde(default)]
    pub new_machine_defaults: NewMachineDefaults,
    /// 侧栏“已移除”分组的折叠状态。与其它折叠偏好一样只是视图状态，
    /// 旧偏好文件缺少该字段时按展开读取，不改变已移除机器的持久事实。
    #[serde(default)]
    pub removed_collapsed: bool,
}

impl Default for WorkbenchPreferences {
    /// Create the reviewed first-run state: 236px sidebar, no favorites, name
    /// order. A stable default matters because it is also the fallback for a
    /// damaged preferences file.
    fn default() -> Self {
        Self {
            appearance: AppearanceMode::default(),
            sidebar_width: DEFAULT_SIDEBAR_WIDTH,
            sidebar_collapsed: false,
            sort: MachineSort::default(),
            favorites: Vec::new(),
            favorites_collapsed: false,
            machines_collapsed: false,
            manual_order: Vec::new(),
            last_selected: None,
            window: None,
            generation: 0,
            host_probe: HostProbeRequest::default(),
            paused_downloads: Vec::new(),
            metrics_expanded: None,
            new_machine_defaults: NewMachineDefaults::default(),
            removed_collapsed: false,
        }
    }
}

impl WorkbenchPreferences {
    /// Repair values that are valid JSON but invalid UI state. Duplicates are
    /// removed rather than rejected: this is presentation state, not a machine
    /// record, so a tolerant load is safer than discarding the whole file.
    pub fn normalize(&mut self) {
        if !self.sidebar_width.is_finite() {
            self.sidebar_width = DEFAULT_SIDEBAR_WIDTH;
        }
        self.sidebar_width = self
            .sidebar_width
            .clamp(MIN_SIDEBAR_WIDTH, MAX_SIDEBAR_WIDTH);

        let mut favorites = Vec::with_capacity(self.favorites.len());
        for id in self.favorites.drain(..) {
            if !favorites.contains(&id) {
                favorites.push(id);
            }
        }
        self.favorites = favorites;

        let mut manual = Vec::with_capacity(self.manual_order.len());
        for id in self.manual_order.drain(..) {
            if !manual.contains(&id) {
                manual.push(id);
            }
        }
        self.manual_order = manual;

        self.window = self.window.and_then(WindowGeometry::sanitized);
        self.host_probe.normalize();
        self.new_machine_defaults.normalize();

        // Keep the pause list bounded and unique by target. A hand-edited entry
        // with a relative path or a separator in the file name is dropped rather
        // than used to prefill the download panel; the panel would reject it, and
        // a stale entry must not look like a real resumable download.
        let mut paused: Vec<PausedDownload> = Vec::new();
        for mut entry in self.paused_downloads.drain(..) {
            entry.directory = entry.directory.trim().to_owned();
            entry.file_name = entry.file_name.trim().to_owned();
            if entry.directory.is_empty()
                || entry.file_name.is_empty()
                || !std::path::Path::new(&entry.directory).is_absolute()
                || entry.file_name.contains('/')
                || entry.file_name.contains('\\')
            {
                continue;
            }
            if !entry.import_after_download {
                entry.managed_copy = false;
            }
            entry.expected_sha256 = entry
                .expected_sha256
                .as_deref()
                .map(str::trim)
                .filter(|value| {
                    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
                .map(|value| value.to_ascii_lowercase());
            if let Some(index) = paused
                .iter()
                .position(|existing| existing.same_target(&entry.directory, &entry.file_name))
            {
                // Last write wins; the newest partial length and flags describe the
                // current file.
                paused.remove(index);
            }
            paused.push(entry);
        }
        paused.sort_by_key(|entry| std::cmp::Reverse(entry.updated_at));
        paused.truncate(16);
        self.paused_downloads = paused;
    }

    /// Whether a machine is shown in the favorites group. Favorites are a view,
    /// not a second copy: the same id stays in the main list and keeps one
    /// selection state.
    pub fn is_favorite(&self, id: MachineId) -> bool {
        self.favorites.contains(&id)
    }

    /// Toggle a favorite without moving it in the manual order. Returns the new
    /// state so the caller can give a precise confirmation.
    pub fn toggle_favorite(&mut self, id: MachineId) -> bool {
        if let Some(index) = self.favorites.iter().position(|existing| *existing == id) {
            self.favorites.remove(index);
            false
        } else {
            self.favorites.push(id);
            true
        }
    }

    /// Move a machine in manual order. The list is materialized before moving so
    /// a keyboard command works even when the user has never dragged a row.
    pub fn move_manual(&mut self, id: MachineId, delta: isize) {
        let position = self
            .manual_order
            .iter()
            .position(|existing| *existing == id);
        let position = match position {
            Some(position) => position,
            None => {
                // Materialize an unlisted machine at the end, then still apply
                // the requested delta; ignoring it made the first move look like
                // a jump or a no-op.
                self.manual_order.push(id);
                self.manual_order.len() - 1
            }
        };
        let target = (position as isize + delta)
            .clamp(0, self.manual_order.len().saturating_sub(1) as isize)
            as usize;
        if target != position {
            self.manual_order.swap(position, target);
        }
    }
}

/// 一条回环转发规则的现场取证行。
///
/// `listener_present`（端口确实被占用）与 `qemu_reported`（运行中的 QEMU 自己
/// 报告了这条 hostfwd）是两个独立事实；两者都成立才能把监听归属于本次会话。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardRuleView {
    pub host_port: u16,
    pub guest_port: u16,
    pub listener_present: bool,
    pub qemu_reported: bool,
}

/// 转发报告状态。`Confirmed` 只代表“受控会话已确认监听”，不代表 SSH 可以登录；
/// `Observed` 表示失去控制通道后由启动证据 + 进程身份 + 端口占用共同支撑的观察，
/// **仅用于展示事实与缺项**：不得当作受控会话确认，也不得让 SSH 进入就绪。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortForwardStateView {
    NotRequested,
    Confirmed,
    Observed,
    Unconfirmed,
    Invalidated,
}

impl PortForwardStateView {
    /// 稳定的界面文本；不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotRequested => "本次启动未配置转发",
            Self::Confirmed => "已确认监听",
            Self::Observed => "已观察到监听",
            Self::Unconfirmed => "待确认",
            Self::Invalidated => "已失效",
        }
    }

    /// 只有已确认的状态才允许被界面说成“已建立”。
    pub const fn is_confirmed(self) -> bool {
        matches!(self, Self::Confirmed)
    }

    /// 报告是否包含可监听的取证事实（供界面展示）。**不**表示 SSH 可登录，
    /// 也**不**表示来源已被受控会话确认。
    pub const fn is_usable(self) -> bool {
        matches!(self, Self::Confirmed | Self::Observed)
    }
}

/// 面向前端的回环转发报告。字段全部是取证事实：`pid` 与 `process_start_time`
/// 证明归属到具体进程，`generation` 证明归属到受控运行代次。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardReportView {
    pub machine_id: MachineId,
    pub generation: u64,
    /// 启动证据来源的标签（运行会话/运行许可/安装阶段）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    pub rules: Vec<PortForwardRuleView>,
    /// 可证明的事实（逐条）。
    #[serde(default)]
    pub facts: Vec<String>,
    /// 缺失的条件（逐条）：界面必须展示，不能吞掉。
    #[serde(default)]
    pub missing: Vec<String>,
    pub state: PortForwardStateView,
    pub detail: String,
    pub checked_at: taovm_domain::Timestamp,
}

/// Read-only storage facts the diagnostics panel may show. Absolute paths and
/// credentials are deliberately absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceDiagnostics {
    pub schema_version: i64,
    pub journal_mode: String,
    pub machine_count: usize,
    pub runtime_count: usize,
    pub quick_check: String,
}

/// Whether a virtualization engine is wired in this build and reachable now.
///
/// Capability discovery (CLI/MCP) needs this as a fact with a reason, not as a
/// boolean inferred from the host platform: "Windows x64 could run QEMU" and
/// "TaoVM can start a machine here" are different statements. Keeping it in the
/// application layer lets the desktop, CLI and MCP entry points report the same
/// answer from the same probe.
///
/// Since P10d the engine probe is machine-scoped (it reads the install/runtime
/// evidence of one machine), so this build-level answer names the adapter that is
/// wired and leaves the per-machine gates to `start`/`observe`. It must never be
/// used to skip those gates: `available: true` only means "this build can drive an
/// engine", not "this machine can start now".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineAvailability {
    pub available: bool,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl EngineAvailability {
    /// Build an "unavailable" answer with an actionable next step. Implementations
    /// must name what is missing instead of returning a bare `false`.
    pub fn unavailable(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            available: false,
            message: message.into(),
            hint: Some(hint.into()),
        }
    }
}

/// The desktop's lease identity, used by the provided convenience methods.
///
/// The label is a constant, so a failure would mean the domain's label rules
/// changed unexpectedly; it is still returned as an error rather than panicking
/// inside a library trait method.
fn desktop_holder() -> Result<ClientHolder, ServiceError> {
    ClientHolder::new(ClientKind::Desktop, "TaoVM 工作台").map_err(ServiceError::from)
}

/// The one backend contract the native workbench consumes.
///
/// Every mutation must go through the application use cases; implementations
/// must not write `machine.json` or the database directly. Preference methods are
/// here because they are the only UI state that survives a restart and the view
/// is forbidden from touching the filesystem itself.
pub trait WorkbenchBackend: Send + Sync {
    /// Host matrix used by the wizard and diagnostics. It is not a claim that an
    /// engine is installed.
    fn host_platform(&self) -> HostPlatform;

    /// 当前运行引擎支持的网络范围。配置保存与向导选项都按此解释：未支持的模式
    /// 不得先保存、再在启动时才失败；已有配置必须能改回可用模式。
    fn network_scope(&self) -> crate::NetworkScope;

    /// 按来宾家族解释的网络范围。默认等于引擎级范围；适配器可以覆盖。
    ///
    /// 契约：建机、编辑与向导选项必须调用这个方法，而不是全局 `network_scope`，
    /// 否则同一引擎为不同系统提供的网络能力会互相污染。
    fn network_scope_for(&self, _guest: GuestProfile) -> crate::NetworkScope {
        self.network_scope()
    }

    /// A display-only data root label. The UI never joins paths itself.
    fn data_root_display(&self) -> String;

    /// Non-fatal recovery findings captured while opening the store. The list
    /// is shown in diagnostics rather than silently dropped.
    fn startup_notices(&self) -> Vec<String>;

    /// Healthy records plus per-record decode issues; corruption must stay
    /// visible instead of being filtered out by the view.
    fn list_machines(&self) -> Result<MachineList, ServiceError>;

    /// 按机器读取持久化活动时间线（新到旧，已裁剪上限）。
    ///
    /// 默认返回空列表，让仅用于视图测试的替身后端无需实现未接入的存储；
    /// 真实管理器覆盖本方法并读取 SQLite 中的 `events` 表。
    fn machine_activity(&self, _id: MachineId) -> Result<Vec<ActivityRecord>, ServiceError> {
        Ok(Vec::new())
    }

    /// Create a persisted machine configuration. Creation does not install or
    /// start anything.
    ///
    /// Desktop convenience: it supplies a fresh (never cancelled) token. Entry
    /// points that accept user cancellation must call
    /// [`Self::create_machine_cancellable`] so the token actually reaches the use
    /// case and is checked before the insert commits.
    fn create_machine(&self, spec: MachineSpec) -> Result<Machine, ServiceError> {
        self.create_machine_cancellable(spec, &CancelToken::new())
    }

    /// Create with the caller's cancellation token.
    ///
    /// The application checks the token before the record is inserted, so a cancel
    /// that arrives first cannot leave a half-created machine.
    fn create_machine_cancellable(
        &self,
        spec: MachineSpec,
        cancel: &CancelToken,
    ) -> Result<Machine, ServiceError>;

    /// Rename is immediate and can happen while a machine runs.
    fn rename_machine(
        &self,
        id: MachineId,
        expected_revision: u64,
        name: MachineName,
    ) -> Result<UpdateResult, ServiceError>;

    /// Apply a batch of real configuration edits. The application decides which
    /// fields apply now and which become pending.
    fn update_config(
        &self,
        id: MachineId,
        expected_revision: u64,
        changes: Vec<taovm_domain::ConfigChange>,
    ) -> Result<UpdateResult, ServiceError> {
        self.update_config_cancellable(id, expected_revision, changes, &CancelToken::new())
    }

    /// Edit with the caller's cancellation token (checked before the save).
    fn update_config_cancellable(
        &self,
        id: MachineId,
        expected_revision: u64,
        changes: Vec<taovm_domain::ConfigChange>,
        cancel: &CancelToken,
    ) -> Result<UpdateResult, ServiceError>;

    /// Drop every deferred edit without touching the committed spec.
    ///
    /// The workbench needs this as a separate use case because a deferred field
    /// cannot be undone by re-submitting its committed value: while the machine is
    /// active that value is recorded as pending again. Implementations must be
    /// revision-checked and must not write when nothing is pending.
    fn discard_pending(
        &self,
        id: MachineId,
        expected_revision: u64,
    ) -> Result<UpdateResult, ServiceError>;

    /// 本引擎实际支持在下次启动应用的待生效字段（来自真实引擎契约）。
    ///
    /// 默认空集：界面与用例不能把未声明支持的字段展示或报告为可应用；管理器必须
    /// 转发真实引擎的声明，UI 只按这份列表判断同步范围，不自行猜测。
    fn supported_pending_fields(&self) -> &'static [taovm_domain::ConfigField] {
        &[]
    }

    /// 按来宾家族查询支持字段；默认沿用引擎级声明，管理器覆盖为服务查询。
    ///
    /// Ubuntu x64 的启动快照消费受限 Tools/NAT 相关字段而 macOS 引擎不消费；
    /// 界面必须按当前机器家族选择同一份范围，避免把已支持的 Ubuntu 权限误报为不可应用。
    fn supported_pending_fields_for(
        &self,
        _guest: GuestProfile,
    ) -> &'static [taovm_domain::ConfigField] {
        self.supported_pending_fields()
    }

    /// 关机前完整启动预检（不写状态、不关机、不启动进程）。
    ///
    /// 契约与 `restart_and_apply_pending` 的准入相同：修订、代次、有效差异、
    /// 引擎消费字段、完整启动预检都必须通过；默认明确拒绝，避免未覆盖预检的替身
    /// 放行会导致先关机再失败的动作。
    fn preflight_restart_apply(
        &self,
        _id: MachineId,
        _expected_revision: u64,
        _expected_generation: u64,
        _cancel: &CancelToken,
    ) -> Result<(), ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::CapabilityUnverified,
            "当前后端不支持重启前启动预检，不能执行重启并应用",
        )
        .with_hint("不会停止或重启虚拟机；待应用配置保持不变"))
    }

    /// 重启运行中/已暂停的虚拟机并应用待生效配置。
    ///
    /// 契约：这是完整关机再启动（新代次），不是来宾内复位；只有已确认、可控制的
    /// 会话、待生效字段全部由引擎真实消费且完整启动预检通过时才能停止虚拟机。修订
    /// 或代次过期、当前值与待应用值一致、没有有效待应用项、引擎不支持时必须拒绝并
    /// 保持虚拟机与待应用配置原样；关机确认后还要核对投影未被并发修改，不能把确认
    /// 框未展示的字段一起应用。取消在关机确认后、下次启动前是安全的：机器保持已关机
    /// 且待应用配置完整保留；启动失败同样不得清空待生效列表。默认实现明确拒绝，避免
    /// 未接入引擎的替身把动作报告成成功。
    fn restart_and_apply_pending(
        &self,
        _id: MachineId,
        _expected_revision: u64,
        _expected_generation: u64,
        _cancel: &CancelToken,
    ) -> Result<StartResult, ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::CapabilityUnverified,
            "当前后端不支持重启并应用待应用配置",
        )
        .with_hint("不会停止或重启虚拟机；待应用配置保持不变"))
    }

    /// Start a saved machine. The manager wires the reviewed normal-run engine on
    /// supported hosts and `NoEngine` elsewhere; either way a capability error
    /// must never surface a running state.
    fn start_machine(
        &self,
        id: MachineId,
        expected_revision: u64,
    ) -> Result<StartResult, ServiceError> {
        self.start_machine_cancellable(
            id,
            expected_revision,
            desktop_holder()?,
            &CancelToken::new(),
        )
    }

    /// Holder- and token-aware start used by the CLI, MCP and any other
    /// non-desktop caller.
    ///
    /// The lease records who asked for the run, so an MCP-triggered boot must not
    /// be attributed to the workbench. The token reaches the use case, which
    /// checks it before persisting the start intent, so cancelling before the
    /// commit really stops the start.
    fn start_machine_cancellable(
        &self,
        id: MachineId,
        expected_revision: u64,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<StartResult, ServiceError>;

    /// User-requested preparation creates no run secret or pairing grant.
    fn prepare_macos_tools(
        &self,
        _id: MachineId,
    ) -> Result<crate::MacosToolsEndpoint, ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::CapabilityUnverified,
            "当前后端不支持 macOS Tools 准备",
        ))
    }

    /// Release only an unused reservation; never stop an active channel.
    fn release_macos_tools(&self, _id: MachineId) -> Result<(), ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::CapabilityUnverified,
            "当前后端不支持释放预留",
        ))
    }

    /// One-shot source files still go through the normal lifecycle transaction.
    fn start_machine_with_macos_tools_cancellable(
        &self,
        _id: MachineId,
        _expected_revision: u64,
        _holder: ClientHolder,
        _cancel: &CancelToken,
        _input: crate::MacosToolsInput,
    ) -> Result<StartResult, ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::CapabilityUnverified,
            "当前后端不支持 macOS Tools 介质启动",
        ))
    }

    /// Stop a running/paused machine; only an engine-confirmed observation can
    /// move it to stopped.
    fn stop_machine(
        &self,
        id: MachineId,
        expected_generation: u64,
    ) -> Result<ControlResult, ServiceError> {
        self.stop_machine_cancellable(
            id,
            expected_generation,
            desktop_holder()?,
            &CancelToken::new(),
        )
    }

    /// Holder- and token-aware stop. See [`Self::start_machine_cancellable`].
    fn stop_machine_cancellable(
        &self,
        id: MachineId,
        expected_generation: u64,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError>;

    /// Pause a running machine; no optimistic state change.
    fn pause_machine(&self, id: MachineId) -> Result<ControlResult, ServiceError> {
        self.pause_machine_cancellable(id, desktop_holder()?, &CancelToken::new())
    }

    /// Holder- and token-aware pause. See [`Self::start_machine_cancellable`].
    fn pause_machine_cancellable(
        &self,
        id: MachineId,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError>;

    /// Resume a paused machine; no optimistic state change.
    fn resume_machine(&self, id: MachineId) -> Result<ControlResult, ServiceError> {
        self.resume_machine_cancellable(id, desktop_holder()?, &CancelToken::new())
    }

    /// Holder- and token-aware resume. See [`Self::start_machine_cancellable`].
    fn resume_machine_cancellable(
        &self,
        id: MachineId,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError>;

    /// Reboot the guest inside the running session.
    ///
    /// Contract: allowed only for a confirmed running machine with a verified
    /// session; the implementation keeps the same generation and never stops then
    /// starts. A failed request leaves the machine running and must return the
    /// engine's reason, not a fabricated success.
    fn restart_machine(&self, id: MachineId) -> Result<ControlResult, ServiceError>;

    /// Holder- and token-aware in-place reboot for external entry points.
    ///
    /// 默认转发到旧的无令牌实现，保证未覆盖的替身后端仍能编译；生产管理器必须
    /// 覆盖它，把已配对客户端持有人与请求取消令牌传到共享应用用例，而不是把
    /// CLI/MCP 重启记成工作台操作或无法取消。
    fn restart_machine_cancellable(
        &self,
        id: MachineId,
        _holder: ClientHolder,
        _cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError> {
        self.restart_machine(id)
    }

    /// Reconcile a machine whose state is waiting for engine confirmation.
    fn observe_machine(&self, id: MachineId) -> Result<ObservationResult, ServiceError>;

    /// 采样一次所有“有已核实引擎身份”的虚拟机并写回内存缓存。
    ///
    /// 契约：
    /// - 由工作台窗口的心跳在后台执行器调用（前台 1 秒、后台 5 秒）；调用方
    ///   不保证单飞，实现必须用唯一采样器串行化；
    /// - `foreground` 只决定节流频率，不决定是否采样；目标集合由实现从引擎
    ///   持久化事实推出，调用方无法传入“要采哪台机器”，也就无法跳过硬核；
    /// - 无已核实会话时不采样、不产生值，更不得返回上一台进程的数字；
    /// - 只写进程内缓存，不落盘、不改机器状态。
    ///
    /// 默认实现为空：没有采样适配器的测试替身不应被迫实现一个它不拥有的能力；
    /// 生产装配必须覆盖它，否则 `machine_metrics` 永远没有值（可见地失败）。
    fn refresh_machine_metrics(&self, _foreground: bool) -> Result<(), ServiceError> {
        Ok(())
    }

    /// 读取一台机器最近一次真实采样；没有有效会话或尚未采样时返回 `None`。
    ///
    /// 契约：只读缓存，不触发新采样、不启动进程。调用方必须把 `None` 当成
    /// “没有数据”而不是 0；实现必须按当前会话代次过滤，不能返回上一代的读数。
    fn machine_metrics(
        &self,
        _id: MachineId,
    ) -> Result<Option<crate::MachineMetrics>, ServiceError> {
        Ok(None)
    }

    /// 释放一个无法在界面内结算的意图态（启动/暂停/继续/关机等待确认）。
    ///
    /// 契约：只在本进程的引擎会话已结束执行（或根本不存在）时允许；仍在执行的
    /// 会话必须拒绝，不能抢占。实现先释放应用层意图与租约，再用权威观测结算，
    /// 结算不了时保持待确认而不是伪造 Stopped/Crashed。
    fn recover_machine(&self, id: MachineId) -> Result<Machine, ServiceError>;

    /// 显式放弃一个无法证明的正常运行启动许可。
    ///
    /// 契约：只有用户已检查系统进程表并显式确认后才能调用；实现必须先释放应用层
    /// 的意图状态，再由引擎写回“用户确认进程已不在”的退出证据。它不得终止任何
    /// 进程、删除介质或绕过仍能证明存活的进程。
    fn abandon_unconfirmed_run(
        &self,
        id: MachineId,
        confirmed: bool,
    ) -> Result<Machine, ServiceError>;

    /// Persist a cancellation request for a real task. The application keeps the
    /// task running until the current stage reaches a safe checkpoint.
    fn request_cancel_operation(
        &self,
        id: MachineId,
        expected_revision: u64,
        operation: OperationId,
    ) -> Result<OperationResult, ServiceError> {
        self.request_cancel_operation_cancellable(
            id,
            expected_revision,
            operation,
            &CancelToken::new(),
        )
    }

    /// Task-cancel request with the caller's cancellation token.
    fn request_cancel_operation_cancellable(
        &self,
        id: MachineId,
        expected_revision: u64,
        operation: OperationId,
        cancel: &CancelToken,
    ) -> Result<OperationResult, ServiceError>;

    /// Load persisted workbench preferences; missing files use defaults.
    fn load_preferences(&self) -> Result<WorkbenchPreferences, crate::StoreError>;

    /// Persist workbench preferences atomically. Called off the UI thread.
    fn save_preferences(&self, preferences: &WorkbenchPreferences)
    -> Result<(), crate::StoreError>;

    /// 已从列表移除、仍保留完整配置与文件的机器。
    ///
    /// 默认返回空列表，让只实现普通列表的测试/占位后端保持兼容；真实管理器
    /// 必须覆盖并从同一权威仓储读取，重开后仍能恢复。
    fn list_removed_machines(&self) -> Result<Vec<Machine>, ServiceError> {
        Ok(Vec::new())
    }

    /// 一次读取返回活跃/已移除列表与损坏记录。
    ///
    /// 默认实现保留给只覆盖单项列表的测试/占位后端；生产管理器覆盖为同一次
    /// 权威仓储读取，避免刷新侧栏时对全部机器做两遍解码或混用两次快照。
    fn list_machines_and_removed(&self) -> Result<(MachineList, Vec<Machine>), ServiceError> {
        Ok((self.list_machines()?, self.list_removed_machines()?))
    }

    /// 无损从列表移除。实现必须先证明机器停机、没有活动会话/写入/任务，
    /// 并且受管目录身份可核对；只写移除标记，不改容器外的任何文件。
    fn remove_machine_from_list(
        &self,
        _id: MachineId,
        _expected_revision: u64,
    ) -> Result<Machine, ServiceError> {
        Err(management_not_supported())
    }

    /// 从已移除列表恢复；只清标记，不移动或覆盖磁盘。
    fn restore_machine_to_list(
        &self,
        _id: MachineId,
        _expected_revision: u64,
    ) -> Result<Machine, ServiceError> {
        Err(management_not_supported())
    }

    /// 打开受管机器的所在目录。
    ///
    /// 实现必须先证明目录在数据根内、带匹配 UUID 的标记且不是链接/重解析点，
    /// 再交给平台文件管理器；不能用记录里的显示字符串直接打开任意路径。
    fn open_machine_directory(
        &self,
        _id: MachineId,
    ) -> Result<crate::MachineDirectoryOpen, ServiceError> {
        Err(management_not_supported())
    }

    /// 永久删除前的只读预检。返回逐项阻断与一次性确认令牌；不删除任何文件。
    fn prepare_machine_deletion(
        &self,
        _id: MachineId,
    ) -> Result<crate::MachineDeletionPlan, ServiceError> {
        Err(management_not_supported())
    }

    /// 执行永久删除。实现必须再次核对本机用户确认、预检令牌、修订号、
    /// 停机/会话/任务/路径归属与受保护外部路径；失败或中断后必须可恢复。
    fn delete_machine_permanently(
        &self,
        _request: crate::MachineDeletionRequest,
    ) -> Result<crate::MachineDeletionReceipt, ServiceError> {
        Err(management_not_supported())
    }

    /// Real storage diagnostics for the diagnostics panel.
    fn diagnostics(&self) -> Result<WorkspaceDiagnostics, crate::StoreError>;

    /// Report whether a virtualization engine is wired and reachable in this
    /// build.
    ///
    /// The default answer is "unavailable" on purpose: a new implementation must
    /// opt in with a real adapter before capability discovery can advertise the
    /// engine. The message and hint are shown verbatim by the CLI and by MCP tool
    /// results, so they must name the missing piece without exposing host paths or
    /// credentials. This is a build-level fact only; the per-machine gates stay in
    /// `start`/`observe` and are never derived from this value.
    fn engine_availability(&self) -> EngineAvailability {
        EngineAvailability::unavailable(
            "当前构建未接入运行引擎",
            "需要引擎适配器才能启动或控制虚拟机；现在只能读写配置与任务记录",
        )
    }

    /// Read-only inspection of one explicitly selected runtime directory.
    ///
    /// Contract: runs on a background executor, reads only the manifest and the
    /// fixed runtime files, never copies, registers or executes anything. The
    /// report distinguishes "checked" from "approved": only a preview.3 match
    /// may proceed to import.
    fn inspect_runtime_source(&self, source_dir: &str) -> Result<RuntimeInspection, ServiceError>;

    /// Verify, stage to a new directory under the data root, and register one
    /// runtime. Existing directories, runtimes and machine locks are never
    /// overwritten; the staged copy receives the copy marker before registration.
    fn import_runtime(
        &self,
        request: RuntimeImportRequest,
        cancel: &CancelToken,
    ) -> Result<RuntimeRegistration, ServiceError>;

    /// Registered runtime list for the settings page. No files are read.
    fn registered_runtimes(&self) -> Result<Vec<RuntimeRegistration>, ServiceError>;

    /// Compare the stored machine lock with the staged runtime and its actual
    /// firmware. This is a read-only status, not a rebind.
    fn machine_runtime_status(&self, id: MachineId) -> Result<MachineRuntimeStatus, ServiceError>;

    /// Bind a registered runtime to a stopped machine. `allow_rebind` must be an
    /// explicit user decision; the default path refuses to replace a lock.
    fn bind_machine_runtime(
        &self,
        id: MachineId,
        expected_revision: u64,
        runtime_id: RuntimeId,
        user_firmware_path: Option<String>,
        allow_rebind: bool,
    ) -> Result<Machine, ServiceError>;

    /// Run the only allowed engine execution: a diskless, no-firmware, no-NIC,
    /// no-display QMP probe of the machine's own approved staged runtime. The
    /// caller supplies cancellation; a request is acknowledged as cancelled only
    /// after the worker cleans up its original child handle.
    fn run_diskless_qmp_check(
        &self,
        id: MachineId,
        cancel: &CancelToken,
    ) -> Result<DisklessCheckResult, ServiceError>;

    /// P09 preflight. Requires a live P04 machine whose runtime and image
    /// bindings are present and whose marker/SQLite/projections agree. No
    /// machine, catalog or recovery data is written; the explicit preflight may
    /// create and immediately delete one temporary empty WHPX partition as
    /// dynamic evidence. `installed` stays false.
    fn restore_preflight(
        &self,
        request: RestorePreflightRequest,
        cancel: &CancelToken,
    ) -> Result<RestorePreflightResult, ServiceError>;

    /// Create P09's own `recovery/` directory after a passing preflight. The
    /// implementation must stream the IPSW, report progress, and compare the
    /// actual SHA-256 with the catalog binding before writing. P04 files are not
    /// touched and media execution remains closed.
    fn prepare_restore(
        &self,
        request: RestorePreflightRequest,
        cancel: &CancelToken,
        observer: Arc<dyn RestorePrepareObserver>,
    ) -> Result<RestorePrepareResult, ServiceError>;

    /// Create P09 recovery with an explicit accelerator policy.
    ///
    /// The default implementation keeps every existing backend on WHPX and
    /// rejects the TCG compatibility policy unless a concrete backend implements
    /// it. Only the dedicated isolated acceptance entry calls this with
    /// `TcgCompatibility`; normal UI/CLI preparation continues to use
    /// `prepare_restore` and therefore cannot silently switch accelerators.
    fn prepare_restore_with_accelerator(
        &self,
        request: RestorePreflightRequest,
        accelerator: crate::RestoreAcceleratorPolicy,
        cancel: &CancelToken,
        observer: Arc<dyn RestorePrepareObserver>,
    ) -> Result<RestorePrepareResult, ServiceError> {
        match accelerator {
            crate::RestoreAcceleratorPolicy::Whpx => {
                self.prepare_restore(request, cancel, observer)
            }
            crate::RestoreAcceleratorPolicy::TcgCompatibility => Err(ServiceError::new(
                ServiceErrorCode::CapabilityUnverified,
                "当前后端不支持显式 TCG 兼容策略",
            )
            .with_hint("只有受控隔离验收入口可以显式选择 TCG；默认恢复仍使用 WHPX")),
        }
    }

    /// Read-only status of an existing P09 recovery directory.
    ///
    /// Reopening the workbench must show the prepared mode and stage instead of
    /// only reporting "already exists". The implementation only reads the
    /// persisted state; it must not create, repair or overwrite recovery files.
    /// A machine without recovery returns `recovery_exists = false`.
    fn restore_preparation(&self, id: MachineId) -> Result<RestorePreparationStatus, ServiceError>;

    /// Single recovery status for the machine page: persisted preparation,
    /// media receipt and process reconciliation in one value.
    ///
    /// Contract: read-only except that `reconcile` may write back the honest
    /// "process gone" observation for a persisted launch. It never creates
    /// media, starts a process or deletes recovery files. A launch that was
    /// persisted but not acknowledged (`Launching`) and an orphan process must
    /// keep `may_launch=false`; the UI must not offer a second start.
    fn restore_install_status(&self, id: MachineId) -> Result<RestoreInstallStatus, ServiceError>;

    /// Run media creation and staged restore supervision on a background worker.
    ///
    /// Preconditions: the machine already has a prepared recovery, the user
    /// confirmed all three media items in `consent`, and no other session owns
    /// the recovery. The implementation must re-check authorization, the live
    /// image catalog trust pair, the P04 binding, the media receipt, host WHPX
    /// and free space immediately before each write/spawn. A missing consent is
    /// rejected before any filesystem or host side effect. Destruction retries
    /// require `retry_confirmed`; the adapter validates the persisted attempt.
    fn run_restore_install(
        &self,
        request: RestoreInstallRequest,
        cancel: &CancelToken,
        observer: Arc<dyn RestoreInstallObserver>,
    ) -> Result<RestoreInstallResult, ServiceError>;

    /// Explicitly abandon an unacknowledged launch permit after the user checked
    /// the real process table. The implementation may write back an honest
    /// "process exited" observation, but must first verify the permit, machine,
    /// mode and preparation revision and must refuse when any process using the
    /// approved QEMU image is visible. It never starts a process or deletes media.
    fn abandon_restore_launch(
        &self,
        request: RestoreLaunchAbandonRequest,
        cancel: &CancelToken,
    ) -> Result<RestoreInstallStatus, ServiceError>;

    /// 读取某台机器的桌面控制台状态。只读；没有活动安装/恢复会话时返回
    /// `attached=false` 与明确原因，不创建进程或 QMP 连接。
    fn console_status(&self, id: MachineId) -> Result<ConsoleSessionStatus, ServiceError>;

    /// 等待一帧新画面。`expected_session` 必须来自 `console_status`/上一帧；
    /// `after_seq` 是界面已渲染的帧序号。超时返回 `Ok(None)`，表示“暂时没有
    /// 新帧”，不是会话成功或失败。
    ///
    /// 契约：在后台执行器调用；只读取同一 QMP 会话的最新一帧，不建立第二路
    /// QMP、不推流、不排队。像素只保留最新一份，调用方必须自行丢弃旧帧。
    fn console_frame(
        &self,
        id: MachineId,
        expected_session: u64,
        after_seq: u64,
        timeout_ms: u64,
    ) -> Result<Option<ConsoleFrame>, ServiceError>;

    /// 提交一条控制命令（视口/焦点/键鼠/截图/关机）。实现必须串行化到唯一
    /// QMP 通道，并在发送前再次检查会话代次与输入闸门；失败时返回稳定错误码。
    fn console_control(
        &self,
        id: MachineId,
        expected_session: u64,
        control: ConsoleControl,
    ) -> Result<ConsoleControlResult, ServiceError>;

    /// 用户显式请求停止当前安装/首次启动任务。它必须走 P09 的取消路径
    /// （记录停止、QMP quit、按 Child 句柄等待/终止、写回状态），不能直接
    /// JSON 关闭窗口或按 PID 结束进程。
    fn console_request_stop(
        &self,
        id: MachineId,
        expected_session: u64,
    ) -> Result<ConsoleSessionStatus, ServiceError>;

    // ---- Ubuntu x64 安装与只读试用（P20c） ----
    //
    // 这组方法的默认实现是“未接入”：新适配器必须显式覆盖才能宣称可用。界面
    // 不自行推断支持哪个系统家族，也不把“镜像已绑定”当成“可以启动”。

    /// 读取 Ubuntu 安装/试用的只读状态。
    ///
    /// 契约：只读机器记录、运行时锁、已绑定镜像与持久化运行许可；不创建磁盘、
    /// 不启动进程、不消费一次运行。返回的 `can_*` 必须是后端复核后的结论。
    fn ubuntu_install_status(&self, id: MachineId) -> Result<UbuntuInstallStatus, ServiceError> {
        Ok(UbuntuInstallStatus::unavailable(
            id,
            "当前构建未接入 Ubuntu 安装执行",
        ))
    }

    /// 启动一次 Ubuntu 会话（只读试用 / 安装到新系统盘 / 从系统盘启动）。
    ///
    /// 契约：实现必须先复核已绑定镜像的内容与受信运行时，再按模式决定是否创建
    /// 新盘；取消令牌用于 ISO 哈希阶段。失败不得留下“正在运行”的观测，也不得
    /// 把未经证实的安装完成写成事实。
    fn start_ubuntu_session(
        &self,
        request: UbuntuStartRequest,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        let _ = request;
        Err(ServiceError::new(
            crate::ServiceErrorCode::InvalidRequest,
            "当前构建未接入 Ubuntu 安装执行",
        )
        .with_hint("该入口只在安装执行已接入的构建中可用"))
    }

    /// 选择/更换本机 Tools 只读 ISO：后端必须完整校验文件字节与当前 schema，
    /// 同时更新本机选择并返回新状态；失败或取消保留旧选择。
    ///
    /// 这是显式用户动作的公共入口；不得根据文件名/卷标/旧缓存自动选择或授权。
    fn select_ubuntu_tools_media(
        &self,
        id: MachineId,
        iso_path: String,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        let _ = (id, iso_path);
        Err(ServiceError::new(
            crate::ServiceErrorCode::InvalidRequest,
            "当前构建未接入 Ubuntu Tools 只读介质选择",
        ))
    }

    /// 可取消的 Tools 只读 ISO 选择；取消发生在写选择记录前，不会删除旧选择。
    fn select_ubuntu_tools_media_cancellable(
        &self,
        id: MachineId,
        iso_path: String,
        cancel: &CancelToken,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        cancel.check()?;
        self.select_ubuntu_tools_media(id, iso_path)
    }

    /// 移除本机 Tools 只读介质选择；只删除本机选择记录，不删除用户 ISO 文件，
    /// 不影响正在运行的其他进程。
    fn clear_ubuntu_tools_media(&self, id: MachineId) -> Result<UbuntuInstallStatus, ServiceError> {
        let _ = id;
        Err(ServiceError::new(
            crate::ServiceErrorCode::InvalidRequest,
            "当前构建未接入 Ubuntu Tools 只读介质选择",
        ))
    }

    /// 停止当前 Ubuntu 会话并等待退出事实；`session` 来自状态里的会话编号。
    fn stop_ubuntu_session(
        &self,
        id: MachineId,
        session: u64,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        let _ = (id, session);
        Err(ServiceError::new(
            crate::ServiceErrorCode::InvalidRequest,
            "当前构建未接入 Ubuntu 安装执行",
        ))
    }

    /// 暂停当前 Ubuntu 会话（同一 QMP 通道，必须由引擎确认）。
    fn pause_ubuntu_session(
        &self,
        id: MachineId,
        session: u64,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        let _ = (id, session);
        Err(ServiceError::new(
            crate::ServiceErrorCode::InvalidRequest,
            "当前构建未接入 Ubuntu 安装执行",
        ))
    }

    /// 继续当前 Ubuntu 会话。
    fn resume_ubuntu_session(
        &self,
        id: MachineId,
        session: u64,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        let _ = (id, session);
        Err(ServiceError::new(
            crate::ServiceErrorCode::InvalidRequest,
            "当前构建未接入 Ubuntu 安装执行",
        ))
    }

    /// 用户确认系统中没有该 QEMU 后，放弃无法证明的运行许可。
    ///
    /// 契约：`confirmed` 是显式用户决定；实现不得终止进程、删除磁盘或放宽任何
    /// 证据要求。
    fn abandon_ubuntu_session(
        &self,
        id: MachineId,
        session: u64,
        confirmed: bool,
    ) -> Result<UbuntuInstallStatus, ServiceError> {
        let _ = (id, session, confirmed);
        Err(ServiceError::new(
            crate::ServiceErrorCode::InvalidRequest,
            "当前构建未接入 Ubuntu 安装执行",
        ))
    }

    // ---- Windows 11 x64 预检与授权门禁（P20win） ----
    //
    // 默认实现返回不可用/授权门禁错误；只有真实适配器显式覆盖才能给出预检
    // 结果。生产装配当前没有经核验的 Windows 固件/Secure Boot/TPM 2.0 组件，
    // 也没有安装执行器，因此结果必须明确说明缺口且 `installable=false`。

    /// 只读 Windows 11 x64 预检：读取机器、镜像库元数据与宿主事实，不写盘、
    /// 不读取或执行镜像内容；宿主探测只启动固定的只读 PowerShell/Vulkan
    /// 子进程。返回显式缺口与下一步。
    fn windows_preflight(&self, id: MachineId) -> Result<WindowsPreflightResult, ServiceError> {
        Ok(WindowsPreflightResult::unavailable(
            id,
            "当前构建未接入 Windows 11 x64 只读预检",
        ))
    }

    /// 可取消的只读预检。默认实现只做取消检查后转发；支持后台探测的适配器
    /// 必须把令牌继续传给探测子进程，避免切机/重试留下并行旧任务。
    fn windows_preflight_cancellable(
        &self,
        id: MachineId,
        cancel: &CancelToken,
    ) -> Result<WindowsPreflightResult, ServiceError> {
        cancel.check()?;
        self.windows_preflight(id)
    }

    /// 请求开始 Windows 11 安装。缺任何授权项时必须在读取机器/探测宿主之前
    /// 返回专属授权错误；即使授权齐全，只要缺少经核验组件或执行适配器也必须
    /// 阻断，不能把已保存配置当作可安装。
    fn start_windows_install(
        &self,
        request: WindowsInstallRequest,
    ) -> Result<WindowsPreflightResult, ServiceError> {
        let missing = request.authorization.missing_items();
        if !missing.is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::WindowsInstallAuthorizationRequired,
                "尚未确认本次 Windows 安装授权，未开始安装",
            )
            .with_hint(format!("请逐项确认：{}", missing.join("；"))));
        }
        Err(ServiceError::new(
            ServiceErrorCode::WindowsInstallBlocked,
            "当前构建未接入 Windows 11 安装执行；仅保存配置不等于可安装",
        )
        .with_hint("查看只读预检中的缺口与下一步；不会绕过 Secure Boot、TPM 2.0 或授权"))
    }

    /// Run one read-only host probe with the caller's explicit assets.
    ///
    /// Contract: the implementation runs on a background executor and must not
    /// touch the view; it returns measured facts, or a classified error when the
    /// probe could not finish (cancel, timeout, invalid path). An `Ok` report may
    /// still contain `Unavailable`/`Unknown` sections and must be shown with
    /// those reasons. Nothing here starts a VM, installs a driver or writes to
    /// the data directory.
    fn probe_host_environment(
        &self,
        request: HostProbeRequest,
        cancel: &CancelToken,
    ) -> Result<HostReport, ServiceError>;

    /// Current image library snapshot with presence derived from the filesystem.
    ///
    /// Contract: the implementation runs on a background executor and only stats
    /// referenced paths; it never hashes an image for a list refresh. A row that
    /// cannot be decoded is reported in `issues` with its reference id; healthy
    /// rows stay listed and the broken row remains removable by id.
    fn image_library(&self) -> Result<ImageLibraryView, ServiceError>;

    /// Machines that reference each image. Usage is derived from machine records,
    /// so it cannot drift from the bindings the UI shows.
    fn image_usage(&self) -> Result<Vec<ImageUsage>, ServiceError>;

    /// Import one local image file.
    ///
    /// Contract: runs on a worker thread; reports bounded progress through
    /// `observer`; cancellation is observed between reads and before commit. A
    /// returned `Ok` means the catalog row exists, never that a download or an
    /// official-source check happened.
    fn import_image(
        &self,
        request: ImageImportRequest,
        cancel: &CancelToken,
        observer: Arc<dyn ImageImportObserver>,
    ) -> Result<ImageImportResult, ServiceError>;

    /// Non-recursive scan of one directory the user explicitly chose. Returns
    /// candidate paths only; nothing is imported or hashed here.
    fn scan_image_directory(&self, directory: &str) -> Result<ImageScanResult, ServiceError>;

    /// Relocate a reference to a moved file. Identity must match the stored one;
    /// otherwise the caller must re-import as a new reference.
    fn relocate_image(
        &self,
        reference_id: i64,
        new_path: &str,
    ) -> Result<ImageRecord, ServiceError>;

    /// Explicitly re-read and hash one reference, optionally against an expected
    /// digest. This is user-initiated because a 25 GB IPSW takes time.
    fn verify_image(
        &self,
        reference_id: i64,
        expected_sha256: Option<String>,
        cancel: &CancelToken,
        observer: Arc<dyn ImageImportObserver>,
    ) -> Result<ImageRecord, ServiceError>;

    /// Remove the catalog reference only. Implementations must refuse while a
    /// machine binds it, and must never delete or modify the real file.
    fn remove_image(&self, reference_id: i64) -> Result<(), ServiceError>;

    /// Report how many bytes of an interrupted download are waiting to resume.
    ///
    /// This is a plain `stat` of the partial file, never a network request, so the
    /// panel can offer "继续下载" without contacting the origin.
    fn image_download_partial(
        &self,
        request: &ImageDownloadRequest,
    ) -> Result<Option<u64>, ServiceError>;

    /// Report the partial state and whether the pasted link owns those bytes.
    ///
    /// The caller must not offer deletion unless `belongs_to_source` is true; a
    /// partial without a matching sidecar is never removed. The implementation
    /// only stats and parses the sidecar; it does not connect.
    fn image_download_status(
        &self,
        request: &ImageDownloadRequest,
    ) -> Result<Option<ImageDownloadStatus>, ServiceError>;

    /// Download one user-supplied HTTPS image and import it on completion.
    ///
    /// Contract: the caller starts this only after an explicit user confirmation;
    /// implementations must never download on their own (no automatic network at
    /// startup, refresh or library load). The transfer runs on a worker thread and
    /// reports bounded progress. `pause` stops after the current bounded write and
    /// keeps the partial file; `cancel` requests the same stop and, after the
    /// caller has confirmed deletion, implementations discard the partial file.
    /// The URL is user input: it is never persisted, logged or echoed in an
    /// error, and no official credential is attached. A returned `Completed`
    /// means the catalog reference exists; `Paused`/`Cancelled` mean nothing was
    /// imported and the final file was not published.
    fn download_image(
        &self,
        request: &ImageDownloadRequest,
        pause: &CancelToken,
        cancel: &CancelToken,
        observer: Arc<dyn ImageDownloadObserver>,
    ) -> Result<ImageDownloadOutcome, ServiceError>;

    /// Delete only the partial and sidecar files of this request.
    ///
    /// The caller must have confirmed the action. The final image and any other
    /// file in the directory are never touched; a missing partial is success.
    fn discard_image_download(&self, request: &ImageDownloadRequest) -> Result<(), ServiceError>;

    /// Move an unverifiable partial and its sidecar to recovery names.
    ///
    /// This is the "keep it and save it aside" action for bytes that cannot be
    /// verified: a replaced prefix, an unbounded crash tail or an older sidecar
    /// layout. The caller must have confirmed the action and pasted the original
    /// link so ownership can be proven; a partial that belongs to another source
    /// is refused and left in place, never moved. The bytes are preserved under
    /// `*.part.recovered[-n]`, no existing file is overwritten and nothing is
    /// truncated. `Ok(None)` means there was nothing on disk to preserve.
    fn preserve_image_download(
        &self,
        request: &ImageDownloadRequest,
    ) -> Result<Option<PreservedDownload>, ServiceError>;

    /// 回环转发报告（只读、要现场取证）。
    ///
    /// 合同：不得拿启动计划、ACK 或当前配置充当“已在监听”。实现必须按**启动时
    /// 写入的证据**（受控会话 / 运行许可 / 安装记录）核对规则，并用真实独占绑定 +
    /// 进程身份确认监听；失去控制通道时返回 `Observed` 并列出 `missing`（仅供展示，
    /// **不得**用于确认 SSH 来源），进程退出、监听消失或端口被其它进程占用时返回
    /// `Invalidated`。`Confirmed` 也不等于 SSH 可登录。
    fn port_forward_report(&self, id: MachineId) -> Result<PortForwardReportView, ServiceError>;

    /// 读取连接区域的只读快照。
    ///
    /// 合同：只读，不检测、不写记录。只有**受控会话确认**（`Confirmed`）的转发才能
    /// 进入 `reported_forwards`；`Observed` 不得用于确认 NAT 来源。地址来源未确认时
    /// 状态停在“来源未确认”并给出未核验项目，不能因为本机端口恰好应答就说成可用。
    fn ssh_connection(&self, id: MachineId) -> Result<crate::SshConnectionView, ServiceError>;

    /// 保存连接表单。指纹替换必须由应用层裁决两个独立确认，适配器不得旁路。
    fn save_ssh_connection(
        &self,
        id: MachineId,
        draft: crate::ConnectionDraft,
    ) -> Result<crate::SshConnectionView, ServiceError>;

    /// 保存并检测一次 SSH 服务应答。
    ///
    /// 合同：在后台执行器调用；只连接用户为这台来宾填写的单个端点，不扫描网段、
    /// 不发送任何字节；取消时结果不落盘。没有已验证的地址来源时不建立连接。
    fn probe_ssh_connection(
        &self,
        id: MachineId,
        draft: crate::ConnectionDraft,
        cancel: &CancelToken,
    ) -> Result<crate::SshConnectionView, ServiceError>;

    /// 记录一次用户确认（地址归属、指纹匹配、登录成功或清除登录）。
    ///
    /// 合同：确认只是用户声明，TaoVM 不代为握手/登录；登录确认必须建立在本次
    /// 会话的指纹匹配之上。会话事实不落盘，重启即失效。
    fn confirm_ssh_connection(
        &self,
        id: MachineId,
        draft: crate::ConnectionDraft,
        confirmation: crate::SshConfirmation,
    ) -> Result<crate::SshConnectionView, ServiceError>;

    /// 用户显式点击「使用 Kerminal 打开」时才调用的平台交接。
    ///
    /// 合同：实现必须从当前已保存的连接记录重新读取并生成/严格校验
    /// `kerminal://ssh` 链接，不接受界面或外部传入的任意 URL；只读、不探测、
    /// 不写记录，也不改变会话验证事实。`Ok(())` 只表示系统默认处理程序受理了
    /// 打开请求，不代表 Kerminal 已安装、已打开或 SSH 已登录；失败时调用方保留
    /// 标准 SSH 命令复制回退。
    fn open_kerminal_connection(
        &self,
        _id: MachineId,
        _opener: &dyn crate::KerminalLinkOpener,
    ) -> Result<(), ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::KerminalOpenFailed,
            "当前入口未接入 Kerminal 链接打开",
        )
        .with_hint("请复制连接页的标准 SSH 命令；TaoVM 不会退而启动终端或执行命令"))
    }

    /// 共享目录页快照。
    ///
    /// 合同：只读台账与机器配置；配置里的路径只作为候选显示，不代表已授权。
    /// 实现不得在这里自动批准、挂载或访问目录。
    fn shared_folders(
        &self,
        _id: MachineId,
    ) -> Result<crate::shares::SharedFolderView, ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::SharedFolderRejected,
            "当前入口未接入共享目录",
        ))
    }

    /// 登记一次待确认请求；返回一次性请求标识，尚未授权任何访问。
    fn share_prepare(
        &self,
        _id: MachineId,
        _host_path: &str,
        _label: &str,
    ) -> Result<crate::shares::SharedFolderApprovalView, ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::SharedFolderRejected,
            "当前入口未接入共享目录",
        ))
    }

    /// 用户确认后保存并同步数据面；`allow_write` 必须来自用户显式勾选。
    fn share_confirm(
        &self,
        _id: MachineId,
        _request_id: &str,
        _allow_write: bool,
    ) -> Result<crate::shares::SharedFolderView, ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::SharedFolderRejected,
            "当前入口未接入共享目录",
        ))
    }

    /// 拒绝一次待确认请求。
    fn share_decline(
        &self,
        _id: MachineId,
        _request_id: &str,
    ) -> Result<crate::shares::SharedFolderView, ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::SharedFolderRejected,
            "当前入口未接入共享目录",
        ))
    }

    /// 撤销一条共享；运行中的通道必须立即失去该目录。
    fn share_revoke(
        &self,
        _id: MachineId,
        _share_id: &str,
    ) -> Result<crate::shares::SharedFolderView, ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::SharedFolderRejected,
            "当前入口未接入共享目录",
        ))
    }

    /// 用户对身份恢复的历史记录再次确认。
    fn share_revalidate(
        &self,
        _id: MachineId,
        _share_id: &str,
    ) -> Result<crate::shares::SharedFolderView, ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::SharedFolderRejected,
            "当前入口未接入共享目录",
        ))
    }

    /// 来宾互通快照（只读，唯一的例外是清理失效通道）。
    ///
    /// 合同：读机器记录与通道状态；不启动虚拟机、不开启通道、不生成配对码、
    /// 不写密钥存储。通道绑定的运行代次与当前已确认会话不符（或机器已不在
    /// 运行/暂停）时，实现应关闭这条旧通道；关不掉时不得把它的监听/会话/
    /// 配对窗口当成现状。未运行或没有运行会话时，快照用 blockers 与
    /// bootstrap 步骤说明原因，不得返回一个看似可用的通道。
    fn guest_interop(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError>;

    /// 纯读取互通快照：返回相同安全字段，但绝不关闭/终止旧通道或写任何状态。
    ///
    /// 控制通道的 `tools_status` / `vm_diagnose` 必须在用户接管期间仍保持严格
    /// 只读，因此与带收敛副作用的 [`Self::guest_interop`] 分成两个入口。默认
    /// 实现只用机器列表合成最小只读快照，绝不回退调用可能带副作用的旧方法；
    /// 生产管理器覆盖为来宾互通服务的纯读取路径。
    fn guest_interop_read_only(&self, id: MachineId) -> Result<GuestInteropReadOnly, ServiceError> {
        let machine = self
            .list_machines()?
            .machines
            .into_iter()
            .find(|machine| machine.id() == id)
            .ok_or_else(|| {
                ServiceError::new(ServiceErrorCode::NotFound, format!("找不到虚拟机 {id}"))
                    .with_hint("用 vm_list 列出可用标识")
            })?;
        let tools_enabled = machine.spec().guest_tools;
        let mut blockers = Vec::new();
        if !tools_enabled {
            blockers.push(GuestBlocker::new(
                GuestBlockerCode::GuestToolsDisabled,
                "这台虚拟机的配置关闭了 TaoVM Tools",
                "启用 Tools 后先在来宾中完成首次配对；关闭期间不会建立通道",
            ));
        }
        let mut image = if tools_enabled {
            GuestImageStatus::default()
        } else {
            GuestImageStatus::unavailable("guest_tools_disabled")
        };
        image.enabled = machine.spec().clipboard_images;
        Ok(GuestInteropReadOnly {
            snapshot: GuestInteropSnapshot {
                machine_id: id,
                machine_name: machine.name().as_str().to_owned(),
                lifecycle: machine.state(),
                observation_confirmed: machine
                    .session()
                    .is_some_and(taovm_domain::RunSession::is_verified),
                channel: GuestChannelStatus::default(),
                blockers,
                text: if tools_enabled {
                    GuestTextStatus::default()
                } else {
                    GuestTextStatus::unavailable("guest_tools_disabled")
                },
                image,
                bootstrap: GuestBootstrap {
                    family: machine.spec().guest.family,
                    steps: Vec::new(),
                },
                notes: Vec::new(),
                can_begin_pairing: false,
            },
            // 默认实现不调用任何可能带刷新/状态推进的旧状态方法；生产管理器
            // 必须覆盖为来宾互通服务的统一无副作用只读快照。
            exec: GuestExecStatus::disabled(),
            files: GuestFileStatus::disabled(),
            binding_stale: false,
        })
    }

    /// 用户主动发起的首次配对（或重新生成配对码）。
    ///
    /// 合同：只能在你已观测运行的虚拟机上执行；运行秘密必须来自真实运行会话，
    /// 实现不得自行生成。返回的配对码只在界面显示一次，不进入日志、文件或命令行。
    fn guest_begin_pairing(&self, id: MachineId) -> Result<GuestPairingStarted, ServiceError>;

    /// 关闭当前配对窗口；通道未启动时视为空操作。
    fn guest_cancel_pairing(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError>;

    /// 撤销一个已配对的来宾指纹。撤销写持久注册表；失败不得当作已撤销。
    ///
    /// 对已撤销指纹必须返回 `AlreadyRevoked` 状态，界面不得提示成功。
    fn guest_revoke(
        &self,
        id: MachineId,
        fingerprint: &str,
    ) -> Result<GuestRevokeResult, ServiceError>;

    /// 断线重连：恢复回环监听。已配对来宾用同一持久身份重建会话，不需要重新配对。
    fn guest_reconnect(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError>;

    /// 重置本机通道身份与配对记录（用户确认后的恢复路径）。
    ///
    /// 合同：通道运行中必须拒绝；重置后所有来宾需要重新用一次性码配对。
    /// 实现不得因此放宽任何认证要求。
    fn guest_reset_identity(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError>;

    /// 重置本机固定回环端口（用户显式动作，不删除身份与配对）。
    ///
    /// 端口被其他进程长期占用或记录损坏时，界面用这个入口恢复；它不能让
    /// 调用方隐式绕过端口冲突，也不能在通道运行时执行。
    fn guest_reset_channel_port(&self, id: MachineId)
    -> Result<GuestInteropSnapshot, ServiceError>;

    /// 批准一台已配对设备的续接请求（只能由本机用户在互通页操作）。
    ///
    /// 控制面/CLI 不调用该入口：它代表宿主用户对“这台设备接入本次运行”的
    /// 一次性同意，不能由自动化代替。
    fn guest_approve_refresh(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<GuestInteropSnapshot, ServiceError>;

    /// 拒绝一台已配对设备的续接请求；对该请求终局。
    fn guest_reject_refresh(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<GuestInteropSnapshot, ServiceError>;

    /// 清除未批准的续接请求，让设备按退避重新发起（不批准、不拒绝）。
    ///
    /// 已批准的请求不能被清除；实现必须返回明确错误，避免“界面已清除、
    /// 设备正在兑换批准”的竞态。
    fn guest_restart_refresh(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<GuestInteropSnapshot, ServiceError>;

    /// 停止来宾通道。不删除持久身份与配对记录；重新启动后可继续使用。
    fn guest_stop(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError>;

    // ---- P21b 停机一致性快照 ---------------------------------------------------

    /// 这台机器现在能不能创建停机一致性快照。只读：实现会尝试取得机器锁与
    /// recovery 锁来**证明**空闲，随后立刻释放，不会阻止用户紧接着启动机器。
    ///
    /// 契约：事实收集失败或无法证明时必须返回 `ready=false` 加具名阻断项，不能
    /// 因为一句探测错误就把按钮显示成可用。
    fn snapshot_readiness(&self, id: MachineId) -> Result<SnapshotReadiness, ServiceError>;

    /// 磁盘上的快照列表。实现只读清单与进度记录：损坏目录进 `issues`，不遮蔽
    /// 其余快照，也不自动删除任何目录。重启后重新打开页面就靠这里恢复列表。
    fn snapshot_library(&self, id: MachineId) -> Result<SnapshotLibrary, ServiceError>;

    /// 创建快照。在后台执行器上调用，界面不得同步等待。
    ///
    /// 契约：
    /// - 一致性无法证明时必须在写任何内容前返回 `SnapshotBlocked`；
    /// - 快照内容是**独立复制**的新文件（不得是硬链接/符号链接），发布后只读；
    /// - 取消与失败保留未完成目录，供 `retry_of` 显式重试；已发布的快照不可覆盖；
    /// - 不写回、不移动、不删除源盘与安装介质。
    fn snapshot_create(
        &self,
        request: SnapshotCreateRequest,
        cancel: &CancelToken,
        observer: Arc<dyn SnapshotObserver>,
    ) -> Result<SnapshotEntry, ServiceError>;

    /// 重新读取副本并核对摘要。不修改源盘，也不删除快照；不一致必须返回
    /// `ok=false` 与具体问题，而不是删除或重建。
    fn snapshot_verify(
        &self,
        id: MachineId,
        snapshot: SnapshotId,
        cancel: &CancelToken,
        observer: Arc<dyn SnapshotObserver>,
    ) -> Result<SnapshotVerifyReport, ServiceError>;

    /// 克隆前的只读判定：运行时版本、显式校验、引导卷与空间事实。
    fn snapshot_clone_readiness(
        &self,
        source: MachineId,
        snapshot: SnapshotId,
    ) -> Result<SnapshotCloneReadiness, ServiceError> {
        let _ = (source, snapshot);
        Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前后端不支持从快照克隆",
        )
        .with_hint("升级到包含克隆适配器的版本；本操作没有创建新机器"))
    }

    /// 从已核验快照克隆成新机器。实现必须在新 UUID 下复制独立文件，
    /// 不继承宿主授权/凭据/端口，并在失败/取消后留下可读现场。
    fn snapshot_clone(
        &self,
        request: SnapshotCloneRequest,
        cancel: &CancelToken,
        observer: Arc<dyn SnapshotCloneObserver>,
    ) -> Result<SnapshotCloneReport, ServiceError> {
        let _ = (request, cancel, observer);
        Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前后端不支持从快照克隆",
        )
        .with_hint("升级到包含克隆适配器的版本；本操作没有创建新机器"))
    }

    /// 目标机器上的持久克隆现场；没有克隆记录时返回 `None`。
    fn snapshot_clone_status(
        &self,
        target: MachineId,
    ) -> Result<Option<SnapshotCloneStatus>, ServiceError> {
        let _ = target;
        Ok(None)
    }

    /// 便携导出的只读预检。默认拒绝，未实现的适配器不会显示成可用。
    fn snapshot_portable_export_readiness(
        &self,
        source: MachineId,
        snapshot: SnapshotId,
    ) -> Result<SnapshotPortableExportReadiness, ServiceError> {
        let _ = (source, snapshot);
        Err(
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "当前后端不支持便携导出")
                .with_hint("升级到包含便携导出适配器的版本；本操作没有写入任何内容"),
        )
    }

    /// 将已核验停机快照导出成单文件便携包；必须显式确认，目标不覆盖。
    fn snapshot_portable_export(
        &self,
        request: SnapshotPortableExportRequest,
        cancel: &CancelToken,
        observer: Arc<dyn SnapshotObserver>,
    ) -> Result<SnapshotPortableExportReport, ServiceError> {
        let _ = (request, cancel, observer);
        Err(
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "当前后端不支持便携导出")
                .with_hint("升级到包含便携导出适配器的版本；本操作没有写入任何内容"),
        )
    }

    /// 便携包的只读预检（格式、路径、运行时与空间）。
    fn snapshot_portable_import_readiness(
        &self,
        package_path: String,
    ) -> Result<SnapshotPortableImportReadiness, ServiceError> {
        let _ = package_path;
        Err(
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "当前后端不支持便携导入")
                .with_hint("升级到包含便携导入适配器的版本；本操作没有创建任何机器"),
        )
    }

    /// 可取消的便携包只读预检；长运行时全量摘要必须响应取消令牌。
    fn snapshot_portable_import_readiness_cancellable(
        &self,
        package_path: String,
        cancel: &CancelToken,
    ) -> Result<SnapshotPortableImportReadiness, ServiceError> {
        cancel.check()?;
        let readiness = self.snapshot_portable_import_readiness(package_path)?;
        cancel.check()?;
        Ok(readiness)
    }

    /// 从便携包新建一台新 UUID 机器；不覆盖、不修改原机或原包。
    fn snapshot_portable_import(
        &self,
        request: SnapshotPortableImportRequest,
        cancel: &CancelToken,
        observer: Arc<dyn SnapshotObserver>,
    ) -> Result<SnapshotPortableImportReport, ServiceError> {
        let _ = (request, cancel, observer);
        Err(
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "当前后端不支持便携导入")
                .with_hint("升级到包含便携导入适配器的版本；本操作没有创建任何机器"),
        )
    }

    /// 目标机器上的持久便携导入现场；未导入过的机器返回 `None`。
    fn snapshot_portable_import_status(
        &self,
        target: MachineId,
    ) -> Result<Option<SnapshotPortableImportStatus>, ServiceError> {
        let _ = target;
        Ok(None)
    }

    /// 控制通道受理一个后台克隆任务；默认拒绝。
    fn snapshot_start_clone(
        &self,
        request: SnapshotCloneRequest,
        client: Option<String>,
    ) -> Result<SnapshotTaskStatus, ServiceError> {
        let _ = (request, client);
        Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前后端不支持后台克隆任务",
        )
        .with_hint("请在工作台的快照页克隆"))
    }

    /// 就地恢复一份已核验停机快照（仅工作台本机用户确认入口）。
    ///
    /// 请求里的机/盘/快照/修订绑定和 `confirmed` 必须由实现重新核对；任何一项
    /// 不匹配都要在覆盖现存盘之前拒绝。默认拒绝，避免未实现的适配器显得可用。
    fn snapshot_restore(
        &self,
        request: SnapshotRestoreRequest,
        cancel: &CancelToken,
        observer: Arc<dyn SnapshotObserver>,
    ) -> Result<SnapshotRestoreReport, ServiceError> {
        let _ = (request, cancel, observer);
        Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前后端不支持就地恢复快照",
        )
        .with_hint("升级到包含恢复适配器的版本；本操作没有修改任何磁盘"))
    }

    /// 最近一次快照恢复事务的持久状态；没有时返回 `None`。
    fn snapshot_restore_status(
        &self,
        machine_id: MachineId,
    ) -> Result<Option<SnapshotRestoreStatus>, ServiceError> {
        let _ = machine_id;
        Ok(None)
    }

    /// 删除一份本机快照目录（仅工作台本机用户确认入口）。
    ///
    /// 实现必须拒绝链接/重解析点与硬链接，并通过可重开的删除事务回收；
    /// 默认拒绝，不删除任何内容。
    fn snapshot_delete(
        &self,
        request: SnapshotDeleteRequest,
        cancel: &CancelToken,
        observer: Arc<dyn SnapshotObserver>,
    ) -> Result<SnapshotDeleteReport, ServiceError> {
        let _ = (request, cancel, observer);
        Err(
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "当前后端不支持删除快照")
                .with_hint("升级到包含删除适配器的版本；本操作没有删除任何内容"),
        )
    }

    // ---- P21b 后台快照任务（CLI/MCP 控制通道用）--------------------------------
    //
    // 为什么这三个方法在同一个后端契约里：控制通道只持有一个
    // `Arc<dyn WorkbenchBackend>`，而且启动与快照必须落到**同一个**管理器实例，
    // 否则同一进程内的单飞与机器锁就不再是同一份事实。把任务入口另立一个对象会让
    // “哪个后端在跑”变成可以由接线错误决定的事情。
    //
    // 所有权分三层，不要混：
    // - **登记表**（管理器）：谁在复制、属于谁、到哪里了、上一条的结果是什么；
    // - **取消令牌**（登记表里）：策略停止（接管/禁用/撤销）与显式取消都只是置位它；
    // - **连接**（控制通道）：连接断开**不**收回任务，因为受理即完成了一次请求，
    //   长任务的后续状态靠 `snapshot_list` 查询（计划 7.5：受理、执行成功、最终状态分开）。

    /// 同一瞬间的后台快照事实：当前运行 + 最近一次终态。只读；没有任务时两项都为 `None`。
    ///
    /// **必须成对读取**：`running` 与 `last_run` 是同一条登记表的两个字段，分两次调用
    /// 会在“上一条结束、下一条受理”之间拼出“第 2 次在跑 + 第 1 次失败”的假状态，
    /// 而客户端靠 `task_id` 对齐受理与终态。实现必须在一次锁内取得两者（管理器用
    /// `SnapshotRuns::observe`），不得在内部拆成两次查询再拼装。
    ///
    /// 与 `snapshot_library` 分开的理由：库是磁盘事实（重启后仍可读）；这里是本进程
    /// 事实（重启后不存在）。两者混在一起会让“重启后的创建中”看起来像有个任务在跑。
    fn snapshot_observation(&self, id: MachineId) -> Result<SnapshotObservation, ServiceError>;

    /// 受理一个后台快照任务并立即返回。
    ///
    /// `client` 是发起这次受理的控制客户端标识（工作台路径传 `None`）。它只用于
    /// **撤销单个客户端时精确停止它自己的运行**，不是授权凭据：能不能受理已经由握手
    /// 与配对决定。
    ///
    /// 契约：返回只代表**已受理**，不代表复制已完成；本方法不得在调用线程上复制
    /// 磁盘。拒绝（已有任务、安装会话进行中）必须与 `snapshot_create` 同一套错误码与
    /// 文案，否则同一个阻断在不同入口会变成两种说法。受理之后的门禁失败不是拒绝，
    /// 而是记在 `snapshot_observation.last` 里的失败终态。
    fn snapshot_start_task(
        &self,
        request: SnapshotCreateRequest,
        client: Option<String>,
    ) -> Result<SnapshotTaskStatus, ServiceError> {
        let _ = (request, client);
        Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前实现不支持后台快照任务",
        )
        .with_hint("请在工作台的快照页创建；这个入口需要管理器提供后台任务"))
    }

    /// 控制入口取消：只允许取消**同一客户端受理、且调用方刚观察到的那一次**运行。
    ///
    /// 契约：实现必须在**同一把登记表锁内**同时核对三件事——来源是控制入口、
    /// `client` 与受理时记录的客户端一致、当前 `task_id` 与 `expected` 一致；
    /// 任一不符都拒绝，不设置任何取消令牌。`expected` 为 `None` 表示调用方观察到
    /// “没有运行”，此时若已经有新运行登记也必须拒绝（不能拿旧观察取消下一次）。
    ///
    /// 为什么必须持有 `task_id`：只按机器取消会在“观察到 A、取消前 A 结束而 B
    /// 受理”的交错里取消到 B。只按客户端还不够——同一客户端连续两次运行也会
    /// 出现同样的交错。
    ///
    /// 只设置取消令牌，不等待、不强杀；已写入的暂存文件保留。工作台发起的任务
    /// 不属于这里，实现必须拒绝而不是隔空取消用户的操作。
    fn snapshot_cancel_task(
        &self,
        id: MachineId,
        expected: Option<SnapshotRunId>,
        client: &str,
    ) -> Result<SnapshotTaskStatus, ServiceError> {
        let _ = (id, expected, client);
        Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前实现不支持后台快照任务",
        )
        .with_hint("请在工作台的快照页取消；这个入口需要管理器提供后台任务"))
    }

    /// 工作台取消：用户拥有这台机器，因此可以停止**任何来源**的运行。
    ///
    /// 为什么与控制入口分开：控制通道不能替用户取消用户自己的操作，而用户必须能
    /// 一键停止 AI 正在做的复制（计划 7.4）。两个方法，两种所有权，不靠一个布尔参数
    /// 让调用方“记得传对”。
    fn snapshot_cancel_run(&self, id: MachineId) -> Result<SnapshotTaskStatus, ServiceError> {
        let _ = id;
        Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前实现不支持后台快照任务",
        )
        .with_hint("请在工作台的快照页取消"))
    }

    /// 策略级停止：取消控制入口受理的后台快照（`client` 为 `None` 时全部）。
    ///
    /// 谁调用：控制通道在**禁用入口、用户接管、撤销授权**时调用；连接断开**不**调用，
    /// 因为受理已经完成，长任务应当继续并可被重新查询。返回被置位的运行数，供控制台
    /// 说清“停了几件事”。
    fn snapshot_stop_control_runs(&self, client: Option<&str>) -> usize {
        let _ = client;
        0
    }

    /// P17b：一台虚拟机的启动器与目录快照。
    ///
    /// 合同：在后台执行器上运行；不采集画面、不注入输入、不启动应用进程。已关机的
    /// 虚拟机仍返回已保存的启动器配置，但来宾行不可用。默认实现报告“本后端没有应用
    /// 通道”，让 CLI/MCP 入口诚实失败，而不是显示一个空目录。
    fn apps_snapshot(&self, _id: MachineId) -> Result<AppsSnapshot, ServiceError> {
        Err(apps_not_supported())
    }

    /// 通过适配器刷新来宾应用目录。适配器失败必须返回原因；空列表表示“来宾没有
    /// 应用”，而不是“没有通道”。
    fn apps_refresh(&self, _id: MachineId) -> Result<AppsSnapshot, ServiceError> {
        Err(apps_not_supported())
    }

    /// 向一个启动分组加入固定应用并持久化顺序。
    fn apps_add(
        &self,
        _id: MachineId,
        _group: GroupKind,
        _bundles: Vec<String>,
    ) -> Result<AppsMutation, ServiceError> {
        Err(apps_not_supported())
    }

    /// 从一个启动分组移除一个固定应用。
    fn apps_remove(
        &self,
        _id: MachineId,
        _group: GroupKind,
        _bundle: String,
    ) -> Result<AppsMutation, ServiceError> {
        Err(apps_not_supported())
    }

    /// 把固定应用移动到手动顺序的绝对位置。
    fn apps_move(
        &self,
        _id: MachineId,
        _group: GroupKind,
        _bundle: String,
        _target: usize,
    ) -> Result<AppsMutation, ServiceError> {
        Err(apps_not_supported())
    }

    /// 持久化启动器排序方式。
    fn apps_set_sort(&self, _id: MachineId, _sort: AppsSort) -> Result<AppsSnapshot, ServiceError> {
        Err(apps_not_supported())
    }

    /// 解析一次打开手势。结果告诉调用方是“聚焦已有宿主窗口”还是“附着新代理”，
    /// 它从不表示“采集已开始”。
    fn apps_open(
        &self,
        _id: MachineId,
        _bundle: String,
        _mode: OpenMode,
    ) -> Result<AppsOpenResult, ServiceError> {
        Err(apps_not_supported())
    }

    /// P19d：启动或复用应用，并等待工作台确认宿主窗口。
    ///
    /// 合同：先按 `expect_generation` 校验当前启动代次（不一致就返回
    /// `TAOVM_APP_STALE_GENERATION`，不触达适配器）；随后走与界面磁贴相同的
    /// [`Self::apps_open`] 用例；只有需要宿主窗口时才排队一条可过期请求。返回的
    /// `status` 只能是“已受理/已展示/已聚焦”，由工作台回报决定，`cancel` 在等待
    /// 期间被设置时只移除本调用方的等待者，仍有其他客户端等待时请求保留并继续。
    /// `requested_by` 是已配对客户端的名称，只用于界面提示“谁请求打开了窗口”，
    /// 不参与授权。
    ///
    /// 默认实现拒绝：没有工作台消费路径的后端不能假装“已展示”。
    fn apps_launch(
        &self,
        _command: &AppOpenCommand<'_>,
    ) -> Result<AppControlOutcome, ServiceError> {
        Err(apps_not_supported())
    }

    /// P19d：为已运行的应用附着宿主独立窗口，绝不启动新进程。
    ///
    /// 合同与 [`Self::apps_launch`] 相同，但打开计划落到“来宾中没有该应用”时
    /// 必须拒绝。
    fn apps_attach(
        &self,
        _command: &AppAttachCommand<'_>,
    ) -> Result<AppControlOutcome, ServiceError> {
        Err(apps_not_supported())
    }

    /// P19d：聚焦一个已存在的代理窗口并交接输入焦点。
    ///
    /// 合同：窗口键必须属于当前会话（否则返回 `TAOVM_APP_NOT_FOUND`）；宿主窗口
    /// 不存在时返回 `TAOVM_APP_INVALID_STATE`，不得为了“聚焦”创建一个新窗口。
    fn apps_window_focus(
        &self,
        _command: &AppWindowFocusCommand<'_>,
    ) -> Result<AppControlOutcome, ServiceError> {
        Err(apps_not_supported())
    }

    /// P19d：一台虚拟机的宿主窗口请求记录（最近若干个）。
    ///
    /// 合同：只读、只来自内存；`window_list` 用它区分“排队中/已取走/已展示/
    /// 已过期/失败”。工作台在创建窗口前也用它核对请求是否仍有效，避免在用户接管
    /// 或撤销之后才弹出一个已停止的窗口。
    fn apps_host_window_records(
        &self,
        _id: MachineId,
    ) -> Result<Vec<AppWindowRecord>, ServiceError> {
        Ok(Vec::new())
    }

    /// P19d：工作台取走待处理的宿主窗口请求。
    ///
    /// 合同：取走语义；实现必须在交接时用**当前服务快照**复核会话代次与窗口记录，
    /// 把权威身份合并进请求，并把记录置为“已取走（有回报期限）”；过期或会话已
    /// 变化的请求必须结算为终态而不是交给工作台。不打开窗口、不调用适配器。
    ///
    /// 如果机器列表/快照暂时读不到，实现不得把请求丢掉或无限期留在队列里：
    /// 在有限次数内返回 `retry_in_millis`（工作台只安排一次重拉），重试用尽后结算
    /// 为失败。默认实现返回空批次。
    fn apps_take_host_window_requests(&self) -> Result<HostWindowPull, ServiceError> {
        Ok(HostWindowPull::empty())
    }

    /// P19d：工作台回报一条请求的结果。
    ///
    /// 合同：只更新内存记录并唤醒等待中的控制请求；不读写文件、不触碰适配器。
    /// 默认无操作，因为默认后端不会发出请求。
    fn apps_report_host_window(
        &self,
        _request_id: u64,
        _outcome: AppWindowOutcome,
    ) -> Result<(), ServiceError> {
        Ok(())
    }

    /// 工作台回报一次**真实宿主窗口**观察（本地磁贴、快捷方式确认或对话框）。
    ///
    /// 合同：只在 GPUI 主线程确认窗口句柄存在（或创建失败）后调用；实现必须用
    /// 当前会话戳拒绝旧会话的迟到观察，并让同一窗口的非终态展示请求按真实结果
    /// 结算。默认无操作，因为默认后端不会创建宿主窗口。
    fn apps_observe_host_window(
        &self,
        _observation: HostWindowObservation,
    ) -> Result<bool, ServiceError> {
        Ok(true)
    }

    /// 工作台确认某个宿主窗口已销毁，清除该窗口在当前会话下的展示记录。
    ///
    /// 合同：只在真实窗口关闭后调用；过期会话的销毁通知被忽略，不得删除新会话
    /// 同名窗口键的记录。默认无操作。
    fn apps_forget_host_window(
        &self,
        _id: MachineId,
        _machine_generation: Option<u64>,
        _session_generation: u64,
        _key: AppsWindowKey,
    ) -> Result<(), ServiceError> {
        Ok(())
    }

    /// P19e：停止尚未执行的宿主窗口请求（用户接管、关闭入口、全部撤销、关闭宿主）。
    ///
    /// 合同：把仍可执行的记录（排队中/已取走）结算为 `Cancelled`，清空队列并唤醒
    /// 等待者；返回被停止的条数。已展示/已聚焦的窗口不属于“未执行”，不得关闭。
    /// 单个客户端撤销**不**调用它：那条只能移除自己的等待者，不能破坏其他客户端
    /// 共享的同一条请求。
    fn apps_stop_host_windows(&self) -> usize {
        0
    }

    /// P19f：只停止某个客户端自己创建、且没有其他客户端在等的未执行请求。
    ///
    /// 单个客户端撤销时调用。合同：共享请求（仍有其他客户端等待）保留；已展示/
    /// 已聚焦的窗口不关闭；返回停止数。没有工作台消费路径的后端默认 0。
    fn apps_stop_host_windows_for(&self, _client_id: &str) -> usize {
        0
    }

    /// 显式把一个固定应用导出为宿主快捷方式描述文件。
    ///
    /// 后端只写自己的数据根，且从不覆盖已有文件。描述文件只含机器 UUID、bundle、
    /// 打开方式与标签，不含可执行文件、参数或命令。界面不得自动调用它。
    fn apps_export_shortcut(
        &self,
        _id: MachineId,
        _bundle: String,
        _mode: OpenMode,
    ) -> Result<HostShortcutExport, ServiceError> {
        Err(apps_not_supported())
    }

    /// 读取用户在启动时显式指定的一个快捷方式文件。
    ///
    /// 这是外部文件唯一的入口。实现必须在返回路由前完成大小、链接与严格 schema
    /// 校验；解析失败不得退化成空路由或默认快捷方式。
    fn apps_read_shortcut(&self, _path: String) -> Result<HostShortcut, ServiceError> {
        Err(apps_not_supported())
    }

    /// 经与应用磁贴相同的服务激活一个快捷方式。
    ///
    /// 冷启动只预先排队 [`ShortcutDispatch::PendingUserConfirmation`]，实现必须拒绝它。
    /// 只有工作台里的显式确认才能传 [`ShortcutDispatch::Confirmed`]；P19 的 MCP 接入在
    /// 取得 P15 授权后也必须调用同一方法，而不是新建第二套应用服务。
    fn apps_activate_shortcut(
        &self,
        _shortcut: HostShortcut,
        _dispatch: ShortcutDispatch,
    ) -> Result<AppsOpenResult, ServiceError> {
        Err(apps_not_supported())
    }

    /// 向一个代理窗口提交聚焦/关闭/重开/重试命令。
    fn apps_window_command(
        &self,
        _id: MachineId,
        _key: AppsWindowKey,
        _command: AppsWindowCommand,
    ) -> Result<AppsSnapshot, ServiceError> {
        Err(apps_not_supported())
    }

    /// 按原引擎代次、会话代次与完整窗口实例身份受控关闭一个代理流。
    ///
    /// 合同：实现必须在释放输入或停止采集前核对原代次、所有权与实例身份；
    /// 同一所有权在显式恢复后换 stream 仍由该窗口关闭，新所有权会拒绝旧窗口
    /// 迟到的命令。界面在后台线程调用一次，不把阻塞等待放回主线程。
    fn apps_claim_window_owner(
        &self,
        _id: MachineId,
        _key: AppsWindowKey,
        _owner: AppsWindowOwnerId,
    ) -> Result<(), ServiceError> {
        Ok(())
    }

    /// 按窗口所有权执行显式恢复类命令；旧所有权/旧实例不能作用于新窗口。
    fn apps_window_command_owned(
        &self,
        _id: MachineId,
        _machine_generation: Option<u64>,
        _session_generation: u64,
        _owner: AppsWindowOwnerId,
        _expected: AppsWindowInstance,
        _command: AppsWindowCommand,
    ) -> Result<AppsSnapshot, ServiceError> {
        Err(apps_not_supported())
    }

    /// 关闭命令始终携带原窗口所有权；旧窗口的命令不得误关同键新实例。
    fn apps_close_window(
        &self,
        _id: MachineId,
        _machine_generation: Option<u64>,
        _session_generation: u64,
        _owner: AppsWindowOwnerId,
        _instance: AppsWindowInstance,
    ) -> Result<AppsSnapshot, ServiceError> {
        Err(apps_not_supported())
    }

    /// 在窗口所有权内重连通道；旧窗口的迟到重连不影响同键新实例。
    fn apps_reconnect_owned(
        &self,
        _id: MachineId,
        _machine_generation: Option<u64>,
        _session_generation: u64,
        _owner: AppsWindowOwnerId,
        _expected: AppsWindowInstance,
    ) -> Result<AppsSnapshot, ServiceError> {
        Err(apps_not_supported())
    }

    /// 开始或完成通道重连。实现必须保留宿主窗口，且不得重启来宾应用。
    ///
    /// 合同：只有适配器完成助教握手后才能返回 `Ok`；适配器拒绝时返回错误并把
    /// 会话留在 `Reconnecting`，调用方不得把它描述成“已重连”。
    fn apps_reconnect(&self, _id: MachineId) -> Result<AppsSnapshot, ServiceError> {
        Err(apps_not_supported())
    }

    /// 记录一次宿主侧代理尺寸（跨 DPI 缩放）。
    fn apps_request_size(
        &self,
        _id: MachineId,
        _key: AppsWindowKey,
        _width: u32,
        _height: u32,
    ) -> Result<AppsSnapshot, ServiceError> {
        Err(apps_not_supported())
    }

    /// 受控尺寸上报：旧窗口或旧 stream 的迟到尺寸不得改写同键新窗口。
    #[allow(clippy::too_many_arguments)]
    fn apps_request_size_owned(
        &self,
        _id: MachineId,
        _machine_generation: Option<u64>,
        _session_generation: u64,
        _owner: AppsWindowOwnerId,
        _expected: AppsWindowInstance,
        _width: u32,
        _height: u32,
    ) -> Result<(), ServiceError> {
        Err(apps_not_supported())
    }

    /// 为一个代理窗口轮询一帧已校验的画面。
    ///
    /// 合同：在后台执行器上运行；实现不得在适配器等待期间持有应用状态锁，否则同一
    /// 虚拟机其他窗口的聚焦/输入/关闭会被一次帧超时卡住。返回的 `Frame` 已通过身份、
    /// 代次与预算校验；`Idle` 表示“暂无画面”，不得渲染成错误。像素为 BGRA8，长度
    /// 为 `width * height * 4`。
    fn apps_next_frame(
        &self,
        _id: MachineId,
        _key: AppsWindowKey,
        _after_sequence: u64,
        _timeout_millis: u64,
    ) -> Result<AppsFramePoll, ServiceError> {
        Err(apps_not_supported())
    }

    /// 受控帧轮询：携带原所有权与原 stream 守护，旧请求迟到失败/陈旧帧
    /// 不得影响同键新窗口或系统重连后的新代次 stream。
    fn apps_next_frame_owned(
        &self,
        _id: MachineId,
        _guard: AppsWindowGuard,
        _after_sequence: u64,
        _timeout_millis: u64,
    ) -> Result<AppsFramePoll, ServiceError> {
        Err(apps_not_supported())
    }

    /// 把一次输入事件转发给已获得焦点且已出首帧的代理窗口。
    ///
    /// 实现必须在适配器看到事件前重验能力、窗口代次与焦点门禁，并在失焦、关闭、
    /// 重连、换绑或通道失败时释放已按下的键。
    fn apps_send_input(
        &self,
        _id: MachineId,
        _key: AppsWindowKey,
        _event: AppsInputEvent,
    ) -> Result<(), ServiceError> {
        Err(apps_not_supported())
    }

    /// 受控输入：旧窗口的迟到输入不得命中同键新窗口的新 stream。
    fn apps_send_input_owned(
        &self,
        _id: MachineId,
        _machine_generation: Option<u64>,
        _session_generation: u64,
        _owner: AppsWindowOwnerId,
        _expected: AppsWindowInstance,
        _event: AppsInputEvent,
    ) -> Result<(), ServiceError> {
        Err(apps_not_supported())
    }

    /// 把同一数据根第二次启动带来的快捷方式请求排队，等待工作台里的用户确认。
    ///
    /// 合同：只限大小读取、严格解析并入队；不激活、不启动应用、不修改布局、不建立
    /// 客户端身份。默认拒绝：本后端没有交接通道时不假装已经接收。
    fn apps_queue_shortcut_handoff(&self, _path: String) -> Result<HostShortcut, ServiceError> {
        Err(apps_not_supported())
    }

    /// 取走一条等待用户确认的宿主快捷方式请求（同一数据根的第二次启动交接）。
    ///
    /// 合同：只返回已经过严格解析的请求，并把它从队列中移除；不激活、不读文件、
    /// 不改变应用状态。默认 `None` 表示“这个后端没有交接通道”，界面因此不会显示
    /// 一个永远为空的确认横幅。取走语义让确认只发生一次，重复轮询不会重复排队。
    fn apps_take_pending_shortcut(&self) -> Result<Option<HostShortcut>, ServiceError> {
        Ok(None)
    }

    /// 报告窗口/应用焦点；锁屏与切换应用都会先失焦并取消滞留文本。
    fn guest_text_focus(&self, _id: MachineId, _focused: bool) -> Result<(), ServiceError> {
        Ok(())
    }

    /// 报告虚拟机暂停/恢复；暂停取消滞留文本并停止自动剪贴板读取。
    fn guest_text_suspend(&self, _id: MachineId, _suspended: bool) -> Result<(), ServiceError> {
        Ok(())
    }

    /// 轮询真实系统剪贴板一次；只有内容变化时才排入当前焦点机器。
    fn guest_text_tick(&self, _id: MachineId) -> Result<bool, ServiceError> {
        Ok(false)
    }

    /// 用户显式发送文本；未就绪时返回稳定错误，不伪造成功。
    fn guest_send_text(&self, _id: MachineId, _text: String) -> Result<(), ServiceError> {
        Err(ServiceError::new(
            ServiceErrorCode::GuestChannelUnavailable,
            "当前后端没有启用文本剪贴板",
        ))
    }
    /// 来宾执行面状态；未启用执行面的后端返回 `GuestExecStatus::disabled()`。
    fn guest_exec_status(&self, _id: MachineId) -> Result<GuestExecStatus, ServiceError> {
        Ok(GuestExecStatus::disabled())
    }

    /// 来宾文件面状态；未启用文件面的后端返回 `GuestFileStatus::disabled()`。
    ///
    /// 默认实现保持只读且保守：测试替身不需要实现它，但也不会被能力发现误报为
    /// 已协商 `guest_files`。真实管理器覆盖并把来宾通道的文件面围栏事实转出来。
    fn guest_file_status(&self, _id: MachineId) -> Result<GuestFileStatus, ServiceError> {
        Ok(GuestFileStatus::disabled())
    }

    /// 受理一条属于 `owner`（已配对客户端）的结构化命令。
    ///
    /// 只表示已受理；调用方必须再用 `guest_exec_read` 或状态查询确认执行结果。
    fn guest_exec_submit(
        &self,
        _id: MachineId,
        _request: GuestExecRequest,
        _owner: &str,
    ) -> Result<GuestExecTerminal, ServiceError> {
        Err(exec_backend_unavailable())
    }

    /// 写入终端 stdin；只有创建者可以写。
    fn guest_exec_write(
        &self,
        _id: MachineId,
        _terminal: &str,
        _data: String,
        _owner: &str,
    ) -> Result<GuestExecTerminal, ServiceError> {
        Err(exec_backend_unavailable())
    }

    /// 关闭终端 stdin；只有创建者可以关。
    fn guest_exec_close_input(
        &self,
        _id: MachineId,
        _terminal: &str,
        _owner: &str,
    ) -> Result<GuestExecTerminal, ServiceError> {
        Err(exec_backend_unavailable())
    }

    /// 取消/关闭终端；只有创建者可以取消。
    fn guest_exec_cancel(
        &self,
        _id: MachineId,
        _terminal: &str,
        _owner: &str,
    ) -> Result<GuestExecTerminal, ServiceError> {
        Err(exec_backend_unavailable())
    }

    /// 增量读取终端输出；只读。
    fn guest_exec_read(
        &self,
        _id: MachineId,
        _terminal: &str,
        _after_seq: u64,
        _max_chunks: usize,
    ) -> Result<GuestExecOutput, ServiceError> {
        Err(exec_backend_unavailable())
    }

    /// 最近的执行审计（已脱敏）；只读。
    fn guest_exec_audit(
        &self,
        _id: MachineId,
        _limit: usize,
    ) -> Result<Vec<GuestExecAuditEntry>, ServiceError> {
        Ok(Vec::new())
    }

    /// 停掉某客户端的在跑终端（撤销授权/关闭入口时用）；`None` 停全部。
    ///
    /// 只取消失去授权的终端，**不**置“用户接管”态：disable/revoke all 之后重新启用
    /// 或重新配对，AI 仍可提交命令；只有 [`Self::guest_exec_takeover`] 会置位阻断。
    fn guest_exec_stop_client(&self, _owner: Option<&str>) -> usize {
        0
    }

    /// 用户级一键接管（跨所有运行中且启用 Tools 的机器）：终端置 `taken_over`
    /// 并阻止新提交，直到 `guest_exec_resume_all`。
    fn guest_exec_takeover(&self) -> usize {
        0
    }

    /// 恢复所有机器上由用户接管造成的执行面阻断；返回恢复的机器数。
    fn guest_exec_resume_all(&self) -> usize {
        0
    }

    /// 只读查询 macOS 来宾能力与远程登录服务状态（经已配对 Tools）。
    ///
    /// 默认明确拒绝，避免未接入的替身后端伪造“已查询/已开启”。实现必须
    /// 复用已配对 Tools 与用户接管/撤销边界，不索取密码、不探测任意宿主地址。
    fn remote_login_status(
        &self,
        _id: MachineId,
        _owner: &str,
        _cancel: &CancelToken,
        _admission: &dyn RemoteLoginAdmission,
    ) -> Result<RemoteLoginView, ServiceError> {
        Err(remote_login_backend_unavailable())
    }

    /// 按需开启 macOS 远程登录；幂等，重复调用不重复修改。
    fn remote_login_enable(
        &self,
        _id: MachineId,
        _persistence: RemoteLoginPersistence,
        _owner: &str,
        _cancel: &CancelToken,
        _admission: &dyn RemoteLoginAdmission,
    ) -> Result<RemoteLoginView, ServiceError> {
        Err(remote_login_backend_unavailable())
    }

    /// 验证宿主到目标虚拟机的 SSH 连接；只使用已保存且来源确认的端点。
    fn remote_login_verify(
        &self,
        _id: MachineId,
        _owner: &str,
        _cancel: &CancelToken,
        _admission: &dyn RemoteLoginAdmission,
    ) -> Result<RemoteLoginView, ServiceError> {
        Err(remote_login_backend_unavailable())
    }

    /// 按需关闭 macOS 远程登录；幂等，不关闭 Tools 通道。
    fn remote_login_disable(
        &self,
        _id: MachineId,
        _persistence: RemoteLoginPersistence,
        _owner: &str,
        _cancel: &CancelToken,
        _admission: &dyn RemoteLoginAdmission,
    ) -> Result<RemoteLoginView, ServiceError> {
        Err(remote_login_backend_unavailable())
    }

    /// 列出来宾显式授权根内目录一层（只读）。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_list(
        &self,
        _id: MachineId,
        _root: &str,
        _path: Option<&str>,
        _timeout_ms: Option<u64>,
        _owner: &str,
        _cancel: &CancelToken,
    ) -> Result<GuestFileListing, ServiceError> {
        Err(file_backend_unavailable())
    }

    /// 读取来宾受控文件的有界分块（只读）。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_read(
        &self,
        _id: MachineId,
        _root: &str,
        _path: &str,
        _offset: u64,
        _max_bytes: u32,
        _timeout_ms: Option<u64>,
        _owner: &str,
        _cancel: &CancelToken,
    ) -> Result<GuestFileRead, ServiceError> {
        Err(file_backend_unavailable())
    }

    /// 原子写入来宾受控文件（单块上限内）。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_write(
        &self,
        _id: MachineId,
        _root: &str,
        _path: &str,
        _data: Vec<u8>,
        _overwrite: bool,
        _sha256: Option<String>,
        _owner: &str,
        _timeout_ms: Option<u64>,
        _cancel: &CancelToken,
    ) -> Result<GuestFileWriteResult, ServiceError> {
        Err(file_backend_unavailable())
    }

    /// 上传一个来宾文件分块；`upload_id` 为空时创建新会话。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_upload(
        &self,
        _id: MachineId,
        _root: &str,
        _path: &str,
        _upload_id: Option<String>,
        _offset: u64,
        _data: Vec<u8>,
        _finish: bool,
        _overwrite: bool,
        _sha256: Option<String>,
        _owner: &str,
        _timeout_ms: Option<u64>,
        _cancel: &CancelToken,
    ) -> Result<GuestFileUploadResult, ServiceError> {
        Err(file_backend_unavailable())
    }

    /// 同一来宾授权根内移动文件。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_move(
        &self,
        _id: MachineId,
        _root: &str,
        _from: &str,
        _to: &str,
        _overwrite: bool,
        _owner: &str,
        _timeout_ms: Option<u64>,
        _cancel: &CancelToken,
    ) -> Result<GuestFileMoveResult, ServiceError> {
        Err(file_backend_unavailable())
    }

    /// 短提交一次来宾文件写入并返回等待票面；不等待来宾轮询。
    ///
    /// 控制面只在“活策略复核 + 短提交”期间持有策略闸门；真正的阻塞等待走
    /// [`Self::guest_file_wait`]，放在闸门外，避免慢来宾拖住撤销/禁用/接管。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_write_submit(
        &self,
        _id: MachineId,
        _root: &str,
        _path: &str,
        _data: Vec<u8>,
        _overwrite: bool,
        _sha256: Option<String>,
        _owner: &str,
        _timeout_ms: Option<u64>,
        _cancel: &CancelToken,
    ) -> Result<GuestFilePending, ServiceError> {
        Err(file_backend_unavailable())
    }

    /// 短提交一个来宾上传分块并返回等待票面；不等待来宾轮询。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_upload_submit(
        &self,
        _id: MachineId,
        _root: &str,
        _path: &str,
        _upload_id: Option<String>,
        _offset: u64,
        _data: Vec<u8>,
        _finish: bool,
        _overwrite: bool,
        _sha256: Option<String>,
        _owner: &str,
        _timeout_ms: Option<u64>,
        _cancel: &CancelToken,
    ) -> Result<GuestFilePending, ServiceError> {
        Err(file_backend_unavailable())
    }

    /// 短提交一次来宾文件移动并返回等待票面；不等待来宾轮询。
    #[allow(clippy::too_many_arguments)]
    fn guest_file_move_submit(
        &self,
        _id: MachineId,
        _root: &str,
        _from: &str,
        _to: &str,
        _overwrite: bool,
        _owner: &str,
        _timeout_ms: Option<u64>,
        _cancel: &CancelToken,
    ) -> Result<GuestFilePending, ServiceError> {
        Err(file_backend_unavailable())
    }

    /// 在策略闸门外等待已提交文件操作完成，并还原类型化结果。
    fn guest_file_wait(
        &self,
        _id: MachineId,
        _pending: GuestFilePending,
        _cancel: &CancelToken,
    ) -> Result<GuestFileCompletion, ServiceError> {
        Err(file_backend_unavailable())
    }

    /// 停止某客户端（或全部）的活跃文件操作；不置接管态。
    fn guest_file_stop_client(&self, _owner: Option<&str>) -> usize {
        0
    }

    /// 预检一次宿主→来宾拖放上传：只校验普通文件并确认来宾公布了可写下载根。
    fn guest_drop_prepare(
        &self,
        _id: MachineId,
        _paths: Vec<String>,
    ) -> Result<GuestDropPreview, ServiceError> {
        Err(file_backend_unavailable())
    }

    /// 确认并开始已预检的拖放作业。
    fn guest_drop_confirm(
        &self,
        _id: MachineId,
        _job_id: &str,
    ) -> Result<GuestDropProgress, ServiceError> {
        Err(file_backend_unavailable())
    }

    /// 读取拖放进度或终态。
    fn guest_drop_progress(
        &self,
        _id: MachineId,
        _job_id: &str,
    ) -> Result<GuestDropProgress, ServiceError> {
        Err(file_backend_unavailable())
    }

    /// 取消拖放作业并清理未提交暂存。
    fn guest_drop_cancel(
        &self,
        _id: MachineId,
        _job_id: &str,
    ) -> Result<GuestDropProgress, ServiceError> {
        Err(file_backend_unavailable())
    }

    /// 关闭终态拖放进度面板。
    fn guest_drop_dismiss(&self, _id: MachineId, _job_id: &str) -> Result<(), ServiceError> {
        Err(file_backend_unavailable())
    }

    /// 独立的系统锁屏/解锁探测；返回状态是否变化，供界面刷新快照。
    fn guest_text_session_tick(&self) -> Result<bool, ServiceError> {
        Ok(false)
    }
}

/// 未接入管理能力的后端明确拒绝，不把“没有实现”伪装成成功。
fn management_not_supported() -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::CapabilityUnverified,
        "当前后端未接入虚拟机列表管理或永久删除",
    )
    .with_hint("使用 TaoVM 工作台；控制通道与 MCP 不提供永久删除")
}

/// The default `WorkbenchBackend` answer for app operations. Keeping one text
/// source avoids a CLI entry point inventing a different "unsupported" story.
fn apps_not_supported() -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::CapabilityUnverified,
        "当前后端未接入应用目录与独立窗口",
    )
    .with_hint("使用 TaoVM 工作台并接入 macOS 应用助手后再试")
}

/// 后端没有实现执行面时的统一拒绝。
fn exec_backend_unavailable() -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::GuestChannelUnavailable,
        "当前后端没有启用来宾命令执行面",
    )
    .with_hint("来宾命令需要 TaoVM Tools 已配对并建立已认证会话")
}

/// 后端没有实现文件面时的统一拒绝。
fn file_backend_unavailable() -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::GuestChannelUnavailable,
        "当前后端没有启用来宾文件接口（file_not_enabled）",
    )
    .with_hint("来宾文件只访问来宾显式授权的根，需要 TaoVM Tools 已配对并建立已认证会话")
}

/// 后端没有实现远程登录结构化接口时的统一拒绝。
fn remote_login_backend_unavailable() -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::GuestChannelUnavailable,
        "当前后端没有接入远程登录结构化操作",
    )
    .with_hint("远程登录查询/开启/关闭/验证需要已配对 Tools 和真实 macOS 管理器后端")
}
#[cfg(test)]
mod tests {
    use super::*;

    /// A damaged prefs file may contain an extreme width and duplicate ids.
    /// Normalization must always produce a usable sidebar and unique lists.
    #[test]
    fn preferences_normalize_invalid_width_and_duplicates() {
        let id = MachineId::new_v4();
        let mut preferences = WorkbenchPreferences {
            sidebar_width: f32::NAN,
            favorites: vec![id, id],
            manual_order: vec![id, id],
            ..WorkbenchPreferences::default()
        };
        preferences.normalize();
        assert_eq!(preferences.sidebar_width, DEFAULT_SIDEBAR_WIDTH);
        assert_eq!(preferences.favorites, vec![id]);
        assert_eq!(preferences.manual_order, vec![id]);

        preferences.sidebar_width = 9_000.;
        preferences.normalize();
        assert_eq!(preferences.sidebar_width, MAX_SIDEBAR_WIDTH);

        preferences.sidebar_width = -10.;
        preferences.normalize();
        assert_eq!(preferences.sidebar_width, MIN_SIDEBAR_WIDTH);
    }

    /// Window geometry below the native minimum or with non-finite coordinates
    /// falls back to the centered default instead of hiding the window.
    #[test]
    fn invalid_window_geometry_is_discarded() {
        let mut preferences = WorkbenchPreferences {
            window: Some(WindowGeometry {
                x: f32::NAN,
                y: 0.,
                width: 1280.,
                height: 800.,
            }),
            ..WorkbenchPreferences::default()
        };
        preferences.normalize();
        assert!(preferences.window.is_none());

        preferences.window = Some(WindowGeometry {
            x: 40.,
            y: 40.,
            width: 500.,
            height: 400.,
        });
        preferences.normalize();
        assert!(preferences.window.is_none());

        let valid = WindowGeometry {
            x: 40.,
            y: 40.,
            width: 1280.,
            height: 800.,
        };
        preferences.window = Some(valid);
        preferences.normalize();
        assert_eq!(preferences.window, Some(valid));
    }

    /// The same machine must stay in both groups; toggling favorites is a view
    /// operation and never removes it from manual ordering.
    #[test]
    fn favorite_is_a_view_not_a_move() {
        let id = MachineId::new_v4();
        let mut preferences = WorkbenchPreferences::default();
        assert!(preferences.toggle_favorite(id));
        assert!(preferences.is_favorite(id));
        assert!(!preferences.toggle_favorite(id));
        assert!(!preferences.is_favorite(id));
    }

    /// Keyboard reordering starts from the visible order, not only from a prior
    /// drag, so the first move command must materialize the id.
    #[test]
    fn manual_move_materializes_and_reorders() {
        let first = MachineId::new_v4();
        let second = MachineId::new_v4();
        let mut preferences = WorkbenchPreferences {
            manual_order: vec![first, second],
            ..WorkbenchPreferences::default()
        };
        preferences.move_manual(second, -1);
        assert_eq!(preferences.manual_order, vec![second, first]);
        preferences.move_manual(first, 1);
        assert_eq!(preferences.manual_order, vec![second, first]);
        let third = MachineId::new_v4();
        preferences.move_manual(third, 1);
        assert_eq!(preferences.manual_order.last(), Some(&third));

        // An unlisted id is materialized at the end and still moves one step;
        // returning after push would silently ignore the requested direction.
        let fourth = MachineId::new_v4();
        preferences.manual_order = vec![first, second];
        preferences.move_manual(fourth, -1);
        assert_eq!(preferences.manual_order, vec![first, fourth, second]);
    }

    /// The default must match the reviewed 236px sidebar and name order, and the
    /// host probe must not inspect any asset before the user names one.
    #[test]
    fn defaults_match_the_interaction_spec() {
        let preferences = WorkbenchPreferences::default();
        assert_eq!(preferences.sidebar_width, 236.);
        assert_eq!(preferences.sort, MachineSort::Name);
        assert_eq!(preferences.appearance, AppearanceMode::System);
        assert!(!preferences.sidebar_collapsed);
        assert!(!preferences.removed_collapsed);
        assert!(preferences.host_probe.inspects_no_asset());
        assert_eq!(
            preferences.metrics_expanded, None,
            "no explicit choice until the user toggles the card"
        );
        assert_eq!(
            preferences.new_machine_defaults,
            NewMachineDefaults::default()
        );
    }

    /// Old preferences files without the new field upgrade to built-in defaults;
    /// partial/out-of-range values are normalized instead of blocking the app.
    #[test]
    fn legacy_preferences_upgrade_and_normalize_new_machine_defaults() {
        let legacy: WorkbenchPreferences = serde_json::from_str(
            r#"{"appearance":"dark","new_machine_defaults":{"cpu_count":0,"memory_mib":512,"disk_gib":1,"network":{"mode":"bridged","interface":"old-nic"}}}"#,
        )
        .unwrap();
        let partial: WorkbenchPreferences =
            serde_json::from_str(r#"{"new_machine_defaults":{"cpu_count":6}}"#).unwrap();
        assert_eq!(partial.new_machine_defaults.cpu_count, 6);
        assert_eq!(partial.new_machine_defaults.memory_mib, 8 * 1024);
        assert_eq!(partial.new_machine_defaults.disk_gib, 64);
        assert_eq!(partial.new_machine_defaults.network, NetworkMode::Nat);
        let mut normalized = legacy;
        normalized.normalize();
        let defaults = &normalized.new_machine_defaults;
        assert_eq!(defaults.cpu_count, MachineSpec::MIN_CPU);
        assert_eq!(defaults.memory_mib, 1024);
        assert_eq!(defaults.disk_gib, MachineSpec::MIN_DISK_GIB);
        assert_eq!(
            defaults.network,
            NetworkMode::Bridged {
                interface: String::new()
            }
        );

        let old: WorkbenchPreferences = serde_json::from_str("{\"sidebar_width\": 280}").unwrap();
        assert_eq!(old.new_machine_defaults, NewMachineDefaults::default());
        assert_eq!(old.sidebar_width, 280.);
    }

    /// Resolved defaults respect system/host availability: Ubuntu gets its only
    /// supported network, macOS gets at least the domain memory floor, and a
    /// supported explicit choice is preserved.
    #[test]
    fn defaults_resolve_against_guest_availability() {
        let host = HostPlatform::WindowsX64;
        let linux = GuestProfile::new(
            taovm_domain::GuestFamily::Linux,
            taovm_domain::GuestArch::X86_64,
        );
        let macos = GuestProfile::new(
            taovm_domain::GuestFamily::Macos,
            taovm_domain::GuestArch::Aarch64,
        );
        let defaults = NewMachineDefaults::default();
        let resolved = defaults.resolved_for(host, linux, crate::NetworkScope::disconnected_only());
        assert_eq!(resolved.network, NetworkMode::Disconnected);
        assert_eq!(resolved.cpu_count, 4);

        let mac = defaults.resolved_for(host, macos, crate::NetworkScope::nat_only());
        assert_eq!(mac.memory_mib, 16 * 1024);
        assert_eq!(mac.disk_gib, 100);
        assert_eq!(mac.network, NetworkMode::Nat);

        let explicit = NewMachineDefaults {
            cpu_count: 6,
            memory_mib: 10 * 1024,
            disk_gib: 64,
            network: NetworkMode::HostOnly,
        };
        let mac = explicit.resolved_for(host, macos, crate::NetworkScope::nat_only());
        assert_eq!(mac.memory_mib, 12 * 1024);
        assert_eq!(mac.disk_gib, 64, "explicit disk default stays valid");
        assert_eq!(mac.network, NetworkMode::Nat, "unsupported mode falls back");
        let windows = explicit.resolved_for(
            host,
            GuestProfile::new(
                taovm_domain::GuestFamily::Windows,
                taovm_domain::GuestArch::X86_64,
            ),
            crate::NetworkScope::unrestricted(),
        );
        assert_eq!(windows.cpu_count, 6);
        assert_eq!(windows.network, NetworkMode::HostOnly);
        let legacy: WorkbenchPreferences = serde_json::from_str("{}").unwrap();
        assert!(!legacy.removed_collapsed);
    }

    /// 旧偏好文件没有 `metrics_expanded` 时必须读成 `None`（由布局自动决定首次
    /// 展开/折叠），而不是把窄窗用户上次的显式选择误当成默认值再被布局覆盖。
    #[test]
    fn metrics_expansion_preference_distinguishes_unset_from_explicit() {
        let legacy: WorkbenchPreferences = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.metrics_expanded, None);

        let mut expanded: WorkbenchPreferences =
            serde_json::from_str(r#"{"metrics_expanded": true}"#).unwrap();
        let mut collapsed: WorkbenchPreferences =
            serde_json::from_str(r#"{"metrics_expanded": false}"#).unwrap();
        // normalize 不触碰用户的显式选择。
        expanded.normalize();
        collapsed.normalize();
        assert_eq!(expanded.metrics_expanded, Some(true));
        assert_eq!(collapsed.metrics_expanded, Some(false));

        let explicit_none: WorkbenchPreferences =
            serde_json::from_str(r#"{"metrics_expanded": null}"#).unwrap();
        assert_eq!(explicit_none.metrics_expanded, None);
    }

    /// A hand-edited preferences file must not leave blank or duplicate probe
    /// paths that would be hashed again on every refresh.
    #[test]
    fn normalize_repairs_explicit_probe_assets() {
        let mut preferences = WorkbenchPreferences {
            host_probe: HostProbeRequest {
                runtime_dir: Some("  ".to_owned()),
                firmware_paths: vec![
                    " ".to_owned(),
                    "D:\\a.efi".to_owned(),
                    "D:\\a.efi".to_owned(),
                ],
            },
            ..WorkbenchPreferences::default()
        };
        preferences.normalize();
        assert!(preferences.host_probe.runtime_dir.is_none());
        assert_eq!(preferences.host_probe.firmware_paths, vec!["D:\\a.efi"]);
    }

    /// Paused downloads survive a restart without their URL. Normalization drops
    /// relative or malformed entries, keeps the newest copy of a target and never
    /// turns off auto-import while keeping a managed copy.
    #[test]
    fn normalize_paused_downloads_drops_unsafe_and_duplicate_entries() {
        let mut preferences = WorkbenchPreferences {
            paused_downloads: vec![
                PausedDownload {
                    directory: "relative".to_owned(),
                    file_name: "a.ipsw".to_owned(),
                    partial_bytes: 1,
                    updated_at: 1,
                    import_after_download: true,
                    managed_copy: false,
                    expected_sha256: None,
                },
                PausedDownload {
                    directory: "D:\\downloads".to_owned(),
                    file_name: "a.ipsw".to_owned(),
                    partial_bytes: 1,
                    updated_at: 1,
                    import_after_download: false,
                    managed_copy: true,
                    expected_sha256: None,
                },
                PausedDownload {
                    directory: "D:\\downloads".to_owned(),
                    file_name: "a.ipsw".to_owned(),
                    partial_bytes: 2,
                    updated_at: 2,
                    import_after_download: false,
                    managed_copy: true,
                    expected_sha256: Some("A".repeat(64)),
                },
                PausedDownload {
                    directory: "D:\\downloads".to_owned(),
                    file_name: "a/b.ipsw".to_owned(),
                    partial_bytes: 3,
                    updated_at: 3,
                    import_after_download: true,
                    managed_copy: false,
                    expected_sha256: None,
                },
            ],
            ..WorkbenchPreferences::default()
        };
        preferences.normalize();
        assert_eq!(preferences.paused_downloads.len(), 1);
        let entry = &preferences.paused_downloads[0];
        assert_eq!(entry.partial_bytes, 2);
        assert!(!entry.import_after_download);
        assert!(!entry.managed_copy, "no managed copy without import");
        assert_eq!(entry.expected_sha256, Some("a".repeat(64)));
    }
}
