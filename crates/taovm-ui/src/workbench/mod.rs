// @author kongweiguang

//! Native workbench: clean title bar, sidebar, real machine list and detail pages.
//! Floating dialogs and toasts own transient status instead of a permanent bar.
//!
//! The view is deliberately assembled from small modules. It holds no storage
//! handle: `Arc<dyn WorkbenchBackend>` is the only way to read or mutate state,
//! and every blocking call is moved to GPUI's background executor. Responses are
//! tagged with a generation so a slow list request cannot overwrite a newer one,
//! and every callback updates through a weak entity so closing the window never
//! delivers a result into a dead view.

mod activity;
mod apps;
mod config;
mod connection;
mod dialogs;
pub(crate) mod drop;
pub mod handoff;
pub(crate) mod images;
mod installation;
mod interop;
mod manage;
// P20c：Ubuntu 安装/试用面板（状态 + 动作 + 卡片渲染）。
mod overview;
mod shares;
mod shell;
mod sidebar;
/// P21b 快照页：只读一致性事实、创建/重试/校验与取消。
mod snapshots;
mod ubuntu;
// P20win：Windows 11 x64 只读预检与授权门禁卡片。
mod windows;

use crate::{
    actions::{
        CloseOverlay, CycleAppearance, FocusSearch, NewMachine, RenameSelected, ShowAbout,
        ToggleSidebar,
    },
    appearance::{self, AppearancePreference},
    error::UiError,
    model::{BackgroundWork, restored_selection},
    settings::{
        HostProbeInputs,
        defaults::{
            DefaultsPersistence, DefaultsSaveFeedback, DefaultsSaveRequest, DefaultsSaveState,
        },
    },
    shortcuts,
};
use ::gpui::{
    AnyWindowHandle, App, Context, Entity, FocusHandle, Focusable, IntoElement, ListAlignment,
    ListState, ParentElement as _, Pixels, Render, SharedString, Styled as _, Subscription, Window,
    div, px,
};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    dialog::{Dialog, DialogEntrance},
    h_flex,
    input::{InputEvent, InputState},
    menu::PopupMenuItem,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use taovm_application::{
    CancelToken, ControlChannelState, ControlHostSnapshot, HostShortcut, LoadIssue,
    LocalControlHost, MachineList, RestoreInstallStatus, ServiceError, ServiceErrorCode,
    StartResult, WindowGeometry, WorkbenchBackend, WorkbenchPreferences, suggested_file_name,
};
use taovm_domain::{GuestFamily, HostPlatform, LifecycleState, Machine, MachineId};

use config::ConfigEditor;
use images::{ImageLibraryState, image_task_running};

/// 工作台识别列表变化所需的最小机器事实。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct MachineFingerprint {
    id: MachineId,
    state: LifecycleState,
    revision: u64,
    generation: u64,
}

impl From<&Machine> for MachineFingerprint {
    /// 使用聚合的启动代次，已结束会话仍可与上一轮区分。
    fn from(machine: &Machine) -> Self {
        Self {
            id: machine.id(),
            state: machine.state(),
            revision: machine.revision(),
            generation: machine.generation(),
        }
    }
}

/// Resolve a machine-targeted command from the id captured by its entry point.
/// `selected` is intentionally not consulted: it is present in the signature to
/// make the wrong-target regression explicit and to keep this rule testable
/// without a window or a backend.
fn resolve_command_machine(
    machines: &[Machine],
    _selected: Option<MachineId>,
    requested: MachineId,
) -> Option<Machine> {
    machines
        .iter()
        .find(|machine| machine.id() == requested)
        .cloned()
}

/// The exact target captured by a lifecycle command before any backend call.
/// Dirty state is deliberately accepted as context but never used as a reason
/// to substitute the selected machine for the requested one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LifecycleTarget {
    machine_id: MachineId,
    generation: Option<u64>,
}

/// Resolve the id and session generation used by `run_lifecycle_for` before it
/// spawns backend work. Keeping this pure makes the dirty-selection regression
/// executable without a native window while the production command uses the same path.
fn resolve_lifecycle_target(
    machines: &[Machine],
    selected: Option<MachineId>,
    requested: MachineId,
    _draft_dirty: bool,
) -> Option<LifecycleTarget> {
    resolve_command_machine(machines, selected, requested).map(|machine| LifecycleTarget {
        machine_id: machine.id(),
        generation: machine.session_generation(),
    })
}

/// 按唯一机器 ID 对比事实。列表顺序由侧栏处理，单纯重排无需发布。
fn machine_list_changed(
    current: impl ExactSizeIterator<Item = MachineFingerprint>,
    mut latest: impl ExactSizeIterator<Item = MachineFingerprint>,
) -> bool {
    if current.len() != latest.len() {
        return true;
    }
    let current: HashSet<_> = current.collect();
    latest.any(|machine| !current.contains(&machine))
}

/// 页头和菜单共用只导航的入口。忽略未知状态，并根据原盘证据区分安装、恢复和设置。
fn install_navigation_label(
    status: Option<&RestoreInstallStatus>,
    running: bool,
) -> Option<&'static str> {
    use taovm_application::RestoreInstallPhase;
    let status = status?;
    if running {
        return Some(if status.post_install_phase.is_some() {
            "查看启动进度"
        } else {
            "查看安装进度"
        });
    }
    if status.stage.as_deref() == Some("ready") {
        return None;
    }
    if !status.recovery_exists {
        return Some("去安装");
    }
    if let Some(phase) = status.post_install_phase {
        return Some(
            match (phase, status.start_allowed() || status.retry_allowed()) {
                (RestoreInstallPhase::FirstBoot, true) => "继续首次启动",
                (RestoreInstallPhase::SetupAssistant, true) => "继续设置",
                _ => "查看启动状态",
            },
        );
    }
    Some(if status.retry_allowed() {
        "继续恢复"
    } else {
        "查看安装与恢复"
    })
}

/// 当前产品只接入 macOS ARM64 的安装/恢复链（IPSW + Stambha/P09）。
///
/// Linux/Windows 支持镜像识别、校验与建机绑定，但安装执行尚未接入。所有
/// 安装状态、运行环境绑定、Apple 授权和恢复按钮必须按此函数分派，避免把
/// P09 的错误或 Stambha 提示显示到其他系统家族上。
pub(super) const fn macos_installation_only(family: GuestFamily) -> bool {
    matches!(family, GuestFamily::Macos)
}

/// 安装执行按系统家族分派：macOS 走 IPSW/恢复链，Linux x86_64 走 Ubuntu 安装链。
///
/// 两者共享界面入口位置，但证据、文案与后端完全不同；这个函数只回答“该家族
/// 是否有已接入的安装漏斗”，不判断具体机器能否开始。
pub(super) const fn installation_chain_for(family: GuestFamily) -> Option<InstallChain> {
    match family {
        GuestFamily::Macos => Some(InstallChain::Macos),
        GuestFamily::Linux => Some(InstallChain::Ubuntu),
        GuestFamily::Windows => None,
    }
}

/// 已接入的安装执行链。新增系统时只能通过这里扩展，避免界面自己分支。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InstallChain {
    /// IPSW + Stambha 恢复（P09）。
    Macos,
    /// Ubuntu ISO + 受信 QEMU/EDK2（P20c）。
    Ubuntu,
}

/// 界面用的 Ubuntu 会话指示：只用于把“运行中”显示出来，不写领域状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UbuntuSessionIndicator {
    pub running: bool,
    pub paused: bool,
}

/// 运行期控制动作。每个动作对应一个真实应用用例，不在界面里直接改状态。
/// 单 worker 的下一步：目标与已应用状态一致时收敛，否则把最新目标交给 worker。
///
/// 该函数只表达顺序语义，不执行系统调用；真正的后台调用由 `Workbench` 的单一
/// worker 串行完成，避免多个焦点任务交错后留下 focused=true。
fn next_focus_step(
    desired: Option<MachineId>,
    sent: Option<MachineId>,
) -> Option<(Option<MachineId>, Option<MachineId>)> {
    (desired != sent).then_some((desired, sent))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LifecycleAction {
    Pause,
    Resume,
    Restart,
    Stop,
}

impl LifecycleAction {
    /// 成功提示文案；只描述已确认的事实。
    pub(super) const fn success_text(self) -> &'static str {
        match self {
            Self::Pause => "已暂停",
            Self::Resume => "已继续",
            Self::Restart => "已发送重启；等待来宾重新运行",
            Self::Stop => "已关机",
        }
    }
}

/// Main workspace pages. Settings is a separate native window, not a page, so it
/// is intentionally absent from this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WorkspacePage {
    Machines,
    Images,
}

impl WorkspacePage {
    /// 选机后进入机器页，分别返回是否重复选中及页面是否变化，供焦点与重绘处理。
    fn enter_machine_page(&mut self, selected: Option<MachineId>, id: MachineId) -> (bool, bool) {
        let page_changed = *self != Self::Machines;
        *self = Self::Machines;
        (selected == Some(id), page_changed)
    }
}

/// Detail tabs for one selected machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DetailTab {
    Overview,
    Config,
    Interop,
    Snapshots,
}

impl DetailTab {
    /// Wave 1B freezes four tabs; activity is an on-demand dialog and the three
    /// host-interop surfaces share one tab so feature workers do not renegotiate IA.
    const ALL: [Self; 4] = [Self::Overview, Self::Config, Self::Interop, Self::Snapshots];

    /// 稳定的界面展示文本，不用于持久化或分支判断。
    fn label(self) -> &'static str {
        match self {
            Self::Overview => "概览",
            Self::Config => "配置",
            Self::Interop => "互通",
            Self::Snapshots => "快照",
        }
    }
}

/// A navigation request held while the dirty-config confirmation is open.
/// Keeping the target explicit prevents a dialog callback from acting on whatever
/// happens to be selected when the asynchronous save finishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingNavigation {
    Tab(DetailTab),
    Page(WorkspacePage),
    Machine {
        id: MachineId,
        destination: Option<(WorkspacePage, DetailTab)>,
    },
}

/// Pure guard decision shared by tab and page navigation. Only a visible Config
/// page with a dirty draft blocks; clean Config and all other tabs navigate freely.
fn config_navigation_blocked(page: WorkspacePage, tab: DetailTab, draft_dirty: bool) -> bool {
    page == WorkspacePage::Machines && tab == DetailTab::Config && draft_dirty
}

/// Capture a machine switch only when the shared no-loss selection rule blocks
/// it. The optional destination belongs to the originating menu action, not to
/// whatever selection is current when the asynchronous confirmation finishes.
fn machine_navigation_guard(
    current: Option<MachineId>,
    target: MachineId,
    draft_dirty: bool,
    destination: Option<(WorkspacePage, DetailTab)>,
) -> Option<PendingNavigation> {
    (!crate::model::selection_change_allowed(current, target, draft_dirty)).then_some(
        PendingNavigation::Machine {
            id: target,
            destination,
        },
    )
}

/// Pure control-label mapping so the titlebar and its wording regression test
/// cannot drift back to the old "AI takeover" interpretation.
fn control_status_label_for(snapshot: &ControlHostSnapshot) -> &'static str {
    match snapshot.channel {
        ControlChannelState::Unavailable { .. } => "MCP 控制通道未启动",
        ControlChannelState::Running => {
            if snapshot.paused {
                "用户已接管（AI 写入已暂停）"
            } else if snapshot.enabled {
                "MCP 已启用"
            } else {
                "MCP 未启用"
            }
        }
    }
}

/// A mutation is allowed one at a time. This is what prevents a double-clicked
/// save from issuing two writes with the same expected revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BusyKind {
    Mutation,
    Diagnostics,
}

/// Inline rename input plus its event subscription. Dropping the value cancels
/// the input and unregisters the callback.
///
/// The group is stored because a favorite appears in both sidebar groups: without
/// it both copies of the row would render the same `Input` entity (one machine,
/// two editors, duplicate element ids).
struct RenameState {
    machine_id: MachineId,
    group: crate::model::SidebarGroup,
    input: Entity<InputState>,
    _subscription: Subscription,
}

/// 一次正在进行的“重启并应用”后台任务。
///
/// 取消令牌只在关机确认后、下一次启动前被应用层检查；`busy` 仍占用全局单写者
/// 槽位，防止同一时间再发起保存/关机/第二次重启。字段只留内存，不持久化。
struct PendingApplyState {
    machine_id: MachineId,
    cancel: CancelToken,
}

/// Non-blocking success/info toast. Errors stay in the page where the action
/// failed; they are not auto-dismissed.
struct Toast {
    kind: ToastKind,
    message: SharedString,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToastKind {
    Success,
    Info,
}

/// Retry is attached to an error only when it is safe to repeat. A stale
/// revision prefers a reload; a failed save can be retried from the same draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RetryAction {
    ReloadMachines,
    SaveConfig,
}

/// An error plus its safe recovery action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ShownError {
    pub error: UiError,
    pub retry: Option<RetryAction>,
}

impl ShownError {
    /// Attach a retry only when the caller knows the action is idempotent.
    fn with_retry(error: UiError, retry: RetryAction) -> Self {
        Self {
            error,
            retry: Some(retry),
        }
    }
}

/// Sidebar drag origin. GPUI's drag event does not carry the press position, so
/// the press is recorded here and the move computes a delta from it.
struct SidebarDragStart {
    start_x: f32,
    start_width: f32,
}

/// Latest preferences snapshot for the desktop entry's synchronous close flush.
/// GPUI global reads are cheap and avoid reaching into the view from a close
/// callback, which may run while the entity is no longer updatable.
#[derive(Clone)]
pub struct PreferencesSnapshot(pub WorkbenchPreferences);
impl Global for PreferencesSnapshot {}

/// The only main-window view.
pub struct Workbench {
    backend: Arc<dyn WorkbenchBackend>,
    /// User channel of the local AI control host. The view only reads snapshots and
    /// calls the user actions; the pipe and secrets stay in the desktop entry.
    control: Arc<dyn LocalControlHost>,
    /// Last control snapshot, refreshed by a slow poll so the conditional
    /// titlebar pill cannot show "未启用" after the user enabled it in Settings.
    control_snapshot: ControlHostSnapshot,
    host: HostPlatform,
    startup_notices: Vec<String>,
    focus_handle: FocusHandle,
    list_focus: FocusHandle,
    /// 侧栏开关自己的焦点句柄：抽屉/侧栏收起后焦点要回到开关（设计稿 6.3），
    /// 不能只是把焦点丢回根元素。
    sidebar_toggle_focus: FocusHandle,
    /// 收起侧栏前列表是否有焦点。重新展开时恢复它，而不是每次都跳到搜索框。
    sidebar_restore_list_focus: bool,
    search: Entity<InputState>,
    /// 显式发送文本的输入框；内容只在内存，成功发送后清空。
    text_input: Entity<InputState>,
    /// 主窗口当前是否在前台；锁屏也会让窗口失活，因此同时用于停止文本同步。
    window_active: bool,
    /// 当前目标焦点（希望后端处于的机器）；由单一 worker 串行投递。
    text_focus_machine: Option<MachineId>,
    /// 当前已通知后端的文本焦点机器；由单一 worker 串行投递。
    text_focus_sent: Option<MachineId>,
    /// 焦点 worker 是否仍在运行；避免每次事件各自 spawn 导致乱序。
    text_focus_worker: bool,
    /// Image library toolbar inputs. They live with the view so switching pages or
    /// opening the wizard never loses a path the user was about to import.
    image_search: Entity<InputState>,
    image_path: Entity<InputState>,
    image_expected: Entity<InputState>,
    /// Download panel inputs. The URL stays in memory only; the directory and file
    /// name are the same values the worker validates and writes to.
    download_url: Entity<InputState>,
    download_dir: Entity<InputState>,
    download_name: Entity<InputState>,
    download_expected: Entity<InputState>,
    /// P17b add-app picker query. It lives with the view so switching tabs or
    /// refreshing the catalog never loses what the user was searching for.
    apps_query: Entity<InputState>,
    apps: apps::AppsPanel,
    /// Platform port for Windows `.lnk` creation. The desktop entry owns the
    /// Shell Link API; the view only calls it after an explicit export click.
    shortcut_links: Arc<dyn taovm_application::HostShortcutLinkExporter>,
    /// Platform port for handing one validated Kerminal public link to the OS
    /// default handler. Only the explicit connection-page click reaches it; the
    /// view never passes an arbitrary URL or shell command here.
    kerminal_links: Arc<dyn taovm_application::KerminalLinkOpener>,
    /// A host shortcut (cold start or a second launch handed over by the local
    /// control channel) waits here until the user confirms it. Keeping the request
    /// out of the app service is what prevents an automatic launch.
    pending_shortcut: Option<apps::PendingHostShortcut>,
    /// Wake-up for a request queued by a second launch while this window is open.
    /// The manager signals once per newly queued request; the view parks one future
    /// on it, so an idle workbench costs no timer and schedules no frame.
    handoff_events: handoff::HandoffEvents,
    /// Whether the waiting task is running; one per window.
    handoff_wait_active: bool,
    /// A pull is in flight; a second wake must not take a second request and show
    /// the first one twice.
    handoff_pull_in_flight: bool,
    images: ImageLibraryState,
    /// Inline "change install image" panel on the overview. It is per selected
    /// machine and closes on selection changes.
    image_rebind_open: bool,
    machines: Vec<Machine>,
    /// 已从列表移除、配置与文件仍保留的机器；只用于侧栏“已移除”分组、
    /// 恢复与永久删除入口，不参与主列表选择、搜索或排序偏好。
    removed_machines: Vec<Machine>,
    load_issues: Vec<LoadIssue>,
    selected: Option<MachineId>,
    page: WorkspacePage,
    tab: DetailTab,
    /// Narrow only: an ephemeral occluding drawer, never a persisted preference.
    narrow_drawer_open: bool,
    /// Pending tab/page/machine switch waiting for save or discard confirmation.
    pending_navigation: Option<PendingNavigation>,
    /// Error shown inside the navigation confirmation while a save is retried.
    config_navigation_error: Option<UiError>,
    preferences: WorkbenchPreferences,
    loading: bool,
    error: Option<ShownError>,
    /// An operation error that must survive the follow-up list reload. A start
    /// attempt may have rolled back an intent, so the list is re-read; the user
    /// still needs to see why the action failed.
    pending_error_after_reload: Option<ShownError>,
    /// 显式重读在途时记录原有错误，供结果复核并为后台同步让路。
    reload_error_before: Option<Option<ShownError>>,
    /// 互通页请求在下一次控制轮询时同步列表，可合并多份快照的请求。
    machine_sync_requested: bool,
    /// 被动列表查询单飞，控制通道状态按自己的节奏更新。
    machine_sync_in_flight: bool,
    busy: Option<BusyKind>,
    started: bool,
    initial_focus_applied: bool,
    focus_list_pending: bool,
    request_generation: u64,
    rename: Option<RenameState>,
    rename_error: Option<UiError>,
    config: Option<ConfigEditor>,
    /// 配置页“热更新限制”详情是否展开。只影响首屏高度，不持久化。
    config_limits_open: bool,
    /// 保存或放弃待应用更改后，下一帧把焦点放回配置搜索框。
    ///
    /// 被点击的按钮会因结果变化而被移除或变灰，焦点留在已卸载的控件上会让
    /// 下一次 Tab 从窗口根重新开始，失去“保存后接着改”的键盘路径。
    config_focus_pending: bool,
    /// 正在执行的重启并应用任务及其取消令牌。
    pending_apply: Option<PendingApplyState>,
    installation: installation::InstallationPanel,
    /// Ubuntu 安装/试用面板；事实都来自应用层状态，界面不自行推断。
    ubuntu: ubuntu::UbuntuPanel,
    /// Windows 11 x64 只读预检面板；不把仅保存配置显示成可安装。
    windows: windows::WindowsPanel,
    /// 互通页取景器：只在用户打开互通页或执行互通动作时使用。
    interop: interop::InteropPanel,
    /// 连接页取景器：只在用户打开连接页或点击按钮时读取与检测。
    connection: connection::ConnectionPanel,
    /// 共享目录取景器：只在打开共享页或点击按钮时读取/确认/撤销。
    shares: shares::SharesPanel,
    /// 快照页取景器：只在打开快照标签时读取，创建/校验在后台执行。
    snapshots: snapshots::SnapshotsPanel,
    /// 活动页取景器：按机器读取 SQLite 中的真实活动时间线。
    activity: activity::ActivityPanel,
    /// P11 资源监控：关闭闸门与当前选中机器的最近一次真实采样（后端缓存）。
    /// 没有有效会话时样本保持 `None`，卡片显示原因而不是 0；关窗后晚到的
    /// 在途采样结果会被拒绝回写。
    metrics: crate::model::MetricsPanelState,
    /// 资源卡是否展开。初始按窗口尺寸降级，用户切换后写入偏好。
    metrics_expanded: bool,
    toast: Option<Toast>,
    toast_generation: u64,
    pref_save_in_flight: bool,
    pref_dirty: bool,
    pref_error: Option<UiError>,
    /// Last defaults-save request id handled from the settings window. The id
    /// comes from a process-wide counter so reopened settings windows cannot
    /// collide with an older handled request.
    last_defaults_request_id: u64,
    /// Durable vs pending defaults state. Pending values are overlaid only on
    /// the write snapshot, never in `preferences`/`PreferencesSnapshot`; a
    /// successful containing write promotes them immediately so later coalesced
    /// failures cannot roll back an already durable value.
    defaults_persistence: DefaultsPersistence,
    search_focus_pending: bool,
    wizard_window: Option<AnyWindowHandle>,
    settings_window: Option<AnyWindowHandle>,
    settings_entity: Option<Entity<crate::settings::SettingsView>>,
    /// P10 每台机器最多一个桌面观察窗口；关闭窗口不停止虚拟机。
    desktop_windows: HashMap<MachineId, AnyWindowHandle>,
    /// 用户拖放上传到已认证来宾的面板状态；不持久化路径或授权。
    guest_drop: drop::GuestDropUi,
    sidebar_drag: Option<SidebarDragStart>,
    /// 行拖拽的当前可视落点；为空表示没有正在预览的落点。
    sidebar_drop: Option<sidebar::SidebarDropTarget>,
    /// 右键菜单（侧栏行与页头共用）的浮层登记与关闭入口。
    ///
    /// gpui-kit 的 `ContextMenu` 用 raw deferred 层渲染，不会登记到库的“打开的
    /// 浮层”表；菜单期间根级动作可能落到上次持焦的列表上。这里补一份同表登记，
    /// 同时留下菜单实体，让 Esc 在菜单没拿到键盘焦点时也能关掉它。
    context_menu: sidebar::ContextMenuSlot,

    /// 侧栏完整列表的 GPUI 虚拟列表状态：只测量/渲染可见行，选中变化不重建。
    sidebar_list: ListState,
    /// 与上方虚拟列表同步的扁平行模型；仅用于索引可见行与恢复滚动锚点。
    sidebar_rows: Vec<sidebar::SidebarRow>,
    /// 完整侧栏的一次性滚入队列；抽屉关闭时请求保留，重新展开后仍可定位。
    sidebar_reveal: sidebar::SidebarRevealQueue,
    /// 完整侧栏自上次渲染后是否被折叠态/抽屉关闭隐藏；重新出现首帧不能
    /// 信任旧视口缓存判断“已可见”，必须用目标行锚点强制滚入。
    sidebar_full_hidden: bool,
    /// 上次完整侧栏宽度；宽度变化会令 GPUI 清空未测量行高度提示，
    /// 这之后的首次远端定位同样绕过旧 bounds 判断。
    sidebar_full_width: Option<f32>,
    /// 边缘自动滚动的代次。启动、停止与换方向都会递增，旧任务看到代差即退出。
    edge_scroll_generation: u64,
    /// 当前自动滚动方向：-1 向上、1 向下；`None` 表示没在滚。
    edge_scroll_direction: Option<i32>,
    _subscriptions: Vec<Subscription>,
    _appearance_subscription: Subscription,
}

/// Startup values assembled by the desktop entry. Grouping them keeps the view
/// constructor readable and gives the platform link exporter one explicit seam.
pub struct WorkbenchStartup {
    pub preferences: WorkbenchPreferences,
    pub notices: Vec<String>,
    /// A shortcut parsed by the desktop entry for *this* launch. It is only ever
    /// queued here: the workbench is the sole place that may confirm it.
    pub pending_shortcut: Option<HostShortcut>,
    pub shortcut_links: Arc<dyn taovm_application::HostShortcutLinkExporter>,
    /// Platform port for the connection page's explicit "使用 Kerminal 打开" action.
    pub kerminal_links: Arc<dyn taovm_application::KerminalLinkOpener>,
    /// Wake-up for a request queued later by a second launch of the same data root.
    /// The desktop entry owns the sending half and installs it in the manager.
    pub handoff_events: handoff::HandoffEvents,
}

impl Workbench {
    /// Build the view from already-loaded preferences. Reading the preferences
    /// file is the desktop entry's job: the UI never opens files itself, and the
    /// window can open with the correct theme on the first frame.
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        backend: Arc<dyn WorkbenchBackend>,
        control: Arc<dyn LocalControlHost>,
        host: HostPlatform,
        startup: WorkbenchStartup,
    ) -> Self {
        let WorkbenchStartup {
            mut preferences,
            notices: startup_notices,
            pending_shortcut,
            shortcut_links,
            kerminal_links,
            handoff_events,
        } = startup;
        preferences.normalize();
        appearance::sync_system_appearance(window.appearance(), cx);
        let control_snapshot = control.snapshot();

        let focus_handle = cx.focus_handle();
        let list_focus = cx.focus_handle();
        let sidebar_toggle_focus = cx.focus_handle();
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("搜索虚拟机"));
        let text_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("要发送到虚拟机的文本（不会自动回车）")
        });
        let image_search = cx.new(|cx| InputState::new(window, cx).placeholder("搜索镜像"));
        let image_path = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("镜像文件或文件夹的绝对路径，也可选择 / 拖入文件")
        });
        let image_expected = cx.new(|cx| {
            InputState::new(window, cx).placeholder("64 位十六进制；留空表示只计算本地摘要")
        });
        let download_url = cx.new(|cx| {
            InputState::new(window, cx).placeholder("粘贴 HTTPS 镜像直链；地址不会保存或上传")
        });
        let download_dir = cx.new(|cx| {
            InputState::new(window, cx).placeholder("保存文件夹绝对路径，或点“选择文件夹…”")
        });
        let download_name = cx.new(|cx| {
            InputState::new(window, cx).placeholder("文件名，例如 UniversalMac_Restore.ipsw")
        });
        let download_expected = cx
            .new(|cx| InputState::new(window, cx).placeholder("可选：官方校验页的 64 位 SHA-256"));
        let apps_query =
            cx.new(|cx| InputState::new(window, cx).placeholder("搜索应用名称或 bundle 标识"));

        let mut subscriptions = vec![cx.subscribe_in(
            &search,
            window,
            |_this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            },
        )];
        // The image table filters from this input on every render; without a
        // subscription, typing would update the field but not the rows.
        subscriptions.push(cx.subscribe_in(
            &image_search,
            window,
            |_this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            },
        ));
        // A pasted URL fills the file name only while the user has not typed one.
        // The name is a convenience: the downloader validates it again and the
        // final file is identified by content, never by this suggestion.
        subscriptions.push(cx.subscribe_in(
            &download_url,
            window,
            |this, _input, event: &InputEvent, window, cx| {
                if !matches!(event, InputEvent::Change) {
                    return;
                }
                let url = this.download_url.read(cx).value().trim().to_owned();
                if this.download_name.read(cx).value().trim().is_empty()
                    && let Some(name) = suggested_file_name(&url)
                {
                    this.download_name
                        .update(cx, |state, cx| state.set_value(name, window, cx));
                }
                cx.notify();
            },
        ));

        // The app picker filters on every keystroke; without this the field would
        // update its text but the row list would stay stale.
        subscriptions.push(cx.subscribe_in(
            &apps_query,
            window,
            |_this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            },
        ));

        // A wake can be lost while the process sleeps, the window is hidden or the
        // desktop swallows a repaint. Activation is a real user event, so it is the
        // cheapest honest catch-up: pull once, without stealing focus and without a
        // timer. An idle, unfocused window stays completely quiet.
        subscriptions.push(cx.observe_window_activation(window, |this, window, cx| {
            if window.is_window_active() {
                this.pull_pending_handoff(cx);
                this.pull_host_window_requests(cx);
            }
        }));

        let bounds_subscription = cx.observe_window_bounds(window, |this, window, _cx| {
            let bounds = window.bounds();
            this.preferences.window = Some(WindowGeometry {
                x: bounds.origin.x.as_f32(),
                y: bounds.origin.y.as_f32(),
                width: bounds.size.width.as_f32(),
                height: bounds.size.height.as_f32(),
            });
            this.persist_preferences(_cx);
        });
        subscriptions.push(bounds_subscription);

        // Persist the appearance choice from the same global source the menu and
        // shortcut mutate. This also runs when the settings window changes it.
        let appearance_subscription = cx.observe_global::<AppearancePreference>(|this, cx| {
            let preference = appearance::current(cx);
            if this.preferences.appearance != preference.stored() {
                this.preferences.appearance = preference.stored();
                this.persist_preferences(cx);
            }
            cx.notify();
        });

        // A system appearance change should update the theme when following the
        // system; explicit choices must stay untouched.
        let weak = cx.entity().downgrade();
        let system_subscription = window.observe_window_appearance(move |window, cx| {
            if let Some(workbench) = weak.upgrade() {
                workbench.update(cx, |_this, cx| {
                    appearance::sync_system_appearance(window.appearance(), cx);
                });
            }
        });

        subscriptions.push(system_subscription);

        // The settings window publishes the explicit probe paths as a global
        // before each run. Persisting here keeps the view out of the filesystem
        // while still restoring the user's paths after a restart.
        let host_probe_subscription = cx.observe_global::<HostProbeInputs>(|this, cx| {
            let request = cx.global::<HostProbeInputs>().0.clone();
            if this.preferences.host_probe != request {
                this.preferences.host_probe = request;
                this.persist_preferences(cx);
            }
        });
        subscriptions.push(host_probe_subscription);

        // The settings window cannot write the preferences file directly without
        // risking stale full-snapshot writes. It publishes an explicit save
        // request with a monotonic id; the workbench remains the single writer
        // and reports the durable outcome back through DefaultsSaveFeedback.
        cx.set_global(DefaultsSaveRequest::default());
        cx.set_global(DefaultsSaveFeedback::default());
        let defaults_save_subscription = cx.observe_global::<DefaultsSaveRequest>(|this, cx| {
            let request = cx.global::<DefaultsSaveRequest>().clone();
            if request.request_id == 0 || request.request_id == this.last_defaults_request_id {
                return;
            }
            this.last_defaults_request_id = request.request_id;
            if !this
                .defaults_persistence
                .accept(request.request_id, request.defaults)
            {
                let state = DefaultsSaveState::Failed(
                    UiError::new(
                        "TAOVM_DEFAULTS_BUSY",
                        "上一份默认配置仍在保存",
                        Some("等待保存完成后再试"),
                    )
                    .retryable(),
                );
                cx.set_global(DefaultsSaveFeedback {
                    request_id: request.request_id,
                    state,
                });
                return;
            }
            // Always schedule a write on an explicit save, even when the value
            // equals committed defaults: after a previous failure the disk may
            // still hold the old value, so Retry must hit the preferences file.
            this.persist_preferences(cx);
            cx.notify();
        });
        subscriptions.push(defaults_save_subscription);

        // Main-window close is guarded here: a dirty config draft, an open
        // wizard, or an in-flight mutation must not be discarded by the OS close
        // button. The desktop entry only handles the already-approved quit.
        let weak = cx.entity().downgrade();
        window.on_window_should_close(cx, move |window, cx| {
            weak.update(cx, |this, cx| this.should_close_main(window, cx))
                .unwrap_or(true)
        });

        cx.set_global(PreferencesSnapshot(preferences.clone()));
        cx.set_global(HostProbeInputs(preferences.host_probe.clone()));

        let initial_focus = focus_handle.clone();
        window.defer(cx, move |window, cx| {
            window.focus(&initial_focus, cx);
        });

        let window_active = window.is_window_active();
        let mut subscriptions = subscriptions;
        subscriptions.push(cx.observe_window_activation(window, |this, window, cx| {
            let active = window.is_window_active();
            if this.window_active != active {
                this.window_active = active;
                this.sync_text_focus(cx);
                if active {
                    // 失活期间按后台频率采样；重新聚焦时补一次，避免要等满
                    // 一个后台间隔才看到接近当前的值。
                    this.request_metrics_refresh(cx);
                }
            }
        }));

        let initial_metrics = crate::model::LayoutMetrics::for_size(window.bounds().size);
        // 只有用户从未选择过时才按窗口尺寸自动折叠（含 150% DPI 下逻辑高度
        // 低于 780 的情况）；显式选择永远优先，不能被布局重算覆盖。
        let metrics_expanded = crate::model::metrics_expanded_on_open(
            preferences.metrics_expanded,
            initial_metrics.tight || initial_metrics.compact_height,
        );
        let defaults_persistence =
            DefaultsPersistence::new(preferences.new_machine_defaults.clone());
        let workbench = Self {
            backend,
            control,
            control_snapshot,
            host,
            startup_notices,
            focus_handle,
            list_focus,
            sidebar_toggle_focus,
            sidebar_restore_list_focus: false,
            search,
            text_input,
            window_active,
            text_focus_machine: None,
            text_focus_sent: None,
            text_focus_worker: false,
            image_search,
            image_path,
            image_expected,
            download_url,
            download_dir,
            download_name,
            download_expected,
            apps_query,
            apps: apps::AppsPanel::default(),
            shortcut_links,
            kerminal_links,
            pending_shortcut: pending_shortcut.map(apps::PendingHostShortcut::new),
            handoff_events,
            handoff_wait_active: false,
            handoff_pull_in_flight: false,
            images: ImageLibraryState::default(),
            image_rebind_open: false,
            machines: Vec::new(),
            removed_machines: Vec::new(),
            load_issues: Vec::new(),
            selected: None,
            page: WorkspacePage::Machines,
            tab: DetailTab::Overview,
            narrow_drawer_open: false,
            pending_navigation: None,
            config_navigation_error: None,
            preferences,
            loading: true,
            error: None,
            pending_error_after_reload: None,
            reload_error_before: None,
            machine_sync_requested: false,
            machine_sync_in_flight: false,
            busy: None,
            started: false,
            initial_focus_applied: false,
            focus_list_pending: false,
            request_generation: 0,
            rename: None,
            rename_error: None,
            config: None,
            config_limits_open: false,
            config_focus_pending: false,
            pending_apply: None,
            installation: installation::InstallationPanel::default(),
            ubuntu: ubuntu::UbuntuPanel::default(),
            windows: windows::WindowsPanel::default(),
            interop: interop::InteropPanel::default(),
            connection: connection::ConnectionPanel::default(),
            shares: shares::SharesPanel::default(),
            snapshots: snapshots::SnapshotsPanel::new(window, cx),
            activity: activity::ActivityPanel::default(),
            metrics: crate::model::MetricsPanelState::new(),
            metrics_expanded,
            toast: None,
            toast_generation: 0,
            pref_save_in_flight: false,
            pref_dirty: false,
            pref_error: None,
            last_defaults_request_id: 0,
            defaults_persistence,
            search_focus_pending: false,
            wizard_window: None,
            settings_window: None,
            settings_entity: None,
            desktop_windows: HashMap::new(),
            guest_drop: drop::GuestDropUi::default(),
            sidebar_drag: None,
            sidebar_drop: None,
            context_menu: sidebar::ContextMenuSlot::default(),
            sidebar_list: ListState::new(0, ListAlignment::Top, px(96.))
                .with_uniform_item_height(px(49.)),
            sidebar_rows: Vec::new(),
            sidebar_reveal: sidebar::SidebarRevealQueue::default(),
            sidebar_full_hidden: true,
            sidebar_full_width: None,
            edge_scroll_generation: 0,
            edge_scroll_direction: None,
            _subscriptions: subscriptions,
            _appearance_subscription: appearance_subscription,
        };
        workbench.start_text_tick(cx);
        workbench.start_metrics_tick(cx);
        workbench
    }

    /// 把“当前选中机器 + 主窗口是否前台”同步给文本协调器。
    ///
    /// 只有前台才允许自动读取剪贴板；切换选择/失焦都会先取消旧机器。锁屏
    /// 会让窗口失活，因此与普通切换应用走同一条停止/清除路径。
    fn sync_text_focus(&mut self, cx: &mut Context<Self>) {
        let next = if self.effective_active(cx) {
            self.selected
        } else {
            None
        };
        if self.text_focus_machine == next {
            return;
        }
        self.text_focus_machine = next;
        self.interop.mark_snapshot_stale();
        cx.notify();
        if self.text_focus_worker {
            return;
        }
        self.text_focus_worker = true;
        self.spawn_text_focus_worker(cx);
    }

    /// 重新声明当前焦点；用于通道重建/暂停恢复后强制再发一次。
    fn reset_text_focus(&mut self, cx: &mut Context<Self>) {
        self.text_focus_machine = None;
        self.text_focus_sent = None;
        self.sync_text_focus(cx);
    }

    /// 单一 worker 串行投递焦点，最后事件胜出。
    ///
    /// 每次 `sync_text_focus` 只更新目标，不再各自 spawn 后台任务；worker 在
    /// 每次调用前重读目标，因此“切出→切回→切出”最终一定落在最后一次失焦，
    /// 不会出现两个任务交错后适配器仍为 focused=true。
    fn spawn_text_focus_worker(&self, cx: &mut Context<Self>) {
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            loop {
                let step = this.update(cx, |this, cx| {
                    let desired = this.text_focus_machine;
                    let sent = this.text_focus_sent;
                    match next_focus_step(desired, sent) {
                        Some(step) => Some(step),
                        None => {
                            this.text_focus_worker = false;
                            if this.page == WorkspacePage::Machines
                                && this.tab == DetailTab::Interop
                                && !this.interop_loading()
                            {
                                this.refresh_interop(cx);
                            }
                            None
                        }
                    }
                });
                let Ok(Some((desired, sent))) = step else {
                    break;
                };
                let backend = backend.clone();
                let result = cx
                    .background_spawn(async move {
                        match desired {
                            Some(id) => backend.guest_text_focus(id, true),
                            None => match sent {
                                Some(id) => backend.guest_text_focus(id, false),
                                None => Ok(()),
                            },
                        }
                    })
                    .await;
                let ok = result.is_ok();
                let _ = this.update(cx, |this, _cx| {
                    if ok {
                        this.text_focus_sent = desired;
                    } else {
                        // 失败时停止 worker，避免无界重试；下一次焦点事件可重开。
                        this.text_focus_worker = false;
                    }
                    // 这里只确认内部焦点投递结果，不改变任何可见字段；以前无条件
                    // notify 会在每次选择机器后额外触发一次整窗重绘，100 台列表时
                    // 直接把一次选择变成两帧成本。真正的互操作状态由下方显式
                    // refresh_interop 自带结果通知。
                });
                if !ok {
                    break;
                }
            }
        })
        .detach();
    }

    /// 主窗口或该机器的独立桌面窗口在前台即视为“正在查看该虚拟机”。
    ///
    /// 设置/向导等子窗口不在 `desktop_windows` 中，主窗口失活时文本同步会
    /// 停止；独立桌面窗口则允许继续同步，因为用户确实在看这台虚拟机。
    fn effective_active(&self, cx: &mut Context<Self>) -> bool {
        if self.window_active {
            return true;
        }
        let Some(handle) = self
            .selected
            .and_then(|id| self.desktop_windows.get(&id))
            .copied()
        else {
            return false;
        };
        handle
            .update(cx, |_, window, _| window.is_window_active())
            .unwrap_or(false)
    }

    /// 每 500ms 轮询一次真实系统剪贴板；只在主窗口或独立桌面窗口前台且选中
    /// 机器时执行。
    fn start_text_tick(&self, cx: &mut Context<Self>) {
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(500))
                    .await;
                // 锁屏探测必须独立于窗口焦点：即使失活回调没有触发，也要
                // 停止同步；Unknown 由后端按锁屏处理。
                let session_backend = backend.clone();
                let locked_changed = cx
                    .background_spawn(async move { session_backend.guest_text_session_tick() })
                    .await;
                if matches!(locked_changed, Ok(true)) {
                    let _ = this.update(cx, |this, cx| {
                        if this.page == WorkspacePage::Machines
                            && this.tab == DetailTab::Interop
                            && !this.interop_loading()
                        {
                            this.refresh_interop(cx);
                        }
                    });
                }
                let target = this.update(cx, |this, cx| {
                    // 独立桌面窗口切换没有主窗口 activation 回调，定时器
                    // 重新计算一次有效焦点即可收敛。
                    this.sync_text_focus(cx);
                    this.text_focus_machine
                });
                let id = match target {
                    Ok(Some(id)) => id,
                    Ok(None) => continue,
                    Err(_) => break,
                };
                let backend = backend.clone();
                let queued = cx
                    .background_spawn(async move { backend.guest_text_tick(id) })
                    .await;
                // 内容级拒绝`Err` 与发送成功`Ok(true)` 都要刷新快照：前者把
                // `text.last_error` 变成页面上的可见提示；`Ok(false)`（无变化/
                // 未聚焦）不必重绘。
                let rejected = queued.is_err();
                if !matches!(queued, Ok(false)) {
                    let _ = this.update(cx, |this, cx| {
                        // 拒绝提示不能被一次正在进行的快照请求吞掉：即使 loading
                        // 也重新取一次（快照按代数丢弃旧响应，不会错配）。
                        if this.page == WorkspacePage::Machines
                            && this.tab == DetailTab::Interop
                            && (rejected || !this.interop_loading())
                        {
                            this.refresh_interop(cx);
                        }
                    });
                }
            }
        })
        .detach();
    }

    /// 资源监控心跳：唯一采样入口，前台 1 秒、后台 5 秒；关窗后退出。
    ///
    /// 为什么把采样放在视图：采样只服务于工作台窗口，窗口关闭就应当停止；
    /// 用 GPUI 的实体弱引用做生命周期边界，比在管理器里另起线程再想办法关掉
    /// 更直接。每次心跳只调用一次后端的“采样一批”，后台执行器负责真正的
    /// 进程表读取，UI 线程不阻塞。
    ///
    /// 顺序是刻意的：先读一次实体状态（据此得到间隔与前台/后台），再等待，
    /// 等待后再次检查实体——窗口关闭或实体释放时直接退出，不会在关窗后再采样。
    fn start_metrics_tick(&self, cx: &mut Context<Self>) {
        let backend = self.backend.clone();
        let stop = self.metrics.stop_flag();
        cx.spawn(async move |this, cx| {
            loop {
                let step = this
                    .update(cx, |this, _cx| {
                        if stop.load(Ordering::Acquire) || this.metrics.is_stopped() {
                            return None;
                        }
                        let foreground = this.window_active;
                        let interval = if foreground {
                            taovm_application::METRICS_FOREGROUND_INTERVAL_MS
                        } else {
                            taovm_application::METRICS_BACKGROUND_INTERVAL_MS
                        };
                        Some((interval.max(250) as u64, foreground))
                    })
                    .ok()
                    .flatten();
                let Some((interval_ms, foreground)) = step else {
                    break;
                };
                cx.background_executor()
                    .timer(Duration::from_millis(interval_ms))
                    .await;
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let sampling = backend.clone();
                let sampled = cx
                    .background_spawn(async move { sampling.refresh_machine_metrics(foreground) })
                    .await;
                // 采样失败只影响这次的新鲜度；保留上一帧真实读数让用户看到
                // 它有多旧，不用错误覆盖成“0”。
                let _ = sampled;
                // 在途心跳期间关窗：不再读缓存、不再写回，也不进入下一轮。
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let selected = this.update(cx, |this, _| this.selected).ok().flatten();
                let reading = backend.clone();
                let sample = cx
                    .background_spawn(async move {
                        selected.and_then(|id| reading.machine_metrics(id).ok().flatten())
                    })
                    .await;
                let alive = this.update(cx, |this, cx| {
                    if this.metrics.is_stopped() {
                        return;
                    }
                    if this.metrics.apply_sample(sample) {
                        cx.notify();
                    }
                });
                if alive.is_err() || stop.load(Ordering::Acquire) {
                    break;
                }
            }
        })
        .detach();
    }

    /// 停止本窗口的资源采样并立即清掉视图样本。
    ///
    /// 正常关窗与未保存草稿确认框里的“放弃并退出”共用这个入口：只置停止
    /// 标记、不等待在途采样；晚到的结果由 `MetricsPanelState::apply_sample`
    /// 与各任务在写回前的检查拒绝。
    fn stop_metrics(&mut self) {
        self.metrics.stop();
    }

    /// 立即拉一次缓存视图（切换机器/标签、窗口重新获得焦点时用）。
    ///
    /// 不触发采样：真正的采样仍由单一心跳负责；这里只让选中机器的卡片
    /// 尽快显示已有的真实值，并清掉上一台机器的数字。
    fn pull_metrics_view(&mut self, cx: &mut Context<Self>) {
        if !self.metrics.sampling_allowed() {
            return;
        }
        let Some(id) = self.selected else {
            if self.metrics.apply_sample(None) {
                cx.notify();
            }
            return;
        };
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let sample = cx
                .background_spawn(async move { backend.machine_metrics(id).ok().flatten() })
                .await;
            let _ = this.update(cx, |this, cx| {
                // 只接受仍然选中、且窗口尚未关闭的机器；乱序返回的旧请求
                // 或在途读取不能把选择/关闭状态改回去。
                if this.selected != Some(id) || !this.metrics.sampling_allowed() {
                    return;
                }
                let merged = crate::model::merge_metrics_pull(this.metrics.sample(), sample, id);
                if this.metrics.apply_sample(merged) {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// 窗口重新获得焦点时补一次采样，避免最多等一个后台间隔才刷新。
    fn request_metrics_refresh(&self, cx: &mut Context<Self>) {
        if !self.metrics.sampling_allowed() {
            return;
        }
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let sampling = backend.clone();
            let _ = cx
                .background_spawn(async move { sampling.refresh_machine_metrics(true) })
                .await;
            let _ = this.update(cx, |this, cx| {
                // 在途采样期间可能已经关窗：结果直接丢弃，不再拉取/回写。
                if !this.metrics.sampling_allowed() {
                    return;
                }
                this.pull_metrics_view(cx);
            });
        })
        .detach();
    }

    /// 折叠/展开资源卡并持久化。用户选择优先于布局自动折叠。
    fn toggle_metrics(&mut self, cx: &mut Context<Self>) {
        self.metrics_expanded = !self.metrics_expanded;
        if self.preferences.metrics_expanded != Some(self.metrics_expanded) {
            // `Some` 是显式选择：之后无论窗口多窄/多矮都按它恢复。
            self.preferences.metrics_expanded = Some(self.metrics_expanded);
            self.persist_preferences(cx);
        }
        cx.notify();
    }

    /// Called by the wizard after a successful save. The record is already in
    /// SQLite; this only updates the view and reloads the authoritative list.
    ///
    /// Narrow (790×600) windows keep the sidebar as an overlay drawer; after a
    /// successful creation that navigates to the new machine overview, collapse
    /// only that open drawer so the overview is visible. Wide-window sidebar
    /// preferences, other selection state and the dirty-draft protection above
    /// stay untouched.
    pub(crate) fn on_machine_created(
        &mut self,
        machine: Machine,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.invalidate_list_requests();
        self.replace_machine(machine.clone());
        self.image_rebind_open = false;
        // Image usage is derived from machine records; a new binding must show up
        // on the library page even when the user created the machine from there.
        if self.page == WorkspacePage::Images {
            self.load_images(cx);
        }
        let draft_dirty = self.config_has_unsaved_changes(cx);
        let next = crate::model::selection_after_create(self.selected, machine.id(), draft_dirty);
        if next != Some(machine.id()) {
            // The wizard completion must not discard a config draft edited after
            // the wizard was opened. Keep the current page and selection.
            let preferred = self.selected;
            self.reload_machines(cx, preferred);
            self.show_toast("配置已保存；主窗口未保存的更改仍保留", ToastKind::Info, cx);
            cx.notify();
            return;
        }
        self.page = WorkspacePage::Machines;
        self.tab = DetailTab::Overview;
        self.selected = Some(machine.id());
        self.preferences.last_selected = Some(machine.id());
        self.sidebar_reveal.request(machine.id());
        self.config = None;
        self.rename = None;
        self.rename_error = None;
        let narrow = crate::model::LayoutMetrics::for_size(window.bounds().size).narrow;
        if crate::model::collapse_narrow_sidebar_after_create(narrow, self.narrow_drawer_open) {
            self.narrow_drawer_open = false;
            self.search_focus_pending = false;
            self.sidebar_restore_list_focus = false;
            self.focus_sidebar_toggle(window, cx);
        }
        self.persist_preferences(cx);
        let preferred = Some(machine.id());
        self.reload_machines(cx, preferred);
        self.show_toast("配置已保存；尚未安装或启动", ToastKind::Success, cx);
        cx.notify();
    }

    /// Load the first snapshot. Called by the desktop entry after the window is
    /// mounted; render also calls it defensively so a manual `cx.new` in a test
    /// cannot leave the view permanently empty.
    pub fn start(&mut self, cx: &mut Context<Self>) {
        if self.started {
            return;
        }
        self.started = true;
        self.reload_machines(cx, None);
        self.start_control_poll(cx);
        self.start_handoff_wait(cx);
        // A request may already be queued from before the window existed (or from a
        // wake that arrived while the view was being built); one pull at start is
        // cheap and makes the banner appear on the first frame when that happens.
        self.pull_pending_handoff(cx);
        // P19e：窗口请求与快捷方式共用同一个唤醒；启动时也各补拉一次，
        // 避免“窗口创建前已排队”的请求错过第一帧。
        self.pull_host_window_requests(cx);
    }

    /// Wait for a hand-off queued by a second launch and show it.
    ///
    /// Why not a timer loop: the hand-off arrives while the window may be idle and
    /// unfocused, and a foreground timer is only serviced when the app is already
    /// busy. A native probe showed the request accepted (`已交给正在运行的管理器：
    /// Safari`) with the banner never appearing and no pixel change for 12 s. The
    /// manager now signals once per newly queued request, and this future parks on a
    /// capacity-1 channel: no timer, no idle work, no frame while nothing arrives.
    ///
    /// The wake still carries no payload: the request is pulled from the backend
    /// (the single authority) and the user still has to confirm it.
    fn start_handoff_wait(&mut self, cx: &mut Context<Self>) {
        if self.handoff_wait_active {
            return;
        }
        self.handoff_wait_active = true;
        let events = self.handoff_events.clone();
        cx.spawn(async move |this, cx| {
            while events.recv().await {
                // Stop as soon as the view is gone instead of waking a dead entity.
                // P19e：一次唤醒同时服务两个消费器（快捷方式确认与窗口展示）。
                // 两者都只是“把队列里的东西取回主线程”，不传负载、不轮询。
                if this
                    .update(cx, |this, cx| {
                        this.pull_pending_handoff(cx);
                        this.pull_host_window_requests(cx);
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
    }

    /// 取走 MCP/CLI 排队等待展示的宿主窗口请求。
    ///
    /// 为什么事件驱动：管理器在入队时唤醒（与快捷方式共用同一个容量为 1 的通道），
    /// 空闲工作台不跑定时器、不排帧。拉取在后台执行；管理器在交接点已经用当前
    /// 服务快照核对过会话代次并把权威窗口身份写进请求，所以视图不需要面板缓存，
    /// 也不会因为缓存里没有新窗口而永久拒绝呈现。
    ///
    /// 一次只拉一批；渲染停顿留下未消费的请求时不再拉，让它们在管理器里按 TTL
    /// 过期，避免视图内存无界增长。
    ///
    /// 管理器因机器列表/快照暂时读不到而把请求留在队列时，会返回一个有限的重试
    /// 提示；这里只安排**一次**延时重拉（`schedule_host_request_retry`），不建立
    /// 周期定时器。重试用尽后管理器把请求结算为失败，队列不会永久滞留。
    fn pull_host_window_requests(&mut self, cx: &mut Context<Self>) {
        if self.apps.host_request_pull_in_flight
            || self.apps.pending_host_requests.len() >= apps::MAX_PENDING_HOST_WINDOW_REQUESTS
        {
            return;
        }
        self.apps.host_request_pull_in_flight = true;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let pull = cx
                .background_spawn(async move {
                    backend
                        .apps_take_host_window_requests()
                        .unwrap_or_else(|_| taovm_application::HostWindowPull::empty())
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.apps.host_request_pull_in_flight = false;
                if !pull.requests.is_empty() {
                    this.apps.pending_host_requests.extend(pull.requests);
                    cx.notify();
                }
                if let Some(delay) = pull.retry_in_millis {
                    this.schedule_host_request_retry(delay, cx);
                }
            });
        })
        .detach();
    }

    /// 安排一次有限重试的延时拉取。
    ///
    /// 为什么是一个一次性定时器：请求正因机器列表/快照暂时读不到而留在管理器
    /// 队列里，需要一个确定的时刻再试；连续轮询会在空闲窗口上持续排帧。管理器
    /// 限定重试次数，超过后请求结算失败，所以这里不会无限续期。
    fn schedule_host_request_retry(&mut self, delay_millis: u64, cx: &mut Context<Self>) {
        if self.apps.host_request_retry_scheduled {
            return;
        }
        self.apps.host_request_retry_scheduled = true;
        // 防御性上下界：管理器给的是 150/400/900 毫秒，这里防止异常值变成
        // 连续重拉或长时间挂起。
        let delay = apps::clamp_retry_delay(delay_millis);
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(delay))
                .await;
            let _ = this.update(cx, |this, cx| {
                this.apps.host_request_retry_scheduled = false;
                this.pull_host_window_requests(cx);
            });
        })
        .detach();
    }

    /// Take one queued request and show it, if no banner is already shown.
    ///
    /// One banner at a time is the user-facing rule; the manager queue keeps the
    /// rest in order and the next pull happens right after the user confirms or
    /// dismisses the current request (and on window activation, which covers a wake
    /// lost while the process was sleeping).
    fn pull_pending_handoff(&mut self, cx: &mut Context<Self>) {
        if !handoff::should_pull(self.pending_shortcut.is_some(), self.handoff_pull_in_flight) {
            return;
        }
        self.handoff_pull_in_flight = true;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let taken = cx
                .background_spawn(
                    async move { backend.apps_take_pending_shortcut().ok().flatten() },
                )
                .await;
            let _ = this.update(cx, |this, cx| {
                this.handoff_pull_in_flight = false;
                if let Some(shortcut) = taken
                    && this.pending_shortcut.is_none()
                {
                    this.pending_shortcut = Some(apps::PendingHostShortcut::new(shortcut));
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// 每两秒同步控制通道状态，并合并外部操作和互通快照触发的列表读取。
    fn start_control_poll(&mut self, cx: &mut Context<Self>) {
        let control = self.control.clone();
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(2)).await;
                let snapshot = control.snapshot();
                let alive = this.update(cx, |this, cx| {
                    if this.control_snapshot != snapshot {
                        this.control_snapshot = snapshot;
                        cx.notify();
                    }
                    if this.control_snapshot.enabled || this.machine_sync_requested {
                        this.poll_machine_list(cx);
                    }
                });
                if alive.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    /// 本地操作和显式重读优先，后台同步只在机器缓存可更新时读写。
    fn can_sync_machine_list(&self) -> bool {
        !self.loading && self.busy.is_none() && self.reload_error_before.is_none()
    }

    /// 后台取一次完整列表。请求代次确保晚到的结果不会覆盖本地操作的回执。
    fn poll_machine_list(&mut self, cx: &mut Context<Self>) {
        if self.machine_sync_in_flight || !self.can_sync_machine_list() {
            return;
        }
        self.machine_sync_in_flight = true;
        let requested = std::mem::take(&mut self.machine_sync_requested);
        let generation = self.request_generation;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.list_machines_and_removed() })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.machine_sync_in_flight = false;
                if this.request_generation != generation || !this.can_sync_machine_list() {
                    this.machine_sync_requested |= requested;
                    return;
                }
                if let Ok((list, removed)) = result {
                    this.apply_polled_machine_list(list, removed, cx);
                }
            });
        })
        .detach();
    }

    /// 发布有变化的机器事实。现有选中项和随机器绑定的草稿沿用普通列表更新规则。
    fn apply_polled_machine_list(
        &mut self,
        list: MachineList,
        removed: Vec<Machine>,
        cx: &mut Context<Self>,
    ) {
        let active_changed = machine_list_changed(
            self.machines.iter().map(MachineFingerprint::from),
            list.machines.iter().map(MachineFingerprint::from),
        );
        let removed_changed = machine_list_changed(
            self.removed_machines.iter().map(MachineFingerprint::from),
            removed.iter().map(MachineFingerprint::from),
        );
        let issues_changed = self.load_issues != list.issues;
        if active_changed {
            if let Some(id) = self.activity.machine {
                let fingerprint = |machines: &[Machine]| {
                    machines
                        .iter()
                        .find(|m| m.id() == id)
                        .map(MachineFingerprint::from)
                };
                if fingerprint(&self.machines) != fingerprint(&list.machines) {
                    self.activity.mark_stale();
                }
            }
            self.apply_machine_list(list, None, cx);
        } else if issues_changed {
            self.load_issues = list.issues;
        }
        if removed_changed {
            self.removed_machines = removed;
        }
        if active_changed || removed_changed || issues_changed {
            cx.notify();
        }
    }

    /// Control-channel wording shared with Settings. In particular, `paused`
    /// means the user took over and AI writes are suspended; it never means AI
    /// took over the user's machine.
    pub(super) fn control_status_label(&self) -> &'static str {
        control_status_label_for(&self.control_snapshot)
    }

    /// Bindings are registered by the desktop entry before opening the window.
    /// Every binding names an explicit window context: a context-free (`None`)
    /// binding matches at every focus depth and would intercept Escape,
    /// Ctrl/Cmd+F or Ctrl/Cmd+Shift+L while the user types inside a guest
    /// console. Workbench-scoped shortcuts fire only when `CONTEXT_WORKBENCH`
    /// is on the focus stack; Escape and appearance cycling additionally cover
    /// the settings and wizard windows. The input-context duplicates keep
    /// TaoVM's search and Esc authoritative over GPUI Kit's own input-only
    /// bindings while a text field inside a host window is focused; guest
    /// consoles do not mount Kit Input fields, so those duplicates never fire
    /// there.
    pub fn key_bindings() -> Vec<KeyBinding> {
        let input_context = Some(shortcuts::INPUT_CONTEXT);
        let workbench = Some(shortcuts::CONTEXT_WORKBENCH);
        let settings = Some(shortcuts::CONTEXT_SETTINGS);
        let wizard = Some(shortcuts::CONTEXT_WIZARD);
        vec![
            KeyBinding::new(shortcuts::NEW_MACHINE, NewMachine, workbench),
            KeyBinding::new(shortcuts::TOGGLE_SIDEBAR, ToggleSidebar, workbench),
            KeyBinding::new(shortcuts::FOCUS_SEARCH, FocusSearch, workbench),
            KeyBinding::new("f2", RenameSelected, workbench),
            KeyBinding::new("f1", ShowAbout, workbench),
            KeyBinding::new(shortcuts::CYCLE_APPEARANCE, CycleAppearance, workbench),
            KeyBinding::new(shortcuts::CYCLE_APPEARANCE, CycleAppearance, settings),
            KeyBinding::new(shortcuts::CYCLE_APPEARANCE, CycleAppearance, wizard),
            KeyBinding::new("escape", CloseOverlay, workbench),
            KeyBinding::new("escape", CloseOverlay, settings),
            KeyBinding::new("escape", CloseOverlay, wizard),
            KeyBinding::new(shortcuts::FOCUS_SEARCH, FocusSearch, input_context),
            KeyBinding::new("escape", CloseOverlay, input_context),
        ]
    }

    /// Read preferences for callers that need the exact current values.
    pub fn preferences(&self) -> &WorkbenchPreferences {
        &self.preferences
    }

    /// Current search query as a trimmed owned string. The view never stores a
    /// second copy that could disagree with the input.
    fn query(&self, cx: &App) -> String {
        self.search.read(cx).value().trim().to_owned()
    }

    /// Resolve a command target by its explicit id, never by the current selection.
    /// Context-menu callbacks capture this id when the menu opens so a dirty draft
    /// on another machine cannot redirect a lifecycle operation.
    fn machine_by_id(&self, id: MachineId) -> Option<Machine> {
        resolve_command_machine(&self.machines, self.selected, id)
    }

    /// The selected machine, cloned so callbacks and render cannot hold a borrow
    /// across a state mutation.
    fn selected_machine(&self) -> Option<Machine> {
        self.selected.and_then(|id| self.machine_by_id(id))
    }

    /// Replace one machine after a successful edit or start attempt.
    fn replace_machine(&mut self, machine: Machine) {
        if let Some(existing) = self
            .machines
            .iter_mut()
            .find(|candidate| candidate.id() == machine.id())
        {
            *existing = machine;
        } else {
            self.machines.push(machine);
        }
    }

    /// 合计领域任务和独立的安装会话。Interrupted 是非终态，必须计入，否则
    /// 重开后的中断任务会从唯一入口消失。
    fn active_task_count(&self) -> usize {
        self.machines
            .iter()
            .flat_map(|machine| machine.operations())
            .filter(|operation| !operation.status().is_terminal())
            .count()
            + self.installation.active_install_ids().count()
    }

    /// Number of persisted operations that need user recovery after interruption.
    fn interrupted_task_count(&self) -> usize {
        self.machines
            .iter()
            .flat_map(|machine| machine.operations())
            .filter(|operation| operation.status() == taovm_domain::OperationStatus::Interrupted)
            .count()
    }

    /// 通过选机校验后回到机器页。重复选中保留详情与草稿，切换机器才持久化选择。
    pub(super) fn select_machine(
        &mut self,
        id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        self.select_machine_with_destination(id, None, window, cx)
    }

    /// Select a row and remember the destination that a menu intended to open.
    /// The destination is captured before the modal appears; a late save callback
    /// therefore cannot navigate to whichever row happens to be selected later.
    pub(super) fn select_machine_for_destination(
        &mut self,
        id: MachineId,
        page: WorkspacePage,
        tab: DetailTab,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        self.select_machine_with_destination(id, Some((page, tab)), window, cx)
    }

    fn select_machine_with_destination(
        &mut self,
        id: MachineId,
        destination: Option<(WorkspacePage, DetailTab)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if !self.machines.iter().any(|machine| machine.id() == id) {
            return false;
        }
        if let Some(pending) = machine_navigation_guard(
            self.selected,
            id,
            self.config_has_unsaved_changes(cx),
            destination,
        ) {
            self.open_config_navigation_guard(pending, window, cx);
            return false;
        }
        self.select_machine_unchecked(id, window, cx)
    }

    /// Apply a selection after the dirty-draft guard has passed. Keeping this
    /// separate lets save/discard resume exactly one captured navigation without
    /// recursively opening another confirmation.
    fn select_machine_unchecked(
        &mut self,
        id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if !self.machines.iter().any(|machine| machine.id() == id) {
            return false;
        }
        let (same_machine, page_changed) = self.page.enter_machine_page(self.selected, id);
        if same_machine {
            // 只把焦点交给真实渲染中的列表：侧栏完全隐藏或窄窗抽屉关闭时，
            // 列表不在渲染树里，聚焦一个渲染树外的句柄会让窗口失去焦点，
            // 之后 Esc 无处可去。
            if self.list_focus.is_rendered(window) {
                window.focus(&self.list_focus, cx);
            }
            if page_changed {
                cx.notify();
            }
            return true;
        }
        // 切换选中机器时先解绑上一台的拖放面板：未确认预览释放一次性授权，
        // 运行中任务按旧目标取消，绝不会把文件改投给新选中的机器。
        drop::detach_on_machine_change(self, Some(id), cx);
        self.selected = Some(id);
        self.preferences.last_selected = Some(id);
        self.config = None;
        self.rename = None;
        self.rename_error = None;
        self.image_rebind_open = false;
        // 资源值属于具体机器与代次；先把上一台的数字换成新机器的缓存。
        self.pull_metrics_view(cx);
        // The app snapshot belongs to one machine. Drop the panel state so the next
        // render loads this machine's launcher instead of showing the previous
        // one's entries while a request is in flight.
        self.reset_apps_panel();
        // 输入框内容属于上一台机器；切换选择必须清空，避免误发给新机器。
        self.text_input
            .update(cx, |input, cx| input.set_value("", window, cx));
        self.sync_text_focus(cx);
        if window.bounds().size.width < px(900.) {
            // Selecting a row closes only the ephemeral drawer. The persisted
            // wide-window collapse preference is not a narrow-layout variable.
            self.narrow_drawer_open = false;
            self.sidebar_restore_list_focus = false;
            self.focus_sidebar_toggle(window, cx);
        } else if self.list_focus.is_rendered(window) {
            window.focus(&self.list_focus, cx);
        } else {
            // 侧栏完全隐藏时列表不在渲染树里：把焦点交给根元素，
            // 而不是一个看不见的列表句柄。
            window.focus(&self.focus_handle, cx);
        }
        self.sidebar_reveal.request(id);
        self.persist_preferences(cx);
        cx.notify();
        true
    }

    /// Dirty state used by navigation guards. Invalid in-progress input counts as
    /// dirty too, so leaving cannot bypass validation and discard a partial edit.
    fn config_is_dirty(&self, cx: &App) -> bool {
        self.config_has_unsaved_changes(cx)
    }

    /// Only a visible Config page owns the tab/page blocker. Machine selection
    /// separately checks any existing draft so a hidden editor cannot be dropped.
    fn config_navigation_dirty(&self, cx: &App) -> bool {
        config_navigation_blocked(self.page, self.tab, self.config_is_dirty(cx))
    }

    /// Switch detail tab, guarding a visible dirty Config draft before it can be
    /// stranded behind another tab.
    fn set_tab(&mut self, tab: DetailTab, window: &mut Window, cx: &mut Context<Self>) {
        if tab != self.tab && self.config_navigation_dirty(cx) {
            self.open_config_navigation_guard(PendingNavigation::Tab(tab), window, cx);
            return;
        }
        self.set_tab_unchecked(tab, window, cx);
    }

    /// Apply a tab switch after the guard has allowed it or after save/discard.
    fn set_tab_unchecked(&mut self, tab: DetailTab, window: &mut Window, cx: &mut Context<Self>) {
        self.tab = tab;
        if tab == DetailTab::Config {
            self.ensure_config_editor(window, cx);
        }
        if tab == DetailTab::Overview {
            // 资源卡只在概览可见时更新；回到概览时先取一次已缓存的真实值。
            self.pull_metrics_view(cx);
        }
        cx.notify();
    }

    /// Switch the main workspace page. Settings is a separate window and is
    /// handled by [`Self::open_settings`]. The window parameter is required so a
    /// dirty Config page can present the same three-action guard as tab switches.
    fn set_page(&mut self, page: WorkspacePage, window: &mut Window, cx: &mut Context<Self>) {
        if page == self.page {
            if page == WorkspacePage::Images {
                self.load_images(cx);
            }
            cx.notify();
            return;
        }
        if self.config_navigation_dirty(cx) {
            self.open_config_navigation_guard(PendingNavigation::Page(page), window, cx);
            return;
        }
        self.set_page_unchecked(page, window, cx);
    }

    /// Apply a page switch without re-entering the dirty-config guard.
    fn set_page_unchecked(
        &mut self,
        page: WorkspacePage,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.page = page;
        self.rename = None;
        self.rename_error = None;
        if page == WorkspacePage::Images {
            // Load on entry instead of at startup: the catalog is only opened when
            // the user actually visits the library, so a broken catalog cannot
            // delay the first machine list.
            self.load_images(cx);
        }
        cx.notify();
    }

    /// Hold the exact pending destination while the user chooses save, discard,
    /// or continue editing. The dialog is deliberately not overlay/Esc closable:
    /// those paths would leave a pending callback with no visible owner.
    fn open_config_navigation_guard(
        &mut self,
        pending: PendingNavigation,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.pending_navigation.is_some() {
            return;
        }
        self.pending_navigation = Some(pending);
        self.config_navigation_error = None;
        let width = dialog_width(window.bounds().size.width, 480.);
        let weak = cx.entity().downgrade();
        let close_weak = weak.clone();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let dialog = dialog_surface(dialog, cx);
            let (busy, error) = weak
                .upgrade()
                .map(|entity| {
                    let this = entity.read(cx);
                    (this.busy.is_some(), this.config_navigation_error.clone())
                })
                .unwrap_or((false, None));
            let continue_weak = weak.clone();
            let discard_weak = weak.clone();
            let save_weak = weak.clone();
            let on_close_weak = close_weak.clone();
            dialog
                .title("未保存的配置更改")
                .width(width)
                .overlay_closable(false)
                .keyboard(false)
                .close_button(false)
                .on_close(move |_, _, cx| {
                    // Platform/overlay cancellation owns no navigation target.
                    // Save/discard take the target before closing, so this is
                    // intentionally a no-op on those successful paths.
                    let _ = on_close_weak.update(cx, |this, cx| {
                        if this.pending_navigation.is_some() {
                            this.pending_navigation = None;
                            this.config_navigation_error = None;
                            cx.notify();
                        }
                    });
                })
                .child(
                    v_flex()
                        .w_full()
                        .gap_3()
                        .child(
                            div()
                                .text_size(px(12.))
                                .line_height(px(18.))
                                .text_color(cx.theme().muted_foreground)
                                .child("离开当前配置前，请选择如何处理这些更改。继续编辑不会丢失任何输入。"),
                        )
                        .when_some(error, |this, error| {
                            this.child(
                                v_flex()
                                    .w_full()
                                    .gap_1()
                                    .p_3()
                                    .rounded(px(8.))
                                    .bg(cx.theme().danger.alpha(0.08))
                                    .child(
                                        div()
                                            .text_size(px(12.))
                                            .text_color(cx.theme().danger)
                                            .child(error.message.clone()),
                                    )
                                    .when_some(error.hint.clone(), |this, hint| {
                                        this.child(
                                            div()
                                                .text_size(px(11.5))
                                                .text_color(cx.theme().muted_foreground)
                                                .child(hint),
                                        )
                                    }),
                            )
                        })
                        .child(
                            h_flex()
                                .w_full()
                                .justify_end()
                                .gap_2()
                                .child(
                                    Button::new("config-nav-continue")
                                        .secondary()
                                        .label("继续编辑")
                                        .disabled(busy)
                                        .on_click(move |_, window, cx| {
                                            window.close_dialog(cx);
                                            let _ = continue_weak.update(cx, |this, cx| {
                                                this.config_focus_pending =
                                                    this.config_navigation_dirty(cx);
                                                if window.bounds().size.width < px(900.) {
                                                    // Continue editing means the
                                                    // occluded workspace must become
                                                    // visible again; this is not a
                                                    // persisted sidebar transition.
                                                    this.narrow_drawer_open = false;
                                                }
                                                this.pending_navigation = None;
                                                this.config_navigation_error = None;
                                                cx.notify();
                                            });
                                        }),
                                )
                                .child(
                                    Button::new("config-nav-discard")
                                        .danger()
                                        .label("放弃更改")
                                        .disabled(busy)
                                        .on_click(move |_, window, cx| {
                                            let _ = discard_weak.update(cx, |this, cx| {
                                                // The button may have been drawn
                                                // before a background write started;
                                                // re-check at the mutation boundary.
                                                if this.busy.is_some() {
                                                    this.config_navigation_error = Some(UiError::new(
                                                        "TAOVM_CONFIG_NAVIGATION_BUSY",
                                                        "当前操作尚未结束，不能放弃配置",
                                                        Some("等待完成后重试，或选择继续编辑"),
                                                    ));
                                                    cx.notify();
                                                    return;
                                                }
                                                this.config = None;
                                                this.error = None;
                                                this.config_focus_pending = false;
                                                this.resume_pending_navigation(window, cx);
                                            });
                                        }),
                                )
                                .child(
                                    Button::new("config-nav-save")
                                        .primary()
                                        .label(if busy { "正在保存…" } else { "保存更改" })
                                        .disabled(busy)
                                        .on_click(move |_, window, cx| {
                                            let _ = save_weak.update(cx, |this, cx| {
                                                this.config_navigation_error = None;
                                                this.save_config(window, cx);
                                                // Validation errors and a no-op save
                                                // return synchronously; asynchronous
                                                // success is resumed by save_config's
                                                // completion callback instead.
                                                if this.pending_navigation.is_some()
                                                    && this.busy.is_none()
                                                {
                                                    if this.config_is_dirty(cx) {
                                                        this.config_navigation_error = this
                                                            .error
                                                            .as_ref()
                                                            .map(|shown| shown.error.clone())
                                                            .or_else(|| {
                                                                Some(UiError::new(
                                                                    "TAOVM_CONFIG_SAVE",
                                                                    "配置尚未保存",
                                                                    Some("检查输入后重试，或选择继续编辑"),
                                                                ))
                                                            });
                                                    } else {
                                                        this.resume_pending_navigation(window, cx);
                                                    }
                                                }
                                                cx.notify();
                                            });
                                        }),
                                ),
                        ),
                )
        });
    }

    /// Resume the exact target after a successful save or an explicit discard.
    /// Taking the pending value first makes completion idempotent and prevents a
    /// late callback from navigating twice.
    fn resume_pending_navigation(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(pending) = self.pending_navigation.take() else {
            return;
        };
        self.config_navigation_error = None;
        if window.has_active_dialog(cx) {
            window.close_dialog(cx);
        }
        match pending {
            PendingNavigation::Tab(tab) => self.set_tab_unchecked(tab, window, cx),
            PendingNavigation::Page(page) => self.set_page_unchecked(page, window, cx),
            PendingNavigation::Machine { id, destination } => {
                if self.select_machine_unchecked(id, window, cx)
                    && let Some((page, tab)) = destination
                {
                    self.set_page_unchecked(page, window, cx);
                    self.set_tab_unchecked(tab, window, cx);
                }
            }
        }
        cx.notify();
    }

    /// 显式重读列表并结算操作反馈。创建和重命名可指定优先选中的机器。
    fn reload_machines(&mut self, cx: &mut Context<Self>, preferred: Option<MachineId>) {
        self.request_generation = self.request_generation.wrapping_add(1);
        let generation = self.request_generation;
        self.loading = self.machines.is_empty();
        self.reload_error_before = Some(self.error.clone());
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.list_machines_and_removed() })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.request_generation != generation {
                    return;
                }
                this.loading = false;
                let error_before = this.reload_error_before.take();
                match result {
                    Ok((list, removed)) => {
                        this.removed_machines = removed;
                        this.apply_machine_list(list, preferred, cx);
                        this.activity.mark_stale();
                        if let Some(pending) = this.pending_error_after_reload.take() {
                            this.error = Some(pending);
                        } else if error_before.is_some_and(|before| before == this.error) {
                            this.error = None;
                        }
                    }
                    Err(error) => {
                        this.error = Some(ShownError::with_retry(
                            error.into(),
                            RetryAction::ReloadMachines,
                        ));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 应用本地操作回执前让在途列表作废，释放显式重读占用的同步入口。
    fn invalidate_list_requests(&mut self) {
        self.request_generation = self.request_generation.wrapping_add(1);
        self.reload_error_before = None;
    }

    /// 两种列表读取共用选中项恢复规则，保留仍绑定到当前机器的草稿。
    fn apply_machine_list(
        &mut self,
        list: MachineList,
        preferred: Option<MachineId>,
        cx: &mut Context<Self>,
    ) {
        let previous_selection = self.selected;
        self.machines = list.machines;
        self.load_issues = list.issues;
        let selected = preferred
            .filter(|id| self.machines.iter().any(|machine| machine.id() == *id))
            .or_else(|| restored_selection(&self.machines, self.selected))
            .or_else(|| restored_selection(&self.machines, self.preferences.last_selected))
            .or_else(|| self.machines.first().map(|machine| machine.id()));
        self.selected = selected;
        if let Some(id) = selected {
            self.preferences.last_selected = Some(id);
        }
        self.sync_text_focus(cx);
        if !self.initial_focus_applied && self.selected.is_some() {
            self.initial_focus_applied = true;
            self.focus_list_pending = true;
        }
        if self.machines.is_empty()
            || self
                .config
                .as_ref()
                .is_some_and(|editor| Some(editor.machine_id()) != self.selected)
        {
            self.config = None;
        }
        if self.machines.is_empty() && self.selected.is_some() {
            self.selected = None;
        }
        if self.selected != previous_selection {
            // The rebind panel belongs to the previously selected machine.
            self.image_rebind_open = false;
            if let Some(id) = self.selected {
                self.sidebar_reveal.request(id);
            }
        }
    }

    /// Persist preferences without blocking render. While a save is in flight,
    /// later changes only mark the state dirty and are coalesced into the next
    /// write; this prevents a 60Hz sidebar drag from spawning one write per frame.
    fn persist_preferences(&mut self, cx: &mut Context<Self>) {
        self.preferences.generation = self.preferences.generation.wrapping_add(1);
        self.pref_dirty = true;
        // Committed snapshot only: any pending defaults overlay belongs solely
        // to the file write below and must stay invisible to wizard/settings
        // until the containing write succeeds.
        cx.set_global(PreferencesSnapshot(self.preferences.clone()));
        if self.pref_save_in_flight {
            return;
        }
        self.pref_dirty = false;
        self.pref_save_in_flight = true;
        let backend = self.backend.clone();
        let mut preferences = self.preferences.clone();
        let included_defaults = self
            .defaults_persistence
            .overlay_for_write(&mut preferences);
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.save_preferences(&preferences) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.pref_save_in_flight = false;
                let previous_error = this.pref_error.is_some();
                let outcome: Result<(), UiError> = match result {
                    Ok(()) => {
                        this.pref_error = None;
                        Ok(())
                    }
                    Err(error) => {
                        let error = UiError::from(error);
                        this.pref_error = Some(error.clone());
                        Err(error)
                    }
                };
                let error_changed = previous_error != this.pref_error.is_some();
                let mut defaults_changed = false;
                let outcome_error = outcome.is_err();
                if outcome.is_ok()
                    && let Some((request_id, defaults)) = this
                        .defaults_persistence
                        .on_write_succeeded(included_defaults)
                {
                    // Promote immediately when the write that carried the
                    // pending value is durable, even if another coalesced write
                    // is still queued. A later failed write must never roll back
                    // a value the file already has.
                    this.preferences.new_machine_defaults = defaults;
                    cx.set_global(PreferencesSnapshot(this.preferences.clone()));
                    cx.set_global(DefaultsSaveFeedback {
                        request_id,
                        state: DefaultsSaveState::Saved,
                    });
                    defaults_changed = true;
                }
                if this.pref_dirty {
                    this.persist_preferences(cx);
                } else if let Err(error) = &outcome {
                    // Only a settled failure with no queued retry rejects the
                    // pending request; committed defaults were never touched.
                    if let Some(request_id) = this.defaults_persistence.on_queue_failed() {
                        cx.set_global(DefaultsSaveFeedback {
                            request_id,
                            state: DefaultsSaveState::Failed(error.clone()),
                        });
                        defaults_changed = true;
                    }
                }
                // 普通偏好保存（尤其每次选择机器写入 last_selected）成功且无错误/
                // 默认值反馈变化时，界面早已由调用方立即更新并重绘；后台落盘再
                // notify 会强制整窗（含全部侧栏行）重绘一次，使选择 P95 约翻倍。
                if error_changed || defaults_changed || outcome_error {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Show one non-blocking toast and clear it after three seconds. A newer
    /// toast cancels the older timer via the generation check.
    fn show_toast(
        &mut self,
        message: impl Into<SharedString>,
        kind: ToastKind,
        cx: &mut Context<Self>,
    ) {
        self.toast_generation = self.toast_generation.wrapping_add(1);
        let generation = self.toast_generation;
        self.toast = Some(Toast {
            kind,
            message: message.into(),
        });
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(3)).await;
            let _ = this.update(cx, |this, cx| {
                if this.toast_generation == generation {
                    this.toast = None;
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    /// Toggle the sidebar using the frozen wide/narrow state contract. Narrow
    /// toggles change only `narrow_drawer_open` and never call the preference
    /// writer; wide toggles persist collapse and render no rail when closed.
    ///
    /// 收起后焦点必须落到侧栏开关，否则焦点留在刚被隐藏的控件上；展开则恢复
    /// 到收起前的列表焦点，没有列表焦点时下一个可交互元素是搜索框。
    fn toggle_sidebar(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let narrow = window.bounds().size.width < px(900.);
        let next = crate::model::apply_sidebar_toggle(
            narrow,
            &mut self.preferences,
            &mut self.narrow_drawer_open,
        );
        if narrow {
            if self.narrow_drawer_open {
                self.sidebar_restore_list_focus = false;
                self.search_focus_pending = true;
                window.focus(&self.focus_handle, cx);
            } else {
                self.search_focus_pending = false;
                self.sidebar_restore_list_focus = false;
                self.focus_sidebar_toggle(window, cx);
            }
            // Intentionally no persist_preferences call on this branch.
        } else {
            if self.preferences.sidebar_collapsed {
                self.search_focus_pending = false;
                self.sidebar_restore_list_focus = self.list_focus.is_focused(window);
                self.focus_sidebar_toggle(window, cx);
            } else {
                if std::mem::take(&mut self.sidebar_restore_list_focus) {
                    self.focus_list_pending = true;
                } else {
                    self.search_focus_pending = true;
                }
                window.focus(&self.focus_handle, cx);
            }
            if next.persist {
                self.persist_preferences(cx);
            }
        }
        cx.notify();
    }

    /// 把焦点交给侧栏开关。开关始终在标题栏里，抽屉关闭后是唯一可用的
    /// “重新展开”入口。
    fn focus_sidebar_toggle(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.sidebar_toggle_focus.is_rendered(window) {
            window.focus(&self.sidebar_toggle_focus, cx);
        } else {
            window.focus(&self.focus_handle, cx);
        }
    }

    /// Focus the search field. When the sidebar is collapsed or the search field
    /// is not in the last frame, expand first and schedule focus for the next
    /// rendered frame; focusing a missing handle would swallow keystrokes.
    fn focus_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // The image page has its own search field in the toolbar; Ctrl+F should
        // focus the visible search instead of the hidden machine list.
        if self.page == WorkspacePage::Images {
            let handle = self.image_search.read(cx).focus_handle(cx).clone();
            window.focus(&handle, cx);
            return;
        }
        let search_handle = self.search.read(cx).focus_handle(cx).clone();
        let rendered = search_handle.is_rendered(window);
        if rendered && search_handle.is_focused(window) {
            return;
        }
        let narrow = window.bounds().size.width < px(900.);
        let needs_expand = if narrow {
            !self.narrow_drawer_open
        } else {
            self.preferences.sidebar_collapsed
        };
        if needs_expand || self.search_focus_pending || !rendered {
            if narrow {
                self.narrow_drawer_open = true;
            } else {
                self.preferences.sidebar_collapsed = false;
                self.persist_preferences(cx);
            }
            self.search_focus_pending = true;
            window.focus(&self.focus_handle, cx);
            cx.notify();
        } else {
            window.focus(&search_handle, cx);
        }
    }

    /// Clear the query and return focus to the list/root. This is the single Esc
    /// path for search; dialogs and menus own their own dismissal.
    fn clear_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.search
            .update(cx, |state, cx| state.set_value("", window, cx));
        if self.list_focus.is_rendered(window) {
            window.focus(&self.list_focus, cx);
        } else {
            window.focus(&self.focus_handle, cx);
        }
        cx.notify();
    }

    /// Esc closes the innermost state the workbench owns: a context menu, an
    /// inline rename, a drawer, a search query, then a transient toast. It never
    /// quits the application.
    ///
    /// 弹层分支不“假设库自己会处理”：右键菜单由工作台持有实体，直接关；库渲染的
    /// 对话框/下拉则把 `Cancel` 重新派发回焦点路径，让库的关闭与焦点恢复逻辑生效。
    /// 两者都不允许掉到底层去清搜索或收抽屉，那会让一次 Esc 同时做两件事。
    fn close_overlay(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.overlay_state(window, cx).esc_owner() {
            crate::model::EscOwner::Drag => {
                // 拖拽中 Esc 只取消拖拽：不改变顺序，也不关闭背后的任何层。
                cx.stop_active_drag(window);
                self.sidebar_drop = None;
                self.stop_edge_autoscroll();
                cx.notify();
                return;
            }
            crate::model::EscOwner::ContextMenu => {
                // 菜单若在判定与关闭之间已被库自己关掉，就当作没有弹层，继续关下层。
                if self.dismiss_context_menu(window, cx) {
                    return;
                }
            }
            crate::model::EscOwner::LibraryLayer => {
                // 对话框/下拉的关闭、子菜单链与焦点回位都是库的职责。这里只把
                // `Cancel` 重新派发给焦点路径，不自己去猜哪一层该关。
                window.dispatch_action(Box::new(gpui_kit::base::actions::Cancel), cx);
                return;
            }
            crate::model::EscOwner::Workbench => {}
        }
        if self.rename.is_some() {
            self.cancel_rename(window, cx);
            return;
        }
        // In the narrow layout the expanded sidebar is a drawer layer; Esc
        // closes that layer before it touches the search query.
        if window.bounds().size.width < px(900.) && self.narrow_drawer_open {
            self.narrow_drawer_open = false;
            self.search_focus_pending = false;
            self.sidebar_restore_list_focus = false;
            self.focus_sidebar_toggle(window, cx);
            // Esc closes only the ephemeral drawer; it is not a preferences edit.
            cx.notify();
            return;
        }
        // Each page owns one search field; Esc clears the visible one before it
        // falls through to dismissing a toast.
        if self.page == WorkspacePage::Images {
            if !self.image_search.read(cx).value().is_empty() {
                self.image_search
                    .update(cx, |state, cx| state.set_value("", window, cx));
                cx.notify();
                return;
            }
        } else {
            let has_text = !self.search.read(cx).value().is_empty();
            if has_text {
                self.clear_search(window, cx);
                return;
            }
        }
        if self.toast.is_some() {
            self.toast = None;
            cx.notify();
        }
    }

    /// Start an inline rename for the selected row from a path without a rendered
    /// group (F2, row menu).
    ///
    /// 分组决定编辑器渲染在哪里：优先“我的虚拟机”；该组被折叠而机器又在收藏
    /// 组时改到收藏组，否则编辑器会落在用户看不到的那一份行上。
    fn begin_rename(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let group = if self.preferences.machines_collapsed
            && self
                .selected
                .is_some_and(|id| self.preferences.is_favorite(id))
        {
            crate::model::SidebarGroup::Favorites
        } else {
            crate::model::SidebarGroup::Machines
        };
        self.begin_rename_in(group, window, cx);
    }

    /// Start the inline rename inside the group the user actually clicked.
    ///
    /// The group is recorded so only one of the two copies of a favorite row
    /// renders the editor; rendering it in both would mount the same input entity
    /// twice and show two synchronised editors for one machine.
    fn begin_rename_in(
        &mut self,
        group: crate::model::SidebarGroup,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() || self.rename.is_some() {
            return;
        }
        if self.config_has_unsaved_changes(cx) {
            self.show_toast("请先保存或放弃配置更改", ToastKind::Info, cx);
            return;
        }
        let Some(machine) = self.selected_machine() else {
            self.show_toast("先选择一台虚拟机", ToastKind::Info, cx);
            return;
        };
        let value = machine.name().as_str().to_owned();
        let input = cx.new(|cx| InputState::new(window, cx).placeholder("虚拟机名称"));
        input.update(cx, |state, cx| state.set_value(value, window, cx));
        let machine_id = machine.id();
        let subscription = cx.subscribe_in(
            &input,
            window,
            move |this, _input, event: &InputEvent, window, cx| match event {
                InputEvent::PressEnter { .. } => this.commit_rename(window, cx),
                InputEvent::Blur if this.busy.is_none() && this.rename.is_some() => {
                    this.cancel_rename(window, cx);
                }
                _ => {}
            },
        );
        self.rename = Some(RenameState {
            machine_id,
            group,
            input: input.clone(),
            _subscription: subscription,
        });
        self.rename_error = None;
        let handle = input.read(cx).focus_handle(cx).clone();
        window.focus(&handle, cx);
        cx.notify();
    }

    /// Commit the inline name through the shared rename use case. The input stays
    /// open on failure so the user can correct it without retyping.
    fn commit_rename(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(rename) = self.rename.as_ref() else {
            return;
        };
        let id = rename.machine_id;
        let value = rename.input.read(cx).value().to_owned();
        let name = match taovm_domain::MachineName::parse(&value) {
            Ok(name) => name,
            Err(error) => {
                self.rename_error = Some(taovm_application::ServiceError::from(error).into());
                cx.notify();
                return;
            }
        };
        let Some(machine) = self.machines.iter().find(|machine| machine.id() == id) else {
            self.cancel_rename(window, cx);
            return;
        };
        let revision = machine.revision();
        self.busy = Some(BusyKind::Mutation);
        self.rename_error = None;
        let backend = self.backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.rename_machine(id, revision, name) })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = None;
                match result {
                    Ok(updated) => {
                        this.invalidate_list_requests();
                        this.replace_machine(updated.machine);
                        this.rename = None;
                        this.rename_error = None;
                        window.focus(&this.list_focus, cx);
                        this.show_toast("名称已更新", ToastKind::Success, cx);
                    }
                    Err(error) => {
                        this.rename_error = Some(error.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Cancel the inline rename and return focus to the list.
    fn cancel_rename(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.rename = None;
        self.rename_error = None;
        if self.list_focus.is_rendered(window) {
            window.focus(&self.list_focus, cx);
        } else {
            window.focus(&self.focus_handle, cx);
        }
        cx.notify();
    }

    /// Start an explicit machine without consulting selection. Context-menu
    /// start therefore remains targeted even when another draft is dirty.
    pub(super) fn start_machine_for(&mut self, machine_id: MachineId, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.machine_by_id(machine_id) else {
            return;
        };
        let id = machine.id();
        let revision = machine.revision();
        let backend = self.backend.clone();
        self.run_start(
            move || backend.start_machine(id, revision),
            "虚拟机已启动",
            cx,
        );
    }

    /// The desktop entry owns the one-shot request. Feed its result into the
    /// same busy state and reload as a power-button start.
    pub fn start_macos_tools_on_open(
        &mut self,
        launch: impl FnOnce() -> Result<StartResult, ServiceError> + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        self.run_start(launch, "虚拟机已启动，请在来宾确认 Tools 介质", cx);
    }

    /// Run the manager call off the UI thread and reload its authoritative state
    /// after either outcome, including a rejected start that rolled back intent.
    fn run_start(
        &mut self,
        launch: impl FnOnce() -> Result<StartResult, ServiceError> + Send + 'static,
        success_message: &'static str,
        cx: &mut Context<Self>,
    ) {
        self.busy = Some(BusyKind::Mutation);
        self.error = None;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx.background_spawn(async move { launch() }).await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                match result {
                    Ok(started) => {
                        this.replace_machine(started.machine);
                        this.error = None;
                        this.show_toast(success_message, ToastKind::Success, cx);
                    }
                    Err(error) => {
                        this.pending_error_after_reload = Some(ShownError::with_retry(
                            error.into(),
                            RetryAction::ReloadMachines,
                        ));
                    }
                }
                // A blocked start may have written and rolled back an intent;
                // re-read the authoritative record instead of assuming.
                let preferred = this.selected;
                this.reload_machines(cx, preferred);
                // 启动成功可能新建/复用了通道；重新声明一次焦点，否则宿主侧
                // TextSync 仍会停在“未绑定”。
                this.reset_text_focus(cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// 使用该机器当前的 Backend 状态与本地任务决定概览入口。
    pub(super) fn install_entry(&self, id: MachineId) -> Option<&'static str> {
        let view = self.installation.view(id)?;
        if view.install_running() && view.shows_restored_system() {
            return Some("查看启动进度");
        }
        install_navigation_label(view.status.value.as_ref(), view.install_running())
    }

    /// 导航到机器概览，让用户在当前阶段卡片查看状态或明确提交。
    pub(super) fn guide_to_install(
        &mut self,
        id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.select_machine_for_destination(
            id,
            WorkspacePage::Machines,
            DetailTab::Overview,
            window,
            cx,
        ) {
            return;
        }
        self.set_page(WorkspacePage::Machines, window, cx);
        self.set_tab(DetailTab::Overview, window, cx);
    }

    /// 释放一个无法在界面内结算的意图态（菜单/详情页共用）。
    pub(super) fn recover_machine_id(
        &mut self,
        id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.open_recover_confirmation_for(id, window, cx);
    }

    /// 恢复前的显式确认。目标由 id 解析，确认文案也点名该机器，避免用户在
    /// 另一台机器的脏草稿旁确认了错误的恢复操作。
    ///
    /// 文案必须区分三种事实：仍在执行（管理器会拒绝）、已结束、尚未确认。
    /// 恢复不“接管”正在执行的会话，只释放已结束的意图态并重新观测。
    pub(super) fn open_recover_confirmation_for(
        &mut self,
        machine_id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.machine_by_id(machine_id) else {
            return;
        };
        let id = machine.id();
        let machine_name = machine.name().as_str().to_owned();
        let backend = self.backend.clone();
        self.open_confirmation(
            "恢复状态",
            format!("「{machine_name}」仅在引擎已结束执行或已在等待确认时使用。若引擎仍在执行，TaoVM 会拒绝，不会抢占正在进行的启动/暂停/关机。\n\n恢复会释放这台机器的控制租约并进入「状态待确认」，随后按运行许可与进程身份重新观测：能证明已退出就结算为已关机或异常退出；证明不了就保持待确认，并提示在系统中关闭该 QEMU。"),
            "释放并刷新",
            move |this, _window, cx| {
                this.busy = Some(BusyKind::Mutation);
                this.error = None;
                let backend = backend.clone();
                cx.spawn(async move |this, cx| {
                    let result = cx
                        .background_spawn(async move { backend.recover_machine(id) })
                        .await;
                    let _ = this.update(cx, |this, cx| {
                        this.busy = None;
                        match result {
                            Ok(machine) => {
                                this.replace_machine(machine);
                                this.show_toast(
                                    "已释放待确认状态并刷新",
                                    ToastKind::Success,
                                    cx,
                                );
                            }
                            Err(error) => {
                                this.error = Some(ShownError::with_retry(
                                    error.into(),
                                    RetryAction::ReloadMachines,
                                ));
                            }
                        }
                        let preferred = this.selected;
                        this.reload_machines(cx, preferred);
                        cx.notify();
                    });
                })
                .detach();
            },
            window,
            cx,
        );
    }

    /// 运行期控制：暂停/继续/重启/关机。目标必须由调用方显式提供；右键菜单
    /// 即使在另一台机器有未保存草稿时也只能操作菜单捕获的那台机器。
    pub(super) fn run_lifecycle_for(
        &mut self,
        machine_id: MachineId,
        action: LifecycleAction,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() {
            return;
        }
        let Some(target) = resolve_lifecycle_target(
            &self.machines,
            self.selected,
            machine_id,
            self.config_is_dirty(cx),
        ) else {
            return;
        };
        let id = target.machine_id;
        let generation = target.generation;
        self.busy = Some(BusyKind::Mutation);
        self.error = None;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    match action {
                        LifecycleAction::Pause => backend.pause_machine(id),
                        LifecycleAction::Resume => backend.resume_machine(id),
                        LifecycleAction::Restart => backend.restart_machine(id),
                        LifecycleAction::Stop => match generation {
                            Some(generation) => backend.stop_machine(id, generation),
                            None => Err(ServiceError::new(
                                ServiceErrorCode::InvalidState,
                                "没有可关闭的运行会话",
                            )
                            .with_hint("先刷新状态；没有会话时不能按旧代次关机")),
                        },
                    }
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                match result {
                    Ok(result) => {
                        this.replace_machine(result.machine);
                        this.show_toast(action.success_text(), ToastKind::Success, cx);
                    }
                    Err(error) => {
                        this.pending_error_after_reload = Some(ShownError::with_retry(
                            error.into(),
                            RetryAction::ReloadMachines,
                        ));
                    }
                }
                // A failed control may have kept an intent state; read the
                // authoritative record instead of assuming the action failed.
                let preferred = this.selected;
                this.reload_machines(cx, preferred);
                // 生命周期动作会清除后端的焦点/暂停状态；重新按当前窗口与
                // 选择同步一次，避免恢复后仍停在旧的“暂停”状态。
                this.reset_text_focus(cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// 显式放弃一个无法证明的运行许可，目标同样由 MachineId 固定。
    ///
    /// 用户必须先看到“检查任务管理器”这一前提。确认后由后端先释放意图状态、再由
    /// 引擎写回退出证据；界面只刷新权威记录，不在本地造 Stopped。
    pub(super) fn abandon_unconfirmed_for(
        &mut self,
        machine_id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.machine_by_id(machine_id) else {
            return;
        };
        let id = machine.id();
        let machine_name = machine.name().as_str().to_owned();
        let backend = self.backend.clone();
        self.open_confirmation(
            "放弃未确认运行",
            format!("「{machine_name}」仅在任务管理器里已确认没有该运行时的 QEMU 进程时继续。\n\nTaoVM 会先取得恢复目录的排它锁并排除同 QEMU 映像的进程；即使运行许可缺失（应用在启动准备阶段被结束或文件被删），也不会凭缺文件就认为可以重开。确认后只写回“用户确认进程已不在”的退出事实，不会结束任何进程，也不会删除磁盘、介质或恢复目录。许可无法读取时，本入口会拒绝并保留现场。"),
            "我已确认，放弃",
            move |this, _window, cx| {
                this.busy = Some(BusyKind::Mutation);
                this.error = None;
                let backend = backend.clone();
                cx.spawn(async move |this, cx| {
                    let result = cx
                        .background_spawn(async move { backend.abandon_unconfirmed_run(id, true) })
                        .await;
                    let _ = this.update(cx, |this, cx| {
                        this.busy = None;
                        match result {
                            Ok(machine) => {
                                this.replace_machine(machine);
                                this.show_toast("已按确认写回退出状态", ToastKind::Success, cx);
                            }
                            Err(error) => {
                                this.error = Some(ShownError::with_retry(
                                    error.into(),
                                    RetryAction::ReloadMachines,
                                ));
                            }
                        }
                        let preferred = this.selected;
                        this.reload_machines(cx, preferred);
                        cx.notify();
                    });
                })
                .detach();
            },
            window,
            cx,
        );
    }

    /// Refresh an explicit unknown/intent machine. With no engine this returns a
    /// truthful error; context-menu observation never falls back to selected.
    pub(super) fn observe_machine_for(&mut self, machine_id: MachineId, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.machine_by_id(machine_id) else {
            return;
        };
        let id = machine.id();
        self.busy = Some(BusyKind::Mutation);
        self.error = None;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.observe_machine(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                match result {
                    Ok(observed) => {
                        this.invalidate_list_requests();
                        this.replace_machine(observed.machine);
                        this.error = None;
                        this.show_toast("状态已刷新", ToastKind::Success, cx);
                    }
                    Err(error) => {
                        this.error = Some(ShownError::with_retry(
                            error.into(),
                            RetryAction::ReloadMachines,
                        ));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
    /// Guard the main-window close path. The desktop entry still owns process
    /// exit, but it must only receive an approved close: no dirty config draft,
    /// no open wizard and no in-flight mutation. A pending navigation confirmation
    /// must be resolved first so two modal decisions never stack. Free thumbnails on approved close.
    fn should_close_main(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if self.pending_navigation.is_some() {
            if window.has_active_dialog(cx) {
                // Do not stack the exit confirmation on top of the navigation
                // confirmation; the user must first choose a single explicit path.
                self.show_toast(
                    "请先在配置更改确认中选择保存、放弃或继续编辑",
                    ToastKind::Info,
                    cx,
                );
                return false;
            }
            // A platform close callback may already have dismissed the dialog;
            // never let its stale target block a later legitimate window close.
            self.pending_navigation = None;
            self.config_navigation_error = None;
        }
        let wizard_open = self
            .wizard_window
            .is_some_and(|handle| dialogs::window_exists(cx, handle));
        let work = self.background_work(cx);
        match crate::model::CloseDecision::for_state(
            work.running(),
            wizard_open,
            self.config_has_unsaved_changes(cx),
        ) {
            crate::model::CloseDecision::Allow => {
                // 关闭主窗口会退出应用；先让采样心跳在下一个检查点停下，并丢掉
                // 只属于这个窗口的缓存，避免退出过程中再读一次进程表。
                drop::release_on_exit(self, cx);
                self.stop_metrics();
                self.apps.icons.release(window);
                // Closing the main window quits the app. Stop a settings probe that
                // may still be waiting on PowerShell or hashing files so quitting
                // does not leave a child process running behind the UI.
                if let Some(entity) = self.settings_entity.clone() {
                    entity.update(cx, |view, cx| view.cancel_probe(cx));
                }
                true
            }
            crate::model::CloseDecision::Block => {
                if work.image_task {
                    self.show_toast(
                        "正在下载或导入镜像；请先暂停/取消或等待完成，已下载部分与已写入的引用不会半途丢失",
                        ToastKind::Info,
                        cx,
                    );
                } else if work.installation {
                    self.show_toast(
                        "无盘检查、恢复预检/准备或某台机器的后台安装正在进行；请先取消或等待完成，子进程会按句柄清理",
                        ToastKind::Info,
                        cx,
                    );
                } else if work.runtime_probe {
                    self.show_toast(
                        "正在导入运行环境；请等待导入完成后再退出",
                        ToastKind::Info,
                        cx,
                    );
                } else if work.busy_mutation || work.rename_open || work.preferences_write {
                    self.show_toast("请等待当前操作完成", ToastKind::Info, cx);
                } else if let Some(handle) = self
                    .wizard_window
                    .filter(|handle| dialogs::window_exists(cx, *handle))
                {
                    let _ = handle.update(cx, |_, window, _| window.activate_window());
                    self.show_toast("请先完成或关闭新建向导", ToastKind::Info, cx);
                }
                false
            }
            crate::model::CloseDecision::ConfirmDiscard => {
                self.open_exit_confirm(window, cx);
                false
            }
        }
    }

    /// Ask before discarding a dirty config draft on exit. Free the window's
    /// thumbnails on confirmed exit, which bypasses the platform close hook.
    fn open_exit_confirm(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let width = dialog_width(window.bounds().size.width, 420.);
        // The confirmation dialog does not pass through the window close guard
        // again, and it can stay open while the independent settings window starts
        // a runtime import. The click therefore re-checks every background signal
        // before quitting instead of trusting the state at which the dialog opened.
        let weak = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let dialog = dialog_surface(dialog, cx);
            let weak = weak.clone();
            let keep_weak = weak.clone();
            dialog.title("退出 TaoVM？").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(12.))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child("配置页有未保存的更改。退出后会丢失这些修改。"),
                    )
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("exit-keep-editing")
                                    .secondary()
                                    .label("继续编辑")
                                    .on_click(move |_, window, cx| {
                                        Workbench::close_dialog_with_focus(
                                            &keep_weak, window, cx,
                                        )
                                    }),
                            )
                            .child(
                                Button::new("exit-discard")
                                    .danger()
                                    .label("放弃并退出")
                                    .on_click({
                                        let weak = weak.clone();
                                        move |_, window, cx| {
                                            let Some(this) = weak.upgrade() else {
                                                window.close_dialog(cx);
                                                cx.quit();
                                                return;
                                            };
                                            this.update(cx, |this, cx| {
                                                let work = this.background_work(cx);
                                                if work.running() {
                                                    // A real background job started
                                                    // after the dialog opened; killing
                                                    // it would corrupt or lose work.
                                                    window.close_dialog(cx);
                                                    this.show_toast(
                                                        format!(
                                                            "{}尚未结束；请先等待或取消（下载可暂停），再退出",
                                                            work.describe().unwrap_or("后台任务")
                                                        ),
                                                        ToastKind::Info,
                                                        cx,
                                                    );
                                                    return;
                                                }
                                                if let Some(entity) =
                                                    this.settings_entity.clone()
                                                {
                                                    entity.update(cx, |view, cx| {
                                                        view.cancel_probe(cx);
                                                    });
                                                }
                                                // “放弃并退出”绕过了正常关窗路径，
                                                // 必须同样释放拖放 owner、停掉资源采样心跳并
                                                // 丢弃在途结果，不能把清理绑在按钮回调上。
                                                drop::release_on_exit(this, cx);
                                                this.stop_metrics();
                                                this.apps.icons.release(window);
                                                window.close_dialog(cx);
                                                cx.quit();
                                            });
                                        }
                                    }),
                            ),
                    ),
            )
        });
    }

    /// Collect every observable background signal used by both exit paths.
    ///
    /// The settings window is a separate entity, so its runtime import is queried
    /// through the same entity the close guard uses. Reading it on each exit
    /// attempt is what closes the gap between an idle dialog and a job started
    /// afterwards.
    fn background_work(&mut self, cx: &mut Context<Self>) -> BackgroundWork {
        let runtime_probe = self
            .settings_entity
            .as_ref()
            .map(|entity| {
                let mut running = false;
                entity.update(cx, |view, _| {
                    running = view.runtime_task_running();
                });
                running
            })
            .unwrap_or(false);
        BackgroundWork {
            image_task: image_task_running(&self.images.task),
            installation: self.installation.any_work_running(),
            runtime_probe,
            preferences_write: self.pref_save_in_flight || self.pref_dirty,
            busy_mutation: self.busy.is_some(),
            rename_open: self.rename.is_some(),
        }
    }

    /// 弹层关闭后的焦点落点。
    ///
    /// GPUI Kit 会把焦点还给“打开弹层时的焦点持有者”；如果那个控件已经卸载
    /// （例如从下拉菜单打开对话框后菜单已关闭），或当时根本没有焦点，关闭后就
    /// 没有落点，Tab 会从列表之外重新开始。这里只在“焦点不在任何已渲染控件上”
    /// 时补一个合理目标，不抢库已经还好的焦点。
    fn focus_after_overlay(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let restored = window
            .focused(cx)
            .is_some_and(|handle| handle.is_rendered(window));
        if restored {
            return;
        }
        if self.list_focus.is_rendered(window) {
            window.focus(&self.list_focus, cx);
        } else {
            window.focus(&self.focus_handle, cx);
        }
    }

    /// 关闭当前对话框，并在需要时补上焦点落点。对话框的关闭按钮统一走这里，
    /// 避免每个按钮各写一份“关完就没焦点”的路径。
    pub(super) fn close_dialog_with_focus(
        weak: &::gpui::WeakEntity<Self>,
        window: &mut Window,
        cx: &mut App,
    ) {
        window.close_dialog(cx);
        if let Some(this) = weak.upgrade() {
            this.update(cx, |this, cx| this.focus_after_overlay(window, cx));
        }
    }

    /// Action adapters. Every keyboard path lands in the same method as the
    /// button path, so the two cannot drift.
    ///
    /// 每个适配器先问一遍弹层状态：模态对话框打开时同一次按键不得再操作底层
    /// 页面（例如在“退出确认”上按 Ctrl+B 不应收起背后的侧栏）。
    fn overlay_state(&self, window: &mut Window, cx: &mut App) -> crate::model::OverlayState {
        // 排序、外观、更多等下拉菜单由 gpui-kit 的 `Popover` 渲染，打开时向库的
        // deferred 浮层登记表登记、关闭时注销；右键菜单由 `ContextMenu` 用 raw
        // deferred 层渲染，库不登记它，所以工作台在菜单实体建好时自己往同一张表里
        // 登记（见 `ContextMenuSlot::attach`）。这里只查表，不逐个菜单记账：漏记一个
        // 就留一条快捷键穿透路径。
        let popup_open = cx.has_global::<gpui_kit::base::GlobalState>()
            && gpui_kit::base::GlobalState::is_in_deferred_context(cx);
        // 自己的右键菜单单独一类：它可能没拿到键盘焦点，库的 `Cancel` 就到不了它，
        // 所以 Esc 必须由工作台用实体直接关。
        let context_menu_open = self.context_menu.is_open(cx);
        crate::model::OverlayState {
            modal_open: window.has_active_dialog(cx),
            popup_open,
            context_menu_open,
            dragging: cx.has_active_drag(),
        }
    }

    /// 关闭工作台自己的右键菜单，并把焦点送回可见的列表或侧栏开关。
    ///
    /// 菜单没持焦时库记录的“关闭后恢复目标”可能是已不存在的控件，所以这里只给一个
    /// 确定存在的落点（列表渲染中优先，否则根元素）；菜单自己 emit 关闭事件，层与
    /// 子菜单的收尾仍由 gpui-kit 负责。
    fn dismiss_context_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if !self.context_menu.dismiss(cx) {
            return false;
        }
        if self.list_focus.is_rendered(window) {
            window.focus(&self.list_focus, cx);
        } else if self.sidebar_toggle_focus.is_rendered(window) {
            window.focus(&self.sidebar_toggle_focus, cx);
        } else {
            window.focus(&self.focus_handle, cx);
        }
        cx.notify();
        true
    }

    fn on_toggle_sidebar(
        &mut self,
        _: &ToggleSidebar,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.overlay_state(window, cx).blocks_shortcuts() {
            return;
        }
        self.toggle_sidebar(window, cx);
    }

    /// Action adapter for Ctrl/Cmd+F.
    fn on_focus_search(&mut self, _: &FocusSearch, window: &mut Window, cx: &mut Context<Self>) {
        if self.overlay_state(window, cx).blocks_shortcuts() {
            return;
        }
        self.focus_search(window, cx);
    }

    /// Action adapter for Ctrl/Cmd+N.
    fn on_new_machine(&mut self, _: &NewMachine, window: &mut Window, cx: &mut Context<Self>) {
        if self.overlay_state(window, cx).blocks_shortcuts() {
            return;
        }
        self.open_wizard(window, cx);
    }

    /// F2 must not hijack a text field. The inline rename and search inputs are
    /// the two places where this would otherwise be surprising.
    fn on_rename_selected(
        &mut self,
        _: &RenameSelected,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.overlay_state(window, cx).blocks_shortcuts() {
            return;
        }
        if self.search.read(cx).focus_handle(cx).is_focused(window) || self.rename.is_some() {
            return;
        }
        self.begin_rename(window, cx);
    }

    /// Action adapter for Escape.
    fn on_close_overlay(&mut self, _: &CloseOverlay, window: &mut Window, cx: &mut Context<Self>) {
        self.close_overlay(window, cx);
    }

    /// F1 opens the in-app reference. It is the only place besides menus where
    /// shortcuts appear.
    fn on_show_about(&mut self, _: &ShowAbout, window: &mut Window, cx: &mut Context<Self>) {
        if self.overlay_state(window, cx).blocks_shortcuts() {
            return;
        }
        self.open_about(window, cx);
    }

    /// List keyboard navigation. The list owns focus after a row click, so Up,
    /// Down, Home and End cannot steal keys from the search field.
    /// Enter opens the selected machine's desktop through the same entry as the buttons.
    ///
    /// Alt+↑/↓ 是无鼠标排序替代，和菜单项共用同一个投射函数；它只在本列表
    /// 持有焦点时生效，不会在搜索框或配置输入框里劫持上下键。
    fn on_list_key_down(
        &mut self,
        event: &::gpui::KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // 只有列表容器自己持焦时才响应：内联重命名输入框是列表的子元素，
        // 键事件会冒泡上来；不判断持焦者会把输入框内的 ↑/↓/Home/End 变成
        // 切换选中，并连带把重命名草稿丢掉。弹层打开时同理不得响应。
        if !crate::model::list_shortcuts_allowed(
            self.list_focus.is_focused(window),
            self.overlay_state(window, cx),
        ) {
            return;
        }
        let modifiers = event.keystroke.modifiers;
        if modifiers == ::gpui::Modifiers::alt() {
            match event.keystroke.key.as_str() {
                "up" => self.move_selected_manual(-1, cx),
                "down" => self.move_selected_manual(1, cx),
                _ => {}
            }
            return;
        }
        if modifiers != ::gpui::Modifiers::default() {
            return;
        }
        if matches!(event.keystroke.key.as_str(), "enter" | "return") {
            cx.stop_propagation();
            if let Some(id) = self.selected.filter(|_| !event.is_held) {
                self.open_desktop_id(id, window, cx);
            }
            return;
        }
        let ordered = crate::model::ordered_machines(
            &self.machines,
            &self.query(cx),
            self.preferences.sort,
            &self.preferences.manual_order,
        );
        let next = match event.keystroke.key.as_str() {
            "up" => crate::model::move_selection(&ordered, self.selected, -1),
            "down" => crate::model::move_selection(&ordered, self.selected, 1),
            "home" => crate::model::edge_selection(&ordered, false),
            "end" => crate::model::edge_selection(&ordered, true),
            _ => return,
        };
        if let Some(id) = next {
            // Keyboard movement uses the same dirty-draft guard as clicks and
            // menu actions; direct selection here was the reviewed bypass.
            self.select_machine(id, window, cx);
        }
    }

    /// Retry the action attached to the inline error. Only actions that are safe
    /// to repeat are offered.
    fn retry(&mut self, action: RetryAction, window: &mut Window, cx: &mut Context<Self>) {
        match action {
            RetryAction::ReloadMachines => {
                let preferred = self.selected;
                self.reload_machines(cx, preferred);
            }
            RetryAction::SaveConfig => self.save_config(window, cx),
        }
    }
}

impl Workbench {
    /// 主窗口根级拖放入口；镜像库页面保留自己的导入拖放，不做来宾上传。
    pub(super) fn on_guest_drop(&mut self, paths: &::gpui::ExternalPaths, cx: &mut Context<Self>) {
        if self.page == WorkspacePage::Images {
            return;
        }
        drop::handle_external_paths(self, paths, cx);
    }
}

impl drop::GuestDropHost for Workbench {
    /// 工作台把拖放面板状态放在视图内，关闭窗口即丢弃。
    fn guest_drop_ui(&mut self) -> &mut drop::GuestDropUi {
        &mut self.guest_drop
    }

    /// 只通过应用层后端访问拖放，不直接操作套接字或文件系统。
    fn guest_drop_backend(&self) -> Arc<dyn WorkbenchBackend> {
        self.backend.clone()
    }

    /// 目标固定为当前选中的机器；镜像页/未选择时不做来宾投放。
    fn guest_drop_machine(&self) -> Option<(MachineId, String)> {
        if self.page == WorkspacePage::Images {
            return None;
        }
        let machine = self
            .machines
            .iter()
            .find(|machine| Some(machine.id()) == self.selected)?;
        Some((machine.id(), machine.name().as_str().to_owned()))
    }

    /// 结果只更新本窗口面板。
    fn guest_drop_notify(&mut self, cx: &mut Context<Self>) {
        cx.notify();
    }
}

impl Focusable for Workbench {
    /// The root focus handle is the fallback after a search or overlay closes.
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for Workbench {
    /// Retire the previous catalog's atlas entries before rendering the shell.
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.apps.icons.prepare_draw(window);
        // Proxy windows are created here because a background callback has no
        // `Window` to open one with. The queue is filled by the app section and by
        // adapter-reported dialog records.
        self.flush_app_proxy_windows(window, cx);
        self.render_shell(window, cx)
    }
}

/// A menu row that explains why it is disabled instead of hiding the action.
pub(crate) fn disabled_menu_item(
    label: impl Into<SharedString>,
    reason: impl Into<SharedString>,
) -> PopupMenuItem {
    PopupMenuItem::new(format!("{}（{}）", label.into(), reason.into())).disabled(true)
}

/// Keep every modal opaque from its first painted frame. Kit 0.11 defaults to
/// the canvas surface and a SlideDown entrance that animates surface opacity;
/// TaoVM modals instead use the elevated popover color without an opacity
/// transition, while retaining Kit's border, backdrop, focus and close behavior.
pub(crate) fn dialog_surface(dialog: Dialog, cx: &App) -> Dialog {
    dialog
        .bg(cx.theme().popover)
        .border_color(cx.theme().border)
        .entrance(DialogEntrance::None)
}

/// Dialog width inside the current window, with a readable floor for small
/// windows. The dialog body is expected to scroll; this only bounds the shell.
pub(crate) fn dialog_width(window_width: Pixels, preferred_max: f32) -> Pixels {
    px((window_width.as_f32() - 96.).clamp(320., preferred_max.max(320.)))
}

/// About shortcut-list scroll bound so the fixed identity, summary and footer stay
/// inside the window at 790×600 and 960×700. The header/summary/footer sit outside
/// the scroll area, so the budget here only covers the shortcut viewport.
pub(crate) fn about_scroll_height(window_height: Pixels) -> Pixels {
    px((window_height.as_f32() - 350.).clamp(120., 350.))
}

/// One label/shortcut row in About. The key cap is visual only; rows span the
/// full viewport width so labels and key caps stay aligned instead of drifting
/// between wrapped scroll content and the fixed footer.
fn shortcut_row(cx: &App, label: &'static str, keys: &'static str) -> impl IntoElement {
    h_flex()
        .w_full()
        .items_center()
        .justify_between()
        .gap_3()
        .min_h(px(24.))
        .py_0p5()
        .child(
            div()
                .min_w_0()
                .text_size(px(12.))
                .line_height(px(18.))
                .child(label),
        )
        .child(
            div()
                .flex_shrink_0()
                .px_1p5()
                .py_0p5()
                .rounded(px(4.))
                .border_1()
                .border_color(cx.theme().border)
                .text_size(px(11.5))
                .text_color(cx.theme().muted_foreground)
                .child(keys),
        )
}

#[cfg(test)]
mod tests {
    use super::{
        DetailTab, InstallChain, MachineFingerprint, PendingNavigation, Workbench, WorkspacePage,
        about_scroll_height, config_navigation_blocked, control_status_label_for, dialog_width,
        install_navigation_label, installation_chain_for, machine_list_changed,
        machine_navigation_guard, macos_installation_only, next_focus_step,
        resolve_command_machine, resolve_lifecycle_target,
    };
    use crate::shortcuts;
    use gpui_kit::component::input::{Escape, Search};
    use gpui_kit::{KeyBinding, KeyContext, Keymap, Keystroke, px};
    use taovm_application::{ControlChannelState, ControlHostSnapshot, RestoreInstallStatus};
    use taovm_domain::{
        GuestArch, GuestFamily, GuestProfile, HostPlatform, LifecycleState, Machine, MachineId,
        MachineName, MachineSpec, Timestamp,
    };

    /// 后台同步只在成员或机器事实变化时发布，顺序变化不触发重绘。
    #[test]
    fn external_machine_list_fingerprints_detect_every_change() {
        let first = MachineFingerprint {
            id: MachineId::new_v4(),
            state: LifecycleState::Crashed,
            revision: 4,
            generation: 1,
        };
        let second = MachineFingerprint {
            id: MachineId::new_v4(),
            ..first
        };
        let before = [first, second];
        assert!(!machine_list_changed(
            before.into_iter(),
            before.into_iter()
        ));
        assert!(!machine_list_changed(
            before.into_iter(),
            [second, first].into_iter()
        ));
        for changed in [
            MachineFingerprint {
                state: LifecycleState::Running,
                ..first
            },
            MachineFingerprint {
                revision: 5,
                ..first
            },
            MachineFingerprint {
                generation: 2,
                ..first
            },
            MachineFingerprint {
                id: MachineId::new_v4(),
                ..first
            },
        ] {
            assert!(machine_list_changed(
                before.into_iter(),
                [changed, second].into_iter()
            ));
        }
        assert!(machine_list_changed(
            before.into_iter(),
            [first].into_iter()
        ));
        assert!(machine_list_changed(
            [first].into_iter(),
            before.into_iter()
        ));
    }

    /// 恢复完成后，失败和重试也使用启动/设置入口。未知和 Ready 交给正常启动门禁。
    #[test]
    fn installed_system_navigation_uses_post_install_evidence() {
        use taovm_application::{RestoreInstallPhase, RestoreMode, RestoreRetryOffer};
        let mut status = RestoreInstallStatus::absent(MachineId::new_v4());
        assert_eq!(
            install_navigation_label(Some(&status), false),
            Some("去安装")
        );
        status.recovery_exists = true;
        status.stage = Some("failed".to_owned());
        status.post_install_phase = Some(RestoreInstallPhase::SetupAssistant);
        status.mode = Some(RestoreMode::Development);
        status.may_launch = true;
        assert_eq!(
            install_navigation_label(Some(&status), false),
            Some("查看启动状态")
        );
        status.retry = Some(RestoreRetryOffer {
            phase: RestoreInstallPhase::SetupAssistant,
            next_attempt: 3,
            preparation_revision: 9,
        });
        assert_eq!(
            install_navigation_label(Some(&status), false),
            Some("继续设置")
        );
        assert_eq!(
            install_navigation_label(Some(&status), true),
            Some("查看启动进度")
        );
        status.retry = None;
        status.stage = Some("ready".to_owned());
        assert_eq!(install_navigation_label(Some(&status), false), None);
        assert_eq!(install_navigation_label(None, false), None);
    }

    /// 安装/恢复链只属于 macOS ARM64。Linux/Windows 必须走各自的“尚未接入”
    /// 卡片，不能请求 P09、Stambha、EFI 或 Apple 授权状态。
    #[test]
    fn installation_is_dispatched_by_family() {
        assert!(macos_installation_only(GuestFamily::Macos));
        assert!(!macos_installation_only(GuestFamily::Linux));
        assert!(!macos_installation_only(GuestFamily::Windows));
    }

    /// 安装漏斗按家族分派：macOS 走 IPSW/恢复，Linux 走 Ubuntu 安装链，Windows
    /// 尚未接入。界面不得把两个链的文案或后端混用。
    #[test]
    fn installation_chain_covers_macos_and_ubuntu_only() {
        assert_eq!(
            installation_chain_for(GuestFamily::Macos),
            Some(InstallChain::Macos)
        );
        assert_eq!(
            installation_chain_for(GuestFamily::Linux),
            Some(InstallChain::Ubuntu)
        );
        assert_eq!(installation_chain_for(GuestFamily::Windows), None);
    }

    /// 焦点 worker 最后一事件胜出：目标变化时不能沿用旧 sent 收敛。
    #[test]
    fn focus_steps_keep_the_last_desired_target() {
        let a = MachineId::new_v4();
        let b = MachineId::new_v4();
        assert_eq!(next_focus_step(Some(a), None), Some((Some(a), None)));
        assert_eq!(next_focus_step(Some(a), Some(a)), None);
        // 失焦请求不能被旧的 focused 状态吞掉。
        assert_eq!(next_focus_step(None, Some(a)), Some((None, Some(a))));
        // 旧请求完成前又切到 B：worker 必须继续处理 B。
        assert_eq!(next_focus_step(Some(b), Some(a)), Some((Some(b), Some(a))));
    }

    /// Wave 1B freezes two workspace pages and four detail tabs. Selecting a
    /// machine from Images still returns to Machines and preserves repeat-select
    /// behavior; there is no standalone Tasks page to navigate from.
    #[test]
    fn workspace_and_detail_navigation_match_the_frozen_ia() {
        let selected = MachineId::new_v4();
        let other = MachineId::new_v4();
        let mut page = WorkspacePage::Images;
        assert_eq!(
            page.enter_machine_page(Some(selected), selected),
            (true, true)
        );
        assert_eq!(page, WorkspacePage::Machines);
        assert_eq!(
            page.enter_machine_page(Some(selected), selected),
            (true, false)
        );
        let mut page = WorkspacePage::Images;
        assert_eq!(
            page.enter_machine_page(Some(selected), other),
            (false, true)
        );
        assert_eq!(page, WorkspacePage::Machines);
        assert_eq!(
            DetailTab::ALL.map(|tab| tab.label()),
            ["概览", "配置", "互通", "快照"]
        );
    }

    /// Paused means the user took over and AI writes are paused, never that AI
    /// took over the user's machine.
    #[test]
    fn paused_control_label_preserves_user_takeover_semantics() {
        let mut snapshot = ControlHostSnapshot::unavailable("offline", "restart");
        snapshot.channel = ControlChannelState::Running;
        snapshot.enabled = true;
        snapshot.paused = true;
        assert_eq!(
            control_status_label_for(&snapshot),
            "用户已接管（AI 写入已暂停）"
        );
        assert!(!control_status_label_for(&snapshot).contains("AI 已接管"));
    }

    /// Dirty Config navigation is guarded only while that editor is visible;
    /// clean Config and other tabs never inherit a hidden blocker.
    #[test]
    fn config_navigation_guard_is_scoped_to_visible_dirty_config() {
        assert!(config_navigation_blocked(
            WorkspacePage::Machines,
            DetailTab::Config,
            true,
        ));
        assert!(!config_navigation_blocked(
            WorkspacePage::Machines,
            DetailTab::Config,
            false,
        ));
        assert!(!config_navigation_blocked(
            WorkspacePage::Machines,
            DetailTab::Interop,
            true,
        ));
        assert!(!config_navigation_blocked(
            WorkspacePage::Images,
            DetailTab::Config,
            true,
        ));
    }

    /// A dirty A draft cannot redirect a B menu action or lose its captured
    /// destination when the confirmation is completed asynchronously.
    #[test]
    fn dirty_machine_navigation_captures_explicit_destination() {
        let a = MachineId::new_v4();
        let b = MachineId::new_v4();
        let destination = Some((WorkspacePage::Machines, DetailTab::Snapshots));
        assert_eq!(
            machine_navigation_guard(Some(a), b, true, destination),
            Some(PendingNavigation::Machine { id: b, destination })
        );
        assert_eq!(
            machine_navigation_guard(Some(a), a, true, destination),
            None
        );
        assert_eq!(
            machine_navigation_guard(Some(a), b, false, destination),
            None
        );
    }

    /// 790×600 是验收最小窗口：侧栏走 236px 遮罩抽屉，收起时完全隐藏。
    #[test]
    fn narrow_sidebar_drawer_keeps_a_usable_width() {
        const { assert!(super::shell::NARROW_SIDEBAR_WIDTH >= 220.) };
    }

    /// Build a minimal machine for command-target tests without storage or engine state.
    fn command_test_machine(name: &str) -> Machine {
        Machine::create(
            MachineId::new_v4(),
            MachineSpec::new(
                MachineName::parse(name).unwrap(),
                GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64),
            ),
            HostPlatform::WindowsX64,
            Timestamp::from_millis(1),
        )
        .unwrap()
    }

    /// A targeted lifecycle command resolves B even when A is selected and has
    /// a dirty config draft. The resolver never falls back to selected, so the
    /// backend call constructed by run_lifecycle_for cannot be redirected to A.
    #[test]
    fn targeted_lifecycle_resolution_ignores_dirty_selected_machine() {
        let machine_a = command_test_machine("Machine A");
        let machine_b = command_test_machine("Machine B");
        let machines = vec![machine_a.clone(), machine_b.clone()];
        let dirty_config_on_a = true;
        let resolved = resolve_lifecycle_target(
            &machines,
            Some(machine_a.id()),
            machine_b.id(),
            dirty_config_on_a,
        )
        .expect("B is an explicit command target");
        assert_eq!(resolved.machine_id, machine_b.id());
        assert_ne!(resolved.machine_id, machine_a.id());
        assert!(
            resolve_lifecycle_target(
                &machines,
                Some(machine_a.id()),
                MachineId::new_v4(),
                dirty_config_on_a,
            )
            .is_none()
        );
        // The general id resolver used by the other targeted commands follows
        // the same no-selection-fallback rule.
        assert_eq!(
            resolve_command_machine(&machines, Some(machine_a.id()), machine_b.id())
                .map(|machine| machine.id()),
            Some(machine_b.id())
        );
    }

    /// Build a keymap in startup order: GPUI Kit input defaults first, then the
    /// workbench bindings. This reproduces the real precedence problem.
    fn keymap_with_input_defaults() -> Keymap {
        let mut keymap = Keymap::new(vec![
            KeyBinding::new(
                shortcuts::FOCUS_SEARCH,
                Search,
                Some(shortcuts::INPUT_CONTEXT),
            ),
            KeyBinding::new("escape", Escape, Some(shortcuts::INPUT_CONTEXT)),
        ]);
        keymap.add_bindings(Workbench::key_bindings());
        keymap
    }

    #[test]
    /// Ctrl/Cmd+F must resolve to the workbench search action while the input is
    /// focused, not to the library's own search action. The workbench keeps an
    /// input-context duplicate so it wins the same-depth tie by registration
    /// order; the workbench-context binding covers the root-focused case.
    fn focus_search_binding_has_precedence_over_input_search() {
        let keymap = keymap_with_input_defaults();
        let context = [KeyContext::parse(shortcuts::INPUT_CONTEXT).expect("valid context")];
        let keystrokes = [Keystroke::parse(shortcuts::FOCUS_SEARCH).expect("valid shortcut")];
        let (bindings, _) = keymap.bindings_for_input(&keystrokes, &context);
        assert_eq!(
            bindings.first().map(|binding| binding.action().name()),
            Some("taovm::FocusSearch")
        );
    }

    #[test]
    /// Esc must clear the query through the workbench instead of the input-only
    /// dismiss action.
    fn close_overlay_binding_has_precedence_over_input_escape() {
        let keymap = keymap_with_input_defaults();
        let context = [KeyContext::parse(shortcuts::INPUT_CONTEXT).expect("valid context")];
        let keystrokes = [Keystroke::parse("escape").expect("valid shortcut")];
        let (bindings, _) = keymap.bindings_for_input(&keystrokes, &context);
        assert_eq!(
            bindings.first().map(|binding| binding.action().name()),
            Some("taovm::CloseOverlay")
        );
    }

    /// 按启动顺序复现真实键位表：gpui-kit 的弹层绑定先注册，工作台绑定后注册。
    fn keymap_with_library_layers() -> Keymap {
        let mut keymap = Keymap::new(vec![
            KeyBinding::new("escape", gpui_kit::base::actions::Cancel, Some("PopupMenu")),
            KeyBinding::new("escape", gpui_kit::base::actions::Cancel, Some("Popover")),
            KeyBinding::new(
                "escape",
                gpui_kit::base::actions::Cancel,
                Some("PopoverContent"),
            ),
            KeyBinding::new("escape", gpui_kit::base::actions::Cancel, Some("Dialog")),
        ]);
        keymap.add_bindings(Workbench::key_bindings());
        keymap
    }

    /// When a library layer (popup menu, popover, dialog) is the deepest context
    /// inside the workbench, the library's own `Cancel` binding matches at a
    /// deeper depth than the workbench's `CloseOverlay` binding and therefore
    /// wins. This is the intended new behavior: each layer closes itself through
    /// the library, and the workbench's context-scoped Escape only fires when no
    /// deeper layer owns the key. The old global (`None`) binding used to
    /// intercept every Escape and re-dispatch `Cancel` manually; scoping the
    /// binding to `CONTEXT_WORKBENCH` removes that interception so guest
    /// consoles receive Escape natively.
    #[test]
    fn library_layer_escape_is_handled_by_the_library_inside_the_workbench() {
        let keymap = keymap_with_library_layers();
        for layer in ["PopupMenu", "Popover", "PopoverContent", "Dialog"] {
            // Context stack is ordered lowest (root) to highest (deepest):
            // the workbench root first, then the focused library layer.
            let context = [
                KeyContext::parse(shortcuts::CONTEXT_WORKBENCH).expect("valid context"),
                KeyContext::parse(layer).expect("valid context"),
            ];
            let keystrokes = [Keystroke::parse("escape").expect("valid shortcut")];
            let (bindings, _) = keymap.bindings_for_input(&keystrokes, &context);
            assert_eq!(
                bindings.first().map(|binding| binding.action().name()),
                Some("ui::Cancel"),
                "Esc inside {layer} should be handled by the library's own Cancel binding"
            );
        }
    }

    /// With no window context on the focus stack, Escape must NOT dispatch any
    /// host action. This is the core guarantee that guest consoles receive
    /// Escape natively: a context-free binding would match at every depth,
    /// including inside DesktopView and AppsWindowView.
    #[test]
    fn escape_does_not_match_with_an_empty_context_stack() {
        let keymap = keymap_with_library_layers();
        let keystrokes = [Keystroke::parse("escape").expect("valid shortcut")];
        let (bindings, _) = keymap.bindings_for_input(&keystrokes, &[]);
        assert!(
            bindings.is_empty(),
            "no host Escape binding may match an empty context stack"
        );
    }

    /// When the workbench root owns focus (context stack contains only
    /// `CONTEXT_WORKBENCH`), Escape must still reach `CloseOverlay` so the
    /// workbench can cancel renames, close the narrow drawer, clear search, or
    /// dismiss a toast.
    #[test]
    fn escape_reaches_close_overlay_in_the_workbench_context() {
        let keymap = keymap_with_library_layers();
        let context = [KeyContext::parse(shortcuts::CONTEXT_WORKBENCH).expect("valid context")];
        let keystrokes = [Keystroke::parse("escape").expect("valid shortcut")];
        let (bindings, _) = keymap.bindings_for_input(&keystrokes, &context);
        assert_eq!(
            bindings.first().map(|binding| binding.action().name()),
            Some("taovm::CloseOverlay")
        );
    }

    /// The guest-input context must not match any host Escape binding. This
    /// pins the contract that DesktopView and AppsWindowView pass Escape
    /// straight through to the guest VM.
    #[test]
    fn escape_passes_through_in_the_guest_input_context() {
        let keymap = keymap_with_library_layers();
        let context = [KeyContext::parse(shortcuts::CONTEXT_GUEST_INPUT).expect("valid context")];
        let keystrokes = [Keystroke::parse("escape").expect("valid shortcut")];
        let (bindings, _) = keymap.bindings_for_input(&keystrokes, &context);
        assert!(
            bindings.is_empty(),
            "guest-input context must not match any host Escape binding"
        );
    }

    #[test]
    /// Dialogs and About must stay inside the 790x600 minimum window.
    fn dialogs_fit_the_minimum_window() {
        assert_eq!(dialog_width(px(790.), 470.), px(470.));
        assert_eq!(dialog_width(px(400.), 470.), px(320.));
        assert_eq!(about_scroll_height(px(600.)), px(250.));
        assert_eq!(about_scroll_height(px(700.)), px(350.));
        assert_eq!(about_scroll_height(px(200.)), px(120.));
    }
}
