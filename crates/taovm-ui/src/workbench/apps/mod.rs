// @author kongweiguang

//! P17b/P18 workbench section: guest app catalog, two launcher groups, the
//! add/manage panels and the native proxy windows.
//!
//! Boundaries that matter for review:
//!
//! * The section never reads files, starts an app or captures a screen. Every
//!   action goes through `WorkbenchBackend` application methods, which enforce
//!   the capability gate and the machine/generation routing key.
//! * Launcher tiles exist only for real catalog entries. There is no placeholder
//!   app and no demo icon: with no helper channel the section explains why it is
//!   empty and what the next step is.
//! * Closing a proxy window only closes the host window. The guest app and its
//!   unsaved content stay; reopening reuses the same window identity.
//! * Dialog proxies are opened from adapter-reported session records, never
//!   invented by the view, so a popup can never be attributed to the wrong app.

mod frame;
mod geometry;
mod icon;
mod input;
mod proxy;

use crate::{components, error::UiError};
use ::gpui::{
    AnyElement, AnyWindowHandle, AppContext as _, Context, ImageSource, InteractiveElement as _,
    IntoElement, ObjectFit, ParentElement as _, SharedString, StatefulInteractiveElement as _,
    Styled as _, StyledImage as _, Subscription, Window, div, img, px,
};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::Input,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use std::collections::HashMap;
use taovm_application::ServiceError;
use taovm_application::ServiceErrorCode;
use taovm_application::app_control::{
    AppWindowIdentity, AppWindowOutcome, AppWindowRecordStatus, AppWindowRequest,
    AppWindowRequestKind, HostWindowObservation,
};
use taovm_application::app_shortcuts::{
    HostShortcut, HostShortcutExport, HostShortcutLinkOutcome, ShortcutDispatch,
};
use taovm_application::apps::{
    AppCapability, AppsMutation, AppsOpenResult, AppsOpenStep, AppsSnapshot, AppsSort,
    AppsWindowInfo, AppsWindowInstance, AppsWindowKey, AppsWindowOwnerId, BundleId,
    CapabilityStatus, GroupKind, Limitation, MAX_LAYOUT_ENTRIES, OpenMode, StreamPhase, WindowRole,
};
use taovm_domain::{Machine, MachineId};

use super::{DetailTab, ToastKind, Workbench, WorkspacePage};

/// The picker limits selection to the remaining capacity of the target group.
/// The application layer is authoritative; this mirror only drives the hint.
const PICKER_ROWS: usize = 24;

/// A startup shortcut request waiting for the user. The error is kept beside the
/// request so a failed activation can show the real reason and retry, instead of
/// silently dropping the file the user asked to open.
pub(super) struct PendingHostShortcut {
    pub(super) shortcut: HostShortcut,
    pub(super) error: Option<UiError>,
}

impl PendingHostShortcut {
    /// Queue a parsed request. Construction is intentionally separate from
    /// dispatch: no backend call happens here, and the backend still refuses a
    /// pending (unconfirmed) dispatch.
    pub(super) fn new(shortcut: HostShortcut) -> Self {
        Self {
            shortcut,
            error: None,
        }
    }
}

/// 工作台观察一次宿主窗口时携带的会话戳。
///
/// 为什么不让管理器在收到观察时“猜当前会话”：异步打开回调可能在断线或重启后
/// 才回到主线程，只有带上窗口创建/激活当时读到的代次，管理器才能拒绝迟到回报，
/// 避免把旧窗口状态贴到新会话复用的窗口键上。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct HostWindowStamp {
    pub(super) machine_generation: Option<u64>,
    pub(super) session_generation: u64,
    pub(super) requested_by: &'static str,
    /// 由某条宿主窗口请求触发时为该请求号；本地磁贴/快捷方式/对话框为 None。
    pub(super) request_id: Option<u64>,
}

/// 一个真实存活的宿主代理窗口，连同创建时的会话戳与完整来宾窗口身份。
///
/// 为什么不再只存 `AnyWindowHandle`：窗口键只是来宾 `window_id`，重启后会复用；
/// 只按键保留宿主机句柄，会把旧窗口当成新会话的窗口并补报新状态。保存创建时的
/// 引擎代次、拥有者 pid、bundle 与角色后，幸存判断必须身份与代次同时匹配。
#[derive(Clone)]
struct HostWindowEntry {
    handle: AnyWindowHandle,
    machine_generation: Option<u64>,
    session_generation: u64,
    bundle_id: BundleId,
    owner_pid: u32,
    role: WindowRole,
}

impl HostWindowEntry {
    /// 判断这条宿主窗口是否仍对应快照里的同一条来宾窗口记录。
    fn matches_snapshot(&self, machine_generation: Option<u64>, info: &AppsWindowInfo) -> bool {
        host_window_survives_snapshot(
            self.machine_generation,
            self.owner_pid,
            &self.bundle_id,
            self.role,
            machine_generation,
            info,
        )
    }

    /// 本地打开身份比对：同一引擎代次、同一窗口号键之外的 pid/bundle/角色也必须一致。
    fn matches_identity(
        &self,
        machine_generation: Option<u64>,
        identity: &AppWindowIdentity,
    ) -> bool {
        self.machine_generation == machine_generation
            && self.owner_pid == identity.owner_pid
            && self.bundle_id.matches(&identity.bundle_id)
            && self.role == identity.role
    }
}

/// 存活宿主窗口是否需要用快照会话戳重新观察。
///
/// 为什么只看条目自身旧戳：首次选中某台机器时没有任何该机器的历史快照，
/// 若把“历史已知会话变化”作为开关，会跳过 MCP/CLI 后台建窗后重连的存活窗口，
/// 让 window_list 在新会话下只剩 null；条目自己记录的会话戳就是唯一事实源。
fn survivor_needs_session_refresh(
    entry_session_generation: u64,
    snapshot_session_generation: u64,
) -> bool {
    entry_session_generation != snapshot_session_generation
}

/// 纯规则：旧宿主窗口能否继续代表当前快照中的同一条来宾窗口。
///
/// 引擎代次变化（机器重启）时窗口键即使相同也绝不能复用；同代次下还要核对
/// 拥有者 pid、bundle 与角色，覆盖窗口号被复用但进程不同的情况。
fn host_window_survives_snapshot(
    created_machine_generation: Option<u64>,
    created_owner_pid: u32,
    created_bundle: &BundleId,
    created_role: WindowRole,
    snapshot_machine_generation: Option<u64>,
    info: &AppsWindowInfo,
) -> bool {
    created_machine_generation == snapshot_machine_generation
        && created_owner_pid == info.owner_pid
        && created_bundle.matches(&info.bundle_id)
        && created_role == info.role
}

/// 工作台视图里最多保留的控制请求条数。
///
/// 为什么还需要视图侧上限：管理器队列有界、请求会过期，但如果渲染停顿（窗口最小化、
/// 长时间阻塞），拉取仍会把请求搬进视图内存。达到上限就不再拉取，让请求在原队列里
/// 过期，而不是让视图内存无界增长。
pub(super) const MAX_PENDING_HOST_WINDOW_REQUESTS: usize = 8;

/// 有限重试的 UI 侧区间。管理器给的是 150/400/900 毫秒；这里只做防御性收敛：
/// 太短会变成连续重拉（忙等），太长会让一次短暂的仓储读失败拖住界面。
pub(super) const MIN_HOST_RETRY_DELAY_MILLIS: u64 = 50;
pub(super) const MAX_HOST_RETRY_DELAY_MILLIS: u64 = 2_000;

/// 把管理器给出的重试等待收敛到有界区间。
pub(super) fn clamp_retry_delay(delay_millis: u64) -> u64 {
    delay_millis.clamp(MIN_HOST_RETRY_DELAY_MILLIS, MAX_HOST_RETRY_DELAY_MILLIS)
}

/// 控制请求在主线程的处置方式。纯值，便于离线回归。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HostWindowAction {
    /// 显式 focus：把已有窗口置前。
    Activate,
    /// 确保存在：窗口已在，保持原状（不抢焦点）。
    Keep,
    /// 创建窗口；`activate` 只对显式 focus 为真（目前 Ensure 恒为 false）。
    Create { activate: bool },
    /// 不创建也不置前；调用方负责回报失败或跳过。
    Skip,
}

/// 工作台本地打开（磁贴/快捷方式）是否允许触碰宿主窗口。
///
/// 为什么必须显式列出而不是只看 `AppsOpenStep`：快速启动即使命中既有
/// live/closed/failed 代理而返回 `Focus`/`Attach`，其语义仍是在来宾桌面激活，
/// 不能在 UI 层重新打开或置前宿主窗口；只有“单独打开”才允许宿主窗口动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LocalOpenHostAction {
    None,
    Activate,
    Reattach,
    CreateWindow,
}

/// 根据打开方式与步骤判定 UI 宿主动作（纯规则，便于跨模式回归）。
pub(super) fn local_open_host_action(
    mode: OpenMode,
    step: &AppsOpenStep,
    live_window: bool,
) -> LocalOpenHostAction {
    if mode == OpenMode::QuickLaunch {
        return LocalOpenHostAction::None;
    }
    match step {
        AppsOpenStep::Activated { .. } => LocalOpenHostAction::None,
        AppsOpenStep::Focus { .. } => {
            if live_window {
                LocalOpenHostAction::Activate
            } else {
                LocalOpenHostAction::Reattach
            }
        }
        AppsOpenStep::Attach { .. } => {
            if live_window {
                LocalOpenHostAction::Activate
            } else {
                LocalOpenHostAction::CreateWindow
            }
        }
    }
}

/// 决定一条已取走的控制请求要做什么。
///
/// 为什么只看请求种类与窗口是否存在：**机器选择不参与**。受信请求可以为未选中
/// 的虚拟机建独立窗口，不能因此切换用户的当前机器；焦点也只由显式 `Focus` 主动
/// 切换——`Ensure` 只保证窗口存在，已存在时保持原状。
pub(super) fn host_window_action(
    kind: AppWindowRequestKind,
    exists: bool,
    status: AppWindowRecordStatus,
) -> HostWindowAction {
    if status != AppWindowRecordStatus::Dispatching {
        return HostWindowAction::Skip;
    }
    match (kind, exists) {
        (AppWindowRequestKind::Ensure, true) => HostWindowAction::Keep,
        (AppWindowRequestKind::Ensure, false) => HostWindowAction::Create { activate: false },
        (AppWindowRequestKind::Focus, true) => HostWindowAction::Activate,
        (AppWindowRequestKind::Focus, false) => HostWindowAction::Skip,
    }
}

impl Default for AppsPanel {
    /// Start with an empty thumbnail cache and no observed app windows.
    /// First render shows the quick-launch group, because that is the safe
    /// desktop-style action; "单独打开" is an explicit choice.
    fn default() -> Self {
        Self {
            snapshot: None,
            loading: false,
            error: None,
            machine: None,
            attempted: None,
            request_generation: 0,
            mode: GroupKind::QuickLaunch,
            add_open: false,
            add_kind: GroupKind::QuickLaunch,
            selected: Vec::new(),
            manage_open: false,
            details_open: false,
            windows: HashMap::new(),
            reserved_owners: HashMap::new(),
            pending_windows: Vec::new(),
            pending_activate: Vec::new(),
            icons: icon::AppIcons::default(),
            window_subscriptions: Vec::new(),
            fixture_seeded: false,
            last_shortcut: None,
            last_link: None,
            pending_host_requests: Vec::new(),
            host_request_pull_in_flight: false,
            host_request_retry_scheduled: false,
        }
    }
}

/// View state for the app section. It holds no backend handle: the workbench
/// owns that, which keeps one composition point.
pub(super) struct AppsPanel {
    snapshot: Option<AppsSnapshot>,
    loading: bool,
    error: Option<UiError>,
    /// Machine the snapshot belongs to; a selection change invalidates it.
    machine: Option<MachineId>,
    /// Guards against a slow response overwriting a newer request.
    request_generation: u64,
    /// Which launcher group the grid represents; the segmented control sets it.
    mode: GroupKind,
    add_open: bool,
    add_kind: GroupKind,
    selected: Vec<BundleId>,
    manage_open: bool,
    /// Per-selection disclosure for the backend capability report.
    details_open: bool,
    /// Last (machine, generation) an automatic request was made for. It prevents a
    /// failing backend from being retried on every frame; the user can still
    /// refresh explicitly or switch machines.
    attempted: Option<(MachineId, Option<u64>)>,
    /// Proxy windows keyed by machine *and* session window key. The window key is
    /// unique only inside one guest session, so a bare key would collide between
    /// two machines; each entry also keeps the creation session and guest identity.
    windows: HashMap<(MachineId, AppsWindowKey), HostWindowEntry>,
    /// 工作台发起 Reattach 时先领取、待随后创建宿主窗口沿用的所有权。
    /// 受控重附着与窗口创建因此共用同一份所有权，不会互相误判为新实例。
    reserved_owners: HashMap<(MachineId, AppsWindowKey), AppsWindowOwnerId>,
    /// Main/dialog proxies that must be created on the next render, because a
    /// background callback has no `Window` to open one with.
    pending_windows: Vec<(MachineId, AppsWindowKey)>,
    /// Existing host windows that must be raised on the next render.
    pending_activate: Vec<(MachineId, AppsWindowKey)>,
    /// Thumbnails for the selected machine's pinned apps. This owns the CPU
    /// images and retires their texture IDs after replacement.
    pub(super) icons: icon::AppIcons,
    /// Subscriptions from proxy windows. A proxy that adopts a dialog or retires
    /// a stream notifies the workbench so the host window set follows the
    /// session; without this a dialog would stay invisible.
    window_subscriptions: Vec<Subscription>,
    /// Whether the fixture catalog was seeded automatically for this machine. A
    /// stopped debug machine has no guest to ask; the fixture fills its synthetic
    /// catalog once so "添加应用" is usable without hiding the stopped state.
    fixture_seeded: bool,
    /// Last explicit shortcut export for this machine. Only a display path is
    /// kept; the descriptor itself is already on disk and is never auto-opened.
    last_shortcut: Option<HostShortcutExport>,
    /// Last Windows `.lnk` path created for this machine, if the platform
    /// exporter succeeded. The view never guesses this path.
    last_link: Option<String>,
    /// P19d：MCP/CLI 经控制通道请求的宿主窗口展示/聚焦。
    ///
    /// 为什么不直接创建窗口：只有 `Window` 能打开原生窗口，而这些请求来自控制
    /// 宿主线程。先入这个队列，再由 `render → flush_app_proxy_windows` 在主线程
    /// 消费；请求已携带管理器在交接点确认过的权威窗口身份，不需要面板快照。
    pub(super) pending_host_requests: Vec<AppWindowRequest>,
    /// 一次拉取在途：唤醒只表示“回去看看”，不能让同一批请求被拉两次。
    pub(super) host_request_pull_in_flight: bool,
    /// 已有一次有限重试定时器在等；重试提示最多安排一个，不建立周期轮询。
    pub(super) host_request_retry_scheduled: bool,
}

impl Workbench {
    /// On selection change retire panel images. Proxy windows keep their own frame caches.
    pub(super) fn reset_apps_panel(&mut self) {
        self.apps.snapshot = None;
        self.apps.icons.clear();
        self.apps.loading = false;
        self.apps.error = None;
        self.apps.machine = None;
        self.apps.attempted = None;
        self.apps.fixture_seeded = false;
        self.apps.add_open = false;
        self.apps.manage_open = false;
        self.apps.details_open = false;
        self.apps.selected.clear();
        // pending_windows/pending_activate 均按 (machine, key) 划分；切机时保留
        // 其他机器的待建/待置前意图，不能因重置面板把它们一起丢掉。
        self.apps.last_shortcut = None;
        self.apps.last_link = None;
        self.apps.request_generation = self.apps.request_generation.wrapping_add(1);
    }

    /// Load or refresh the section for the selected machine.
    ///
    /// Called from the render pass: a machine selection change or a new engine
    /// generation invalidates the snapshot immediately, and the spawn is guarded
    /// by `loading` so render cannot start a request storm.
    fn ensure_apps_loaded(&mut self, machine: &Machine, cx: &mut Context<Self>) {
        let id = machine.id();
        let generation = machine.session_generation();
        let stale = self.apps.snapshot.as_ref().is_none_or(|snapshot| {
            snapshot.machine != id || snapshot.machine_generation != generation
        });
        let already_attempted = self.apps.attempted == Some((id, generation));
        if stale && !self.apps.loading && !already_attempted {
            self.apps.machine = Some(id);
            self.load_apps(id, generation, cx);
        }
    }

    /// Whether a response still belongs to the selected machine's current request.
    /// Applying an older machine's snapshot would show the wrong launcher.
    fn apps_response_is_current(&self, request: u64) -> bool {
        self.apps.request_generation == request
    }

    /// Read one snapshot on the background executor.
    fn load_apps(&mut self, id: MachineId, generation: Option<u64>, cx: &mut Context<Self>) {
        self.apps.loading = true;
        self.apps.error = None;
        self.apps.attempted = Some((id, generation));
        self.apps.request_generation = self.apps.request_generation.wrapping_add(1);
        let request = self.apps.request_generation;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.apps_snapshot(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.apps.request_generation != request {
                    return;
                }
                this.apps.loading = false;
                this.apply_apps_result(result, cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// Refresh the catalog explicitly (user action).
    fn refresh_apps(&mut self, id: MachineId, generation: Option<u64>, cx: &mut Context<Self>) {
        if self.apps.loading {
            return;
        }
        self.apps.loading = true;
        self.apps.error = None;
        self.apps.attempted = Some((id, generation));
        self.apps.request_generation = self.apps.request_generation.wrapping_add(1);
        let request = self.apps.request_generation;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.apps_refresh(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.apps.request_generation != request {
                    return;
                }
                this.apps.loading = false;
                this.apply_apps_result(result, cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// Store a snapshot, decode icons once, plan deferred windows and close host
    /// windows whose record no longer exists (for example after a generation
    /// change, where reusing the window would show stale content as live).
    fn apply_apps_result(
        &mut self,
        result: Result<AppsSnapshot, ServiceError>,
        cx: &mut Context<Self>,
    ) {
        self.apply_apps_result_mode(result, true, cx);
    }

    /// 刷新工作台缩略图与窗口清单。快速启动的快照更新可禁止自动排入对话框窗口。
    fn apply_apps_result_mode(
        &mut self,
        result: Result<AppsSnapshot, ServiceError>,
        auto_open_dialogs: bool,
        cx: &mut Context<Self>,
    ) {
        match result {
            Ok(snapshot) => {
                let snapshot_machine = snapshot.machine;
                let snapshot_machine_generation = snapshot.machine_generation;
                let snapshot_session_generation = snapshot.session_generation;
                let snapshot_stamp = HostWindowStamp {
                    machine_generation: snapshot.machine_generation,
                    session_generation: snapshot.session_generation,
                    requested_by: "工作台",
                    request_id: None,
                };
                self.apps.machine = Some(snapshot.machine);
                icon::update_app_icons(
                    &mut self.apps.icons,
                    &snapshot,
                    self.apps.snapshot.as_ref(),
                );
                // 清理本机不再对应真实来宾窗口的宿主窗口：代理记录消失、句柄已死、
                // 引擎代次改变（重启）或 pid/bundle/角色不一致都必须关闭；不能只看
                // 窗口键是否仍在快照里，因为重启后同号窗口会被复用。
                let stale: Vec<((MachineId, AppsWindowKey), HostWindowEntry)> = self
                    .apps
                    .windows
                    .iter()
                    .filter(|((machine, key), entry)| {
                        *machine == snapshot_machine
                            && (!super::dialogs::window_exists(cx, entry.handle)
                                || !snapshot.window(*key).is_some_and(|info| {
                                    entry.matches_snapshot(snapshot.machine_generation, info)
                                }))
                    })
                    .map(|(key, entry)| (*key, entry.clone()))
                    .collect();
                for (key, entry) in stale {
                    self.apps.windows.remove(&key);
                    self.retire_proxy_window(
                        key.0,
                        key.1,
                        entry.machine_generation,
                        entry.session_generation,
                        entry.handle,
                        cx,
                    );
                }
                // 助手重连保留真实宿主窗口但推高会话代次：以每个存活条目自身的
                // 旧会话戳对比当前快照（单一事实源），不依赖是否曾见过这台机器。
                // 因此即使某台机器由 MCP/CLI 首次在后台建窗、用户从未选中过它，
                // 第一次看到新会话快照时也会更新条目并按新会话戳补报真实 Presented；
                // 机器重启导致的旧窗口已在上一步关闭，不会进入此列表。
                let mut survivors: Vec<(MachineId, AppsWindowKey)> = Vec::new();
                for ((machine, key), entry) in self.apps.windows.iter_mut() {
                    if *machine == snapshot_machine
                        && super::dialogs::window_exists(cx, entry.handle)
                        && snapshot.window(*key).is_some_and(|info| {
                            entry.matches_snapshot(snapshot.machine_generation, info)
                        })
                        && survivor_needs_session_refresh(
                            entry.session_generation,
                            snapshot.session_generation,
                        )
                    {
                        entry.session_generation = snapshot.session_generation;
                        survivors.push((*machine, *key));
                    }
                }
                // Dialog proxies are opened from adapter records only. Main
                // windows are opened by the explicit gesture.
                for window in &snapshot.windows {
                    let entry = (snapshot.machine, window.key);
                    let existing_live = self.apps.windows.get(&entry).is_some_and(|host| {
                        super::dialogs::window_exists(cx, host.handle)
                            && host.matches_snapshot(snapshot.machine_generation, window)
                    });
                    // Only a live dialog is opened automatically. A dialog the user
                    // closed stays closed, and a failed one keeps its reason.
                    if auto_open_dialogs
                        && window.role == WindowRole::Dialog
                        && matches!(
                            window.phase,
                            StreamPhase::AwaitingFirstFrame | StreamPhase::Streaming
                        )
                        && !existing_live
                        && !self.apps.pending_windows.contains(&entry)
                    {
                        self.apps.pending_windows.push(entry);
                    }
                }
                // A fixture on a stopped debug machine has no guest to ask for a
                // catalog. Seed its synthetic catalog once, but keep the snapshot's
                // `machine_generation: None` so nothing claims the machine runs.
                let seed_machine = snapshot.machine;
                let seed_generation = snapshot.machine_generation;
                let seed = snapshot.adapter.is_fixture()
                    && snapshot.entries.is_empty()
                    && !self.apps.fixture_seeded
                    && !self.apps.loading;
                self.apps.snapshot = Some(snapshot);
                self.apps.error = None;
                // 面板快照也推进整台机器所有代理窗口的会话代次（含系统自动重连
                // 后尚未自己刷新快照的窗口），使其后续关闭/输入/帧轮询使用新守护。
                self.sync_proxy_session_generation(
                    snapshot_machine,
                    snapshot_machine_generation,
                    snapshot_session_generation,
                    None,
                    cx,
                );
                for (machine, key) in survivors {
                    let _ = self.report_observed_host_window(
                        machine,
                        snapshot_stamp,
                        key,
                        AppWindowOutcome::Presented,
                        cx,
                    );
                }
                if seed {
                    self.apps.fixture_seeded = true;
                    self.refresh_apps(seed_machine, seed_generation, cx);
                }
            }
            Err(error) => {
                self.apps.error = Some(error.into());
            }
        }
    }

    /// Apply a launcher mutation result. The snapshot inside the mutation is the
    /// authoritative post-change state, so the UI does not guess counts.
    fn apply_apps_mutation(
        &mut self,
        result: Result<AppsMutation, ServiceError>,
        toast: Option<SharedString>,
        cx: &mut Context<Self>,
    ) {
        match result {
            Ok(mutation) => {
                if let Some(message) = toast {
                    self.show_toast(message, ToastKind::Success, cx);
                }
                self.apply_apps_result(Ok(mutation.snapshot), cx);
            }
            Err(error) => {
                self.apps.loading = false;
                self.apps.error = Some(error.into());
            }
        }
        cx.notify();
    }

    /// Dispatch one open gesture. The result is applied asynchronously; a window
    /// instruction is queued for the next render because a background callback
    /// cannot create a native window.
    fn apps_open_gesture(&mut self, bundle: BundleId, kind: GroupKind, cx: &mut Context<Self>) {
        let Some(id) = self.apps.machine else {
            return;
        };
        let mode = open_mode(kind);
        self.apps.error = None;
        let request = self.apps.request_generation;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(
                    async move { backend.apps_open(id, bundle.as_str().to_owned(), mode) },
                )
                .await;
            let _ = this.update(cx, |this, cx| {
                if !this.apps_response_is_current(request) {
                    return;
                }
                match result {
                    Ok(outcome) => this.apply_apps_open(outcome, mode, cx),
                    Err(error) => {
                        this.apps.error = Some(error.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Activate a shortcut only after the user clicked the banner button.
    ///
    /// This method is the sole call site for `apps_activate_shortcut`. Startup
    /// only stored the parsed request, and the backend refuses a pending dispatch,
    /// so the confirmation cannot be skipped by a future automatic caller.
    pub(super) fn confirm_pending_shortcut(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(mut pending) = self.pending_shortcut.take() else {
            return;
        };
        let machine = pending.shortcut.machine();
        if !self
            .machines
            .iter()
            .any(|candidate| candidate.id() == machine)
        {
            pending.error = Some(UiError::new(
                "TAOVM_APP_NOT_FOUND",
                "快捷方式指向的虚拟机不在本机记录中",
                Some("删除这个快捷方式，或重新导出当前机器的入口"),
            ));
            self.pending_shortcut = Some(pending);
            cx.notify();
            return;
        }
        if !self.select_machine(machine, window, cx) {
            // A dirty configuration draft blocks selection; keep the request so
            // the user can save, discard, and confirm again.
            self.pending_shortcut = Some(pending);
            return;
        }
        self.page = WorkspacePage::Machines;
        self.tab = DetailTab::Overview;
        self.apps.machine = Some(machine);
        // Hold the section's loading flag while the activation runs. Selecting
        // the machine would otherwise start a catalog load, bump the request
        // generation and race the activation snapshot; the activation itself
        // returns the authoritative snapshot.
        self.apps.loading = true;
        self.apps.error = None;
        let backend = self.backend.clone();
        let mode = pending.shortcut.mode();
        let shortcut = pending.shortcut.clone();
        let restore = pending.shortcut;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    // The backend recovers its poisoned service lock and resumes
                    // the panic. Catch it here as well so the view clears its
                    // loading flag and can show the reconnect reason instead of
                    // leaving the section stuck.
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        backend.apps_activate_shortcut(shortcut, ShortcutDispatch::Confirmed)
                    }))
                    .unwrap_or_else(|_| {
                        Err(ServiceError::new(
                            ServiceErrorCode::Internal,
                            "应用操作异常终止；会话已作废，请重新连接应用助手",
                        ))
                    })
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                // Do not gate on the app snapshot request generation: selecting
                // the machine starts a catalog load, and that load legitimately
                // bumps the generation while the activation is in flight. The
                // machine key is the routing authority here; applying a result
                // for another machine would open the wrong window.
                if this.apps.machine != Some(machine) {
                    return;
                }
                match result {
                    Ok(outcome) => {
                        this.apps.loading = false;
                        this.apps.error = None;
                        this.apply_apps_open(outcome, mode, cx);
                        // The banner slot is free again: show the next queued request
                        // (if any) without waiting for another wake. A failed
                        // activation kept the banner, so `should_pull` refuses.
                        this.pull_pending_handoff(cx);
                    }
                    Err(error) => {
                        this.apps.loading = false;
                        let mut pending = PendingHostShortcut::new(restore);
                        pending.error = Some(error.into());
                        this.pending_shortcut = Some(pending);
                        // A panic can have invalidated the guest session. Re-read
                        // the snapshot so the panel closes stale proxy records and
                        // shows the reconnect reason instead of the old windows.
                        this.refresh_apps_snapshot(machine, cx);
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    /// Dismiss a startup shortcut request without calling the backend. The file
    /// stays on disk; cancelling only declines this activation.
    pub(super) fn cancel_pending_shortcut(&mut self, cx: &mut Context<Self>) {
        if self.pending_shortcut.take().is_some() {
            self.show_toast("已取消快捷方式请求；文件不会被删除", ToastKind::Info, cx);
            // Show the next queued request now that the banner slot is free.
            self.pull_pending_handoff(cx);
            cx.notify();
        }
    }

    /// Render the cold-start confirmation banner. It is fixed above the page
    /// scroll area so the request and its reason cannot scroll out of view.
    pub(super) fn render_pending_shortcut(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let pending = self.pending_shortcut.as_ref()?;
        let machine_name = self
            .machines
            .iter()
            .find(|machine| machine.id() == pending.shortcut.machine())
            .map(|machine| machine.name().as_str().to_owned())
            .unwrap_or_else(|| "虚拟机记录不存在".to_owned());
        let title = format!(
            "快捷方式请求：{} — {}",
            pending.shortcut.label(),
            machine_name
        );
        let detail = format!(
            "{} · 冷启动不会自动打开应用；确认后仍会检查虚拟机运行代次、应用能力与来宾授权。",
            pending.shortcut.mode().label()
        );
        let mut banner = v_flex()
            .gap_1()
            .p_3()
            .rounded(px(8.))
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().group_box)
            .child(
                div()
                    .text_size(px(12.5))
                    .font_semibold()
                    .text_color(cx.theme().foreground)
                    .child(title),
            )
            .child(text_line(cx, &detail, components::TEXT_CAPTION));
        if let Some(error) = pending.error.as_ref() {
            banner = banner.child(components::notice_panel(
                cx,
                error.message.clone(),
                error
                    .hint
                    .clone()
                    .unwrap_or_else(|| SharedString::from("取消请求，或启动虚拟机后重试")),
            ));
        }
        Some(
            banner
                .child(
                    h_flex()
                        .gap_2()
                        .pt_1()
                        .child(
                            Button::new("shortcut-confirm")
                                .primary()
                                .small()
                                .label("打开应用")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.confirm_pending_shortcut(window, cx);
                                })),
                        )
                        .child(
                            Button::new("shortcut-cancel")
                                .ghost()
                                .small()
                                .label("取消")
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.cancel_pending_shortcut(cx);
                                })),
                        ),
                )
                .into_any_element(),
        )
    }

    /// Export one pinned app explicitly. The result path is kept for the manage
    /// panel; the descriptor is never opened automatically and never contains a
    /// command, path or argument.
    fn export_app_shortcut(&mut self, kind: GroupKind, bundle: BundleId, cx: &mut Context<Self>) {
        let Some(id) = self.apps.machine else {
            return;
        };
        let mode = open_mode(kind);
        let bundle = bundle.as_str().to_owned();
        let request = self.apps.request_generation;
        let backend = self.backend.clone();
        let links = self.shortcut_links.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    let export = backend.apps_export_shortcut(id, bundle, mode)?;
                    // The platform call opens the confirmed-directory picker and
                    // may be canceled; a `.lnk` failure must not hide the already
                    // created descriptor path. The exporter starts its own worker
                    // and notifies through an async channel, so the view awaits
                    // without blocking a GPUI executor worker.
                    let (sender, receiver) = async_channel::bounded(1);
                    let start = links.export_link_async(
                        &export.shortcut,
                        &export.data_root,
                        &export.path,
                        Box::new(move |result| {
                            let _ = sender.send_blocking(result);
                        }),
                    );
                    let link = match start {
                        Ok(()) => receiver.recv().await.map_err(|_| {
                            ServiceError::new(
                                ServiceErrorCode::Internal,
                                "快捷方式导出线程未返回结果",
                            )
                        })?,
                        Err(error) => Err(error),
                    };
                    Ok::<_, ServiceError>((export, link))
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if !this.apps_response_is_current(request) {
                    return;
                }
                match result {
                    Ok((export, link)) => {
                        let created = export.created;
                        this.apps.last_shortcut = Some(export);
                        this.apps.last_link = None;
                        this.apps.error = None;
                        let (message, kind) = match link {
                            Ok(HostShortcutLinkOutcome::Created { path }) => {
                                this.apps.last_link = Some(path.clone());
                                (
                                    format!("已导出 Windows 快捷方式：{path}"),
                                    ToastKind::Success,
                                )
                            }
                            Ok(HostShortcutLinkOutcome::Canceled) => (
                                if created {
                                    "已导出描述文件；已取消 .lnk 导出".to_owned()
                                } else {
                                    "描述文件已存在且未覆盖；已取消 .lnk 导出".to_owned()
                                },
                                ToastKind::Info,
                            ),
                            Ok(HostShortcutLinkOutcome::Unsupported { reason }) => {
                                (format!("已导出描述文件；{reason}"), ToastKind::Info)
                            }
                            Err(error) => {
                                this.apps.error = Some(error.into());
                                (
                                    "已导出描述文件；Windows 快捷方式创建失败，未覆盖任何文件"
                                        .to_owned(),
                                    ToastKind::Info,
                                )
                            }
                        };
                        this.show_toast(message, kind, cx);
                    }
                    Err(error) => {
                        this.apps.error = Some(error.into());
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    /// Re-read the app snapshot after a proxy changed the session. Used only for
    /// the machine currently shown; a proxy for another machine must not clobber
    /// the panel. The request generation is not bumped, so an in-flight launcher
    /// mutation still applies its own result.
    fn refresh_apps_snapshot(&mut self, machine: MachineId, cx: &mut Context<Self>) {
        if self.apps.machine != Some(machine) {
            return;
        }
        let request = self.apps.request_generation;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.apps_snapshot(machine) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if !this.apps_response_is_current(request) || this.apps.machine != Some(machine) {
                    return;
                }
                this.apply_apps_result(result, cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// Apply one open result: the window step is queued, the snapshot update is
    /// immediate. Every branch states what happened in the guest; no branch claims
    /// that a frame or a capture started.
    fn apply_apps_open(&mut self, outcome: AppsOpenResult, mode: OpenMode, cx: &mut Context<Self>) {
        let notice = if mode == OpenMode::QuickLaunch {
            // 快速启动即使后端返回 Focus/Attach，也不声称已置前/附着宿主窗口。
            "已在虚拟机桌面中打开应用；快速启动不会打开或置前独立窗口".to_owned()
        } else {
            outcome
                .notice
                .clone()
                .unwrap_or_else(|| match &outcome.step {
                    AppsOpenStep::Focus { .. } => "已聚焦现有应用窗口".to_owned(),
                    AppsOpenStep::Attach { launched, .. } => {
                        if *launched {
                            "已在来宾中启动应用并附着窗口".to_owned()
                        } else {
                            "已复用来宾中已有的应用窗口".to_owned()
                        }
                    }
                    AppsOpenStep::Activated { .. } => {
                        "已在虚拟机桌面中打开应用；独立窗口需要选择“单独打开”".to_owned()
                    }
                })
        };
        let stamp = HostWindowStamp {
            machine_generation: outcome.snapshot.machine_generation,
            session_generation: outcome.snapshot.session_generation,
            requested_by: "工作台",
            request_id: None,
        };
        let snapshot = &outcome.snapshot;
        let live_window = |this: &Self, key: AppsWindowKey| {
            snapshot.window(key).is_some_and(|info| {
                this.apps
                    .windows
                    .get(&(snapshot.machine, key))
                    .is_some_and(|host| {
                        super::dialogs::window_exists(cx, host.handle)
                            && host.matches_snapshot(snapshot.machine_generation, info)
                    })
            })
        };
        let mut reattach = None;
        let mut observed_existing = Vec::new();
        let step_key = match &outcome.step {
            AppsOpenStep::Focus { key } | AppsOpenStep::Attach { key, .. } => Some(*key),
            AppsOpenStep::Activated { .. } => None,
        };
        if let Some(key) = step_key {
            let entry = (outcome.snapshot.machine, key);
            let live = live_window(self, key);
            match local_open_host_action(mode, &outcome.step, live) {
                LocalOpenHostAction::None => {}
                LocalOpenHostAction::Activate => {
                    self.apps.pending_activate.push(entry);
                    observed_existing.push(entry);
                }
                LocalOpenHostAction::Reattach => {
                    // 仅独立窗口模式：会话记录仍在但宿主窗口已消失时重新附着。
                    // 先领取新所有权并作为随后新窗口的所有权，旧窗口的迟到回调
                    // 与关闭会被唯一所有权表拒绝；受控 Reattach 也带同一所有权。
                    let owner = AppsWindowOwnerId::generate();
                    match self.backend.apps_claim_window_owner(entry.0, key, owner) {
                        Ok(()) => {
                            if let Some(info) = snapshot.window(key) {
                                let expected = AppsWindowInstance::from_window_info(info);
                                self.apps.reserved_owners.insert(entry, owner);
                                reattach = Some((
                                    entry.0,
                                    key,
                                    owner,
                                    expected,
                                    stamp.machine_generation,
                                    stamp.session_generation,
                                ));
                            }
                        }
                        Err(error) => {
                            self.apps.error = Some(error.into());
                        }
                    }
                }
                LocalOpenHostAction::CreateWindow => {
                    if !self.apps.pending_windows.contains(&entry) {
                        // 死句柄或身份不匹配的旧条目不能阻断重开：仍排队新建。
                        self.apps.pending_windows.push(entry);
                    }
                }
            }
        }
        let snapshot = outcome.snapshot;
        self.apply_apps_result_mode(Ok(snapshot), mode == OpenMode::DetachedWindow, cx);
        // 本地手势复用已有窗口时没有新的 GPUI 创建回调，但窗口句柄确实存在；
        // 用同一次权威快照的会话戳补报真实状态，让展示请求不必靠猜测结算。
        for (machine, key) in observed_existing {
            let _ = self.report_observed_host_window(
                machine,
                stamp,
                key,
                AppWindowOutcome::Presented,
                cx,
            );
        }
        self.show_toast(notice, ToastKind::Info, cx);
        if let Some((machine, key, owner, expected, machine_generation, session_generation)) =
            reattach
        {
            self.dispatch_reattach_command(
                machine,
                key,
                owner,
                machine_generation,
                session_generation,
                expected,
                true,
                Some("窗口记录仍在，宿主窗口已关闭；正在重新附着".into()),
                cx,
            );
        }
    }

    /// 以作业领取的所有权派发受控 Reattach，成功后复用同一所有权创建新窗口。
    #[allow(clippy::too_many_arguments)]
    fn dispatch_reattach_command(
        &mut self,
        machine: MachineId,
        key: AppsWindowKey,
        owner: AppsWindowOwnerId,
        machine_generation: Option<u64>,
        session_generation: u64,
        expected: AppsWindowInstance,
        open_after: bool,
        notice: Option<SharedString>,
        cx: &mut Context<Self>,
    ) {
        let request = self.apps.request_generation;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    backend.apps_window_command_owned(
                        machine,
                        machine_generation,
                        session_generation,
                        owner,
                        expected,
                        taovm_application::apps::AppsWindowCommand::Reattach,
                    )
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if !this.apps_response_is_current(request) {
                    return;
                }
                match result {
                    Ok(snapshot) => {
                        let should_open = open_after
                            && snapshot.window(key).is_some_and(|window| {
                                matches!(
                                    window.phase,
                                    StreamPhase::AwaitingFirstFrame | StreamPhase::Streaming
                                )
                            });
                        this.apply_apps_result(Ok(snapshot), cx);
                        if should_open {
                            let entry = (machine, key);
                            if !this.apps.pending_windows.contains(&entry) {
                                this.apps.pending_windows.push(entry);
                            }
                        } else if this.apps.reserved_owners.get(&(machine, key)) == Some(&owner) {
                            this.apps.reserved_owners.remove(&(machine, key));
                        }
                        if let Some(notice) = notice {
                            this.show_toast(notice, ToastKind::Info, cx);
                        }
                    }
                    Err(error) => {
                        if this.apps.reserved_owners.get(&(machine, key)) == Some(&owner) {
                            this.apps.reserved_owners.remove(&(machine, key));
                        }
                        this.apps.error = Some(error.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Create or raise queued proxy windows. Runs from `render`, but the actual
    /// window creation is deferred to after the frame: opening a native window
    /// while painting is avoidable, and a dialog that arrives in the same
    /// snapshot as its parent still opens on the next scheduler turn.
    ///
    /// P19d/P19e 的控制请求在同一处消费：它们来自 MCP/CLI，但“窗口已出现”只能在
    /// 这里被证明。自己手势排队的窗口先建立，控制请求后处理，避免同一窗口被
    /// 重复创建两次。
    pub(super) fn flush_app_proxy_windows(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // 清理死亡句柄不再依赖“正好有 pending/activate/request”：窗口被系统关闭
        // 或实体回收后下一次渲染也要释放映射，否则对话框/重开会因死键被阻断。
        self.prune_dead_host_windows(cx);
        let pending = std::mem::take(&mut self.apps.pending_windows);
        let current_machine = self.apps.snapshot.as_ref().map(|snapshot| snapshot.machine);
        let mut ready = Vec::new();
        for entry in pending {
            if current_machine == Some(entry.0) {
                ready.push(entry);
            } else {
                // 切机时保留其他机器的待建窗口，切回该机器后再由真实快照打开。
                self.apps.pending_windows.push(entry);
            }
        }
        let activate = std::mem::take(&mut self.apps.pending_activate);
        let requests = std::mem::take(&mut self.apps.pending_host_requests);
        if ready.is_empty() && activate.is_empty() && requests.is_empty() {
            return;
        }
        let weak = cx.entity().downgrade();
        window.defer(cx, move |window, cx| {
            let Some(entity) = weak.upgrade() else {
                return;
            };
            entity.update(cx, |this, cx| {
                this.prune_dead_host_windows(cx);
                for (machine, key) in ready {
                    this.open_app_proxy(machine, key, window, cx);
                }
                for entry in activate {
                    if let Some(host) = this.apps.windows.get(&entry)
                        && super::dialogs::window_exists(cx, host.handle)
                    {
                        let _ = host
                            .handle
                            .update(cx, |_, window, _| window.activate_window());
                    }
                }
                for request in requests {
                    this.fulfill_host_window_request(request, window, cx);
                }
                // 消费后补拉一次：若上一次因视图队列已满而跳过拉取，队列里可能还
                // 有已入队但未唤醒的请求；队列空时这次只是一次空读，不会循环。
                this.pull_host_window_requests(cx);
            });
        });
    }

    /// 移除已经不在 GPUI 窗口表中的宿主代理条目，并同步清除其当前会话展示记录。
    ///
    /// 为什么必须有独立清理入口：`on_window_should_close` 与按钮关闭只是部分路径，
    /// 实体回收/系统销毁可能在没有任何待处理请求时发生；不清理会让 `window_list`
    /// 保留旧的 presented，也会让对话框自动打开误以为宿主窗口仍在。
    fn prune_dead_host_windows(&mut self, cx: &Context<Self>) {
        let dead: Vec<((MachineId, AppsWindowKey), HostWindowEntry)> = self
            .apps
            .windows
            .iter()
            .filter(|(_, entry)| !super::dialogs::window_exists(cx, entry.handle))
            .map(|(key, entry)| (*key, entry.clone()))
            .collect();
        for (key, entry) in dead {
            self.apps.windows.remove(&key);
            self.clear_host_window_record(
                key.0,
                entry.machine_generation,
                entry.session_generation,
                key.1,
            );
        }
    }

    /// 程序化销毁一条宿主代理窗口：同步移除图集项、撤销本地授权与展示记录，再把带原
    /// 代次/实例身份的远程 Close 只异步派发一次。视图 owner 的幂等闸保证
    /// 这里的按钮/钩子/程序化销毁与后续析构不会重复调用后端，也不阻塞 UI。
    fn retire_proxy_window(
        &mut self,
        machine: MachineId,
        key: AppsWindowKey,
        machine_generation: Option<u64>,
        session_generation: u64,
        handle: AnyWindowHandle,
        cx: &mut Context<Self>,
    ) {
        if super::dialogs::window_exists(cx, handle) {
            let closed = handle
                .downcast::<proxy::AppsWindowView>()
                .is_some_and(|view| {
                    view.update(cx, |view, window, cx| {
                        view.close_retaining(window, cx);
                        window.remove_window();
                    })
                    .is_ok()
                });
            if closed {
                return;
            }
        }
        self.clear_host_window_record(machine, machine_generation, session_generation, key);
        if super::dialogs::window_exists(cx, handle) {
            let _ = handle.update(cx, |_, window, _| window.remove_window());
        }
    }

    /// 清除管理器里某条真实宿主窗口的展示记录；窗口销毁后旧 presented 不应残留。
    fn clear_host_window_record(
        &mut self,
        machine: MachineId,
        machine_generation: Option<u64>,
        session_generation: u64,
        key: AppsWindowKey,
    ) {
        if let Err(error) = self.backend.apps_forget_host_window(
            machine,
            machine_generation,
            session_generation,
            key,
        ) {
            self.apps.error = Some(error.into());
        }
    }

    /// 在主线程完成一条控制请求，并把真实结果回报给管理器。
    ///
    /// 权威窗口身份由管理器在交接点写入请求（独立审查的阻断缺陷就是视图拿
    /// 缓存快照判定新键）；这里只用请求自带的身份创建窗口，不再读面板快照。
    /// 创建前用管理器的内存记录再核对一次状态，确保用户接管/全部撤销/过期后
    /// 不会再弹出一个已停止的窗口。
    fn host_request_status(
        &self,
        machine: MachineId,
        request_id: u64,
    ) -> Option<AppWindowRecordStatus> {
        self.backend
            .apps_host_window_records(machine)
            .ok()?
            .into_iter()
            .find(|record| record.id == request_id)
            .map(|record| record.status)
    }

    fn fulfill_host_window_request(
        &mut self,
        request: AppWindowRequest,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let entry = (request.machine, request.key());
        // 记录状态是管理器的事实：已被停止/过期/失败的请求不得再执行。
        let status = match self.host_request_status(request.machine, request.id) {
            Some(AppWindowRecordStatus::Dispatching) => AppWindowRecordStatus::Dispatching,
            Some(AppWindowRecordStatus::Cancelled) | Some(AppWindowRecordStatus::Expired) => {
                self.show_toast(
                    "窗口请求已在展示前被停止或过期；不会打开新窗口",
                    ToastKind::Info,
                    cx,
                );
                cx.notify();
                return;
            }
            Some(_) => {
                // 已完成/失败：没有可执行的工作，也不能伪造回报。
                return;
            }
            None => {
                self.report_host_window(
                    request.id,
                    AppWindowOutcome::failed("请求记录已不可用；窗口未创建"),
                    cx,
                );
                return;
            }
        };
        let live = self
            .apps
            .windows
            .get(&entry)
            .filter(|host| {
                super::dialogs::window_exists(cx, host.handle)
                    && host.matches_identity(request.machine_generation, &request.identity)
            })
            .map(|host| host.handle);
        if live.is_some()
            && let Some(host) = self.apps.windows.get_mut(&entry)
        {
            // Keep/Activate 复用了真实已有窗口：条目也要跟上请求的当前会话戳，
            // 否则后续关闭或死句柄清理仍拿旧会话戳，管理器会拒绝清除新会话记录。
            host.session_generation = request.session_generation;
        }
        match host_window_action(request.kind, live.is_some(), status) {
            HostWindowAction::Skip => {
                // 显式 focus 却找不到窗口：回报失败，让控制请求得到明确答案。
                // 不会为了“聚焦”新建窗口，也不会回退成启动。
                self.report_host_window(
                    request.id,
                    AppWindowOutcome::failed(
                        "宿主窗口不在工作台会话中；先用 app_attach 或 app_launch 展示窗口",
                    ),
                    cx,
                );
            }
            HostWindowAction::Activate => {
                // 真正置前之前再核对一次请求仍有效；即使接管恰好在核对后发生，
                // Focus 记录也会被接管结算为 cancelled，迟到的 Focused 不会覆盖。
                if self.host_request_status(request.machine, request.id)
                    != Some(AppWindowRecordStatus::Dispatching)
                {
                    return;
                }
                if let Some(handle) = live {
                    let _ = handle.update(cx, |_, window, _| window.activate_window());
                }
                self.report_host_window(request.id, AppWindowOutcome::Focused, cx);
            }
            HostWindowAction::Keep => {
                // 窗口已在：只确认“已展示”，不把它置前，不抢用户当前焦点。
                // 需要置前时由调用方显式 `window_focus`。
                self.report_host_window(request.id, AppWindowOutcome::Presented, cx);
            }
            HostWindowAction::Create { activate } => {
                if self.host_request_status(request.machine, request.id)
                    != Some(AppWindowRecordStatus::Dispatching)
                {
                    return;
                }
                let stamp = HostWindowStamp {
                    machine_generation: request.machine_generation,
                    session_generation: request.session_generation,
                    requested_by: "工作台",
                    request_id: Some(request.id),
                };
                self.open_app_proxy_with(
                    request.machine,
                    &request.identity,
                    stamp,
                    activate,
                    window,
                    cx,
                );
                let presented = self.apps.windows.get(&entry).is_some_and(|host| {
                    super::dialogs::window_exists(cx, host.handle)
                        && host.matches_identity(request.machine_generation, &request.identity)
                });
                if presented {
                    // 为未选中的机器建窗是允许的；提示里写明目标机器，但**不改变**
                    // 工作台的机器选择，也不把窗口置前。
                    let machine_name = self
                        .machines
                        .iter()
                        .find(|candidate| candidate.id() == request.machine)
                        .map(|candidate| candidate.name().as_str().to_owned())
                        .unwrap_or_else(|| "虚拟机".to_owned());
                    self.show_toast(
                        format!(
                            "{} 请求在「{}」显示应用窗口",
                            request.requested_by, machine_name
                        ),
                        ToastKind::Info,
                        cx,
                    );
                    self.report_host_window(request.id, AppWindowOutcome::Presented, cx);
                    self.refresh_apps_snapshot(request.machine, cx);
                } else {
                    self.report_host_window(
                        request.id,
                        AppWindowOutcome::failed("无法创建宿主窗口；详见工作台提示"),
                        cx,
                    );
                }
            }
        }
    }

    /// 代理窗口报告当前真实会话戳与相位后，同步工作台里的宿主窗口条目。
    ///
    /// 为什么不让条目只随面板快照更新：未选中机器的后台窗口（MCP/CLI 支持）
    /// 不会应用面板快照；若条目的会话戳仍停在旧会话，重连后关闭窗口的清除请求
    /// 会被管理器按“旧会话”拒绝，`window_list` 就残留 presented/focused。
    /// 引擎代次不匹配说明旧宿主窗口属于重启前代次，直接关闭并清除旧记录，
    /// 绝不把新会话戳贴到旧窗口上。
    fn apply_proxy_session_event(
        &mut self,
        machine: MachineId,
        key: AppsWindowKey,
        machine_generation: Option<u64>,
        session_generation: u64,
        window_live: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(entry) = self.apps.windows.get(&(machine, key)) else {
            return;
        };
        if entry.machine_generation != machine_generation {
            if let Some(stale) = self.apps.windows.remove(&(machine, key)) {
                self.retire_proxy_window(
                    machine,
                    key,
                    stale.machine_generation,
                    stale.session_generation,
                    stale.handle,
                    cx,
                );
            }
            return;
        }
        let changed = entry.session_generation != session_generation;
        if let Some(entry) = self.apps.windows.get_mut(&(machine, key)) {
            entry.session_generation = session_generation;
        }
        if changed && window_live {
            let stamp = HostWindowStamp {
                machine_generation,
                session_generation,
                requested_by: "工作台",
                request_id: None,
            };
            let _ = self.report_observed_host_window(
                machine,
                stamp,
                key,
                AppWindowOutcome::Presented,
                cx,
            );
        }
        // 发起重连的代理窗口已刷新，但同机其他代理窗口可能还没轮询到快照；
        // 同步推进它们的会话代次，随后关闭不会因旧代次被静默忽略而遗留流。
        self.sync_proxy_session_generation(
            machine,
            machine_generation,
            session_generation,
            Some(key),
            cx,
        );
    }

    /// 把已确认的新会话代次同步到同机全部宿主条目与尚未更新的代理视图。
    ///
    /// 只在同引擎代次内单调推进；同步不会反向降低较新代次，也不触碰正在
    /// 发出事件的源视图（避免重入更新）。
    fn sync_proxy_session_generation(
        &mut self,
        machine: MachineId,
        machine_generation: Option<u64>,
        session_generation: u64,
        skip_key: Option<AppsWindowKey>,
        cx: &mut Context<Self>,
    ) {
        let handles: Vec<AnyWindowHandle> = self
            .apps
            .windows
            .iter_mut()
            .filter_map(|((entry_machine, key), entry)| {
                if *entry_machine != machine || entry.machine_generation != machine_generation {
                    return None;
                }
                if entry.session_generation < session_generation {
                    entry.session_generation = session_generation;
                }
                if Some(*key) == skip_key {
                    return None;
                }
                Some(entry.handle)
            })
            .collect();
        for handle in handles {
            if let Some(view) = handle.downcast::<proxy::AppsWindowView>() {
                let _ = view.update(cx, |view, _, cx| {
                    view.sync_session_generation(machine_generation, session_generation, cx);
                });
            }
        }
    }

    /// 回报一条请求的结果。
    ///
    /// 纯内存操作（一次加锁 + 唤醒控制等待者），不读写文件、不调用适配器，
    /// 所以在主线程直接调用是安全的；失败只意味着控制请求会超时停在“已受理”，
    /// 界面必须说出原因而不是静默。
    fn report_host_window(
        &mut self,
        request_id: u64,
        outcome: AppWindowOutcome,
        cx: &mut Context<Self>,
    ) {
        if let Err(error) = self.backend.apps_report_host_window(request_id, outcome) {
            self.apps.error = Some(error.into());
        }
        cx.notify();
    }

    /// 回报一次真实宿主窗口观察（本地磁贴、快捷方式或对话框）。
    ///
    /// 只在调用方已经确认 GPUI 窗口句柄存在或创建失败后调用，不根据计划推测结果；
    /// 管理器会按带上的会话戳拒绝迟到观察，并把对应请求结算为真实状态。
    fn report_observed_host_window(
        &mut self,
        machine: MachineId,
        stamp: HostWindowStamp,
        key: AppsWindowKey,
        outcome: AppWindowOutcome,
        cx: &mut Context<Self>,
    ) -> bool {
        let mut observation = HostWindowObservation::new(
            machine,
            stamp.machine_generation,
            stamp.session_generation,
            key,
            outcome,
            stamp.requested_by,
        );
        if let Some(request_id) = stamp.request_id {
            observation = observation.with_request_id(request_id);
        }
        let accepted = match self.backend.apps_observe_host_window(observation) {
            Ok(accepted) => accepted,
            Err(error) => {
                self.apps.error = Some(error.into());
                false
            }
        };
        cx.notify();
        accepted
    }

    /// Open (or raise) one native proxy window for a session record in the panel
    /// snapshot. Used by the workbench's own gestures and dialog adoption.
    fn open_app_proxy(
        &mut self,
        machine: MachineId,
        key: AppsWindowKey,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(snapshot) = self.apps.snapshot.clone() else {
            return;
        };
        if snapshot.machine != machine {
            return;
        }
        let Some(info) = snapshot.window(key).cloned() else {
            self.show_toast(
                "窗口记录已随会话重置；重新打开应用后会建立新的窗口",
                ToastKind::Info,
                cx,
            );
            return;
        };
        let identity = AppWindowIdentity::from_window_info(&info);
        let stamp = HostWindowStamp {
            machine_generation: snapshot.machine_generation,
            session_generation: snapshot.session_generation,
            requested_by: "工作台",
            request_id: None,
        };
        // 用户点的磁贴：这是本地显式手势，允许建窗并置前。
        self.open_app_proxy_with(machine, &identity, stamp, true, window, cx);
    }

    /// Open (or raise) one native proxy window from an already-authoritative
    /// identity. It never consults the panel snapshot, so a control request whose
    /// window is newer than the last catalog load still presents correctly.
    ///
    /// `activate` 是“是否主动切换焦点”的唯一开关：本地手势与显式 `window_focus`
    /// 为真；MCP/CLI 的 `app_launch`/`app_attach` 为假——可以为未选中的虚拟机建窗，
    /// 但不抢用户当前焦点，也不改变机器选择。
    fn open_app_proxy_with(
        &mut self,
        machine: MachineId,
        identity: &AppWindowIdentity,
        stamp: HostWindowStamp,
        activate: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = identity.key;
        let replacement = if let Some(existing) = self.apps.windows.get(&(machine, key)).cloned() {
            if super::dialogs::window_exists(cx, existing.handle)
                && existing.matches_identity(stamp.machine_generation, identity)
            {
                if let Some(entry) = self.apps.windows.get_mut(&(machine, key)) {
                    entry.session_generation = stamp.session_generation;
                }
                if activate {
                    let _ = existing
                        .handle
                        .update(cx, |_, window, _| window.activate_window());
                }
                return;
            }
            Some(existing)
        } else {
            None
        };
        // 新建窗口优先沿用受控 Reattach 已领取的所有权；否则领取新令牌。
        // 登记必须在回收旧窗口之前完成，旧视图的后台写回会被唯一表拒绝。
        let owner = if let Some(owner) = self.apps.reserved_owners.remove(&(machine, key)) {
            owner
        } else {
            let owner = AppsWindowOwnerId::generate();
            if let Err(error) = self.backend.apps_claim_window_owner(machine, key, owner) {
                self.apps.error = Some(error.into());
                cx.notify();
                return;
            }
            owner
        };
        if let Some(existing) = replacement {
            self.apps.windows.remove(&(machine, key));
            self.retire_proxy_window(
                machine,
                key,
                existing.machine_generation,
                existing.session_generation,
                existing.handle,
                cx,
            );
        }
        let machine_name = self
            .machines
            .iter()
            .find(|candidate| candidate.id() == machine)
            .map(|candidate| candidate.name().as_str().to_owned())
            .unwrap_or_default();
        let title = identity
            .display_name
            .clone()
            .unwrap_or_else(|| identity.bundle_id.as_str().to_owned());
        let ordinal = self.apps.windows.len();
        let mut options = proxy::proxy_window_options(
            window,
            ordinal,
            &format!("{title} — {machine_name}"),
            identity.role,
            identity.size,
        );
        // WindowOptions.focus 决定创建时是否抢焦点。控制请求只保证窗口出现，
        // 不替用户切换前台；显式 focus 才会把新窗口（或已有窗口）置前。
        options.focus = activate;
        let backend = self.backend.clone();
        let role = identity.role;
        let stream_id = identity.stream_id;
        let owner_pid = identity.owner_pid;
        let bundle_id = identity.bundle_id.clone();
        let title_for_view: SharedString = title.clone().into();
        let machine_for_view: SharedString = machine_name.into();
        match gpui_kit::open_window(options, cx, move |window, cx| {
            cx.new(|cx| {
                proxy::AppsWindowView::new(
                    window,
                    cx,
                    proxy::ProxyRequest {
                        backend,
                        machine,
                        machine_generation: stamp.machine_generation,
                        session_generation: stamp.session_generation,
                        machine_name: machine_for_view,
                        key,
                        owner,
                        stream_id,
                        owner_pid,
                        bundle_id,
                        title: title_for_view,
                        role,
                    },
                )
            })
        }) {
            Ok((handle, view)) => {
                self.apps.windows.insert(
                    (machine, key),
                    HostWindowEntry {
                        handle,
                        machine_generation: stamp.machine_generation,
                        session_generation: stamp.session_generation,
                        bundle_id: identity.bundle_id.clone(),
                        owner_pid: identity.owner_pid,
                        role: identity.role,
                    },
                );
                // 窗口创建成功只是 GPUI 事实；请求若在打开前/中已被接管或撤销，
                // 管理器拒绝这次观察，必须立即销毁刚建出的窗口，不能留下无主窗口
                // 或覆盖 cancelled 终态。
                let accepted = self.report_observed_host_window(
                    machine,
                    stamp,
                    key,
                    AppWindowOutcome::Presented,
                    cx,
                );
                if !accepted {
                    self.apps.windows.remove(&(machine, key));
                    self.retire_proxy_window(
                        machine,
                        key,
                        stamp.machine_generation,
                        stamp.session_generation,
                        handle,
                        cx,
                    );
                    return;
                }
                // The proxy notifies after commands that change the session's
                // window set or generation (reconnect, dialog adoption, rebind,
                // reattach, close). Even for an unselected machine we first update
                // the host entry's session stamp and clear any stale identity, so a
                // later close uses the current session instead of being rejected.
                let subscription = cx.subscribe(
                    &view,
                    move |this, _source, event: &proxy::AppsWindowEvent, cx| {
                        match event {
                            proxy::AppsWindowEvent::SessionChanged {
                                machine_generation,
                                session_generation,
                                window_live,
                            } => {
                                this.apply_proxy_session_event(
                                    machine,
                                    key,
                                    *machine_generation,
                                    *session_generation,
                                    *window_live,
                                    cx,
                                );
                            }
                        }
                        this.refresh_apps_snapshot(machine, cx);
                    },
                );
                self.apps.window_subscriptions.push(subscription);
                view.update(cx, |view, cx| view.start(cx));
            }
            Err(error) => {
                let reason = format!("无法打开应用窗口：{error}");
                self.show_toast(reason.clone(), ToastKind::Info, cx);
                let _ = self.report_observed_host_window(
                    machine,
                    stamp,
                    key,
                    AppWindowOutcome::failed(reason),
                    cx,
                );
            }
        }
    }

    /// Toggle an app in the add panel. The remaining capacity comes from the
    /// target group so the picker cannot promise more than the group accepts.
    fn toggle_app_selection(&mut self, bundle: BundleId) {
        if let Some(index) = self
            .apps
            .selected
            .iter()
            .position(|candidate| candidate.matches(&bundle))
        {
            self.apps.selected.remove(index);
            return;
        }
        let remaining = self.app_selection_capacity();
        if self.apps.selected.len() >= remaining {
            return;
        }
        self.apps.selected.push(bundle);
    }

    /// Remaining slots in the group the picker targets.
    fn app_selection_capacity(&self) -> usize {
        let used = self
            .apps
            .snapshot
            .as_ref()
            .and_then(|snapshot| {
                snapshot
                    .groups
                    .iter()
                    .find(|group| group.kind == self.apps.add_kind)
            })
            .map(|group| group.slots.len())
            .unwrap_or(0);
        MAX_LAYOUT_ENTRIES.saturating_sub(used)
    }

    /// Open the add panel for one group and reset the selection.
    fn open_app_add(&mut self, kind: GroupKind, cx: &mut Context<Self>) {
        self.apps.add_kind = kind;
        self.apps.mode = kind;
        self.apps.add_open = true;
        self.apps.manage_open = false;
        self.apps.selected.clear();
        self.apps.error = None;
        cx.notify();
    }

    /// Commit the multi-selection. The adapter is asked for the authoritative
    /// post-change snapshot; the panel closes only after a real answer.
    fn commit_app_add(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.apps.machine else {
            return;
        };
        if self.apps.selected.is_empty() {
            return;
        }
        let bundles = self
            .apps
            .selected
            .iter()
            .map(|bundle| bundle.as_str().to_owned())
            .collect::<Vec<_>>();
        let kind = self.apps.add_kind;
        let count = bundles.len();
        let request = self.apps.request_generation;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.apps_add(id, kind, bundles) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if !this.apps_response_is_current(request) {
                    return;
                }
                match &result {
                    Ok(mutation) if mutation.added > 0 => {
                        this.apps.add_open = false;
                        this.apps.selected.clear();
                    }
                    _ => {}
                }
                this.apply_apps_mutation(
                    result,
                    Some(SharedString::from(format!("已添加 {count} 个应用"))),
                    cx,
                );
            });
        })
        .detach();
    }

    /// Remove one entry from a group. Removal is allowed under any sort mode
    /// because it does not depend on the visible order.
    fn remove_app_entry(&mut self, kind: GroupKind, bundle: BundleId, cx: &mut Context<Self>) {
        let Some(id) = self.apps.machine else {
            return;
        };
        let display = bundle.as_str().to_owned();
        let request = self.apps.request_generation;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.apps_remove(id, kind, display) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if !this.apps_response_is_current(request) {
                    return;
                }
                this.apply_apps_mutation(result, Some("已移除入口".into()), cx);
            });
        })
        .detach();
    }

    /// Move one entry by one manual step. Disabled unless the visible order is
    /// the manual order, so the arrow always matches what the user sees.
    fn move_app_entry(
        &mut self,
        kind: GroupKind,
        bundle: BundleId,
        target: usize,
        cx: &mut Context<Self>,
    ) {
        let Some(id) = self.apps.machine else {
            return;
        };
        let display = bundle.as_str().to_owned();
        let request = self.apps.request_generation;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.apps_move(id, kind, display, target) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if !this.apps_response_is_current(request) {
                    return;
                }
                this.apply_apps_mutation(result, None, cx);
            });
        })
        .detach();
    }

    /// Persist the sort mode; a derived order is a view, not a rewrite.
    fn set_apps_sort(&mut self, sort: AppsSort, cx: &mut Context<Self>) {
        let Some(id) = self.apps.machine else {
            return;
        };
        let request = self.apps.request_generation;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.apps_set_sort(id, sort) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if !this.apps_response_is_current(request) {
                    return;
                }
                this.apply_apps_result(result, cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// Render the section. `machine` is the selected record, which supplies the
    /// generation used for routing and the name used in window titles. Keep
    /// capability diagnostics behind one disclosure so the next step is visible.
    pub(super) fn render_apps_card(
        &mut self,
        machine: &Machine,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        self.ensure_apps_loaded(machine, cx);
        let machine_id = machine.id();
        let generation = machine.session_generation();
        let group_index = self
            .apps
            .snapshot
            .as_ref()
            .and_then(|snapshot| {
                snapshot
                    .groups
                    .iter()
                    .position(|group| group.kind == self.apps.mode)
            })
            .unwrap_or(0);

        let mode_segments = h_flex()
            .gap_1()
            .child(segment_button(
                "apps-mode-quick",
                "快速启动",
                self.apps.mode == GroupKind::QuickLaunch,
                cx.listener(|this, _, _window, cx| {
                    this.apps.mode = GroupKind::QuickLaunch;
                    this.apps.add_open = false;
                    this.apps.manage_open = false;
                    cx.notify();
                }),
            ))
            .child(segment_button(
                "apps-mode-detached",
                "单独打开",
                self.apps.mode == GroupKind::DetachedWindow,
                cx.listener(|this, _, _window, cx| {
                    this.apps.mode = GroupKind::DetachedWindow;
                    this.apps.add_open = false;
                    this.apps.manage_open = false;
                    cx.notify();
                }),
            ));

        let header = components::card_header(cx, "常用应用")
            .gap_2()
            .flex_wrap()
            .child(
                h_flex()
                    .items_center()
                    .justify_end()
                    .gap_2()
                    .flex_wrap()
                    .child(mode_segments)
                    .child(
                        Button::new("apps-add")
                            .ghost()
                            .compact()
                            .label("添加应用…")
                            .disabled(self.apps.loading)
                            .when(self.apps.loading, |this| this.tooltip("正在读取应用目录"))
                            .when(!self.apps.loading, |this| {
                                this.tooltip("从应用目录搜索并多选，加入当前分组")
                            })
                            .on_click(cx.listener(|this, _, _window, cx| {
                                let kind = this.apps.mode;
                                this.open_app_add(kind, cx);
                            })),
                    )
                    .child(
                        Button::new("apps-manage")
                            .ghost()
                            .compact()
                            .label("管理应用…")
                            .disabled(self.apps.loading)
                            .when(self.apps.loading, |this| this.tooltip("正在读取应用目录"))
                            .when(!self.apps.loading, |this| {
                                this.tooltip("调整顺序、移除入口、排序方式与导出宿主快捷方式")
                            })
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.apps.manage_open = true;
                                this.apps.add_open = false;
                                cx.notify();
                            })),
                    ),
            );

        let mut body = v_flex().px_4().pb_3().gap_2();
        if let Some(error) = self.apps.error.clone() {
            body = body.child(components::notice_panel(
                cx,
                error.message.clone(),
                error
                    .hint
                    .clone()
                    .unwrap_or_else(|| SharedString::from("重试或查看诊断")),
            ));
        }
        if self.apps.loading {
            body = body.child(text_line(cx, "正在读取应用目录…", 12.));
        }

        let group = self
            .apps
            .snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.groups.get(group_index).cloned());
        let catalog_usable = self.apps.snapshot.as_ref().is_some_and(|snapshot| {
            snapshot
                .report
                .entry(AppCapability::AppCatalog)
                .is_some_and(|entry| entry.status.is_usable())
        });

        if !self.apps.loading
            && !catalog_usable
            && let Some(snapshot) = self.apps.snapshot.as_ref()
        {
            let (status, next_step) = apps_catalog_guidance(snapshot);
            body = body.child(
                h_flex()
                    .items_start()
                    .gap_2()
                    .py_1()
                    .child(components::nav_icon(gpui_kit::assets::IconName::Info, cx))
                    .child(
                        div()
                            .min_w_0()
                            .text_size(px(12.))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!("{status}。{next_step}")),
                    ),
            );
        }
        match group {
            Some(group) if !group.slots.is_empty() => {
                let mut grid = h_flex().flex_wrap().gap_2();
                for (index, slot) in group.slots.iter().enumerate() {
                    let enabled = catalog_usable;
                    let bundle = slot.bundle_id.clone();
                    let icon = self
                        .apps
                        .icons
                        .get(&(machine_id, slot.bundle_id.clone()))
                        .cloned();
                    let tile = v_flex()
                        .items_center()
                        .justify_center()
                        .gap_1()
                        .child(match icon {
                            Some(render) => img(ImageSource::Render(render))
                                .object_fit(ObjectFit::Contain)
                                .w(px(30.))
                                .h(px(30.))
                                .into_any_element(),
                            None => div()
                                .w(px(30.))
                                .h(px(30.))
                                .rounded(px(7.))
                                .bg(cx.theme().muted)
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(
                                    div()
                                        .text_size(px(12.))
                                        .font_semibold()
                                        .text_color(cx.theme().muted_foreground)
                                        .child(initial_of(&slot.display_name)),
                                )
                                .into_any_element(),
                        })
                        .child(
                            div()
                                .max_w(px(88.))
                                .text_size(px(components::TEXT_CAPTION))
                                .truncate()
                                .text_color(cx.theme().foreground)
                                .child(slot.display_name.clone()),
                        )
                        .when(slot.running, |this| {
                            this.child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .text_color(cx.theme().success)
                                    .child(if slot.window_count > 1 {
                                        format!("运行中 · {} 个窗口", slot.window_count)
                                    } else {
                                        "运行中".to_owned()
                                    }),
                            )
                        })
                        .when(!slot.present, |this| {
                            this.child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .text_color(cx.theme().muted_foreground)
                                    .child("目录中未找到"),
                            )
                        });
                    grid = grid.child(
                        Button::new(("apps-tile", index))
                            .ghost()
                            .h(px(84.))
                            .w(px(104.))
                            .child(tile)
                            .disabled(!enabled)
                            .when(!enabled, |this| {
                                this.tooltip(
                                    "应用目录不可用；先在来宾运行 TaoVM Tools 应用助手后重试",
                                )
                            })
                            .when(enabled, |this| {
                                this.tooltip(if self.apps.mode == GroupKind::DetachedWindow {
                                    "在独立原生窗口中打开；关闭窗口不退出应用"
                                } else {
                                    "在虚拟机桌面中打开并显示桌面"
                                })
                            })
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                this.apps_open_gesture(bundle.clone(), group.kind, cx);
                            })),
                    );
                }
                body = body.child(grid);
            }
            _ if catalog_usable => {
                body = body.child(text_line(cx, "从“添加应用…”选择要固定到这里的应用。", 12.));
            }
            _ => {}
        }

        let mut footer = h_flex().items_center().flex_wrap().gap_2().pt_1();
        let fixture_mode = self
            .apps
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.adapter.is_fixture());
        let live = machine.session_generation().is_some();
        let can_refresh = live || fixture_mode;
        footer = footer.child(
            Button::new("apps-refresh")
                .secondary()
                .small()
                .label("刷新目录")
                .disabled(self.apps.loading || !can_refresh)
                .when(!can_refresh, |this| {
                    this.tooltip("虚拟机未运行；启动后才能读取来宾应用目录")
                })
                .when(can_refresh && !live, |this| {
                    this.tooltip("隔离夹具在未运行的机器上读取合成目录；虚拟机仍为已关机")
                })
                .on_click(cx.listener(move |this, _, _window, cx| {
                    this.refresh_apps(machine_id, generation, cx);
                })),
        );
        if let Some(snapshot) = self.apps.snapshot.as_ref() {
            let count = snapshot.report.entries.len();
            if count > 0 {
                let expanded = self.apps.details_open;
                footer = footer.child(
                    Button::new("apps-capabilities")
                        .ghost()
                        .small()
                        .icon(if expanded {
                            gpui_kit::assets::IconName::ChevronUp
                        } else {
                            gpui_kit::assets::IconName::ChevronDown
                        })
                        .aria_expanded(expanded)
                        .label(if expanded {
                            "收起能力明细".to_owned()
                        } else {
                            format!("查看 {count} 项能力明细")
                        })
                        .on_click(cx.listener(|this, _, _window, cx| {
                            this.apps.details_open = !this.apps.details_open;
                            cx.notify();
                        })),
                );
            }
        }
        body = body.child(footer);
        if fixture_mode {
            body = body.child(text_line(
                cx,
                "隔离夹具提供合成应用、合成帧与合成对话框。输入不可用。",
                components::TEXT_CAPTION,
            ));
        }
        if self.apps.details_open
            && let Some(snapshot) = self.apps.snapshot.as_ref()
        {
            body = body.child(render_app_capabilities(cx, snapshot));
        }

        if self.apps.add_open {
            body = body.child(self.render_app_add_panel(cx));
        }
        if self.apps.manage_open {
            body = body.child(self.render_app_manage_panel(cx));
        }

        components::card(cx)
            .child(header)
            .child(body)
            .into_any_element()
    }

    /// Add panel: search field, filtered catalog rows and a multi-select footer.
    fn render_app_add_panel(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let kind = self.apps.add_kind;
        let query = self.apps_query.read(cx).value().trim().to_lowercase();
        let capacity = self.app_selection_capacity();
        let entries: Vec<_> = self
            .apps
            .snapshot
            .as_ref()
            .map(|snapshot| {
                snapshot
                    .entries
                    .iter()
                    .filter(|entry| matches_query(entry, &query))
                    .take(PICKER_ROWS)
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let selected = self.apps.selected.clone();

        let mut list = v_flex().gap_1();
        if entries.is_empty() {
            list = list.child(text_line(
                cx,
                if query.is_empty() {
                    "目录为空；先刷新应用目录，或确认来宾已安装应用。"
                } else {
                    "没有匹配的应用。"
                },
                components::TEXT_CAPTION,
            ));
        }
        for (index, entry) in entries.iter().enumerate() {
            let bundle = entry.bundle_id().clone();
            let is_selected = selected.iter().any(|candidate| candidate.matches(&bundle));
            let at_capacity = !is_selected && selected.len() >= capacity;
            list = list.child(
                Button::new(("apps-pick", index))
                    .ghost()
                    .small()
                    .label(if is_selected {
                        format!("✓ {}", entry.display_name().as_str())
                    } else {
                        entry.display_name().as_str().to_owned()
                    })
                    .disabled(at_capacity)
                    .when(at_capacity, |this| {
                        this.tooltip(format!(
                            "{}最多 {MAX_LAYOUT_ENTRIES} 个应用；先移除一个再添加",
                            kind.label()
                        ))
                    })
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.toggle_app_selection(bundle.clone());
                        cx.notify();
                    })),
            );
        }

        let footer = h_flex()
            .gap_2()
            .items_center()
            .justify_between()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(16.))
                    .text_color(cx.theme().muted_foreground)
                    .child(format!(
                        "已选 {} · {} 剩余 {} 个位置",
                        self.apps.selected.len(),
                        kind.label(),
                        capacity
                    )),
            )
            .child(
                h_flex()
                    .gap_2()
                    .flex_shrink_0()
                    .child(
                        Button::new("apps-add-confirm")
                            .primary()
                            .small()
                            .label("添加")
                            .disabled(self.apps.selected.is_empty())
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.commit_app_add(cx);
                            })),
                    )
                    .child(
                        Button::new("apps-add-cancel")
                            .ghost()
                            .small()
                            .label("取消")
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.apps.add_open = false;
                                this.apps.selected.clear();
                                cx.notify();
                            })),
                    ),
            );

        // The panel is compact by construction: the search field and footer are
        // always visible, and only a non-empty result list reserves a bounded
        // scroll height. An empty catalog must not leave a large blank block that
        // pushes the add/cancel actions below the fold.
        let mut panel = v_flex()
            .gap_2()
            .p_3()
            .rounded(px(8.))
            .border_1()
            .border_color(cx.theme().border)
            .flex_shrink_0()
            .overflow_hidden();
        if self
            .apps
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.adapter.is_fixture())
        {
            // The synthetic mark stays visible inside the panel as well, so a
            // scrolled card cannot make the catalog look real.
            panel = panel.child(text_line(
                cx,
                "隔离夹具：以下为合成应用目录，不是真实来宾",
                components::TEXT_CAPTION,
            ));
        }
        // `Input::new(...).small()` is the reviewed single-line control (the same
        // one the sidebar and settings use). Adding the bare `InputState` entity
        // rendered its editor body, which stretched to the available height and
        // pushed the catalog and the confirm row out of the panel.
        panel = panel.child(Input::new(&self.apps_query).small().w_full());
        if entries.is_empty() {
            panel = panel.child(text_line(
                cx,
                if query.is_empty() {
                    "目录为空；先在卡片上点“刷新目录”，夹具模式下会填入合成应用。"
                } else {
                    "没有匹配的应用。"
                },
                components::TEXT_CAPTION,
            ));
        } else {
            panel = panel.child(
                div()
                    .id("apps-picker-scroll")
                    .h(px(168.))
                    .w_full()
                    .overflow_y_scroll()
                    .child(list),
            );
        }
        panel.child(footer).into_any_element()
    }

    /// Manage panel: sort selection, manual reorder, removal and explicit host
    /// shortcut export.
    fn render_app_manage_panel(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let kind = self.apps.mode;
        let sort = self
            .apps
            .snapshot
            .as_ref()
            .map(|snapshot| snapshot.sort)
            .unwrap_or_default();
        let slots = self
            .apps
            .snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.groups.iter().find(|group| group.kind == kind))
            .map(|group| group.slots.clone())
            .unwrap_or_default();

        let mut sort_row = h_flex()
            .gap_1()
            .child(text_line(cx, "排序", components::TEXT_CAPTION));
        for value in AppsSort::ALL {
            sort_row = sort_row.child(segment_button(
                (
                    "apps-sort",
                    match value {
                        AppsSort::Manual => 0usize,
                        AppsSort::DisplayName => 1,
                        AppsSort::LastUsed => 2,
                        AppsSort::RunningFirst => 3,
                    },
                ),
                value.label(),
                sort == value,
                cx.listener(move |this, _, _window, cx| {
                    this.set_apps_sort(value, cx);
                }),
            ));
        }

        let mut rows = v_flex().gap_1();
        if slots.is_empty() {
            rows = rows.child(text_line(
                cx,
                "当前分组没有入口。",
                components::TEXT_CAPTION,
            ));
        }
        for (index, slot) in slots.iter().enumerate() {
            let bundle = slot.bundle_id.clone();
            let can_move = sort == AppsSort::Manual;
            rows = rows.child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .flex_wrap()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(12.))
                            .truncate()
                            .text_color(cx.theme().foreground)
                            .child(slot.display_name.clone()),
                    )
                    .child(
                        Button::new(("apps-up", index))
                            .ghost()
                            .compact()
                            .label("↑")
                            .disabled(!can_move || index == 0)
                            .when(!can_move, |this| this.tooltip("先切换到手动排序再调整顺序"))
                            .when(can_move && index == 0, |this| this.tooltip("已经是第一个"))
                            .on_click(cx.listener({
                                let bundle = bundle.clone();
                                move |this, _, _window, cx| {
                                    this.move_app_entry(kind, bundle.clone(), index - 1, cx);
                                }
                            })),
                    )
                    .child(
                        Button::new(("apps-down", index))
                            .ghost()
                            .compact()
                            .label("↓")
                            .disabled(!can_move || index + 1 >= slots.len())
                            .when(!can_move, |this| this.tooltip("先切换到手动排序再调整顺序"))
                            .when(can_move && index + 1 >= slots.len(), |this| {
                                this.tooltip("已经是最后一个")
                            })
                            .on_click(cx.listener({
                                let bundle = bundle.clone();
                                move |this, _, _window, cx| {
                                    this.move_app_entry(kind, bundle.clone(), index + 1, cx);
                                }
                            })),
                    )
                    .child(
                        Button::new(("apps-remove", index))
                            .ghost()
                            .compact()
                            .label("移除")
                            // A saved entry can be missing from the current
                            // catalog (uninstalled or stale); removal must still
                            // work for it, so the action is not disabled.
                            .tooltip(if slot.present {
                                "从当前分组移除入口"
                            } else {
                                "目录中未找到的条目也可以移除"
                            })
                            .on_click(cx.listener({
                                let bundle = bundle.clone();
                                move |this, _, _window, cx| {
                                    this.remove_app_entry(kind, bundle.clone(), cx);
                                }
                            })),
                    )
                    .child(
                        Button::new(("apps-export", index))
                            .ghost()
                            .compact()
                            .label("导出快捷方式")
                            .disabled(!slot.present)
                            .when(!slot.present, |this| {
                                this.tooltip("目录中未找到；刷新目录后再导出")
                            })
                            .when(slot.present, |this| {
                                this.tooltip(
                                    "在数据目录的 shortcuts 中创建描述文件；不含路径、命令或参数",
                                )
                            })
                            .on_click(cx.listener({
                                let bundle = bundle.clone();
                                move |this, _, _window, cx| {
                                    this.export_app_shortcut(kind, bundle.clone(), cx);
                                }
                            })),
                    ),
            );
        }

        let last_export = self.apps.last_shortcut.clone();
        let last_link = self.apps.last_link.clone();
        v_flex()
            .gap_2()
            .p_3()
            .rounded(px(8.))
            .border_1()
            .border_color(cx.theme().border)
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .child(sort_row)
                    .child(
                        Button::new("apps-manage-close")
                            .ghost()
                            .small()
                            .label("关闭")
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.apps.manage_open = false;
                                cx.notify();
                            })),
                    ),
            )
            .child(text_line(
                cx,
                "“最近使用”和“名称”只改变显示顺序，不重写手动顺序。导出只创建描述文件和 Windows .lnk，不含脚本或命令。",
                components::TEXT_CAPTION,
            ))
            .child(rows)
            .when_some(last_export, |this, export| {
                this.child(
                    v_flex()
                        .gap_1()
                        .pt_1()
                        .child(text_line(cx, "已导出宿主快捷方式", components::TEXT_CAPTION))
                        .child(
                            div()
                                .w_full()
                                .min_w_0()
                                .text_size(px(components::TEXT_CAPTION))
                                .truncate()
                                .text_color(cx.theme().muted_foreground)
                                .child(export.path.clone()),
                        )
                        .child(text_line(
                            cx,
                            "描述文件不含路径、命令或参数；生成的 .lnk 指向当前产品 exe，产品移动或升级后需重新导出。",
                            components::TEXT_CAPTION,
                        ))
                        .when_some(last_link, |this, path| {
                            this.child(text_line(cx, "Windows 快捷方式", components::TEXT_CAPTION)).child(
                                div()
                                    .w_full()
                                    .min_w_0()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .truncate()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(path),
                            )
                        }),
                )
            })
            .into_any_element()
    }
}

/// One launcher group maps onto its open mode one-to-one.
fn open_mode(kind: GroupKind) -> OpenMode {
    match kind {
        GroupKind::QuickLaunch => OpenMode::QuickLaunch,
        GroupKind::DetachedWindow => OpenMode::DetachedWindow,
    }
}

/// Segmented option. The rule-layer label is passed in so the view adds no
/// second vocabulary for the same modes. The explicit `id` keeps each segment's
/// ElementId unique even when two groups share a visible label.
fn segment_button(
    id: impl Into<::gpui::ElementId>,
    label: &'static str,
    selected: bool,
    on_click: impl Fn(&::gpui::ClickEvent, &mut Window, &mut ::gpui::App) + 'static,
) -> Button {
    components::segment(id, label, selected).on_click(move |event, window, cx| {
        on_click(event, window, cx);
    })
}

/// A quiet one-line label. Using a helper keeps the section free of repeated
/// typography constants that would drift from the reviewed spec.
fn text_line(cx: &::gpui::App, text: &str, size: f32) -> impl IntoElement {
    // Keep every caller on the readable caption floor even during density tweaks.
    let size = size.max(components::TEXT_CAPTION);
    div()
        .text_size(px(size))
        .line_height(px(size * 1.45))
        .text_color(cx.theme().muted_foreground)
        .child(text.to_owned())
}

/// First visible character for the icon fallback. The fallback is deliberately a
/// letter, never a guessed icon.
fn initial_of(name: &str) -> String {
    name.chars()
        .next()
        .map(|value| value.to_uppercase().to_string())
        .unwrap_or_else(|| "?".to_owned())
}

/// Case-insensitive match over display name and bundle id. The rule layer owns
/// the canonical search; this is the same predicate for the picker rows.
fn matches_query(entry: &taovm_application::apps::AppEntry, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    entry.display_name().as_str().to_lowercase().contains(query)
        || entry.bundle_id().as_str().to_lowercase().contains(query)
}

/// Summarize the catalog blocker from backend evidence. Technical detail and
/// other capability limitations stay in the report below the disclosure.
fn apps_catalog_guidance(snapshot: &AppsSnapshot) -> (&'static str, &'static str) {
    let catalog = snapshot.report.entry(AppCapability::AppCatalog);
    match catalog.and_then(|entry| entry.status.limitation()) {
        Some(Limitation::HelperMissing | Limitation::HelperDisconnected) => (
            "应用目录尚未连接",
            "连接来宾的 TaoVM Tools 并运行 macOS 应用助手，然后刷新目录。",
        ),
        Some(reason) => ("应用目录暂不可用", reason.action()),
        None => (
            "应用目录尚未就绪",
            "检查来宾的 TaoVM Tools 连接后刷新目录。",
        ),
    }
}

/// Show all reported entries, including partial and unverified capabilities,
/// with the source reasons and recovery actions intact.
fn render_app_capabilities(cx: &::gpui::App, snapshot: &AppsSnapshot) -> impl IntoElement {
    v_flex()
        .w_full()
        .gap_2()
        .pt_2()
        .border_t_1()
        .border_color(cx.theme().border)
        .when_some(snapshot.adapter_detail.as_deref(), |this, detail| {
            this.child(text_line(
                cx,
                &format!("{detail} · {}", snapshot.readiness_label),
                components::TEXT_CAPTION,
            ))
        })
        .children(snapshot.report.entries.iter().map(|entry| {
            h_flex()
                .gap_3()
                .items_start()
                .child(
                    div()
                        .w(::gpui::rems(7.))
                        .flex_shrink_0()
                        .text_size(px(components::TEXT_CAPTION))
                        .font_medium()
                        .child(entry.capability.label()),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap_0p5()
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .child(status_text(entry.status)),
                        )
                        .when_some(entry.action, |this, action| {
                            this.child(text_line(cx, action, components::TEXT_CAPTION))
                        }),
                )
        }))
}

/// Fixed status text for a capability row. `Degraded` keeps its reason, so a
/// partially usable feature is never shown as plain "可用".
fn status_text(status: CapabilityStatus) -> String {
    match status {
        CapabilityStatus::Ready { verified: true } => "可用，已实机验证".to_owned(),
        CapabilityStatus::Ready { verified: false } => "可用，未实机验证".to_owned(),
        CapabilityStatus::Degraded(reason) => {
            format!("部分可用 · {}", reason.as_str())
        }
        CapabilityStatus::Unavailable(reason) => {
            format!("不可用 · {}", reason.as_str())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two groups map onto exactly their own open modes.
    #[test]
    fn groups_map_to_open_modes() {
        assert_eq!(open_mode(GroupKind::QuickLaunch), OpenMode::QuickLaunch);
        assert_eq!(
            open_mode(GroupKind::DetachedWindow),
            OpenMode::DetachedWindow
        );
        assert_eq!(GroupKind::QuickLaunch.label(), "快速启动");
        assert_eq!(GroupKind::DetachedWindow.label(), "单独打开");
    }

    /// A capability row must keep a blocked reason and never read as plain
    /// "available".
    #[test]
    fn capability_status_text_keeps_reasons() {
        assert_eq!(
            status_text(CapabilityStatus::Ready { verified: false }),
            "可用，未实机验证"
        );
        let text = status_text(CapabilityStatus::Unavailable(
            taovm_application::apps::Limitation::HelperMissing,
        ));
        assert!(text.starts_with("不可用"));
        assert!(text.contains("helper_missing"));
    }

    /// The fallback tile letter is derived from the real name.
    #[test]
    fn fallback_initial_is_derived() {
        assert_eq!(initial_of("Safari"), "S");
        assert_eq!(initial_of("终端"), "终");
        assert_eq!(initial_of(""), "?");
    }

    /// The picker predicate matches name and bundle, case-insensitively.
    #[test]
    fn picker_predicate_matches_name_and_bundle() {
        let entry = taovm_application::apps::named_entry("com.apple.Safari", "Safari").unwrap();
        assert!(matches_query(&entry, "saf"));
        assert!(matches_query(&entry, "com.apple"));
        assert!(!matches_query(&entry, "terminal"));
        assert!(matches_query(&entry, ""));
    }

    /// 控制请求的处置只看“种类 + 窗口是否存在”：`Ensure` 不置前也不新建焦点，
    /// 只有显式 `Focus` 才主动切换焦点；函数不接受机器/选择，因此不会改变机器选择。
    #[test]
    fn control_window_action_never_steals_focus_for_ensure() {
        use AppWindowRecordStatus as Status;
        assert_eq!(
            host_window_action(AppWindowRequestKind::Ensure, true, Status::Dispatching),
            HostWindowAction::Keep
        );
        assert_eq!(
            host_window_action(AppWindowRequestKind::Ensure, false, Status::Dispatching),
            HostWindowAction::Create { activate: false }
        );
        assert_eq!(
            host_window_action(AppWindowRequestKind::Focus, true, Status::Dispatching),
            HostWindowAction::Activate
        );
        assert_eq!(
            host_window_action(AppWindowRequestKind::Focus, false, Status::Dispatching),
            HostWindowAction::Skip
        );
        // 终态不再执行任何动作，尤其不会因为旧请求而补建窗口。
        for status in [
            Status::Presented,
            Status::Focused,
            Status::Failed,
            Status::Expired,
            Status::Cancelled,
        ] {
            assert_eq!(
                host_window_action(AppWindowRequestKind::Ensure, false, status),
                HostWindowAction::Skip,
                "{status:?}"
            );
        }
    }

    /// 跨模式回归：快速启动在任何打开步骤（含已有 live/closed/failed 代理的
    /// Focus/Attach）都不得产生本地宿主动作；只有单独打开才激活/新建/重附着。
    #[test]
    fn local_quick_launch_never_requests_host_window_actions() {
        let focus = AppsOpenStep::Focus { key: 7 };
        let attach = AppsOpenStep::Attach {
            key: 7,
            window: taovm_application::apps::WindowRef::new(
                7,
                4000,
                BundleId::parse("com.apple.Safari").unwrap(),
            )
            .unwrap(),
            launched: false,
        };
        let activated = AppsOpenStep::Activated { window: None };
        for step in [&focus, &attach, &activated] {
            for live in [true, false] {
                assert_eq!(
                    local_open_host_action(OpenMode::QuickLaunch, step, live),
                    LocalOpenHostAction::None,
                    "quick_launch 不得触发宿主动作：{step:?} live={live}"
                );
            }
        }
        assert_eq!(
            local_open_host_action(OpenMode::DetachedWindow, &focus, true),
            LocalOpenHostAction::Activate
        );
        assert_eq!(
            local_open_host_action(OpenMode::DetachedWindow, &focus, false),
            LocalOpenHostAction::Reattach
        );
        assert_eq!(
            local_open_host_action(OpenMode::DetachedWindow, &attach, true),
            LocalOpenHostAction::Activate
        );
        assert_eq!(
            local_open_host_action(OpenMode::DetachedWindow, &attach, false),
            LocalOpenHostAction::CreateWindow
        );
        assert_eq!(
            local_open_host_action(OpenMode::DetachedWindow, &activated, false),
            LocalOpenHostAction::None
        );
    }

    /// 首次看到某台机器的旧宿主条目时，仅凭条目自身会话戳与快照不同就必须
    /// 补报新会话 Presented；同会话重复快照则不需要。
    #[test]
    fn survivor_refresh_uses_entry_stamp_not_known_machine_history() {
        assert!(survivor_needs_session_refresh(1, 2));
        assert!(!survivor_needs_session_refresh(2, 2));
    }

    /// 有限重试的等待必须有下界与上界：既不能忙等，也不能无限拖住。
    #[test]
    fn retry_delay_is_bounded_and_never_busy_loops() {
        assert_eq!(clamp_retry_delay(0), MIN_HOST_RETRY_DELAY_MILLIS);
        assert_eq!(clamp_retry_delay(150), 150);
        assert_eq!(clamp_retry_delay(400), 400);
        assert_eq!(clamp_retry_delay(u64::MAX), MAX_HOST_RETRY_DELAY_MILLIS);
    }

    /// 幸存窗口必须同时匹配引擎代次与完整来宾身份（窗口号/pid/bundle/角色）；
    /// 机器重启后同号新窗口或窗口号被不同进程复用都不能沿用旧宿主句柄。
    #[test]
    fn survivor_identity_matches_generation_pid_bundle_and_role() {
        let bundle = BundleId::parse("com.apple.Safari").unwrap();
        let info = AppsWindowInfo {
            key: 42,
            stream_id: taovm_application::apps::StreamId::new(1).unwrap(),
            owner_pid: 900,
            bundle_id: bundle.clone(),
            display_name: Some("Safari".to_owned()),
            role: WindowRole::Main,
            phase: StreamPhase::Streaming,
            failure: None,
            first_frame_seen: true,
            size: None,
            focused: false,
            input_ready: false,
        };
        assert!(host_window_survives_snapshot(
            Some(3),
            900,
            &bundle,
            WindowRole::Main,
            Some(3),
            &info
        ));
        assert!(!host_window_survives_snapshot(
            Some(2),
            900,
            &bundle,
            WindowRole::Main,
            Some(3),
            &info
        ));
        assert!(!host_window_survives_snapshot(
            Some(3),
            901,
            &bundle,
            WindowRole::Main,
            Some(3),
            &info
        ));
        assert!(!host_window_survives_snapshot(
            Some(3),
            900,
            &BundleId::parse("com.apple.Terminal").unwrap(),
            WindowRole::Main,
            Some(3),
            &info
        ));
        assert!(!host_window_survives_snapshot(
            Some(3),
            900,
            &bundle,
            WindowRole::Dialog,
            Some(3),
            &info
        ));
    }
}
