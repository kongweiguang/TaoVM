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
use std::{collections::HashMap, sync::Arc};
use taovm_application::ServiceError;
use taovm_application::ServiceErrorCode;
use taovm_application::app_control::{
    AppWindowIdentity, AppWindowOutcome, AppWindowRecordStatus, AppWindowRequest,
    AppWindowRequestKind,
};
use taovm_application::app_shortcuts::{
    HostShortcut, HostShortcutExport, HostShortcutLinkOutcome, ShortcutDispatch,
};
use taovm_application::apps::{
    AppCapability, AppsMutation, AppsOpenResult, AppsOpenStep, AppsSnapshot, AppsSort,
    AppsWindowKey, BundleId, CapabilityStatus, GroupKind, MAX_LAYOUT_ENTRIES, OpenMode,
    StreamPhase, WindowRole,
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
            windows: HashMap::new(),
            pending_windows: Vec::new(),
            pending_activate: Vec::new(),
            icons: HashMap::new(),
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
    /// Last (machine, generation) an automatic request was made for. It prevents a
    /// failing backend from being retried on every frame; the user can still
    /// refresh explicitly or switch machines.
    attempted: Option<(MachineId, Option<u64>)>,
    /// Proxy windows keyed by machine *and* session window key. The window key is
    /// unique only inside one guest session, so a bare key would collide between
    /// two machines.
    windows: HashMap<(MachineId, AppsWindowKey), AnyWindowHandle>,
    /// Main/dialog proxies that must be created on the next render, because a
    /// background callback has no `Window` to open one with.
    pending_windows: Vec<(MachineId, AppsWindowKey)>,
    /// Existing host windows that must be raised on the next render.
    pending_activate: Vec<(MachineId, AppsWindowKey)>,
    /// Decoded icons per machine and bundle; PNG bytes are decoded once per
    /// snapshot, not per frame.
    icons: HashMap<(MachineId, BundleId), Arc<::gpui::RenderImage>>,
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
    /// Drop panel state when the selected machine changes. Proxy windows stay in
    /// the registry so another machine's windows keep working.
    pub(super) fn reset_apps_panel(&mut self) {
        self.apps.snapshot = None;
        self.apps.loading = false;
        self.apps.error = None;
        self.apps.machine = None;
        self.apps.attempted = None;
        self.apps.fixture_seeded = false;
        self.apps.add_open = false;
        self.apps.manage_open = false;
        self.apps.selected.clear();
        self.apps.pending_windows.clear();
        self.apps.pending_activate.clear();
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
        match result {
            Ok(snapshot) => {
                self.apps.machine = Some(snapshot.machine);
                self.apps.icons.clear();
                // Only pinned entries need a decoded icon. This bounds the work
                // to at most two groups of twelve PNGs; the catalog may hold many
                // more rows than the page can display.
                let pinned: Vec<BundleId> = snapshot
                    .groups
                    .iter()
                    .flat_map(|group| group.slots.iter().map(|slot| slot.bundle_id.clone()))
                    .collect();
                for entry in &snapshot.entries {
                    if !pinned
                        .iter()
                        .any(|bundle| bundle.matches(entry.bundle_id()))
                    {
                        continue;
                    }
                    if let Some(icon) = entry.icon()
                        && let Some(render) = icon::icon_image(icon)
                    {
                        self.apps
                            .icons
                            .insert((snapshot.machine, entry.bundle_id().clone()), render);
                    }
                }
                let live: Vec<AppsWindowKey> =
                    snapshot.windows.iter().map(|window| window.key).collect();
                // Close host windows of *this machine* whose proxy record vanished.
                // This happens on a machine restart; the notice already explains
                // why. Windows of another machine are untouched.
                let stale: Vec<(MachineId, AppsWindowKey)> = self
                    .apps
                    .windows
                    .keys()
                    .copied()
                    .filter(|(machine, key)| *machine == snapshot.machine && !live.contains(key))
                    .collect();
                for key in stale {
                    if let Some(handle) = self.apps.windows.remove(&key) {
                        let _ = handle.update(cx, |_, window, _| window.remove_window());
                    }
                }
                // Dialog proxies are opened from adapter records only. Main
                // windows are opened by the explicit gesture.
                for window in &snapshot.windows {
                    let entry = (snapshot.machine, window.key);
                    // Only a live dialog is opened automatically. A dialog the user
                    // closed stays closed, and a failed one keeps its reason.
                    if window.role == WindowRole::Dialog
                        && matches!(
                            window.phase,
                            StreamPhase::AwaitingFirstFrame | StreamPhase::Streaming
                        )
                        && !self.apps.windows.contains_key(&entry)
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
                    Ok(outcome) => this.apply_apps_open(outcome, cx),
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
                        this.apply_apps_open(outcome, cx);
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
            .bg(cx.theme().popover)
            .child(
                div()
                    .text_size(px(12.5))
                    .font_semibold()
                    .text_color(cx.theme().foreground)
                    .child(title),
            )
            .child(text_line(cx, &detail, 11.5));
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
    fn apply_apps_open(&mut self, outcome: AppsOpenResult, cx: &mut Context<Self>) {
        let notice = outcome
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
            });
        let mut reattach = None;
        match &outcome.step {
            AppsOpenStep::Focus { key } => {
                let entry = (outcome.snapshot.machine, *key);
                let live = self
                    .apps
                    .windows
                    .get(&entry)
                    .is_some_and(|handle| super::dialogs::window_exists(cx, *handle));
                if live {
                    self.apps.pending_activate.push(entry);
                } else {
                    // The session still reports a live proxy but the host window
                    // is gone (for example the OS closed it before `Close`
                    // landed). Reattach instead of claiming to focus a window the
                    // user cannot see.
                    reattach = Some(entry);
                }
            }
            AppsOpenStep::Attach { key, .. } => {
                let entry = (outcome.snapshot.machine, *key);
                if self.apps.windows.contains_key(&entry) {
                    self.apps.pending_activate.push(entry);
                } else if !self.apps.pending_windows.contains(&entry) {
                    self.apps.pending_windows.push(entry);
                }
            }
            AppsOpenStep::Activated { .. } => {}
        }
        self.apply_apps_result(Ok(outcome.snapshot), cx);
        self.show_toast(notice, ToastKind::Info, cx);
        if let Some((machine, key)) = reattach {
            self.dispatch_apps_command(
                machine,
                key,
                taovm_application::apps::AppsWindowCommand::Reattach,
                true,
                Some("窗口记录仍在，宿主窗口已关闭；正在重新附着".into()),
                cx,
            );
        }
    }

    /// Dispatch one window command from the workbench (not the proxy window) and
    /// optionally open the host window again when the record returns to a live
    /// phase. Used for the reattach path where the host window vanished.
    fn dispatch_apps_command(
        &mut self,
        machine: MachineId,
        key: AppsWindowKey,
        command: taovm_application::apps::AppsWindowCommand,
        open_after: bool,
        notice: Option<SharedString>,
        cx: &mut Context<Self>,
    ) {
        let request = self.apps.request_generation;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.apps_window_command(machine, key, command) })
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
                        }
                        if let Some(notice) = notice {
                            this.show_toast(notice, ToastKind::Info, cx);
                        }
                    }
                    Err(error) => {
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
        let pending = std::mem::take(&mut self.apps.pending_windows);
        let activate = std::mem::take(&mut self.apps.pending_activate);
        let requests = std::mem::take(&mut self.apps.pending_host_requests);
        if pending.is_empty() && activate.is_empty() && requests.is_empty() {
            return;
        }
        let weak = cx.entity().downgrade();
        window.defer(cx, move |window, cx| {
            let Some(entity) = weak.upgrade() else {
                return;
            };
            entity.update(cx, |this, cx| {
                this.apps.windows.retain(|_, handle| {
                    cx.windows()
                        .iter()
                        .any(|candidate| candidate.window_id() == handle.window_id())
                });
                for (machine, key) in pending {
                    this.open_app_proxy(machine, key, window, cx);
                }
                for entry in activate {
                    if let Some(handle) = this.apps.windows.get(&entry).copied() {
                        let _ = handle.update(cx, |_, window, _| window.activate_window());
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

    /// 在主线程完成一条控制请求，并把真实结果回报给管理器。
    ///
    /// 权威窗口身份由管理器在交接点写入请求（独立审查的阻断缺陷就是视图拿
    /// 缓存快照判定新键）；这里只用请求自带的身份创建窗口，不再读面板快照。
    /// 创建前用管理器的内存记录再核对一次状态，确保用户接管/全部撤销/过期后
    /// 不会再弹出一个已停止的窗口。
    fn fulfill_host_window_request(
        &mut self,
        request: AppWindowRequest,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let entry = (request.machine, request.key());
        // 记录状态是管理器的事实：已被停止/过期/失败的请求不得再执行。
        let record_status = self
            .backend
            .apps_host_window_records(request.machine)
            .ok()
            .and_then(|records| {
                records
                    .into_iter()
                    .rev()
                    .find(|record| record.id == request.id)
            })
            .map(|record| record.status);
        let status = match record_status {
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
            .copied()
            .filter(|handle| super::dialogs::window_exists(cx, *handle));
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
                self.open_app_proxy_with(request.machine, &request.identity, activate, window, cx);
                let presented = self
                    .apps
                    .windows
                    .get(&entry)
                    .is_some_and(|handle| super::dialogs::window_exists(cx, *handle));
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
        // 用户点的磁贴：这是本地显式手势，允许建窗并置前。
        self.open_app_proxy_with(machine, &identity, true, window, cx);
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
        activate: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = identity.key;
        if let Some(handle) = self
            .apps
            .windows
            .get(&(machine, key))
            .copied()
            .filter(|handle| super::dialogs::window_exists(cx, *handle))
        {
            if activate {
                let _ = handle.update(cx, |_, window, _| window.activate_window());
            }
            return;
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
                        machine_name: machine_for_view,
                        key,
                        title: title_for_view,
                        role,
                    },
                )
            })
        }) {
            Ok((handle, view)) => {
                self.apps.windows.insert((machine, key), handle);
                // The proxy notifies after commands that change the session's
                // window set (dialog adoption, rebind, reattach, close).
                let subscription = cx.subscribe(
                    &view,
                    move |this, _source, _event: &proxy::AppsWindowEvent, cx| {
                        this.refresh_apps_snapshot(machine, cx);
                    },
                );
                self.apps.window_subscriptions.push(subscription);
                view.update(cx, |view, cx| view.start(cx));
            }
            Err(error) => {
                self.show_toast(format!("无法打开应用窗口：{error}"), ToastKind::Info, cx);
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
    /// generation used for routing and the name used in window titles.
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

        let header = components::card_header(cx, "常用应用").child(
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
        if let Some(snapshot) = self.apps.snapshot.as_ref()
            && let Some(detail) = snapshot.adapter_detail.as_ref()
        {
            let title = if snapshot.adapter.is_fixture() {
                "隔离夹具（仅验证）"
            } else {
                "应用通道未就绪"
            };
            // A fixture may serve a synthetic session on a stopped machine. Say
            // so explicitly: the machine is not running and nothing here is a
            // real guest fact.
            let offline = snapshot.adapter.is_fixture() && snapshot.machine_generation.is_none();
            let text = if offline {
                format!(
                    "{detail} · {} · 机器未运行，仅为合成会话，不代表安装或启动成功",
                    snapshot.readiness_label
                )
            } else {
                format!("{detail} · {}", snapshot.readiness_label)
            };
            body = body.child(components::notice_panel(cx, title, text));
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
                                .text_size(px(11.5))
                                .truncate()
                                .text_color(cx.theme().foreground)
                                .child(slot.display_name.clone()),
                        )
                        .when(slot.running, |this| {
                            this.child(
                                div()
                                    .text_size(px(10.5))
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
                                    .text_size(px(10.5))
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
            _ => {
                body = body.child(text_line(cx, "暂无常用应用", 12.));
                body = body.child(text_line(
                    cx,
                    if catalog_usable {
                        "从“添加应用…”选择要固定到这里的应用。"
                    } else {
                        "应用目录尚未就绪；在来宾运行 taovm-tools --apps 后再刷新，这里不会放示例应用或占位图标。"
                    },
                    11.5,
                ));
            }
        }

        // Capability rows: shown when something is blocked or degraded, with the
        // fixed next step from the rule layer. A user must be able to tell why a
        // tile is disabled.
        if let Some(snapshot) = self.apps.snapshot.as_ref() {
            let blocked: Vec<_> = snapshot
                .report
                .entries
                .iter()
                .filter(|entry| !entry.status.is_usable() || entry.status.limitation().is_some())
                .collect();
            if !blocked.is_empty() {
                let mut gate = v_flex().gap_1().pt_1();
                gate = gate.child(text_line(cx, "能力状态", 11.5));
                for entry in blocked.iter().take(7) {
                    gate = gate.child(
                        h_flex()
                            .gap_2()
                            .items_start()
                            .child(
                                div()
                                    .w(px(96.))
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(entry.capability.label()),
                            )
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(cx.theme().foreground)
                                            .child(status_text(entry.status)),
                                    )
                                    .when_some(entry.action, |this, action| {
                                        this.child(
                                            div()
                                                .text_size(px(11.))
                                                .line_height(px(16.))
                                                .text_color(cx.theme().muted_foreground)
                                                .child(action),
                                        )
                                    }),
                            ),
                    );
                }
                body = body.child(gate);
            }
        }

        let mut footer = h_flex().gap_2().pt_1();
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
        if fixture_mode {
            footer = footer.child(text_line(
                cx,
                "隔离夹具提供合成应用、合成帧与一个合成对话框；不是真实来宾，也不提供输入。",
                11.,
            ));
        }
        body = body.child(footer);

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
                11.5,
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
                    .text_size(px(11.5))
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
                11.,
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
                11.5,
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

        let mut sort_row = h_flex().gap_1().child(text_line(cx, "排序", 11.5));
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
            rows = rows.child(text_line(cx, "当前分组没有入口。", 11.5));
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
                11.,
            ))
            .child(rows)
            .when_some(last_export, |this, export| {
                this.child(
                    v_flex()
                        .gap_1()
                        .pt_1()
                        .child(text_line(cx, "已导出宿主快捷方式", 11.5))
                        .child(
                            div()
                                .w_full()
                                .min_w_0()
                                .text_size(px(11.5))
                                .truncate()
                                .text_color(cx.theme().muted_foreground)
                                .child(export.path.clone()),
                        )
                        .child(text_line(
                            cx,
                            "描述文件不含路径、命令或参数；生成的 .lnk 指向当前产品 exe，产品移动或升级后需重新导出。",
                            11.,
                        ))
                        .when_some(last_link, |this, path| {
                            this.child(text_line(cx, "Windows 快捷方式", 11.5)).child(
                                div()
                                    .w_full()
                                    .min_w_0()
                                    .text_size(px(11.5))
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
/// second vocabulary for the same modes.
fn segment_button(
    id: impl Into<::gpui::ElementId>,
    label: &'static str,
    selected: bool,
    on_click: impl Fn(&::gpui::ClickEvent, &mut Window, &mut ::gpui::App) + 'static,
) -> Button {
    let _ = id;
    components::segment(label, selected).on_click(move |event, window, cx| {
        on_click(event, window, cx);
    })
}

/// A quiet one-line label. Using a helper keeps the section free of repeated
/// typography constants that would drift from the reviewed spec.
fn text_line(cx: &::gpui::App, text: &str, size: f32) -> impl IntoElement {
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

    /// 有限重试的等待必须有下界与上界：既不能忙等，也不能无限拖住。
    #[test]
    fn retry_delay_is_bounded_and_never_busy_loops() {
        assert_eq!(clamp_retry_delay(0), MIN_HOST_RETRY_DELAY_MILLIS);
        assert_eq!(clamp_retry_delay(150), 150);
        assert_eq!(clamp_retry_delay(400), 400);
        assert_eq!(clamp_retry_delay(u64::MAX), MAX_HOST_RETRY_DELAY_MILLIS);
    }
}
