// @author kongweiguang

//! One native host window that represents one guest app window.
//!
//! Two paths live here, and both are real product paths rather than previews:
//!
//! * **Frames.** The window polls the authenticated adapter through
//!   `WorkbenchBackend::apps_next_frame`. The application layer validates
//!   generation, stream, sequence, window identity and budget before pixels are
//!   exposed; this module only converts BGRA bytes into a render image. A
//!   rejected or late frame is simply not shown, never patched into the old
//!   picture.
//! * **Input.** Host events are forwarded only when the window currently owns
//!   focus and the application gate accepts them. Every key/button press is
//!   tracked by the application layer and released on focus loss, close,
//!   reconnect, rebind or channel failure. There is no second input path and no
//!   desktop-crop fallback.
//!
//! Closing the window sends a close command that only detaches the proxy. The
//! guest app keeps running; reopening reuses the same window identity and never
//! starts a second instance.

use super::geometry;
use super::input::{HeldModifiers, ImeComposition, PressedButtons, utf16_len};
use crate::shortcuts;
use crate::titlebar;
use crate::window_images::WindowImages;
use crate::workbench::drop::{self, GuestDropUi};
use crate::{components, error::UiError};
use ::gpui::{
    AnyElement, AppContext as _, Bounds, Context, ElementInputHandler, EntityInputHandler,
    ExternalPaths, FocusHandle, Focusable, ImageSource, InteractiveElement as _, IntoElement,
    ObjectFit, ParentElement as _, Pixels, Render, SharedString, StatefulInteractiveElement as _,
    Styled as _, StyledImage as _, Subscription, Task, UTF16Selection, Window, WindowBounds,
    WindowOptions, canvas, div, img, point, px, size,
};
use gpui_kit::TitlebarOptions;
use gpui_kit::assets::IconName;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Sizable as _, StyledExt as _, TitleBar,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use std::{
    cell::Cell,
    collections::{BTreeMap, VecDeque},
    rc::Rc,
    sync::{Arc, Mutex},
    time::Duration,
};
use taovm_application::apps::{
    AppCapability, AppsFramePoll, AppsInputEvent, AppsPointerButton, AppsSnapshot,
    AppsWindowCommand, AppsWindowGuard, AppsWindowInfo, AppsWindowInstance, AppsWindowKey,
    AppsWindowOwnerId, BundleId, CapabilityStatus, CaptureFailure, Limitation, Size, StreamId,
    StreamPhase, WindowRole,
};
use taovm_application::{ServiceError, ServiceErrorCode, WorkbenchBackend};
use taovm_domain::MachineId;

/// How long one frame poll may wait in the adapter. Short enough that focus and
/// input for other windows are not noticeably delayed, long enough to avoid a
/// busy loop when the guest is idle.
const FRAME_TIMEOUT_MILLIS: u64 = 450;
/// Idle delay before re-reading the session when a window is not streaming.
const SESSION_RETRY: Duration = Duration::from_millis(650);
/// Input is sent one event at a time; the queue is a protective bound, not a
/// normal path (a burst of pointer moves is coalesced before it enters).
const MAX_INPUT_QUEUE: usize = 32;

/// Whether an input event is a recovery release rather than ordinary guest input.
/// Releases get a separate capacity budget so a full motion/key queue cannot strand
/// a pressed button or key in the guest.
fn is_release_input(event: &AppsInputEvent) -> bool {
    matches!(
        event,
        AppsInputEvent::PointerButton { pressed: false, .. }
            | AppsInputEvent::Key { pressed: false, .. }
    )
}

/// Enqueue one event while preserving the ordering boundaries between motion,
/// buttons, keys and text. Only a motion already at the back can be replaced:
/// deleting older moves would make a queued click land at the wrong coordinate.
/// Ordinary events have a bounded budget; releases use a separate recovery budget
/// and are never rejected just because that ordinary budget is full.
fn enqueue_apps_input(queue: &mut VecDeque<AppsInputEvent>, event: AppsInputEvent) -> bool {
    if matches!(&event, AppsInputEvent::PointerMove { .. })
        && let Some(back) = queue.back_mut()
        && matches!(back, AppsInputEvent::PointerMove { .. })
    {
        *back = event;
        return true;
    }
    if !is_release_input(&event)
        && queue
            .iter()
            .filter(|queued| !is_release_input(queued))
            .count()
            >= MAX_INPUT_QUEUE
    {
        return false;
    }
    // Release events are bounded by the held host buttons/keys tracked by the
    // view, rather than by the ordinary-event budget. Keeping them acceptable is
    // what makes overflow recovery unable to leave a guest button or key down.
    queue.push_back(event);
    true
}

/// Calculate the guest size from the measured content canvas when available.
/// Before the first prepaint, subtract the shared title bar from the outer
/// window; subsequent measurements also exclude the footer and inline notices.
fn surface_guest_size(
    outer: (f32, f32),
    measured_canvas: Option<(f32, f32)>,
    scale: f32,
) -> (u32, u32) {
    let (width, height) = measured_canvas
        .filter(|(width, height)| *width > 0. && *height > 0.)
        .unwrap_or_else(|| {
            geometry::content_surface_size(outer.0, outer.1, titlebar::TITLE_BAR_HEIGHT)
        });
    geometry::guest_size(width, height, scale)
}

/// Window options for one proxy.
///
/// Placement reuses [`geometry::proxy_bounds`] against the parent window's
/// bounds: the parent is the surface the user is working in, and clamping to it
/// guarantees the new window is immediately reachable even on a small display.
/// The size floor comes from the reviewed spec, and the guest mapping divides by
/// the DPI scale when a resize is reported.
pub(super) fn proxy_window_options(
    parent: &mut Window,
    ordinal: usize,
    title: &str,
    role: WindowRole,
    guest: Option<Size>,
) -> WindowOptions {
    let parent_bounds: Bounds<Pixels> = parent.bounds();
    let scale = parent.scale_factor();
    let placement = geometry::proxy_bounds(Some(parent_bounds), ordinal);
    let (preferred_width, preferred_height, min_width, min_height): (f32, f32, f32, f32) =
        match role {
            WindowRole::Main => (
                900.,
                620.,
                geometry::MIN_PROXY_WIDTH,
                geometry::MIN_PROXY_HEIGHT,
            ),
            WindowRole::Dialog => (560., 420., 420., 300.),
        };
    let available_width = (parent_bounds.size.width.as_f32() - 40.).max(min_width);
    let available_height = (parent_bounds.size.height.as_f32() - 40.).max(min_height);
    let (restored_width, restored_height) =
        geometry::initial_proxy_size(guest, scale, (preferred_width, preferred_height));
    let width = restored_width
        .min(placement.size.width.as_f32())
        .min(available_width)
        .max(min_width.min(available_width));
    let height = restored_height
        .min(placement.size.height.as_f32())
        .min(available_height)
        .max(min_height.min(available_height));
    let max_x = (parent_bounds.origin.x.as_f32() + parent_bounds.size.width.as_f32() - width)
        .max(parent_bounds.origin.x.as_f32());
    let max_y = (parent_bounds.origin.y.as_f32() + parent_bounds.size.height.as_f32() - height)
        .max(parent_bounds.origin.y.as_f32());
    let origin_x = placement
        .origin
        .x
        .as_f32()
        .clamp(parent_bounds.origin.x.as_f32(), max_x);
    let origin_y = placement
        .origin
        .y
        .as_f32()
        .clamp(parent_bounds.origin.y.as_f32(), max_y);

    let mut options = TitleBar::window_options();
    options.window_bounds = Some(WindowBounds::Windowed(Bounds::new(
        point(px(origin_x), px(origin_y)),
        size(px(width), px(height)),
    )));
    options.window_min_size = Some(size(px(min_width.min(width)), px(min_height.min(height))));
    options.titlebar = Some(TitlebarOptions {
        title: Some(title.into()),
        ..TitleBar::title_bar_options()
    });
    options
}

/// Everything one proxy window needs at construction. Grouping these keeps the
/// constructor below the argument ceiling without hiding which facts are
/// required; every field is a record or an identity, never a captured frame.
pub(super) struct ProxyRequest {
    pub backend: Arc<dyn WorkbenchBackend>,
    pub machine: MachineId,
    pub machine_generation: Option<u64>,
    pub session_generation: u64,
    pub machine_name: SharedString,
    pub key: AppsWindowKey,
    pub owner: AppsWindowOwnerId,
    pub stream_id: StreamId,
    pub owner_pid: u32,
    pub bundle_id: BundleId,
    pub title: SharedString,
    pub role: WindowRole,
}

/// Serializes focus commands without sharing the mutation `busy` gate.
///
/// Activation and deactivation can fire in the same frame, and a focus command
/// must never be dropped because a retry/reopen happens to be in flight: dropping
/// the final activation leaves `focused` empty, and clicking inside an already
/// active window does not fire activation again, so input would stay refused with
/// no explanation. One command is in flight and the latest intent is remembered.
#[derive(Debug, Default)]
struct FocusQueue {
    in_flight: bool,
    pending: Option<AppsWindowCommand>,
}

impl FocusQueue {
    /// Record one intent; returns the command to send now, if any.
    fn request(&mut self, command: AppsWindowCommand) -> Option<AppsWindowCommand> {
        if self.in_flight {
            self.pending = Some(command);
            return None;
        }
        self.in_flight = true;
        Some(command)
    }

    /// Mark the in-flight command done; returns the latest pending intent, which
    /// becomes the new in-flight command.
    fn complete(&mut self) -> Option<AppsWindowCommand> {
        self.in_flight = false;
        let next = self.pending.take();
        if next.is_some() {
            self.in_flight = true;
        }
        next
    }

    /// Whether a focus command is currently in flight.
    const fn is_in_flight(&self) -> bool {
        self.in_flight
    }
}

/// 快照是否带来了新的会话/引擎代次。
///
/// 代理窗口每次应用权威快照都更新自己的会话戳；这个纯判定用于决定是否
/// 通知工作台更新宿主窗口条目的戳，确保重连后的关闭清除不会被旧戳拒绝。
fn snapshot_updates_session_stamp(
    current_machine_generation: Option<u64>,
    current_session_generation: u64,
    snapshot_machine_generation: Option<u64>,
    snapshot_session_generation: u64,
) -> bool {
    current_machine_generation != snapshot_machine_generation
        || current_session_generation != snapshot_session_generation
}

/// Event emitted by a proxy window after a command changed the session's window
/// set or state. The workbench listens so a dialog adopted from the proxy's
/// "查找对话框" action actually gets a host window instead of staying invisible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AppsWindowEvent {
    SessionChanged {
        machine_generation: Option<u64>,
        session_generation: u64,
        window_live: bool,
    },
}

impl ::gpui::EventEmitter<AppsWindowEvent> for AppsWindowView {}

/// 一个代理窗口的统一资源拥有者：持有后端清理所需身份与幂等关闭标记。
///
/// 为什么需要它：工作台会在快照失效/代次变化/同键重建时直接
/// `remove_window()`，不会触发平台关闭钩子，也不可能逐个按钮回调。
/// 关闭与显式恢复类命令都登记在同一个所有权状态里：本地展示记录同步清理，
/// 在途恢复完成后才异步派发一次带原窗口所有权的受控 Close，任一顺序都不漏流。
struct ProxyWindowOwner {
    coordinator: Arc<ProxyCloseCoordinator>,
    local_closed: bool,
}

/// 显式恢复命令开始时的所有权与实例快照；与统一帧/写回守护共用同一结构。
type ProxyCommandBooking = AppsWindowGuard;

/// 发给后端的一次受控关闭请求，保留发起该窗口时的所有权身份。
#[derive(Clone)]
struct RemoteCloseRequest {
    machine: MachineId,
    machine_generation: Option<u64>,
    session_generation: u64,
    owner: AppsWindowOwnerId,
    instance: AppsWindowInstance,
}

/// 一个宿主代理窗口的关闭/恢复收敛状态。
///
/// `in_flight` 记录已经发出但尚未返回的显式恢复命令；关闭请求只把 `closed`
/// 置位，必须等在途命令落定并采纳其结果中的新会话/身份后再派发一次 Close。
/// 这样无论先到 Close 还是先完成 Reopen/Retry/Rebind，都不会留下无宿主流。
struct ProxyCloseState {
    machine_generation: Option<u64>,
    session_generation: u64,
    instance: AppsWindowInstance,
    in_flight: usize,
    closed: bool,
    remote_dispatched: bool,
}

impl ProxyCloseState {
    /// 建立一份窗口所有权状态；引擎代次在建窗时冻结，快照只能更新同代次身份。
    fn new(
        machine_generation: Option<u64>,
        session_generation: u64,
        instance: AppsWindowInstance,
    ) -> Self {
        Self {
            machine_generation,
            session_generation,
            instance,
            in_flight: 0,
            closed: false,
            remote_dispatched: false,
        }
    }
}

/// 判断一份权威快照是否仍是这个宿主代理窗口绑定的同一来宾实例。
///
/// 同代次同键的新实例只有 `stream_id` 不同，必须允许同一宿主窗口在自己的
/// 重开/重试后更新到新 stream；但跨引擎代次、不同 pid/bundle/角色或未经显式
/// 换绑的陌生窗口绝不能被旧视图采纳，否则旧 Close 会带上新实例身份。
fn close_identity_adopts_record(
    original_machine_generation: Option<u64>,
    original: &AppsWindowInstance,
    snapshot_machine_generation: Option<u64>,
    record: &AppsWindowInfo,
    allow_rebind: bool,
) -> bool {
    if snapshot_machine_generation != original_machine_generation || record.key != original.key {
        return false;
    }
    let same_guest = record.owner_pid == original.owner_pid
        && record.bundle_id.matches(&original.bundle_id)
        && record.role == original.role;
    same_guest || (allow_rebind && record.bundle_id.matches(&original.bundle_id))
}

/// 在不阻塞 UI 的独立工作线程上执行一次远程收尾动作。
///
/// 线程创建失败时绝不回退到调用线程同步等待：本地授权与展示记录已经撤销，
/// 远端清理由会话/管理器关闭兜底，界面不能因此冻结。
fn spawn_remote_thread(action: impl FnOnce() + Send + 'static) {
    let spawned = std::thread::Builder::new()
        .name("taovm-app-close".to_owned())
        .spawn(action);
    let _ = spawned;
}

/// 把一次窗口关闭请求派发到工作线程；带窗口所有权身份，旧窗口不会命中新窗。
fn spawn_remote_close(backend: Arc<dyn WorkbenchBackend>, request: RemoteCloseRequest) {
    spawn_remote_thread(move || {
        let _ = backend.apps_close_window(
            request.machine,
            request.machine_generation,
            request.session_generation,
            request.owner,
            request.instance,
        );
    });
}

/// 把仍属于当前所有权与代次的快照身份收敛进关闭状态。
///
/// 会话代次在同引擎代次内单调递增：系统重连推高代次后，旧快照或旧回调不能
/// 把协调器回退到旧代次；只有当前或更新的快照才能更新身份。
fn observe_proxy_snapshot(
    state: &mut ProxyCloseState,
    machine_generation: Option<u64>,
    session_generation: u64,
    record: Option<&AppsWindowInfo>,
    allow_rebind: bool,
) {
    if state.machine_generation != machine_generation
        || session_generation < state.session_generation
    {
        return;
    }
    state.session_generation = session_generation;
    let Some(record) = record else {
        return;
    };
    if close_identity_adopts_record(
        state.machine_generation,
        &state.instance,
        machine_generation,
        record,
        allow_rebind,
    ) {
        state.instance = AppsWindowInstance::from_window_info(record);
    }
}

/// 登记一条已派发的显式恢复命令；关闭请求之后不再允许新的恢复命令。
fn begin_proxy_command(
    state: &mut ProxyCloseState,
    owner: AppsWindowOwnerId,
) -> Option<ProxyCommandBooking> {
    if state.closed {
        return None;
    }
    state.in_flight = state.in_flight.saturating_add(1);
    Some(ProxyCommandBooking {
        machine_generation: state.machine_generation,
        session_generation: state.session_generation,
        owner,
        instance: state.instance.clone(),
    })
}

/// 取出唯一一次远程 Close 请求；只有关闭已请求且所有在途恢复都已落定时才产生。
fn take_remote_close(
    state: &mut ProxyCloseState,
    machine: MachineId,
    owner: AppsWindowOwnerId,
) -> Option<RemoteCloseRequest> {
    if !state.closed || state.in_flight != 0 || state.remote_dispatched {
        return None;
    }
    state.remote_dispatched = true;
    Some(RemoteCloseRequest {
        machine,
        machine_generation: state.machine_generation,
        session_generation: state.session_generation,
        owner,
        instance: state.instance.clone(),
    })
}

/// 完成一条在途恢复命令：采纳同所有权的新身份，必要时补发唯一一次 Close。
fn complete_proxy_command(
    state: &mut ProxyCloseState,
    machine: MachineId,
    owner: AppsWindowOwnerId,
    allow_rebind: bool,
    result: Option<(Option<u64>, u64, Option<&AppsWindowInfo>)>,
) -> Option<RemoteCloseRequest> {
    if let Some((machine_generation, session_generation, record)) = result
        && machine_generation == state.machine_generation
        && session_generation >= state.session_generation
        && let Some(record) = record
        && close_identity_adopts_record(
            state.machine_generation,
            &state.instance,
            machine_generation,
            record,
            allow_rebind,
        )
    {
        state.session_generation = session_generation;
        state.instance = AppsWindowInstance::from_window_info(record);
    }
    state.in_flight = state.in_flight.saturating_sub(1);
    take_remote_close(state, machine, owner)
}

/// 请求关闭当前所有权；无在途命令时立即返回一次远程 Close，否则等待收敛。
fn request_proxy_close(
    state: &mut ProxyCloseState,
    machine: MachineId,
    owner: AppsWindowOwnerId,
) -> Option<RemoteCloseRequest> {
    state.closed = true;
    take_remote_close(state, machine, owner)
}

/// 持有后端与共享状态的窗口关闭协调器，视图和后台命令任务共享同一所有权。
struct ProxyCloseCoordinator {
    backend: Arc<dyn WorkbenchBackend>,
    machine: MachineId,
    owner: AppsWindowOwnerId,
    state: Mutex<ProxyCloseState>,
}

impl ProxyCloseCoordinator {
    /// 建立协调器；初始身份来自建窗时已确认的窗口记录。
    fn new(
        backend: Arc<dyn WorkbenchBackend>,
        machine: MachineId,
        owner: AppsWindowOwnerId,
        machine_generation: Option<u64>,
        session_generation: u64,
        instance: AppsWindowInstance,
    ) -> Self {
        Self {
            backend,
            machine,
            owner,
            state: Mutex::new(ProxyCloseState::new(
                machine_generation,
                session_generation,
                instance,
            )),
        }
    }

    /// 锁内状态只在极短临界区内复制/更新，不放任何后端调用。
    fn lock(&self) -> std::sync::MutexGuard<'_, ProxyCloseState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 从权威快照更新关闭身份；跨代次/陌生实例不会覆盖当前所有权身份。
    fn observe_snapshot(
        &self,
        machine_generation: Option<u64>,
        session_generation: u64,
        record: Option<&AppsWindowInfo>,
        allow_rebind: bool,
    ) {
        observe_proxy_snapshot(
            &mut self.lock(),
            machine_generation,
            session_generation,
            record,
            allow_rebind,
        );
    }

    /// 关闭已请求后拒绝再启动新的恢复命令。
    fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// 登记一条显式恢复命令，返回派发时的所有权与原实例快照。
    fn begin_command(&self) -> Option<ProxyCommandBooking> {
        begin_proxy_command(&mut self.lock(), self.owner)
    }

    /// 为非恢复类窗口写回（焦点/输入/尺寸）取当前所有权与实例守护。
    /// 关闭已请求或旧视图已退出时返回 None；真正线性化判定仍在服务端唯一表。
    fn write_booking(&self) -> Option<ProxyCommandBooking> {
        let state = self.lock();
        if state.closed {
            return None;
        }
        Some(ProxyCommandBooking {
            machine_generation: state.machine_generation,
            session_generation: state.session_generation,
            owner: self.owner,
            instance: state.instance.clone(),
        })
    }

    /// 在途命令结束（无论视图是否仍存活）；若关闭在等待则派发唯一 Close。
    fn complete_command(&self, allow_rebind: bool, result: &Result<AppsSnapshot, ServiceError>) {
        self.complete_command_with_snapshot(allow_rebind, result.as_ref().ok());
    }

    /// 用权威身份快照完成在途命令；重连失败时界面仍会读回新会话戳快照，
    /// 用它收敛关闭而不是等到旧会话代次误判。
    fn complete_command_with_snapshot(&self, allow_rebind: bool, snapshot: Option<&AppsSnapshot>) {
        let request = {
            let mut state = self.lock();
            let key = state.instance.key;
            let view = snapshot.map(|snapshot| {
                (
                    snapshot.machine_generation,
                    snapshot.session_generation,
                    snapshot.window(key),
                )
            });
            complete_proxy_command(&mut state, self.machine, self.owner, allow_rebind, view)
        };
        if let Some(request) = request {
            spawn_remote_close(self.backend.clone(), request);
        }
    }

    /// 读取同步清理本地展示记录所需的最新会话戳与窗口键。
    fn local_identity(&self) -> (Option<u64>, u64, AppsWindowKey) {
        let state = self.lock();
        (
            state.machine_generation,
            state.session_generation,
            state.instance.key,
        )
    }

    /// 同步同机其他代理窗口在系统重连后的新会话代次。
    ///
    /// 所有权与 stream 实例不变（重连只推进会话代次并重启采集），所以这里只
    /// 单调推高代次；已关闭、跨引擎代次或回退代次都不采纳。
    fn sync_reconnect_generation(
        &self,
        machine_generation: Option<u64>,
        session_generation: u64,
    ) -> bool {
        let mut state = self.lock();
        if state.closed
            || state.machine_generation != machine_generation
            || session_generation <= state.session_generation
        {
            return false;
        }
        state.session_generation = session_generation;
        true
    }

    /// 请求关闭并可能立即返回远程 Close 请求；在途恢复由完成回调续接。
    fn request_close(&self) -> Option<RemoteCloseRequest> {
        request_proxy_close(&mut self.lock(), self.machine, self.owner)
    }
}

impl ProxyWindowOwner {
    /// 建立统一窗口所有权；后端、机器与所有权标识在视图生命周期内不变。
    fn new(
        backend: Arc<dyn WorkbenchBackend>,
        machine: MachineId,
        owner: AppsWindowOwnerId,
        machine_generation: Option<u64>,
        session_generation: u64,
        instance: AppsWindowInstance,
    ) -> Self {
        Self {
            coordinator: Arc::new(ProxyCloseCoordinator::new(
                backend,
                machine,
                owner,
                machine_generation,
                session_generation,
                instance,
            )),
            local_closed: false,
        }
    }

    /// 从权威快照更新仍属于同一来宾实例的会话戳与 stream 身份；旧机器代次、
    /// 陌生窗口或另一应用的记录不采纳，避免旧回调把新窗当成自己的关闭目标。
    fn observe_snapshot(
        &self,
        machine_generation: Option<u64>,
        session_generation: u64,
        record: Option<&AppsWindowInfo>,
        allow_rebind: bool,
    ) {
        self.coordinator.observe_snapshot(
            machine_generation,
            session_generation,
            record,
            allow_rebind,
        );
    }

    /// 同步清除本地展示记录，并把远程关闭交给统一所有权协调器唯一派发。
    fn close(&mut self) {
        if !self.local_closed {
            self.local_closed = true;
            let (machine_generation, session_generation, key) = self.coordinator.local_identity();
            let _ = self.coordinator.backend.apps_forget_host_window(
                self.coordinator.machine,
                machine_generation,
                session_generation,
                key,
            );
        }
        if let Some(request) = self.coordinator.request_close() {
            spawn_remote_close(self.coordinator.backend.clone(), request);
        }
    }
}

impl Drop for ProxyWindowOwner {
    /// 视图被任何路径销毁时完成幂等收尾。
    fn drop(&mut self) {
        self.close();
    }
}

/// One proxy window view.
pub(super) struct AppsWindowView {
    backend: Arc<dyn WorkbenchBackend>,
    machine: MachineId,
    machine_generation: Option<u64>,
    session_generation: u64,
    machine_name: SharedString,
    key: AppsWindowKey,
    title: SharedString,
    role: WindowRole,
    focus_handle: FocusHandle,
    snapshot: Option<AppsSnapshot>,
    error: Option<UiError>,
    notice: Option<SharedString>,
    busy: bool,
    /// Last guest size handed to the backend, so a resize burst sends one value.
    last_size: Option<(u32, u32)>,
    /// Latest validated frame and its sequence. `frame_seq` is the cursor sent to
    /// the next poll; a lower sequence arriving late is ignored.
    images: WindowImages<()>,
    frame_seq: u64,
    frame_size: Option<(u32, u32)>,
    /// Canvas bounds for normalizing pointer coordinates into the guest surface.
    canvas_bounds: Rc<Cell<Bounds<Pixels>>>,
    /// Host IME composition state. It is host-local until it commits, and it owns
    /// the keystrokes it consumed so the guest never receives both the keys and
    /// the composed text.
    ime: ImeComposition,
    /// Sequential input queue. One event is in flight; pointer moves are
    /// coalesced so a drag does not replay dozens of positions.
    input_queue: VecDeque<AppsInputEvent>,
    input_busy: bool,
    /// Only accepted presses are eligible for a later guest release.
    pressed_buttons: PressedButtons<::gpui::MouseButton>,
    /// Key releases remember the modifiers of the accepted press so cleanup
    /// clears the same guest chord rather than a different modifier state.
    pressed_keys: BTreeMap<String, taovm_application::AppsKeyModifiers>,
    /// Focus commands have their own queue: they must not be dropped or delayed
    /// by retry/reopen/rebind, which share `busy`.
    focus: FocusQueue,
    /// Set when a frame is accepted while the window is already active but the
    /// session has no focus (for example the first frame arrived after the
    /// activation event). Consumed once per session generation.
    focus_sync_pending: bool,
    /// Session generation that already received the automatic focus sync, so a
    /// failing focus does not become a per-frame command loop.
    focus_sync_attempted_generation: u64,
    /// Session generation the current picture belongs to; a reconnect clears it.
    frame_generation: u64,
    frame_loop: Option<Task<()>>,
    started: bool,
    /// 代理窗口的统一生命周期拥有者；程序化销毁也由 Drop 触发清理。
    /// 拖放面板声明在 lifecycle 之前：即使视图被直接析构（退出/父窗口销毁），
    /// 也是先同步撤销本地拖放授权，再由 lifecycle 异步派发一次远程 Close。
    guest_drop: GuestDropUi,
    lifecycle: ProxyWindowOwner,
    /// 显式重绑进行中时才允许代理视图采纳换了 pid 的同应用窗口；普通快照
    /// 不能用陌生实例替换关闭身份，否则旧 Close 会误关同键新窗。
    rebind_pending: bool,
    _subscriptions: Vec<Subscription>,
}

impl AppsWindowView {
    /// Install focus, resize and close hooks. The close hook also evicts the last drawn frame.
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>, request: ProxyRequest) -> Self {
        let ProxyRequest {
            backend,
            machine,
            machine_generation,
            session_generation,
            machine_name,
            key,
            owner,
            stream_id,
            owner_pid,
            bundle_id,
            title,
            role,
        } = request;
        let focus_handle = cx.focus_handle();
        // Activation is the focus hand-off trigger. Failures are expected before
        // the first frame and are explained in the body, not shown as errors.
        let activation = cx.observe_window_activation(window, |this, window, cx| {
            let command = if window.is_window_active() {
                AppsWindowCommand::Focus
            } else {
                AppsWindowCommand::FocusLost
            };
            this.request_focus(command, cx);
        });

        // A host resize must be reported as a guest size, not forwarded as raw
        // host pixels: the guest surface is in points and the display may be
        // scaled. The window debounces the value it sends.
        let bounds = cx.observe_window_bounds(window, |this, window, cx| {
            this.report_size(window, cx);
        });

        let weak = cx.entity().downgrade();
        window.on_window_should_close(cx, move |window, cx| {
            if let Some(view) = weak.upgrade() {
                view.update(cx, |this, cx| this.close_retaining(window, cx));
            }
            true
        });

        let initial_focus = focus_handle.clone();
        window.defer(cx, move |window, cx| {
            window.focus(&initial_focus, cx);
        });
        let lifecycle_backend = backend.clone();
        let instance = AppsWindowInstance {
            key,
            stream_id,
            owner_pid,
            bundle_id,
            role,
        };

        Self {
            backend,
            machine,
            machine_generation,
            session_generation,
            machine_name,
            key,
            title,
            role,
            focus_handle,
            snapshot: None,
            error: None,
            notice: None,
            busy: false,
            last_size: None,
            images: WindowImages::default(),
            frame_seq: 0,
            frame_size: None,
            canvas_bounds: Rc::new(Cell::new(Bounds::new(
                point(px(0.), px(0.)),
                size(px(0.), px(0.)),
            ))),
            ime: ImeComposition::default(),
            input_queue: VecDeque::new(),
            input_busy: false,
            pressed_buttons: PressedButtons::default(),
            pressed_keys: BTreeMap::new(),
            focus: FocusQueue::default(),
            focus_sync_pending: false,
            focus_sync_attempted_generation: 0,
            frame_generation: 0,
            frame_loop: None,
            started: false,
            guest_drop: GuestDropUi::default(),
            lifecycle: ProxyWindowOwner::new(
                lifecycle_backend,
                machine,
                owner,
                machine_generation,
                session_generation,
                instance,
            ),
            rebind_pending: false,
            _subscriptions: vec![activation, bounds],
        }
    }

    /// Read the first snapshot and start the frame loop.
    pub(super) fn start(&mut self, cx: &mut Context<Self>) {
        if self.started {
            return;
        }
        self.started = true;
        self.reload(cx);
        self.start_frame_loop(cx);
    }

    /// Read the machine snapshot and keep only this window's record.
    fn reload(&mut self, cx: &mut Context<Self>) {
        self.busy = true;
        let backend = self.backend.clone();
        let id = self.machine;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.apps_snapshot(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                let changed = this.apply_snapshot(result, cx);
                if changed {
                    this.emit_session_event(cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Quiet status refresh used by the frame loop: it never toggles `busy`, so
    /// buttons do not flicker every poll while the window is idle or failed.
    fn reload_quiet(&mut self, cx: &mut Context<Self>) {
        let backend = self.backend.clone();
        let id = self.machine;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.apps_snapshot(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                let changed = this.apply_snapshot(result, cx);
                if changed {
                    this.emit_session_event(cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 通知工作台当前真实会话戳与窗口存活相位；未选中机器的后台代理也靠它更新
    /// 宿主窗口条目，否则重连后的关闭仍会用旧会话戳而被管理器拒绝。
    fn emit_session_event(&self, cx: &mut Context<Self>) {
        let window_live = self
            .snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.window(self.key))
            .is_some_and(|window| {
                matches!(
                    window.phase,
                    StreamPhase::AwaitingFirstFrame | StreamPhase::Streaming
                )
            });
        cx.emit(AppsWindowEvent::SessionChanged {
            machine_generation: self.machine_generation,
            session_generation: self.session_generation,
            window_live,
        });
    }

    /// Keep this window's record; a missing record means the session was reset
    /// (for example a machine restart), so the window drops its frame and retires its texture.
    ///
    /// 返回会话/引擎代次是否变化：调用方据此通知工作台更新宿主窗口条目的会话戳。
    fn apply_snapshot(
        &mut self,
        result: Result<AppsSnapshot, ServiceError>,
        cx: &mut Context<Self>,
    ) -> bool {
        match result {
            Ok(snapshot) => {
                // 同引擎代次内会话代次单调递增：系统重连后旧快照延迟到达时
                // 不得把协调器/视图退回旧代次，也不得重新贴回旧帧。
                if snapshot.machine_generation == self.machine_generation
                    && snapshot.session_generation < self.session_generation
                {
                    return false;
                }
                let stamp_changed = snapshot_updates_session_stamp(
                    self.machine_generation,
                    self.session_generation,
                    snapshot.machine_generation,
                    snapshot.session_generation,
                );
                if stamp_changed {
                    // Capture the old booking before advancing the generation. The
                    // application’s FocusLost recovery releases all held guest input.
                    self.release_inputs_for_session(cx);
                    self.input_queue.clear();
                }
                self.machine_generation = snapshot.machine_generation;
                self.session_generation = snapshot.session_generation;
                self.lifecycle.observe_snapshot(
                    snapshot.machine_generation,
                    snapshot.session_generation,
                    snapshot.window(self.key),
                    self.rebind_pending,
                );
                // A new helper session generation invalidates every pixel. Keeping
                // the old picture would show a frame from a previous guest process.
                if snapshot.session_generation != self.frame_generation {
                    self.frame_generation = snapshot.session_generation;
                    self.images.clear();
                    self.frame_seq = 0;
                    self.frame_size = None;
                    // A new helper session must be allowed one automatic focus
                    // hand-off again.
                    self.focus_sync_pending = true;
                    self.focus_sync_attempted_generation = 0;
                }
                match snapshot.window(self.key) {
                    None => {
                        let _ = self.pressed_buttons.take_all();
                        self.pressed_keys.clear();
                        self.input_queue.clear();
                        self.error = Some(UiError::new(
                            "TAOVM_APP_WINDOW_RESET",
                            "窗口记录已随会话重置；来宾应用没有被重新启动",
                            Some("关闭此窗口后从“单独打开”重新附着"),
                        ));
                        self.images.clear();
                        self.frame_seq = 0;
                        self.frame_size = None;
                    }
                    Some(record) => {
                        self.error = None;
                        // A closed or failed proxy must not keep showing its last
                        // picture as if it were live.
                        if !matches!(
                            record.phase,
                            StreamPhase::AwaitingFirstFrame | StreamPhase::Streaming
                        ) {
                            let _ = self.pressed_buttons.take_all();
                            self.pressed_keys.clear();
                            self.input_queue.clear();
                            self.images.clear();
                            self.frame_seq = 0;
                            self.frame_size = None;
                        }
                    }
                }
                self.snapshot = Some(snapshot);
                stamp_changed
            }
            Err(error) => {
                self.error = Some(error.into());
                false
            }
        }
    }

    /// 同机另一代理窗口重连成功后，工作台把新会话代次同步给尚未刷新快照的
    /// 代理窗口：单调推进协调器守护、清掉旧代次画面并静默刷新完整快照。
    pub(super) fn sync_session_generation(
        &mut self,
        machine_generation: Option<u64>,
        session_generation: u64,
        cx: &mut Context<Self>,
    ) {
        if !self
            .lifecycle
            .coordinator
            .sync_reconnect_generation(machine_generation, session_generation)
        {
            return;
        }
        // The reconnect path releases guest-held input in the application layer;
        // drop only the local holds and stale ordinary events before reusing the view.
        let _ = self.pressed_buttons.take_all();
        self.pressed_keys.clear();
        self.input_queue.clear();
        self.machine_generation = machine_generation;
        self.session_generation = session_generation;
        if self.frame_generation != session_generation {
            self.frame_generation = session_generation;
            self.images.clear();
            self.frame_seq = 0;
            self.frame_size = None;
            self.focus_sync_pending = true;
            self.focus_sync_attempted_generation = 0;
        }
        self.reload_quiet(cx);
        cx.notify();
    }

    /// Release held input against the current (old) session booking before a
    /// generation change. This does not use the new session's queue or identity.
    fn release_inputs_for_session(&mut self, cx: &mut Context<Self>) {
        if self.pressed_buttons.is_empty() && self.pressed_keys.is_empty() {
            return;
        }
        let _ = self.pressed_buttons.take_all();
        self.pressed_keys.clear();
        let Some(booking) = self.lifecycle.coordinator.write_booking() else {
            return;
        };
        let backend = self.backend.clone();
        let id = self.machine;
        cx.background_spawn(async move {
            let _ = backend.apps_window_command_owned(
                id,
                booking.machine_generation,
                booking.session_generation,
                booking.owner,
                booking.instance,
                AppsWindowCommand::FocusLost,
            );
        })
        .detach();
    }

    /// Queue balanced releases for every host button/key actually accepted.
    /// These events bypass the ordinary input gate and have their own queue budget.
    fn release_held_inputs(&mut self, cx: &mut Context<Self>) {
        if self.pressed_buttons.is_empty() && self.pressed_keys.is_empty() {
            return;
        }
        for host_button in self.pressed_buttons.take_all() {
            let Some(button) = pointer_button(host_button) else {
                continue;
            };
            let _ = self.queue_input(
                AppsInputEvent::PointerButton {
                    button,
                    pressed: false,
                },
                cx,
            );
        }
        for (key, modifiers) in std::mem::take(&mut self.pressed_keys) {
            let _ = self.queue_input(
                AppsInputEvent::Key {
                    key,
                    modifiers,
                    pressed: false,
                },
                cx,
            );
        }
    }

    /// Queue one focus command. Focus never shares the mutation `busy` gate, so a
    /// retry or reconnect cannot swallow the activation that gives the window
    /// input focus.
    fn request_focus(&mut self, command: AppsWindowCommand, cx: &mut Context<Self>) {
        if command == AppsWindowCommand::FocusLost {
            // Leaving the window ends any host composition: the candidate was never
            // confirmed, and a later commit must not arrive after focus moved.
            self.ime.cancel();
            self.release_held_inputs(cx);
        }
        if let Some(command) = self.focus.request(command) {
            self.send_focus(command, cx);
        }
    }

    /// Send one focus command and then apply the latest queued intent.
    fn send_focus(&mut self, command: AppsWindowCommand, cx: &mut Context<Self>) {
        let Some(booking) = self.lifecycle.coordinator.write_booking() else {
            self.focus = FocusQueue::default();
            return;
        };
        let backend = self.backend.clone();
        let id = self.machine;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    backend.apps_window_command_owned(
                        id,
                        booking.machine_generation,
                        booking.session_generation,
                        booking.owner,
                        booking.instance,
                        command,
                    )
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                let next = this.focus.complete();
                match result {
                    Ok(snapshot) => {
                        let changed = this.apply_snapshot(Ok(snapshot), cx);
                        if changed {
                            this.emit_session_event(cx);
                        }
                    }
                    Err(error) => {
                        // A focus failure before the first frame is a normal
                        // state that the header ("输入：未交接（等待首帧）") and
                        // the body already explain. Keeping a banner here left a
                        // stale "尚未画出第一帧" notice visible after the frame
                        // arrived, so focus errors only refresh the session.
                        let _ = error;
                        this.reload_quiet(cx);
                    }
                }
                if let Some(next) = next {
                    this.send_focus(next, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Send one window command in the background and apply the returned snapshot.
    /// This path carries retry/reopen/rebind/adopt/close only; focus has its own
    /// queue so it is never blocked or dropped.
    fn send(&mut self, command: AppsWindowCommand, cx: &mut Context<Self>) {
        if self.busy || self.lifecycle.coordinator.is_closed() {
            return;
        }
        let Some(booking) = self.lifecycle.coordinator.begin_command() else {
            return;
        };
        self.busy = true;
        let allow_rebind = command == AppsWindowCommand::Rebind;
        if allow_rebind {
            self.rebind_pending = true;
        }
        if matches!(
            command,
            AppsWindowCommand::Close
                | AppsWindowCommand::Reopen
                | AppsWindowCommand::Retry
                | AppsWindowCommand::Rebind
                | AppsWindowCommand::Reattach
        ) {
            // Anything that retires a stream must release held input first; the
            // backend does it too, but clearing the local queue prevents a stale
            // event from being sent into the new stream.
            let _ = self.pressed_buttons.take_all();
            self.pressed_keys.clear();
            self.input_queue.clear();
        }
        let backend = self.backend.clone();
        let id = self.machine;
        let coordinator = self.lifecycle.coordinator.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    backend.apps_window_command_owned(
                        id,
                        booking.machine_generation,
                        booking.session_generation,
                        booking.owner,
                        booking.instance,
                        command,
                    )
                })
                .await;
            // 即使视图已销毁，协调器仍必须观测到命令结果并在关闭等待时补发 Close。
            coordinator.complete_command(allow_rebind, &result);
            let _ = this.update(cx, |this, cx| {
                this.busy = false;
                match result {
                    Ok(snapshot) => {
                        // The application may have bound a dialog or retired a
                        // stream; surface its notice and let the workbench
                        // re-read the session so host windows follow.
                        if let Some(notice) = snapshot.notice.clone() {
                            this.notice = Some(SharedString::from(notice));
                        }
                        this.apply_snapshot(Ok(snapshot), cx);
                        this.rebind_pending = false;
                        this.emit_session_event(cx);
                    }
                    Err(error) => {
                        this.apply_snapshot(Err(error), cx);
                        this.rebind_pending = false;
                        this.reload_quiet(cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Close only the host window. The guest window identity is retained by the
    /// session, so reopening does not relaunch the app.
    /// 所有关闭入口先停止取帧、释放纹理和拖放授权，再由 lifecycle 只异步派发一次
    /// 受控 Close；重复调用由 owner.closed 幂等，不阻塞 UI 线程。
    pub(super) fn close_retaining(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.frame_loop.take();
        self.images.release(window);
        let _ = self.pressed_buttons.take_all();
        self.pressed_keys.clear();
        self.input_queue.clear();
        self.ime.cancel();
        drop::release_on_exit(self, cx);
        self.lifecycle.close();
    }

    /// Report the current client size as a guest size using the display scale.
    fn report_size(&mut self, window: &Window, cx: &mut Context<Self>) {
        let bounds = window.bounds();
        let scale = window.scale_factor();
        // Once prepaint has measured the real surface, use that exact rectangle:
        // it excludes the title bar, footer, notices and drop panel together.
        // The title-bar subtraction is only a provisional first-layout fallback.
        let canvas = self.canvas_bounds.get();
        let measured = (canvas.size.width.as_f32(), canvas.size.height.as_f32());
        let guest = surface_guest_size(
            (bounds.size.width.as_f32(), bounds.size.height.as_f32()),
            Some(measured),
            scale,
        );
        if self.last_size == Some(guest) {
            return;
        }
        self.last_size = Some(guest);
        let Some(booking) = self.lifecycle.coordinator.write_booking() else {
            return;
        };
        let backend = self.backend.clone();
        let id = self.machine;
        // Size bookkeeping is advisory: a rejected size (for example because the
        // window was replaced by a new owner) must not paint the window red, so
        // the result is dropped on the background executor.
        cx.background_spawn(async move {
            let _ = backend.apps_request_size_owned(
                id,
                booking.machine_generation,
                booking.session_generation,
                booking.owner,
                booking.instance,
                guest.0,
                guest.1,
            );
        })
        .detach();
    }

    /// Reconnect the channel through the adapter.
    ///
    /// The adapter owns the handshake, so this method has no "fixture shortcut":
    /// `apps_reconnect` returns `Ok` only after the helper answered. A refusal
    /// keeps the session in `Reconnecting` (frames and input stay closed), shows
    /// the reason, and re-reads the authoritative snapshot so the header cannot
    /// keep claiming the old "就绪" state.
    fn reconnect(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.lifecycle.coordinator.is_closed() {
            return;
        }
        let Some(booking) = self.lifecycle.coordinator.begin_command() else {
            return;
        };
        self.busy = true;
        let _ = self.pressed_buttons.take_all();
        self.pressed_keys.clear();
        self.input_queue.clear();
        self.ime.cancel();
        let backend = self.backend.clone();
        let id = self.machine;
        let coordinator = self.lifecycle.coordinator.clone();
        cx.spawn(async move |this, cx| {
            let reconnect_backend = backend.clone();
            let result = cx
                .background_spawn(async move {
                    reconnect_backend.apps_reconnect_owned(
                        id,
                        booking.machine_generation,
                        booking.session_generation,
                        booking.owner,
                        booking.instance,
                    )
                })
                .await;
            let refused = result.is_err();
            // 重连失败时规则会话也已推进到新代次；在后台读回权威快照，
            // 让在途关闭用新会话戳收敛，而不是被旧代次拒绝后留下流。
            let probed = if refused {
                let probe_backend = backend.clone();
                cx.background_spawn(async move { probe_backend.apps_snapshot(id).ok() })
                    .await
            } else {
                None
            };
            let identity = match &result {
                Ok(snapshot) => Some(snapshot),
                Err(_) => probed.as_ref(),
            };
            coordinator.complete_command_with_snapshot(false, identity);
            let alive = this.update(cx, |this, cx| {
                this.busy = false;
                match &result {
                    // Only the adapter's confirmation may reach this branch.
                    Ok(_) => this.notice = Some(SharedString::from("通道已重连；窗口保持不变")),
                    Err(error) => {
                        this.error = Some(error.clone().into());
                        this.notice = None;
                    }
                }
                this.apply_snapshot(result, cx);
                this.emit_session_event(cx);
                cx.notify();
            });
            if refused && alive.is_ok() {
                // The refused attempt left the rule session in `Reconnecting`: read
                // it back so the header and the body show that instead of the
                // state from before the click.
                let _ = this.update(cx, |this, cx| this.reload_quiet(cx));
            }
        })
        .detach();
    }

    /// Reopen a retained proxy. This is the only path that resumes a closed
    /// window and it never launches the guest app again.
    fn reopen(&mut self, cx: &mut Context<Self>) {
        self.send(AppsWindowCommand::Reopen, cx);
    }

    /// Retry capture for a retryable failure.
    fn retry(&mut self, cx: &mut Context<Self>) {
        self.send(AppsWindowCommand::Retry, cx);
    }

    /// Rebind a window whose identity is gone; the candidate comes from the
    /// adapter, never from a guessed number.
    fn rebind(&mut self, cx: &mut Context<Self>) {
        self.send(AppsWindowCommand::Rebind, cx);
    }

    /// Look for app-owned dialogs of this main window.
    fn adopt_dialogs(&mut self, cx: &mut Context<Self>) {
        self.send(AppsWindowCommand::AdoptDialogs, cx);
    }

    /// Poll and convert one frame at a time. Keeping the task on the view cancels
    /// any pending publish when the host window closes.
    fn start_frame_loop(&mut self, cx: &mut Context<Self>) {
        if self.frame_loop.is_some() {
            return;
        }
        let backend = self.backend.clone();
        let machine = self.machine;
        let key = self.key;
        self.frame_loop = Some(cx.spawn(async move |this, cx| {
            loop {
                let state = this.update(cx, |this, _| {
                    let booking = this.lifecycle.coordinator.write_booking();
                    let phase = this
                        .snapshot
                        .as_ref()
                        .and_then(|snapshot| snapshot.window(key))
                        .map(|record| record.phase);
                    (booking, this.frame_seq, phase)
                });
                let Ok((booking, after_sequence, phase)) = state else {
                    break;
                };
                let Some(booking) = booking else {
                    break;
                };
                let Some(phase) = phase else {
                    cx.background_executor().timer(SESSION_RETRY).await;
                    let _ = this.update(cx, |this, cx| this.reload_quiet(cx));
                    continue;
                };
                if !matches!(
                    phase,
                    StreamPhase::AwaitingFirstFrame | StreamPhase::Streaming
                ) {
                    cx.background_executor().timer(SESSION_RETRY).await;
                    let _ = this.update(cx, |this, cx| this.reload_quiet(cx));
                    continue;
                }
                let frame_booking = booking.clone();
                let result = cx
                    .background_spawn({
                        let backend = backend.clone();
                        async move {
                            backend.apps_next_frame_owned(
                                machine,
                                booking,
                                after_sequence,
                                FRAME_TIMEOUT_MILLIS,
                            )
                        }
                    })
                    .await;
                match result {
                    Ok(AppsFramePoll::Frame(frame)) => {
                        let sequence = frame.sequence;
                        let size = (frame.width, frame.height);
                        let render = cx
                            .background_spawn(async move { super::frame::to_render_image(&frame) })
                            .await;
                        let _ = this.update(cx, |this, cx| {
                            // Reconnect may complete while pixels are being converted.
                            if sequence <= this.frame_seq
                                || this.lifecycle.coordinator.write_booking().as_ref()
                                    != Some(&frame_booking)
                            {
                                return;
                            }
                            this.frame_seq = sequence;
                            match render {
                                Ok(render) => {
                                    this.images.set_frame(render);
                                    this.frame_size = Some(size);
                                    this.error = None;
                                    // Ask for focus once the surface exists; the
                                    // render pass asserts it if the window is active.
                                    this.focus_sync_pending = true;
                                }
                                Err(detail) => {
                                    this.error = Some(UiError::new(
                                        "TAOVM_APP_FRAME_INVALID",
                                        detail,
                                        Some("等待下一帧；不会把损坏的像素交给渲染器"),
                                    ));
                                }
                            }
                            cx.notify();
                        });
                    }
                    Ok(AppsFramePoll::Idle) => {}
                    Ok(AppsFramePoll::NotStreaming) => {
                        cx.background_executor().timer(SESSION_RETRY).await;
                        let _ = this.update(cx, |this, cx| this.reload_quiet(cx));
                    }
                    Err(error) => {
                        let stale = matches!(
                            error.code(),
                            ServiceErrorCode::StaleGeneration | ServiceErrorCode::InvalidState
                        );
                        let _ = this.update(cx, |this, cx| {
                            if !stale {
                                this.error = Some(error.into());
                            }
                            this.reload_quiet(cx);
                        });
                        cx.background_executor().timer(SESSION_RETRY).await;
                    }
                }
            }
        }));
    }

    /// Normalize a host pointer position into the actual contain-rendered guest
    /// image. Letterbox points are rejected, never clamped into a false guest click.
    fn surface_point(&self, position: ::gpui::Point<Pixels>) -> Option<(f64, f64)> {
        let bounds = self.canvas_bounds.get();
        let (frame_width, frame_height) = self.frame_size?;
        geometry::contain_normalized_point(
            bounds.size.width.as_f32(),
            bounds.size.height.as_f32(),
            frame_width,
            frame_height,
            position.x.as_f32() - bounds.origin.x.as_f32(),
            position.y.as_f32() - bounds.origin.y.as_f32(),
        )
    }

    /// Queue one input event unless it would overflow the protective bound.
    fn queue_input(&mut self, event: AppsInputEvent, cx: &mut Context<Self>) -> bool {
        // Releases bypass the ordinary frame/capability gate: after focus or a
        // stream disappears they are exactly the events needed for recovery.
        if !is_release_input(&event)
            && (!self.images.has_frame()
                || !self.input_capable()
                || self.lifecycle.coordinator.write_booking().is_none())
        {
            // Without a declared+granted input capability there is no send path;
            // attempting one would only produce false "input failed" notices.
            return false;
        }
        if !enqueue_apps_input(&mut self.input_queue, event) {
            return false;
        }
        self.flush_input(cx);
        true
    }

    /// Send the next queued input event; at most one is in flight.
    fn flush_input(&mut self, cx: &mut Context<Self>) {
        if self.input_busy {
            return;
        }
        let Some(booking) = self.lifecycle.coordinator.write_booking() else {
            self.input_queue.clear();
            return;
        };
        let Some(event) = self.input_queue.pop_front() else {
            return;
        };
        let session_generation = booking.session_generation;
        let machine_generation = booking.machine_generation;
        self.input_busy = true;
        let backend = self.backend.clone();
        let id = self.machine;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    backend.apps_send_input_owned(
                        id,
                        booking.machine_generation,
                        booking.session_generation,
                        booking.owner,
                        booking.instance,
                        event,
                    )
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.input_busy = false;
                if let Err(error) = result {
                    // A refused ordinary event must not erase already queued ups.
                    // The failed event was popped, so retaining only releases also
                    // prevents retrying the same failed release forever.
                    if this.session_generation == session_generation
                        && this.machine_generation == machine_generation
                    {
                        this.input_queue.retain(is_release_input);
                        let _ = this.pressed_buttons.take_all();
                        this.pressed_keys.clear();
                        this.notice = Some(SharedString::from(format!(
                            "输入未发送：{}",
                            error.message()
                        )));
                        this.flush_input(cx);
                        this.reload(cx);
                    } else {
                        // A late failure from an old booking must not strand work
                        // already queued for the current generation.
                        this.flush_input(cx);
                    }
                } else {
                    this.flush_input(cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Route a press only when the proxy has a current guest surface.
    fn on_mouse_down(
        &mut self,
        event: &::gpui::MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.focus_handle, cx);
        if !self.images.has_frame() {
            return;
        }
        // A click inside an already-active window does not fire activation. If
        // the session lost focus (for example the first frame arrived late),
        // re-assert it before the event so input can be handed over.
        if !self.record().is_some_and(|record| record.focused) {
            self.request_focus(AppsWindowCommand::Focus, cx);
        }
        let Some((x, y)) = self.surface_point(event.position) else {
            return;
        };
        let Some(button) = pointer_button(event.button) else {
            return;
        };
        // The press uses the last accepted move as its guest coordinate. If that
        // move could not be queued, do not create an untracked press at stale XY.
        if !self.queue_input(AppsInputEvent::PointerMove { x, y }, cx) {
            return;
        }
        let accepted = self.queue_input(
            AppsInputEvent::PointerButton {
                button,
                pressed: true,
            },
            cx,
        );
        self.pressed_buttons.press(event.button, accepted);
    }

    /// Balanced release for both an inside and an outside mouse-up. Untracked
    /// ups are ignored, which suppresses releases after rejected letterbox or
    /// unfocused presses.
    fn on_mouse_up(
        &mut self,
        event: &::gpui::MouseUpEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(button) = pointer_button(event.button) else {
            return;
        };
        if !self.pressed_buttons.release(event.button) {
            return;
        }
        self.queue_input(
            AppsInputEvent::PointerButton {
                button,
                pressed: false,
            },
            cx,
        );
    }

    /// Normalize movement only when the proxy has a current guest surface.
    fn on_mouse_move(
        &mut self,
        event: &::gpui::MouseMoveEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.images.has_frame() {
            return;
        }
        let Some((x, y)) = self.surface_point(event.position) else {
            return;
        };
        self.queue_input(AppsInputEvent::PointerMove { x, y }, cx);
    }

    /// Map wheel motion using the current surface bounds.
    fn on_scroll(
        &mut self,
        event: &::gpui::ScrollEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.images.has_frame() {
            return;
        }
        let (delta_x, delta_y) = match event.delta {
            ::gpui::ScrollDelta::Lines(delta) => (f64::from(delta.x), f64::from(delta.y)),
            ::gpui::ScrollDelta::Pixels(delta) => (
                f64::from(delta.x.as_f32() / 50.),
                f64::from(delta.y.as_f32() / 50.),
            ),
        };
        self.queue_input(
            AppsInputEvent::Wheel {
                delta_x: delta_x.clamp(-10., 10.),
                delta_y: delta_y.clamp(-10., 10.),
            },
            cx,
        );
    }

    /// Gate guest keys on the frame so a proxy waiting for pixels cannot take input.
    /// Forward a key press only after the ordinary input gate accepts it, and
    /// remember its modifiers for a balanced release or focus-loss cleanup.
    fn on_key_down(
        &mut self,
        event: &::gpui::KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.images.has_frame() {
            return;
        }
        // An open IME composition owns this keystroke. Forwarding it would make
        // the guest type the raw letter before the composed text arrives, which is
        // exactly the duplicate this gate prevents.
        if !self.ime.forwards_keys() {
            self.ime.note_key(&event.keystroke.key);
            return;
        }
        let key = event.keystroke.key.to_string();
        let modifiers = key_modifiers(&event.keystroke);
        let accepted = self.queue_input(
            AppsInputEvent::Key {
                key: key.clone(),
                modifiers,
                pressed: true,
            },
            cx,
        );
        if accepted {
            self.pressed_keys.insert(key, modifiers);
        }
    }

    /// Emit a key release only for a tracked press, using the original chord so
    /// modifier changes cannot leave a different guest key held down.
    fn on_key_up(
        &mut self,
        event: &::gpui::KeyUpEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // A release is forwarded unless the composition swallowed its press: a
        // stray key-up for a key the guest never saw would be its own defect, while
        // a modifier pressed before the composition must still release.
        if self.ime.take_suppressed_release(&event.keystroke.key) {
            return;
        }
        let key = event.keystroke.key.to_string();
        let Some(modifiers) = self.pressed_keys.remove(&key) else {
            return;
        };
        self.queue_input(
            AppsInputEvent::Key {
                key,
                modifiers,
                pressed: false,
            },
            cx,
        );
    }

    /// Close the host window through the footer button. The session keeps the
    /// guest window record.
    ///
    /// `remove_window` 绕过平台关闭钩子，先显式释放纹理、取帧任务和输入状态。
    fn close_window(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.close_retaining(window, cx);
        window.remove_window();
    }

    /// Whether the adapter reports a usable input-injection capability right now.
    /// The header and the send path use the same report, so the UI cannot offer a
    /// gesture the channel would refuse.
    fn input_capable(&self) -> bool {
        self.snapshot.as_ref().is_some_and(|snapshot| {
            snapshot
                .report
                .entry(AppCapability::InputInjection)
                .is_some_and(|entry| entry.status.is_usable())
        })
    }

    /// Current record for this window, if the session still holds it.
    fn record(&self) -> Option<&AppsWindowInfo> {
        self.snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.window(self.key))
    }

    /// Render the shared title bar so standalone proxy windows remain draggable
    /// and expose native Min/Max/Close controls on Windows.
    fn render_header(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let role = match self.role {
            WindowRole::Main => "主窗口",
            WindowRole::Dialog => "对话框",
        };
        let snapshot = self.snapshot.as_ref();
        let state = snapshot
            .map(|snapshot| snapshot.readiness_label)
            .unwrap_or("正在读取会话");
        let input_status = snapshot
            .and_then(|snapshot| snapshot.report.entry(AppCapability::InputInjection))
            .map(|entry| entry.status);
        let input = input_state_text(self.record(), input_status);
        let fixture = snapshot.is_some_and(|snapshot| snapshot.adapter.is_fixture());
        let input_ready = self.record().is_some_and(|record| record.input_ready);
        // Narrow dialog windows keep the native controls and drag strip reachable;
        // detailed input text yields to the accessible description in compact mode.
        let compact = window.bounds().size.width.as_f32() < 720.;
        let left = h_flex()
            .items_center()
            .min_w_0()
            .max_w(px(if compact { 190. } else { 340. }))
            .gap_2()
            .child(
                Icon::new(IconName::Monitor)
                    .size(px(18.))
                    .text_color(cx.theme().muted_foreground),
            )
            .child(
                v_flex()
                    .min_w_0()
                    .gap_0()
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_size(px(components::TEXT_CONTROL))
                            .font_semibold()
                            .text_color(cx.theme().foreground)
                            .child(self.title.clone()),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!("{} · {role}", self.machine_name)),
                    ),
            )
            .into_any_element();
        let right = h_flex()
            .items_center()
            .max_w(px(if compact { 170. } else { 420. }))
            .gap_2()
            .id("apps-proxy-input-status")
            .aria_description(input.clone())
            .child(components::status_dot(if input_ready {
                cx.theme().success
            } else {
                cx.theme().muted_foreground
            }))
            .child(
                v_flex()
                    .items_end()
                    .gap_0()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child(state),
                    )
                    .when(!compact, |this| {
                        this.child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(if input_ready {
                                    cx.theme().success
                                } else {
                                    cx.theme().muted_foreground
                                })
                                .child(input),
                        )
                    })
                    .when(fixture, |this| {
                        this.child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .font_semibold()
                                .text_color(cx.theme().warning)
                                .child("隔离夹具"),
                        )
                    }),
            )
            .into_any_element();
        titlebar::window_title_bar("apps-proxy-titlebar", left, Some(right), window, cx)
    }

    /// Render the surface: the latest frame if one was accepted, otherwise the
    /// phase and the concrete reason. There is no placeholder picture and no
    /// desktop crop.
    fn render_body(&self, cx: &mut Context<Self>) -> AnyElement {
        let (title, reason) = body_text(self.record());
        let fixture = self
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.adapter.is_fixture());
        let body: AnyElement = if let Some(render) = self.images.frame() {
            img(ImageSource::Render(render))
                .object_fit(ObjectFit::Contain)
                .w_full()
                .h_full()
                .into_any_element()
        } else {
            v_flex()
                .size_full()
                .items_center()
                .justify_center()
                .gap_2()
                .px_6()
                .child(
                    Icon::new(IconName::Monitor)
                        .size(px(30.))
                        .text_color(cx.theme().muted_foreground),
                )
                .child(
                    div()
                        .text_size(px(13.))
                        .font_semibold()
                        .text_color(cx.theme().foreground)
                        .child(title),
                )
                .child(
                    div()
                        .max_w(px(460.))
                        .text_center()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(reason),
                )
                .into_any_element()
        };

        let bounds = self.canvas_bounds.clone();
        let weak = cx.entity().downgrade();
        // The IME target is an absolutely positioned canvas over the surface: it
        // paints nothing and creates no hitbox, so pointer input still reaches the
        // surface, but its paint phase registers the platform input handler with
        // the surface bounds (the candidate panel's anchor).
        let ime_view = cx.entity();
        let ime_focus = self.focus_handle.clone();
        let ime_input = canvas(
            |bounds, _window, _cx| bounds,
            move |bounds, _prepaint_bounds, window, cx| {
                window.handle_input(
                    &ime_focus,
                    ElementInputHandler::new(bounds, ime_view.clone()),
                    cx,
                );
            },
        )
        .absolute()
        .top_0()
        .left_0()
        .w_full()
        .h_full();
        div()
            .on_children_prepainted(move |children, window, cx| {
                if let Some(child) = children.first() {
                    bounds.set(*child);
                    // Report the measured content rectangle, not the outer HWND
                    // size. This corrects the provisional title-bar-only fallback
                    // after the footer and any inline notices have been laid out.
                    if let Some(entity) = weak.upgrade() {
                        entity.update(cx, |view, cx| view.report_size(window, cx));
                    }
                }
            })
            .id("app-proxy-surface")
            .relative()
            .flex_1()
            .min_h(px(0.))
            .w_full()
            .overflow_hidden()
            .bg(cx.theme().muted)
            .track_focus(&self.focus_handle)
            .on_mouse_down(::gpui::MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_down(::gpui::MouseButton::Right, cx.listener(Self::on_mouse_down))
            .on_mouse_down(
                ::gpui::MouseButton::Middle,
                cx.listener(Self::on_mouse_down),
            )
            .on_mouse_up(::gpui::MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up(::gpui::MouseButton::Right, cx.listener(Self::on_mouse_up))
            .on_mouse_up(::gpui::MouseButton::Middle, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(::gpui::MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(::gpui::MouseButton::Right, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(::gpui::MouseButton::Middle, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .on_scroll(cx.listener(Self::on_scroll))
            .on_key_down(cx.listener(Self::on_key_down))
            .on_key_up(cx.listener(Self::on_key_up))
            // The badge is added after the frame so it paints on top; adding it
            // before the image made the opaque pixels cover the marker.
            .child(ime_input)
            .child(body)
            .when(fixture, |this| {
                this.child(
                    div()
                        .absolute()
                        .top_2()
                        .left_2()
                        .px_2()
                        .py_1()
                        .rounded(cx.theme().radius)
                        .bg(cx.theme().warning)
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().warning_foreground)
                        .child("隔离夹具画面 · 非真实来宾"),
                )
            })
            .into_any_element()
    }

    /// Render the footer actions. Destructive guest actions are deliberately
    /// absent: this phase has no "quit app" operation.
    fn render_footer(&self, cx: &Context<Self>) -> AnyElement {
        let record = self.record();
        let closed = record.is_some_and(|record| record.phase == StreamPhase::ProxyClosed);
        let failed = record.and_then(|record| record.failure);
        let retryable = failed.is_some_and(CaptureFailure::is_retryable);
        let rebind = failed.is_some_and(CaptureFailure::requires_rebind);
        let main_open = record.is_some_and(|record| {
            record.role == WindowRole::Main && record.phase != StreamPhase::ProxyClosed
        });
        let can_reconnect = can_reconnect(self.snapshot.as_ref());
        let fixture = self
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.adapter.is_fixture());
        let frame = frame_status_text(self.frame_size, self.frame_seq, fixture);
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_2()
            .px_4()
            .py_3()
            .bg(cx.theme().background)
            .flex_shrink_0()
            .flex_wrap()
            .border_t_1()
            .border_color(cx.theme().border)
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_0p5()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child("关闭窗口不退出应用；来宾程序与未保存内容保留。"),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child(frame),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .flex_wrap()
                    .flex_shrink_0()
                    .child(
                        Button::new("app-window-quit")
                            .ghost()
                            .small()
                            .label("退出应用")
                            .disabled(true)
                            .tooltip("退出应用尚未提供；请在来宾系统中退出，避免丢失未保存内容"),
                    )
                    .when(main_open, |this| {
                        this.child(
                            Button::new("app-window-dialogs")
                                .ghost()
                                .small()
                                .label("查找对话框")
                                .disabled(self.busy)
                                .tooltip("查找该应用已打开的对话框并作为独立窗口附着")
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.adopt_dialogs(cx);
                                })),
                        )
                    })
                    .when(closed, |this| {
                        this.child(
                            Button::new("app-window-reopen")
                                .secondary()
                                .small()
                                .label("重新打开")
                                .disabled(self.busy)
                                .on_click(cx.listener(|this, _, _window, cx| this.reopen(cx))),
                        )
                    })
                    .when(retryable, |this| {
                        this.child(
                            Button::new("app-window-retry")
                                .secondary()
                                .small()
                                .label("重试采集")
                                .disabled(self.busy)
                                .on_click(cx.listener(|this, _, _window, cx| this.retry(cx))),
                        )
                    })
                    .when(rebind, |this| {
                        this.child(
                            Button::new("app-window-rebind")
                                .secondary()
                                .small()
                                .label("换绑窗口")
                                .disabled(self.busy)
                                .tooltip("来宾窗口身份已失效；从助手重新读取窗口并换绑")
                                .on_click(cx.listener(|this, _, _window, cx| this.rebind(cx))),
                        )
                    })
                    .child(
                        Button::new("app-window-reconnect")
                            .secondary()
                            .small()
                            .label("重新连接")
                            .disabled(!can_reconnect || self.busy)
                            .when(!can_reconnect, |this| {
                                this.tooltip("应用通道未就绪；接入 macOS 应用助手后可用")
                            })
                            .on_click(cx.listener(|this, _, _window, cx| this.reconnect(cx))),
                    )
                    .child(
                        Button::new("app-window-close")
                            .primary()
                            .small()
                            .label("关闭窗口")
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.close_window(window, cx);
                            })),
                    ),
            )
            .into_any_element()
    }
}

/// Map a GPUI mouse button to the application's stable button set.
/// Map GPUI's modifier flags into the value the adapter receives.
///
/// `platform` is kept separate from `control`: on macOS it is ⌘, and folding it
/// into control would send a guest `ctrl+s` where the user pressed `⌘s`. The
/// translation to the guest's modifier set belongs to the adapter that owns the
/// helper protocol.
fn key_modifiers(keystroke: &::gpui::Keystroke) -> taovm_application::AppsKeyModifiers {
    HeldModifiers {
        control: keystroke.modifiers.control,
        alt: keystroke.modifiers.alt,
        shift: keystroke.modifiers.shift,
        platform: keystroke.modifiers.platform,
        function: keystroke.modifiers.function,
    }
    .to_apps()
}

fn pointer_button(button: ::gpui::MouseButton) -> Option<AppsPointerButton> {
    match button {
        ::gpui::MouseButton::Left => Some(AppsPointerButton::Left),
        ::gpui::MouseButton::Right => Some(AppsPointerButton::Right),
        ::gpui::MouseButton::Middle => Some(AppsPointerButton::Middle),
        ::gpui::MouseButton::Navigate(_) => None,
    }
}

/// Phase text plus the reason a picture cannot be shown. The wording never says
/// "ready" just because a session record exists.
fn body_text(record: Option<&AppsWindowInfo>) -> (String, String) {
    let Some(record) = record else {
        return (
            "暂无画面".to_owned(),
            "会话已重置，窗口不再对应来宾进程。关闭后从“单独打开”重新附着。".to_owned(),
        );
    };
    match record.phase {
        StreamPhase::ProxyClosed => (
            "代理已关闭".to_owned(),
            "来宾应用与未保存内容保留。点“重新打开”复用同一窗口，不会重新启动应用。".to_owned(),
        ),
        StreamPhase::Failed(failure) => (
            failure.label().to_owned(),
            format!("{}。{}", failure.hint(), RETRY_HINT),
        ),
        StreamPhase::AwaitingFirstFrame => (
            "等待首帧".to_owned(),
            "窗口已附着并通过身份校验；等待助手交出第一帧画面。首帧到达前不会交接输入。".to_owned(),
        ),
        StreamPhase::Streaming => (
            "画面等待刷新".to_owned(),
            "会话正在采集，但当前没有可显示的新帧；保留上一帧，不显示占位图。".to_owned(),
        ),
    }
}

/// Whether the adapter can actually complete a reconnect: a ready helper, or the
/// explicitly selected fixture. A missing channel must not leave a button that
/// spins forever.
fn can_reconnect(snapshot: Option<&AppsSnapshot>) -> bool {
    let Some(snapshot) = snapshot else {
        return false;
    };
    if snapshot.adapter.is_fixture() {
        return true;
    }
    snapshot.report.helper.is_ready() && snapshot.machine_generation.is_some()
}

/// Short input state for the header. It is derived from the same gate the send
/// path uses, so it cannot claim "handed over" while sends are refused, and a
/// missing permission is reported by its real reason instead of a generic one.
fn input_state_text(record: Option<&AppsWindowInfo>, status: Option<CapabilityStatus>) -> String {
    let Some(status) = status else {
        return "输入：不可用（未报告）".to_owned();
    };
    if let Some(limitation) = status.limitation() {
        return format!("输入：不可用（{}）", input_limitation_text(limitation));
    }
    let Some(record) = record else {
        return "输入：未交接（无窗口记录）".to_owned();
    };
    if record.input_ready {
        return "输入：已交接".to_owned();
    }
    let reason = match record.phase {
        StreamPhase::AwaitingFirstFrame => "等待首帧",
        StreamPhase::Streaming => "未获得焦点",
        StreamPhase::ProxyClosed => "窗口已关闭",
        StreamPhase::Failed(_) => "采集失败",
    };
    format!("输入：未交接（{reason}）")
}

/// Fixed short reason for an unusable input capability. The long next-step text
/// stays in the capability list; the header must stay readable in a small dialog.
fn input_limitation_text(limitation: Limitation) -> &'static str {
    match limitation {
        Limitation::AccessibilityNotGranted => "辅助功能未授权",
        Limitation::CapabilityNotDeclared => "助手未声明注入",
        Limitation::HelperMissing => "应用助手未安装",
        Limitation::HelperStarting => "应用助手正在启动",
        Limitation::HelperIncompatible => "应用助手版本不符",
        Limitation::HelperUnverified => "应用助手未握手",
        Limitation::HelperDisconnected => "应用助手连接已断开",
        Limitation::UnsupportedHost => "当前平台不提供",
        Limitation::ScreenRecordingNotGranted => "屏幕录制未授权",
        Limitation::ScreenRecordingRestricted => "屏幕录制受限",
        Limitation::ScreenRecordingUnknown => "屏幕录制状态未知",
        Limitation::PlannedForP18 => "输入注入未声明",
        Limitation::CaptureFailed => "采集失败",
    }
}

/// Frame counter line. The fixture marker is part of this always-visible line so
/// the synthetic origin cannot be hidden behind the picture.
fn frame_status_text(size: Option<(u32, u32)>, sequence: u64, fixture: bool) -> String {
    let base = size
        .map(|(width, height)| format!("{width}×{height} · 帧 {sequence}"))
        .unwrap_or_else(|| "无帧".to_owned());
    if fixture {
        format!("{base} · 隔离夹具画面 · 非真实来宾")
    } else {
        base
    }
}

/// Hint appended to a capture failure: retry is explicit, never automatic.
const RETRY_HINT: &str = "可点击“重试采集”恢复；应用不会被再次启动，也不存在自动重连尝试。";

impl Focusable for AppsWindowView {
    /// The window's own focus handle, so Tab lands inside the proxy first.
    fn focus_handle(&self, _: &::gpui::App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

/// Host text input for one proxy window.
///
/// Why the proxy implements this at all: a guest single-window surface is where a
/// user types, and on macOS (and with any host IME) composed characters never exist
/// as keystrokes. Without this handler the host IME has nowhere to deliver a
/// commit, so Chinese input was structurally impossible. The implementation keeps
/// no text buffer: it stores only the in-progress preedit so the platform can ask
/// for it back, and turns a commit into exactly one `AppsInputEvent::Text` through
/// the same queue (and therefore the same capability/focus/genration gates) as a
/// key event.
impl EntityInputHandler for AppsWindowView {
    /// We keep no document, so only the preedit range can be served.
    fn text_for_range(
        &mut self,
        range: std::ops::Range<usize>,
        adjusted_range: &mut Option<std::ops::Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let end = utf16_len(self.ime.preedit());
        if range.start == 0 && range.end == end {
            *adjusted_range = Some(0..end);
            Some(self.ime.preedit().to_owned())
        } else {
            // Outside the preedit there is no text to report; the platform must not
            // reconstruct a document from a stale answer.
            *adjusted_range = Some(0..0);
            Some(String::new())
        }
    }

    /// The caret sits at the end of the preedit; there is no selection to report.
    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        let end = utf16_len(self.ime.preedit());
        Some(UTF16Selection {
            range: end..end,
            reversed: false,
        })
    }

    /// Report the composing range so the platform keeps applying IME edits to it.
    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<std::ops::Range<usize>> {
        if self.ime.composing() {
            Some(0..utf16_len(self.ime.preedit()))
        } else {
            None
        }
    }

    /// The platform ended the composition without committing; drop the preedit
    /// instead of typing a candidate the user cancelled.
    fn unmark_text(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        self.ime.cancel();
        cx.notify();
    }

    /// A commit or a paste. [`ImeComposition::commit`] returns at most one event,
    /// so a repeated platform callback cannot type the text twice.
    fn replace_text_in_range(
        &mut self,
        _range: Option<std::ops::Range<usize>>,
        text: &str,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(event) = self.ime.commit(text) {
            self.queue_input(event, cx);
        }
        cx.notify();
    }

    /// A composition update. Never produces an event: the guest cannot draw our
    /// candidate panel, and only the committed characters may be typed.
    fn replace_and_mark_text_in_range(
        &mut self,
        _range: Option<std::ops::Range<usize>>,
        new_text: &str,
        _new_selected_range: Option<std::ops::Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.ime.update_preedit(new_text);
        cx.notify();
    }

    /// Anchor for the candidate panel: the top-left of the guest surface. A
    /// per-character caret rectangle is not needed for a remote surface, and
    /// pretending to know one would place the panel in the wrong spot.
    fn bounds_for_range(
        &mut self,
        _range_utf16: std::ops::Range<usize>,
        element_bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        Some(Bounds::new(element_bounds.origin, size(px(1.), px(18.))))
    }

    /// Hit-testing text is meaningless for a remote surface.
    fn character_index_for_point(
        &mut self,
        _point: ::gpui::Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        None
    }

    /// Only accept platform text input when the guest interface actually declared
    /// and was granted input injection. Otherwise the OS would compose text that
    /// the application gate then refuses, which reads as a broken keyboard.
    fn accepts_text_input(&self, _window: &mut Window, _cx: &mut Context<Self>) -> bool {
        self.input_capable()
    }
}

impl drop::GuestDropHost for AppsWindowView {
    /// 代理窗口把拖放面板放在窗口本地，关闭后不保留任何授权。
    fn guest_drop_ui(&mut self) -> &mut GuestDropUi {
        &mut self.guest_drop
    }

    /// 复用已验证的 WorkbenchBackend，不另开通道或控制权限。
    fn guest_drop_backend(&self) -> Arc<dyn WorkbenchBackend> {
        self.backend.clone()
    }

    /// 代理窗口固定绑定创建它的来宾，不跟随其它窗口焦点。
    fn guest_drop_machine(&self) -> Option<(MachineId, String)> {
        Some((self.machine, self.machine_name.to_string()))
    }

    /// 仅通知本代理窗口重绘。
    fn guest_drop_notify(&mut self, cx: &mut Context<Self>) {
        cx.notify();
    }
}

impl Render for AppsWindowView {
    /// Evict the previous frame before laying out the flexible rendering surface.
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.images.prepare_draw(window);
        // The first frame can arrive after the activation event. If the window is
        // already active but the session has no focus, re-assert focus once so
        // input is handed over without requiring another click.
        if self.focus_sync_pending
            && window.is_window_active()
            && !self.focus.is_in_flight()
            && self.record().is_some_and(|record| record.first_frame_seen)
        {
            self.focus_sync_pending = false;
            let focused = self.record().is_some_and(|record| record.focused);
            if !focused {
                let generation = self
                    .snapshot
                    .as_ref()
                    .map(|snapshot| snapshot.session_generation)
                    .unwrap_or(0);
                if generation != 0 && self.focus_sync_attempted_generation != generation {
                    self.focus_sync_attempted_generation = generation;
                    self.request_focus(AppsWindowCommand::Focus, cx);
                }
            }
        }
        let error = self.error.clone();
        let notice = self.notice.clone();
        let guest_drop_panel = drop::render_guest_drop_panel(&self.guest_drop, cx);
        v_flex()
            .key_context(shortcuts::CONTEXT_GUEST_INPUT)
            .size_full()
            .bg(cx.theme().background)
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _window, cx| {
                drop::handle_external_paths(this, paths, cx)
            }))
            .child(self.render_header(window, cx))
            .when_some(guest_drop_panel, |this, panel| this.child(panel))
            .when_some(error, |this, error| {
                this.child(
                    div().px_4().pt_3().child(components::notice_panel(
                        cx,
                        error.message,
                        error
                            .hint
                            .unwrap_or_else(|| SharedString::from("查看诊断后重试")),
                    )),
                )
            })
            .when_some(notice, |this, notice| {
                this.child(
                    div().px_4().pt_3().child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child(notice),
                    ),
                )
            })
            .child(self.render_body(cx))
            .child(self.render_footer(cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_application::apps::{
        AppsAdapterKind, AppsWindowInfo, BundleId, CaptureFailure, StreamPhase, WindowRole,
    };

    /// A minimal window record for the pure text helpers.
    fn record(phase: StreamPhase, failure: Option<CaptureFailure>) -> AppsWindowInfo {
        AppsWindowInfo {
            key: 7,
            stream_id: StreamId::new(1).unwrap(),
            owner_pid: 4000,
            bundle_id: BundleId::parse("com.apple.Safari").unwrap(),
            display_name: Some("Safari".to_owned()),
            role: WindowRole::Main,
            phase,
            failure,
            first_frame_seen: false,
            size: None,
            focused: false,
            input_ready: false,
        }
    }

    /// 代理快照更新会话戳的判定：同戳不重复通知，换会话/换引擎代次必须通知。
    #[test]
    fn proxy_snapshot_updates_session_stamp() {
        assert!(!snapshot_updates_session_stamp(Some(1), 3, Some(1), 3));
        assert!(snapshot_updates_session_stamp(Some(1), 3, Some(1), 4));
        assert!(snapshot_updates_session_stamp(Some(1), 3, Some(2), 3));
    }

    /// A missing record must not claim the window is live.
    #[test]
    fn missing_record_explains_the_reset() {
        let (title, reason) = body_text(None);
        assert_eq!(title, "暂无画面");
        assert!(reason.contains("重新附着"));
    }

    /// A closed proxy keeps the guest state and offers reopen, and never says the
    /// app was closed.
    #[test]
    fn closed_proxy_keeps_the_guest_state() {
        let record = record(StreamPhase::ProxyClosed, None);
        let (title, reason) = body_text(Some(&record));
        assert_eq!(title, "代理已关闭");
        assert!(reason.contains("保留"));
        assert!(!reason.contains("退出应用"));
    }

    /// A capture failure shows the rule-layer label and the explicit retry hint.
    #[test]
    fn failed_stream_keeps_the_failure_reason() {
        let record = record(
            StreamPhase::Failed(CaptureFailure::PermissionDenied),
            Some(CaptureFailure::PermissionDenied),
        );
        let (title, reason) = body_text(Some(&record));
        assert_eq!(title, CaptureFailure::PermissionDenied.label());
        assert!(reason.contains("重试采集"));
        assert!(reason.contains("不会被再次启动"));
    }

    /// The awaiting-first-frame copy states that input is not handed over yet.
    #[test]
    fn awaiting_first_frame_explains_the_input_gate() {
        let record = record(StreamPhase::AwaitingFirstFrame, None);
        let (title, reason) = body_text(Some(&record));
        assert_eq!(title, "等待首帧");
        assert!(reason.contains("不会交接输入"));
    }

    /// Reconnect stays disabled without a snapshot or a ready adapter.
    #[test]
    fn reconnect_requires_evidence() {
        assert!(!can_reconnect(None));
        // The production snapshot has a missing helper and must not offer a
        // reconnect that could never complete.
        let mut service = taovm_application::apps::AppsService::new(
            MachineId::new_v4(),
            Arc::new(taovm_application::apps::UnavailableAppsChannel::default()),
            taovm_application::apps::AppsLayout::default(),
        );
        service.bind(None).unwrap();
        let mut snapshot = service.snapshot();
        assert!(!can_reconnect(Some(&snapshot)));
        snapshot.adapter = AppsAdapterKind::Fixture;
        assert!(can_reconnect(Some(&snapshot)));
    }

    /// The input state is explicit and never claims a hand-off before the gate
    /// accepts input, and never advertises a capability the adapter lacks.
    #[test]
    fn input_state_is_explicit() {
        assert_eq!(
            input_state_text(None, None),
            "输入：不可用（未报告）".to_owned()
        );
        assert_eq!(
            input_state_text(
                None,
                Some(CapabilityStatus::Unavailable(
                    Limitation::CapabilityNotDeclared
                ))
            ),
            "输入：不可用（助手未声明注入）".to_owned()
        );
        assert_eq!(
            input_state_text(
                None,
                Some(CapabilityStatus::Unavailable(
                    Limitation::AccessibilityNotGranted
                ))
            ),
            "输入：不可用（辅助功能未授权）".to_owned()
        );
        assert_eq!(
            input_state_text(None, Some(CapabilityStatus::Ready { verified: false })),
            "输入：未交接（无窗口记录）".to_owned()
        );
        let mut ready = record(StreamPhase::Streaming, None);
        ready.input_ready = true;
        assert_eq!(
            input_state_text(
                Some(&ready),
                Some(CapabilityStatus::Ready { verified: false })
            ),
            "输入：已交接"
        );
        let waiting = record(StreamPhase::AwaitingFirstFrame, None);
        assert!(
            input_state_text(
                Some(&waiting),
                Some(CapabilityStatus::Ready { verified: false })
            )
            .contains("等待首帧")
        );
    }

    /// The frame counter line always carries the fixture marker, so the synthetic
    /// origin cannot be hidden behind a picture.
    #[test]
    fn frame_status_marks_the_fixture() {
        assert_eq!(frame_status_text(None, 0, false), "无帧");
        assert_eq!(
            frame_status_text(Some((320, 200)), 7, false),
            "320×200 · 帧 7"
        );
        let marked = frame_status_text(Some((320, 200)), 7, true);
        assert!(marked.contains("320×200 · 帧 7"));
        assert!(marked.contains("隔离夹具画面 · 非真实来宾"));
    }

    /// The outer window is not the guest canvas: title-bar chrome is removed
    /// before DPI conversion, while a measured canvas wins over the fallback.
    #[test]
    fn proxy_content_size_subtracts_chrome_and_prefers_measured_canvas() {
        assert_eq!(surface_guest_size((900., 620.), None, 1.0), (900, 584));
        assert_eq!(surface_guest_size((900., 620.), None, 1.5), (600, 389));
        assert_eq!(
            surface_guest_size((900., 620.), Some((800., 400.)), 1.0),
            (800, 400)
        );
        assert_eq!(
            surface_guest_size((900., 620.), Some((0., 0.)), 1.0),
            (900, 584)
        );
    }

    /// Motion may coalesce only with the immediately preceding trailing motion;
    /// an earlier move must remain before its press and a later move before release.
    #[test]
    fn input_queue_preserves_press_boundaries_and_coalesces_only_trailing_moves() {
        let mut queue = VecDeque::new();
        let move_to = |x| AppsInputEvent::PointerMove { x, y: 0.5 };
        let press = AppsInputEvent::PointerButton {
            button: AppsPointerButton::Left,
            pressed: true,
        };
        let release = AppsInputEvent::PointerButton {
            button: AppsPointerButton::Left,
            pressed: false,
        };
        assert!(enqueue_apps_input(&mut queue, move_to(0.1)));
        assert!(enqueue_apps_input(&mut queue, press.clone()));
        assert!(enqueue_apps_input(&mut queue, move_to(0.2)));
        assert!(enqueue_apps_input(&mut queue, move_to(0.3)));
        assert!(enqueue_apps_input(&mut queue, release.clone()));
        assert_eq!(
            queue.into_iter().collect::<Vec<_>>(),
            vec![move_to(0.1), press, move_to(0.3), release]
        );
    }

    /// Ordinary input has a bounded budget, but releases remain acceptable when
    /// that budget is full; dropping either release would strand guest input.
    #[test]
    fn input_queue_overflow_never_drops_button_or_key_releases() {
        let mut queue = VecDeque::new();
        for index in 0..MAX_INPUT_QUEUE {
            assert!(enqueue_apps_input(
                &mut queue,
                AppsInputEvent::Key {
                    key: format!("k{index}"),
                    modifiers: taovm_application::AppsKeyModifiers::none(),
                    pressed: true,
                }
            ));
        }
        assert!(!enqueue_apps_input(
            &mut queue,
            AppsInputEvent::Text {
                text: "overflow".to_owned(),
            }
        ));
        assert!(enqueue_apps_input(
            &mut queue,
            AppsInputEvent::PointerButton {
                button: AppsPointerButton::Left,
                pressed: false,
            }
        ));
        assert!(enqueue_apps_input(
            &mut queue,
            AppsInputEvent::Key {
                key: "shift".to_owned(),
                modifiers: taovm_application::AppsKeyModifiers::none(),
                pressed: false,
            }
        ));
        assert!(
            queue
                .iter()
                .any(|event| matches!(event, AppsInputEvent::PointerButton { pressed: false, .. }))
        );
        assert!(
            queue
                .iter()
                .any(|event| matches!(event, AppsInputEvent::Key { pressed: false, .. }))
        );
    }

    /// The proxy's tracked set suppresses an up after a rejected press and
    /// drains accepted holds once for outside-up/blur recovery.
    #[test]
    fn proxy_pressed_buttons_balance_rejected_outside_and_blur_paths() {
        let mut buttons = PressedButtons::<::gpui::MouseButton>::default();
        assert!(!buttons.press(::gpui::MouseButton::Left, false));
        assert!(!buttons.release(::gpui::MouseButton::Left));
        assert!(buttons.press(::gpui::MouseButton::Left, true));
        assert!(buttons.release(::gpui::MouseButton::Left));
        assert!(!buttons.release(::gpui::MouseButton::Left));
        assert!(buttons.press(::gpui::MouseButton::Right, true));
        let held = buttons.take_all();
        assert_eq!(held, vec![::gpui::MouseButton::Right]);
        assert!(buttons.is_empty());
        assert!(!buttons.release(::gpui::MouseButton::Right));
    }

    /// Mouse buttons map one-to-one; a navigation button has no guest meaning.
    #[test]
    fn pointer_buttons_map_explicitly() {
        assert_eq!(
            pointer_button(::gpui::MouseButton::Left),
            Some(AppsPointerButton::Left)
        );
        assert_eq!(
            pointer_button(::gpui::MouseButton::Right),
            Some(AppsPointerButton::Right)
        );
        assert_eq!(
            pointer_button(::gpui::MouseButton::Middle),
            Some(AppsPointerButton::Middle)
        );
    }

    /// Focus commands are never dropped: the latest intent survives an in-flight
    /// command, so a two-window switch cannot leave `focused` empty.
    #[test]
    fn focus_queue_keeps_the_latest_intent() {
        let mut queue = FocusQueue::default();
        assert_eq!(
            queue.request(AppsWindowCommand::Focus),
            Some(AppsWindowCommand::Focus)
        );
        assert_eq!(queue.request(AppsWindowCommand::FocusLost), None);
        assert_eq!(queue.complete(), Some(AppsWindowCommand::FocusLost));
        assert_eq!(queue.complete(), None);
        assert!(!queue.is_in_flight());

        // A rapid deactivate→activate sequence ends with the activation, which is
        // the state the window actually has.
        assert_eq!(
            queue.request(AppsWindowCommand::FocusLost),
            Some(AppsWindowCommand::FocusLost)
        );
        assert_eq!(queue.request(AppsWindowCommand::Focus), None);
        assert_eq!(queue.complete(), Some(AppsWindowCommand::Focus));
        assert_eq!(queue.complete(), None);
    }

    /// 远程关闭工作线程不得阻塞调用线程；释放后应完成。
    #[test]
    fn remote_close_thread_does_not_block_caller() {
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        spawn_remote_thread(move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            done_tx.send(()).unwrap();
        });
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("远程关闭应在线程中启动");
        assert!(
            done_rx.try_recv().is_err(),
            "调用返回时远程关闭仍应被阻塞，证明 UI 线程未被等待"
        );
        release_tx.send(()).unwrap();
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("放行后远程关闭应完成");
    }

    /// 同一窗口所有权下，无论在途 Reopen/Retry 先完成还是 Close 先到达，
    /// 都必须等在途命令落定后用当前身份派发唯一一次 Close；关闭后拒绝新恢复，
    /// 且新所有权的关闭请求携带新标识，旧窗口完成回调不会重复派发。
    #[test]
    fn close_and_inflight_recovery_converge_on_one_owner() {
        let machine = MachineId::new_v4();
        let original_info = record(StreamPhase::ProxyClosed, None);
        let original = AppsWindowInstance::from_window_info(&original_info);
        let mut reopened = original_info.clone();
        reopened.stream_id = StreamId::new(2).unwrap();
        reopened.phase = StreamPhase::AwaitingFirstFrame;
        let owner = AppsWindowOwnerId::generate();
        let newer_owner = AppsWindowOwnerId::generate();

        // Close 先到：等待已派发的恢复命令完成，再关闭它产生的新 stream。
        let mut state = ProxyCloseState::new(Some(3), 1, original.clone());
        assert!(begin_proxy_command(&mut state, owner).is_some());
        assert!(request_proxy_close(&mut state, machine, owner).is_none());
        assert!(begin_proxy_command(&mut state, owner).is_none());
        let close = complete_proxy_command(
            &mut state,
            machine,
            owner,
            false,
            Some((Some(3), 1, Some(&reopened))),
        )
        .expect("恢复完成后应派发唯一 Close");
        assert_eq!(close.owner, owner);
        assert_eq!(close.instance.stream_id, reopened.stream_id);
        assert!(request_proxy_close(&mut state, machine, owner).is_none());

        // 恢复先完成：随后 Close 直接使用更新后的身份。
        let mut state = ProxyCloseState::new(Some(3), 1, original.clone());
        assert!(begin_proxy_command(&mut state, owner).is_some());
        assert!(
            complete_proxy_command(
                &mut state,
                machine,
                owner,
                false,
                Some((Some(3), 1, Some(&reopened))),
            )
            .is_none()
        );
        let close =
            request_proxy_close(&mut state, machine, owner).expect("关闭应关闭恢复后的当前 stream");
        assert_eq!(close.instance.stream_id, reopened.stream_id);
        assert!(request_proxy_close(&mut state, machine, owner).is_none());

        // 新窗口所有权关闭请求携带新标识，且同一状态只派发一次。
        let mut state = ProxyCloseState::new(Some(3), 1, original);
        let close = request_proxy_close(&mut state, machine, newer_owner).unwrap();
        assert_eq!(close.owner, newer_owner);
        assert!(request_proxy_close(&mut state, machine, owner).is_none());
    }

    /// 旧视图只采纳原引擎代次与同一来宾实例的 stream 更新；同键陌生进程/应用
    /// 或被机器重启替换的记录不能改写关闭身份，否则旧 Close 会误关新窗。
    #[test]
    fn close_identity_rejects_stale_generation_and_foreign_same_key_instance() {
        let original_info = record(StreamPhase::Streaming, None);
        let original = AppsWindowInstance::from_window_info(&original_info);
        let mut reopened = original_info.clone();
        reopened.stream_id = StreamId::new(2).unwrap();
        assert!(close_identity_adopts_record(
            Some(3),
            &original,
            Some(3),
            &reopened,
            false
        ));
        assert!(!close_identity_adopts_record(
            Some(2),
            &original,
            Some(3),
            &reopened,
            false
        ));
        let mut foreign_pid = reopened.clone();
        foreign_pid.owner_pid = 5000;
        assert!(!close_identity_adopts_record(
            Some(3),
            &original,
            Some(3),
            &foreign_pid,
            false
        ));
        assert!(close_identity_adopts_record(
            Some(3),
            &original,
            Some(3),
            &foreign_pid,
            true
        ));
        let mut foreign_app = foreign_pid;
        foreign_app.bundle_id = BundleId::parse("com.apple.Terminal").unwrap();
        assert!(!close_identity_adopts_record(
            Some(3),
            &original,
            Some(3),
            &foreign_app,
            true
        ));
    }

    /// 系统重连推进会话代次后，旧快照或旧恢复命令的结果不能把协调器
    /// 回退到旧代次；新代次快照仍会单调更新并采纳同窗口的当前 stream。
    #[test]
    fn stale_session_results_cannot_regress_owner_generation() {
        let machine = MachineId::new_v4();
        let original_info = record(StreamPhase::Streaming, None);
        let original = AppsWindowInstance::from_window_info(&original_info);
        let owner = AppsWindowOwnerId::generate();
        let mut newer = original_info.clone();
        newer.stream_id = StreamId::new(5).unwrap();

        let mut state = ProxyCloseState::new(Some(3), 2, original.clone());
        observe_proxy_snapshot(&mut state, Some(3), 1, Some(&newer), false);
        assert_eq!(state.session_generation, 2);
        assert_eq!(state.instance.stream_id, original.stream_id);
        assert!(
            complete_proxy_command(
                &mut state,
                machine,
                owner,
                false,
                Some((Some(3), 1, Some(&newer))),
            )
            .is_none()
        );
        assert_eq!(state.session_generation, 2);
        assert_eq!(state.instance.stream_id, original.stream_id);

        observe_proxy_snapshot(&mut state, Some(3), 2, Some(&newer), false);
        assert_eq!(state.session_generation, 2);
        assert_eq!(state.instance.stream_id, newer.stream_id);
    }
}
