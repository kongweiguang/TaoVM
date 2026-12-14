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
use super::input::{HeldModifiers, ImeComposition, utf16_len};
use crate::{components, error::UiError};
use ::gpui::{
    AnyElement, AppContext as _, Bounds, Context, ElementInputHandler, EntityInputHandler,
    FocusHandle, Focusable, ImageSource, InteractiveElement as _, IntoElement, ObjectFit,
    ParentElement as _, Pixels, Render, SharedString, Styled as _, StyledImage as _, Subscription,
    UTF16Selection, Window, WindowBounds, WindowOptions, canvas, div, img, point, px, size,
};
use gpui_kit::TitlebarOptions;
use gpui_kit::assets::IconName;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Sizable as _, StyledExt as _, TitleBar,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use std::{cell::Cell, collections::VecDeque, rc::Rc, sync::Arc, time::Duration};
use taovm_application::apps::{
    AppCapability, AppsFramePoll, AppsInputEvent, AppsPointerButton, AppsSnapshot,
    AppsWindowCommand, AppsWindowInfo, AppsWindowKey, CapabilityStatus, CaptureFailure, Limitation,
    Size, StreamPhase, WindowRole,
};
use taovm_application::{ServiceError, WorkbenchBackend};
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
    render: Option<Arc<::gpui::RenderImage>>,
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
    frame_loop_started: bool,
    started: bool,
    _subscriptions: Vec<Subscription>,
}

impl AppsWindowView {
    /// Build the window view. Focus, resize and close subscriptions are installed
    /// here; nothing is captured or started.
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>, request: ProxyRequest) -> Self {
        let ProxyRequest {
            backend,
            machine,
            machine_generation,
            session_generation,
            machine_name,
            key,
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
        window.on_window_should_close(cx, move |_window, cx| {
            if let Some(view) = weak.upgrade() {
                view.update(cx, |this, cx| this.close_retaining(cx));
            }
            true
        });

        let initial_focus = focus_handle.clone();
        window.defer(cx, move |window, cx| {
            window.focus(&initial_focus, cx);
        });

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
            render: None,
            frame_seq: 0,
            frame_size: None,
            canvas_bounds: Rc::new(Cell::new(Bounds::new(
                point(px(0.), px(0.)),
                size(px(0.), px(0.)),
            ))),
            ime: ImeComposition::default(),
            input_queue: VecDeque::new(),
            input_busy: false,
            focus: FocusQueue::default(),
            focus_sync_pending: false,
            focus_sync_attempted_generation: 0,
            frame_generation: 0,
            frame_loop_started: false,
            started: false,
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
                let changed = this.apply_snapshot(result);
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
                let changed = this.apply_snapshot(result);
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
    /// (for example a machine restart) and the window cannot pretend to be live.
    ///
    /// 返回会话/引擎代次是否变化：调用方据此通知工作台更新宿主窗口条目的会话戳。
    fn apply_snapshot(&mut self, result: Result<AppsSnapshot, ServiceError>) -> bool {
        match result {
            Ok(snapshot) => {
                let stamp_changed = snapshot_updates_session_stamp(
                    self.machine_generation,
                    self.session_generation,
                    snapshot.machine_generation,
                    snapshot.session_generation,
                );
                self.machine_generation = snapshot.machine_generation;
                self.session_generation = snapshot.session_generation;
                // A new helper session generation invalidates every pixel. Keeping
                // the old picture would show a frame from a previous guest process.
                if snapshot.session_generation != self.frame_generation {
                    self.frame_generation = snapshot.session_generation;
                    self.render = None;
                    self.frame_seq = 0;
                    self.frame_size = None;
                    // A new helper session must be allowed one automatic focus
                    // hand-off again.
                    self.focus_sync_pending = true;
                    self.focus_sync_attempted_generation = 0;
                }
                match snapshot.window(self.key) {
                    None => {
                        self.error = Some(UiError::new(
                            "TAOVM_APP_WINDOW_RESET",
                            "窗口记录已随会话重置；来宾应用没有被重新启动",
                            Some("关闭此窗口后从“单独打开”重新附着"),
                        ));
                        self.render = None;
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
                            self.render = None;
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

    /// Queue one focus command. Focus never shares the mutation `busy` gate, so a
    /// retry or reconnect cannot swallow the activation that gives the window
    /// input focus.
    fn request_focus(&mut self, command: AppsWindowCommand, cx: &mut Context<Self>) {
        if command == AppsWindowCommand::FocusLost {
            // Leaving the window ends any host composition: the candidate was never
            // confirmed, and a later commit must not arrive after focus moved.
            self.ime.cancel();
        }
        if let Some(command) = self.focus.request(command) {
            self.send_focus(command, cx);
        }
    }

    /// Send one focus command and then apply the latest queued intent.
    fn send_focus(&mut self, command: AppsWindowCommand, cx: &mut Context<Self>) {
        let backend = self.backend.clone();
        let id = self.machine;
        let key = self.key;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.apps_window_command(id, key, command) })
                .await;
            let _ = this.update(cx, |this, cx| {
                let next = this.focus.complete();
                match result {
                    Ok(snapshot) => {
                        let changed = this.apply_snapshot(Ok(snapshot));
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
        if self.busy {
            return;
        }
        self.busy = true;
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
            self.input_queue.clear();
        }
        let backend = self.backend.clone();
        let id = self.machine;
        let key = self.key;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.apps_window_command(id, key, command) })
                .await;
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
                        this.apply_snapshot(Ok(snapshot));
                        this.emit_session_event(cx);
                    }
                    Err(error) => {
                        this.apply_snapshot(Err(error));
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
    fn close_retaining(&mut self, cx: &mut Context<Self>) {
        let backend = self.backend.clone();
        let id = self.machine;
        let machine_generation = self.machine_generation;
        let session_generation = self.session_generation;
        let key = self.key;
        // 宿主管家清除展示记录是纯内存短临界区，先同步执行，确保窗口关闭事件
        // 返回前 `window_list` 不再看到旧 presented；旧会话戳由管理器忽略，
        // 不误删新会话同键窗口。来宾代理 detach 仍放到后台，不阻塞主线程。
        let _ = backend.apps_forget_host_window(id, machine_generation, session_generation, key);
        cx.background_spawn(async move {
            let _ = backend.apps_window_command(id, key, AppsWindowCommand::Close);
        })
        .detach();
    }

    /// Report the current client size as a guest size using the display scale.
    fn report_size(&mut self, window: &Window, cx: &mut Context<Self>) {
        let bounds = window.bounds();
        let scale = window.scale_factor();
        let guest = geometry::guest_size(
            bounds.size.width.as_f32(),
            bounds.size.height.as_f32(),
            scale,
        );
        if self.last_size == Some(guest) {
            return;
        }
        self.last_size = Some(guest);
        let backend = self.backend.clone();
        let id = self.machine;
        let key = self.key;
        // Size bookkeeping is advisory: a rejected size (for example because the
        // record was reset) must not paint the window red, so the result is
        // dropped on the background executor.
        cx.background_spawn(async move {
            let _ = backend.apps_request_size(id, key, guest.0, guest.1);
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
        if self.busy {
            return;
        }
        self.busy = true;
        self.input_queue.clear();
        self.ime.cancel();
        let backend = self.backend.clone();
        let id = self.machine;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn({
                    let backend = backend.clone();
                    async move { backend.apps_reconnect(id) }
                })
                .await;
            let refused = result.is_err();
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
                this.apply_snapshot(result);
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

    /// Ask for the next validated frame and render it if it is accepted.
    fn start_frame_loop(&mut self, cx: &mut Context<Self>) {
        if self.frame_loop_started {
            return;
        }
        self.frame_loop_started = true;
        let backend = self.backend.clone();
        let machine = self.machine;
        let key = self.key;
        cx.spawn(async move |this, cx| {
            loop {
                let state = this.update(cx, |this, _| {
                    let phase = this
                        .snapshot
                        .as_ref()
                        .and_then(|snapshot| snapshot.window(key))
                        .map(|record| record.phase);
                    (this.frame_seq, phase)
                });
                let Ok((after_sequence, phase)) = state else {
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
                let result = cx
                    .background_spawn({
                        let backend = backend.clone();
                        async move {
                            backend.apps_next_frame(
                                machine,
                                key,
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
                            // A frame older than the rendered one is a late event;
                            // keeping the newer picture is the correct outcome.
                            if sequence <= this.frame_seq {
                                return;
                            }
                            this.frame_seq = sequence;
                            match render {
                                Ok(render) => {
                                    this.render = Some(render);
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
                        let _ = this.update(cx, |this, cx| {
                            this.error = Some(error.into());
                            this.reload_quiet(cx);
                        });
                        cx.background_executor().timer(SESSION_RETRY).await;
                    }
                }
            }
        })
        .detach();
    }

    /// Normalize a host pointer position into the guest surface (`0.0..=1.0`).
    fn surface_point(&self, position: ::gpui::Point<Pixels>) -> Option<(f64, f64)> {
        let bounds = self.canvas_bounds.get();
        let width = bounds.size.width.as_f32();
        let height = bounds.size.height.as_f32();
        if width <= 0. || height <= 0. {
            return None;
        }
        let x = (position.x.as_f32() - bounds.origin.x.as_f32()) / width;
        let y = (position.y.as_f32() - bounds.origin.y.as_f32()) / height;
        Some((f64::from(x.clamp(0., 1.)), f64::from(y.clamp(0., 1.))))
    }

    /// Queue one input event unless it would overflow the protective bound.
    fn queue_input(&mut self, event: AppsInputEvent, cx: &mut Context<Self>) {
        if self.render.is_none() || !self.input_capable() {
            // Without a declared+granted input capability there is no send path;
            // attempting one would only produce false "input failed" notices.
            return;
        }
        if matches!(event, AppsInputEvent::PointerMove { .. }) {
            self.input_queue
                .retain(|queued| !matches!(queued, AppsInputEvent::PointerMove { .. }));
        }
        if self.input_queue.len() >= MAX_INPUT_QUEUE {
            return;
        }
        self.input_queue.push_back(event);
        self.flush_input(cx);
    }

    /// Send the next queued input event; at most one is in flight.
    fn flush_input(&mut self, cx: &mut Context<Self>) {
        if self.input_busy {
            return;
        }
        let Some(event) = self.input_queue.pop_front() else {
            return;
        };
        self.input_busy = true;
        let backend = self.backend.clone();
        let id = self.machine;
        let key = self.key;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.apps_send_input(id, key, event) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.input_busy = false;
                if let Err(error) = result {
                    // A refused event is not a crash: show why, drop the rest of
                    // the queue (the backend already released held keys) and let
                    // the user re-focus the window.
                    this.input_queue.clear();
                    this.notice = Some(SharedString::from(format!(
                        "输入未发送：{}",
                        error.message()
                    )));
                    this.reload(cx);
                } else {
                    this.flush_input(cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn on_mouse_down(
        &mut self,
        event: &::gpui::MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.focus_handle, cx);
        if self.render.is_none() {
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
        self.queue_input(AppsInputEvent::PointerMove { x, y }, cx);
        self.queue_input(
            AppsInputEvent::PointerButton {
                button,
                pressed: true,
            },
            cx,
        );
    }

    fn on_mouse_up(
        &mut self,
        event: &::gpui::MouseUpEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(button) = pointer_button(event.button) else {
            return;
        };
        self.queue_input(
            AppsInputEvent::PointerButton {
                button,
                pressed: false,
            },
            cx,
        );
    }

    fn on_mouse_move(
        &mut self,
        event: &::gpui::MouseMoveEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.render.is_none() {
            return;
        }
        let Some((x, y)) = self.surface_point(event.position) else {
            return;
        };
        self.queue_input(AppsInputEvent::PointerMove { x, y }, cx);
    }

    fn on_scroll(
        &mut self,
        event: &::gpui::ScrollEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.render.is_none() {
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

    fn on_key_down(
        &mut self,
        event: &::gpui::KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.render.is_none() {
            return;
        }
        // An open IME composition owns this keystroke. Forwarding it would make
        // the guest type the raw letter before the composed text arrives, which is
        // exactly the duplicate this gate prevents.
        if !self.ime.forwards_keys() {
            self.ime.note_key(&event.keystroke.key);
            return;
        }
        self.queue_input(
            AppsInputEvent::Key {
                key: event.keystroke.key.to_string(),
                modifiers: key_modifiers(&event.keystroke),
                pressed: true,
            },
            cx,
        );
    }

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
        self.queue_input(
            AppsInputEvent::Key {
                key: event.keystroke.key.to_string(),
                modifiers: key_modifiers(&event.keystroke),
                pressed: false,
            },
            cx,
        );
    }

    /// Close the host window through the footer button. The session keeps the
    /// guest window record.
    fn close_window(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.input_queue.clear();
        self.ime.cancel();
        self.close_retaining(cx);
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

    /// Render the header: app title, machine, role, session state and input state.
    fn render_header(&self, cx: &Context<Self>) -> AnyElement {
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
        // The header is opaque and fixed: a frame must never paint through it, and
        // a narrow dialog wraps the state column instead of clipping the title.
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_3()
            .px_4()
            .py_3()
            .bg(cx.theme().background)
            .flex_shrink_0()
            .flex_wrap()
            .border_b_1()
            .border_color(cx.theme().border)
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_0p5()
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_semibold()
                            .truncate()
                            .text_color(cx.theme().foreground)
                            .child(self.title.clone()),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .truncate()
                            .text_color(cx.theme().muted_foreground)
                            .child(format!("{} · {role}", self.machine_name)),
                    ),
            )
            .child(
                v_flex()
                    .items_end()
                    .gap_0p5()
                    .flex_shrink_0()
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(state),
                    )
                    .when(fixture, |this| {
                        this.child(
                            div()
                                .text_size(px(11.))
                                .font_semibold()
                                .text_color(cx.theme().warning)
                                .child("隔离夹具 · 非真实来宾"),
                        )
                    })
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(if self.record().is_some_and(|record| record.input_ready) {
                                cx.theme().success
                            } else {
                                cx.theme().muted_foreground
                            })
                            .child(input),
                    ),
            )
            .into_any_element()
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
        let body: AnyElement = if let Some(render) = self.render.clone() {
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
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(reason),
                )
                .into_any_element()
        };

        let bounds = self.canvas_bounds.clone();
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
            .on_children_prepainted(move |children, _, _| {
                if let Some(child) = children.first() {
                    bounds.set(*child);
                }
            })
            .id("app-proxy-surface")
            .relative()
            .flex_1()
            .min_h(px(0.))
            .w_full()
            .overflow_hidden()
            .bg(::gpui::rgb(0x0B0F14))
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
                        .rounded(px(4.))
                        .bg(::gpui::rgb(0x7A3E00))
                        .text_size(px(10.5))
                        .text_color(::gpui::rgb(0xFFE0B2))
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
                            .text_size(px(11.))
                            .text_color(cx.theme().muted_foreground)
                            .child("关闭窗口不退出应用；来宾程序与未保存内容保留。"),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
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

impl Render for AppsWindowView {
    /// Layout: fixed header/footer, the surface in between. The surface is the
    /// only flexible region, so a small window never clips the actions.
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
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
        v_flex()
            .size_full()
            .bg(cx.theme().background)
            .child(self.render_header(cx))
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
                            .text_size(px(11.5))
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
}
