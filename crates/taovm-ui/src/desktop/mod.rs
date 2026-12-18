// @author kongweiguang

//! P10 桌面观察窗口：QMP 单帧、等比缩放、键鼠交接与可观测停止。
//!
//! 这是真实原生窗口，但**不是**“真实 vGPU 桌面采集”：画面来自 P09
//! `RealMachineDriver` 已建立的唯一 QMP 会话上的 `screendump`。窗口不建第二路
//! QMP、不启动进程、不读磁盘；关闭窗口只 detach，不会停止虚拟机。
//!
//! 关键取舍：
//! - 后台取帧，界面保留最新帧和上次绘制的帧，并在重绘或关窗时移除旧纹理；
//! - 指针/键盘命令按顺序串行提交，指针移动在 UI 侧合并为“最新位置”，避免积压；
//! - 失焦、用户接管与旧帧都先停手；后端闸门仍会再次校验，界面不是安全边界；
//! - 没有画面、通道断开、会话代次变化都显示原因与重试，不伪造“已就绪”。

use crate::components;
use crate::shortcuts;
use crate::window_images::WindowImages;
use crate::workbench::disabled_menu_item;
use crate::workbench::drop::{self, GuestDropUi};
use ::gpui::{
    AnyElement, App, AppContext as _, Bounds, Context, DevicePixels, ExternalPaths, FocusHandle,
    Focusable, ImageSource, InteractiveElement as _, IntoElement, ObjectFit, ParentElement as _,
    Pixels, Point, Render, RenderImage, ScrollDelta, SharedString, Size,
    StatefulInteractiveElement as _, Styled as _, StyledImage as _, Subscription, Task, Window,
    div, img, point, px, size,
};
use gpui_kit::assets::IconName;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Sizable as _, StyledExt as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    menu::{DropdownMenu as _, PopupMenuItem},
    tooltip::Tooltip,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use image::{Frame as ImageFrame, ImageBuffer, Rgba};
use std::{
    cell::Cell,
    collections::VecDeque,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};
use taovm_application::{
    ConsoleControl, ConsoleErrorInfo, ConsoleFrame, ConsoleModifier, ConsoleNamedKey,
    ConsolePointerButton, ConsoleSessionStatus, ConsoleStrokeKey, ServiceError, ServiceErrorCode,
    WorkbenchBackend,
};
use taovm_domain::MachineId;

/// 输入队列上限。界面只允许一个请求在途；上限是错误实现的保护，不是正常路径。
const MAX_INPUT_QUEUE: usize = 32;
/// 无新帧时重试间隔。低于 100 ms 只会增加 QMP 命令，不会让画面更新。
const FRAME_RETRY: Duration = Duration::from_millis(180);
/// 会话不可用/断开时的状态刷新间隔。
const SESSION_RETRY: Duration = Duration::from_millis(700);
/// 打开窗口后多久仍无画面才显示“暂无画面”的完整解释，避免首帧前闪错误。
const NO_FRAME_GRACE: Duration = Duration::from_secs(3);

/// 本地桌面输入队列状态机。
///
/// 为什么单独抽成不依赖 GPUI 的结构：输入事件在 UI 线程入队，控制回执与
/// 新帧到达都在异步任务里交错。这里集中保证两点：第一，携带 `frame_seq` 的
/// 本地控制在**真正发送时**绑定当前已渲染帧，而不是在事件入队时固化；第二，
/// 若后端闸门仍因跨帧竞态以 `input_frame_mismatch` 拒绝（拒绝发生在写出前、
/// 无副作用），把同一控制按原顺序放回队首并等待更新的帧渲染后再发，既不丢键
/// 也不打乱后续按键顺序，且不会在旧帧上忙重试。外部/MCP 的闸门校验不变。
struct LocalInputQueue {
    queue: VecDeque<ConsoleControl>,
    pending_pointer: Option<(f64, f64)>,
    /// 画布独占焦点且所属窗口处于激活状态，才有权向来宾发送本机输入。
    canvas_focused: bool,
    pending_focus_gain: bool,
    pending_focus_loss: bool,
    /// 后端释放本地输入时作废帧绑定。等待随后产生的新帧再投递新的键鼠。
    frame_at_focus_loss: Option<u64>,
    /// 队列清除代次：FocusLost/Takeover/Detach/会话切换时递增，阻止在途旧帧
    /// 拒绝把已被停止动作取消的输入重新放回队列。
    epoch: u64,
    /// 最近一次旧帧被拒时使用的帧序号；必须等到界面渲染出更新帧（`seq > failed`）
    /// 才允许重试，避免停留在同一帧上空转。
    stale_retry_frame: Option<u64>,
}

/// 已经按当前渲染帧绑定、准备发送的一条本地控制。
struct DispatchedInput {
    control: ConsoleControl,
    /// 绑定的帧序号；不携带帧的控制为 `None`。
    bound_frame: Option<u64>,
    /// 入队代次；用于判断回执到达前是否已经被停止/切会话清除。
    epoch: u64,
}

impl LocalInputQueue {
    /// 新建空队列；代次从 1 开始，0 保留为无令牌。
    fn new() -> Self {
        LocalInputQueue {
            queue: VecDeque::new(),
            pending_pointer: None,
            canvas_focused: false,
            pending_focus_gain: false,
            pending_focus_loss: false,
            frame_at_focus_loss: None,
            epoch: 1,
            stale_retry_frame: None,
        }
    }

    /// 清除待发队列与待重试状态并推进代次；停止动作/会话切换后旧回执不能
    /// 再把输入补回队列，也不能把旧坐标带到新帧/新会话。
    fn clear(&mut self) {
        self.queue.clear();
        self.pending_pointer = None;
        self.stale_retry_frame = None;
        self.epoch = self.epoch.wrapping_add(1);
    }

    /// 合并焦点变化。即使迅速重新聚焦，也先送失焦释放，再向后端报告重新聚焦。
    fn set_canvas_focus(&mut self, focused: bool) {
        if self.canvas_focused == focused {
            return;
        }
        self.canvas_focused = focused;
        self.pending_focus_gain = focused;
        if !focused {
            self.clear();
            self.pending_focus_loss = true;
        }
    }

    /// 新会话的后端焦点从关闭开始。保留画布的实际焦点并向新会话重新通告。
    fn rebind_session(&mut self) {
        self.clear();
        self.pending_focus_loss = false;
        self.pending_focus_gain = self.canvas_focused;
        self.frame_at_focus_loss = None;
    }

    /// 记录处理 FocusLost 时后端的帧序号，让重新聚焦后的输入等待新绑定。
    fn acknowledge_focus_loss(&mut self, frame_seq: Option<u64>) {
        self.frame_at_focus_loss = frame_seq;
    }

    /// 排队一条控制；超过上限返回 `false`，由界面明确提示而不是静默丢弃。
    fn push_back(&mut self, control: ConsoleControl) -> bool {
        if self.queue.len() >= MAX_INPUT_QUEUE {
            return false;
        }
        self.queue.push_back(control);
        true
    }

    /// 插到队首（视口设置需要抢在随后的指针/键盘前）。
    fn push_front(&mut self, control: ConsoleControl) {
        self.queue.push_front(control);
    }

    /// 合并指针移动为最新位置；真正发送时再绑当前渲染帧。
    fn set_pointer(&mut self, x: f64, y: f64) {
        self.pending_pointer = Some((x, y));
    }

    /// 取出下一条待发控制并绑定当前已渲染帧。
    ///
    /// 若上一条控制因旧帧被拒，则只有 `frame_seq` 已经前进到更新帧后才放行
    /// 队首重试项；同一帧重复调用返回 `None`，让帧循环驱动下一次发送而不是
    /// 紧循环重试。
    fn next(&mut self, frame_seq: u64) -> Option<DispatchedInput> {
        let control = if std::mem::take(&mut self.pending_focus_loss) {
            Some(ConsoleControl::FocusLost)
        } else if std::mem::take(&mut self.pending_focus_gain) {
            Some(ConsoleControl::FocusGained)
        } else {
            None
        };
        if let Some(control) = control {
            return Some(DispatchedInput {
                control,
                bound_frame: None,
                epoch: self.epoch,
            });
        }
        let fresh_after_focus_loss = self.frame_at_focus_loss.is_none_or(|seq| frame_seq > seq);
        if fresh_after_focus_loss {
            self.frame_at_focus_loss = None;
        }
        if let Some(failed) = self.stale_retry_frame {
            if frame_seq <= failed {
                return None;
            }
            self.stale_retry_frame = None;
        }
        let mut control = if let Some(control) = self.queue.pop_front() {
            control
        } else {
            if frame_seq == 0 || !fresh_after_focus_loss {
                return None;
            }
            let (x, y) = self.pending_pointer.take()?;
            ConsoleControl::PointerMove { frame_seq, x, y }
        };
        let bound_frame = bind_control_frame(&mut control, frame_seq).then_some(frame_seq);
        if bound_frame.is_some() && !fresh_after_focus_loss {
            self.queue.push_front(control);
            return None;
        }
        Some(DispatchedInput {
            control,
            bound_frame,
            epoch: self.epoch,
        })
    }

    /// 旧帧被闸门拒绝（未发送）后，把原控制放回队首并等待比失败帧更新的帧。
    ///
    /// 返回 `false` 表示期间已发生清除动作（失焦/接管/关窗/切会话），此时必须
    /// 丢弃旧输入；返回 `true` 时后续按键仍排在该控制之后，顺序不重排。
    fn retry_after_frame_mismatch(
        &mut self,
        control: ConsoleControl,
        epoch: u64,
        failed_frame_seq: u64,
    ) -> bool {
        if self.epoch != epoch {
            return false;
        }
        self.queue.push_front(control);
        self.stale_retry_frame = Some(failed_frame_seq);
        true
    }
}

/// 把帧绑定类本地控制改写到发送时的当前渲染帧；返回是否属于帧绑定控制。
///
/// 只改写本地窗口自己的控制值，不改后端闸门规则；窗口鼠标坐标是相对当前
/// 画布视口的坐标，键盘/文本也不依赖旧帧像素，因此发送时绑定已渲染帧既保持
/// 旧帧安全边界，也避免事件入队到异步发送之间自然跨帧导致误拒。
fn bind_control_frame(control: &mut ConsoleControl, frame_seq: u64) -> bool {
    match control {
        ConsoleControl::PointerMove { frame_seq: seq, .. }
        | ConsoleControl::PointerPress { frame_seq: seq, .. }
        | ConsoleControl::Wheel { frame_seq: seq, .. }
        | ConsoleControl::Text { frame_seq: seq, .. }
        | ConsoleControl::NamedKey { frame_seq: seq, .. }
        | ConsoleControl::Combo { frame_seq: seq, .. } => {
            *seq = frame_seq;
            true
        }
        _ => false,
    }
}

/// 判断控制失败是否来自闸门的旧帧拒绝（`input_frame_mismatch`）。
///
/// 为什么解析稳定错误码前缀：应用层把控制台输入拒绝统一归类为
/// `TAOVM_APP_CONSOLE_INPUT_REJECTED`，没有为 UI 暴露子码；该拒绝在写出任何
/// 事件之前发生（`sent=false`、非 ambiguous），只对这种可安全重放的情况按
/// 原顺序等待新帧重试。`input_stale_frame`、失焦、接管等其它拒绝绝不重试。
fn is_frame_mismatch_rejection(error: &ServiceError) -> bool {
    error.wire_code() == "TAOVM_APP_CONSOLE_INPUT_REJECTED"
        && error.message().starts_with("input_frame_mismatch:")
}

/// 仅识别写出前的几何拒绝。回执与会话快照使用同一个子码和错误正文。
fn is_unsent_outside_guest_area(code: &str, detail: &str) -> bool {
    code == "pointer_outside_guest_area"
        && detail.starts_with("input outside_guest_area (sent=false):")
}

/// 缩放竞态下的黑边拒绝可直接丢弃，其他控制失败仍显示在页脚。
fn control_error_for_footer(error: &ServiceError) -> Option<ConsoleErrorInfo> {
    if error.code() == ServiceErrorCode::ConsoleInputRejected
        && error
            .message()
            .split_once(": ")
            .is_some_and(|(code, detail)| is_unsent_outside_guest_area(code, detail))
    {
        return None;
    }
    Some(ConsoleErrorInfo {
        code: error.wire_code().to_owned(),
        message: error.message().to_owned(),
        ambiguous: false,
    })
}

struct ViewportHit {
    point: (f64, f64),
    viewport: (f64, f64),
}

/// 用绘制时的 Contain 矩形判定命中。回传整个画布的设备像素坐标和尺寸，
/// 由后端按原有规则完成来宾像素和 QMP 绝对轴换算。
fn project_viewport_point(
    canvas: Bounds<Pixels>,
    frame_size: Size<DevicePixels>,
    position: Point<Pixels>,
    device_scale: f32,
) -> Option<ViewportHit> {
    let width = canvas.size.width.as_f32();
    let height = canvas.size.height.as_f32();
    if width <= 0.0
        || height <= 0.0
        || u32::from(frame_size.width) == 0
        || u32::from(frame_size.height) == 0
    {
        return None;
    }
    let guest = ObjectFit::Contain.get_bounds(canvas, frame_size);
    let end = guest.bottom_right();
    if !(position.x >= guest.origin.x
        && position.x < end.x
        && position.y >= guest.origin.y
        && position.y < end.y)
    {
        return None;
    }

    let scale = f64::from(device_scale);
    let viewport = (f64::from(width) * scale, f64::from(height) * scale);
    let x = f64::from(position.x.as_f32() - canvas.origin.x.as_f32()) * scale;
    let y = f64::from(position.y.as_f32() - canvas.origin.y.as_f32()) * scale;
    (x >= 0.0 && x < viewport.0 && y >= 0.0 && y < viewport.1).then_some(ViewportHit {
        point: (x, y),
        viewport,
    })
}

/// 独立桌面观察窗口。
pub struct DesktopView {
    backend: Arc<dyn WorkbenchBackend>,
    machine_id: MachineId,
    machine_name: SharedString,
    focus_handle: FocusHandle,
    status: ConsoleSessionStatus,
    session: u64,
    /// 已渲染的帧序号；输入命令携带它，旧帧会被后端闸门拒绝。
    frame_seq: u64,
    images: WindowImages<()>,
    error: Option<ConsoleErrorInfo>,
    notice: Option<SharedString>,
    notice_generation: u64,
    /// Canvas 的实际 prepaint 边界，用于把窗口坐标换成视口坐标。
    canvas_bounds: Rc<Cell<Bounds<Pixels>>>,
    last_viewport_sent: Option<(f64, f64)>,
    input_busy: bool,
    input: LocalInputQueue,
    no_frame_since: Option<Instant>,
    /// 已经为该会话补拉过一次完整状态（指针能力/焦点）。
    capability_session: u64,
    /// 状态请求代次；只允许最后发出的请求更新视图，防止旧回调覆盖新会话。
    status_generation: u64,
    frame_loop: Option<Task<()>>,
    started: bool,
    /// 桌面观察窗口的拖放上传面板；目标固定为本窗口对应的虚拟机。
    guest_drop: GuestDropUi,
    _subscriptions: Vec<Subscription>,
}

impl DesktopView {
    /// 构造窗口视图。激活的窗口和聚焦的画布共同决定来宾输入权限，
    /// 关闭钩子同步释放窗口图像并结束后台取帧循环。
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        backend: Arc<dyn WorkbenchBackend>,
        machine_id: MachineId,
        machine_name: impl Into<SharedString>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        let canvas_bounds = Rc::new(Cell::new(Bounds::new(
            point(px(0.), px(0.)),
            size(px(0.), px(0.)),
        )));

        let activation = cx.observe_window_activation(window, |this, window, cx| {
            this.sync_canvas_focus(window, cx);
        });
        let focus = cx.on_focus(&focus_handle, window, |this, window, cx| {
            this.sync_canvas_focus(window, cx);
        });
        let blur = cx.on_blur(&focus_handle, window, |this, window, cx| {
            this.sync_canvas_focus(window, cx);
        });

        // 关闭窗口只 detach：停止观察、释放按键，绝不停止虚拟机。异步提交
        // 是为了不在 UI 线程等待监督线程正持有的 QMP 锁；即使窗口先销毁，
        // 后台任务也只发送 detach，不影响进程。
        let weak = cx.entity().downgrade();
        window.on_window_should_close(cx, move |window, cx| {
            if let Some(view) = weak.upgrade() {
                view.update(cx, |this, cx| this.release_window_resources(window, cx));
            }
            true
        });

        let initial_focus = focus_handle.clone();
        window.defer(cx, move |window, cx| {
            window.focus(&initial_focus, cx);
        });

        let status = ConsoleSessionStatus::absent(machine_id, "正在读取控制台状态…");
        Self {
            backend,
            machine_id,
            machine_name: machine_name.into(),
            focus_handle,
            status,
            session: 0,
            frame_seq: 0,
            images: WindowImages::default(),
            error: None,
            notice: None,
            notice_generation: 0,
            canvas_bounds,
            last_viewport_sent: None,
            input_busy: false,
            input: LocalInputQueue::new(),
            no_frame_since: None,
            capability_session: 0,
            status_generation: 0,
            frame_loop: None,
            started: false,
            guest_drop: GuestDropUi::default(),
            _subscriptions: vec![activation, focus, blur],
        }
    }

    /// 由打开窗口的入口在实体建立后调用：先读状态，再启动帧循环。
    pub fn start(&mut self, cx: &mut Context<Self>) {
        if self.started {
            return;
        }
        self.started = true;
        self.refresh_status(cx);
        self.start_frame_loop(cx);
    }

    /// 异步 detach：窗口关闭不应等待监督线程的 QMP 锁。`Detach` 在 Manager
    /// 侧只调用门面的 detach，不发送 quit、不取消安装令牌。
    fn detach_async(&self, cx: &mut Context<Self>) {
        if self.session == 0 {
            return;
        }
        let backend = self.backend.clone();
        let id = self.machine_id;
        let session = self.session;
        cx.background_spawn(async move {
            let _ = backend.console_control(id, session, ConsoleControl::Detach);
        })
        .detach();
    }

    /// 关闭时先取消取帧循环并逐出图集项，再释放拖放授权和 QMP 观察。
    fn release_window_resources(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.frame_loop.take();
        self.images.release(window);
        drop::release_on_exit(self, cx);
        self.detach_async(cx);
    }

    /// 菜单和页脚使用 remove_window，必须在移除窗口前走同一清理路径。
    fn close_window(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.release_window_resources(window, cx);
        window.remove_window();
    }

    /// 开始一次状态请求并返回代次；旧代次回调会被 `apply_status_if_current`
    /// 丢弃，避免慢请求把新会话状态覆盖回去。
    fn begin_status_request(&mut self) -> u64 {
        self.status_generation = self.status_generation.wrapping_add(1);
        self.status_generation
    }

    /// 仅在状态请求仍是最后发出的一次时应用结果。
    fn apply_status_if_current(
        &mut self,
        generation: u64,
        result: Result<ConsoleSessionStatus, ServiceError>,
    ) -> bool {
        if self.status_generation != generation {
            return false;
        }
        self.apply_status(result);
        true
    }

    /// 读取一次控制台状态。没有活动安装会话时也会返回明确原因。
    fn refresh_status(&mut self, cx: &mut Context<Self>) {
        let backend = self.backend.clone();
        let id = self.machine_id;
        let generation = self.begin_status_request();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.console_status(id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.apply_status_if_current(generation, result) {
                    this.flush_input(cx);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// 切换会话时清除旧输入并同步画布焦点。状态刷新也过滤未写出的黑边拒绝。
    fn apply_status(&mut self, result: Result<ConsoleSessionStatus, ServiceError>) {
        match result {
            Ok(mut status) => {
                // 进程内会话代次单调；比当前更旧的应答不得把窗口拉回旧阶段。
                // 0 表示没有活动任务，由请求代次保证只在最新请求里应用。
                if status.session != 0 && status.session < self.session {
                    return;
                }
                if status.session != self.session {
                    let next_session = status.session;
                    self.session = next_session;
                    self.frame_seq = 0;
                    // 会话归零（安装任务已结束）时保留最后一张图作为“最后的画面”；
                    // 新会话（>0）才清掉旧画面，避免把旧阶段当新阶段。
                    if next_session != 0 {
                        self.images.clear();
                    }
                    self.no_frame_since = None;
                    self.last_viewport_sent = None;
                    self.capability_session = 0;
                    self.input.rebind_session();
                    status.frame = None;
                }
                self.error = status
                    .last_error
                    .as_ref()
                    .filter(|error| {
                        error.ambiguous
                            || !is_unsent_outside_guest_area(&error.code, &error.message)
                    })
                    .cloned();
                self.status = status;
            }
            Err(error) => {
                self.error = Some(ConsoleErrorInfo {
                    code: error.wire_code().to_owned(),
                    message: error.message().to_owned(),
                    ambiguous: false,
                });
            }
        }
    }

    /// 串行等待和转换帧。窗口持有任务句柄，关窗后取消后续取帧和图像发布。
    fn start_frame_loop(&mut self, cx: &mut Context<Self>) {
        if self.frame_loop.is_some() {
            return;
        }
        let backend = self.backend.clone();
        let id = self.machine_id;
        self.frame_loop = Some(cx.spawn(async move |this, cx| {
            loop {
                let state = this.update(cx, |view, _| {
                    (view.session, view.frame_seq, view.status.attached)
                });
                let Ok((session, after_seq, attached)) = state else {
                    break;
                };
                if !attached || session == 0 {
                    // 阶段切换/进程退出后仍要低频刷新状态：下一次 begin_session
                    // 会递增代次，窗口必须在同一实体里接上新会话。
                    let generation = this
                        .update(cx, |view, _| view.begin_status_request())
                        .unwrap_or(0);
                    let result = cx
                        .background_spawn({
                            let backend = backend.clone();
                            async move { backend.console_status(id) }
                        })
                        .await;
                    let _ = this.update(cx, |view, cx| {
                        if view.apply_status_if_current(generation, result) {
                            view.flush_input(cx);
                            cx.notify();
                        }
                    });
                    cx.background_executor().timer(SESSION_RETRY).await;
                    continue;
                }
                let result = cx
                    .background_spawn({
                        let backend = backend.clone();
                        async move { backend.console_frame(id, session, after_seq, 1500) }
                    })
                    .await;
                match result {
                    Ok(Some(frame)) => {
                        let info = frame.info.clone();
                        let render = cx
                            .background_spawn(async move { to_render_image(&frame) })
                            .await;
                        let updated = this.update(cx, |view, cx| {
                            if view.session != session {
                                return;
                            }
                            view.frame_seq = info.seq;
                            view.status.frame = Some(info);
                            view.status.attached = true;
                            view.status.watching = true;
                            view.no_frame_since = None;
                            view.error = None;
                            match render {
                                Ok(render) => {
                                    view.images.set_frame(render);
                                }
                                Err(detail) => {
                                    view.error = Some(ConsoleErrorInfo {
                                        code: "frame_invalid".to_owned(),
                                        message: detail,
                                        ambiguous: false,
                                    });
                                }
                            }
                            cx.notify();
                        });
                        if updated.is_err() {
                            break;
                        }
                        // 取帧已建立观察，此时可同步画布焦点并补拉指针能力。
                        let _ = this.update(cx, |view, cx| {
                            view.flush_input(cx);
                        });
                        // 帧到达后再补拉一次完整状态：`query-mice` 的绝对指针
                        // 能力不在帧标记里，不补拉会让鼠标一直被误禁用。每个
                        // 会话只补一次；失败也不改变后续取帧节奏。
                        let needs_capability = this
                            .update(cx, |view, _| view.capability_session != session)
                            .unwrap_or(false);
                        if needs_capability {
                            let generation = this
                                .update(cx, |view, _| view.begin_status_request())
                                .unwrap_or(0);
                            let status = cx
                                .background_spawn({
                                    let backend = backend.clone();
                                    async move { backend.console_status(id) }
                                })
                                .await;
                            let _ = this.update(cx, |view, cx| {
                                if view.apply_status_if_current(generation, status) {
                                    view.capability_session = session;
                                    view.flush_input(cx);
                                    cx.notify();
                                }
                            });
                        }
                        // 帧率由后端 200 ms 采集间隔约束；这里立即等下一帧，
                        // 但只请求“大于已渲染序号”的最新帧，不积压。
                    }
                    Ok(None) => {
                        let _ = this.update(cx, |view, cx| {
                            view.status.attached = true;
                            view.mark_no_frame();
                            cx.notify();
                        });
                        cx.background_executor().timer(FRAME_RETRY).await;
                    }
                    Err(error) => {
                        let _ = this.update(cx, |view, cx| {
                            if view.session == session {
                                view.error = Some(ConsoleErrorInfo {
                                    code: error.wire_code().to_owned(),
                                    message: error.message().to_owned(),
                                    ambiguous: false,
                                });
                            }
                            cx.notify();
                        });
                        let generation = this
                            .update(cx, |view, _| view.begin_status_request())
                            .unwrap_or(0);
                        let result = cx
                            .background_spawn({
                                let backend = backend.clone();
                                async move { backend.console_status(id) }
                            })
                            .await;
                        let _ = this.update(cx, |view, cx| {
                            if view.apply_status_if_current(generation, result) {
                                view.flush_input(cx);
                                cx.notify();
                            }
                        });
                        cx.background_executor().timer(SESSION_RETRY).await;
                    }
                }
            }
        }));
    }

    /// 标记“还没有可用帧”的起点，用于首帧前不闪错误。
    fn mark_no_frame(&mut self) {
        if self.no_frame_since.is_none() {
            self.no_frame_since = Some(Instant::now());
        }
    }

    /// 在控件和窗口事件中检查实际焦点。用户点开菜单或切换窗口时立即清掉待发输入。
    fn sync_canvas_focus(&mut self, window: &Window, cx: &mut Context<Self>) -> bool {
        let focused = window.is_window_active() && self.focus_handle.is_focused(window);
        if !focused && self.input.canvas_focused {
            // 待发的视口可能与输入一同被清掉，重新聚焦后按当前尺寸补发。
            self.last_viewport_sent = None;
        }
        self.input.set_canvas_focus(focused);
        self.flush_input(cx);
        focused
    }

    /// 入队一条控制命令；队列满时明确提示，不静默丢弃按键。
    fn queue_control(&mut self, control: ConsoleControl, cx: &mut Context<Self>) {
        // 接管丢弃待发的旧输入。画布失焦由队列优先提交释放。
        if matches!(control, ConsoleControl::Takeover | ConsoleControl::Detach) {
            self.input.clear();
            self.last_viewport_sent = None;
        }
        if !self.input.push_back(control) {
            self.show_notice("输入过快，已丢弃本次操作；请稍后再试", cx);
            return;
        }
        self.flush_input(cx);
    }

    /// 串行提交控制命令；一次只允许一个在途，完成后再取下一条。
    ///
    /// 先传递画布焦点，再发送与当前帧绑定的输入。释放后的新输入等待新帧，
    /// 遇到未写出的旧帧拒绝也按原顺序等待下一帧。黑边拒绝直接丢弃。
    fn flush_input(&mut self, cx: &mut Context<Self>) {
        if self.input_busy {
            return;
        }
        // 控制台尚未连接或没有观察者时不提交：否则窗口刚打开时的 FocusGained
        // 会把“无会话”显示成大段错误，或把旧输入排到新会话。
        if self.session == 0 || !self.status.attached || !self.status.watching {
            return;
        }
        let Some(dispatched) = self.input.next(self.frame_seq) else {
            return;
        };
        let bound_frame = dispatched.bound_frame;
        let retry_epoch = dispatched.epoch;
        let retry_control = dispatched.control.clone();
        let control = dispatched.control;
        let loses_focus = matches!(control, ConsoleControl::FocusLost);
        let backend = self.backend.clone();
        let id = self.machine_id;
        let session = self.session;
        self.input_busy = true;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.console_control(id, session, control) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.input_busy = false;
                match result {
                    Ok(result) => {
                        // 旧会话在途的输入结果不能把新会话拉回旧状态。
                        if this.session == session {
                            if loses_focus {
                                let frame_seq = result.status.frame.as_ref().map(|frame| frame.seq);
                                this.input.acknowledge_focus_loss(frame_seq);
                            }
                            this.apply_status(Ok(result.status));
                            if let Some(screenshot) = result.screenshot {
                                this.show_notice(
                                    format!(
                                        "已保存截图：{}（{} 字节，PPM 无损）",
                                        screenshot.path, screenshot.bytes
                                    ),
                                    cx,
                                );
                            }
                            this.error = None;
                        }
                    }
                    Err(error) => {
                        if this.session == session {
                            let stale_rejection =
                                bound_frame.is_some() && is_frame_mismatch_rejection(&error);
                            if stale_rejection {
                                // 旧帧拒绝发生在写出前；放回队首等待新帧。若期间
                                // 已失焦/接管/切会话清除队列（epoch 变化），旧控制
                                // 直接丢弃且不再报旧错误。
                                let _ = this.input.retry_after_frame_mismatch(
                                    retry_control,
                                    retry_epoch,
                                    bound_frame.expect("frame bound"),
                                );
                            } else if let Some(error) = control_error_for_footer(&error) {
                                this.error = Some(error);
                            }
                        }
                    }
                }
                this.flush_input(cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// 短暂提示，3 秒后自动消失；错误不在这里自动清除。
    fn show_notice(&mut self, message: impl Into<SharedString>, cx: &mut Context<Self>) {
        self.notice_generation = self.notice_generation.wrapping_add(1);
        let generation = self.notice_generation;
        self.notice = Some(message.into());
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_secs(3)).await;
            let _ = this.update(cx, |this, cx| {
                if this.notice_generation == generation {
                    this.notice = None;
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    /// 用当前显示槽中的真实图像尺寸命中画面，避免状态回执中的帧尺寸替代画面。
    fn viewport_point(&self, window: &Window, position: Point<Pixels>) -> Option<ViewportHit> {
        let image_size = self.images.get(&())?.size(0);
        project_viewport_point(
            self.canvas_bounds.get(),
            image_size,
            position,
            window.scale_factor(),
        )
    }

    /// 视口变化时先发一次 SetViewport，再发指针；两者在同一串行队列中。
    fn ensure_viewport(&mut self, viewport: (f64, f64), cx: &mut Context<Self>) {
        if self.last_viewport_sent == Some(viewport) {
            return;
        }
        self.last_viewport_sent = Some(viewport);
        self.input.push_front(ConsoleControl::SetViewport {
            width: viewport.0,
            height: viewport.1,
        });
        self.flush_input(cx);
    }

    /// AI 正在写入时，用户的第一下操作先接管。
    ///
    /// 控制台自己也会在本地输入上做这件事（`begin_local_input`）：收回 AI 写入权、
    /// 释放它按住的键、置位粘性接管。这里再显式先发一次 `Takeover`，是为了让窗口
    /// 立刻显示“已接管”，并把队列里还没发出去的旧输入丢掉，不等一次往返。
    fn take_over_if_ai_writes(&mut self, cx: &mut Context<Self>) {
        if self.status.ai_authority {
            self.queue_control(ConsoleControl::Takeover, cx);
        }
    }

    /// 先检查来宾画面命中，再同步焦点与 AI 接管。留白点击保持现有输入状态。
    fn on_mouse_down(
        &mut self,
        event: &::gpui::MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let hit = if self.images.has_frame() && self.frame_seq != 0 {
            let Some(hit) = self.viewport_point(window, event.position) else {
                // 画布的 track_focus 也有默认点击聚焦行为。
                window.prevent_default();
                return;
            };
            Some(hit)
        } else {
            None
        };
        window.focus(&self.focus_handle, cx);
        if !self.sync_canvas_focus(window, cx) {
            return;
        }
        let Some(ViewportHit {
            point: (x, y),
            viewport,
        }) = hit
        else {
            self.show_notice("还没有可用画面；等待 QMP 单帧后再操作", cx);
            return;
        };
        if !self.status.absolute_pointer {
            self.show_notice("当前会话尚无绝对指针，画布聚焦后可用键盘", cx);
            return;
        }
        let Some(button) = pointer_button(event.button) else {
            return;
        };
        self.take_over_if_ai_writes(cx);
        self.ensure_viewport(viewport, cx);
        self.queue_control(
            ConsoleControl::PointerPress {
                frame_seq: self.frame_seq,
                x,
                y,
                button,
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
        self.queue_control(ConsoleControl::PointerRelease { button }, cx);
    }

    /// 仅合并画面内的移动。拖入黑边后仍走原有抬起事件释放来宾按钮。
    fn on_mouse_move(
        &mut self,
        event: &::gpui::MouseMoveEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(ViewportHit {
            point: (x, y),
            viewport,
        }) = self.viewport_point(window, event.position)
        else {
            return;
        };
        if !self.sync_canvas_focus(window, cx) || !self.status.absolute_pointer {
            return;
        }
        // AI 持有写入权时，只处理用户主动点击或按键发起的接管。
        if self.status.ai_authority {
            return;
        }
        self.ensure_viewport(viewport, cx);
        // 只保留最新位置；如果一次输入在途，后续移动不会排成“鼠标轨迹回放”。
        self.input.set_pointer(x, y);
        self.flush_input(cx);
    }

    /// 向具有当前帧的聚焦画布发送滚轮输入。
    fn on_scroll(&mut self, event: &::gpui::ScrollEvent, window: &Window, cx: &mut Context<Self>) {
        if !self.sync_canvas_focus(window, cx) || !self.images.has_frame() || self.frame_seq == 0 {
            return;
        }
        self.take_over_if_ai_writes(cx);
        let notches = match event.delta {
            ScrollDelta::Lines(delta) => delta.y.round() as i32,
            ScrollDelta::Pixels(delta) => (delta.y.as_f32() / 50.).round() as i32,
        };
        if notches == 0 {
            return;
        }
        self.queue_control(
            ConsoleControl::Wheel {
                frame_seq: self.frame_seq,
                notches: notches.clamp(-10, 10),
            },
            cx,
        );
    }

    /// 只有活动窗口中的聚焦画布可接收按键，来宾按键还需要有效帧。
    fn on_key_down(
        &mut self,
        event: &::gpui::KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.sync_canvas_focus(window, cx) {
            return;
        }
        let key = event.keystroke.key.as_str();
        if key == "f11" {
            self.toggle_fullscreen(window, cx);
            return;
        }
        if key == "escape" && window.is_fullscreen() {
            window.toggle_fullscreen();
            cx.notify();
            return;
        }
        if !self.images.has_frame() || self.frame_seq == 0 {
            return;
        }
        if is_modifier_only(key) {
            return;
        }
        // 用户在窗口里真的按键了：先把 AI 停下（如果它在写），再下发这一下。
        self.take_over_if_ai_writes(cx);
        // 有命令修饰键时走组合键；普通输入走文本，后端按 US 布局映射并拒绝
        // 不可确定的字符（中文/输入法不会留下半条命令）。
        let modifiers = combo_modifiers(event.keystroke.modifiers);
        let named = named_key(key);
        let typed = event
            .keystroke
            .key_char
            .as_deref()
            .and_then(|value| value.chars().next());
        if let Some(named) = named {
            if modifiers.is_empty() {
                self.queue_control(
                    ConsoleControl::NamedKey {
                        frame_seq: self.frame_seq,
                        key: named,
                    },
                    cx,
                );
            } else {
                self.queue_control(
                    ConsoleControl::Combo {
                        frame_seq: self.frame_seq,
                        modifiers,
                        key: ConsoleStrokeKey::Named(named),
                    },
                    cx,
                );
            }
            return;
        }
        let ch = match typed {
            Some(ch) if ch.is_ascii_graphic() || ch == ' ' => ch,
            Some(_) => {
                self.show_notice(
                    "当前仅支持 US 布局 ASCII；中文/输入法字符未发送，不会改打物理键位",
                    cx,
                );
                return;
            }
            None => match single_ascii(key) {
                Some(ch) => ch,
                None => return,
            },
        };
        if modifiers.is_empty() {
            self.queue_control(
                ConsoleControl::Text {
                    frame_seq: self.frame_seq,
                    text: ch.to_string(),
                },
                cx,
            );
        } else {
            self.queue_control(
                ConsoleControl::Combo {
                    frame_seq: self.frame_seq,
                    modifiers,
                    key: ConsoleStrokeKey::Char(ch),
                },
                cx,
            );
        }
    }

    fn toggle_fullscreen(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        window.toggle_fullscreen();
        cx.notify();
    }

    fn open_stop_confirm(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let width = crate::workbench::dialog_width(window.bounds().size.width, 460.);
        let weak = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            dialog.title("停止虚拟机？").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(12.))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "将请求运行引擎记录停止、发送退出请求，并等待进程结束。\
                                 已准备的恢复文件与已制作的介质不会被删除；状态写回完成前任务仍显示运行中。",
                            ),
                    )
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("desktop-stop-cancel")
                                    .secondary()
                                    .label("继续使用")
                                    .on_click(|_, window, cx| window.close_dialog(cx)),
                            )
                            .child(
                                Button::new("desktop-stop-confirm")
                                    .danger()
                                    .label("停止任务")
                                    .on_click({
                                        let weak = weak.clone();
                                        move |_, window, cx| {
                                            window.close_dialog(cx);
                                            if let Some(entity) = weak.upgrade() {
                                                entity.update(cx, |view, cx| {
                                                    view.request_stop(cx);
                                                });
                                            }
                                        }
                                    }),
                            ),
                    ),
            )
        });
    }

    /// 用户显式停止。它只调用 P09 取消令牌，不直接发 quit、不按 PID 操作。
    fn request_stop(&mut self, cx: &mut Context<Self>) {
        let backend = self.backend.clone();
        let id = self.machine_id;
        let session = self.session;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.console_request_stop(id, session) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.session == session {
                    match result {
                        Ok(status) => {
                            this.apply_status(Ok(status));
                            this.show_notice("已请求停止；等待运行状态写回进程退出与阶段结果", cx);
                        }
                        Err(error) => {
                            this.error = Some(ConsoleErrorInfo {
                                code: error.wire_code().to_owned(),
                                message: error.message().to_owned(),
                                ambiguous: false,
                            });
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 重试状态/取帧；不重置到“假装已连接”。
    fn retry(&mut self, cx: &mut Context<Self>) {
        self.frame_seq = 0;
        self.input.clear();
        self.no_frame_since = None;
        self.error = None;
        self.refresh_status(cx);
        cx.notify();
    }

    /// 按当前帧显示桌面操作，按会话的指针能力提示键鼠限制。
    fn render_header(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let weak = cx.entity().downgrade();
        let fullscreen = window.is_fullscreen();
        let taken_over = self.status.taken_over;
        let attached = self.status.attached;
        let absolute = self.status.absolute_pointer;
        // 正常运行会话没有“停止任务”；在闭包外先算好，避免捕获 `&self`。
        let runtime_session = self.status.phase == "运行中";
        let has_frame = self.images.has_frame();
        let connection_ink = if attached {
            cx.theme().success
        } else {
            cx.theme().muted_foreground
        };
        let connection_label = if attached { "已连接" } else { "未连接" };
        let session_detail = format!(
            "{} · 会话 {} · {connection_label}",
            self.status.phase, self.session
        );
        h_flex()
            .h_10()
            .flex_shrink_0()
            .items_center()
            .gap_2()
            .px_3()
            .border_b_1()
            .border_color(cx.theme().title_bar_border)
            .bg(cx.theme().title_bar)
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_sm()
                            .font_semibold()
                            .child(self.machine_name.clone()),
                    )
                    .child(
                        h_flex()
                            .id("desktop-session-status")
                            .items_center()
                            .min_w_0()
                            .gap_1()
                            .aria_description(session_detail.clone())
                            .tooltip(move |window, cx| {
                                Tooltip::new(session_detail.clone()).build(window, cx)
                            })
                            .child(components::status_dot(connection_ink))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("{} · {connection_label}", self.status.phase)),
                            ),
                    ),
            )
            .child(
                Button::new("desktop-screenshot")
                    .ghost()
                    .small()
                    .icon(IconName::Camera)
                    .label("截图")
                    .disabled(!attached || !has_frame)
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.queue_control(ConsoleControl::Screenshot, cx)
                    })),
            )
            .child(
                Button::new("desktop-fullscreen")
                    .ghost()
                    .small()
                    .icon(IconName::Maximize)
                    .label(if fullscreen { "退出全屏" } else { "全屏" })
                    .on_click(
                        cx.listener(|this, _, window, cx| this.toggle_fullscreen(window, cx)),
                    ),
            )
            .child(
                Button::new("desktop-more")
                    .ghost()
                    .small()
                    .icon(IconName::Ellipsis)
                    // 图标按钮没有可见文字，可访问名称与提示必须自带中文，
                    // 否则读屏与悬停都得不到“更多操作”以外的信息。
                    .tooltip("更多操作")
                    .accessibility_label("更多操作")
                    .dropdown_menu(move |menu, _, _| {
                        let toggle = weak.clone();
                        let screenshot = weak.clone();
                        let takeover = weak.clone();
                        let power = weak.clone();
                        let stop = weak.clone();
                        let retry = weak.clone();
                        let close = weak.clone();
                        menu.item(
                            PopupMenuItem::new(if fullscreen {
                                "退出全屏（F11）"
                            } else {
                                "全屏（F11）"
                            })
                            .on_click(move |_, window, cx| {
                                if let Some(entity) = toggle.upgrade() {
                                    entity
                                        .update(cx, |view, cx| view.toggle_fullscreen(window, cx));
                                }
                            }),
                        )
                        .item(
                            PopupMenuItem::new("截取屏幕（PPM）")
                                .disabled(!attached || !has_frame)
                                .on_click(move |_, _window, cx| {
                                    if let Some(entity) = screenshot.upgrade() {
                                        entity.update(cx, |view, cx| {
                                            view.queue_control(ConsoleControl::Screenshot, cx)
                                        });
                                    }
                                }),
                        )
                        .separator()
                        .item(
                            PopupMenuItem::new(if taken_over {
                                "交回控制权"
                            } else {
                                "用户接管键鼠"
                            })
                            .on_click(move |_, _window, cx| {
                                if let Some(entity) = takeover.upgrade() {
                                    entity.update(cx, |view, cx| {
                                        let control = if view.status.taken_over {
                                            ConsoleControl::Resume
                                        } else {
                                            ConsoleControl::Takeover
                                        };
                                        view.queue_control(control, cx);
                                    });
                                }
                            }),
                        )
                        .item(PopupMenuItem::new("正常关机").disabled(!attached).on_click(
                            move |_, _window, cx| {
                                if let Some(entity) = power.upgrade() {
                                    entity.update(cx, |view, cx| {
                                        view.queue_control(ConsoleControl::PowerDown, cx)
                                    });
                                }
                            },
                        ))
                        .separator()
                        .item(PopupMenuItem::new("重新连接 / 重试取帧").on_click(
                            move |_, _window, cx| {
                                if let Some(entity) = retry.upgrade() {
                                    entity.update(cx, |view, cx| view.retry(cx));
                                }
                            },
                        ))
                        .item(
                            // 正常运行会话没有“停止任务”：关机是机器页的生命周期用例。
                            // 这里显式禁用并指明入口，而不是提供一个会失败的停止按钮。
                            if runtime_session {
                                disabled_menu_item("停止任务…", "请回虚拟机页面使用「关机」")
                            } else {
                                PopupMenuItem::new("停止任务…").on_click(move |_, window, cx| {
                                    if let Some(entity) = stop.upgrade() {
                                        entity.update(cx, |view, cx| {
                                            view.open_stop_confirm(window, cx)
                                        });
                                    }
                                })
                            },
                        )
                        .item(
                            PopupMenuItem::new("关闭窗口（不停止虚拟机）").on_click(
                                move |_, window, cx| {
                                    if let Some(entity) = close.upgrade() {
                                        entity.update(cx, |view, cx| view.close_window(window, cx));
                                    }
                                },
                            ),
                        )
                    }),
            )
            .child(if !absolute || !attached {
                Button::new("desktop-input-hint")
                    .ghost()
                    .compact()
                    .label(if !attached {
                        "等待连接"
                    } else {
                        "无绝对指针"
                    })
                    .disabled(true)
                    .tooltip("当前会话未确认绝对定位设备。点击画布聚焦后可用键盘")
                    .into_any_element()
            } else {
                div().into_any_element()
            })
            .into_any_element()
    }

    /// 构建当前帧元素并绑定画布输入，旧纹理由窗口绘制入口统一回收。
    fn render_canvas(&self, cx: &mut Context<Self>) -> AnyElement {
        let bounds = self.canvas_bounds.clone();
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
                .child(
                    Icon::new(IconName::Monitor)
                        .size(px(36.))
                        .text_color(cx.theme().muted_foreground),
                )
                .child(
                    div()
                        .text_size(px(13.))
                        .font_semibold()
                        .text_color(cx.theme().foreground)
                        .child("暂无画面"),
                )
                .child(
                    div()
                        .max_w(px(520.))
                        .text_center()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(no_frame_reason(&self.status, self.no_frame_since)),
                )
                .into_any_element()
        };

        div()
            .on_children_prepainted(move |children, _, _| {
                if let Some(child) = children.first() {
                    bounds.set(*child);
                }
            })
            .id("desktop-canvas")
            .relative()
            .flex_1()
            .min_h_0()
            .w_full()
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
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .on_scroll({
                let weak = cx.entity().downgrade();
                move |event, window, cx| {
                    if let Some(entity) = weak.upgrade() {
                        entity.update(cx, |view, cx| view.on_scroll(event, window, cx));
                    }
                }
            })
            .on_key_down(cx.listener(Self::on_key_down))
            .child(body)
            .into_any_element()
    }

    /// Frame metadata and source remain visible. Session notes go in a tooltip,
    /// while input ownership, session termination and errors stay inline.
    fn render_footer(&self, cx: &mut Context<Self>) -> AnyElement {
        let frame = self
            .status
            .frame
            .as_ref()
            .map(|frame| format!("{}×{} · 帧 {}", frame.width, frame.height, frame.seq))
            .unwrap_or_else(|| "无帧".to_owned());
        let pointer = if self.status.absolute_pointer {
            self.status
                .pointer_device
                .clone()
                .unwrap_or_else(|| "绝对指针".to_owned())
        } else {
            "无绝对指针".to_owned()
        };
        let last_error = self.error.clone();
        let frame_metadata = format!("{frame} · {pointer}");
        let note = self
            .status
            .notes
            .last()
            .cloned()
            .unwrap_or_else(|| "关闭窗口会保留虚拟机运行状态。".to_owned());
        v_flex()
            .flex_shrink_0()
            .w_full()
            .gap_1()
            .px_3()
            .py_1p5()
            .border_t_1()
            .border_color(cx.theme().status_bar_border)
            .bg(cx.theme().status_bar)
            .when_some(self.notice.clone(), |this, notice| {
                this.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().foreground)
                        .child(notice),
                )
            })
            .when(self.status.taken_over, |this| {
                this.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().warning)
                        .child("用户已接管键鼠；AI 输入已停止。从“更多”交回控制权后 AI 才能重新取权"),
                )
            })
            .when(self.status.ai_authority, |this| {
                this.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().warning)
                        .child("AI 正在写入：在这里按键或点击会立即接管，并释放 AI 按住的键"),
                )
            })
            .when(
                self.status.attached && !self.status.focus_owned && !self.status.taken_over,
                |this| {
                    this.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child("窗口未持有控制台焦点；点击画面或重新激活窗口后再输入"),
                    )
                },
            )
            .when_some(self.status.ended.clone(), |this, ended| {                this.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().warning)
                        .child(format!(
                            "会话已结束：{ended}；最后画面保留但不再接受输入，关闭窗口不会停止虚拟机"
                        )),
                )
            })
            .when(
                self.status.attached && self.status.ended.is_none() && self.status.stop_requested,
                |this| {
                    this.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().warning)
                            .child("已请求停止；等待运行状态写回进程退出与阶段结果"),
                    )
                },
            )
            .when(
                self.status.attached && self.status.ended.is_none() && self.status.power_down_sent,
                |this| {
                    this.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().warning)
                            .child("已发送正常关机请求；等待来宾退出与运行状态写回"),
                    )
                },
            )
            .when_some(last_error, |this, error| {
                this.child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(cx.theme().danger)
                                .child(format!("{}：{}", error.code, error.message)),
                        )
                        .child(
                            Button::new("desktop-error-retry")
                                .secondary()
                                .compact()
                                .label("重试")
                                .on_click(cx.listener(|this, _, _window, cx| this.retry(cx))),
                        ),
                )
            })
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        components::numeric_text(cx)
                            .id("desktop-frame-metadata")
                            .min_w_0()
                            .truncate()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .aria_label(frame_metadata.clone())
                            .aria_description(note.clone())
                            .tooltip(move |window, cx| Tooltip::new(note.clone()).build(window, cx))
                            .child(frame_metadata),
                    )
                    .child(
                        div()
                            .id("desktop-frame-source")
                            .flex_shrink_0()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .aria_description("画面来自 QMP screendump（PPM），每次采集一帧。")
                            .tooltip(|window, cx| Tooltip::new("画面来自 QMP screendump（PPM），每次采集一帧。").build(window, cx))
                            .child("画面来源：QMP 单帧（PPM）"),
                    ),
            )
            .into_any_element()
    }
}

impl drop::GuestDropHost for DesktopView {
    /// 窗口关闭即丢弃拖放面板与一次性源授权；运行中任务由宿主断开清理。
    fn guest_drop_ui(&mut self) -> &mut GuestDropUi {
        &mut self.guest_drop
    }

    /// 只通过应用层后端上传，不直接打开文件或网络。
    fn guest_drop_backend(&self) -> Arc<dyn WorkbenchBackend> {
        self.backend.clone()
    }

    /// 桌面窗口属于固定一台虚拟机，不随后续焦点改变目标。
    fn guest_drop_machine(&self) -> Option<(MachineId, String)> {
        Some((self.machine_id, self.machine_name.to_string()))
    }

    /// 进度/预览变化只通知本窗口重绘。
    fn guest_drop_notify(&mut self, cx: &mut Context<Self>) {
        cx.notify();
    }
}

impl Focusable for DesktopView {
    /// 根焦点句柄用于 Canvas 键鼠交接；控件获得焦点时仍由控件处理按键。
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for DesktopView {
    /// 先逐出已退出画面的图集项，再构建新场景。
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.images.prepare_draw(window);
        let header = self.render_header(window, cx);
        let canvas = self.render_canvas(cx);
        let footer = self.render_footer(cx);
        let guest_drop_panel = drop::render_guest_drop_panel(&self.guest_drop, cx);
        v_flex()
            .key_context(shortcuts::CONTEXT_GUEST_INPUT)
            .size_full()
            .bg(cx.theme().background)
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _window, cx| {
                drop::handle_external_paths(this, paths, cx)
            }))
            .child(header)
            .when_some(guest_drop_panel, |this, panel| this.child(panel))
            .child(canvas)
            .child(footer)
    }
}

/// 把 RGB24 帧转换成 GPUI 的 BGRA `RenderImage`。转换在后台执行；失败时返回
/// 明确说明，不把长度不符的像素交给渲染器。
fn to_render_image(frame: &ConsoleFrame) -> Result<Arc<RenderImage>, String> {
    let width = frame.info.width;
    let height = frame.info.height;
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|pixels| pixels.checked_mul(3))
        .ok_or_else(|| "帧尺寸溢出".to_owned())?;
    if frame.pixels.len() != expected {
        return Err(format!(
            "帧像素长度 {} 与标记 {}×{} 不符（应为 {expected}）",
            frame.pixels.len(),
            width,
            height
        ));
    }
    let mut bgra = Vec::with_capacity(expected / 3 * 4);
    for pixel in frame.pixels.chunks_exact(3) {
        bgra.extend_from_slice(&[pixel[2], pixel[1], pixel[0], 255]);
    }
    let buffer = ImageBuffer::<Rgba<u8>, _>::from_raw(width, height, bgra)
        .ok_or_else(|| "无法根据帧尺寸建立图像缓冲".to_owned())?;
    Ok(Arc::new(RenderImage::new([ImageFrame::new(buffer)])))
}

/// 无画面时的解释：区分“还没启动”“已连接但引擎不给帧”“已停止”。
fn no_frame_reason(status: &ConsoleSessionStatus, since: Option<Instant>) -> String {
    if !status.attached {
        return status
            .ended
            .clone()
            .unwrap_or_else(|| "等待安装任务启动 QEMU；本窗口不会自行启动第二个进程".to_owned());
    }
    if since.is_some_and(|started| started.elapsed() < NO_FRAME_GRACE) {
        return "已连接 QMP，正在等待第一帧…".to_owned();
    }
    "已连接 QMP，正在等待当前显示设备出帧。请查看窗口下方的错误详情，或点击「重试」。".to_owned()
}

fn pointer_button(button: ::gpui::MouseButton) -> Option<ConsolePointerButton> {
    match button {
        ::gpui::MouseButton::Left => Some(ConsolePointerButton::Left),
        ::gpui::MouseButton::Right => Some(ConsolePointerButton::Right),
        ::gpui::MouseButton::Middle => Some(ConsolePointerButton::Middle),
        ::gpui::MouseButton::Navigate(_) => None,
    }
}

/// 把 GPUI 的方向键名称和其他导航键映射为来宾具名键。
fn named_key(key: &str) -> Option<ConsoleNamedKey> {
    match key {
        "return" | "enter" => Some(ConsoleNamedKey::Return),
        "escape" => Some(ConsoleNamedKey::Escape),
        "tab" => Some(ConsoleNamedKey::Tab),
        "backspace" => Some(ConsoleNamedKey::Backspace),
        "up" => Some(ConsoleNamedKey::ArrowUp),
        "down" => Some(ConsoleNamedKey::ArrowDown),
        "left" => Some(ConsoleNamedKey::ArrowLeft),
        "right" => Some(ConsoleNamedKey::ArrowRight),
        _ => None,
    }
}

fn is_modifier_only(key: &str) -> bool {
    matches!(
        key,
        "shift" | "control" | "ctrl" | "alt" | "platform" | "meta" | "cmd" | "super"
    )
}

fn combo_modifiers(modifiers: ::gpui::Modifiers) -> Vec<ConsoleModifier> {
    let mut out = Vec::new();
    if modifiers.control {
        out.push(ConsoleModifier::Ctrl);
    }
    if modifiers.alt {
        out.push(ConsoleModifier::Alt);
    }
    if modifiers.platform {
        out.push(ConsoleModifier::Meta);
    }
    if modifiers.shift {
        out.push(ConsoleModifier::Shift);
    }
    out
}

/// `key` 是物理键名字符时作为普通文本；只接受可打印 ASCII，避免把未知键名
/// 当字符打进来宾。
fn single_ascii(key: &str) -> Option<char> {
    let mut chars = key.chars();
    match (chars.next(), chars.next()) {
        (Some(ch), None) if ch.is_ascii_graphic() || ch == ' ' => Some(ch),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 竖长窗口的上下黑边都忽略，包括实机反馈中的落点与下边界。
    #[test]
    fn tall_canvas_ignores_top_and_bottom_letterbox() {
        let canvas = Bounds::new(point(px(0.), px(0.)), size(px(1119.), px(1308.)));
        let frame_size = size(1920u32.into(), 1080u32.into());
        for y in [100.0, 339.0, 968.71875, 1180.0] {
            assert!(
                project_viewport_point(canvas, frame_size, point(px(390.), px(y)), 1.0).is_none()
            );
        }
    }

    /// 宽窗口的左右黑边都忽略，计算应考虑画布在窗口内的偏移。
    #[test]
    fn wide_canvas_ignores_left_and_right_letterbox() {
        let canvas = Bounds::new(point(px(10.), px(20.)), size(px(1000.), px(450.)));
        let frame_size = size(1920u32.into(), 1080u32.into());
        for x in [50.0, 109.0, 910.0, 980.0] {
            assert!(
                project_viewport_point(canvas, frame_size, point(px(x), px(245.)), 1.25).is_none()
            );
        }
    }

    /// 横竖布局的四角与中心沿用完整视口原点和尺寸，保留 DPI 换算后的精度。
    #[test]
    fn guest_corners_and_center_preserve_canvas_coordinates() {
        let frame_size = size(1920u32.into(), 1080u32.into());
        for (layout, points) in [
            (
                (1119., 1308.),
                [
                    (0., 339.28125),
                    (1118., 339.28125),
                    (0., 968.),
                    (1118., 968.),
                    (559.5, 654.),
                ],
            ),
            (
                (1000., 450.),
                [
                    (100., 0.),
                    (899., 0.),
                    (100., 449.),
                    (899., 449.),
                    (500., 225.),
                ],
            ),
        ] {
            let origin = point(px(10.), px(20.));
            let canvas = Bounds::new(origin, size(px(layout.0), px(layout.1)));
            for (x, y) in points {
                let hit = project_viewport_point(
                    canvas,
                    frame_size,
                    point(origin.x + px(x), origin.y + px(y)),
                    1.25,
                )
                .expect("guest corner or center");
                assert_eq!(hit.point, (f64::from(x) * 1.25, f64::from(y) * 1.25));
                assert_eq!(
                    hit.viewport,
                    (f64::from(layout.0) * 1.25, f64::from(layout.1) * 1.25)
                );
            }
        }
    }

    /// 未写出的黑边拒绝不进页脚，保留已发送和其他输入拒绝的错误反馈。
    #[test]
    fn unsent_letterbox_rejection_does_not_create_footer_error() {
        let code = "pointer_outside_guest_area";
        let detail = "input outside_guest_area (sent=false): (390, 1180) is outside the guest rect";
        let rejected = ServiceErrorCode::ConsoleInputRejected;
        let error = ServiceError::new(rejected, format!("{code}: {detail}"));
        assert!(control_error_for_footer(&error).is_none());
        assert!(is_unsent_outside_guest_area(code, detail));

        for error in [
            ServiceError::new(
                rejected,
                format!("{code}: {}", detail.replace("sent=false", "sent=true")),
            ),
            ServiceError::new(
                rejected,
                "input_focus_lost: input focus_lost (sent=false): focus was lost",
            ),
            ServiceError::new(
                ServiceErrorCode::ConsoleUnavailable,
                format!("{code}: {detail}"),
            ),
        ] {
            let footer = control_error_for_footer(&error).expect("visible error");
            assert_eq!(footer.message, error.message());
        }
    }

    fn frame(width: u32, height: u32, pixel: u8) -> ConsoleFrame {
        ConsoleFrame {
            info: taovm_application::ConsoleFrameInfo {
                schema: 1,
                session: 1,
                seq: 1,
                width,
                height,
                bytes: u64::from(width) * u64::from(height) * 3,
                checksum: 1,
                captured_unix_ms: 1,
            },
            pixels: Arc::from(vec![pixel; (width * height * 3) as usize]),
        }
    }

    /// RGB→BGRA 转换必须保持顺序并补满 alpha；长度不符则明确失败。
    #[test]
    fn converts_rgb_to_bgra_and_rejects_bad_length() {
        let frame = frame(2, 1, 7);
        let image = to_render_image(&frame).expect("image");
        let bytes = image.as_bytes(0).expect("frame bytes");
        assert_eq!(bytes.len(), 8);
        assert_eq!(&bytes[0..4], &[7, 7, 7, 255]);
        let mut broken = frame;
        broken.pixels = Arc::from(vec![0u8; 5]);
        assert!(to_render_image(&broken).is_err());
    }

    /// 键位映射只接受明确具名键与可打印 ASCII；修饰键本身不发送。
    #[test]
    fn key_mapping_is_explicit() {
        assert_eq!(named_key("return"), Some(ConsoleNamedKey::Return));
        assert_eq!(named_key("down"), Some(ConsoleNamedKey::ArrowDown));
        assert_eq!(named_key("esc"), None);
        assert!(is_modifier_only("shift"));
        assert_eq!(single_ascii("a"), Some('a'));
        assert_eq!(single_ascii("ab"), None);
        assert_eq!(single_ascii("中"), None);
    }

    /// 组合键映射保留 Ctrl/Alt/Meta/Shift，顺序稳定。
    #[test]
    fn combo_modifiers_are_stable() {
        let modifiers = ::gpui::Modifiers {
            control: true,
            alt: true,
            shift: true,
            platform: true,
            function: false,
        };
        assert_eq!(
            combo_modifiers(modifiers),
            vec![
                ConsoleModifier::Ctrl,
                ConsoleModifier::Alt,
                ConsoleModifier::Meta,
                ConsoleModifier::Shift
            ]
        );
    }

    /// 画布可以先于 QMP 会话获得焦点。重绑后先通告焦点，再投递第一条方向键。
    #[test]
    fn canvas_focus_is_resynced_before_first_key_of_the_new_session() {
        let mut input = LocalInputQueue::new();
        input.set_canvas_focus(true);
        for frame_seq in [2, 5] {
            input.rebind_session();
            assert!(input.push_back(ConsoleControl::NamedKey {
                frame_seq,
                key: named_key("down").unwrap(),
            }));
            let focus = input.next(frame_seq).unwrap();
            assert_eq!(focus.control, ConsoleControl::FocusGained);
            assert_eq!(focus.bound_frame, None);
            assert_eq!(input.next(frame_seq).unwrap().bound_frame, Some(frame_seq));
            assert!(input.next(frame_seq).is_none());
        }
    }

    /// 快速失焦及回焦不能吞掉释放，也不能重放旧键或用旧帧处理新键。
    #[test]
    fn canvas_blur_releases_input_before_regain_and_waits_for_a_fresh_frame() {
        let mut input = LocalInputQueue::new();
        input.set_canvas_focus(true);
        assert_eq!(input.next(1).unwrap().control, ConsoleControl::FocusGained);
        let key = |key| ConsoleControl::NamedKey { frame_seq: 1, key };
        assert!(input.push_back(key(ConsoleNamedKey::Return)));
        let old = input.next(1).unwrap();
        assert!(input.push_back(key(ConsoleNamedKey::Tab)));
        input.set_pointer(10.0, 10.0);

        input.set_canvas_focus(false);
        input.set_canvas_focus(true);
        assert!(!input.retry_after_frame_mismatch(old.control, old.epoch, 1));
        assert!(input.push_back(key(ConsoleNamedKey::ArrowDown)));
        assert_eq!(input.next(3).unwrap().control, ConsoleControl::FocusLost);
        input.acknowledge_focus_loss(Some(4));
        assert_eq!(input.next(4).unwrap().control, ConsoleControl::FocusGained);
        assert!(input.next(4).is_none());
        assert_eq!(
            input.next(5).unwrap().control,
            ConsoleControl::NamedKey {
                frame_seq: 5,
                key: ConsoleNamedKey::ArrowDown
            }
        );
        assert!(input.next(5).is_none());

        input.set_canvas_focus(false);
        input.rebind_session();
        assert!(
            input.next(1).is_none(),
            "inactive canvas must not announce focus"
        );
    }

    /// 审查回归：真实观察状态下本地队列在发送时绑定当前渲染帧；旧帧被拒时
    /// 原控制按原顺序等待更新帧重试，不丢失、不重复、不被后续按键插队。
    #[test]
    fn local_queue_retargets_frame_at_dispatch_and_preserves_key_order() {
        let mut input = LocalInputQueue::new();
        for key in [
            ConsoleNamedKey::Return,
            ConsoleNamedKey::Tab,
            ConsoleNamedKey::Return,
        ] {
            assert!(input.push_back(ConsoleControl::NamedKey { frame_seq: 1, key }));
        }
        let first = input.next(1).expect("first key");
        assert_eq!(first.bound_frame, Some(1));
        assert!(matches!(
            &first.control,
            ConsoleControl::NamedKey {
                frame_seq: 1,
                key: ConsoleNamedKey::Return,
            }
        ));

        // 后端在异步回执期间已采集下一帧：闸门以旧帧拒绝第一条（未发送）。
        assert!(input.retry_after_frame_mismatch(first.control.clone(), first.epoch, 1));
        assert!(
            input.next(1).is_none(),
            "stale retry must wait for a newer rendered frame instead of spinning"
        );
        let retried = input.next(2).expect("retry after new frame");
        assert_eq!(retried.bound_frame, Some(2));
        assert!(matches!(
            &retried.control,
            ConsoleControl::NamedKey {
                frame_seq: 2,
                key: ConsoleNamedKey::Return,
            }
        ));

        // 期间又渲染了新帧：后续按键在发送时改绑当前帧，顺序仍为 Tab → Return。
        let second = input.next(3).expect("second key");
        assert_eq!(second.bound_frame, Some(3));
        assert!(matches!(
            &second.control,
            ConsoleControl::NamedKey {
                frame_seq: 3,
                key: ConsoleNamedKey::Tab,
            }
        ));
        let third = input.next(3).expect("third key");
        assert_eq!(third.bound_frame, Some(3));
        assert!(matches!(
            &third.control,
            ConsoleControl::NamedKey {
                frame_seq: 3,
                key: ConsoleNamedKey::Return,
            }
        ));
        assert!(
            input.next(4).is_none(),
            "queue must be empty after order replay"
        );
    }

    /// 清除动作（失焦/接管/关窗/切会话）推进代次：在途旧帧拒绝不能把已取消
    /// 输入放回队列；指针点击改绑新帧但坐标保持不变，合并指针始终用发送时帧。
    #[test]
    fn local_queue_clear_blocks_stale_replay_and_pointer_binds_current_frame() {
        let mut input = LocalInputQueue::new();
        assert!(input.push_back(ConsoleControl::PointerPress {
            frame_seq: 1,
            x: 10.0,
            y: 20.0,
            button: ConsolePointerButton::Left,
        }));
        let first = input.next(1).expect("press");
        input.clear();
        assert!(
            !input.retry_after_frame_mismatch(first.control, first.epoch, 1),
            "epoch change must invalidate stale retry"
        );
        assert!(input.next(2).is_none());

        assert!(input.push_back(ConsoleControl::PointerPress {
            frame_seq: 1,
            x: 30.0,
            y: 40.0,
            button: ConsolePointerButton::Left,
        }));
        let rebound = input.next(7).expect("rebound press");
        assert_eq!(rebound.bound_frame, Some(7));
        assert!(matches!(
            rebound.control,
            ConsoleControl::PointerPress {
                frame_seq: 7,
                x,
                y,
                button: ConsolePointerButton::Left,
            } if x == 30.0 && y == 40.0
        ));

        input.set_pointer(5.0, 6.0);
        let moved = input.next(8).expect("merged pointer");
        assert_eq!(moved.bound_frame, Some(8));
        assert!(matches!(
            moved.control,
            ConsoleControl::PointerMove {
                frame_seq: 8,
                x,
                y,
            } if x == 5.0 && y == 6.0
        ));
    }

    /// 只有非歧义的旧帧拒绝会触发原位重试；过期帧、失焦、接管等仍正常报错。
    #[test]
    fn frame_mismatch_retry_detection_is_narrow() {
        use taovm_application::ServiceErrorCode;

        let mismatch = ServiceError::new(
            ServiceErrorCode::ConsoleInputRejected,
            "input_frame_mismatch: input frame_mismatch (sent=false)",
        );
        assert!(is_frame_mismatch_rejection(&mismatch));
        for message in [
            "input_stale_frame: input stale frame (sent=false)",
            "input_focus_lost: input focus lost (sent=false)",
            "input_taken_over: input taken over (sent=false)",
            "input_engine_rejected: input engine rejected (sent=true)",
        ] {
            let error = ServiceError::new(ServiceErrorCode::ConsoleInputRejected, message);
            assert!(
                !is_frame_mismatch_rejection(&error),
                "only frame mismatch may be auto-retried: {message}"
            );
        }
    }
}
