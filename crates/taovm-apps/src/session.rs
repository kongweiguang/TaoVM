// @author kongweiguang

//! Multi-window proxy session rules.
//!
//! One session belongs to one machine/helper connection. It owns at most four
//! active window streams (the plan's budget for simultaneous app proxies) and
//! exactly one input focus. The rules here answer four questions that the UI
//! must never guess:
//!
//! * **Is this frame current?** Generation, stream, window id and pid must all
//!   match; a stale generation is dropped, never rendered into the new window.
//! * **May this window receive input?** Only after its first frame, only while
//!   focused, and only while not occluded or suspended.
//! * **What does closing the proxy mean?** The host window closes; the guest
//!   app, its unsaved content and its window identity are retained for reopen.
//! * **What happens on reconnect?** The generation advances, open windows await
//!   a new first frame, focus is released, and nothing is relaunched.
//!
//! Sizes are tracked per window with two independent epochs so a guest-side
//! manual resize wins over the host's requested size until the host resizes
//! again, matching the "respect the user's later adjustment" requirement.

use crate::error::{AppErrorCode, AppResult, app_error};
use crate::failure::CaptureFailure;
use std::collections::BTreeMap;
use taovm_apps_protocol::{
    BudgetLedger, BundleId, FrameBudget, FrameHeader, Generation, StreamId, ThrottleReason,
    WindowRef, WindowRole,
};

/// Maximum simultaneous proxy streams per session. Two apps plus their dialogs
/// fit; more would multiply frame and input budgets without a product need.
pub const MAX_ACTIVE_STREAMS: usize = 4;
/// Smallest window edge accepted by the size ledger.
pub const MIN_WINDOW_EDGE: u32 = 160;
/// Largest window edge accepted by the size ledger; matches the frame budget.
pub const MAX_WINDOW_EDGE: u32 = 8192;

/// Key of a window inside one session; equals the macOS window number.
pub type WindowKey = u64;

/// Validated window size in points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Size {
    width: u32,
    height: u32,
}

impl Size {
    /// 窗口尺寸来自宿主拖动或来宾报告，两者都必须在合理范围内；
    /// 越界直接拒绝，避免把 0 宽窗口或超大位图请求送进渲染层。
    pub fn new(width: u32, height: u32) -> AppResult<Self> {
        if !(MIN_WINDOW_EDGE..=MAX_WINDOW_EDGE).contains(&width)
            || !(MIN_WINDOW_EDGE..=MAX_WINDOW_EDGE).contains(&height)
        {
            return Err(
                app_error(AppErrorCode::InvalidSize, "窗口尺寸必须在 160 至 8192 之间")
                    .with_hint("还原窗口大小后再同步到来宾"),
            );
        }
        Ok(Self { width, height })
    }

    /// 宽度（点）。
    pub const fn width(self) -> u32 {
        self.width
    }

    /// 高度（点）。
    pub const fn height(self) -> u32 {
        self.height
    }
}

/// Two-source size agreement for one window.
///
/// A single monotonically increasing order (not per-side counters) guarantees
/// that the most recent explicit change wins even when both sides have changed
/// once. On a tie the host value wins, because a tie only happens before either
/// side changed after binding, when the host's requested size is the current
/// truth.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SizeLedger {
    host: Option<Size>,
    guest: Option<Size>,
    next_order: u64,
    host_order: u64,
    guest_order: u64,
}

impl SizeLedger {
    /// 新建账本没有任何尺寸；在收到第一帧或用户拖动前，界面不猜窗口大小。
    pub fn new() -> Self {
        Self::default()
    }

    /// 宿主窗口被拖动/程序化调整；这是用户对代理窗口的直接操作。
    pub fn request_host(&mut self, size: Size) -> Option<Size> {
        self.host = Some(size);
        self.next_order = self.next_order.saturating_add(1);
        self.host_order = self.next_order;
        self.effective()
    }

    /// 来宾侧窗口尺寸变化（用户直接调整了来宾窗口）。它必须能压过更早的
    /// 宿主请求，否则宿主会反复把来宾窗口拉回旧尺寸。
    pub fn observe_guest(&mut self, size: Size) -> Option<Size> {
        self.guest = Some(size);
        self.next_order = self.next_order.saturating_add(1);
        self.guest_order = self.next_order;
        self.effective()
    }

    /// 当前应采用的尺寸：较新的显式变化优先。
    pub fn effective(&self) -> Option<Size> {
        if self.guest_order > self.host_order {
            self.guest.or(self.host)
        } else {
            self.host.or(self.guest)
        }
    }

    /// 宿主最后请求的尺寸；诊断用。
    pub const fn host(&self) -> Option<Size> {
        self.host
    }

    /// 来宾报告的最后尺寸；恢复窗口位置与尺寸时使用。
    pub const fn guest(&self) -> Option<Size> {
        self.guest
    }
}

/// Session-wide connection state. There is no "closed" state: the guest keeps
/// running when every proxy is closed, so the session record stays reusable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Active,
    Reconnecting,
}

impl SessionState {
    /// 稳定文本用于状态栏与诊断。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Reconnecting => "reconnecting",
        }
    }
}

/// Per-window proxy phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamPhase {
    /// Bound, waiting for the first frame. Input is never forwarded yet.
    AwaitingFirstFrame,
    /// At least one accepted frame has been drawn.
    Streaming,
    /// Capture start or an active stream failed. The record and window identity
    /// are retained so the UI can retry or rebind instead of relaunching.
    Failed(CaptureFailure),
    /// Host proxy closed; guest window and size record retained.
    ProxyClosed,
}

impl StreamPhase {
    /// 稳定文本用于诊断。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwaitingFirstFrame => "awaiting_first_frame",
            Self::Streaming => "streaming",
            Self::Failed(_) => "failed",
            Self::ProxyClosed => "proxy_closed",
        }
    }

    /// 该相位是否占有一个待启动/活动的采集流。失败与已关闭都不占流预算，
    /// 但失败记录仍保留，等待显式重试或换绑。
    pub const fn is_live(self) -> bool {
        matches!(self, Self::AwaitingFirstFrame | Self::Streaming)
    }

    /// 失败相位携带的固定原因。
    pub const fn failure(self) -> Option<CaptureFailure> {
        match self {
            Self::Failed(failure) => Some(failure),
            _ => None,
        }
    }
}

/// One guest window bound to one host proxy stream.
#[derive(Debug, Clone)]
pub struct WindowStream {
    window: WindowRef,
    role: WindowRole,
    stream_id: StreamId,
    phase: StreamPhase,
    first_frame_seen: bool,
    input_suspended: bool,
    last_sequence: Option<u64>,
    last_frame_at_micros: Option<u64>,
    last_frame_size: Option<Size>,
    size: SizeLedger,
    budget: BudgetLedger,
}

impl WindowStream {
    /// 窗口身份；帧与聚焦都必须与它逐项匹配。
    pub fn window(&self) -> &WindowRef {
        &self.window
    }

    /// 主窗或弹窗；弹窗不单独启动应用。
    pub const fn role(&self) -> WindowRole {
        self.role
    }

    /// 当前流标识；重开会分配新值，旧流不再被接受。
    pub const fn stream_id(&self) -> StreamId {
        self.stream_id
    }

    /// 当前阶段。
    pub const fn phase(&self) -> StreamPhase {
        self.phase
    }

    /// 失败原因；正常、待首帧、已关闭时为 `None`。
    pub const fn failure(&self) -> Option<CaptureFailure> {
        self.phase.failure()
    }

    /// 是否已经画出第一帧；输入闸门依赖此事实。
    pub const fn first_frame_seen(&self) -> bool {
        self.first_frame_seen
    }

    /// 是否因遮挡/失焦暂停输入；帧可以继续但输入必须关闭。
    pub const fn input_suspended(&self) -> bool {
        self.input_suspended
    }

    /// 最后一帧的序号，用于丢弃乱序帧。
    pub const fn last_sequence(&self) -> Option<u64> {
        self.last_sequence
    }

    /// 最后一帧到达时间（宿主时钟微秒）。
    pub const fn last_frame_at_micros(&self) -> Option<u64> {
        self.last_frame_at_micros
    }

    /// 最后一帧的内容尺寸，用于调试与布局提示。
    pub const fn last_frame_size(&self) -> Option<Size> {
        self.last_frame_size
    }

    /// 当前尺寸账本；关闭代理后仍保留，重开时恢复。
    pub fn size(&self) -> &SizeLedger {
        &self.size
    }

    /// 已接受/拒绝帧计数。
    pub const fn accepted_frames(&self) -> u64 {
        self.budget.accepted_frames()
    }

    /// 已拒绝帧计数。
    pub const fn rejected_frames(&self) -> u64 {
        self.budget.rejected_frames()
    }
}

/// Result of an accepted frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameAccepted {
    pub window: WindowKey,
    /// True only for the first frame after binding or reconnect.
    pub first_frame: bool,
}

/// Why a frame was dropped. Every variant is a normal, expected outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameRejection {
    /// The session is reconnecting; old frames are not rendered.
    NotActive,
    /// No window is bound to this stream id.
    UnknownStream(StreamId),
    /// Frame belongs to an earlier helper/engine start.
    StaleGeneration {
        expected: Generation,
        received: Generation,
    },
    /// Window id/pid pair does not match the bound identity.
    WindowMismatch,
    /// The proxy was closed; the guest window may still exist.
    ProxyClosed,
    /// The stream is in a failed phase; the fixed reason is attached so the UI
    /// can explain why frames stopped instead of showing black.
    StreamFailed(CaptureFailure),
    /// Sequence did not advance; the frame is a duplicate or reordered.
    OutOfOrder { last: u64, received: u64 },
    /// Per-stream budget refused the frame (normal throttling).
    Budget(ThrottleReason),
}

/// Outcome of offering one frame to the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameDecision {
    Accepted(FrameAccepted),
    Rejected(FrameRejection),
}

impl FrameDecision {
    /// 是否绘制；调用方据此决定是否写入表面。
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted(_))
    }
}

/// Focus ownership after a focus request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FocusOutcome {
    pub previous: Option<WindowKey>,
    pub focused: WindowKey,
    /// True when focus moved away from another window. The caller must release
    /// any keys held for the previous window before forwarding new input.
    pub released_previous: bool,
}

/// Whether input is allowed for a specific window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputDecision {
    Accepted,
    Rejected(InputRejection),
}

/// Why input is not routed to a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputRejection {
    NotActive,
    StaleGeneration,
    WindowNotFound,
    ProxyClosed,
    /// The stream failed; no input is routed until retry or rebind succeeds.
    StreamFailed(CaptureFailure),
    /// No accepted frame yet; forwarding input would target an unseen surface.
    NotReady,
    /// Another window currently owns focus.
    NotFocused,
    /// Occluded or app focus lost; keys must already be released.
    Suspended,
}

/// Result of closing one host proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyClose {
    pub window: WindowKey,
    /// The record and guest window are retained for reopen. Always true; it is
    /// explicit so callers cannot confuse this with "quit app".
    pub retained: bool,
    /// Focus was released by this close.
    pub released_input: bool,
}

/// Everything needed to (re)start capture for a retained window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamTicket {
    pub window: WindowRef,
    pub stream_id: StreamId,
    pub generation: Generation,
    pub size: Option<Size>,
    /// Present when this ticket is a retry/rebind after a visible failure; the
    /// UI can show "上次失败原因" while the new attempt starts.
    pub previous_failure: Option<CaptureFailure>,
}

/// A failed window that cannot be restarted automatically on reconnect because
/// its identity is stale or the user must act first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedStream {
    pub window: WindowRef,
    pub stream_id: StreamId,
    pub failure: CaptureFailure,
}

/// Outcome of recording a capture failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamFailure {
    pub window: WindowKey,
    pub failure: CaptureFailure,
    /// Focus was released by recording the failure.
    pub released_input: bool,
    /// False when the proxy was already closed and the late failure is stale.
    pub recorded: bool,
}

/// Plan returned by `reconnect`; no field implies a relaunch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectPlan {
    pub generation: Generation,
    /// Open proxies the helper must restart capture for, with their retained
    /// window identity and last size.
    pub restart: Vec<StreamTicket>,
    /// Proxies the user closed before the disconnect; they stay closed until an
    /// explicit reopen, otherwise reconnection would resurrect closed windows.
    pub retained: Vec<WindowKey>,
    /// Failed windows kept as failures across reconnect. They are not restarted
    /// behind the user's back; retry or rebind is an explicit action.
    pub failed: Vec<FailedStream>,
    /// Focus was released; the caller releases any held keys.
    pub released_input: bool,
}

/// One machine's single-app proxy session.
#[derive(Debug, Clone)]
pub struct GuestAppSession {
    generation: Generation,
    state: SessionState,
    windows: BTreeMap<WindowKey, WindowStream>,
    focus: Option<WindowKey>,
    budget: FrameBudget,
}

impl GuestAppSession {
    /// 新会话从第一代开始并立即可用。预算在这里校验一次，之后每个流
    /// 都使用同一份已确认的上限。
    pub fn new(budget: FrameBudget) -> AppResult<Self> {
        budget.validate().map_err(|error| {
            app_error(AppErrorCode::InvalidSize, "帧预算无效")
                .with_hint(format!("按协议校验失败：{}", error.code().as_str()))
        })?;
        Ok(Self {
            generation: Generation::new(1)
                .map_err(|_| app_error(AppErrorCode::StaleGeneration, "无法建立会话代次"))?,
            state: SessionState::Active,
            windows: BTreeMap::new(),
            focus: None,
            budget,
        })
    }

    /// 当前代次；重连后递增。
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// 连接状态。
    pub const fn state(&self) -> SessionState {
        self.state
    }

    /// 当前输入焦点；同一时刻最多一个窗口。
    pub const fn focused(&self) -> Option<WindowKey> {
        self.focus
    }

    /// 会话级每流预算。
    pub const fn budget(&self) -> FrameBudget {
        self.budget
    }

    /// 已绑定窗口数，包含已关闭代理的保留记录。
    pub fn len(&self) -> usize {
        self.windows.len()
    }

    /// 尚无任何窗口记录。
    pub fn is_empty(&self) -> bool {
        self.windows.is_empty()
    }

    /// 活跃流数量；失败与已关闭都不占流预算，但仍保留记录。
    pub fn active_stream_count(&self) -> usize {
        self.windows
            .values()
            .filter(|stream| stream.phase.is_live())
            .count()
    }

    /// 按窗口号读取只读记录。
    pub fn window(&self, key: WindowKey) -> Option<&WindowStream> {
        self.windows.get(&key)
    }

    /// 按稳定窗口号顺序返回记录，便于渲染列表与测试断言。
    pub fn windows(&self) -> impl Iterator<Item = (WindowKey, &WindowStream)> {
        self.windows.iter().map(|(key, stream)| (*key, stream))
    }

    /// 某应用当前打开的代理窗口，按窗口号排序。失败相位不算“打开”，
    /// 否则重复点击会聚焦一个黑屏窗口。
    pub fn open_windows_for(&self, bundle_id: &BundleId) -> Vec<WindowKey> {
        self.windows
            .iter()
            .filter(|(_, stream)| {
                stream.phase.is_live() && stream.window.bundle_id.matches(bundle_id)
            })
            .map(|(key, _)| *key)
            .collect()
    }

    /// 某应用采集失败、等待重试/换绑的窗口。
    pub fn failed_windows_for(&self, bundle_id: &BundleId) -> Vec<WindowKey> {
        self.windows
            .iter()
            .filter(|(_, stream)| {
                stream.phase.failure().is_some() && stream.window.bundle_id.matches(bundle_id)
            })
            .map(|(key, _)| *key)
            .collect()
    }

    /// 某应用已关闭但仍保留记录的窗口。
    pub fn retained_windows_for(&self, bundle_id: &BundleId) -> Vec<WindowKey> {
        self.windows
            .iter()
            .filter(|(_, stream)| {
                stream.phase == StreamPhase::ProxyClosed
                    && stream.window.bundle_id.matches(bundle_id)
            })
            .map(|(key, _)| *key)
            .collect()
    }

    /// Bind a main window to a new stream.
    ///
    /// Binding never opens input, never captures and never launches anything; it
    /// records identity and waits for a frame. The caller issues `start_capture`
    /// for this window with `stream_id` and `session.generation()`.
    pub fn bind_main_window(
        &mut self,
        window: WindowRef,
        stream_id: StreamId,
    ) -> AppResult<WindowKey> {
        self.bind(window, WindowRole::Main, stream_id)
    }

    /// Bind a dialog that belongs to a main window of the same app.
    ///
    /// A dialog is never a separate app launch, and accepting a different
    /// bundle here would let a popup proxy be attributed to the wrong app.
    pub fn bind_dialog(
        &mut self,
        parent: WindowKey,
        dialog: WindowRef,
        stream_id: StreamId,
    ) -> AppResult<WindowKey> {
        let parent_stream = self.windows.get(&parent).ok_or_else(|| {
            app_error(AppErrorCode::WindowNotFound, "主窗口不在当前会话中")
                .with_hint("先附着主窗口，再打开它所属的对话框")
        })?;
        if parent_stream.role != WindowRole::Main {
            return Err(app_error(
                AppErrorCode::DialogParentMismatch,
                "对话框的父窗口必须是主窗口",
            ));
        }
        if parent_stream.phase == StreamPhase::ProxyClosed {
            return Err(app_error(
                AppErrorCode::ProxyNotClosed,
                "父窗口代理已关闭，无法绑定对话框",
            )
            .with_hint("先重新打开主窗口代理"));
        }
        if let Some(failure) = parent_stream.failure() {
            return Err(
                app_error(AppErrorCode::StreamFailed, "父窗口采集失败").with_hint(failure.hint())
            );
        }
        if !parent_stream.window.bundle_id.matches(&dialog.bundle_id) {
            return Err(
                app_error(AppErrorCode::DialogParentMismatch, "对话框必须属于同一应用")
                    .with_hint("不要跨应用关联弹窗"),
            );
        }
        self.bind(dialog, WindowRole::Dialog, stream_id)
    }

    /// Shared binding path for main windows and dialogs.
    fn bind(
        &mut self,
        window: WindowRef,
        role: WindowRole,
        stream_id: StreamId,
    ) -> AppResult<WindowKey> {
        if self.state != SessionState::Active {
            return Err(app_error(
                AppErrorCode::SessionNotActive,
                "会话正在重连，不能新建窗口代理",
            )
            .with_hint("等重连完成后再打开窗口"));
        }
        if !window.is_well_formed() {
            return Err(app_error(
                AppErrorCode::InvalidWindow,
                "窗口身份必须包含非零窗口号与进程号",
            )
            .with_hint("重新读取窗口身份后再附着"));
        }
        let key = window.window_id;
        if let Some(existing) = self.windows.get(&key) {
            let code = if existing.phase.is_live() {
                AppErrorCode::DuplicateWindow
            } else {
                AppErrorCode::ProxyAlreadyOpen
            };
            let hint = match existing.phase {
                StreamPhase::Failed(_) => "该窗口采集失败；请重试、换绑或关闭代理",
                StreamPhase::ProxyClosed => "该窗口代理已关闭；请重新打开代理",
                _ => "重新打开已有代理，而不是新建流",
            };
            return Err(app_error(code, "该窗口已在代理会话中").with_hint(hint));
        }
        if self
            .windows
            .values()
            .any(|stream| stream.stream_id == stream_id)
        {
            return Err(app_error(AppErrorCode::DuplicateStream, "流标识已被占用")
                .with_hint("为每个窗口分配新的流标识"));
        }
        if self.active_stream_count() >= MAX_ACTIVE_STREAMS {
            return Err(app_error(
                AppErrorCode::StreamLimit,
                format!("同时打开的代理窗口不能超过 {MAX_ACTIVE_STREAMS} 个"),
            )
            .with_hint("先关闭一个代理窗口再看下一个应用"));
        }
        self.windows.insert(
            key,
            WindowStream {
                window,
                role,
                stream_id,
                phase: StreamPhase::AwaitingFirstFrame,
                first_frame_seen: false,
                input_suspended: false,
                last_sequence: None,
                last_frame_at_micros: None,
                last_frame_size: None,
                size: SizeLedger::new(),
                budget: BudgetLedger::new(self.budget),
            },
        );
        Ok(key)
    }

    /// 宿主窗口尺寸变化。返回账本当前应采用的尺寸。
    pub fn request_host_size(&mut self, key: WindowKey, size: Size) -> AppResult<Option<Size>> {
        let stream = self.window_mut(key)?;
        Ok(stream.size.request_host(size))
    }

    /// 来宾窗口尺寸变化；即使代理已关闭也记录，重开时按最新值恢复。
    pub fn observe_guest_size(&mut self, key: WindowKey, size: Size) -> AppResult<Option<Size>> {
        let stream = self.window_mut(key)?;
        Ok(stream.size.observe_guest(size))
    }

    /// Offer one frame to its stream.
    ///
    /// All identity checks run before the budget ledger, so a frame from another
    /// window cannot consume this window's bandwidth or update its sequence.
    pub fn accept_frame(&mut self, header: &FrameHeader, now_micros: u64) -> FrameDecision {
        if self.state != SessionState::Active {
            return FrameDecision::Rejected(FrameRejection::NotActive);
        }
        if header.generation != self.generation {
            return FrameDecision::Rejected(FrameRejection::StaleGeneration {
                expected: self.generation,
                received: header.generation,
            });
        }
        let Some((key, stream)) = self
            .windows
            .iter_mut()
            .find(|(_, stream)| stream.stream_id == header.stream_id)
        else {
            return FrameDecision::Rejected(FrameRejection::UnknownStream(header.stream_id));
        };
        let key = *key;
        if stream.phase == StreamPhase::ProxyClosed {
            return FrameDecision::Rejected(FrameRejection::ProxyClosed);
        }
        if let Some(failure) = stream.phase.failure() {
            return FrameDecision::Rejected(FrameRejection::StreamFailed(failure));
        }
        if stream.window.window_id != header.window_id
            || stream.window.owner_pid != header.owner_pid
        {
            // A frame for this stream that names another window is an identity
            // violation, not jitter. Fail closed so the UI can rebind instead of
            // rendering a recycled window's pixels.
            stream.phase = StreamPhase::Failed(CaptureFailure::IdentityMismatch);
            stream.first_frame_seen = false;
            stream.input_suspended = false;
            stream.last_sequence = None;
            stream.budget.reset_timing();
            if self.focus == Some(key) {
                self.focus = None;
            }
            return FrameDecision::Rejected(FrameRejection::WindowMismatch);
        }
        if let Some(last) = stream.last_sequence
            && header.sequence <= last
        {
            return FrameDecision::Rejected(FrameRejection::OutOfOrder {
                last,
                received: header.sequence,
            });
        }
        let first_frame = !stream.first_frame_seen;
        match stream.budget.admit(header.pixel_bytes(), now_micros) {
            taovm_apps_protocol::FrameAdmission::Rejected(reason) => {
                return FrameDecision::Rejected(FrameRejection::Budget(reason));
            }
            taovm_apps_protocol::FrameAdmission::Accepted => {}
        }
        stream.phase = StreamPhase::Streaming;
        stream.first_frame_seen = true;
        stream.last_sequence = Some(header.sequence);
        stream.last_frame_at_micros = Some(now_micros);
        stream.last_frame_size = Size::new(header.width, header.height).ok();
        FrameDecision::Accepted(FrameAccepted {
            window: key,
            first_frame,
        })
    }

    /// Move input focus to a window that has already produced a frame.
    ///
    /// The caller must release any keys held for `previous` before forwarding
    /// new input; `released_previous` says whether that is necessary.
    pub fn focus(&mut self, key: WindowKey) -> AppResult<FocusOutcome> {
        if self.state != SessionState::Active {
            return Err(app_error(AppErrorCode::SessionNotActive, "会话正在重连"));
        }
        let stream = self
            .windows
            .get(&key)
            .ok_or_else(|| app_error(AppErrorCode::WindowNotFound, "窗口记录不存在"))?;
        if stream.phase == StreamPhase::ProxyClosed {
            return Err(app_error(AppErrorCode::ProxyClosed, "窗口代理已关闭"));
        }
        if let Some(failure) = stream.failure() {
            return Err(
                app_error(AppErrorCode::StreamFailed, "窗口采集失败").with_hint(failure.hint())
            );
        }
        if !stream.first_frame_seen {
            return Err(app_error(AppErrorCode::InputNotReady, "窗口尚未画出第一帧")
                .with_hint("等首帧后再接管输入"));
        }
        if stream.input_suspended {
            return Err(
                app_error(AppErrorCode::InputNotReady, "窗口被遮挡或应用失焦")
                    .with_hint("恢复窗口可见后再聚焦"),
            );
        }
        let previous = self.focus;
        let released_previous = previous.is_some_and(|previous| previous != key);
        self.focus = Some(key);
        Ok(FocusOutcome {
            previous,
            focused: key,
            released_previous,
        })
    }

    /// 应用失焦或桌面切换时释放输入焦点。返回是否真的释放过，
    /// 只有释放过才需要向宿主发送按键抬起。
    pub fn note_focus_lost(&mut self) -> bool {
        self.focus.take().is_some()
    }

    /// 遮挡状态变化。被遮挡时立即释放焦点并暂停输入；帧仍可继续，
    /// 因为用户可能只是把窗口放到别的桌面。
    pub fn note_occlusion(&mut self, key: WindowKey, occluded: bool) -> AppResult<bool> {
        let released = if occluded && self.focus == Some(key) {
            self.focus = None;
            true
        } else {
            false
        };
        let stream = self.window_mut(key)?;
        stream.input_suspended = occluded;
        Ok(released)
    }

    /// Input routing gate for the future input channel (P18).
    ///
    /// A generation is required so a delayed keystroke from before reconnect can
    /// never land in the new session.
    pub fn route_input(&self, key: WindowKey, generation: Generation) -> InputDecision {
        if self.state != SessionState::Active {
            return InputDecision::Rejected(InputRejection::NotActive);
        }
        if generation != self.generation {
            return InputDecision::Rejected(InputRejection::StaleGeneration);
        }
        let Some(stream) = self.windows.get(&key) else {
            return InputDecision::Rejected(InputRejection::WindowNotFound);
        };
        if stream.phase == StreamPhase::ProxyClosed {
            return InputDecision::Rejected(InputRejection::ProxyClosed);
        }
        if let Some(failure) = stream.phase.failure() {
            return InputDecision::Rejected(InputRejection::StreamFailed(failure));
        }
        if !stream.first_frame_seen {
            return InputDecision::Rejected(InputRejection::NotReady);
        }
        if stream.input_suspended {
            return InputDecision::Rejected(InputRejection::Suspended);
        }
        if self.focus != Some(key) {
            return InputDecision::Rejected(InputRejection::NotFocused);
        }
        InputDecision::Accepted
    }

    /// Close one host proxy while retaining the guest app and its window.
    ///
    /// This is intentionally not "quit app": there is no API here that
    /// terminates a guest process. The record stays so the window can be
    /// reopened without relaunching and without losing unsaved content.
    pub fn close_proxy(&mut self, key: WindowKey) -> AppResult<ProxyClose> {
        let released_input = self.focus == Some(key);
        let stream = self.window_mut(key)?;
        if stream.phase == StreamPhase::ProxyClosed {
            return Ok(ProxyClose {
                window: key,
                retained: true,
                released_input: false,
            });
        }
        stream.phase = StreamPhase::ProxyClosed;
        stream.input_suspended = false;
        if released_input {
            self.focus = None;
        }
        Ok(ProxyClose {
            window: key,
            retained: true,
            released_input,
        })
    }

    /// Close every proxy (host window exit) without touching guest processes.
    pub fn close_all_proxies(&mut self) -> Vec<WindowKey> {
        let mut closed = Vec::new();
        for (key, stream) in &mut self.windows {
            if stream.phase != StreamPhase::ProxyClosed {
                stream.phase = StreamPhase::ProxyClosed;
                stream.input_suspended = false;
                closed.push(*key);
            }
        }
        self.focus = None;
        closed
    }

    /// Reopen a retained proxy with a new stream id.
    ///
    /// The old stream id is not reused: frames still in flight from before the
    /// close must be attributable to a dead stream, not the new one.
    pub fn reopen_proxy(&mut self, key: WindowKey, stream_id: StreamId) -> AppResult<StreamTicket> {
        if self.state != SessionState::Active {
            return Err(app_error(AppErrorCode::SessionNotActive, "会话正在重连"));
        }
        if self
            .windows
            .values()
            .any(|stream| stream.stream_id == stream_id)
        {
            return Err(app_error(AppErrorCode::DuplicateStream, "流标识已被占用"));
        }
        let stream = self
            .windows
            .get_mut(&key)
            .ok_or_else(|| app_error(AppErrorCode::WindowNotFound, "窗口记录不存在"))?;
        if stream.phase != StreamPhase::ProxyClosed {
            return Err(
                app_error(AppErrorCode::ProxyAlreadyOpen, "窗口代理仍在运行")
                    .with_hint("关闭代理后再重新打开"),
            );
        }
        // 新流沿用同一预算，但旧流的时间基准已经不可比；统一的重置入口
        // 负责清零并避免重开后首帧被误判为过快。
        Self::restart_stream(stream, stream_id);
        Ok(StreamTicket {
            window: stream.window.clone(),
            stream_id,
            generation: self.generation,
            size: stream.size.effective(),
            previous_failure: None,
        })
    }

    /// Record a capture failure for a bound window so it becomes visible.
    ///
    /// This is the one entry point for both a rejected `start_capture` and an
    /// asynchronous stream stop. A failed window keeps its identity and size
    /// record: the UI can retry with a new stream id, rebind a stale identity,
    /// or close the proxy. If the proxy was already closed, a late failure is
    /// acknowledged but not resurrected.
    pub fn note_capture_failure(
        &mut self,
        key: WindowKey,
        failure: CaptureFailure,
    ) -> AppResult<StreamFailure> {
        let released_input = self.focus == Some(key);
        let stream = self.window_mut(key)?;
        if stream.phase == StreamPhase::ProxyClosed {
            return Ok(StreamFailure {
                window: key,
                failure,
                released_input: false,
                recorded: false,
            });
        }
        stream.phase = StreamPhase::Failed(failure);
        stream.first_frame_seen = false;
        stream.input_suspended = false;
        stream.last_sequence = None;
        stream.last_frame_at_micros = None;
        stream.last_frame_size = None;
        stream.budget.reset_timing();
        if released_input {
            self.focus = None;
        }
        Ok(StreamFailure {
            window: key,
            failure,
            released_input,
            recorded: true,
        })
    }

    /// Retry a retryable capture failure with a new stream id.
    ///
    /// A new stream id is mandatory: a delayed frame from the failed attempt
    /// must not be mistaken for the new attempt. Identity/window failures are
    /// refused here because retrying a stale identity would loop forever; the
    /// caller must re-read the window and use `rebind_window`.
    pub fn retry_capture(
        &mut self,
        key: WindowKey,
        stream_id: StreamId,
    ) -> AppResult<StreamTicket> {
        if self.state != SessionState::Active {
            return Err(app_error(AppErrorCode::SessionNotActive, "会话正在重连"));
        }
        let failure = self.failed_failure(key)?;
        if failure.requires_rebind() {
            return Err(app_error(
                AppErrorCode::InvalidWindow,
                format!("{}；需要换绑窗口", failure.label()),
            )
            .with_hint(failure.hint()));
        }
        if self.windows.get(&key).map(|stream| stream.stream_id) == Some(stream_id) {
            return Err(app_error(
                AppErrorCode::DuplicateStream,
                "重试必须使用新的流标识",
            ));
        }
        if self
            .windows
            .iter()
            .any(|(other_key, stream)| *other_key != key && stream.stream_id == stream_id)
        {
            return Err(app_error(AppErrorCode::DuplicateStream, "流标识已被占用"));
        }
        let generation = self.generation;
        let stream = self.window_mut(key)?;
        Self::restart_stream(stream, stream_id);
        Ok(StreamTicket {
            window: stream.window.clone(),
            stream_id,
            generation,
            size: stream.size.effective(),
            previous_failure: Some(failure),
        })
    }

    /// Rebind a failed window to a freshly read identity and stream.
    ///
    /// Used for `WindowGone`/`IdentityMismatch`: the old window number may now
    /// belong to another process, so both the identity and the stream change.
    /// The size record is kept as a restore hint for the same app.
    pub fn rebind_window(
        &mut self,
        key: WindowKey,
        window: WindowRef,
        stream_id: StreamId,
    ) -> AppResult<StreamTicket> {
        if self.state != SessionState::Active {
            return Err(app_error(AppErrorCode::SessionNotActive, "会话正在重连"));
        }
        let failure = self.failed_failure(key)?;
        if !window.is_well_formed() {
            return Err(app_error(
                AppErrorCode::InvalidWindow,
                "窗口身份必须包含非零窗口号与进程号",
            )
            .with_hint("重新读取窗口身份后再换绑"));
        }
        let old_stream_id = self
            .windows
            .get(&key)
            .map(|stream| stream.stream_id)
            .ok_or_else(|| app_error(AppErrorCode::WindowNotFound, "窗口记录不存在"))?;
        let old_bundle = self
            .windows
            .get(&key)
            .map(|stream| stream.window.bundle_id.clone())
            .ok_or_else(|| app_error(AppErrorCode::WindowNotFound, "窗口记录不存在"))?;
        // Rebinding replaces a stale identity for the same app. Accepting a
        // different bundle would attach this proxy to another application's
        // window while keeping the old app's role and size record.
        if !old_bundle.matches(&window.bundle_id) {
            return Err(
                app_error(AppErrorCode::InvalidWindow, "换绑窗口必须属于同一应用")
                    .with_hint("从该应用的窗口列表中重新选择"),
            );
        }
        if stream_id == old_stream_id {
            return Err(app_error(
                AppErrorCode::DuplicateStream,
                "换绑必须使用新的流标识",
            ));
        }
        if self
            .windows
            .iter()
            .any(|(other_key, stream)| *other_key != key && stream.stream_id == stream_id)
        {
            return Err(app_error(AppErrorCode::DuplicateStream, "流标识已被占用"));
        }
        let new_key = window.window_id;
        if new_key != key && self.windows.contains_key(&new_key) {
            return Err(app_error(
                AppErrorCode::DuplicateWindow,
                "目标窗口已在会话中",
            ));
        }
        let released_input = self.focus == Some(key);
        let mut stream = self
            .windows
            .remove(&key)
            .ok_or_else(|| app_error(AppErrorCode::WindowNotFound, "窗口记录不存在"))?;
        stream.window = window;
        Self::restart_stream(&mut stream, stream_id);
        let ticket = StreamTicket {
            window: stream.window.clone(),
            stream_id,
            generation: self.generation,
            size: stream.size.effective(),
            previous_failure: Some(failure),
        };
        self.windows.insert(new_key, stream);
        if released_input {
            self.focus = None;
        }
        Ok(ticket)
    }

    /// Plan a reconnect after the helper connection or engine process restarted.
    ///
    /// The generation advances first, so any frame still arriving from the old
    /// helper is rejected even before the caller processes this plan. Live
    /// windows await a fresh first frame; closed proxies stay closed; failed
    /// windows stay failed and are reported with their reason, because silently
    /// restarting a stale identity would hide the failure and loop. No window
    /// or app identity is discarded and nothing is relaunched.
    pub fn reconnect(&mut self) -> AppResult<ReconnectPlan> {
        let generation = self
            .generation
            .next()
            .map_err(|_| app_error(AppErrorCode::StaleGeneration, "会话代次已耗尽"))?;
        self.generation = generation;
        self.state = SessionState::Reconnecting;
        let released_input = self.focus.take().is_some();
        let mut restart = Vec::new();
        let mut retained = Vec::new();
        let mut failed = Vec::new();
        for (key, stream) in &mut self.windows {
            match stream.phase {
                StreamPhase::ProxyClosed => {
                    retained.push(*key);
                    continue;
                }
                StreamPhase::Failed(failure) => {
                    failed.push(FailedStream {
                        window: stream.window.clone(),
                        stream_id: stream.stream_id,
                        failure,
                    });
                    continue;
                }
                StreamPhase::AwaitingFirstFrame | StreamPhase::Streaming => {}
            }
            Self::restart_stream(stream, stream.stream_id);
            restart.push(StreamTicket {
                window: stream.window.clone(),
                stream_id: stream.stream_id,
                generation,
                size: stream.size.effective(),
                previous_failure: None,
            });
        }
        Ok(ReconnectPlan {
            generation,
            restart,
            retained,
            failed,
            released_input,
        })
    }

    /// Mark the reconnect complete after the helper handshake succeeded.
    ///
    /// Frames are accepted again only from this point, which prevents a race
    /// where a fast first frame arrives before the caller has re-issued capture.
    pub fn mark_reconnected(&mut self) -> AppResult<()> {
        if self.state != SessionState::Reconnecting {
            return Err(app_error(
                AppErrorCode::SessionNotActive,
                "当前会话不在重连状态",
            ));
        }
        self.state = SessionState::Active;
        Ok(())
    }

    /// Helper connection lost. Focus is released immediately; the caller must
    /// not keep sending input to a surface that stopped updating.
    pub fn on_disconnect(&mut self) -> bool {
        if self.state != SessionState::Active {
            return false;
        }
        self.state = SessionState::Reconnecting;
        self.focus.take().is_some()
    }

    /// 读取失败相位携带的原因；非失败状态给出可区分的错误，避免调用方
    /// 对正常窗口误发重试/换绑。
    fn failed_failure(&self, key: WindowKey) -> AppResult<CaptureFailure> {
        let stream = self
            .windows
            .get(&key)
            .ok_or_else(|| app_error(AppErrorCode::WindowNotFound, "窗口记录不存在"))?;
        match stream.phase {
            StreamPhase::Failed(failure) => Ok(failure),
            StreamPhase::ProxyClosed => Err(app_error(AppErrorCode::ProxyClosed, "窗口代理已关闭")),
            StreamPhase::AwaitingFirstFrame | StreamPhase::Streaming => Err(app_error(
                AppErrorCode::StreamNotFailed,
                "窗口不在采集失败状态",
            )
            .with_hint("只有失败的代理可以重试或换绑")),
        }
    }

    /// 重置一个窗口到“等待新流首帧”的公共路径。重开、重试、换绑、重连
    /// 都走这里，避免漏清序号/计时导致新首帧被旧账本拒绝。
    fn restart_stream(stream: &mut WindowStream, stream_id: StreamId) {
        stream.stream_id = stream_id;
        stream.phase = StreamPhase::AwaitingFirstFrame;
        stream.first_frame_seen = false;
        stream.input_suspended = false;
        stream.last_sequence = None;
        stream.last_frame_at_micros = None;
        stream.last_frame_size = None;
        stream.budget.reset_timing();
    }

    /// 私有可变访问：所有调用点都已先做状态检查或需要更新记录。
    fn window_mut(&mut self, key: WindowKey) -> AppResult<&mut WindowStream> {
        self.windows.get_mut(&key).ok_or_else(|| {
            app_error(AppErrorCode::WindowNotFound, "窗口记录不存在")
                .with_hint("先附着窗口，再操作它的代理")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_apps_protocol::{FrameAdmission, FrameBudget};

    /// Parses a fixed valid bundle id for session identity tests.
    fn bundle(value: &str) -> BundleId {
        BundleId::parse(value).unwrap()
    }

    /// Builds a synthetic window identity; no real window server is involved.
    fn window(id: u64, pid: u32, bundle_id: &str) -> WindowRef {
        WindowRef::new(id, pid, bundle(bundle_id)).unwrap()
    }

    /// Allocates a non-zero stream id, mirroring the host allocator.
    fn stream(value: u64) -> StreamId {
        StreamId::new(value).unwrap()
    }

    /// Creates a session with the product default budget.
    fn session() -> GuestAppSession {
        GuestAppSession::new(FrameBudget::single_app()).unwrap()
    }

    /// Builds a valid 8×4 frame header for a bound window.
    /// Builds a 64-byte frame header for a synthetic 8×4 frame.
    fn header(
        window: &WindowRef,
        stream_id: StreamId,
        sequence: u64,
        generation_value: u64,
    ) -> FrameHeader {
        FrameHeader {
            generation: Generation::new(generation_value).unwrap(),
            stream_id,
            sequence,
            window_id: window.window_id,
            owner_pid: window.owner_pid,
            width: 8,
            height: 4,
            stride: 32,
            timestamp_micros: 0,
        }
    }

    /// 零值窗口身份不能被当作“任意窗口”接受；反序列化字段是公开的，
    /// 因此绑定前必须再次检查，而不是只信任构造期。
    #[test]
    fn zero_window_identity_is_rejected_at_binding() {
        let mut session = session();
        let bundle = bundle("com.apple.Safari");
        let zero_window = WindowRef {
            window_id: 0,
            owner_pid: 1,
            bundle_id: bundle.clone(),
        };
        assert_eq!(
            session
                .bind_main_window(zero_window, stream(1))
                .unwrap_err()
                .code(),
            AppErrorCode::InvalidWindow
        );
        let zero_pid = WindowRef {
            window_id: 5,
            owner_pid: 0,
            bundle_id: bundle,
        };
        assert_eq!(
            session
                .bind_main_window(zero_pid, stream(2))
                .unwrap_err()
                .code(),
            AppErrorCode::InvalidWindow
        );
        assert!(session.is_empty());
    }

    /// A capture failure must be visible on the window, release input and make
    /// frames/input fail with the same fixed reason instead of showing black.
    #[test]
    fn capture_failure_is_visible_and_releases_input() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session.bind_main_window(safari.clone(), stream(1)).unwrap();
        assert!(
            session
                .accept_frame(&header(&safari, stream(1), 0, 1), 0)
                .is_accepted()
        );
        session.focus(key).unwrap();

        let outcome = session
            .note_capture_failure(key, CaptureFailure::CaptureFailed)
            .unwrap();
        assert!(outcome.recorded);
        assert!(outcome.released_input);
        assert_eq!(session.focused(), None);
        assert_eq!(
            session.window(key).unwrap().phase(),
            StreamPhase::Failed(CaptureFailure::CaptureFailed)
        );
        assert_eq!(
            session.accept_frame(&header(&safari, stream(1), 1, 1), 40_000),
            FrameDecision::Rejected(FrameRejection::StreamFailed(CaptureFailure::CaptureFailed))
        );
        assert_eq!(
            session.route_input(key, session.generation()),
            InputDecision::Rejected(InputRejection::StreamFailed(CaptureFailure::CaptureFailed))
        );
        assert_eq!(
            session.focus(key).unwrap_err().code(),
            AppErrorCode::StreamFailed
        );
    }

    /// Retry must use a new stream id, carry the previous reason and accept a
    /// fresh first frame on the same window identity.
    #[test]
    fn retry_requires_new_stream_and_restores_first_frame() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session.bind_main_window(safari.clone(), stream(1)).unwrap();
        session
            .note_capture_failure(key, CaptureFailure::PermissionDenied)
            .unwrap();
        assert_eq!(
            session.retry_capture(key, stream(1)).unwrap_err().code(),
            AppErrorCode::DuplicateStream
        );
        let ticket = session.retry_capture(key, stream(2)).unwrap();
        assert_eq!(ticket.stream_id, stream(2));
        assert_eq!(
            ticket.previous_failure,
            Some(CaptureFailure::PermissionDenied)
        );
        assert_eq!(
            session.window(key).unwrap().phase(),
            StreamPhase::AwaitingFirstFrame
        );
        assert_eq!(
            session.accept_frame(&header(&safari, stream(1), 1, 1), 40_000),
            FrameDecision::Rejected(FrameRejection::UnknownStream(stream(1)))
        );
        let decision = session.accept_frame(&header(&safari, stream(2), 0, 1), 40_000);
        assert_eq!(
            decision,
            FrameDecision::Accepted(FrameAccepted {
                window: key,
                first_frame: true
            })
        );
    }

    /// Identity failures cannot be retried on the stale identity; rebinding
    /// replaces window id/pid and stream id while keeping the size record.
    #[test]
    fn identity_failure_requires_rebind_and_rebind_recovers() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session.bind_main_window(safari.clone(), stream(1)).unwrap();
        session
            .request_host_size(key, Size::new(900, 600).unwrap())
            .unwrap();
        session
            .note_capture_failure(key, CaptureFailure::WindowGone)
            .unwrap();
        assert_eq!(
            session.retry_capture(key, stream(2)).unwrap_err().code(),
            AppErrorCode::InvalidWindow
        );
        assert_eq!(
            session
                .rebind_window(key, window(12, 102, "com.apple.Terminal"), stream(2))
                .unwrap_err()
                .code(),
            AppErrorCode::InvalidWindow
        );

        let replacement = window(11, 101, "com.apple.Safari");
        let ticket = session
            .rebind_window(key, replacement.clone(), stream(2))
            .unwrap();
        assert_eq!(ticket.previous_failure, Some(CaptureFailure::WindowGone));
        assert_eq!(ticket.size, Some(Size::new(900, 600).unwrap()));
        assert!(session.window(key).is_none());
        assert_eq!(
            session.window(11).unwrap().phase(),
            StreamPhase::AwaitingFirstFrame
        );
        assert_eq!(
            session.accept_frame(&header(&safari, stream(1), 0, 1), 0),
            FrameDecision::Rejected(FrameRejection::UnknownStream(stream(1)))
        );
        assert!(
            session
                .accept_frame(&header(&replacement, stream(2), 0, 1), 0)
                .is_accepted()
        );
    }

    /// A frame that names another identity for a bound stream is an identity
    /// violation. The stream fails closed and the failure is recoverable by
    /// rebinding, instead of rendering a recycled window forever.
    #[test]
    fn identity_mismatch_frame_fails_closed_and_is_rebindable() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session.bind_main_window(safari.clone(), stream(1)).unwrap();
        session
            .accept_frame(&header(&safari, stream(1), 0, 1), 0)
            .is_accepted();
        session.focus(key).unwrap();
        let mut other_pid = header(&safari, stream(1), 1, 1);
        other_pid.owner_pid = 101;
        assert_eq!(
            session.accept_frame(&other_pid, 40_000),
            FrameDecision::Rejected(FrameRejection::WindowMismatch)
        );
        assert_eq!(
            session.window(key).unwrap().phase(),
            StreamPhase::Failed(CaptureFailure::IdentityMismatch)
        );
        assert_eq!(session.focused(), None);

        let replacement = window(10, 101, "com.apple.Safari");
        let ticket = session
            .rebind_window(key, replacement.clone(), stream(2))
            .unwrap();
        assert_eq!(
            ticket.previous_failure,
            Some(CaptureFailure::IdentityMismatch)
        );
        assert!(
            session
                .accept_frame(&header(&replacement, stream(2), 0, 1), 0)
                .is_accepted()
        );
    }

    /// Reconnect must not silently restart failed windows: their reason is
    /// reported for an explicit retry/rebind, while live windows restart and
    /// closed proxies stay closed.
    #[test]
    fn reconnect_reports_failed_windows_without_restarting_them() {
        let mut session = session();
        let failed = window(10, 100, "com.apple.Safari");
        let live = window(11, 101, "com.apple.Safari");
        let closed = window(12, 102, "com.apple.Terminal");
        let failed_key = session.bind_main_window(failed, stream(1)).unwrap();
        let live_key = session.bind_main_window(live, stream(2)).unwrap();
        let closed_key = session.bind_main_window(closed, stream(3)).unwrap();
        session
            .note_capture_failure(failed_key, CaptureFailure::PermissionDenied)
            .unwrap();
        session.close_proxy(closed_key).unwrap();

        let plan = session.reconnect().unwrap();
        assert_eq!(plan.restart.len(), 1);
        assert_eq!(plan.restart[0].window.window_id, live_key);
        assert_eq!(plan.retained, vec![closed_key]);
        assert_eq!(plan.failed.len(), 1);
        assert_eq!(plan.failed[0].window.window_id, failed_key);
        assert_eq!(plan.failed[0].failure, CaptureFailure::PermissionDenied);
        assert_eq!(
            session.window(failed_key).unwrap().phase(),
            StreamPhase::Failed(CaptureFailure::PermissionDenied)
        );

        session.mark_reconnected().unwrap();
        let ticket = session.retry_capture(failed_key, stream(4)).unwrap();
        assert_eq!(
            ticket.previous_failure,
            Some(CaptureFailure::PermissionDenied)
        );
    }

    /// A failed record does not consume a live stream slot; the window still
    /// exists for recovery, but another app can be opened meanwhile.
    #[test]
    fn failed_window_does_not_consume_a_live_stream_slot() {
        let mut session = session();
        let first = window(1, 10, "com.apple.Safari");
        let first_key = session.bind_main_window(first, stream(1)).unwrap();
        for index in 0..3 {
            let window = window(100 + index as u64, 20 + index as u32, "com.apple.Safari");
            session
                .bind_main_window(window, stream(10 + index as u64))
                .unwrap();
        }
        assert_eq!(session.active_stream_count(), MAX_ACTIVE_STREAMS);
        session
            .note_capture_failure(first_key, CaptureFailure::CaptureFailed)
            .unwrap();
        assert_eq!(session.active_stream_count(), MAX_ACTIVE_STREAMS - 1);
        let extra = window(999, 999, "com.apple.TextEdit");
        assert!(session.bind_main_window(extra, stream(99)).is_ok());
    }

    /// A late failure after the user closed the proxy is acknowledged but must
    /// not resurrect the window or overwrite the retained state.
    #[test]
    fn late_failure_after_close_is_not_recorded() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session.bind_main_window(safari, stream(1)).unwrap();
        session.close_proxy(key).unwrap();
        let outcome = session
            .note_capture_failure(key, CaptureFailure::CaptureFailed)
            .unwrap();
        assert!(!outcome.recorded);
        assert!(!outcome.released_input);
        assert_eq!(
            session.window(key).unwrap().phase(),
            StreamPhase::ProxyClosed
        );
    }

    /// Retrying or rebinding a normal window is a caller bug; the error must be
    /// explicit so the UI does not show a recovery dialog for a healthy stream.
    #[test]
    fn retry_rejects_non_failed_streams() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session.bind_main_window(safari, stream(1)).unwrap();
        assert_eq!(
            session.retry_capture(key, stream(2)).unwrap_err().code(),
            AppErrorCode::StreamNotFailed
        );
        assert_eq!(
            session
                .rebind_window(key, window(11, 101, "com.apple.Safari"), stream(2))
                .unwrap_err()
                .code(),
            AppErrorCode::StreamNotFailed
        );
    }

    /// Binding defines identity; it must not open the input gate before a frame.
    #[test]
    fn binding_waits_for_first_frame_without_input() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session.bind_main_window(safari.clone(), stream(1)).unwrap();
        let bound = session.window(key).unwrap();
        assert_eq!(bound.phase(), StreamPhase::AwaitingFirstFrame);
        assert!(!bound.first_frame_seen());
        assert!(session.focus(key).is_err());
        assert_eq!(
            session.route_input(key, session.generation()),
            InputDecision::Rejected(InputRejection::NotReady)
        );
    }

    /// A duplicate window id or stream id would make frame routing ambiguous;
    /// both are rejected before any mutation.
    #[test]
    fn duplicate_window_and_stream_ids_are_rejected() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        session.bind_main_window(safari.clone(), stream(1)).unwrap();
        assert_eq!(
            session
                .bind_main_window(safari, stream(2))
                .unwrap_err()
                .code(),
            AppErrorCode::DuplicateWindow
        );
        let terminal = window(11, 101, "com.apple.Terminal");
        assert_eq!(
            session
                .bind_main_window(terminal, stream(1))
                .unwrap_err()
                .code(),
            AppErrorCode::DuplicateStream
        );
    }

    /// Four streams is the hard budget; a fifth must be refused with an
    /// actionable message, not queued.
    #[test]
    fn fifth_active_stream_is_rejected() {
        let mut session = session();
        for index in 0..MAX_ACTIVE_STREAMS {
            let window = window(100 + index as u64, 200 + index as u32, "com.apple.Safari");
            session
                .bind_main_window(window, stream(index as u64 + 1))
                .unwrap();
        }
        let extra = window(999, 999, "com.apple.Safari");
        assert_eq!(
            session
                .bind_main_window(extra, stream(99))
                .unwrap_err()
                .code(),
            AppErrorCode::StreamLimit
        );
    }

    /// Closing a proxy frees a stream slot without losing the window record;
    /// reopening then fails only if the slot was not reused correctly.
    #[test]
    fn closing_proxy_frees_a_stream_slot() {
        let mut session = session();
        let first = window(1, 10, "com.apple.Safari");
        let key = session.bind_main_window(first, stream(1)).unwrap();
        session.close_proxy(key).unwrap();
        for index in 0..MAX_ACTIVE_STREAMS {
            let window = window(100 + index as u64, 200 + index as u32, "com.apple.Safari");
            session
                .bind_main_window(window, stream(10 + index as u64))
                .unwrap();
        }
        assert_eq!(session.active_stream_count(), MAX_ACTIVE_STREAMS);
        assert_eq!(session.len(), MAX_ACTIVE_STREAMS + 1);
    }

    /// A dialog must be attributed to the same bundle as its main window and
    /// must not be bound through `bind_main_window`.
    #[test]
    fn dialog_requires_matching_main_window() {
        let mut session = session();
        let parent = window(10, 100, "com.apple.Safari");
        let key = session.bind_main_window(parent, stream(1)).unwrap();
        let foreign = window(11, 101, "com.apple.Terminal");
        assert_eq!(
            session
                .bind_dialog(key, foreign, stream(2))
                .unwrap_err()
                .code(),
            AppErrorCode::DialogParentMismatch
        );
        let dialog = window(12, 100, "com.apple.Safari");
        let dialog_key = session.bind_dialog(key, dialog, stream(3)).unwrap();
        assert_eq!(
            session.window(dialog_key).unwrap().role(),
            WindowRole::Dialog
        );
        let second_dialog = window(13, 100, "com.apple.Safari");
        let second_key = session.bind_dialog(key, second_dialog, stream(4)).unwrap();
        assert_eq!(
            session.window(second_key).unwrap().role(),
            WindowRole::Dialog
        );
        assert_eq!(
            session
                .bind_dialog(999, window(14, 100, "com.apple.Safari"), stream(5))
                .unwrap_err()
                .code(),
            AppErrorCode::WindowNotFound
        );
        // A failed main window cannot adopt a new dialog: the dialog would
        // stream while its parent has no live proxy to anchor ownership.
        session
            .note_capture_failure(key, CaptureFailure::CaptureFailed)
            .unwrap();
        assert_eq!(
            session
                .bind_dialog(key, window(15, 100, "com.apple.Safari"), stream(6))
                .unwrap_err()
                .code(),
            AppErrorCode::StreamFailed
        );
    }

    /// The first accepted frame flips the gate exactly once; later frames are
    /// accepted without being reported as first frames.
    #[test]
    fn first_frame_flips_the_gate_once() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session.bind_main_window(safari.clone(), stream(1)).unwrap();
        let first = session.accept_frame(&header(&safari, stream(1), 0, 1), 0);
        assert_eq!(
            first,
            FrameDecision::Accepted(FrameAccepted {
                window: key,
                first_frame: true
            })
        );
        let second = session.accept_frame(&header(&safari, stream(1), 1, 1), 40_000);
        assert_eq!(
            second,
            FrameDecision::Accepted(FrameAccepted {
                window: key,
                first_frame: false
            })
        );
        assert_eq!(session.window(key).unwrap().phase(), StreamPhase::Streaming);
        assert_eq!(session.window(key).unwrap().last_sequence(), Some(1));
    }

    /// After reconnect the generation changes, so an in-flight old frame must be
    /// rejected even if it carries a matching stream and window.
    #[test]
    fn stale_generation_is_rejected_after_reconnect() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session.bind_main_window(safari.clone(), stream(1)).unwrap();
        session.accept_frame(&header(&safari, stream(1), 0, 1), 0);
        let plan = session.reconnect().unwrap();
        assert_eq!(plan.generation.get(), 2);
        assert!(!plan.released_input);
        assert_eq!(plan.restart.len(), 1);
        // During the reconnect handshake every frame is refused outright.
        assert_eq!(
            session.accept_frame(&header(&safari, stream(1), 1, 1), 10),
            FrameDecision::Rejected(FrameRejection::NotActive)
        );
        session.mark_reconnected().unwrap();
        // After the handshake an old-generation frame is specifically stale.
        assert_eq!(
            session.accept_frame(&header(&safari, stream(1), 1, 1), 15),
            FrameDecision::Rejected(FrameRejection::StaleGeneration {
                expected: Generation::new(2).unwrap(),
                received: Generation::new(1).unwrap()
            })
        );
        let fresh = session.accept_frame(&header(&safari, stream(1), 0, 2), 20);
        assert!(fresh.is_accepted());
        assert_eq!(session.window(key).unwrap().last_sequence(), Some(0));
    }

    /// A recycled window number owned by a different pid is a different window.
    /// Accepting it would show another app's content in this proxy.
    #[test]
    fn frame_from_another_pid_is_rejected() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        session.bind_main_window(safari.clone(), stream(1)).unwrap();
        let mut other = header(&safari, stream(1), 0, 1);
        other.owner_pid = 101;
        assert_eq!(
            session.accept_frame(&other, 0),
            FrameDecision::Rejected(FrameRejection::WindowMismatch)
        );
    }

    /// Duplicate or reordered sequences must be dropped; rendering them could
    /// show an older frame after a newer one.
    #[test]
    fn out_of_order_sequence_is_rejected() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        session.bind_main_window(safari.clone(), stream(1)).unwrap();
        session.accept_frame(&header(&safari, stream(1), 5, 1), 0);
        assert_eq!(
            session.accept_frame(&header(&safari, stream(1), 5, 1), 40_000),
            FrameDecision::Rejected(FrameRejection::OutOfOrder {
                last: 5,
                received: 5
            })
        );
    }

    /// The per-stream ledger is consulted before mutation. A throttled frame
    /// must not advance the sequence, or the next good frame would be dropped.
    #[test]
    fn throttled_frame_does_not_advance_sequence() {
        let budget = FrameBudget {
            max_fps: 1,
            ..FrameBudget::single_app()
        };
        let mut session = GuestAppSession::new(budget).unwrap();
        let safari = window(10, 100, "com.apple.Safari");
        session.bind_main_window(safari.clone(), stream(1)).unwrap();
        assert!(
            session
                .accept_frame(&header(&safari, stream(1), 0, 1), 0)
                .is_accepted()
        );
        let throttled = session.accept_frame(&header(&safari, stream(1), 1, 1), 10_000);
        assert_eq!(
            throttled,
            FrameDecision::Rejected(FrameRejection::Budget(ThrottleReason::TooFast))
        );
        assert_eq!(session.window(10).unwrap().last_sequence(), Some(0));
        assert!(
            session
                .accept_frame(&header(&safari, stream(1), 1, 1), 1_000_000)
                .is_accepted()
        );
    }

    /// Focus is exclusive: moving it must report the release so keys are not
    /// left logically held in the previous window.
    #[test]
    fn focus_moves_and_reports_previous_release() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let terminal = window(11, 101, "com.apple.Terminal");
        let safari_key = session.bind_main_window(safari.clone(), stream(1)).unwrap();
        let terminal_key = session
            .bind_main_window(terminal.clone(), stream(2))
            .unwrap();
        session.accept_frame(&header(&safari, stream(1), 0, 1), 0);
        session.accept_frame(&header(&terminal, stream(2), 0, 1), 0);
        let first = session.focus(safari_key).unwrap();
        assert!(!first.released_previous);
        let moved = session.focus(terminal_key).unwrap();
        assert_eq!(moved.previous, Some(safari_key));
        assert!(moved.released_previous);
        assert_eq!(
            session.route_input(safari_key, session.generation()),
            InputDecision::Rejected(InputRejection::NotFocused)
        );
        assert_eq!(
            session.route_input(terminal_key, session.generation()),
            InputDecision::Accepted
        );
    }

    /// Occlusion closes input immediately but keeps the stream and frames;
    /// restoring visibility lets the user focus again.
    #[test]
    fn occlusion_suspends_input_without_tearing_down_stream() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session.bind_main_window(safari.clone(), stream(1)).unwrap();
        session.accept_frame(&header(&safari, stream(1), 0, 1), 0);
        session.focus(key).unwrap();
        assert!(session.note_occlusion(key, true).unwrap());
        assert_eq!(session.focused(), None);
        assert_eq!(
            session.route_input(key, session.generation()),
            InputDecision::Rejected(InputRejection::Suspended)
        );
        assert!(
            session
                .accept_frame(&header(&safari, stream(1), 1, 1), 40_000)
                .is_accepted()
        );
        session.note_occlusion(key, false).unwrap();
        session.focus(key).unwrap();
        assert_eq!(
            session.route_input(key, session.generation()),
            InputDecision::Accepted
        );
    }

    /// Closing the proxy retains the guest record, clears focus and rejects
    /// further frames on the dead stream; it is not a guest app exit.
    #[test]
    fn close_proxy_retains_guest_window_and_releases_focus() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session.bind_main_window(safari.clone(), stream(1)).unwrap();
        session.accept_frame(&header(&safari, stream(1), 0, 1), 0);
        session.focus(key).unwrap();
        let close = session.close_proxy(key).unwrap();
        assert!(close.retained);
        assert!(close.released_input);
        assert_eq!(session.focused(), None);
        assert_eq!(session.len(), 1);
        assert_eq!(
            session.window(key).unwrap().phase(),
            StreamPhase::ProxyClosed
        );
        assert_eq!(
            session.accept_frame(&header(&safari, stream(1), 1, 1), 40_000),
            FrameDecision::Rejected(FrameRejection::ProxyClosed)
        );
        // Idempotent close must not report another release.
        assert!(!session.close_proxy(key).unwrap().released_input);
    }

    /// Reopening requires a fresh stream id, resets the first-frame gate and
    /// keeps the size record so the host window restores where it was.
    #[test]
    fn reopen_uses_new_stream_and_preserves_size() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session.bind_main_window(safari.clone(), stream(1)).unwrap();
        session
            .request_host_size(key, Size::new(900, 600).unwrap())
            .unwrap();
        session.accept_frame(&header(&safari, stream(1), 0, 1), 0);
        session.close_proxy(key).unwrap();
        assert_eq!(
            session.reopen_proxy(key, stream(1)).unwrap_err().code(),
            AppErrorCode::DuplicateStream
        );
        let ticket = session.reopen_proxy(key, stream(2)).unwrap();
        assert_eq!(ticket.stream_id, stream(2));
        assert_eq!(ticket.size, Some(Size::new(900, 600).unwrap()));
        assert_eq!(ticket.generation, session.generation());
        assert_eq!(
            session.window(key).unwrap().phase(),
            StreamPhase::AwaitingFirstFrame
        );
        assert!(!session.window(key).unwrap().first_frame_seen());
        // The old stream id is dead; the new one is live.
        assert_eq!(
            session.accept_frame(&header(&safari, stream(1), 1, 1), 40_000),
            FrameDecision::Rejected(FrameRejection::UnknownStream(stream(1)))
        );
        assert!(
            session
                .accept_frame(&header(&safari, stream(2), 0, 1), 40_000)
                .is_accepted()
        );
    }

    /// Reconnect retains every open window and reuses its stream id, but requires
    /// a new first frame; closed proxies stay closed so reconnect cannot
    /// resurrect a window the user deliberately closed.
    #[test]
    fn reconnect_keeps_windows_but_requires_new_first_frame() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let terminal = window(11, 101, "com.apple.Terminal");
        let safari_key = session.bind_main_window(safari.clone(), stream(1)).unwrap();
        let terminal_key = session
            .bind_main_window(terminal.clone(), stream(2))
            .unwrap();
        session.accept_frame(&header(&safari, stream(1), 0, 1), 0);
        session.accept_frame(&header(&terminal, stream(2), 0, 1), 0);
        session.focus(safari_key).unwrap();
        session.close_proxy(terminal_key).unwrap();

        let disconnect_released = session.on_disconnect();
        assert!(disconnect_released);
        assert_eq!(session.state(), SessionState::Reconnecting);
        assert_eq!(session.focused(), None);

        let plan = session.reconnect().unwrap();
        assert_eq!(plan.restart.len(), 1);
        assert_eq!(plan.restart[0].window.window_id, safari_key);
        assert_eq!(plan.retained, vec![terminal_key]);
        assert_eq!(plan.generation.get(), 2);
        assert_eq!(session.len(), 2);

        session.mark_reconnected().unwrap();
        assert_eq!(session.state(), SessionState::Active);
        assert!(!session.window(safari_key).unwrap().first_frame_seen());
        assert!(
            session
                .accept_frame(&header(&safari, stream(1), 0, 2), 0)
                .is_accepted()
        );
        assert_eq!(
            session.accept_frame(&header(&terminal, stream(2), 0, 2), 0),
            FrameDecision::Rejected(FrameRejection::ProxyClosed)
        );
    }

    /// Frames and input before `mark_reconnected` are refused; this closes the
    /// race where a fast helper sends a frame mid-handshake.
    #[test]
    fn frames_require_active_session_during_reconnect() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        session.bind_main_window(safari.clone(), stream(1)).unwrap();
        session.reconnect().unwrap();
        assert_eq!(
            session.accept_frame(&header(&safari, stream(1), 0, 2), 0),
            FrameDecision::Rejected(FrameRejection::NotActive)
        );
        assert_eq!(
            session.route_input(10, session.generation()),
            InputDecision::Rejected(InputRejection::NotActive)
        );
    }

    /// Closing every proxy keeps all records and clears focus; this is the host
    /// window exit path, not a guest shutdown.
    #[test]
    fn close_all_proxies_retains_records() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let terminal = window(11, 101, "com.apple.Terminal");
        session.bind_main_window(safari, stream(1)).unwrap();
        session.bind_main_window(terminal, stream(2)).unwrap();
        let closed = session.close_all_proxies();
        assert_eq!(closed, vec![10, 11]);
        assert_eq!(session.len(), 2);
        assert_eq!(session.active_stream_count(), 0);
        assert!(
            session
                .windows()
                .all(|(_, stream)| stream.phase() == StreamPhase::ProxyClosed)
        );
    }

    /// The size ledger respects a later guest resize over an earlier host
    /// request, then lets a new host resize win again.
    #[test]
    fn size_ledger_lets_the_latest_explicit_change_win() {
        let mut ledger = SizeLedger::new();
        assert_eq!(ledger.effective(), None);
        assert_eq!(
            ledger.request_host(Size::new(800, 600).unwrap()),
            Some(Size::new(800, 600).unwrap())
        );
        assert_eq!(
            ledger.observe_guest(Size::new(1000, 700).unwrap()),
            Some(Size::new(1000, 700).unwrap())
        );
        assert_eq!(ledger.effective(), Some(Size::new(1000, 700).unwrap()));
        assert_eq!(
            ledger.request_host(Size::new(700, 500).unwrap()),
            Some(Size::new(700, 500).unwrap())
        );
    }

    /// A guest resize while the proxy is closed is still recorded; reopening
    /// must restore the latest window size, not the size at close time.
    #[test]
    fn guest_resize_is_tracked_while_retained() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session.bind_main_window(safari, stream(1)).unwrap();
        session.close_proxy(key).unwrap();
        session
            .observe_guest_size(key, Size::new(1200, 800).unwrap())
            .unwrap();
        let ticket = session.reopen_proxy(key, stream(2)).unwrap();
        assert_eq!(ticket.size, Some(Size::new(1200, 800).unwrap()));
    }

    /// Input routing requires the exact generation; a delayed event from before
    /// reconnect must not apply to the new session.
    #[test]
    fn input_requires_current_generation() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let key = session.bind_main_window(safari.clone(), stream(1)).unwrap();
        session.accept_frame(&header(&safari, stream(1), 0, 1), 0);
        session.focus(key).unwrap();
        assert_eq!(
            session.route_input(key, Generation::new(1).unwrap()),
            InputDecision::Accepted
        );
        session.reconnect().unwrap();
        session.mark_reconnected().unwrap();
        assert_eq!(
            session.route_input(key, Generation::new(1).unwrap()),
            InputDecision::Rejected(InputRejection::StaleGeneration)
        );
    }

    /// The session budget must be validated at construction, not at first frame.
    #[test]
    fn invalid_budget_is_rejected_at_construction() {
        let mut budget = FrameBudget::single_app();
        budget.max_fps = 0;
        let error = GuestAppSession::new(budget).unwrap_err();
        assert_eq!(error.code(), AppErrorCode::InvalidSize);
    }

    /// Diagnostic counters are per stream; a frame admitted for one window must
    /// not count against another window's ledger.
    #[test]
    fn frame_counters_are_per_stream() {
        let mut session = session();
        let safari = window(10, 100, "com.apple.Safari");
        let terminal = window(11, 101, "com.apple.Terminal");
        let safari_key = session.bind_main_window(safari.clone(), stream(1)).unwrap();
        let terminal_key = session
            .bind_main_window(terminal.clone(), stream(2))
            .unwrap();
        assert!(
            session
                .accept_frame(&header(&safari, stream(1), 0, 1), 0)
                .is_accepted()
        );
        assert_eq!(session.window(safari_key).unwrap().accepted_frames(), 1);
        assert_eq!(session.window(terminal_key).unwrap().accepted_frames(), 0);
        assert_eq!(
            session.window(terminal_key).unwrap().phase(),
            StreamPhase::AwaitingFirstFrame
        );
    }

    /// Every accepted frame must be representable: the test uses a real ledger
    /// admission so a change to budget semantics fails here loudly.
    #[test]
    fn budget_admission_matches_session_decision() {
        let budget = FrameBudget::single_app();
        let mut ledger = BudgetLedger::new(budget);
        let bytes = 8 * 4 * 4;
        assert_eq!(ledger.admit(bytes, 0), FrameAdmission::Accepted);
        assert_eq!(
            ledger.admit(bytes, 1),
            FrameAdmission::Rejected(ThrottleReason::TooFast)
        );
    }
}
