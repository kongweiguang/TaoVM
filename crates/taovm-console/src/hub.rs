// @author kongweiguang
//!
//! 控制台门面：界面与 P09 监督线程之间唯一的有界队列。
//!
//! 为什么必须存在这一层：QMP 会话由监督线程独占，界面不能直接持有它；而桌面
//! 窗口需要连续取帧、发送输入、失焦释放与用户接管。门面把“最新帧”固定为 1 帧，
//! 把控制请求限制在很小队列内，并用条件变量唤醒监督线程，因此既不会建立第二路
//! QMP，也不会因为界面刷新慢而堆积帧或输入。
//!
//! 失败语义：
//! - 请求超时只表示“执行线程没有在时限内确认”；已开始发送的输入可能已经生效，
//!   调用方不得自动重放；
//! - 会话代次不匹配、会话结束、通道断开都单独编码，界面据此重开/重试；
//! - 关闭窗口只调用 `detach`，不会发送 `quit`，也不会请求停止安装任务。

use crate::channel::Channel;
use crate::core::{ConsoleCore, ConsoleOptions, Control, ControlReport};
use crate::error::{ConsoleError, HubFail, Result};
use crate::frame::{Frame, FrameMarker};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// 进程内单调会话代次。为什么不用每个 Hub 从 1 开始：新安装任务会新建 Hub，
/// 旧窗口/旧回调若只比较 Hub 内的 1，就会把上一轮画面当成新会话。进程内单调
/// 让“重开任务”也必然得到更大的代次，旧帧与旧回调可被明确拒绝。
static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

/// 单帧刷新间隔。20 ms 的 QMP `screendump` 路径在真实引擎上可能更慢；
/// 200 ms 足以覆盖设置助理的交互反馈，也把 CPU/磁盘临时文件控制在 5 帧/秒。
pub const CAPTURE_INTERVAL: Duration = Duration::from_millis(200);
/// 待处理控制队列上限。界面只允许一个请求在途；上限是防止错误实现刷屏。
pub const MAX_PENDING_CONTROLS: usize = 16;
/// 每次唤醒最多处理的控制数，避免一个坏客户端长期占住监督线程。
pub const MAX_CONTROLS_PER_TICK: usize = 4;

/// 一次门面错误的结构化快照；不含输入正文。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorInfo {
    /// 稳定错误码。
    pub code: String,
    /// 细节说明。
    pub detail: String,
    /// 请求是否可能在失败前已经写出；`true` 时调用方不得自动重放。
    pub ambiguous: bool,
}

impl ErrorInfo {
    /// 从控制台错误提取；正文只保留 Display，不额外携带像素/输入。
    fn from_error(error: &ConsoleError) -> Self {
        ErrorInfo {
            code: error.code().to_owned(),
            detail: error.to_string(),
            // Hub::Busy 既可能是队列满（未发送），也可能是等待回包超时（可
            // 能已发送）；按更保守的“可能已生效”呈现，避免调用方自动重放。
            ambiguous: error.is_ambiguous()
                || matches!(
                    error,
                    ConsoleError::Hub {
                        kind: HubFail::Busy,
                        ..
                    }
                ),
        }
    }
}

/// 门面状态快照。界面只读这一份；像素通过 [`ConsoleHub::wait_frame`] 单独取。
#[derive(Debug, Clone, PartialEq)]
pub struct HubStatus {
    /// 当前会话代次；进程内单调递增，0 表示尚未有过会话。
    pub session: u64,
    /// 当前是否有可用的 QMP 控制台。
    pub attached: bool,
    /// 阶段标签（恢复/首次启动/设置助理/已就绪）。
    pub phase: String,
    /// 最新帧标记。
    pub frame: Option<FrameMarker>,
    /// 是否支持绝对指针。
    pub absolute_pointer: bool,
    /// 当前指针设备名。
    pub pointer_device: Option<String>,
    /// 是否有窗口在观察。
    pub watching: bool,
    /// 本地窗口的视口（窗口逻辑像素）。
    pub viewport: Option<(f64, f64)>,
    /// AI 的视口（捕获帧像素）。与 `viewport` 各自独立。
    pub ai_viewport: Option<(f64, f64)>,
    /// 控制台窗口是否持有焦点（只影响本地输入）。
    pub focus_owned: bool,
    /// 是否有本地窗口在观察/操作（与无窗口 AI 控制明确区分）。
    pub local_window: bool,
    /// AI 是否持有写入权。
    pub ai_authority: bool,
    /// 当前 AI 授权世代；0 表示不持权。过期的释放带旧世代，不会生效。
    pub ai_grant: u64,
    /// AI 现在是否真的可以写入（持权且用户未接管）。
    pub ai_write_allowed: bool,
    /// 用户是否已接管。
    pub taken_over: bool,
    /// 是否已请求停止安装任务（P09 取消路径）。
    pub stop_requested: bool,
    /// 是否已发送正常关机请求。
    pub power_down_sent: bool,
    /// 是否已发送复位请求。
    pub reset_sent: bool,
    /// 会话结束原因；`None` 表示仍连接或尚未开始。
    pub ended: Option<String>,
    /// 最近一次失败。
    pub last_error: Option<ErrorInfo>,
    /// 能力/降级说明。
    pub notes: Vec<String>,
}

impl HubStatus {
    /// 空状态；用于“没有活动控制台”的明确展示。
    pub fn absent(reason: &str) -> Self {
        HubStatus {
            session: 0,
            attached: false,
            phase: "未连接".to_owned(),
            frame: None,
            absolute_pointer: false,
            pointer_device: None,
            watching: false,
            viewport: None,
            ai_viewport: None,
            focus_owned: false,
            local_window: false,
            ai_authority: false,
            ai_grant: 0,
            ai_write_allowed: false,
            taken_over: false,
            stop_requested: false,
            power_down_sent: false,
            reset_sent: false,
            ended: Some(reason.to_owned()),
            last_error: None,
            notes: Vec::new(),
        }
    }
}

struct Pending {
    control: Control,
    reply: SyncSender<Result<ControlReport>>,
    cancelled: Arc<AtomicBool>,
}

struct HubState {
    core: Option<ConsoleCore>,
    session: u64,
    phase: String,
    watching: bool,
    capture_wanted: bool,
    last_capture: Option<Instant>,
    frame: Option<Frame>,
    pending: VecDeque<Pending>,
    stop_requested: bool,
    power_down_sent: bool,
    reset_sent: bool,
    ended: Option<String>,
    last_error: Option<ErrorInfo>,
    notes: Vec<String>,
}

/// 控制台门面。跨线程共享；所有状态都在同一个互斥锁内。
pub struct ConsoleHub {
    state: Mutex<HubState>,
    work: Condvar,
    /// 关闭窗口的 detach 请求。放在原子量里，避免等待监督线程正持有的
    /// `state` 锁（取帧/写盘期间可能长达 QMP 命令超时）。
    detach_requested: AtomicBool,
    detach_session: AtomicU64,
}

impl Default for ConsoleHub {
    /// 空门面；每次恢复/首次启动阶段由监督线程建立新会话。
    fn default() -> Self {
        Self::new()
    }
}

impl ConsoleHub {
    /// 新建空门面。
    pub fn new() -> Self {
        ConsoleHub {
            state: Mutex::new(HubState {
                core: None,
                session: 0,
                phase: "未连接".to_owned(),
                watching: false,
                capture_wanted: false,
                last_capture: None,
                frame: None,
                pending: VecDeque::new(),
                stop_requested: false,
                power_down_sent: false,
                reset_sent: false,
                ended: None,
                last_error: None,
                notes: Vec::new(),
            }),
            work: Condvar::new(),
            detach_requested: AtomicBool::new(false),
            detach_session: AtomicU64::new(0),
        }
    }

    /// 建立新会话。会话代次递增；旧帧、旧坐标与旧输入账本不会跨代次复用。
    ///
    /// 调用方必须已经取得唯一 QMP 通道；本函数只探测 `query-mice`，不握手、
    /// 不重连。若上一会话尚未结束，返回 `Busy`，避免静默覆盖一个仍在运行的
    /// 控制台。
    pub fn begin_session(
        &self,
        phase: &str,
        channel: &mut dyn Channel,
        options: ConsoleOptions,
    ) -> Result<u64> {
        let next_session = {
            let state = self.lock();
            if state.core.is_some() {
                return Err(ConsoleError::hub(
                    HubFail::Busy,
                    "previous console session is still attached",
                ));
            }
            NEXT_SESSION.fetch_add(1, Ordering::Relaxed).max(1)
        };
        let mut core = ConsoleCore::attach(next_session, options)?;
        let pointer = core.query_pointer(channel);
        let (pointer_error, pointer_note) = match pointer {
            Ok(mice) if mice.absolute => (None, None),
            Ok(mice) => (
                None,
                Some(format!(
                    "引擎报告指针为相对设备（{}）；仅键盘输入可用",
                    mice.current.unwrap_or_else(|| "未命名".to_owned())
                )),
            ),
            Err(error) => (
                Some(ErrorInfo::from_error(&error)),
                Some("未能确认绝对指针能力；界面按仅键盘处理".to_owned()),
            ),
        };
        let mut state = self.lock();
        state.core = Some(core);
        state.session = next_session;
        state.phase = phase.to_owned();
        state.frame = None;
        state.capture_wanted = false;
        state.last_capture = None;
        state.ended = None;
        self.detach_requested.store(false, Ordering::Relaxed);
        self.detach_session.store(0, Ordering::Relaxed);
        state.last_error = pointer_error;
        state.power_down_sent = false;
        state.reset_sent = false;
        state.notes.clear();
        if let Some(note) = pointer_note {
            push_note(&mut state.notes, &note);
        }
        push_note(
            &mut state.notes,
            "画面来自 QMP screendump 单帧；与托管 vGPU 桌面是否一致尚未验证",
        );
        self.work.notify_all();
        Ok(next_session)
    }

    /// 结束当前会话。保留最近一帧供界面显示“最后的画面”，但不允许再用它输入。
    pub fn end_session(&self, reason: &str) {
        let mut state = self.lock();
        state.core = None;
        state.frame = None;
        state.watching = false;
        state.capture_wanted = false;
        state.last_capture = None;
        state.ended = Some(reason.to_owned());
        self.detach_requested.store(false, Ordering::Relaxed);
        self.detach_session.store(0, Ordering::Relaxed);
        while let Some(pending) = state.pending.pop_front() {
            let _ = pending.reply.send(Err(ConsoleError::hub(
                HubFail::Ended,
                format!("console session ended: {reason}"),
            )));
        }
        self.work.notify_all();
    }

    /// 更新阶段标签；不改变连接状态。
    pub fn set_phase(&self, phase: &str) {
        let mut state = self.lock();
        state.phase = phase.to_owned();
        self.work.notify_all();
    }

    /// 记录一条说明（有界、去重）。
    pub fn note(&self, note: &str) {
        let mut state = self.lock();
        push_note(&mut state.notes, note);
    }

    /// 记录一次可展示的失败。用于“通道存在但控制台无法接入”等不结束
    /// 会话的场景；界面应显示原因并允许重试，而不是一直停在“等待连接”。
    pub fn record_error(&self, code: impl Into<String>, detail: impl Into<String>) {
        let mut state = self.lock();
        let detail = detail.into();
        push_note(&mut state.notes, &detail);
        state.last_error = Some(ErrorInfo {
            code: code.into(),
            detail,
            ambiguous: false,
        });
        self.work.notify_all();
    }

    /// 窗口开始观察。幂等；关闭窗口必须调用 [`Self::detach`]。
    pub fn watch(&self, session: u64) -> Result<()> {
        let mut state = self.lock();
        require_session(&state, session)?;
        // 新窗口重新观察同一会话时，旧的“关闭请求”不得把它关掉；关闭动作
        // 只对发起它的观察者生效。
        if self.detach_session.load(Ordering::Relaxed) == session {
            self.detach_requested.store(false, Ordering::Relaxed);
            self.detach_session.store(0, Ordering::Relaxed);
        }
        state.watching = true;
        state.capture_wanted = true;
        self.work.notify_all();
        Ok(())
    }

    /// 窗口关闭：停止观察并排一次释放，**不停止虚拟机**。
    ///
    /// 这里只写原子量并唤醒监督线程，绝不等待 `state` 锁：取帧/QMP 命令最长
    /// 5 s，窗口关闭不能因此卡住。真正的清队列与释放由监督线程下一次 `serve`
    /// 完成；即使窗口先销毁，这些动作也只影响控制台，不发送 `quit`。
    pub fn detach(&self, session: u64) {
        self.detach_session.store(session, Ordering::Relaxed);
        self.detach_requested.store(true, Ordering::Relaxed);
        self.work.notify_all();
    }

    /// 读取状态快照。
    pub fn status(&self) -> HubStatus {
        let state = self.lock();
        let core = state.core.as_ref();
        let snapshot = core.map(ConsoleCore::snapshot);
        let mut notes = state.notes.clone();
        if let Some(snapshot) = &snapshot {
            for note in &snapshot.notes {
                push_note(&mut notes, note);
            }
        }
        HubStatus {
            session: state.session,
            attached: core.is_some(),
            phase: state.phase.clone(),
            frame: snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.frame.clone()),
            absolute_pointer: snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot.mice.as_ref().is_some_and(|m| m.absolute)),
            pointer_device: snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.mice.as_ref())
                .and_then(|mice| mice.current.clone()),
            watching: state.watching,
            viewport: snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.viewport)
                .map(|viewport| (viewport.width, viewport.height)),
            ai_viewport: snapshot
                .as_ref()
                .and_then(|snapshot| snapshot.ai_viewport)
                .map(|viewport| (viewport.width, viewport.height)),
            focus_owned: snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot.focus_owned),
            local_window: snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot.local_window),
            ai_authority: snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot.ai_authority),
            ai_grant: snapshot.as_ref().map_or(0, |snapshot| snapshot.ai_grant),
            ai_write_allowed: snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot.ai_write_allowed),
            taken_over: snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot.taken_over),
            stop_requested: state.stop_requested,
            power_down_sent: state.power_down_sent,
            reset_sent: state.reset_sent,
            ended: state.ended.clone(),
            last_error: state.last_error.clone(),
            notes,
        }
    }

    /// 等待新帧。`after_seq` 是界面已经渲染的帧序号；只返回更新的一帧。
    ///
    /// 超时返回 `Ok(None)`，界面显示“暂无画面/正在重试”，不把超时当成会话
    /// 结束。每次等待都会请求监督线程采集下一帧，但帧预算仍只有 1 帧。
    pub fn wait_frame(
        &self,
        session: u64,
        after_seq: u64,
        timeout: Duration,
    ) -> Result<Option<Frame>> {
        let deadline = Instant::now() + timeout;
        let mut state = self.lock();
        require_session(&state, session)?;
        if state.core.is_none() {
            return Err(ConsoleError::hub(
                HubFail::Ended,
                state
                    .ended
                    .clone()
                    .unwrap_or_else(|| "console session has ended".to_owned()),
            ));
        }
        if let Some(frame) = &state.frame
            && frame.marker.seq > after_seq
        {
            return Ok(Some(frame.clone()));
        }
        state.capture_wanted = true;
        self.work.notify_all();
        loop {
            if let Some(frame) = &state.frame
                && frame.marker.seq > after_seq
            {
                return Ok(Some(frame.clone()));
            }
            if state.core.is_none() {
                return Err(ConsoleError::hub(
                    HubFail::Ended,
                    state
                        .ended
                        .clone()
                        .unwrap_or_else(|| "console session has ended".to_owned()),
                ));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let (next, _) = self
                .work
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
        }
    }

    /// 提交一条控制命令并等待执行线程确认。
    ///
    /// 超时不是“没执行”：命令可能已经在 QMP 中写出。返回的错误带
    /// `ambiguous=true`，调用方不得自动重放，只能重新截图/重新聚焦后再操作。
    pub fn submit(
        &self,
        session: u64,
        control: Control,
        timeout: Duration,
    ) -> Result<ControlReport> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let (reply, receiver) = sync_channel(1);
        {
            let mut state = self.lock();
            require_session(&state, session)?;
            if state.core.is_none() {
                return Err(ConsoleError::hub(
                    HubFail::Ended,
                    state
                        .ended
                        .clone()
                        .unwrap_or_else(|| "console session has ended".to_owned()),
                ));
            }
            if state.pending.len() >= MAX_PENDING_CONTROLS {
                return Err(ConsoleError::hub(
                    HubFail::Busy,
                    "console control queue is full; coalesce pointer moves and retry",
                ));
            }
            // 没有观察者时不允许积压控制：窗口刚关闭或尚未取第一帧时，
            // 排队输入没有合法帧可绑定，也只会在后续造成误投。
            if !state.watching {
                return Err(ConsoleError::hub(
                    HubFail::NotAttached,
                    "console is not being observed; request a frame before sending input",
                ));
            }
            state.pending.push_back(Pending {
                control,
                reply,
                cancelled: cancelled.clone(),
            });
            self.work.notify_all();
        }
        match receiver.recv_timeout(timeout) {
            Ok(result) => result,
            Err(_) => {
                cancelled.store(true, Ordering::Relaxed);
                Err(ConsoleError::hub(
                    HubFail::Busy,
                    "console did not acknowledge within the deadline; the command may have been sent",
                ))
            }
        }
    }

    /// 用户显式请求停止安装任务时记录状态（真正的取消令牌由 Manager 触发）。
    pub fn note_stop_requested(&self) {
        let mut state = self.lock();
        state.stop_requested = true;
        push_note(
            &mut state.notes,
            "已请求停止；等待 P09 写回进程退出与阶段状态",
        );
        self.work.notify_all();
    }

    /// 监督线程服务一次：按间隔采集最新帧，再串行应用少量控制命令。
    ///
    /// 返回值只表示本次是否有工作；调用方仍应在 `wait_for_work` 上阻塞，
    /// 不能改成忙轮询。
    pub fn serve(&self, channel: &mut dyn Channel, now: Instant) -> bool {
        let mut did_work = false;
        let mut state = self.lock();
        if state.core.is_none() {
            drain_pending_ended(&mut state);
            let _ = self.take_detach_for(&mut state, channel);
            return false;
        }
        if self.take_detach_for(&mut state, channel) {
            self.work.notify_all();
            return true;
        }
        let capture_due = state.watching
            && state.capture_wanted
            && state.pending.is_empty()
            && state
                .last_capture
                .is_none_or(|last| now.duration_since(last) >= CAPTURE_INTERVAL);
        if capture_due {
            did_work = true;
            let result = {
                let core = state.core.as_mut().expect("core checked");
                core.capture(channel)
            };
            state.last_capture = Some(now);
            state.capture_wanted = false;
            match result {
                Ok(_) => {
                    let core = state.core.as_ref().expect("core checked");
                    state.frame = core.latest_frame();
                    state.last_error = None;
                }
                Err(error) => {
                    state.last_error = Some(ErrorInfo::from_error(&error));
                    if error.is_session_dead() {
                        state.core = None;
                        state.frame = None;
                        state.ended = Some("QMP 通道已断开；控制台不能再发送输入".to_owned());
                        drain_pending_ended(&mut state);
                    }
                }
            }
        }
        // 取帧期间窗口可能已经关闭；在发送任何排队输入前处理 detach。
        if self.take_detach_for(&mut state, channel) {
            self.work.notify_all();
            return true;
        }
        for _ in 0..MAX_CONTROLS_PER_TICK {
            let Some(pending) = state.pending.pop_front() else {
                break;
            };
            if pending.cancelled.load(Ordering::Relaxed) {
                continue;
            }
            did_work = true;
            if state.core.is_none() {
                let _ = pending.reply.send(Err(ConsoleError::hub(
                    HubFail::Ended,
                    "console session has ended",
                )));
                continue;
            }
            let result = {
                let core = state.core.as_mut().expect("core checked");
                core.apply(channel, pending.control.clone())
            };
            match result {
                Ok(report) => {
                    if report.power_down_sent {
                        state.power_down_sent = true;
                    }
                    if report.reset_sent {
                        state.reset_sent = true;
                    }
                    let _ = pending.reply.send(Ok(report));
                }
                Err(error) => {
                    if error.is_session_dead() {
                        state.core = None;
                        state.frame = None;
                        state.ended = Some("QMP 通道已断开；控制台不能再发送输入".to_owned());
                        drain_pending_ended(&mut state);
                    }
                    state.last_error = Some(ErrorInfo::from_error(&error));
                    let _ = pending.reply.send(Err(error));
                }
            }
        }
        if did_work {
            self.work.notify_all();
        }
        did_work
    }

    /// 阻塞到有请求、有一帧待采或超时。用于替代监督循环里的 `sleep`，避免
    /// 为了低延迟输入改成忙轮询。
    pub fn wait_for_work(&self, timeout: Duration) {
        let state = self.lock();
        if !state.pending.is_empty() {
            return;
        }
        if state.watching && state.capture_wanted {
            // 采集间隔未到时要睡到下一帧窗口，而不是立即返回形成忙轮询。
            if let Some(last) = state.last_capture {
                let due = last + CAPTURE_INTERVAL;
                let now = Instant::now();
                if now < due {
                    let _ = self
                        .work
                        .wait_timeout(state, due - now)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    return;
                }
            }
            return;
        }
        let _ = self
            .work
            .wait_timeout(state, timeout.max(Duration::from_millis(1)))
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HubState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 在监督线程里消费一次 detach。它不等待取帧，只在拿到状态锁后清空
    /// 观察与排队输入，并释放仍按住的键；不发送 quit、不取消安装。
    fn take_detach_for(&self, state: &mut HubState, channel: &mut dyn Channel) -> bool {
        let requested = self.detach_requested.load(Ordering::Relaxed);
        let session = self.detach_session.load(Ordering::Relaxed);
        if !requested || state.session != session {
            return false;
        }
        self.detach_requested.store(false, Ordering::Relaxed);
        state.watching = false;
        state.capture_wanted = false;
        while let Some(pending) = state.pending.pop_front() {
            let _ = pending.reply.send(Err(ConsoleError::hub(
                HubFail::Cancelled,
                "window detached; queued input was discarded",
            )));
        }
        if let Some(core) = state.core.as_mut() {
            let _ = core.release_all(channel);
            core.close_local_window();
        }
        push_note(&mut state.notes, "窗口已关闭观察；未停止虚拟机");
        true
    }
}

fn require_session(state: &HubState, session: u64) -> Result<()> {
    if state.session != session {
        return Err(ConsoleError::hub(
            HubFail::StaleSession,
            format!(
                "console session {session} is not the current generation {}",
                state.session
            ),
        ));
    }
    Ok(())
}

fn drain_pending_ended(state: &mut HubState) {
    while let Some(pending) = state.pending.pop_front() {
        let _ = pending.reply.send(Err(ConsoleError::hub(
            HubFail::Ended,
            state
                .ended
                .clone()
                .unwrap_or_else(|| "console session has ended".to_owned()),
        )));
    }
}

fn push_note(notes: &mut Vec<String>, note: &str) {
    const MAX_NOTES: usize = 8;
    if notes.iter().any(|existing| existing == note) {
        return;
    }
    if notes.len() >= MAX_NOTES {
        notes.remove(0);
    }
    notes.push(note.to_owned());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::MiceReport;
    use crate::error::QmpFail;
    use crate::geometry::{Viewport, ViewportPoint};
    use serde_json::{Value, json};

    struct TestChannel {
        usable: bool,
        mice: MiceReport,
        ppm: Vec<u8>,
        events: Vec<Value>,
    }

    impl TestChannel {
        fn new(width: u32, height: u32) -> Self {
            let mut ppm = format!("P6\n{width} {height}\n255\n").into_bytes();
            ppm.extend(std::iter::repeat_n(3u8, (width * height * 3) as usize));
            TestChannel {
                usable: true,
                mice: MiceReport {
                    current: Some("tablet".to_owned()),
                    absolute: true,
                },
                ppm,
                events: Vec::new(),
            }
        }
    }

    impl Channel for TestChannel {
        fn execute(&mut self, command: &str, arguments: Option<Value>) -> Result<Value> {
            if !self.usable {
                return Err(ConsoleError::qmp(
                    "command",
                    QmpFail::NotSent,
                    Some(command),
                    None,
                    "closed",
                ));
            }
            match command {
                "query-mice" => Ok(json!({
                    "mice": [{
                        "name": self.mice.current,
                        "index": 0,
                        "current": true,
                        "absolute": self.mice.absolute,
                    }]
                })),
                "screendump" => {
                    let path = arguments
                        .and_then(|value| value.get("filename").cloned())
                        .and_then(|value| value.as_str().map(str::to_owned))
                        .expect("filename");
                    std::fs::write(path, &self.ppm)
                        .map_err(|err| ConsoleError::io("test screendump", &err))?;
                    Ok(json!({}))
                }
                "input-send-event" => {
                    if let Some(events) = arguments
                        .and_then(|value| value.get("events").cloned())
                        .and_then(|value| value.as_array().cloned())
                    {
                        self.events.extend(events);
                    }
                    Ok(json!({}))
                }
                "system_powerdown" => Ok(json!({})),
                "system_reset" => Ok(json!({})),
                other => Err(ConsoleError::qmp(
                    "command",
                    QmpFail::CommandRejected,
                    Some(other),
                    None,
                    "unsupported",
                )),
            }
        }

        fn is_usable(&self) -> bool {
            self.usable
        }
    }

    fn options(root: &std::path::Path) -> ConsoleOptions {
        ConsoleOptions {
            screendump_root: root.join("frames"),
            screenshot_root: root.join("shots"),
            ..ConsoleOptions::default()
        }
    }

    /// 新会话递增代次，旧会话的帧请求被拒绝；关闭观察不会被当成停止。
    #[test]
    fn session_generation_and_detach_are_explicit() {
        let root = std::env::temp_dir().join(format!("taovm-hub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(32, 24);
        let session = hub
            .begin_session("设置助理", &mut channel, options(&root))
            .expect("begin");
        assert!(session >= 1);
        let err = hub
            .wait_frame(session + 1, 0, Duration::from_millis(10))
            .expect_err("stale session");
        assert_eq!(err.code(), "console_stale_session");
        hub.watch(session).expect("watch");
        // detach 本身只写原子量；监督线程下一次 serve 才清观察/释放。
        hub.detach(session);
        hub.serve(&mut channel, Instant::now());
        assert!(!hub.status().watching);
        assert!(hub.status().attached, "detach must not end the VM session");
        hub.end_session("phase ended");
        assert!(!hub.status().attached);
        assert!(hub.status().ended.is_some());
    }

    /// 帧只保留最新一帧，等待者拿到新序号；控制请求按顺序执行。
    #[test]
    fn serve_publishes_one_latest_frame_and_applies_controls() {
        let root = std::env::temp_dir().join(format!("taovm-hub-frame-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(32, 24);
        let session = hub
            .begin_session("首次启动", &mut channel, options(&root))
            .expect("begin");
        hub.watch(session).expect("watch");
        let _ = hub.wait_frame(session, 0, Duration::from_millis(10));
        assert!(hub.serve(&mut channel, Instant::now() + CAPTURE_INTERVAL));
        let frame = hub
            .wait_frame(session, 0, Duration::from_millis(50))
            .expect("frame")
            .expect("some frame");
        assert_eq!(frame.marker.session, session);
        assert_eq!(frame.marker.seq, 1);
        // 旧帧序号不再返回；新帧才返回。
        assert!(
            hub.wait_frame(session, 1, Duration::from_millis(5))
                .expect("wait")
                .is_none()
        );

        let report = std::thread::scope(|scope| {
            let submit = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::SetViewport {
                        width: 32.0,
                        height: 24.0,
                    },
                    Duration::from_secs(1),
                )
            });
            wait_for_pending(&hub);
            hub.serve(&mut channel, Instant::now());
            submit.join().expect("submit thread")
        })
        .expect("viewport");
        assert_eq!(
            report.viewport,
            Some(Viewport::new(32.0, 24.0).expect("viewport"))
        );
        assert_eq!(hub.status().viewport, Some((32.0, 24.0)));

        let pointer = std::thread::scope(|scope| {
            let submit = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::PointerMove {
                        frame: frame.marker.id(),
                        at: ViewportPoint { x: 10.0, y: 10.0 },
                    },
                    Duration::from_secs(1),
                )
            });
            wait_for_pending(&hub);
            hub.serve(&mut channel, Instant::now());
            submit.join().expect("submit thread")
        });
        // 焦点未建立：请求必须在服务线程拒绝，且不发事件。
        assert_eq!(receiver_code(pointer), Some("input_focus_lost".to_owned()));
        assert!(channel.events.is_empty());
    }

    fn receiver_code(result: std::result::Result<ControlReport, ConsoleError>) -> Option<String> {
        match result {
            Ok(_) => None,
            Err(error) => Some(error.code().to_owned()),
        }
    }

    fn wait_for_pending(hub: &ConsoleHub) {
        let deadline = Instant::now() + Duration::from_secs(1);
        while hub.lock().pending.is_empty() {
            assert!(Instant::now() < deadline, "submit did not enqueue");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// 超时请求被标记取消；服务线程不会在之后执行它。
    #[test]
    fn timed_out_submission_is_cancelled_before_execution() {
        let root = std::env::temp_dir().join(format!("taovm-hub-timeout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(8, 8);
        let session = hub
            .begin_session("首次启动", &mut channel, options(&root))
            .expect("begin");
        hub.watch(session).expect("watch");
        let err = hub
            .submit(
                session,
                Control::SetViewport {
                    width: 8.0,
                    height: 8.0,
                },
                Duration::from_millis(1),
            )
            .expect_err("must time out");
        assert_eq!(err.code(), "console_busy");
        let pending = hub
            .lock()
            .pending
            .front()
            .expect("pending")
            .cancelled
            .clone();
        assert!(pending.load(Ordering::Relaxed));
        hub.serve(&mut channel, Instant::now());
        assert!(hub.lock().pending.is_empty());
    }

    /// 停止请求只记录状态；关窗/结束不会触发取消。
    #[test]
    fn stop_request_is_only_observable_state_until_manager_cancels() {
        let root = std::env::temp_dir().join(format!("taovm-hub-stop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(8, 8);
        let session = hub
            .begin_session("已就绪", &mut channel, options(&root))
            .expect("begin");
        assert!(!hub.status().stop_requested);
        hub.note_stop_requested();
        assert!(hub.status().stop_requested);
        hub.detach(session);
        assert!(hub.status().stop_requested);
        assert!(hub.status().attached);
        hub.serve(&mut channel, Instant::now());
        assert!(hub.status().attached);
    }

    /// 新任务会新建 Hub；代次必须进程内单调，不能又从 1 开始让旧窗口误认。
    #[test]
    fn a_new_hub_gets_a_larger_global_session() {
        let root = std::env::temp_dir().join(format!("taovm-hub-global-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let first = ConsoleHub::new();
        let mut first_channel = TestChannel::new(4, 3);
        let first_session = first
            .begin_session("首次启动", &mut first_channel, options(&root))
            .expect("first session");
        first.end_session("test");

        let second = ConsoleHub::new();
        let mut second_channel = TestChannel::new(4, 3);
        let second_session = second
            .begin_session("首次启动", &mut second_channel, options(&root))
            .expect("second session");
        assert!(
            second_session > first_session,
            "new hub must not reuse session {first_session}"
        );
    }

    /// 取帧/QMP 最慢时关窗也不能等锁：detach 只写原子量并唤醒监督线程。
    #[test]
    fn detach_does_not_wait_for_slow_capture() {
        struct SlowChannel {
            ppm: Vec<u8>,
            started: SyncSender<()>,
        }

        impl Channel for SlowChannel {
            fn execute(&mut self, command: &str, arguments: Option<Value>) -> Result<Value> {
                match command {
                    "query-mice" => Ok(json!({
                        "mice": [{"name": "slow-tablet", "index": 0, "current": true, "absolute": true}]
                    })),
                    "screendump" => {
                        let path = arguments
                            .and_then(|value| value.get("filename").cloned())
                            .and_then(|value| value.as_str().map(str::to_owned))
                            .expect("filename");
                        let _ = self.started.send(());
                        // 模拟慢 QMP/磁盘写入；测试只睡 300 ms，detach 仍必须立即返回。
                        std::thread::sleep(Duration::from_millis(300));
                        std::fs::write(path, &self.ppm)
                            .map_err(|err| ConsoleError::io("slow screendump", &err))?;
                        Ok(json!({}))
                    }
                    "input-send-event" => Ok(json!({})),
                    other => Err(ConsoleError::qmp(
                        "command",
                        QmpFail::CommandRejected,
                        Some(other),
                        None,
                        "slow channel only supports capture",
                    )),
                }
            }

            fn is_usable(&self) -> bool {
                true
            }
        }

        let root = std::env::temp_dir().join(format!("taovm-hub-slow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let mut ppm = b"P6\n4 3\n255\n".to_vec();
        ppm.extend(std::iter::repeat_n(7u8, 4 * 3 * 3));
        let mut channel = SlowChannel {
            ppm,
            started: started_tx,
        };
        let session = hub
            .begin_session("设置助理", &mut channel, options(&root))
            .expect("begin");
        hub.watch(session).expect("watch");
        // 5 ms 足够让等待者设置 capture_wanted，但不要求帧出现。
        let _ = hub.wait_frame(session, 0, Duration::from_millis(5));

        std::thread::scope(|scope| {
            let serve = scope.spawn(|| hub.serve(&mut channel, Instant::now()));
            started_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("slow capture started");
            let started = Instant::now();
            hub.detach(session);
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_millis(100),
                "detach blocked behind capture for {elapsed:?}"
            );
            assert!(serve.join().expect("serve thread"));
        });
        assert!(!hub.status().watching);
        assert!(hub.status().attached, "detach must not stop the VM");
    }
}
