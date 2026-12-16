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
use crate::core::{AiInput, ConsoleCore, ConsoleOptions, Control, ControlReport, TextCancelState};
use crate::error::{ConsoleError, HubFail, Result};
use crate::frame::{Frame, FrameMarker};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// 进程内单调会话代次。为什么不用每个 Hub 从 1 开始：新安装任务会新建 Hub，
/// 旧窗口/旧回调若只比较 Hub 内的 1，就会把上一轮画面当成新会话。进程内单调
/// 让“重开任务”也必然得到更大的代次，旧帧与旧回调可被明确拒绝。
static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

/// 空闲/基线取帧间隔。200 ms 覆盖设置助理的基线观察，把空闲 CPU/磁盘临时文件
/// 控制在 5 帧/秒；它不再是输入后反馈的固定等待上限。
pub const CAPTURE_INTERVAL: Duration = Duration::from_millis(200);
/// 输入后提前刷新的最小间隔（50 ms，最坏调度等待压到目标 50 ms 内，最多 20 次/秒）。
///
/// 为什么不能为 0：连续键入/拖动如果每次输入都立刻 `screendump`，QMP 与临时文件
/// 会被无界放大；为什么不是 200 ms：用户刚发送输入后最多再等 200 ms 才看到首帧，
/// 达不到输入反馈目标。取 50 ms 作为所有采集的起始间隔下限，同时把连续输入的
/// 刷新合并到同一时间片；真实 QMP 往返另计，必须在真实来宾上验收，不能据此宣称
/// 实测延迟已达标。
pub const INTERACTIVE_CAPTURE_INTERVAL: Duration = Duration::from_millis(50);
/// 输入后的短合并窗口（16 ms，约一个 60 Hz 帧）。
///
/// 为什么需要它：输入成功返回后客户端可能还会用同一 `FrameId` 立即提交下一条
/// 控制（窗口输入队列/集成方连续调用）；若同轮或立刻 `screendump`，新帧会重绑
/// 输入闸门让紧随其后的旧帧控制被拒。延迟 16 ms 让这批同帧输入先落地再统一刷新，
/// 仍为 50 ms 调度目标留下大部分 QMP/呈现余量；窗口以首个输入完成时刻为锚点，
/// 后续输入不推迟到期，避免连续输入把刷新饿死。
pub const INPUT_REFRESH_GRACE: Duration = Duration::from_millis(16);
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
    /// 文本入队时捕获的取消世代；执行时用它判断入队后是否有本地输入。
    text_epoch: Option<u64>,
}

/// 尚未完成文本的来源。计数只区分本地与 AI，用来决定接续按键是排队还是
/// 抢占；控制内容本身仍只由 ConsoleCore 执行。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextOrigin {
    Local,
    Ai,
}

/// 只有 Text 控制计入“尚未完成文本”计数；NamedKey/Combo 是接续按键，
/// 不能把后续按键误判为还有一条长文本需要排队或取消。
fn text_origin(control: &Control) -> Option<TextOrigin> {
    match control {
        Control::Text { .. } => Some(TextOrigin::Local),
        Control::Ai(AiInput::Text { .. }) => Some(TextOrigin::Ai),
        _ => None,
    }
}

/// 入队成功后增加对应来源的文本计数（排队与执行中都算未完成）。
fn note_text_enqueued(state: &TextCancelState, origin: Option<TextOrigin>) {
    match origin {
        Some(TextOrigin::Local) => {
            state
                .outstanding_local_texts
                .fetch_add(1, Ordering::Relaxed);
        }
        Some(TextOrigin::Ai) => {
            state.outstanding_ai_texts.fetch_add(1, Ordering::Relaxed);
        }
        None => {}
    }
}

/// 饱和递减，防止队列取消/会话收尾的重复回收路径把计数减成负数。
fn release_count(counter: &AtomicUsize) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_sub(1))
    });
}

/// 文本控制完成、取消或从队列丢弃后释放对应计数。
fn note_text_finished(state: &TextCancelState, origin: Option<TextOrigin>) {
    match origin {
        Some(TextOrigin::Local) => release_count(&state.outstanding_local_texts),
        Some(TextOrigin::Ai) => release_count(&state.outstanding_ai_texts),
        None => {}
    }
}

/// 本地普通输入（文本/具名键/组合键）。它只在本地没有未完成长文本、且
/// AI 有未完成文本时抢占 AI；本地长文本后的 Enter/Shift 必须排在文本之后。
fn is_local_follow_up_input(control: &Control) -> bool {
    matches!(
        control,
        Control::Text { .. } | Control::NamedKey { .. } | Control::Combo { .. }
    )
}

/// 显式停止/接管类动作：无论当前长文本来自哪一方，都要在下一批前取消。
fn is_explicit_cancel_control(control: &Control) -> bool {
    matches!(
        control,
        Control::Takeover
            | Control::ReleaseAll
            | Control::PowerDown
            | Control::Reset
            | Control::AiRelease { .. }
            | Control::PointerPress { .. }
            | Control::Wheel { .. }
    )
}

/// 键入控制的来源（本地/AI）；失败屏障与丢弃策略按来源区分。
fn typed_origin(control: &Control) -> Option<TextOrigin> {
    match control {
        Control::Text { .. } | Control::NamedKey { .. } | Control::Combo { .. } => {
            Some(TextOrigin::Local)
        }
        Control::Ai(AiInput::Text { .. })
        | Control::Ai(AiInput::NamedKey { .. })
        | Control::Ai(AiInput::Combo { .. }) => Some(TextOrigin::Ai),
        _ => None,
    }
}

/// 所有会把字符/回车送进来宾的输入控制；长文本失败后只丢弃排队的这些
/// 控制，保留释放、接管、停止等安全动作。
fn is_typed_input(control: &Control) -> bool {
    typed_origin(control).is_some()
}

/// 成功执行后可能改变来宾画面的输入控制；只有这些控制才触发一次合并的
/// 提前刷新。视口/焦点/接管/授权/截图/`ReleaseAll`/关机复位等不改变来宾
/// 像素，若也算作刷新意图会在空闲或后台产生无意义的 `screendump`，因此明确排除；
/// 鼠标抬起属于指针输入，释放拖拽同样会改变画面。
fn is_picture_input(control: &Control) -> bool {
    match control {
        Control::PointerMove { .. }
        | Control::PointerPress { .. }
        | Control::PointerRelease { .. }
        | Control::Text { .. }
        | Control::NamedKey { .. }
        | Control::Combo { .. }
        | Control::Ai(AiInput::PointerMove { .. })
        | Control::Ai(AiInput::PointerPress { .. })
        | Control::Ai(AiInput::PointerRelease { .. })
        | Control::Ai(AiInput::Text { .. })
        | Control::Ai(AiInput::NamedKey { .. })
        | Control::Ai(AiInput::Combo { .. }) => true,
        Control::Wheel { notches, .. } | Control::Ai(AiInput::Wheel { notches, .. }) => {
            *notches != 0
        }
        _ => false,
    }
}

/// 在短锁内校验 session/旧 AiRelease，并按来源决定取消或排队。
///
/// 关键顺序：先校验 session 和 grant，再递增 epoch；文本控制在自己的取消
/// 递增之后捕获 epoch，因此不会被自己的提交取消。旧 session/旧 grant
/// 直接返回或跳过递增，不会误伤新文本。
fn plan_text_cancel(
    state: &TextCancelState,
    session: u64,
    control: &Control,
) -> Result<(Option<u64>, bool)> {
    if session == 0 || state.session.load(Ordering::Relaxed) != session {
        return Err(ConsoleError::hub(
            HubFail::StaleSession,
            "console session generation is stale",
        ));
    }
    let current_grant = state.ai_grant.load(Ordering::Relaxed);
    let allowed = match control {
        // grant=0 不是有效授权，core 会忽略；Hub 也不能据此取消文本。
        Control::AiRelease { grant } => *grant != 0 && *grant == current_grant,
        _ => true,
    };
    let local_outstanding = state.outstanding_local_texts.load(Ordering::Relaxed);
    let ai_outstanding = state.outstanding_ai_texts.load(Ordering::Relaxed);
    let cancels = allowed
        && if is_explicit_cancel_control(control) {
            true
        } else if is_local_follow_up_input(control) {
            // 本地长文本后的 Enter/Shift/后续文本遵守输入顺序；只有本地
            // 没有未完成文本时，本地输入才抢占 AI 长文本（用户优先）。
            local_outstanding == 0 && ai_outstanding > 0
        } else {
            // AI 自己的接续按键/文本不取消前一条 AI 文本，排队保持顺序。
            false
        };
    if cancels {
        state.epoch.fetch_add(1, Ordering::Relaxed);
    }
    let text = text_origin(control).is_some();
    // Text 自身的超时只设置该控制自己的取消标志（执行中由 Core 逐批检查），
    // 绝不推进共享 epoch：否则排队文本超时会误截断其它正在执行的文本。
    // 只有本来就要取消当前文本的非文本控制（接管/抢占输入等）才在超时时
    // 推进共享 epoch；旧 AiRelease grant=0/过期仍不会取消新文本。
    Ok((
        text.then(|| state.epoch.load(Ordering::Relaxed)),
        cancels && !text,
    ))
}

struct HubState {
    core: Option<ConsoleCore>,
    session: u64,
    phase: String,
    watching: bool,
    capture_wanted: bool,
    /// 已成功发送来宾输入，等待一次合并的提前刷新；与 `capture_wanted`
    /// 分离，空闲观察仍只按基线 200 ms 取帧，不因一次输入永久提高频率。
    refresh_pending: bool,
    /// 首个触发待刷新输入的完成时刻（按 serve 已消耗真实时间推进）；后续输入
    /// 不重置它，避免连续输入无限顺延刷新的 16 ms 合并窗口。
    refresh_requested_at: Option<Instant>,
    last_capture: Option<Instant>,
    frame: Option<Frame>,
    pending: VecDeque<Pending>,
    stop_requested: bool,
    power_down_sent: bool,
    reset_sent: bool,
    ended: Option<String>,
    last_error: Option<ErrorInfo>,
    /// 保留精确选屏的采集错误，由等待者区分显示头被拒绝和暂未出帧。
    capture_error: Option<ConsoleError>,
    notes: Vec<String>,
}

/// 控制台门面。跨线程共享；所有状态都在同一个互斥锁内。
pub struct ConsoleHub {
    state: Mutex<HubState>,
    work: Condvar,
    /// 关闭窗口的 detach 请求会话号；0 表示无请求。单字段按当前会话号匹配，
    /// 避免旧会话迟到 detach 与新会话布尔标记交叉污染。放在原子量里，
    /// 不等待监督线程正持有的 `state` 锁（取帧/写盘期间可能长达 QMP 命令超时）。
    detach_session: AtomicU64,
    /// 长文本取消/AI 授权快照。提交时用短锁校验 session/grant 并捕获
    /// epoch；长文本持锁时本地输入仍可及时打断它。
    text_cancel: Arc<TextCancelState>,
    /// 串行化 submit 的校验/epoch 递增与入队；保证本地输入的取消与排队
    /// 顺序一致，AI 文本不能拿新 epoch 抢先入队。
    text_cancel_admission: Mutex<()>,
    /// 只保护 session/epoch 身份切换与 detach 的短锁；不跨越 state/QMP，
    /// 关窗和迟到回调不必等待入队门禁或慢取帧。
    text_session: Mutex<()>,
    /// 会话结束请求的早到标记：在等待 state 锁前先让正在分批的文本在下一
    /// 批前取消，并阻止 serve 在本轮继续执行排在后面的输入，保证切会话时
    /// 不会把旧队列里的 Enter/Shift 投到新会话或半条命令上。
    end_requested: AtomicBool,
    /// 键入失败屏障：本地/AI 文本失败丢弃后续键入时递增对应序号。
    /// submit 在阻塞获取 state 锁前捕获序号、入队前核对；这样在长文本
    /// 执行期间阻塞于 state 的并发 Enter/Text 不会在清理之后才入队执行。
    local_typed_abort: AtomicU64,
    ai_typed_abort: AtomicU64,
    /// 外部监督循环的唤醒回调（运行时/Ubuntu 会话在自身条件变量上等待时用）。
    /// 必须在释放 HubState 锁后调用，回调只允许通知条件变量，不得重入 Hub/QMP。
    wake_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// 帧提交短锁：与 detach/end_session 的取消标记串行化 Core 的最终取消检查
    /// 与预算/闸门提交；只覆盖微秒级提交，不覆盖 QMP/读盘，所以关窗仍不等慢取帧。
    capture_commit: Arc<Mutex<()>>,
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
                refresh_pending: false,
                refresh_requested_at: None,
                last_capture: None,
                frame: None,
                pending: VecDeque::new(),
                stop_requested: false,
                power_down_sent: false,
                reset_sent: false,
                ended: None,
                last_error: None,
                capture_error: None,
                notes: Vec::new(),
            }),
            work: Condvar::new(),
            detach_session: AtomicU64::new(0),
            text_cancel: Arc::new(TextCancelState {
                session: AtomicU64::new(0),
                epoch: AtomicU64::new(0),
                ai_grant: AtomicU64::new(0),
                outstanding_local_texts: AtomicUsize::new(0),
                outstanding_ai_texts: AtomicUsize::new(0),
            }),
            text_cancel_admission: Mutex::new(()),
            text_session: Mutex::new(()),
            end_requested: AtomicBool::new(false),
            local_typed_abort: AtomicU64::new(0),
            ai_typed_abort: AtomicU64::new(0),
            wake_hook: Mutex::new(None),
            capture_commit: Arc::new(Mutex::new(())),
        }
    }

    /// 注册外部监督循环回调；P09 安装监督直接等待本门面，无需注册。
    ///
    /// 回调可能由任意提交/观察线程触发，因此实现方只能做“取自身等待锁并
    /// notify”这种非阻塞唤醒，不能调用 Hub/QMP 或等待文件/进程，避免锁反转
    /// 或引入第二条监督路径。本方法在注册时只换回调引用，不触发任何工作。
    pub fn set_wake_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        let mut slot = self
            .wake_hook
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        *slot = Some(hook);
    }

    /// 给外部监督线程的等待提示：0 表示已有待处理控制或立即到期的采集，
    /// 正数是最多可睡眠时长（调用方 timeout 与下一帧/刷新期限的较小值）。
    ///
    /// 为什么由 Hub 提供：运行时/Ubuntu 监督线程同时等待自身控制/停止/退出
    /// 条件变量与唯一 QMP 通道；只看自身条件变量会漏掉输入后 50 ms 刷新，
    /// 而直接睡到基线 200 ms 又会拉长进程退出检测。这里只读一次状态锁，
    /// 不触发 QMP、不改变单线程边界，调用方仍以自身条件变量为唯一等待点。
    pub fn wait_timeout_hint(&self, timeout: Duration) -> Duration {
        let timeout = timeout.max(Duration::from_millis(1));
        let state = self.lock();
        if !state.pending.is_empty()
            || (self.detach_pending_for(state.session)
                && !self.end_requested.load(Ordering::Acquire))
        {
            return Duration::ZERO;
        }
        self.capture_wait(&state, Instant::now())
            .map_or(timeout, |due| due.min(timeout))
    }

    /// 在释放 HubState 锁后唤醒外部监督线程；先克隆回调再调用，避免回调
    /// 重入回调槽锁或与门面状态锁形成反向锁序。
    fn wake_external(&self) {
        let hook = {
            let slot = self
                .wake_hook
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            slot.as_ref().map(Arc::clone)
        };
        if let Some(hook) = hook {
            hook();
        }
    }

    /// 帧提交短锁；锁顺序固定为 `capture_commit → text_session`（持有
    /// HubState 时先拿 state 再拿 commit），不覆盖 QMP/磁盘，避免与慢取帧互等。
    fn capture_commit(&self) -> std::sync::MutexGuard<'_, ()> {
        self.capture_commit
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// 串行化 submit 的校验、epoch 递增/捕获与入队的短锁；不跨越 QMP 请求。
    fn text_admission(&self) -> std::sync::MutexGuard<'_, ()> {
        self.text_cancel_admission
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// 只保护 session/epoch 身份切换与 detach 的短锁；不等待 state/QMP。
    fn text_session(&self) -> std::sync::MutexGuard<'_, ()> {
        self.text_session
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// 只取消指定会话的长文本；旧 session 的迟到回调不会影响新会话。
    fn bump_text_cancel(&self, session: u64) {
        let _session = self.text_session();
        if self.text_cancel.session.load(Ordering::Relaxed) == session {
            self.text_cancel.epoch.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// 停止请求属于当前会话；没有会话时不做任何事。
    fn bump_text_cancel_current(&self) {
        let _session = self.text_session();
        if self.text_cancel.session.load(Ordering::Relaxed) != 0 {
            self.text_cancel.epoch.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// 会话结束时清空取消/AI 授权身份；之后旧 submit 一律 stale。
    /// 只取 session 短锁，不等待入队门禁或 state。
    fn clear_text_cancel_session(&self) {
        let _session = self.text_session();
        self.text_cancel.session.store(0, Ordering::Relaxed);
        self.text_cancel.ai_grant.store(0, Ordering::Relaxed);
        self.text_cancel
            .outstanding_local_texts
            .store(0, Ordering::Relaxed);
        self.text_cancel
            .outstanding_ai_texts
            .store(0, Ordering::Relaxed);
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
        core.set_text_cancel_state(self.text_cancel.clone());
        core.set_capture_commit_gate(self.capture_commit.clone());
        let pointer = core.query_pointer(channel);
        let (pointer_error, pointer_note) = match pointer {
            Ok(mice) if mice.absolute => (None, None),
            Ok(mice) => (
                None,
                Some(match mice.current {
                    Some(device) => format!("当前指针为相对设备（{device}），绝对定位不可用"),
                    None => "引擎未报告当前指针设备，绝对定位不可用".to_owned(),
                }),
            ),
            Err(error) => (
                Some(ErrorInfo::from_error(&error)),
                Some("指针探测失败，绝对定位不可用".to_owned()),
            ),
        };
        let _admission = self.text_admission();
        let mut state = self.lock();
        state.core = Some(core);
        state.session = next_session;
        self.end_requested.store(false, Ordering::Release);
        self.local_typed_abort.store(0, Ordering::Release);
        self.ai_typed_abort.store(0, Ordering::Release);
        {
            let _commit = self.capture_commit();
            let _session = self.text_session();
            self.text_cancel
                .session
                .store(next_session, Ordering::Relaxed);
            self.text_cancel.epoch.store(0, Ordering::Relaxed);
            self.text_cancel.ai_grant.store(0, Ordering::Relaxed);
            self.text_cancel
                .outstanding_local_texts
                .store(0, Ordering::Relaxed);
            self.text_cancel
                .outstanding_ai_texts
                .store(0, Ordering::Relaxed);
            // 与 session 身份在同一短锁内清旧 detach：若旧 detach 先拿到锁，
            // 会在下面被本会话清零；若其后才拿到锁，会因 session 不匹配返回。
            self.detach_session.store(0, Ordering::Release);
        }
        state.phase = phase.to_owned();
        state.frame = None;
        state.capture_wanted = false;
        clear_refresh_pending(&mut state);
        state.last_capture = None;
        state.ended = None;
        state.last_error = pointer_error;
        state.capture_error = None;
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
    ///
    /// 先在短锁里记结束标记并推进取消世代：正在分批的长文本在下一批前退出，
    /// serve 也不会在同一轮里继续执行排在后面的输入；随后再等 state 锁清队列，
    /// 避免会话收尾被最长 30 s 的文本拖住或在半条命令后补发 Enter/Shift。
    pub fn end_session(&self, reason: &str) {
        {
            let _commit = self.capture_commit();
            let _session = self.text_session();
            self.end_requested.store(true, Ordering::Release);
            if self.text_cancel.session.load(Ordering::Relaxed) != 0 {
                self.text_cancel.epoch.fetch_add(1, Ordering::Relaxed);
            }
            self.detach_session.store(0, Ordering::Release);
        }
        let _admission = self.text_admission();
        let mut state = self.lock();
        state.core = None;
        state.frame = None;
        state.watching = false;
        state.capture_wanted = false;
        clear_refresh_pending(&mut state);
        state.last_capture = None;
        state.ended = Some(reason.to_owned());
        state.capture_error = None;
        discard_pending_all(
            &mut state,
            &self.text_cancel,
            HubFail::Ended,
            format!("console session ended: {reason}"),
        );
        self.clear_text_cancel_session();
        self.end_requested.store(false, Ordering::Release);
        self.work.notify_all();
        drop(state);
        self.wake_external();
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
    ///
    /// 当前会话的 detach 尚未被监督线程消费时拒绝建立观察：清理完成前
    /// watching/capture_wanted 不能先置真，否则新观察的输入会被旧清理误吞。
    pub fn watch(&self, session: u64) -> Result<()> {
        let schedule_changed;
        {
            let mut state = self.lock();
            require_session(&state, session)?;
            if self.detach_pending_for(session) {
                return Err(ConsoleError::hub(
                    HubFail::NotAttached,
                    "console detach cleanup is pending; re-observe after it completes",
                ));
            }
            schedule_changed = !state.watching || !state.capture_wanted;
            state.watching = true;
            state.capture_wanted = true;
            self.work.notify_all();
        }
        // 即使观察期限在未来也唤醒外部监督线程：它可能正睡在旧 timeout 上，
        // 需要立即重算到期时间；幂等重复 watch 不额外唤醒以控制后台负载。
        if schedule_changed {
            self.wake_external();
        }
        Ok(())
    }

    /// 窗口关闭：停止观察并排一次释放，**不停止虚拟机**。
    ///
    /// 这里只写原子量并唤醒监督线程，绝不等待 `state` 锁：取帧/QMP 命令最长
    /// 5 s，窗口关闭不能因此卡住。真正的清队列与释放由监督线程下一次 `serve`
    /// 完成；即使窗口先销毁，这些动作也只影响控制台，不发送 `quit`。
    pub fn detach(&self, session: u64) {
        {
            // 校验 session、推进 epoch 与登记 detach 会话号必须在同一短锁内：
            // 否则旧 detach 可能在 end_session/begin_session 清标记后才写入，
            // 留下跨代次残留；与 Core 最终提交共用短锁，保证在途帧不会在
            // detach 生效后仍进入预算/闸门绑定（锁只覆盖微秒级提交）。
            let _commit = self.capture_commit();
            let _session = self.text_session();
            if self.text_cancel.session.load(Ordering::Relaxed) != session {
                return;
            }
            self.text_cancel.epoch.fetch_add(1, Ordering::Relaxed);
            self.detach_session.store(session, Ordering::Release);
        }
        self.work.notify_all();
        self.wake_external();
    }

    /// 用会话身份判断 QMP 是否仍连接。短锁与会话结束标记同步，渲染入口无需等待取帧或输入。
    pub fn has_live_session(&self) -> bool {
        let _session = self.text_session();
        !self.end_requested.load(Ordering::Acquire)
            && self.text_cancel.session.load(Ordering::Relaxed) != 0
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
        let watching = state.watching && !self.detach_pending_for(state.session);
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
            watching,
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
    /// 精确选屏的采集错误直接返回。若等到超时，返回本轮观察中仍未恢复的最近一次错误。
    /// 默认和兼容选择器沿用 `last_error` 报告采集失败。单纯等待超时返回 `Ok(None)`。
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
        if self.detach_pending_for(session) {
            return Err(ConsoleError::hub(
                HubFail::NotAttached,
                "console detach cleanup is pending; re-observe after it completes",
            ));
        }
        if let Some(frame) = &state.frame
            && frame.marker.seq > after_seq
        {
            return Ok(Some(frame.clone()));
        }
        let previous_capture = state.last_capture;
        let schedule_changed = !state.capture_wanted;
        state.capture_wanted = true;
        self.work.notify_all();
        if schedule_changed {
            // 新观察请求即使期限在未来也要唤醒外部等待，避免沿用旧睡眠
            // 上限导致采集延后；重复 wait_frame 不重复唤醒。
            drop(state);
            self.wake_external();
            state = self.lock();
        }
        loop {
            require_session(&state, session)?;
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
            if !state.watching || self.detach_pending_for(session) {
                return Err(ConsoleError::hub(
                    HubFail::NotAttached,
                    "console observation ended by detach cleanup; re-observe before waiting",
                ));
            }
            let now = Instant::now();
            if let Some(error) = &state.capture_error
                && (state.last_capture != previous_capture || now >= deadline)
            {
                return Err(error.clone());
            }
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
        // 取消校验、epoch 递增/捕获与入队在同一 admission 短锁内：否则
        // 本地输入递增后尚未入队时，AI 文本可能用新 epoch 抢先入队，导致
        // 本地输入排在其后、文本不被取消。长文本只持 state 锁并原子读 epoch，
        // 不会等待 admission，因此这里等待 state 锁不会死锁。
        let (timeout_cancels, cancelled, receiver) = {
            let _admission = self.text_admission();
            if self.end_requested.load(Ordering::Acquire) {
                return Err(ConsoleError::hub(
                    HubFail::Ended,
                    "console session is ending; input was not queued",
                ));
            }
            if self.detach_pending_for(session) {
                return Err(ConsoleError::hub(
                    HubFail::NotAttached,
                    "console detach cleanup is pending; re-observe before sending input",
                ));
            }
            let (text_epoch, timeout_cancels) =
                plan_text_cancel(&self.text_cancel, session, &control)?;
            let origin = text_origin(&control);
            // 必须在等 state 锁之前捕获失败屏障；文本执行期间阻塞在 state 的
            // 并发 Enter/Text 释放后若发现屏障已推进，就直接拒绝而不入队。
            let typed = typed_origin(&control);
            let typed_guard = typed.map(|_| {
                (
                    self.local_typed_abort.load(Ordering::Acquire),
                    self.ai_typed_abort.load(Ordering::Acquire),
                )
            });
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
                if self.detach_pending_for(session) {
                    return Err(ConsoleError::hub(
                        HubFail::NotAttached,
                        "console detach cleanup is pending; re-observe before sending input",
                    ));
                }
                if let (Some(origin), Some((local_guard, ai_guard))) = (typed, typed_guard) {
                    let local_now = self.local_typed_abort.load(Ordering::Acquire);
                    let ai_now = self.ai_typed_abort.load(Ordering::Acquire);
                    let aborted = match origin {
                        TextOrigin::Local => local_now != local_guard,
                        TextOrigin::Ai => local_now != local_guard || ai_now != ai_guard,
                    };
                    if aborted {
                        return Err(ConsoleError::hub(
                            HubFail::Cancelled,
                            "preceding text failed while this control waited; typing was not queued",
                        ));
                    }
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
                    text_epoch,
                });
                note_text_enqueued(&self.text_cancel, origin);
                self.work.notify_all();
            }
            self.wake_external();
            (timeout_cancels, cancelled, receiver)
        };
        match receiver.recv_timeout(timeout) {
            Ok(result) => result,
            Err(_) => {
                cancelled.store(true, Ordering::Relaxed);
                // Text 自身超时不推进共享 epoch：排队时会被 serve 按 cancelled
                // 跳过并清理后续同来源键入；执行中由该 Text 的 per-text flag
                // 在批间中止，不会截断其它正在执行的文本。
                if timeout_cancels {
                    self.bump_text_cancel(session);
                }
                Err(ConsoleError::hub(
                    HubFail::Busy,
                    "console did not acknowledge within the deadline; the command may have been sent",
                ))
            }
        }
    }

    /// 用户显式请求停止安装任务时记录状态（真正的取消令牌由 Manager 触发）。
    pub fn note_stop_requested(&self) {
        self.bump_text_cancel_current();
        let mut state = self.lock();
        state.stop_requested = true;
        push_note(
            &mut state.notes,
            "已请求停止；等待运行状态写回进程退出与阶段结果",
        );
        self.work.notify_all();
        drop(state);
        self.wake_external();
    }

    /// 当前观察距离下一次最早可采集还有多久；`None` 表示当前无需采集。
    ///
    /// 这是 `serve` 与 `wait_for_work` 共用的唯一调度口径：基线 200 ms 只在
    /// 观察者继续要帧时生效；提前刷新必须同时满足“距上次采集至少 50 ms”与
    /// “距首个输入完成至少 16 ms 合并窗口”，两者取较晚者；空闲/后台没有观察
    /// 或请求时返回 `None`，不会为了刷新产生额外唤醒。用饱和时间差计算，避免
    /// 测试注入较早单调时刻或系统时间异常时溢出/反向等待。
    fn capture_wait(&self, state: &HubState, now: Instant) -> Option<Duration> {
        if state.core.is_none()
            || !state.watching
            || self.detach_pending_for(state.session)
            || self.end_requested.load(Ordering::Acquire)
        {
            return None;
        }
        // 输入后的提前刷新挂起时，它必须主导采集期限：真实桌面持续有
        // `capture_wanted`，若把基线剩余时间与刷新期限取最小值，基线到期
        // （甚至为 0）会绕过 16 ms 合并窗口立即重绑新帧，拒绝同帧后续输入。
        // 因此挂起刷新期间只按刷新约束等待；采集成功后两者一并清除并回到基线。
        if state.refresh_pending {
            let rate_remaining = state.last_capture.map_or(Duration::ZERO, |last| {
                INTERACTIVE_CAPTURE_INTERVAL.saturating_sub(now.saturating_duration_since(last))
            });
            let settle_remaining = state
                .refresh_requested_at
                .map_or(Duration::ZERO, |requested| {
                    INPUT_REFRESH_GRACE.saturating_sub(now.saturating_duration_since(requested))
                });
            return Some(rate_remaining.max(settle_remaining));
        }
        if state.capture_wanted {
            return Some(state.last_capture.map_or(Duration::ZERO, |last| {
                CAPTURE_INTERVAL.saturating_sub(now.saturating_duration_since(last))
            }));
        }
        None
    }

    /// 根据共享调度口径判断此刻是否可以发起一次有界采集。
    fn capture_is_due(&self, state: &HubState, now: Instant) -> bool {
        self.capture_wait(state, now)
            .is_some_and(|wait| wait.is_zero())
    }

    /// 在状态锁内执行一次有界 `screendump` 并发布或丢弃结果。
    ///
    /// 为什么只在这里发 QMP：`serve` 由监督线程串行调用并全程持有 state 锁，
    /// 同一会话最多只有一个 `screendump` 在途，不会并发；取消闭包在 QMP 返回后
    /// 的落盘读取/解析/入预算边界检查 detach 与切会话，旧帧会直接丢弃而不发布，
    /// 断线则清空会话与待刷新标记。精确选屏的失败另存供等待者读取，避免引擎
    /// 明确拒绝显示头时仅向调用方报告超时。
    fn capture_once(&self, state: &mut HubState, channel: &mut dyn Channel, now: Instant) -> bool {
        let Some(core) = state.core.as_mut() else {
            return false;
        };
        let requires_device = core.requires_screendump_device();
        let session = state.session;
        let result = core.capture_cancellable(channel, || {
            self.end_requested.load(Ordering::Acquire) || self.detach_pending_for(session)
        });
        match result {
            Ok(Some(_)) => {
                // Core 已在短提交锁内确认未被 detach/end 取消并完成入预算/绑帧，
                // 这里发布同一帧；若 detach 在提交后才到达，随后 cleanup 仍按
                // 既有语义停止观察，不把一个已提交的完整帧伪造为未发生。
                state.frame = state.core.as_ref().and_then(ConsoleCore::latest_frame);
                state.last_error = None;
                state.capture_error = None;
                state.last_capture = Some(now);
                state.capture_wanted = false;
                clear_refresh_pending(state);
            }
            Ok(None) => {
                // 关窗/切会话在安全边界（含最终提交锁）取消了这次采集：不更新
                // 时间戳、不发布旧帧；后续能否恢复由清理后的重新观察决定。
                state.capture_wanted = false;
                clear_refresh_pending(state);
            }
            Err(error) => {
                state.last_error = Some(ErrorInfo::from_error(&error));
                state.last_capture = Some(now);
                state.capture_wanted = false;
                clear_refresh_pending(state);
                if error.is_session_dead() {
                    state.core = None;
                    state.frame = None;
                    state.ended = Some("QMP 通道已断开；控制台不能再发送输入".to_owned());
                    drain_pending_ended(state, &self.text_cancel);
                    self.clear_text_cancel_session();
                    state.capture_error = None;
                } else {
                    state.capture_error = requires_device.then_some(error);
                }
            }
        }
        true
    }

    /// 监督线程服务一次：先处理到期/提前的有界采集，再串行应用少量控制命令。
    ///
    /// 输入优先：只有待处理输入清空后才采集，避免 screendump 重绑新帧导致队列里
    /// 仍引用旧帧的 Enter/Shift/点击被误拒；输入成功后还保留 16 ms 合并窗口，
    /// 让客户端紧随的同一帧控制先落地再统一刷新。本轮处理完最多
    /// `MAX_CONTROLS_PER_TICK` 条控制后若队列已清空，再按调度口径补采一帧；刷新不会
    /// 被正常输入节奏饿死，也不会抢占控制权。每个待处理控制之前都重新检查会话
    /// 结束与 detach：长文本执行期间到来的停止请求会让当前文本在批间取消，随后
    /// 排队的 Enter/Shift 必须被丢弃而不是继续投到半条命令上。一轮最多一次
    /// `screendump`；post-control 到期判断用入口时间加上本次 serve 已耗真实时间，
    /// 防止慢控制后的旧时间戳突破限速。返回值只表示本次是否有工作，调用方仍应在
    /// `wait_for_work` 上阻塞，不能改成忙轮询。
    pub fn serve(&self, channel: &mut dyn Channel, now: Instant) -> bool {
        let mut did_work = false;
        let serve_started = Instant::now();
        let mut state = self.lock();
        if state.core.is_none() {
            clear_refresh_pending(&mut state);
            drain_pending_ended(&mut state, &self.text_cancel);
            let _ = self.take_detach_for(&mut state, channel);
            return false;
        }
        if self.end_requested.load(Ordering::Acquire) {
            return false;
        }
        if self.take_detach_for(&mut state, channel) {
            self.work.notify_all();
            return true;
        }
        let mut captured_this_tick = false;
        if state.pending.is_empty() && self.capture_is_due(&state, now) {
            did_work = true;
            captured_this_tick = true;
            self.capture_once(&mut state, channel, now);
        }
        // 取帧期间窗口可能已经关闭；在发送任何排队输入前处理 detach。
        if self.take_detach_for(&mut state, channel) {
            self.work.notify_all();
            return true;
        }
        for _ in 0..MAX_CONTROLS_PER_TICK {
            if self.end_requested.load(Ordering::Acquire) {
                break;
            }
            // 长文本执行期间可能被 detach：每处理下一条输入前都重新消费
            // detach，保证已排队但未发送的 Enter/Shift 被丢弃，而不是在
            // 文本取消后补发到半条命令上。
            if self.take_detach_for(&mut state, channel) {
                self.work.notify_all();
                return true;
            }
            let Some(pending) = state.pending.pop_front() else {
                break;
            };
            let origin = text_origin(&pending.control);
            if pending.cancelled.load(Ordering::Relaxed) {
                note_text_finished(&self.text_cancel, origin);
                if let Some(text_origin) = origin {
                    // 排队文本在等待期间已超时：它从未完整发送，排在后面的
                    // 同来源 Enter/Shift/Text 同样不能执行到未发送的文本上。
                    did_work = true;
                    self.discard_typed_after_text_failure(&mut state, text_origin);
                }
                continue;
            }
            did_work = true;
            if state.core.is_none() {
                note_text_finished(&self.text_cancel, origin);
                let _ = pending.reply.send(Err(ConsoleError::hub(
                    HubFail::Ended,
                    "console session has ended",
                )));
                continue;
            }
            let is_text = origin.is_some();
            let (result, ai_grant_after) = {
                let core = state.core.as_mut().expect("core checked");
                let result = core.apply_with_text_cancel(
                    channel,
                    pending.control.clone(),
                    pending.text_epoch,
                    Some(&pending.cancelled),
                );
                (result, core.ai_grant())
            };
            // 无论 Ok/Err 都同步核心实际授权世代：本地输入在旧帧失败前
            // 已清除 core grant 时，快照也不能继续保留旧值。
            self.text_cancel
                .ai_grant
                .store(ai_grant_after, Ordering::Relaxed);
            note_text_finished(&self.text_cancel, origin);
            match result {
                Ok(report) => {
                    // 本地掠过在 AI 持权时会被忽略（report.pointer=None），
                    // 不算真正发送到来宾的输入，不触发提前刷新。
                    let picture_input = is_picture_input(&pending.control)
                        && !matches!(
                            &pending.control,
                            Control::PointerMove { .. }
                                | Control::Ai(AiInput::PointerMove { .. })
                                if report.pointer.is_none()
                        );
                    if picture_input && !state.refresh_pending {
                        // 以输入控制完成时的推进时刻为合并窗口起点；后续输入不推迟
                        // 它，既让紧随的同帧输入先落地，也不让连续输入饿死刷新。
                        state.refresh_pending = true;
                        state.refresh_requested_at = Some(clock_now(now, serve_started));
                    }
                    if report.power_down_sent {
                        state.power_down_sent = true;
                    }
                    if report.reset_sent {
                        state.reset_sent = true;
                    }
                    let _ = pending.reply.send(Ok(report));
                }
                Err(error) => {
                    if is_text
                        && !error.is_session_dead()
                        && !self.end_requested.load(Ordering::Acquire)
                        && !self.detach_pending_for(state.session)
                    {
                        // 文本没有完整确认：排在其后的同来源输入不能继续落到
                        // 半条命令上（尤其 Enter/Shift）。只丢弃输入，不重放
                        // 原文本；安全释放/接管/停止仍保留在后面。会话结束或
                        // 关窗由对应路径整队列丢弃并报告各自稳定错误。
                        let text_origin = origin.expect("text control has a source");
                        self.discard_typed_after_text_failure(&mut state, text_origin);
                    }
                    if error.is_session_dead() {
                        state.core = None;
                        state.frame = None;
                        clear_refresh_pending(&mut state);
                        state.ended = Some("QMP 通道已断开；控制台不能再发送输入".to_owned());
                        drain_pending_ended(&mut state, &self.text_cancel);
                        self.clear_text_cancel_session();
                    }
                    state.last_error = Some(ErrorInfo::from_error(&error));
                    let _ = pending.reply.send(Err(error));
                }
            }
        }
        if self.end_requested.load(Ordering::Acquire) {
            if did_work {
                self.work.notify_all();
            }
            return did_work;
        }
        // 长文本或最后一条输入期间也可能刚到达 detach；先消费清理，
        // 不再为已关闭窗口安排或执行刷新。
        if self.take_detach_for(&mut state, channel) {
            self.work.notify_all();
            return true;
        }
        if state.core.is_some() && state.watching {
            // 控制可能耗时数百毫秒；post-control 到期判断与时间戳以入口时间
            // 加上本次 serve 已消耗的真实时间推进，避免旧入口时间造成背靠背采集。
            let capture_now = clock_now(now, serve_started);
            if !captured_this_tick
                && state.pending.is_empty()
                && self.capture_is_due(&state, capture_now)
            {
                did_work = true;
                self.capture_once(&mut state, channel, capture_now);
            }
        }
        if did_work {
            self.work.notify_all();
        }
        did_work
    }

    /// 阻塞到有请求、有一帧待采或超时。用于替代监督循环里的 `sleep`，避免
    /// 为了低延迟输入改成忙轮询；同时把等待上限压到 `timeout`，防止提前刷新
    /// 或基线间隔把监督线程自己的串口/状态轮询饿死。
    pub fn wait_for_work(&self, timeout: Duration) {
        let state = self.lock();
        if !state.pending.is_empty() {
            return;
        }
        let timeout = timeout.max(Duration::from_millis(1));
        let wait = self
            .capture_wait(&state, Instant::now())
            .map_or(timeout, |due| due.min(timeout));
        if wait.is_zero() {
            return;
        }
        let _ = self
            .work
            .wait_timeout(state, wait)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HubState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 文本失败后推进对应失败屏障并丢弃队列中受影响的键入；屏障先推进，
    /// 保证已经捕获旧屏障、阻塞在 state 锁上的并发提交在释放后被拒绝。
    fn discard_typed_after_text_failure(&self, state: &mut HubState, origin: TextOrigin) {
        match origin {
            TextOrigin::Local => {
                self.local_typed_abort.fetch_add(1, Ordering::Release);
            }
            TextOrigin::Ai => {
                self.ai_typed_abort.fetch_add(1, Ordering::Release);
            }
        }
        let mut kept = VecDeque::new();
        while let Some(pending) = state.pending.pop_front() {
            let drop = is_typed_input(&pending.control)
                && (origin == TextOrigin::Local || matches!(&pending.control, Control::Ai(_)));
            if !drop {
                kept.push_back(pending);
                continue;
            }
            note_text_finished(&self.text_cancel, text_origin(&pending.control));
            let _ = pending.reply.send(Err(ConsoleError::hub(
                HubFail::Cancelled,
                "preceding text was not fully acknowledged; queued typing was discarded",
            )));
        }
        state.pending = kept;
    }

    /// 只有 detach 会话号等于当前会话才算有效请求；旧会话残留（小于当前
    /// 会话）只做一次 CAS 清理，绝不能影响新会话的队列/丢弃判断。
    fn detach_pending_for(&self, session: u64) -> bool {
        session != 0 && self.detach_session.load(Ordering::Acquire) == session
    }

    /// 监督线程在同一状态锁内清理已关闭的观察和排队输入，并释放仍按住的键。
    /// 清空精确选屏的错误副本，让下一次观察在重新采集后报告结果。
    fn take_detach_for(&self, state: &mut HubState, channel: &mut dyn Channel) -> bool {
        let session = self.detach_session.load(Ordering::Acquire);
        if session == 0 {
            return false;
        }
        if state.session != session {
            // 只清掉仍是这个旧值的标记；若并发已写入新会话请求则保留。
            let _ = self.detach_session.compare_exchange(
                session,
                0,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            return false;
        }
        if self
            .detach_session
            .compare_exchange(session, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        state.watching = false;
        state.capture_wanted = false;
        state.capture_error = None;
        clear_refresh_pending(state);
        discard_pending_all(
            state,
            &self.text_cancel,
            HubFail::Cancelled,
            "window detached; queued input was discarded".to_owned(),
        );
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

/// 成对清除提前刷新标记与合并窗口起点；会话切换、关窗清理和一次采集后都
/// 必须成对清除，避免旧输入的完成时刻污染下一会话或下一次刷新窗口。
fn clear_refresh_pending(state: &mut HubState) {
    state.refresh_pending = false;
    state.refresh_requested_at = None;
}

/// 把调用方传入的入口时间推进本次 serve 已消耗的真实时间。
///
/// 生产监督线程在循环入口传 `Instant::now()`，长文本分批或慢 QMP 输入后若
/// 仍用入口时间记录 `last_capture`/刷新起点，会误判限速已过并触发背靠背
/// `screendump`；测试注入模拟未来 `now` 时加极短真实耗时不破坏模拟时刻语义。
fn clock_now(entry: Instant, serve_started: Instant) -> Instant {
    entry.checked_add(serve_started.elapsed()).unwrap_or(entry)
}

/// 丢弃整个待处理队列并回报稳定错误；丢弃 Text 时同步归还来源计数，
/// 避免会话切换/关窗后旧计数污染新会话的本地/AI 排队判断。
fn discard_pending_all(
    state: &mut HubState,
    cancel: &TextCancelState,
    kind: HubFail,
    detail: String,
) {
    while let Some(pending) = state.pending.pop_front() {
        note_text_finished(cancel, text_origin(&pending.control));
        let _ = pending
            .reply
            .send(Err(ConsoleError::hub(kind, detail.clone())));
    }
}

/// 会话断开/结束时统一回绝待处理队列，并用当前 ended 原因作为稳定细节；
/// 丢弃 Text 时同步归还计数，避免旧会话计数残留影响下一次 begin_session。
fn drain_pending_ended(state: &mut HubState, cancel: &TextCancelState) {
    let detail = state
        .ended
        .clone()
        .unwrap_or_else(|| "console session has ended".to_owned());
    discard_pending_all(state, cancel, HubFail::Ended, detail);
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
    use crate::error::QmpFail;
    use crate::frame::ScreendumpDevice;
    use crate::geometry::{Viewport, ViewportPoint};
    use serde_json::{Value, json};

    struct TestChannel {
        usable: bool,
        mice: Value,
        ppm: Vec<u8>,
        events: Vec<Value>,
        input_requests: usize,
        reject_input_at: Option<usize>,
        screendump_requests: usize,
        screendump_fail: Option<QmpFail>,
        command_log: Vec<String>,
        input_delay: Duration,
    }

    impl TestChannel {
        fn new(width: u32, height: u32) -> Self {
            let mut ppm = format!("P6\n{width} {height}\n255\n").into_bytes();
            ppm.extend(std::iter::repeat_n(3u8, (width * height * 3) as usize));
            TestChannel {
                usable: true,
                mice: json!([{"name": "tablet", "index": 0, "current": true, "absolute": true}]),
                ppm,
                events: Vec::new(),
                input_requests: 0,
                reject_input_at: None,
                screendump_requests: 0,
                screendump_fail: None,
                command_log: Vec::new(),
                input_delay: Duration::ZERO,
            }
        }
    }

    impl Channel for TestChannel {
        /// 模拟 QMP 客户端解包后的 return 值，指针列表在该层是数组。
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
            if matches!(command, "screendump" | "input-send-event") {
                self.command_log.push(command.to_owned());
            }
            match command {
                "query-mice" => Ok(self.mice.clone()),
                "screendump" => {
                    self.screendump_requests += 1;
                    if let Some(kind) = self.screendump_fail {
                        return Err(ConsoleError::qmp(
                            "screendump",
                            kind,
                            Some("screendump"),
                            None,
                            "test screendump failure",
                        ));
                    }
                    let path = arguments
                        .and_then(|value| value.get("filename").cloned())
                        .and_then(|value| value.as_str().map(str::to_owned))
                        .expect("filename");
                    std::fs::write(path, &self.ppm)
                        .map_err(|err| ConsoleError::io("test screendump", &err))?;
                    Ok(json!({}))
                }
                "input-send-event" => {
                    if !self.input_delay.is_zero() {
                        std::thread::sleep(self.input_delay);
                    }
                    self.input_requests += 1;
                    if self.reject_input_at == Some(self.input_requests) {
                        return Err(ConsoleError::qmp(
                            "input-send-event",
                            QmpFail::CommandRejected,
                            Some("input-send-event"),
                            Some("1"),
                            "rejected by test script",
                        ));
                    }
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

    /// 模拟真实 QMP return 形状。恢复只通告正在使用的相对设备，安装后的会话
    /// 在报告当前 virtio tablet 后才通告绝对坐标，能力不能跨阶段继承。
    #[test]
    fn query_mice_array_announces_current_pointer_per_session() {
        let root = std::env::temp_dir().join(format!("taovm-hub-mice-{}", std::process::id()));
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(32, 24);
        let mut last_session = 0;
        for phase in ["恢复", "首次启动", "设置助理", "运行中"] {
            let (device, absolute) = if phase == "恢复" {
                channel.mice = json!([
                    {"name": "QEMU PS/2 Mouse", "index": 1, "current": true, "absolute": false}
                ]);
                ("QEMU PS/2 Mouse", false)
            } else {
                channel.mice = json!([
                    {"name": "QEMU Virtio Tablet", "index": 2, "current": true, "absolute": true}
                ]);
                ("QEMU Virtio Tablet", true)
            };
            let session = hub
                .begin_session(phase, &mut channel, options(&root))
                .unwrap();
            assert!(last_session < session);
            let status = hub.status();
            assert_eq!(status.session, session);
            assert_eq!(status.pointer_device.as_deref(), Some(device));
            assert_eq!(status.absolute_pointer, absolute);
            assert!(status.last_error.is_none());
            hub.end_session("phase ended");
            assert!(!hub.status().absolute_pointer);
            last_session = session;
        }
    }

    /// 缺少当前设备或首选设备为相对鼠标时关闭绝对定位，畸形数据要有结构化错误。
    #[test]
    fn query_mice_only_trusts_unambiguous_current_device() {
        let root =
            std::env::temp_dir().join(format!("taovm-hub-mice-invalid-{}", std::process::id()));
        let first = json!({"name": "relative", "index": 0, "current": true, "absolute": false});
        let second = json!({"name": "tablet", "index": 1, "current": true, "absolute": true});
        let standby = json!({"name": "tablet", "index": 1, "current": false, "absolute": true});
        for (mice, device, error) in [
            (json!([]), None, None),
            (json!([first, standby]), Some("relative"), None),
            (json!([first, second]), None, Some("qmp_malformed")),
            (
                json!([{"current": true, "absolute": true}]),
                None,
                Some("qmp_malformed"),
            ),
            (json!({"mice": [second]}), None, Some("qmp_malformed")),
        ] {
            let hub = ConsoleHub::new();
            let mut channel = TestChannel::new(32, 24);
            channel.mice = mice;
            hub.begin_session("测试", &mut channel, options(&root))
                .unwrap();
            let status = hub.status();
            assert!(!status.absolute_pointer);
            assert_eq!(status.pointer_device.as_deref(), device);
            assert_eq!(
                status.last_error.as_ref().map(|error| error.code.as_str()),
                error
            );
        }
    }

    /// 会话代次决定入口可用性，首帧和窗口观察状态不影响连接判断。
    #[test]
    fn session_generation_and_detach_are_explicit() {
        let root = std::env::temp_dir().join(format!("taovm-hub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        assert!(!hub.has_live_session());
        let mut channel = TestChannel::new(32, 24);
        let session = hub
            .begin_session("设置助理", &mut channel, options(&root))
            .expect("begin");
        assert!(session >= 1);
        assert!(hub.has_live_session());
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
        assert!(hub.has_live_session());
        hub.end_session("phase ended");
        assert!(!hub.has_live_session());
        assert!(!hub.status().attached);
        assert!(hub.status().ended.is_some());
    }

    /// 精确选屏拒绝要传给等待者，兼容选择器通过状态报告错误，重试成功后恢复帧交付。
    #[test]
    fn capture_wait_reports_required_display_failure_and_recovers() {
        let root = std::env::temp_dir().join(format!("taovm-hub-display-{}", std::process::id()));
        for device in [
            None,
            Some(ScreendumpDevice::Preferred("ubuntu-console".to_owned())),
            Some(ScreendumpDevice::Required { id: "gfx", head: 0 }),
        ] {
            let required = matches!(device, Some(ScreendumpDevice::Required { .. }));
            let compatible = matches!(device, Some(ScreendumpDevice::Preferred(_)));
            let hub = ConsoleHub::new();
            let mut channel = TestChannel::new(32, 24);
            let mut options = options(&root);
            options.screendump_device = device;
            let session = hub
                .begin_session("运行中", &mut channel, options)
                .expect("begin");
            let now = Instant::now();
            channel.screendump_fail = Some(QmpFail::CommandRejected);
            hub.watch(session).expect("watch");
            assert!(hub.serve(&mut channel, now));
            let result = hub.wait_frame(session, 0, Duration::ZERO);
            if required {
                assert_eq!(
                    result.expect_err("required display").code(),
                    "qmp_command_rejected"
                );
            } else {
                assert!(result.expect("compatible wait contract").is_none());
            }
            assert_eq!(
                hub.status().last_error.expect("capture diagnostic").code,
                "qmp_command_rejected"
            );
            assert!(hub.status().frame.is_none());
            assert_eq!(channel.screendump_requests, 1 + usize::from(compatible));

            channel.screendump_fail = None;
            assert!(hub.serve(&mut channel, now + CAPTURE_INTERVAL));
            let frame = hub
                .wait_frame(session, 0, Duration::ZERO)
                .expect("retry")
                .expect("frame");
            assert_eq!(frame.marker.session, session);
            assert!(hub.status().last_error.is_none());
        }
        std::fs::remove_dir_all(root).expect("cleanup");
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

    /// 在显式模拟时刻服务一条已入队控制；线程只用于覆盖有界队列提交路径，
    /// 调度时间完全由 `now` 注入，不依赖真实时钟差，测试可重复。
    fn apply_control_and_serve(
        hub: &ConsoleHub,
        channel: &mut dyn Channel,
        session: u64,
        control: Control,
        now: Instant,
    ) -> std::result::Result<ControlReport, ConsoleError> {
        std::thread::scope(|scope| {
            let submit = scope.spawn(move || hub.submit(session, control, Duration::from_secs(2)));
            wait_for_pending(hub);
            hub.serve(channel, now);
            submit.join().expect("submit thread")
        })
    }

    /// 零超时 `wait_frame` 只设置观察者“还要下一帧”的标记并立即返回；
    /// 用零超时代替真实等待，保证测试不引入时间抖动。
    fn arm_next_frame(hub: &ConsoleHub, session: u64, after_seq: u64) {
        assert!(
            hub.wait_frame(session, after_seq, Duration::ZERO)
                .expect("arm wait_frame")
                .is_none(),
            "armed frame request must not already have a newer frame"
        );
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

    /// 慢速 QMP 取帧期间，桌面入口查询和关窗均不等待会话状态锁。
    #[test]
    fn detach_does_not_wait_for_slow_capture() {
        struct SlowChannel {
            ppm: Vec<u8>,
            started: SyncSender<()>,
        }

        impl Channel for SlowChannel {
            /// 指针探测遵循 QMP 数组格式。只延迟取帧以模拟关窗与采集的竞态。
            fn execute(&mut self, command: &str, arguments: Option<Value>) -> Result<Value> {
                match command {
                    "query-mice" => Ok(json!([
                        {"name": "slow-tablet", "index": 0, "current": true, "absolute": true}
                    ])),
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
            // 并发 submit 会持有入队门禁并阻塞在 state 上；detach 不能等这把门禁。
            let submit =
                scope.spawn(|| hub.submit(session, Control::Takeover, Duration::from_secs(2)));
            while hub.text_cancel_admission.try_lock().is_ok() {
                std::thread::yield_now();
            }
            let started = Instant::now();
            assert!(hub.has_live_session());
            hub.detach(session);
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_millis(100),
                "live session probe or detach blocked behind capture/admission for {elapsed:?}"
            );
            assert!(serve.join().expect("serve thread"));
            assert!(!hub.status().watching);
            assert!(hub.status().attached, "detach must not stop the VM");
            hub.end_session("测试结束");
            assert!(submit.join().expect("submit thread").is_err());
        });
        assert!(!hub.status().watching);
        assert!(!hub.status().attached);
    }

    /// 取消策略按来源区分：显式停止/接管动作总是取消长文本；本地接续
    /// Enter/Shift 在本地长文本之后保持排队，只在本地没有未完成文本时
    /// 抢占并取消 AI 长文本；AI 自己的接续输入不取消前一条文本。
    #[test]
    fn text_cancel_respects_source_and_follow_up_order() {
        let frame = crate::frame::FrameId { session: 1, seq: 1 };
        let state = TextCancelState {
            session: AtomicU64::new(7),
            epoch: AtomicU64::new(10),
            ai_grant: AtomicU64::new(1),
            outstanding_local_texts: AtomicUsize::new(0),
            outstanding_ai_texts: AtomicUsize::new(0),
        };
        let named = Control::NamedKey {
            frame,
            key: crate::keys::NamedKey::Return,
        };
        // 显式动作不依赖计数：旧测试仍要求 epoch 递增。
        assert_eq!(
            plan_text_cancel(&state, 7, &Control::Takeover).unwrap(),
            (None, true)
        );
        assert_eq!(state.epoch.load(Ordering::Relaxed), 11);
        assert_eq!(
            plan_text_cancel(&state, 7, &Control::AiRelease { grant: 1 }).unwrap(),
            (None, true)
        );
        assert_eq!(state.epoch.load(Ordering::Relaxed), 12);

        // AI 长文本尚未完成时，本地 Enter 抢占并取消 AI。
        state.outstanding_ai_texts.store(1, Ordering::Relaxed);
        assert_eq!(plan_text_cancel(&state, 7, &named).unwrap(), (None, true));
        assert_eq!(state.epoch.load(Ordering::Relaxed), 13);

        // 本地长文本尚未完成时，本地 Enter/后续文本必须排在它后面，不能取消。
        state.outstanding_local_texts.store(1, Ordering::Relaxed);
        let before = state.epoch.load(Ordering::Relaxed);
        let local_text = Control::Text {
            frame,
            text: "x".to_owned(),
        };
        assert_eq!(
            plan_text_cancel(&state, 7, &local_text).unwrap(),
            (Some(before), false)
        );
        assert_eq!(plan_text_cancel(&state, 7, &named).unwrap(), (None, false));
        assert_eq!(state.epoch.load(Ordering::Relaxed), before);

        // AI 自己的接续输入同样只排队，不取消正在发送的 AI 文本。
        state.outstanding_local_texts.store(0, Ordering::Relaxed);
        let ai_named = Control::Ai(crate::core::AiInput::NamedKey {
            frame,
            key: crate::keys::NamedKey::Return,
        });
        assert_eq!(
            plan_text_cancel(&state, 7, &ai_named).unwrap(),
            (None, false)
        );
        assert_eq!(state.epoch.load(Ordering::Relaxed), before);
        // 视口/截图/掠过不是输入意图，即使有 AI 长文本也不取消。
        assert_eq!(
            plan_text_cancel(
                &state,
                7,
                &Control::SetViewport {
                    width: 1.0,
                    height: 1.0,
                }
            )
            .unwrap(),
            (None, false)
        );
        assert_eq!(
            plan_text_cancel(&state, 7, &Control::Screenshot).unwrap(),
            (None, false)
        );
    }

    /// 文本在入队时捕获 epoch；旧 session/旧 grant/0 grant 不取消新文本。
    #[test]
    fn text_cancel_is_scoped_to_session_and_current_grant() {
        let frame = crate::frame::FrameId { session: 7, seq: 1 };
        let state = TextCancelState {
            session: AtomicU64::new(7),
            epoch: AtomicU64::new(10),
            ai_grant: AtomicU64::new(2),
            outstanding_local_texts: AtomicUsize::new(0),
            outstanding_ai_texts: AtomicUsize::new(0),
        };
        let text = Control::Ai(crate::core::AiInput::Text {
            frame,
            text: "x".to_owned(),
        });
        assert_eq!(
            plan_text_cancel(&state, 7, &text).unwrap(),
            (Some(10), false)
        );

        let takeover = Control::Takeover;
        assert_eq!(
            plan_text_cancel(&state, 7, &takeover).unwrap(),
            (None, true)
        );
        assert_eq!(state.epoch.load(Ordering::Relaxed), 11);

        let before = state.epoch.load(Ordering::Relaxed);
        assert!(plan_text_cancel(&state, 6, &takeover).is_err());
        assert_eq!(state.epoch.load(Ordering::Relaxed), before);

        let old_release = Control::AiRelease { grant: 1 };
        assert_eq!(
            plan_text_cancel(&state, 7, &old_release).unwrap(),
            (None, false)
        );
        let zero_release = Control::AiRelease { grant: 0 };
        assert_eq!(
            plan_text_cancel(&state, 7, &zero_release).unwrap(),
            (None, false)
        );
        assert_eq!(state.epoch.load(Ordering::Relaxed), before);
    }

    /// 旧 session 的 submit/detach 不递增新会话的取消世代。
    #[test]
    fn stale_submit_and_detach_do_not_cancel_new_text() {
        let hub = ConsoleHub::new();
        hub.text_cancel.session.store(7, Ordering::Relaxed);
        hub.text_cancel.epoch.store(10, Ordering::Relaxed);
        hub.text_cancel.ai_grant.store(2, Ordering::Relaxed);
        let error = hub
            .submit(6, Control::Takeover, Duration::from_millis(1))
            .expect_err("stale submit");
        assert_eq!(error.code(), "console_stale_session");
        assert_eq!(hub.text_cancel.epoch.load(Ordering::Relaxed), 10);

        hub.detach(6);
        assert_eq!(hub.text_cancel.epoch.load(Ordering::Relaxed), 10);
        hub.detach(7);
        assert_eq!(hub.text_cancel.epoch.load(Ordering::Relaxed), 11);
    }

    /// 本地输入的 epoch 递增与入队必须原子；它阻塞在 state 锁时，AI 文本
    /// 不能拿新 epoch 抢先入队。
    #[test]
    fn local_input_enqueue_is_atomic_with_cancel_epoch() {
        let root = std::env::temp_dir().join(format!("taovm-hub-admit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(32, 24);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        hub.watch(session).expect("watch");

        let state_guard = hub.lock();
        std::thread::scope(|scope| {
            let local =
                scope.spawn(|| hub.submit(session, Control::Takeover, Duration::from_secs(2)));
            while hub.text_cancel.epoch.load(Ordering::Relaxed) == 0 {
                std::thread::yield_now();
            }
            assert!(
                hub.text_cancel_admission.try_lock().is_err(),
                "local input must hold admission until enqueued"
            );
            let text = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::Ai(crate::core::AiInput::Text {
                        frame: crate::frame::FrameId { session, seq: 1 },
                        text: "A".to_owned(),
                    }),
                    Duration::from_secs(2),
                )
            });
            assert!(
                hub.text_cancel_admission.try_lock().is_err(),
                "AI text must not pass local input's admission"
            );
            drop(state_guard);
            loop {
                let state = hub.lock();
                if state.pending.len() == 2 {
                    break;
                }
                drop(state);
                std::thread::yield_now();
            }
            {
                let state = hub.lock();
                let pending: Vec<_> = state.pending.iter().collect();
                assert!(matches!(pending[0].control, Control::Takeover));
                assert!(matches!(
                    pending[1].control,
                    Control::Ai(crate::core::AiInput::Text { .. })
                ));
                assert_eq!(pending[1].text_epoch, Some(1));
            }
            hub.end_session("测试结束");
            assert!(local.join().expect("local join").is_err());
            assert!(text.join().expect("text join").is_err());
        });
    }

    /// 控制失败也必须同步核心实际授权世代：本地 PointerPress 在旧帧拒绝前
    /// 已清 grant，随后 grant=2 的迟到释放不能再取消文本。
    #[test]
    fn failed_local_pointer_syncs_cleared_ai_grant() {
        fn apply(
            hub: &ConsoleHub,
            channel: &mut TestChannel,
            session: u64,
            control: Control,
        ) -> Result<ControlReport> {
            std::thread::scope(|scope| {
                let submit = scope.spawn(|| hub.submit(session, control, Duration::from_secs(2)));
                while !submit.is_finished() {
                    hub.serve(channel, Instant::now());
                    std::thread::yield_now();
                }
                submit.join().expect("submit thread")
            })
        }

        let root = std::env::temp_dir().join(format!("taovm-hub-grant-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(32, 24);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        hub.watch(session).expect("watch");
        apply(&hub, &mut channel, session, Control::FocusGained).expect("focus");
        let _ = hub.wait_frame(session, 0, Duration::from_millis(10));
        hub.serve(&mut channel, Instant::now());
        let frame = hub.status().frame.expect("captured frame");
        apply(&hub, &mut channel, session, Control::AiClaim).expect("claim");
        assert_eq!(hub.text_cancel.ai_grant.load(Ordering::Relaxed), 1);

        let error = apply(
            &hub,
            &mut channel,
            session,
            Control::PointerPress {
                frame: crate::frame::FrameId {
                    session,
                    seq: frame.seq + 100,
                },
                at: ViewportPoint { x: 1.0, y: 1.0 },
                button: crate::input::MouseButton::Left,
            },
        )
        .expect_err("stale local pointer must fail gate");
        assert_eq!(error.code(), "input_frame_mismatch");
        assert_eq!(
            hub.text_cancel.ai_grant.load(Ordering::Relaxed),
            0,
            "failed local pointer already cleared core grant"
        );

        let before = hub.text_cancel.epoch.load(Ordering::Relaxed);
        assert_eq!(
            plan_text_cancel(&hub.text_cancel, session, &Control::AiRelease { grant: 1 }).unwrap(),
            (None, false)
        );
        assert_eq!(
            plan_text_cancel(&hub.text_cancel, session, &Control::AiRelease { grant: 0 }).unwrap(),
            (None, false)
        );
        assert_eq!(hub.text_cancel.epoch.load(Ordering::Relaxed), before);
        hub.end_session("测试结束");
    }

    /// 有界等待待处理队列达到指定条数；测试用真实线程提交阻塞请求，失败即报
    /// 超时而不是无限等待。
    fn wait_for_pending_len(hub: &ConsoleHub, expected: usize) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if hub.lock().pending.len() >= expected {
                return;
            }
            assert!(Instant::now() < deadline, "control was not enqueued");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// 建立观察并采一帧，返回绑定帧身份；用于后续输入闸门测试。
    fn ready_frame(
        hub: &ConsoleHub,
        channel: &mut dyn Channel,
        session: u64,
    ) -> crate::frame::FrameId {
        hub.watch(session).expect("watch");
        let _ = hub.wait_frame(session, 0, Duration::from_millis(1));
        hub.serve(channel, Instant::now());
        hub.status().frame.expect("captured frame").id()
    }

    /// 本地长文本后接本地 Enter：两条控制都在执行前入队时，Enter 必须等
    /// 文本完整发完再执行，不能把本地文本从中间取消；事件只出现一次。
    #[test]
    fn local_long_text_then_enter_queues_in_order_once() {
        let root = std::env::temp_dir().join(format!("taovm-hub-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(1280, 800);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        let frame = ready_frame(&hub, &mut channel, session);
        hub.lock().core.as_mut().expect("core").focus_gained();
        let text = "umask 077 && echo ok";
        let expected = text.chars().count();
        std::thread::scope(|scope| {
            let text_call = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::Text {
                        frame,
                        text: text.to_owned(),
                    },
                    Duration::from_secs(5),
                )
            });
            wait_for_pending_len(&hub, 1);
            let enter_call = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::NamedKey {
                        frame,
                        key: crate::keys::NamedKey::Return,
                    },
                    Duration::from_secs(5),
                )
            });
            wait_for_pending_len(&hub, 2);
            assert!(hub.serve(&mut channel, Instant::now()));
            let typed = text_call
                .join()
                .expect("text join")
                .expect("text must complete")
                .typed
                .expect("typed report");
            assert_eq!(
                typed.strokes, expected,
                "Enter must not truncate local text"
            );
            enter_call
                .join()
                .expect("enter join")
                .expect("Enter must execute after text");
        });
        let ret_events: Vec<_> = channel
            .events
            .iter()
            .filter(|event| event["data"]["key"]["data"] == json!("ret"))
            .collect();
        assert_eq!(
            ret_events.len(),
            2,
            "Enter down/up must appear exactly once"
        );
        assert_eq!(ret_events[0]["data"]["down"], json!(true));
        assert_eq!(ret_events[1]["data"]["down"], json!(false));
        assert_eq!(
            channel.events.last().expect("last event")["data"]["key"]["data"].as_str(),
            Some("ret")
        );
        hub.end_session("测试结束");
    }

    /// 本地输入抢占 AI 长文本时取消 AI 文本，但必须保留触发接管的本地键，
    /// 同时丢弃排在后面的 AI Enter；不能在半条 AI 文本后补发 AI 回车。
    #[test]
    fn local_input_cancels_ai_text_and_discards_queued_ai_enter() {
        let root = std::env::temp_dir().join(format!("taovm-hub-ai-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(1280, 800);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        let frame = ready_frame(&hub, &mut channel, session);
        {
            let mut state = hub.lock();
            let core = state.core.as_mut().expect("core");
            core.focus_gained();
            core.apply(&mut channel, Control::AiClaim)
                .expect("ai claim");
        }
        std::thread::scope(|scope| {
            let ai_text = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::Ai(crate::core::AiInput::Text {
                        frame,
                        text: "abc".to_owned(),
                    }),
                    Duration::from_secs(5),
                )
            });
            wait_for_pending_len(&hub, 1);
            let ai_enter = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::Ai(crate::core::AiInput::NamedKey {
                        frame,
                        key: crate::keys::NamedKey::Return,
                    }),
                    Duration::from_secs(5),
                )
            });
            wait_for_pending_len(&hub, 2);
            let local_key = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::Text {
                        frame,
                        text: "x".to_owned(),
                    },
                    Duration::from_secs(5),
                )
            });
            wait_for_pending_len(&hub, 3);
            assert!(hub.serve(&mut channel, Instant::now()));
            let ai_err = ai_text
                .join()
                .expect("ai text join")
                .expect_err("AI text must be canceled by local input");
            assert_eq!(ai_err.code(), "input_cancelled");
            let enter_err = ai_enter
                .join()
                .expect("ai enter join")
                .expect_err("queued AI Enter must be discarded");
            assert_eq!(enter_err.code(), "console_cancelled");
            let local = local_key
                .join()
                .expect("local join")
                .expect("local takeover key must land");
            assert_eq!(local.typed.expect("typed").strokes, 1);
        });
        let qcodes: Vec<&str> = channel
            .events
            .iter()
            .filter_map(|event| event["data"]["key"]["data"].as_str())
            .collect();
        assert_eq!(qcodes, vec!["x", "x"], "only local x may be sent");
        assert!(
            !qcodes.contains(&"ret"),
            "discarded AI Enter must not be sent"
        );
    }

    /// 慢取帧通道：第一次 `screendump` 发出后阻塞，直到测试显式放行；
    /// 用来确定性模拟取帧在途时发生关窗/切会话以及取消后的恢复。
    struct BlockingCaptureChannel {
        inner: TestChannel,
        block_next_capture: bool,
        started: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }

    impl Channel for BlockingCaptureChannel {
        fn execute(&mut self, command: &str, arguments: Option<Value>) -> Result<Value> {
            if command == "screendump" && self.block_next_capture {
                self.block_next_capture = false;
                let _ = self.started.send(());
                let _ = self.release.recv_timeout(Duration::from_secs(3));
            }
            self.inner.execute(command, arguments)
        }

        fn is_usable(&self) -> bool {
            self.inner.is_usable()
        }
    }

    /// 慢输入通道：第一个 `input-send-event` 发出后阻塞，直到测试显式放行；
    /// 用来确定性模拟长文本正在分批执行时发生关窗/切会话。
    struct BlockingChannel {
        inner: TestChannel,
        block_next_input: bool,
        started: std::sync::mpsc::SyncSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }

    impl Channel for BlockingChannel {
        fn execute(&mut self, command: &str, arguments: Option<Value>) -> Result<Value> {
            if command == "input-send-event" && self.block_next_input {
                self.block_next_input = false;
                let _ = self.started.send(());
                let _ = self.release.recv_timeout(Duration::from_secs(3));
            }
            self.inner.execute(command, arguments)
        }

        fn is_usable(&self) -> bool {
            self.inner.is_usable()
        }
    }

    /// 长文本执行中 detach：取消后续批次、丢弃已排队 Enter，只释放按键，
    /// 不得把 Return 补到已截断文本上，也不得停止会话（attached 仍为真）。
    #[test]
    fn detach_during_text_discards_queued_enter() {
        let root =
            std::env::temp_dir().join(format!("taovm-hub-detach-text-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let mut channel = BlockingChannel {
            inner: TestChannel::new(1280, 800),
            block_next_input: true,
            started: started_tx,
            release: release_rx,
        };
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        let frame = ready_frame(&hub, &mut channel, session);
        {
            let mut state = hub.lock();
            state.core.as_mut().expect("core").focus_gained();
            state
                .core
                .as_mut()
                .expect("core")
                .apply(&mut channel, Control::AiClaim)
                .expect("ai claim");
        }
        std::thread::scope(|scope| {
            let hub_ref = &hub;
            let text_call = scope.spawn(|| {
                hub_ref.submit(
                    session,
                    Control::Ai(crate::core::AiInput::Text {
                        frame,
                        text: "ab".to_owned(),
                    }),
                    Duration::from_secs(5),
                )
            });
            wait_for_pending_len(hub_ref, 1);
            let enter_call = scope.spawn(|| {
                hub_ref.submit(
                    session,
                    Control::Ai(crate::core::AiInput::NamedKey {
                        frame,
                        key: crate::keys::NamedKey::Return,
                    }),
                    Duration::from_secs(5),
                )
            });
            wait_for_pending_len(hub_ref, 2);
            let serve = scope.spawn(move || {
                let worked = hub_ref.serve(&mut channel, Instant::now());
                (worked, channel)
            });
            started_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("text request started");
            hub.detach(session);
            release_tx.send(()).expect("release text request");
            let (worked, channel) = serve.join().expect("serve join");
            assert!(worked);
            let text_err = text_call
                .join()
                .expect("text join")
                .expect_err("detach must cancel text");
            assert_eq!(text_err.code(), "input_cancelled");
            assert!(text_err.is_ambiguous(), "first batch was already written");
            let enter_err = enter_call
                .join()
                .expect("enter join")
                .expect_err("queued Enter must be discarded on detach");
            assert_eq!(enter_err.code(), "console_cancelled");
            assert!(
                channel
                    .inner
                    .events
                    .iter()
                    .all(|event| event["data"]["key"]["data"] != json!("ret")),
                "detach must not send queued Enter"
            );
            assert!(channel.inner.events.iter().any(|event| {
                event["type"] == json!("key") && event["data"]["key"]["data"] == json!("a")
            }));
        });
        assert!(!hub.status().watching);
        assert!(hub.status().attached, "detach must not stop the VM");
        hub.end_session("测试结束");
    }

    /// 本地长文本只发出第一批就被 QMP 明确拒绝：错误按已发出部分标记
    /// ambiguous，排队的本地 Enter 必须被丢弃且绝不再重试/重放文本。
    #[test]
    fn partial_text_rejection_discards_queued_enter_without_replay() {
        let root = std::env::temp_dir().join(format!("taovm-hub-partial-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(1280, 800);
        channel.reject_input_at = Some(2);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        let frame = ready_frame(&hub, &mut channel, session);
        hub.lock().core.as_mut().expect("core").focus_gained();
        std::thread::scope(|scope| {
            let text_call = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::Text {
                        frame,
                        text: "abc".to_owned(),
                    },
                    Duration::from_secs(5),
                )
            });
            wait_for_pending_len(&hub, 1);
            let enter_call = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::NamedKey {
                        frame,
                        key: crate::keys::NamedKey::Return,
                    },
                    Duration::from_secs(5),
                )
            });
            wait_for_pending_len(&hub, 2);
            assert!(hub.serve(&mut channel, Instant::now()));
            let text_err = text_call
                .join()
                .expect("text join")
                .expect_err("second batch rejected");
            assert_eq!(text_err.code(), "input_engine_rejected");
            assert!(text_err.is_ambiguous(), "first batch already wrote a/b");
            let enter_err = enter_call
                .join()
                .expect("enter join")
                .expect_err("Enter must be discarded after failed text");
            assert_eq!(enter_err.code(), "console_cancelled");
        });
        let qcodes: Vec<&str> = channel
            .events
            .iter()
            .filter_map(|event| event["data"]["key"]["data"].as_str())
            .collect();
        assert_eq!(
            qcodes,
            vec!["a", "a", "b", "b"],
            "no replay after rejection"
        );
        assert_eq!(
            channel.input_requests, 2,
            "only one accepted + one rejected request"
        );
        assert!(!qcodes.contains(&"ret"), "queued Enter must not be sent");
    }

    /// 排队中的 Text 自身超时被 serve 跳过时，排在它后面的本地 Enter 与
    /// 后续本地 Text 都必须被丢弃，不能在没有已确认文本的情况下执行。
    #[test]
    fn timed_out_queued_text_discards_same_origin_enter_and_text() {
        let root = std::env::temp_dir().join(format!("taovm-hub-totext-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(1280, 800);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        let frame = ready_frame(&hub, &mut channel, session);
        hub.lock().core.as_mut().expect("core").focus_gained();
        let timeout = hub
            .submit(
                session,
                Control::Text {
                    frame,
                    text: "ab".to_owned(),
                },
                Duration::from_millis(1),
            )
            .expect_err("queued text must time out without serve");
        assert_eq!(timeout.code(), "console_busy");
        std::thread::scope(|scope| {
            let enter_call = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::NamedKey {
                        frame,
                        key: crate::keys::NamedKey::Return,
                    },
                    Duration::from_secs(2),
                )
            });
            wait_for_pending_len(&hub, 2);
            let text_call = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::Text {
                        frame,
                        text: "x".to_owned(),
                    },
                    Duration::from_secs(2),
                )
            });
            wait_for_pending_len(&hub, 3);
            assert!(hub.serve(&mut channel, Instant::now()));
            let enter_err = enter_call
                .join()
                .expect("enter join")
                .expect_err("same-origin Enter must be discarded after queued text timeout");
            assert_eq!(enter_err.code(), "console_cancelled");
            let text_err = text_call
                .join()
                .expect("text join")
                .expect_err("same-origin Text must be discarded after queued text timeout");
            assert_eq!(text_err.code(), "console_cancelled");
        });
        assert!(channel.events.is_empty(), "no typed input may escape");
        assert_eq!(
            hub.text_cancel
                .outstanding_local_texts
                .load(Ordering::Relaxed),
            0,
            "discarded texts must release outstanding counts"
        );
        hub.end_session("测试结束");
    }

    /// 排队 AI Text 在等待本地长文本期间超时：只跳过/丢弃自己，绝不能
    /// 推进共享 epoch 把正在分批执行的本地文本截断。
    #[test]
    fn queued_ai_text_timeout_does_not_cancel_running_local_text() {
        let root = std::env::temp_dir().join(format!("taovm-hub-a-timeout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let mut channel = BlockingChannel {
            inner: TestChannel::new(1280, 800),
            block_next_input: true,
            started: started_tx,
            release: release_rx,
        };
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        let frame = ready_frame(&hub, &mut channel, session);
        hub.lock().core.as_mut().expect("core").focus_gained();
        std::thread::scope(|scope| {
            let hub_ref = &hub;
            let local_call = scope.spawn(|| {
                hub_ref.submit(
                    session,
                    Control::Text {
                        frame,
                        text: "abcd".to_owned(),
                    },
                    Duration::from_secs(5),
                )
            });
            wait_for_pending_len(hub_ref, 1);
            let ai_call = scope.spawn(|| {
                hub_ref.submit(
                    session,
                    Control::Ai(crate::core::AiInput::Text {
                        frame,
                        text: "zz".to_owned(),
                    }),
                    Duration::from_millis(100),
                )
            });
            wait_for_pending_len(hub_ref, 2);
            let epoch_before = hub_ref.text_cancel.epoch.load(Ordering::Relaxed);
            let serve = scope.spawn(move || {
                let worked = hub_ref.serve(&mut channel, Instant::now());
                (worked, channel)
            });
            started_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("local text batch started");
            let ai_err = ai_call
                .join()
                .expect("ai join")
                .expect_err("queued AI text must time out while local text is blocked");
            assert_eq!(ai_err.code(), "console_busy");
            assert_eq!(
                hub_ref.text_cancel.epoch.load(Ordering::Relaxed),
                epoch_before,
                "text timeout must not advance the shared cancel epoch"
            );
            release_tx.send(()).expect("release local text batch");
            let (worked, channel) = serve.join().expect("serve join");
            assert!(worked);
            let local = local_call
                .join()
                .expect("local join")
                .expect("running local text must complete despite queued AI text timeout");
            assert_eq!(local.typed.expect("typed").strokes, 4);
            let qcodes: Vec<&str> = channel
                .inner
                .events
                .iter()
                .filter_map(|event| event["data"]["key"]["data"].as_str())
                .collect();
            assert_eq!(
                qcodes,
                vec!["a", "a", "b", "b", "c", "c", "d", "d"],
                "local text must remain complete and timed-out AI text must not leak"
            );
        });
        hub.end_session("测试结束");
    }

    /// 旧会话残留/迟到 detach 写入的会话号与当前会话不匹配时：既不能停止
    /// 新会话观察，也不能让新会话文本失败后跳过丢弃排队 Enter。
    #[test]
    fn stale_detach_from_old_session_does_not_block_new_session_discard() {
        let root =
            std::env::temp_dir().join(format!("taovm-hub-stale-detach-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(1280, 800);
        let old = hub
            .begin_session("旧会话", &mut channel, options(&root))
            .expect("old begin");
        hub.end_session("旧会话结束");
        let session = hub
            .begin_session("新会话", &mut channel, options(&root))
            .expect("new begin");
        let frame = ready_frame(&hub, &mut channel, session);
        hub.lock().core.as_mut().expect("core").focus_gained();
        channel.reject_input_at = Some(1);
        let stale = if old != session { old } else { session + 1000 };
        hub.detach(stale);
        assert_eq!(
            hub.detach_session.load(Ordering::Acquire),
            0,
            "stale detach must not register against the new session"
        );
        // 模拟旧 detach 在旧会话结束/新会话开始后才落盘的迟到残留。
        hub.detach_session.store(stale, Ordering::Release);
        hub.watch(session)
            .expect("stale detach from an old session must not block current-session watch");
        std::thread::scope(|scope| {
            let text_call = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::Text {
                        frame,
                        text: "abc".to_owned(),
                    },
                    Duration::from_secs(5),
                )
            });
            wait_for_pending_len(&hub, 1);
            let enter_call = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::NamedKey {
                        frame,
                        key: crate::keys::NamedKey::Return,
                    },
                    Duration::from_secs(5),
                )
            });
            wait_for_pending_len(&hub, 2);
            assert!(hub.serve(&mut channel, Instant::now()));
            let text_err = text_call
                .join()
                .expect("text join")
                .expect_err("new session text rejected");
            assert_eq!(text_err.code(), "input_engine_rejected");
            let enter_err = enter_call
                .join()
                .expect("enter join")
                .expect_err("Enter must be discarded even with stale detach residue");
            assert_eq!(enter_err.code(), "console_cancelled");
        });
        assert!(
            channel.events.is_empty(),
            "no Enter may leak after failed text"
        );
        assert_eq!(hub.detach_session.load(Ordering::Acquire), 0);
        assert!(
            hub.status().watching,
            "stale detach must not stop observation"
        );
        hub.end_session("测试结束");
    }

    /// 长文本执行中切会话：结束请求必须先在短锁中取消/标记结束，不能等
    /// 最长 30 s 的文本跑完；旧队列里的 Enter 只能收到 ended 且绝不下发。
    #[test]
    fn end_session_during_text_discards_queued_enter() {
        let root = std::env::temp_dir().join(format!("taovm-hub-end-text-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let mut channel = BlockingChannel {
            inner: TestChannel::new(1280, 800),
            block_next_input: true,
            started: started_tx,
            release: release_rx,
        };
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        let frame = ready_frame(&hub, &mut channel, session);
        {
            let mut state = hub.lock();
            state
                .core
                .as_mut()
                .expect("core")
                .apply(&mut channel, Control::AiClaim)
                .expect("ai claim");
        }
        std::thread::scope(|scope| {
            let hub_ref = &hub;
            let text_call = scope.spawn(|| {
                hub_ref.submit(
                    session,
                    Control::Ai(crate::core::AiInput::Text {
                        frame,
                        text: "ab".to_owned(),
                    }),
                    Duration::from_secs(5),
                )
            });
            wait_for_pending_len(hub_ref, 1);
            let enter_call = scope.spawn(|| {
                hub_ref.submit(
                    session,
                    Control::Ai(crate::core::AiInput::NamedKey {
                        frame,
                        key: crate::keys::NamedKey::Return,
                    }),
                    Duration::from_secs(5),
                )
            });
            wait_for_pending_len(hub_ref, 2);
            let serve = scope.spawn(move || {
                let worked = hub_ref.serve(&mut channel, Instant::now());
                (worked, channel)
            });
            started_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("text request started");
            let end_thread = scope.spawn(|| hub_ref.end_session("切换会话"));
            let deadline = Instant::now() + Duration::from_secs(2);
            while !hub_ref.end_requested.load(Ordering::Acquire) {
                assert!(
                    Instant::now() < deadline,
                    "end_session did not signal first"
                );
                std::thread::yield_now();
            }
            release_tx.send(()).expect("release text request");
            end_thread.join().expect("end thread");
            let (worked, channel) = serve.join().expect("serve join");
            assert!(worked);
            let text_err = text_call
                .join()
                .expect("text join")
                .expect_err("session end must cancel text");
            assert_eq!(text_err.code(), "input_cancelled");
            let enter_err = enter_call
                .join()
                .expect("enter join")
                .expect_err("queued Enter must end with session");
            assert_eq!(enter_err.code(), "console_ended");
            assert!(
                channel
                    .inner
                    .events
                    .iter()
                    .all(|event| event["data"]["key"]["data"] != json!("ret")),
                "session switch must not send old queued Enter"
            );
        });
        assert!(!hub.status().attached);
        assert!(hub.status().ended.is_some());
    }

    /// 长文本第一批阻塞时并发提交的同来源 Enter 会阻塞在 state 锁外（持有
    /// admission）；随后文本失败必须先推进失败屏障，释放 state 后该 Enter
    /// 直接被拒绝而不入队，不能补发到已输入半条命令的来宾。
    #[test]
    fn concurrent_typed_enter_is_rejected_after_text_failure() {
        let root =
            std::env::temp_dir().join(format!("taovm-hub-concurrent-enter-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let mut inner = TestChannel::new(1280, 800);
        inner.reject_input_at = Some(2);
        let mut channel = BlockingChannel {
            inner,
            block_next_input: true,
            started: started_tx,
            release: release_rx,
        };
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        let frame = ready_frame(&hub, &mut channel, session);
        hub.lock().core.as_mut().expect("core").focus_gained();
        std::thread::scope(|scope| {
            let hub_ref = &hub;
            let text_call = scope.spawn(|| {
                hub_ref.submit(
                    session,
                    Control::Text {
                        frame,
                        text: "abc".to_owned(),
                    },
                    Duration::from_secs(5),
                )
            });
            wait_for_pending_len(hub_ref, 1);
            let serve = scope.spawn(move || {
                let worked = hub_ref.serve(&mut channel, Instant::now());
                (worked, channel)
            });
            started_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("first text batch started");
            let enter_call = scope.spawn(|| {
                hub_ref.submit(
                    session,
                    Control::NamedKey {
                        frame,
                        key: crate::keys::NamedKey::Return,
                    },
                    Duration::from_secs(5),
                )
            });
            // 等 Enter 拿到 admission 并阻塞在 serve 持有的 state 锁上。
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if hub_ref.text_cancel_admission.try_lock().is_err() {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "concurrent Enter did not reach the admission/state boundary"
                );
                std::thread::yield_now();
            }
            release_tx.send(()).expect("release first batch");
            let (worked, channel) = serve.join().expect("serve join");
            assert!(worked);
            let text_err = text_call
                .join()
                .expect("text join")
                .expect_err("second text batch must be rejected");
            assert_eq!(text_err.code(), "input_engine_rejected");
            assert!(text_err.is_ambiguous(), "first batch already wrote ab");
            let enter_err = enter_call
                .join()
                .expect("enter join")
                .expect_err("concurrent Enter must be rejected after the text failure");
            assert_eq!(enter_err.code(), "console_cancelled");
            let qcodes: Vec<&str> = channel
                .inner
                .events
                .iter()
                .filter_map(|event| event["data"]["key"]["data"].as_str())
                .collect();
            assert_eq!(
                qcodes,
                vec!["a", "a", "b", "b"],
                "no Enter may be sent after partial text"
            );
            assert_eq!(
                channel.inner.input_requests, 2,
                "only one accepted and one rejected text request"
            );
        });
        hub.end_session("测试结束");
    }

    /// detach 尚未被监督线程消费时：同会话 watch 与 submit 都必须被拒绝且
    /// 不能建立新观察/入队新输入；serve 仍清掉旧队列、释放按键并关闭窗口。
    /// 清理完成后重新 watch 并提交的新 Enter 恰好执行一次，不被旧清理误吞。
    #[test]
    fn watch_and_submit_wait_for_pending_detach_cleanup() {
        let root =
            std::env::temp_dir().join(format!("taovm-hub-watch-detach-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(32, 24);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        let frame = ready_frame(&hub, &mut channel, session);
        {
            let mut state = hub.lock();
            let core = state.core.as_mut().expect("core");
            core.apply(
                &mut channel,
                Control::SetViewport {
                    width: 32.0,
                    height: 24.0,
                },
            )
            .expect("viewport");
            core.apply(&mut channel, Control::FocusGained)
                .expect("focus");
            core.apply(
                &mut channel,
                Control::PointerPress {
                    frame,
                    at: ViewportPoint { x: 10.0, y: 10.0 },
                    button: crate::input::MouseButton::Left,
                },
            )
            .expect("hold pointer button");
        }
        channel.events.clear();
        std::thread::scope(|scope| {
            let enter_call = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::NamedKey {
                        frame,
                        key: crate::keys::NamedKey::Return,
                    },
                    Duration::from_secs(2),
                )
            });
            wait_for_pending_len(&hub, 1);
            hub.detach(session);
            assert_eq!(hub.detach_session.load(Ordering::Acquire), session);
            let watch_err = hub
                .watch(session)
                .expect_err("watch during pending detach cleanup must be rejected");
            assert_eq!(watch_err.code(), "console_not_attached");
            assert!(
                !hub.status().watching,
                "status must not claim watching before detach cleanup"
            );
            let submit_err = hub
                .submit(
                    session,
                    Control::NamedKey {
                        frame,
                        key: crate::keys::NamedKey::Return,
                    },
                    Duration::from_millis(100),
                )
                .expect_err("submit during pending detach cleanup must be rejected");
            assert_eq!(submit_err.code(), "console_not_attached");
            assert_eq!(
                hub.detach_session.load(Ordering::Acquire),
                session,
                "rejected watch/submit must keep detach cleanup pending"
            );
            assert!(hub.serve(&mut channel, Instant::now()));
            let enter_err = enter_call
                .join()
                .expect("enter join")
                .expect_err("queued Enter must be discarded by detach cleanup");
            assert_eq!(enter_err.code(), "console_cancelled");
        });
        assert!(
            !hub.status().watching,
            "detach cleanup must stop observation"
        );
        assert!(
            !hub.status().local_window,
            "detach cleanup must close the local window flag"
        );
        assert_eq!(hub.detach_session.load(Ordering::Acquire), 0);
        assert!(
            channel
                .events
                .iter()
                .all(|event| event["data"]["key"]["data"] != json!("ret")),
            "old queued Enter must not execute after detach"
        );
        assert!(
            channel.events.iter().any(|event| {
                event["type"] == json!("btn")
                    && event["data"]["down"] == json!(false)
                    && event["data"]["button"] == json!("left")
            }),
            "held pointer button must be released by detach cleanup"
        );
        // 清理完成后再建立新观察：新提交的 Enter 安全执行一次，不被旧清理误吞。
        hub.watch(session).expect("watch after detach cleanup");
        std::thread::scope(|scope| {
            let enter_call = scope.spawn(|| {
                hub.submit(
                    session,
                    Control::NamedKey {
                        frame,
                        key: crate::keys::NamedKey::Return,
                    },
                    Duration::from_secs(2),
                )
            });
            wait_for_pending_len(&hub, 1);
            assert!(hub.serve(&mut channel, Instant::now()));
            enter_call
                .join()
                .expect("new enter join")
                .expect("new observation's Enter must execute once");
        });
        let ret_events: Vec<_> = channel
            .events
            .iter()
            .filter(|event| event["data"]["key"]["data"] == json!("ret"))
            .collect();
        assert_eq!(
            ret_events.len(),
            2,
            "only the post-cleanup Enter down/up pair may be emitted"
        );
        hub.end_session("测试结束");
    }

    /// 输入后的有界提前刷新在模拟时间上早于基线 200 ms；冷却结束后首帧立即
    /// 发起，且 `capture_wait` 暴露精确等待时长供 `wait_for_work` 使用，证明
    /// 模拟前后差与真实时钟无关。
    #[test]
    fn interactive_refresh_beats_baseline_on_simulated_time() {
        let root = std::env::temp_dir().join(format!("taovm-hub-early-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(64, 48);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        hub.watch(session).expect("watch");
        let t0 = Instant::now();
        assert!(hub.serve(&mut channel, t0));
        assert_eq!(channel.screendump_requests, 1);
        assert_eq!(hub.status().frame.expect("frame").seq, 1);
        arm_next_frame(&hub, session, 1);

        // 没有输入时基线间隔仍是 200 ms：199 ms 不取帧。
        assert!(!hub.serve(&mut channel, t0 + Duration::from_millis(199)));
        assert_eq!(channel.screendump_requests, 1);

        let focused = apply_control_and_serve(
            &hub,
            &mut channel,
            session,
            Control::FocusGained,
            t0 + Duration::from_millis(5),
        );
        focused.expect("focus");
        assert_eq!(channel.screendump_requests, 1);

        let frame1 = hub.status().frame.expect("frame 1").id();
        let input_at = t0 + Duration::from_millis(10);
        apply_control_and_serve(
            &hub,
            &mut channel,
            session,
            Control::NamedKey {
                frame: frame1,
                key: crate::keys::NamedKey::Return,
            },
            input_at,
        )
        .expect("input");
        assert_eq!(
            channel.screendump_requests, 1,
            "input refresh is rate limited"
        );
        let scheduled = {
            let state = hub.lock();
            hub.capture_wait(&state, input_at)
        };
        assert_eq!(
            scheduled,
            Some(Duration::from_millis(40)),
            "interactive deadline t0+50 beats baseline t0+200"
        );
        // wait_for_work 会把调度等待再截断到轮询 timeout，避免饿死监督轮询。
        assert_eq!(
            scheduled.map_or(Duration::from_millis(10), |due| due
                .min(Duration::from_millis(10))),
            Duration::from_millis(10)
        );
        assert!(!hub.serve(&mut channel, t0 + Duration::from_millis(49)));
        assert_eq!(channel.screendump_requests, 1);

        let early_at = t0 + INTERACTIVE_CAPTURE_INTERVAL;
        assert!(hub.serve(&mut channel, early_at));
        assert_eq!(channel.screendump_requests, 2);
        assert_eq!(hub.status().frame.expect("frame 2").seq, 2);
        let baseline_at = t0 + CAPTURE_INTERVAL;
        assert_eq!(
            baseline_at.saturating_duration_since(early_at),
            CAPTURE_INTERVAL - INTERACTIVE_CAPTURE_INTERVAL,
            "simulated gain must be 150 ms versus the old baseline"
        );
        assert!(early_at.saturating_duration_since(input_at) <= Duration::from_millis(50));

        // 冷却结束后再次输入，仍先经过 16 ms 合并窗口，再于窗口到期后刷新。
        arm_next_frame(&hub, session, 2);
        assert_eq!(
            {
                let state = hub.lock();
                hub.capture_wait(&state, early_at + Duration::from_millis(10))
            },
            Some(Duration::from_millis(190))
        );
        let frame2 = hub.status().frame.expect("frame 2").id();
        let later_input = early_at + Duration::from_millis(100);
        apply_control_and_serve(
            &hub,
            &mut channel,
            session,
            Control::NamedKey {
                frame: frame2,
                key: crate::keys::NamedKey::Return,
            },
            later_input,
        )
        .expect("later input");
        assert_eq!(channel.screendump_requests, 2, "merge grace delays capture");
        assert_eq!(hub.status().frame.expect("frame 2").seq, 2);
        assert!(hub.serve(&mut channel, later_input + Duration::from_millis(17)));
        assert_eq!(channel.screendump_requests, 3);
        assert_eq!(hub.status().frame.expect("frame 3").seq, 3);
        hub.end_session("测试结束");
    }

    /// 连续输入被合并到 50 ms 冷却窗口：23 条等间隔输入只产生 4 次提前刷新，
    /// 不会按输入条数放大 `screendump`。
    #[test]
    fn continuous_input_coalesces_to_bounded_refresh_rate() {
        let root = std::env::temp_dir().join(format!("taovm-hub-burst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(64, 48);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        hub.watch(session).expect("watch");
        let t0 = Instant::now();
        assert!(hub.serve(&mut channel, t0));
        hub.lock().core.as_mut().expect("core").focus_gained();
        assert_eq!(channel.screendump_requests, 1);

        for step in 1..=23u64 {
            let at = t0 + Duration::from_millis(step * 10);
            let frame = hub.status().frame.expect("frame").id();
            arm_next_frame(&hub, session, frame.seq);
            apply_control_and_serve(
                &hub,
                &mut channel,
                session,
                Control::NamedKey {
                    frame,
                    key: crate::keys::NamedKey::Return,
                },
                at,
            )
            .expect("input");
        }
        // 初始 1 帧 + 模拟 50/100/150/200 ms 各 1 帧；50 ms 最小间隔限定上界。
        assert_eq!(channel.screendump_requests, 5);
        assert_eq!(hub.status().frame.expect("frame").seq, 5);
        assert!(
            channel.screendump_requests < 23,
            "continuous input must coalesce instead of capturing per input"
        );
        hub.end_session("测试结束");
    }

    /// 队列里超过单轮上限的输入仍先全部执行控制、等队列清空后才采集；采集
    /// 不会提前替换帧绑定而误拒后续旧帧输入。
    #[test]
    fn queued_input_precedes_capture_and_never_invalidates_remaining_inputs() {
        let root = std::env::temp_dir().join(format!("taovm-hub-fair-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(64, 48);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        hub.watch(session).expect("watch");
        let t0 = Instant::now();
        assert!(hub.serve(&mut channel, t0));
        hub.lock().core.as_mut().expect("core").focus_gained();
        let frame = hub.status().frame.expect("frame").id();
        arm_next_frame(&hub, session, frame.seq);
        let log_before = channel.command_log.len();
        let tick_at = t0 + Duration::from_millis(60);

        std::thread::scope(|scope| {
            let mut calls = Vec::new();
            for expected in 1..=5 {
                let hub_ref = &hub;
                calls.push(scope.spawn(move || {
                    hub_ref.submit(
                        session,
                        Control::NamedKey {
                            frame,
                            key: crate::keys::NamedKey::Return,
                        },
                        Duration::from_secs(2),
                    )
                }));
                wait_for_pending_len(&hub, expected);
            }
            assert!(hub.serve(&mut channel, tick_at));
            assert_eq!(channel.input_requests, 4);
            assert_eq!(
                channel.screendump_requests, 1,
                "pending input blocks capture"
            );
            assert_eq!(hub.lock().pending.len(), 1);
            assert_eq!(
                channel.command_log[log_before..]
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                vec![
                    "input-send-event",
                    "input-send-event",
                    "input-send-event",
                    "input-send-event"
                ],
                "controls must run before any capture"
            );
            assert!(hub.serve(&mut channel, tick_at));
            assert_eq!(channel.input_requests, 5);
            assert_eq!(
                channel.screendump_requests, 1,
                "merge grace keeps queued same-frame controls valid"
            );
            assert!(hub.lock().refresh_pending);
            assert!(hub.serve(&mut channel, tick_at + Duration::from_millis(17)));
            assert_eq!(
                channel.screendump_requests, 2,
                "capture resumes after queue and grace window"
            );
            let new_log: Vec<_> = channel.command_log[log_before..]
                .iter()
                .map(String::as_str)
                .collect();
            assert_eq!(
                new_log,
                vec![
                    "input-send-event",
                    "input-send-event",
                    "input-send-event",
                    "input-send-event",
                    "input-send-event",
                    "screendump"
                ],
                "capture must be after all five queued controls"
            );
            for call in calls {
                call.join().expect("join").expect("control ok");
            }
        });
        hub.end_session("测试结束");
    }

    /// 长文本与接续 Enter 仍在同一轮完整发送；输入后的刷新只在冷却窗口之后
    /// 触发一次，不拆断长文本、不把 Enter 挤到刷新后面，也不额外 screendump。
    #[test]
    fn long_text_and_follow_up_enter_finish_before_refresh() {
        let root = std::env::temp_dir().join(format!("taovm-hub-text-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(1280, 800);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        hub.watch(session).expect("watch");
        let t0 = Instant::now();
        assert!(hub.serve(&mut channel, t0));
        hub.lock().core.as_mut().expect("core").focus_gained();
        let frame = hub.status().frame.expect("frame").id();
        let log_before = channel.command_log.len();

        std::thread::scope(|scope| {
            let hub_ref = &hub;
            let text_call = scope.spawn(|| {
                hub_ref.submit(
                    session,
                    Control::Text {
                        frame,
                        text: "ab".to_owned(),
                    },
                    Duration::from_secs(2),
                )
            });
            wait_for_pending_len(&hub, 1);
            let enter_call = scope.spawn(|| {
                hub_ref.submit(
                    session,
                    Control::NamedKey {
                        frame,
                        key: crate::keys::NamedKey::Return,
                    },
                    Duration::from_secs(2),
                )
            });
            wait_for_pending_len(&hub, 2);
            assert!(hub.serve(&mut channel, t0 + Duration::from_millis(10)));
            let typed = text_call
                .join()
                .expect("text join")
                .expect("text ok")
                .typed
                .expect("typed report");
            assert_eq!(typed.strokes, 2);
            enter_call.join().expect("enter join").expect("enter ok");
        });
        assert_eq!(
            channel.screendump_requests, 1,
            "no capture during input tick"
        );
        let new_log: Vec<_> = channel.command_log[log_before..]
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(
            new_log
                .iter()
                .filter(|entry| **entry == "screendump")
                .count(),
            0
        );
        assert!(new_log.contains(&"input-send-event"));
        assert!(hub.lock().refresh_pending);

        assert!(hub.serve(&mut channel, t0 + INTERACTIVE_CAPTURE_INTERVAL));
        assert_eq!(channel.screendump_requests, 2);
        assert_eq!(
            channel.command_log.last().map(String::as_str),
            Some("screendump")
        );
        assert_eq!(hub.status().frame.expect("frame after input").seq, 2);
        hub.end_session("测试结束");
    }

    /// 空闲观察、视口/焦点/接管等非画面输入控制不额外取帧；基线 200 ms
    /// 间隔保持不变，输入后刷新只在真正发送了来宾输入后发生。
    #[test]
    fn idle_and_non_picture_controls_do_not_add_capture_load() {
        let root = std::env::temp_dir().join(format!("taovm-hub-idle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(64, 48);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        hub.watch(session).expect("watch");
        let t0 = Instant::now();
        assert!(hub.serve(&mut channel, t0));
        assert_eq!(channel.screendump_requests, 1);

        // 没有任何观察请求时，长时间空闲不抓帧（后台不增加负载）。
        assert!(!hub.serve(&mut channel, t0 + Duration::from_secs(10)));
        assert_eq!(channel.screendump_requests, 1);

        arm_next_frame(&hub, session, 1);
        apply_control_and_serve(
            &hub,
            &mut channel,
            session,
            Control::SetViewport {
                width: 64.0,
                height: 48.0,
            },
            t0 + Duration::from_millis(10),
        )
        .expect("viewport");
        apply_control_and_serve(
            &hub,
            &mut channel,
            session,
            Control::FocusGained,
            t0 + Duration::from_millis(20),
        )
        .expect("focus");
        apply_control_and_serve(
            &hub,
            &mut channel,
            session,
            Control::Takeover,
            t0 + Duration::from_millis(30),
        )
        .expect("takeover");
        assert_eq!(channel.screendump_requests, 1);
        assert!(!hub.lock().refresh_pending);
        assert!(!hub.serve(&mut channel, t0 + INTERACTIVE_CAPTURE_INTERVAL));
        assert_eq!(channel.screendump_requests, 1);
        assert!(hub.serve(&mut channel, t0 + CAPTURE_INTERVAL));
        assert_eq!(channel.screendump_requests, 2);
        hub.end_session("测试结束");
    }

    /// 关窗先取消尚未执行的提前刷新；清理完成重新观察后，新输入仍能在冷却
    /// 结束后恢复提前刷新，不会被旧刷新或旧 detach 吞掉。
    #[test]
    fn detach_cancels_pending_refresh_and_rewatch_recovers() {
        let root = std::env::temp_dir().join(format!("taovm-hub-recover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(64, 48);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        hub.watch(session).expect("watch");
        let t0 = Instant::now();
        assert!(hub.serve(&mut channel, t0));
        hub.lock().core.as_mut().expect("core").focus_gained();
        let frame = hub.status().frame.expect("frame").id();
        apply_control_and_serve(
            &hub,
            &mut channel,
            session,
            Control::NamedKey {
                frame,
                key: crate::keys::NamedKey::Return,
            },
            t0 + Duration::from_millis(10),
        )
        .expect("input");
        assert!(hub.lock().refresh_pending);
        assert_eq!(channel.screendump_requests, 1);

        hub.detach(session);
        assert!(hub.serve(&mut channel, t0 + Duration::from_millis(60)));
        assert_eq!(
            channel.screendump_requests, 1,
            "detach cancels early refresh"
        );
        assert!(!hub.status().watching);
        assert!(!hub.lock().refresh_pending);
        assert!(hub.status().attached);

        hub.watch(session).expect("rewatch");
        assert!(!hub.serve(&mut channel, t0 + Duration::from_millis(70)));
        assert_eq!(channel.screendump_requests, 1);
        let recovered_input = t0 + Duration::from_millis(130);
        apply_control_and_serve(
            &hub,
            &mut channel,
            session,
            Control::NamedKey {
                frame,
                key: crate::keys::NamedKey::Return,
            },
            recovered_input,
        )
        .expect("input after rewatch");
        assert_eq!(channel.screendump_requests, 1, "merge grace delays capture");
        assert!(hub.serve(&mut channel, recovered_input + Duration::from_millis(17)));
        assert_eq!(channel.screendump_requests, 2);
        assert_eq!(hub.status().frame.expect("recovered frame").seq, 2);
        assert!(hub.status().attached);
        hub.end_session("测试结束");
    }

    /// 取帧在途时关窗：不能阻塞 detach，QMP 返回后的旧帧在安全边界被丢弃，
    /// 不推进帧预算；重新观察后可成功取到下一帧。
    #[test]
    fn in_flight_capture_is_discarded_on_detach_and_recovered() {
        let root = std::env::temp_dir().join(format!("taovm-hub-inflight-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let mut channel = BlockingCaptureChannel {
            inner: TestChannel::new(32, 24),
            block_next_capture: true,
            started: started_tx,
            release: release_rx,
        };
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        hub.watch(session).expect("watch");
        let t0 = Instant::now();
        let (worked, mut channel) = std::thread::scope(|scope| {
            let hub_ref = &hub;
            let serve = scope.spawn(move || (hub_ref.serve(&mut channel, t0), channel));
            started_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("capture started");
            let detach_at = Instant::now();
            hub.detach(session);
            assert!(
                detach_at.elapsed() < Duration::from_millis(100),
                "detach must not wait for in-flight capture"
            );
            release_tx.send(()).expect("release capture");
            serve.join().expect("serve join")
        });
        assert!(worked);
        assert!(!hub.status().watching);
        assert!(hub.status().attached);
        assert!(
            hub.status().frame.is_none(),
            "cancelled capture must not publish"
        );
        assert_eq!(channel.inner.screendump_requests, 1);

        hub.watch(session).expect("rewatch");
        assert!(hub.serve(&mut channel, t0 + Duration::from_millis(10)));
        let frame = hub.status().frame.expect("recovered frame");
        assert_eq!(frame.session, session);
        assert_eq!(frame.seq, 2);
        assert_eq!(channel.inner.screendump_requests, 2);
        hub.end_session("测试结束");
    }

    /// 取帧在途时切会话：结束标记在落盘/解析边界取消旧帧，旧会话不发布
    /// 画面，新会话重新建立观察后正常取帧。
    #[test]
    fn in_flight_capture_is_discarded_on_session_end_and_new_session_recovers() {
        let root =
            std::env::temp_dir().join(format!("taovm-hub-end-inflight-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let mut channel = BlockingCaptureChannel {
            inner: TestChannel::new(32, 24),
            block_next_capture: true,
            started: started_tx,
            release: release_rx,
        };
        let old_session = hub
            .begin_session("旧会话", &mut channel, options(&root))
            .expect("begin old");
        hub.watch(old_session).expect("watch old");
        let t0 = Instant::now();
        let (worked, channel) = std::thread::scope(|scope| {
            let hub_ref = &hub;
            let serve = scope.spawn(move || (hub_ref.serve(&mut channel, t0), channel));
            started_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("capture started");
            let end = scope.spawn(|| hub_ref.end_session("切换会话"));
            let deadline = Instant::now() + Duration::from_secs(2);
            while !hub.end_requested.load(Ordering::Acquire) {
                assert!(Instant::now() < deadline, "end_session did not signal");
                std::thread::yield_now();
            }
            release_tx.send(()).expect("release capture");
            let serve_result = serve.join().expect("serve join");
            end.join().expect("end join");
            serve_result
        });
        assert!(worked);
        assert!(!hub.status().attached);
        assert!(
            hub.status().frame.is_none(),
            "old session frame must be dropped"
        );
        assert_eq!(hub.status().ended.as_deref(), Some("切换会话"));
        assert_eq!(channel.inner.screendump_requests, 1);

        let mut recovered_channel = TestChannel::new(32, 24);
        let new_session = hub
            .begin_session("新会话", &mut recovered_channel, options(&root))
            .expect("begin new");
        assert!(new_session > old_session);
        hub.watch(new_session).expect("watch new");
        assert!(hub.serve(&mut recovered_channel, t0 + Duration::from_millis(10)));
        let frame = hub.status().frame.expect("new session frame");
        assert_eq!(frame.session, new_session);
        assert_eq!(recovered_channel.screendump_requests, 1);
        assert!(hub.status().attached);
        hub.end_session("测试结束");
    }

    /// 断线取帧失败会清除旧帧、待刷新标记与会话，之后不再重试 screendump；
    /// 重新开始新会话后可以恢复取帧，不会复用断线前的旧帧。
    #[test]
    fn disconnect_cancels_refresh_and_new_session_recovers() {
        let root =
            std::env::temp_dir().join(format!("taovm-hub-disconnect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(32, 24);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        hub.watch(session).expect("watch");
        let t0 = Instant::now();
        assert!(hub.serve(&mut channel, t0));
        hub.lock().core.as_mut().expect("core").focus_gained();
        let frame = hub.status().frame.expect("frame").id();
        arm_next_frame(&hub, session, frame.seq);
        apply_control_and_serve(
            &hub,
            &mut channel,
            session,
            Control::NamedKey {
                frame,
                key: crate::keys::NamedKey::Return,
            },
            t0 + Duration::from_millis(10),
        )
        .expect("input");
        assert!(hub.lock().refresh_pending);
        channel.screendump_fail = Some(QmpFail::Transport);

        assert!(hub.serve(&mut channel, t0 + INTERACTIVE_CAPTURE_INTERVAL));
        assert_eq!(channel.screendump_requests, 2);
        let status = hub.status();
        assert!(!hub.has_live_session());
        assert!(!status.attached);
        assert!(status.frame.is_none());
        assert!(status.ended.is_some());
        assert_eq!(
            status.last_error.as_ref().map(|error| error.code.as_str()),
            Some("qmp_transport")
        );
        assert!(!hub.lock().refresh_pending);
        assert!(!hub.serve(&mut channel, t0 + Duration::from_secs(1)));
        assert_eq!(
            channel.screendump_requests, 2,
            "disconnect must stop retries"
        );

        let mut recovered_channel = TestChannel::new(32, 24);
        let new_session = hub
            .begin_session("恢复", &mut recovered_channel, options(&root))
            .expect("begin recovered");
        assert!(new_session > session);
        hub.watch(new_session).expect("watch recovered");
        assert!(hub.serve(&mut recovered_channel, t0 + Duration::from_millis(1001)));
        let status = hub.status();
        assert!(status.attached);
        assert_eq!(status.frame.expect("recovered frame").session, new_session);
        assert!(status.last_error.is_none());
        assert_eq!(recovered_channel.screendump_requests, 1);
        hub.end_session("测试结束");
    }

    /// 审查回归：输入成功后先经历 16 ms 合并窗口，连续两条引用同一旧帧的
    /// 控制都能执行，不会被立即重绑的新帧拒绝；窗口到期后才采集下一帧。
    #[test]
    fn consecutive_same_frame_inputs_survive_refresh_grace() {
        let root =
            std::env::temp_dir().join(format!("taovm-hub-same-frame-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(64, 48);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        hub.watch(session).expect("watch");
        let t0 = Instant::now();
        assert!(hub.serve(&mut channel, t0));
        hub.lock().core.as_mut().expect("core").focus_gained();
        let frame = hub.status().frame.expect("frame").id();
        // 真实桌面持续有下一帧等待（watch + wait_frame），基线到期不能抢在合并窗口前。
        arm_next_frame(&hub, session, 1);
        let input_at = t0 + Duration::from_millis(190);

        apply_control_and_serve(
            &hub,
            &mut channel,
            session,
            Control::NamedKey {
                frame,
                key: crate::keys::NamedKey::Return,
            },
            input_at,
        )
        .expect("first input");
        assert_eq!(
            channel.screendump_requests, 1,
            "first input must wait merge grace instead of rebinding immediately"
        );
        assert_eq!(
            {
                let state = hub.lock();
                hub.capture_wait(&state, input_at)
            },
            Some(INPUT_REFRESH_GRACE),
            "pending refresh must dominate the earlier baseline deadline"
        );

        apply_control_and_serve(
            &hub,
            &mut channel,
            session,
            Control::NamedKey {
                frame,
                key: crate::keys::NamedKey::Return,
            },
            input_at + Duration::from_millis(5),
        )
        .expect("second same-frame input must still be accepted");
        assert_eq!(channel.input_requests, 2);
        assert_eq!(channel.screendump_requests, 1);
        assert!(
            !hub.serve(&mut channel, t0 + CAPTURE_INTERVAL),
            "baseline deadline at 200 ms must not bypass the 16 ms merge window"
        );
        assert_eq!(channel.screendump_requests, 1);
        assert!(hub.serve(&mut channel, input_at + Duration::from_millis(17)));
        assert_eq!(channel.screendump_requests, 2);
        assert_eq!(hub.status().frame.expect("frame 2").seq, 2);
        hub.end_session("测试结束");
    }

    /// 审查回归：慢控制结束后的 post-control 采集以入口时间加已耗真实时间
    /// 记录 last_capture；下轮观察必须重新等待限速，不能立即背靠背 screendump。
    #[test]
    fn slow_control_advances_capture_timestamp_and_preserves_rate_limit() {
        let root =
            std::env::temp_dir().join(format!("taovm-hub-slow-clock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let hub = ConsoleHub::new();
        let mut channel = TestChannel::new(64, 48);
        let session = hub
            .begin_session("测试", &mut channel, options(&root))
            .expect("begin");
        hub.watch(session).expect("watch");
        let t0 = Instant::now();
        assert!(hub.serve(&mut channel, t0));
        hub.lock().core.as_mut().expect("core").focus_gained();
        let frame = hub.status().frame.expect("frame").id();
        apply_control_and_serve(
            &hub,
            &mut channel,
            session,
            Control::NamedKey {
                frame,
                key: crate::keys::NamedKey::Return,
            },
            t0,
        )
        .expect("first input");
        assert!(hub.lock().refresh_pending);

        channel.input_delay = Duration::from_millis(150);
        let entry = t0 + Duration::from_millis(10);
        apply_control_and_serve(
            &hub,
            &mut channel,
            session,
            Control::NamedKey {
                frame,
                key: crate::keys::NamedKey::Return,
            },
            entry,
        )
        .expect("slow input");
        assert_eq!(channel.screendump_requests, 2);
        assert_eq!(hub.status().frame.expect("frame 2").seq, 2);

        arm_next_frame(&hub, session, 2);
        let hint = hub.wait_timeout_hint(Duration::from_millis(300));
        assert!(
            hint >= Duration::from_millis(130),
            "slow control must not leave a stale entry timestamp; hint={hint:?}"
        );
        assert!(hint <= Duration::from_millis(250));
        assert_eq!(channel.screendump_requests, 2, "no back-to-back capture");
        hub.end_session("测试结束");
    }
}
