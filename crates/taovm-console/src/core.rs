// @author kongweiguang
//!
//! 控制台核心：会话代次、有界单帧、等比换算、键鼠注入、输入闸门与安全释放。
//!
//! 这层的边界是刻意的：
//! - 不建立 QMP 连接，也不启动进程；每次调用由执行线程传入唯一 [`Channel`]；
//! - 像素只保留最新一帧，旧帧直接丢弃，不排队、不推流；
//! - 所有输入先过闸门（会话 / 帧 / 新鲜度 / 焦点 / 用户接管），失败方向为“关”；
//! - 截图只写调用方给出的绝对目录，文件名由本模块生成，不使用外部文件名。
//!
//! 真实来宾像素与 QMP 合成画面必须分开声明：本模块只能证明“引擎回了一帧
//! 合法 PPM”，不能证明托管 vGPU 桌面与这帧一致；调用方不得把它写成真实
//! 显示能力。

use crate::channel::Channel;
use crate::error::{ConsoleError, FrameFail, HubFail, InputFail, QmpFail, Result};
use crate::frame::{
    FRAME_MARKER_SCHEMA, Frame, FrameBudget, FrameId, FrameMarker, ScreendumpDevice, ScreendumpDir,
    ScreendumpLimits, parse_ppm, read_screendump, screendump_arguments, write_screenshot,
};
use crate::gate::{FrameBinding, InputGate, InputSource};
use crate::geometry::{GuestPoint, Viewport, ViewportFit, ViewportPoint};
use crate::input::{
    Axis, MAX_EVENTS_PER_REQUEST, MAX_WHEEL_NOTCHES, MouseButton, PressLedger, ReleasePlan,
    ReleaseReport, absolute_event, batch_arguments, button_event, combo_events, key_event,
    stroke_events, wheel_events,
};
use crate::keys::{Modifier, NamedKey, StrokeKey, TypingPlan, plan_text};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 帧新鲜度窗口默认值：画面超过 1.5 s 就不再接受坐标。
///
/// 为什么是 1.5 s：本地输入到画面反馈的目标是 P95 ≤ 50 ms，正常排队远小于
/// 1.5 s；再放宽就等于允许“对着旧画面点”。AI 或高频操作可由调用方调小。
pub const DEFAULT_FRAME_MAX_AGE: Duration = Duration::from_millis(1500);

/// 模拟键入每批最多包含的完整字符数。大写字符一个占 4 个事件；
/// 2 个字符最多 8 个事件，给来宾输入队列留出消费时间。
const TEXT_STROKES_PER_REQUEST: usize = 2;
/// 文本批间节奏。只在控制台执行线程 sleep；本地输入/接管/调用方超时
/// 通过 Hub 的取消世代在下一批前中止，不要求 UI 线程轮询。
const TEXT_BATCH_INTERVAL: Duration = Duration::from_millis(8);

/// 控制台参数。全部显式给出，避免隐式默认值在生产路径被绕过。
#[derive(Debug, Clone)]
pub struct ConsoleOptions {
    /// 截图文件与像素上限。
    pub limits: ScreendumpLimits,
    /// 帧新鲜度窗口：超过它就不再接受坐标输入。
    pub frame_max_age: Duration,
    /// QMP `screendump` 临时落盘目录。必须位于机器 recovery 内，且由调用方
    /// 在传入前完成路径边界校验。
    pub screendump_root: PathBuf,
    /// 用户显式截图的目标目录。必须位于机器数据目录内。
    pub screenshot_root: PathBuf,
    /// 由启动侧指定的固定图形控制台设备。`None` 表示让引擎
    /// 选择默认控制台；该值不能来自用户输入或状态文件。
    pub screendump_device: Option<ScreendumpDevice>,
}

impl Default for ConsoleOptions {
    /// 默认只覆盖隔离测试：调用方必须把两个目录换成自己的隔离目录。
    fn default() -> Self {
        let root = std::env::temp_dir().join("taovm-console");
        ConsoleOptions {
            limits: ScreendumpLimits::default(),
            frame_max_age: DEFAULT_FRAME_MAX_AGE,
            screendump_root: root.join("frames"),
            screenshot_root: root.join("shots"),
            screendump_device: None,
        }
    }
}

/// `query-mice` 的结论。绝对坐标是“能不能点”的前提，绑定阶段一次确定。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MiceReport {
    /// 当前设备名；没有设备时为空。
    pub current: Option<String>,
    /// 该设备是否支持绝对定位；`false` 时只能键盘操作。
    pub absolute: bool,
}

/// 一次指针动作的结果，供界面/证据展示“实际发了什么坐标”。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerReport {
    /// 换算后的来宾像素位置。
    pub guest: GuestPoint,
    /// 发出的绝对轴 X 值（0..32767）。
    pub absolute_x: u16,
    /// 发出的绝对轴 Y 值（0..32767）。
    pub absolute_y: u16,
    /// 本次动作实际发出的 QMP 请求数。
    pub requests: usize,
}

/// 模拟键入的结果。计数只表示已提交给 QMP 的字符/事件/请求，不代表
/// 来宾已消费或表单已收到；本轮不上报任何“来宾确认输入”的证明。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypedReport {
    /// 已提交给 QMP 的字符数（分批失败/取消时小于请求的字符数）。
    pub strokes: usize,
    /// 已发出的 QMP 事件数（含末尾合成修饰键安全释放）。
    pub events: usize,
    /// 已发出的 QMP 请求数（含分批与末尾合成修饰键安全释放）。
    pub requests: usize,
}

/// 截图结果。路径由本模块生成；界面只展示，不自行拼接。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenshotReceipt {
    /// 被截取的帧标记。
    pub marker: FrameMarker,
    /// 实际写入的 PPM 路径。
    pub path: PathBuf,
    /// 文件字节数。
    pub bytes: u64,
}

/// 由界面提交、由执行线程应用到唯一 QMP 通道的控制命令。
///
/// 为什么用枚举而不是回调：回调会跨线程持有视图/通道借用；枚举只携带纯值，
/// 可以在有界队列里排队、取消，并由同一个执行线程串行发送。
#[derive(Debug, Clone, PartialEq)]
pub enum Control {
    /// 设置**本地窗口**的换算视口（逻辑像素即可，只要与指针坐标同一单位）。
    /// 这个视口属于窗口，与 AI 视口完全独立：缩放窗口不会改 AI 的换算，
    /// AI 取权也不会改窗口的缩放。
    SetViewport { width: f64, height: f64 },
    /// 设置 **AI** 的换算视口。控制面用捕获帧的像素尺寸，与窗口缩放无关。
    SetAiViewport { width: f64, height: f64 },
    /// 窗口获得控制台焦点。
    FocusGained,
    /// 窗口失焦：停止本地输入并释放仍按住的键。
    FocusLost,
    /// 用户接管键鼠（粘性，直到显式 `Resume`）。同时收回 AI 写入权。
    Takeover,
    /// 用户交回控制权；必须重新截图后才能输入。
    Resume,
    /// AI 申请写入权。用户已接管时拒绝；不涉及窗口焦点。
    AiClaim,
    /// AI 交回写入权。`grant` 是 `AiClaim` 发放的世代号：只有它仍然等于当前授权
    /// 才会生效，因此延迟/重复的释放不会清掉之后的新授权。
    AiRelease { grant: u64 },
    /// AI 输入。走独立的视口与独立的权限判定。
    Ai(AiInput),
    /// 绝对指针移动。
    PointerMove { frame: FrameId, at: ViewportPoint },
    /// 按下鼠标键并保持（拖拽起点）。
    PointerPress {
        frame: FrameId,
        at: ViewportPoint,
        button: MouseButton,
    },
    /// 抬起鼠标键；不要求帧与焦点，停止动作不能被闸门延迟。
    PointerRelease { button: MouseButton },
    /// 滚轮档数；正数向下来宾页面。
    Wheel { frame: FrameId, notches: i32 },
    /// 模拟键入；**永不追加回车**。
    Text { frame: FrameId, text: String },
    /// 显式具名键（回车只在这里出现）。
    NamedKey { frame: FrameId, key: NamedKey },
    /// 组合键：修饰键 → 键 → 键抬起 → 修饰键逆序抬起。
    Combo {
        frame: FrameId,
        modifiers: Vec<Modifier>,
        key: StrokeKey,
    },
    /// 抬起当前按下的全部键与鼠标键。
    ReleaseAll,
    /// 保存当前最新帧为 PPM 截图；不要求焦点。
    Screenshot,
    /// 发送来宾正常关机请求；进程退出与状态写回仍由 P09 监督处理。
    PowerDown,
    /// 发送来宾复位请求；是否回到设置助理由 P09 串口/阶段证据决定。
    Reset,
}

/// AI 输入。为什么单独一套：本地窗口的坐标是“窗口逻辑像素”，AI 的坐标是“捕获帧
/// 像素”，两者不能共用一个视口；而权限侧 AI 只能靠显式写入权，不能靠窗口焦点。
#[derive(Debug, Clone, PartialEq)]
pub enum AiInput {
    /// 绝对指针移动。
    PointerMove { frame: FrameId, at: ViewportPoint },
    /// 按下鼠标键并保持。
    PointerPress {
        frame: FrameId,
        at: ViewportPoint,
        button: MouseButton,
    },
    /// 抬起鼠标键；停止动作不要求帧与权限。
    PointerRelease { button: MouseButton },
    /// 滚轮档数。
    Wheel { frame: FrameId, notches: i32 },
    /// 模拟键入；**永不追加回车**。
    Text { frame: FrameId, text: String },
    /// 显式具名键。
    NamedKey { frame: FrameId, key: NamedKey },
    /// 组合键。
    Combo {
        frame: FrameId,
        modifiers: Vec<Modifier>,
        key: StrokeKey,
    },
}

/// 一次控制的结果。未使用的字段为 `None`，避免伪造“已经发生”的动作。
#[derive(Debug, Clone, PartialEq)]
pub struct ControlReport {
    /// 指针动作结果。
    pub pointer: Option<PointerReport>,
    /// 键入结果。
    pub typed: Option<TypedReport>,
    /// 释放结果。
    pub release: Option<ReleaseReport>,
    /// 截图结果。
    pub screenshot: Option<ScreenshotReceipt>,
    /// 当前本地窗口视口（设置后回填）。
    pub viewport: Option<Viewport>,
    /// 当前 AI 视口（设置后回填）。
    pub ai_viewport: Option<Viewport>,
    /// 命令执行后 AI 是否持有写入权。
    pub ai_authority: bool,
    /// 命令执行后的 AI 授权世代；0 表示不持权。
    pub ai_grant: u64,
    /// 引擎是否支持绝对指针；`None` 表示尚未探测。
    pub absolute_pointer: bool,
    /// 当前仍按下的键位（诊断）。
    pub held_keys: Vec<&'static str>,
    /// 当前仍按下的鼠标键（诊断）。
    pub held_buttons: Vec<MouseButton>,
    /// 已发送正常关机请求。
    pub power_down_sent: bool,
    /// 已发送复位请求。
    pub reset_sent: bool,
}

impl ControlReport {
    /// 空报告；任何“成功”字段都必须由实际动作填写。
    fn empty(core: &ConsoleCore) -> Self {
        ControlReport {
            pointer: None,
            typed: None,
            release: None,
            screenshot: None,
            viewport: core.viewport,
            ai_viewport: core.ai_viewport,
            ai_authority: core.gate.ai_authority(),
            ai_grant: core.ai_grant,
            absolute_pointer: core.absolute_pointer(),
            held_keys: core.ledger.held_keys(),
            held_buttons: core.ledger.held_buttons(),
            power_down_sent: false,
            reset_sent: false,
        }
    }
}

/// 会话状态快照。只含元数据，不含像素与输入正文。
#[derive(Debug, Clone, PartialEq)]
pub struct CoreSnapshot {
    /// 当前会话代次。
    pub session: u64,
    /// 帧标记 schema。
    pub marker_schema: u32,
    /// 最新帧标记。
    pub frame: Option<FrameMarker>,
    /// 被替换掉的旧帧数量（证明没有堆积）。
    pub budget_replaced: u64,
    /// 当前帧占用字节数。
    pub budget_bytes: usize,
    /// `query-mice` 结论。
    pub mice: Option<MiceReport>,
    /// 当前本地窗口视口。
    pub viewport: Option<Viewport>,
    /// 当前 AI 视口。
    pub ai_viewport: Option<Viewport>,
    /// 当前布局换算结果。
    pub fit: Option<ViewportFit>,
    /// 控制台窗口是否持有焦点（只影响本地输入）。
    pub focus_owned: bool,
    /// AI 是否持有写入权。
    pub ai_authority: bool,
    /// 当前 AI 授权世代；0 表示不持权。
    pub ai_grant: u64,
    /// AI 当前是否真的可以写入：持权且用户未接管。
    pub ai_write_allowed: bool,
    /// 是否有本地控制台窗口在观察（已授权的无窗口 AI 控制与它有明确区分）。
    pub local_window: bool,
    /// 用户是否已接管。
    pub taken_over: bool,
    /// 当前绑定的帧。
    pub bound_frame: Option<FrameBinding>,
    /// 当前仍按下的键位。
    pub held_keys: Vec<&'static str>,
    /// 当前仍按下的鼠标键。
    pub held_buttons: Vec<MouseButton>,
    /// 能力/降级说明，供界面逐条展示。
    pub notes: Vec<String>,
}

/// 长文本取消与 AI 授权快照。Hub 在提交控制时锁定一次并记录 epoch；
/// 核心只在批间读取。独立小锁避免长文本持有 Hub 状态锁时本地输入
/// 无法及时取消。
///
/// 为什么还要按来源记录尚未完成的文本数：本地长文本后的 Enter/Shift 必须
/// 排在同一来源文本之后，不能像“本地抢占 AI”那样把本地文本从中间截断；
/// 反过来，本地输入仍要立即取消正在排队或执行的 AI 长文本。
#[derive(Debug)]
pub(crate) struct TextCancelState {
    pub(crate) session: AtomicU64,
    pub(crate) epoch: AtomicU64,
    pub(crate) ai_grant: AtomicU64,
    pub(crate) outstanding_local_texts: AtomicUsize,
    pub(crate) outstanding_ai_texts: AtomicUsize,
}

/// 控制台核心。由一个执行线程独占；界面通过门面排队，不直接持有它。
pub struct ConsoleCore {
    options: ConsoleOptions,
    screendump: ScreendumpDir,
    session: u64,
    seq: u64,
    gate: InputGate,
    budget: FrameBudget,
    ledger: PressLedger,
    /// 长文本取消与 AI 授权快照；Hub 提交时捕获 epoch。
    text_cancel: Arc<TextCancelState>,
    /// 与 Hub 共享的短提交锁：只在最终取消检查+帧入预算/闸门绑定时持有，
    /// 与 detach/end_session 的取消标记串行化；不覆盖 QMP/读盘以保持关窗非阻塞。
    capture_commit: Arc<Mutex<()>>,
    /// 本地窗口视口。只由窗口的 `SetViewport` 修改。
    viewport: Option<Viewport>,
    /// AI 视口。只由控制面的 `SetAiViewport` 修改；与本地缩放互不影响。
    ai_viewport: Option<Viewport>,
    /// 当前 AI 写入权的授权世代；0 表示没有。每次 `AiClaim` 递增。
    ///
    /// 为什么需要它：`AiRelease` 可能比新授权更晚到达（连接断开、状态刷新、空闲收割
    /// 都是异步路径）。带世代号的释放只能作废它自己那一次授权，不会把新的清掉。
    ai_grant: u64,
    /// 授权世代计数器，只增不减。释放只把 `ai_grant` 归 0，不重置这个计数器。
    ai_grant_seq: u64,
    /// 是否有本地窗口在观察/操作。仅由窗口侧控制命令置位，`Detach` 清除。
    local_window: bool,
    mice: Option<MiceReport>,
    notes: Vec<String>,
    device_fallback_used: bool,
    screenshot_seq: u64,
}

impl ConsoleCore {
    /// 绑定一个会话代次与两个绝对目录，不发送任何 QMP 命令。
    ///
    /// 目录必须由调用方在机器 recovery/数据目录边界内校验；这里只拒绝相对
    /// 路径并生成受控文件名，避免把 `screendump` 变成任意写入口。固定选择器
    /// 在首帧前也写入状态，便于区分正在等待的显示设备。
    pub fn attach(session: u64, options: ConsoleOptions) -> Result<Self> {
        if session == 0 {
            return Err(ConsoleError::hub(
                HubFail::StaleSession,
                "console session generation starts at 1",
            ));
        }
        if !options.screendump_root.is_absolute() || !options.screenshot_root.is_absolute() {
            return Err(ConsoleError::frame(
                FrameFail::PathUnsafe,
                "console frame/screenshot roots must be absolute",
            ));
        }
        let screendump = ScreendumpDir::create(&options.screendump_root)?;
        let frame_max_age = options.frame_max_age;
        let notes = match &options.screendump_device {
            Some(ScreendumpDevice::Required { id, head }) => {
                vec![format!("QMP 显示设备 {id} · head {head}")]
            }
            _ => Vec::new(),
        };
        Ok(Self {
            options,
            screendump,
            session,
            seq: 0,
            gate: InputGate::new(session, frame_max_age),
            budget: FrameBudget::new(),
            ledger: PressLedger::new(),
            text_cancel: Arc::new(TextCancelState {
                session: AtomicU64::new(session),
                epoch: AtomicU64::new(0),
                ai_grant: AtomicU64::new(0),
                outstanding_local_texts: AtomicUsize::new(0),
                outstanding_ai_texts: AtomicUsize::new(0),
            }),
            capture_commit: Arc::new(Mutex::new(())),
            viewport: None,
            ai_viewport: None,
            ai_grant: 0,
            ai_grant_seq: 0,
            local_window: false,
            mice: None,
            notes,
            device_fallback_used: false,
            screenshot_seq: 0,
        })
    }

    /// 当前会话代次。
    pub fn session(&self) -> u64 {
        self.session
    }

    /// 绑定 Hub 的取消/授权快照。只在 Hub 建立会话时调用；测试直接构造
    /// 核心时使用私有默认快照，不影响现有构造契约。
    pub(crate) fn set_text_cancel_state(&mut self, state: Arc<TextCancelState>) {
        self.text_cancel = state;
    }

    /// 绑定与 Hub 共享的帧提交短锁，使最终取消检查与入预算/绑帧对
    /// detach/end_session 原子可见；只在 Hub 建立会话时调用，不影响直接构造的核心。
    pub(crate) fn set_capture_commit_gate(&mut self, gate: Arc<Mutex<()>>) {
        self.capture_commit = gate;
    }

    /// 当前取消世代；原子读取不取锁，因此长文本持锁期间本地输入仍能取消。
    fn current_text_epoch(&self) -> u64 {
        self.text_cancel.epoch.load(Ordering::Relaxed)
    }

    /// 当前 AI 授权世代；即使控制因旧帧失败，Hub 也用它同步快照。
    pub(crate) fn ai_grant(&self) -> u64 {
        self.ai_grant
    }

    /// QMP 客户端已解包 return。只按数组里当前被选中的设备报告能力，
    /// 以免把未选中的 tablet 或恢复环境的相对鼠标当成绝对指针。
    pub fn query_pointer(&mut self, channel: &mut dyn Channel) -> Result<MiceReport> {
        self.mice = None;
        let raw = channel.execute("query-mice", None)?;
        let malformed = |detail| {
            ConsoleError::qmp(
                "query-mice",
                QmpFail::Malformed,
                Some("query-mice"),
                None,
                detail,
            )
        };
        let mice = raw
            .as_array()
            .ok_or_else(|| malformed("return is not a MouseInfo array"))?;
        let mut report = MiceReport {
            current: None,
            absolute: false,
        };
        for entry in mice {
            let (Some(name), Some(current), Some(absolute)) = (
                entry.get("name").and_then(Value::as_str),
                entry.get("current").and_then(Value::as_bool),
                entry.get("absolute").and_then(Value::as_bool),
            ) else {
                return Err(malformed(
                    "MouseInfo is missing a valid name/current/absolute field",
                ));
            };
            if current {
                if report.current.is_some() {
                    return Err(malformed("more than one current pointing device"));
                }
                report = MiceReport {
                    current: Some(name.to_owned()),
                    absolute,
                };
            }
        }
        self.mice = Some(report.clone());
        Ok(report)
    }

    /// 当前是否支持绝对指针。未探测时按 `false` 处理（失败方向为“关”）。
    pub fn absolute_pointer(&self) -> bool {
        self.mice.as_ref().is_some_and(|mice| mice.absolute)
    }

    /// 当前帧标记。
    pub fn latest_marker(&self) -> Option<FrameMarker> {
        self.budget.latest().map(|frame| frame.marker.clone())
    }

    /// 最近一帧的克隆（像素为共享 `Arc`，不复制）。
    pub fn latest_frame(&self) -> Option<Frame> {
        self.budget.latest().cloned()
    }

    /// 状态快照。
    pub fn snapshot(&self) -> CoreSnapshot {
        CoreSnapshot {
            session: self.session,
            marker_schema: FRAME_MARKER_SCHEMA,
            frame: self.latest_marker(),
            budget_replaced: self.budget.replaced(),
            budget_bytes: self.budget.bytes(),
            mice: self.mice.clone(),
            viewport: self.viewport,
            ai_viewport: self.ai_viewport,
            fit: self.fit().ok(),
            focus_owned: self.gate.focus_owned(),
            ai_authority: self.gate.ai_authority(),
            ai_grant: self.ai_grant,
            ai_write_allowed: self.gate.ai_authority() && !self.gate.is_taken_over(),
            local_window: self.local_window,
            taken_over: self.gate.is_taken_over(),
            bound_frame: self.gate.binding().copied(),
            held_keys: self.ledger.held_keys(),
            held_buttons: self.ledger.held_buttons(),
            notes: self.notes.clone(),
        }
    }

    /// 取一帧：`screendump`（PPM）→ 有界读取 → 严格解析 → 只保留最新。
    ///
    /// 临时文件无论成功失败都删除：QMP 只认路径，不认流；保留会让磁盘随刷新
    /// 线性增长，也会留下来宾画面。仅兼容型选择器允许回退默认控制台；需要特定
    /// 显示头的会话必须保留采集错误，避免把别的控制台像素交给来宾输入闸门。
    pub fn capture(&mut self, channel: &mut dyn Channel) -> Result<FrameMarker> {
        self.capture_cancellable(channel, || false)?.ok_or_else(|| {
            ConsoleError::hub(HubFail::Cancelled, "uncancellable capture was cancelled")
        })
    }

    /// 门面只向精确选屏会话的取帧等待者报告采集错误，兼容选择器沿用既有等待契约。
    pub(crate) fn requires_screendump_device(&self) -> bool {
        matches!(
            self.options.screendump_device,
            Some(ScreendumpDevice::Required { .. })
        )
    }

    /// 可由 Hub 在关窗/切会话/断线边界取消的取帧入口。
    ///
    /// 为什么不在 `execute` 中途强停 QMP：通道没有可重入取消协议，强行断开只会
    /// 留下未知结果；这里只在命令返回后的落盘读取、解析、入预算和绑定等安全边界
    /// 检查取消，把已完成但已过期的帧直接丢弃并照常清理临时文件。这样既不会把
    /// 旧帧发布给新观察，也不会在取消后保留半帧或让磁盘临时文件泄漏。
    pub(crate) fn capture_cancellable<F>(
        &mut self,
        channel: &mut dyn Channel,
        cancelled: F,
    ) -> Result<Option<FrameMarker>>
    where
        F: Fn() -> bool,
    {
        if cancelled() {
            return Ok(None);
        }
        let started = Instant::now();
        self.require_usable(channel, "screendump")?;
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        let session = self.session;
        let path = self.screendump.frame_path(session, seq)?;
        let result = self.capture_inner(channel, &path, session, seq, started, &cancelled);
        let cleanup = self.screendump.remove_transient(&path);
        match (result, cleanup) {
            (Ok(Some(marker)), Ok(())) => Ok(Some(marker)),
            (Ok(None), Ok(())) => Ok(None),
            (Ok(_), Err(err)) => Err(err),
            (Err(err), _) => Err(err),
        }
    }

    /// 在 QMP 命令、读取、解析和入预算前检查取消；每个检查点都保持临时文件
    /// 可清理，并保证取消后不会推进帧预算或改写输入闸门绑定。固件 VGA 可能
    /// 与来宾显示并存，只有兼容型选择器才允许在明确拒绝后改用默认控制台。
    fn capture_inner<F>(
        &mut self,
        channel: &mut dyn Channel,
        path: &Path,
        session: u64,
        seq: u64,
        capture_started: Instant,
        cancelled: &F,
    ) -> Result<Option<FrameMarker>>
    where
        F: Fn() -> bool,
    {
        if cancelled() {
            return Ok(None);
        }
        let device = if self.device_fallback_used {
            None
        } else {
            self.options.screendump_device.as_ref()
        };
        let first = channel.execute("screendump", Some(screendump_arguments(path, device)));
        if let Err(error) = first {
            if cancelled() {
                return Ok(None);
            }
            let can_fallback = matches!(device, Some(ScreendumpDevice::Preferred(_)))
                && error.is_command_rejected()
                && !self.device_fallback_used
                && channel.is_usable()
                && !cancelled();
            if !can_fallback {
                return Err(error);
            }
            self.device_fallback_used = true;
            self.push_note(
                "引擎拒绝了指定图形控制台，已回退默认控制台；该帧可能不是托管 vGPU 桌面",
            );
            channel.execute("screendump", Some(screendump_arguments(path, None)))?;
        }
        if cancelled() {
            return Ok(None);
        }
        let bytes = read_screendump(path, &self.options.limits)?;
        if cancelled() {
            return Ok(None);
        }
        let raw = parse_ppm(&bytes, &self.options.limits)?;
        if cancelled() {
            return Ok(None);
        }
        let frame = Frame::new(session, seq, raw, unix_millis_now())?;
        if cancelled() {
            return Ok(None);
        }
        // 最终取消检查与帧预算/闸门绑定必须在同一短提交锁内完成：否则 detach
        // 可在检查后、push/bind 前生效，让旧帧仍进入预算并被 status 暴露。锁不
        // 覆盖上方 QMP/读盘，所以关窗无需等待慢取帧；锁内再检查一次取消，
        // 与 Hub 写 detach/end 标记线性化。
        let _commit = self
            .capture_commit
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if cancelled() {
            return Ok(None);
        }
        let marker = frame.marker.clone();
        self.budget.push(frame);
        self.gate
            .bind_frame(marker.id(), capture_started, (marker.width, marker.height))?;
        Ok(Some(marker))
    }

    /// 设置本地窗口视口。单位必须与窗口指针坐标一致；只影响本地输入。
    pub fn set_viewport(&mut self, width: f64, height: f64) -> Result<Viewport> {
        let viewport = Viewport::new(width, height)?;
        self.viewport = Some(viewport);
        // 只有窗口会发这个命令：它也是“本地窗口存在”的事实来源。
        self.local_window = true;
        Ok(viewport)
    }

    /// 设置 AI 视口。与控制面捕获帧的像素尺寸一致；与窗口缩放完全独立。
    pub fn set_ai_viewport(&mut self, width: f64, height: f64) -> Result<Viewport> {
        let viewport = Viewport::new(width, height)?;
        self.ai_viewport = Some(viewport);
        Ok(viewport)
    }

    /// 本地窗口视口的布局换算结果。
    pub fn fit(&self) -> Result<ViewportFit> {
        self.fit_for(InputSource::Local)
    }

    /// 指定来源的布局换算结果；需要对应视口与已采集帧同时存在。
    pub fn fit_for(&self, source: InputSource) -> Result<ViewportFit> {
        let viewport = match source {
            InputSource::Local => self.viewport,
            InputSource::Ai => self.ai_viewport,
        }
        .ok_or_else(|| {
            ConsoleError::input(
                InputFail::NoViewport,
                false,
                match source {
                    InputSource::Local => "the console window has not reported a viewport",
                    InputSource::Ai => "the control plane has not reported an AI viewport",
                },
            )
        })?;
        let frame = self.budget.latest().ok_or_else(|| {
            ConsoleError::input(InputFail::NoFrame, false, "no frame has been captured")
        })?;
        ViewportFit::fit(viewport, frame.marker.width, frame.marker.height)
    }

    /// 把窗口坐标换算成绝对指针位置并发送移动。
    ///
    /// 移动与点击分开，才能表达拖拽；每一步仍各自过闸门与坐标校验。
    pub fn pointer_move(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
        frame: FrameId,
        at: ViewportPoint,
    ) -> Result<PointerReport> {
        self.require_absolute_pointer()?;
        self.check_gate(channel, source, frame)?;
        let fit = self.fit_for(source)?;
        let guest = fit.to_guest(at)?;
        let (absolute_x, absolute_y) = fit.to_absolute(at)?;
        let events = vec![
            absolute_event(Axis::X, absolute_x),
            absolute_event(Axis::Y, absolute_y),
        ];
        let requests = self.send_events(channel, &events, "pointer")?;
        Ok(PointerReport {
            guest,
            absolute_x,
            absolute_y,
            requests,
        })
    }

    /// 单击（绝对移动 + 按下 + 抬起，放在同一请求里）。
    pub fn pointer_click(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
        frame: FrameId,
        at: ViewportPoint,
        button: MouseButton,
    ) -> Result<PointerReport> {
        self.require_absolute_pointer()?;
        self.check_gate(channel, source, frame)?;
        let fit = self.fit_for(source)?;
        let guest = fit.to_guest(at)?;
        let (absolute_x, absolute_y) = fit.to_absolute(at)?;
        let events = vec![
            absolute_event(Axis::X, absolute_x),
            absolute_event(Axis::Y, absolute_y),
            button_event(true, button),
            button_event(false, button),
        ];
        let requests = self.send_events(channel, &events, "pointer")?;
        Ok(PointerReport {
            guest,
            absolute_x,
            absolute_y,
            requests,
        })
    }

    /// 按下并保持（拖拽起点）。先记账再发送：结果不确定时由重绑/释放补偿。
    pub fn pointer_press(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
        frame: FrameId,
        at: ViewportPoint,
        button: MouseButton,
    ) -> Result<PointerReport> {
        self.require_absolute_pointer()?;
        self.check_gate(channel, source, frame)?;
        let fit = self.fit_for(source)?;
        let guest = fit.to_guest(at)?;
        let (absolute_x, absolute_y) = fit.to_absolute(at)?;
        let events = vec![
            absolute_event(Axis::X, absolute_x),
            absolute_event(Axis::Y, absolute_y),
            button_event(true, button),
        ];
        self.ledger.press_button(source, button);
        let requests = self.send_events(channel, &events, "pointer")?;
        Ok(PointerReport {
            guest,
            absolute_x,
            absolute_y,
            requests,
        })
    }

    /// 抬起鼠标键。**不过闸门**：停止按住是安全动作，延迟它只会让来宾卡住拖拽。
    ///
    /// 但必须**只抬自己按下的那个键**：一个没有对应按下的抬起（例如用户松开一个
    /// 本来由 AI 按住的键）不能把另一方的拖拽掐断。
    pub fn pointer_release(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
        button: MouseButton,
    ) -> Result<()> {
        if !self.ledger.holds_button(source, button) {
            // 这个来源没按下过：不发事件，也不影响另一方的状态。
            return Ok(());
        }
        let other = match source {
            InputSource::Local => InputSource::Ai,
            InputSource::Ai => InputSource::Local,
        };
        if self.ledger.holds_button(other, button) {
            // 另一方仍按住同一物理键：移除本来源记录，但绝不发 up。
            self.ledger.release_button(source, button);
            return Ok(());
        }
        self.require_usable(channel, "input-send-event")?;
        let events = vec![button_event(false, button)];
        self.send_events(channel, &events, "pointer-release")?;
        self.ledger.release_button(source, button);
        Ok(())
    }

    /// 滚轮。`notches` 为档数，正数向下来宾页面。
    pub fn wheel(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
        frame: FrameId,
        notches: i32,
    ) -> Result<()> {
        if notches.unsigned_abs() > MAX_WHEEL_NOTCHES as u32 {
            return Err(ConsoleError::input(
                InputFail::TooLarge,
                false,
                format!("wheel delta {notches} exceeds ±{MAX_WHEEL_NOTCHES} notches"),
            ));
        }
        self.check_gate(channel, source, frame)?;
        let events = wheel_events(notches)?;
        if events.is_empty() {
            return Ok(());
        }
        self.send_events(channel, &events, "wheel")?;
        Ok(())
    }

    /// 模拟键入：只发文本，永不追加回车。任一字符不可输入则整段拒绝。
    pub fn type_text(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
        frame: FrameId,
        text: &str,
    ) -> Result<TypedReport> {
        let cancel_epoch = self.current_text_epoch();
        self.type_text_with_epoch(channel, source, frame, text, cancel_epoch)
    }

    /// Hub 在提交长文本时捕获 epoch；即使文本尚未执行，之后到来的本地
    /// 输入也会让这里在首批前取消，而不是读到新 epoch 后继续执行。
    fn type_text_with_epoch(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
        frame: FrameId,
        text: &str,
        cancel_epoch: u64,
    ) -> Result<TypedReport> {
        self.type_text_with_epoch_and_cancel(channel, source, frame, text, cancel_epoch, None)
    }

    /// 单条文本自身的超时/取消标志与全局 epoch 分开：排队中的文本超时后
    /// 只标记自己（或在执行时仅终止自己的后续批次），不能推进共享 epoch
    /// 截断其它已排队/正在执行的文本。
    fn type_text_with_epoch_and_cancel(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
        frame: FrameId,
        text: &str,
        cancel_epoch: u64,
        per_text_cancel: Option<&AtomicBool>,
    ) -> Result<TypedReport> {
        self.check_gate(channel, source, frame)?;
        let plan = plan_text(text)?;
        self.send_plan(channel, source, &plan, cancel_epoch, per_text_cancel)
    }

    /// 发送完整文本计划。每个完整批次之后（包括最后一批与末尾独立
    /// Shift up）都经过同一个批间边界再返回：这样调用方紧接着发送的
    /// Enter/Shift 不会与前一批事件挤进同一个无间隔 QMP 突发，且在最后
    /// 一次等待中仍能响应取消/切会话。
    fn send_plan(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
        plan: &TypingPlan,
        cancel_epoch: u64,
        per_text_cancel: Option<&AtomicBool>,
    ) -> Result<TypedReport> {
        let needs_shift = plan.strokes().iter().any(|stroke| stroke.shift);
        if needs_shift {
            // 合成 Shift 按字符成组发出；先登记为“可能仍按住”，结束/取消/
            // 失败时再按来源释放。只登记修饰键，不把普通字符长期记成按住。
            self.ledger.press_key(source, "shift");
        }
        let mut sent_shift = false;
        let mut result = self.send_plan_paced(
            channel,
            source,
            plan,
            cancel_epoch,
            per_text_cancel,
            &mut sent_shift,
        );
        if needs_shift {
            if !sent_shift {
                // 首批前取消/被拒：没有对应的 Shift down，不能发裸 up。
                self.ledger.release_key(source, "shift");
            } else {
                let release = self.release_synthetic_modifier(channel, source, "shift");
                // 已走到 Shift 释放路径时，即使原文本被取消或释放本身失败，
                // 也先完成一次无条件批间安静期：独立 Shift up 可能已写出，
                // 保留下来的本地 Enter/Shift 不能紧贴它发送。
                let boundary =
                    self.pause_text_batch(channel, cancel_epoch, plan.len(), per_text_cancel);
                match (&mut result, release) {
                    (Ok(report), Ok(true)) => {
                        report.events = report.events.saturating_add(1);
                        report.requests = report.requests.saturating_add(1);
                        boundary?;
                    }
                    (Ok(_), Ok(false)) => {
                        boundary?;
                    }
                    (Ok(_), Err(error)) => {
                        let _ = boundary;
                        return Err(error);
                    }
                    (Err(_), _) => {
                        // 保留原始发送/取消错误；boundary 已完成等待，不会把
                        // 下一输入贴在刚发出的 Shift up 后面。
                        let _ = boundary;
                    }
                }
            }
        }
        result
    }

    /// 分批发送完整字符组。批界只在字符之间，绝不拆开 Shift/键/抬键组。
    fn send_plan_paced(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
        plan: &TypingPlan,
        cancel_epoch: u64,
        per_text_cancel: Option<&AtomicBool>,
        sent_shift: &mut bool,
    ) -> Result<TypedReport> {
        let mut pending: Vec<Value> = Vec::new();
        let mut pending_strokes = 0usize;
        let mut pending_shifted = false;
        let mut sent_strokes = 0usize;
        let mut sent_events = 0usize;
        let mut requests = 0usize;

        for stroke in plan.strokes() {
            self.ensure_text_can_continue(channel, cancel_epoch, sent_strokes, per_text_cancel)?;
            let events = stroke_events(*stroke);
            let stroke_shifted = stroke.shift;
            let batch_full = pending_strokes >= TEXT_STROKES_PER_REQUEST
                || (!pending.is_empty() && pending.len() + events.len() > MAX_EVENTS_PER_REQUEST);
            if batch_full {
                self.flush_text_batch(
                    channel,
                    source,
                    plan,
                    &mut pending,
                    &mut pending_strokes,
                    pending_shifted,
                    sent_shift,
                    &mut sent_strokes,
                    &mut sent_events,
                    &mut requests,
                )?;
                pending_shifted = false;
                self.pause_text_batch(channel, cancel_epoch, sent_strokes, per_text_cancel)?;
            }
            if stroke_shifted {
                pending_shifted = true;
            }
            pending.extend(events);
            pending_strokes += 1;
        }
        if !pending.is_empty() {
            self.flush_text_batch(
                channel,
                source,
                plan,
                &mut pending,
                &mut pending_strokes,
                pending_shifted,
                sent_shift,
                &mut sent_strokes,
                &mut sent_events,
                &mut requests,
            )?;
            // 末尾批次也要在返回前经过与中间批次相同的边界；否则下一控制
            // 的 Enter/Shift 会在最终批请求返回后立刻写入，形成无间隔突发。
            self.pause_text_batch(channel, cancel_epoch, sent_strokes, per_text_cancel)?;
        }
        Ok(TypedReport {
            strokes: sent_strokes,
            events: sent_events,
            requests,
        })
    }

    /// 发送一个已完整组装的字符批；失败时只把已确认批与当前可能写出的批
    /// 登记为“可能按住”，不把未尝试的后续字符一起标记。QMP 明确拒绝或
    /// 未写出时，当前批不计入 sent。
    #[allow(clippy::too_many_arguments)]
    fn flush_text_batch(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
        plan: &TypingPlan,
        pending: &mut Vec<Value>,
        pending_strokes: &mut usize,
        pending_shifted: bool,
        sent_shift: &mut bool,
        sent_strokes: &mut usize,
        sent_events: &mut usize,
        requests: &mut usize,
    ) -> Result<()> {
        if pending.is_empty() {
            return Ok(());
        }
        let batch = std::mem::take(pending);
        let events = batch.len();
        let strokes = *pending_strokes;
        match self.send_command(
            channel,
            "input-send-event",
            Some(serde_json::json!({ "events": batch })),
            "type",
        ) {
            Ok(()) => {
                if pending_shifted {
                    *sent_shift = true;
                }
                *sent_strokes = (*sent_strokes).saturating_add(strokes);
                *sent_events = (*sent_events).saturating_add(events);
                *requests = (*requests).saturating_add(1);
                *pending_strokes = 0;
                Ok(())
            }
            Err(err) => {
                let current_possible = !Self::command_definitely_not_sent(&err);
                if current_possible && pending_shifted {
                    *sent_shift = true;
                }
                let mark = if current_possible {
                    (*sent_strokes).saturating_add(strokes)
                } else {
                    *sent_strokes
                };
                Err(self.type_failure(source, err, plan, mark))
            }
        }
    }

    /// 批间检查通道、共享取消世代与单条文本自己的取消标志。单条超时只
    /// 影响自己，不推进共享 epoch，因此不会截断其它正在执行的文本。
    fn ensure_text_can_continue(
        &self,
        channel: &dyn Channel,
        cancel_epoch: u64,
        sent_strokes: usize,
        per_text_cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        if !channel.is_usable() {
            return Err(ConsoleError::input(
                InputFail::SessionDead,
                sent_strokes > 0,
                "transport disconnected during paced typing",
            ));
        }
        if self.current_text_epoch() != cancel_epoch
            || per_text_cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            return Err(ConsoleError::input(
                InputFail::Cancelled,
                sent_strokes > 0,
                "paced typing cancelled by newer local input, takeover, caller timeout, or session end",
            ));
        }
        Ok(())
    }

    /// QMP 明确拒绝或未写出时，当前批不能算“可能已收到”。
    fn command_definitely_not_sent(err: &ConsoleError) -> bool {
        matches!(
            err,
            ConsoleError::Qmp {
                kind: QmpFail::NotSent | QmpFail::CommandRejected,
                ..
            }
        )
    }

    /// 批次边界节奏（中间批次与末尾批次共用）。sleep 发生在控制台执行
    /// 线程，不在 UI 线程；最长延迟 TEXT_BATCH_INTERVAL 后就会重新检查
    /// 取消世代/通道，期间接管、关窗、切会话都能在下一批前生效。
    fn pause_text_batch(
        &self,
        channel: &dyn Channel,
        cancel_epoch: u64,
        sent_strokes: usize,
        per_text_cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        // 边界等待必须发生在已经写出请求之后、下一请求之前；即使取消已经
        // 到达，也要先完成安静期再返回错误，避免紧随其后的保留本地输入
        // （如抢占 AI 后的 Enter）贴住刚发出的最后批次/独立 Shift up。
        std::thread::sleep(TEXT_BATCH_INTERVAL);
        self.ensure_text_can_continue(channel, cancel_epoch, sent_strokes, per_text_cancel)
    }

    /// 安全释放文本键入产生的合成修饰键。只在账本记录存在、且另一方没有
    /// 按住同一物理键时发 up；共享键由另一方释放，不能越权抬起用户按键。
    fn release_synthetic_modifier(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
        qcode: &'static str,
    ) -> Result<bool> {
        if !self.ledger.release_key(source, qcode) {
            return Ok(false);
        }
        let other = match source {
            InputSource::Local => InputSource::Ai,
            InputSource::Ai => InputSource::Local,
        };
        if self.ledger.holds_key(other, qcode) {
            return Ok(false);
        }
        if !channel.is_usable() {
            self.ledger.press_key(source, qcode);
            return Err(ConsoleError::input(
                InputFail::SessionDead,
                true,
                "synthetic modifier release deferred: transport disconnected",
            ));
        }
        match self.send_events(channel, &[key_event(false, qcode)], "release") {
            Ok(_) => Ok(true),
            Err(error) => {
                self.ledger.press_key(source, qcode);
                if error.is_session_dead() {
                    Err(ConsoleError::input(
                        InputFail::SessionDead,
                        true,
                        "synthetic modifier release failed: session dead",
                    ))
                } else {
                    Err(ConsoleError::input(
                        InputFail::EngineRejected,
                        true,
                        "synthetic modifier release failed",
                    ))
                }
            }
        }
    }

    /// 键入失败的处理：会话失效时只把已经确认发送或当前可能已写出的字符
    /// 登记为“可能按住”，由释放补偿；未尝试的后续字符绝不提前标记。
    fn type_failure(
        &mut self,
        source: InputSource,
        err: ConsoleError,
        plan: &TypingPlan,
        sent_strokes: usize,
    ) -> ConsoleError {
        if err.is_session_dead() {
            let mark = sent_strokes.min(plan.len());
            for stroke in plan.strokes().iter().take(mark) {
                self.ledger.press_key(source, stroke.qcode);
                if stroke.shift {
                    self.ledger.press_key(source, "shift");
                }
            }
            return err;
        }
        ConsoleError::input(
            InputFail::EngineRejected,
            sent_strokes > 0,
            format!("engine rejected keystrokes after {sent_strokes} character(s): {err}"),
        )
    }

    /// 显式按键（含回车）。只用于用户已单独确认的动作。
    pub fn press_key(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
        frame: FrameId,
        key: NamedKey,
    ) -> Result<()> {
        self.check_gate(channel, source, frame)?;
        let stroke = StrokeKey::Named(key).resolve().ok_or_else(|| {
            ConsoleError::input(
                InputFail::Unsupported,
                false,
                "named key has no qcode mapping",
            )
        })?;
        let events = stroke_events(stroke);
        self.send_events(channel, &events, "key")?;
        Ok(())
    }

    /// 组合键：整组在同一请求内完成，避免留下按住的修饰键。
    pub fn combo(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
        frame: FrameId,
        modifiers: &[Modifier],
        key: StrokeKey,
    ) -> Result<()> {
        self.check_gate(channel, source, frame)?;
        let stroke = key.resolve().ok_or_else(|| {
            ConsoleError::input(
                InputFail::Unsupported,
                false,
                "combination target cannot be typed with the US layout",
            )
        })?;
        let events = combo_events(modifiers, stroke);
        match self.send_events(channel, &events, "combo") {
            Ok(_) => Ok(()),
            Err(err) => {
                if err.is_session_dead() {
                    for modifier in modifiers {
                        self.ledger.press_key(source, modifier.qcode());
                    }
                    if stroke.shift {
                        self.ledger.press_key(source, "shift");
                    }
                    self.ledger.press_key(source, stroke.qcode);
                }
                Err(err)
            }
        }
    }

    /// 抬起某个来源按下的全部键与鼠标键。**不过闸门**：这是停止动作。
    pub fn release_owned_by(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
    ) -> ReleaseReport {
        let plan = self.ledger.take_release_plan(source);
        self.dispatch_release(channel, plan, source)
    }

    /// 抬起**所有来源**的键。只给“不再有任何发送方”的场景用（窗口关闭、会话结束）。
    pub fn release_all(&mut self, channel: &mut dyn Channel) -> ReleaseReport {
        let plan = self.ledger.take_all_release_plan();
        // 发送失败时把键登记回本地账本：此时会话已断，只能等下个会话的收尾再抬；
        // 归到本地可以保证“AI 释放”不会去动它们。
        self.dispatch_release(channel, plan, InputSource::Local)
    }

    /// 用户接管键鼠：立即停止输入、释放按键，并保持停止直到显式交回控制权。
    ///
    /// 同时收回 AI 写入权（`InputGate::takeover` 里做），所以 AI 即使重新申请
    /// 也拿不到——接管是用户做出的粘性决定，不能靠自报状态绕过。
    pub fn user_takeover(&mut self, channel: &mut dyn Channel) -> ReleaseReport {
        self.gate.takeover();
        // 只抬 AI 的键：用户自己按住的东西是他的，主动接管不该打断他手上的动作。
        self.ai_grant = 0;
        self.release_owned_by(channel, InputSource::Ai)
    }

    /// 本地**有意输入**之前的交接：AI 正持权时立即收回，并只释放 AI 自己的键。
    ///
    /// 为什么放在控制台而不是调用方：这是“用户优先”的唯一强制点。任何本地输入
    /// （按下/滚轮/键入）都会先经过这里，因此窗口、插件或测试用同一路径都绕不过去。
    /// 释放放在下发本地命令之前：先把 AI 按住的键清干净，用户的下一下才是全新状态。
    ///
    /// `PointerMove`/`PointerRelease` **不**走这里：指针掠过窗口不是意图，不能因此
    /// 打断 AI 正在做的拖拽。
    fn begin_local_input(&mut self, channel: &mut dyn Channel) -> Option<ReleaseReport> {
        if !self.gate.ai_authority() {
            return None;
        }
        self.gate.takeover();
        // 授权世代作废：旧的 `AiRelease` 回调从此不再匹配，不能清掉这次接管。
        self.ai_grant = 0;
        self.push_note("本机窗口开始操作：已收回 AI 写入权，并释放它按住的键");
        Some(self.release_owned_by(channel, InputSource::Ai))
    }

    /// 交回控制权。帧绑定已被丢弃，必须重新截图后才能输入。
    pub fn resume_after_takeover(&mut self) {
        self.gate.release_takeover();
    }

    /// 窗口或画布失焦时只释放本地输入，保留 AI 的写入权、按键账本和帧绑定。
    pub fn focus_lost(&mut self, channel: &mut dyn Channel) -> ReleaseReport {
        self.gate.focus_lost();
        self.release_owned_by(channel, InputSource::Local)
    }

    /// 窗口重新获得焦点；仍需重新截图才能输入。
    pub fn focus_gained(&mut self) {
        self.gate.focus_gained();
        // 只有窗口会发这个命令：它也是“本地窗口存在”的事实来源。
        self.local_window = true;
    }

    /// 本地窗口关闭/销毁：清掉本地窗口标记。
    ///
    /// 写入权**不**在这里收回：AI 的写入权与窗口存在无关，窗口关掉不等于用户叫停 AI。
    /// 用户要停 AI 用 `Takeover` 或关闭入口，那条路径有明确提示。
    pub fn close_local_window(&mut self) {
        self.local_window = false;
    }

    /// 保存最新帧为 PPM 截图。
    pub fn screenshot(&mut self) -> Result<ScreenshotReceipt> {
        let frame = self.budget.latest().cloned().ok_or_else(|| {
            ConsoleError::hub(
                HubFail::NoFrame,
                "capture a frame before taking a screenshot",
            )
        })?;
        self.screenshot_seq = self.screenshot_seq.saturating_add(1);
        let path = write_screenshot(
            &self.options.screenshot_root,
            &frame.marker,
            &frame.pixels,
            self.screenshot_seq,
        )?;
        let bytes = std::fs::metadata(&path)
            .map(|metadata| metadata.len())
            .unwrap_or(frame.marker.bytes);
        Ok(ScreenshotReceipt {
            marker: frame.marker.clone(),
            path,
            bytes,
        })
    }

    /// 应用一条控制命令。执行线程是唯一调用方，因此 QMP 请求严格串行。
    pub fn apply(&mut self, channel: &mut dyn Channel, control: Control) -> Result<ControlReport> {
        self.apply_with_text_epoch(channel, control, None)
    }

    /// 执行一条控制；text_epoch 是 Hub 在提交文本时捕获的值。排队文本
    /// 即使尚未执行，之后到来的本地输入也会让它首批前取消。
    pub(crate) fn apply_with_text_epoch(
        &mut self,
        channel: &mut dyn Channel,
        control: Control,
        text_epoch: Option<u64>,
    ) -> Result<ControlReport> {
        self.apply_with_text_cancel(channel, control, text_epoch, None)
    }

    /// 执行一条控制；除共享 epoch 外，单条文本还携带自己的取消标志。
    /// 该标志只终止这条文本，不推进共享 epoch（排队/执行中超时均如此）。
    pub(crate) fn apply_with_text_cancel(
        &mut self,
        channel: &mut dyn Channel,
        control: Control,
        text_epoch: Option<u64>,
        per_text_cancel: Option<&AtomicBool>,
    ) -> Result<ControlReport> {
        let mut report = ControlReport::empty(self);
        match control {
            Control::SetViewport { width, height } => {
                report.viewport = Some(self.set_viewport(width, height)?);
            }
            Control::SetAiViewport { width, height } => {
                report.ai_viewport = Some(self.set_ai_viewport(width, height)?);
            }
            Control::FocusGained => self.focus_gained(),
            Control::FocusLost => {
                let release = self.focus_lost(channel);
                report.release = Some(release);
            }
            Control::Takeover => {
                let release = self.user_takeover(channel);
                report.release = Some(release);
            }
            Control::Resume => self.resume_after_takeover(),
            Control::AiClaim => {
                if !self.gate.grant_ai_authority() {
                    return Err(ConsoleError::input(
                        InputFail::TakenOver,
                        false,
                        "the user holds control; AI cannot take write authority",
                    ));
                }
                // 新授权拿一个更大的世代；此后任何旧世代的释放都不再生效。
                self.ai_grant_seq = self.ai_grant_seq.saturating_add(1);
                self.ai_grant = self.ai_grant_seq;
                self.push_note("AI 已取得写入权；本机键鼠操作会立即收回");
            }
            Control::AiRelease { grant } => {
                // 过期释放（旧租约的连接断开、状态刷新、空闲收割）不得清掉新授权。
                // 0 也视为无效：调用方必须说出它当初拿到的世代。
                if grant != 0 && grant == self.ai_grant {
                    let held = self.gate.revoke_ai_authority();
                    self.ai_grant = 0;
                    // 只抬 AI 自己的键：用户的 Shift/拖拽不归 AI 管。
                    report.release = Some(self.release_owned_by(channel, InputSource::Ai));
                    if held {
                        self.push_note("AI 已交回写入权；它按住的键已释放");
                    }
                }
            }
            Control::Ai(input) => match input {
                AiInput::PointerMove { frame, at } => {
                    report.pointer =
                        Some(self.pointer_move(channel, InputSource::Ai, frame, at)?);
                }
                AiInput::PointerPress { frame, at, button } => {
                    report.pointer =
                        Some(self.pointer_press(channel, InputSource::Ai, frame, at, button)?);
                }
                AiInput::PointerRelease { button } => {
                    self.pointer_release(channel, InputSource::Ai, button)?;
                }
                AiInput::Wheel { frame, notches } => {
                    self.wheel(channel, InputSource::Ai, frame, notches)?;
                }
                AiInput::Text { frame, text } => {
                    let epoch = text_epoch.unwrap_or_else(|| self.current_text_epoch());
                    report.typed = Some(self.type_text_with_epoch_and_cancel(
                        channel,
                        InputSource::Ai,
                        frame,
                        &text,
                        epoch,
                        per_text_cancel,
                    )?);
                }
                AiInput::NamedKey { frame, key } => {
                    self.press_key(channel, InputSource::Ai, frame, key)?;
                }
                AiInput::Combo {
                    frame,
                    modifiers,
                    key,
                } => {
                    self.combo(channel, InputSource::Ai, frame, &modifiers, key)?;
                }
            },
            Control::PointerMove { frame, at } => {
                // 指针有唯一所有者：AI 正在写时，掠过的移动不争夺指针，也不触发接管。
                if !self.gate.ai_authority() {
                    report.pointer =
                        Some(self.pointer_move(channel, InputSource::Local, frame, at)?);
                }
            }
            Control::PointerPress { frame, at, button } => {
                let _ = self.begin_local_input(channel);
                report.pointer =
                    Some(self.pointer_press(channel, InputSource::Local, frame, at, button)?);
            }
            Control::PointerRelease { button } => {
                self.pointer_release(channel, InputSource::Local, button)?;
            }
            Control::Wheel { frame, notches } => {
                let _ = self.begin_local_input(channel);
                self.wheel(channel, InputSource::Local, frame, notches)?;
            }
            Control::Text { frame, text } => {
                let _ = self.begin_local_input(channel);
                let epoch = text_epoch.unwrap_or_else(|| self.current_text_epoch());
                report.typed = Some(self.type_text_with_epoch_and_cancel(
                    channel,
                    InputSource::Local,
                    frame,
                    &text,
                    epoch,
                    per_text_cancel,
                )?);
            }
            Control::NamedKey { frame, key } => {
                let _ = self.begin_local_input(channel);
                self.press_key(channel, InputSource::Local, frame, key)?;
            }
            Control::Combo {
                frame,
                modifiers,
                key,
            } => {
                let _ = self.begin_local_input(channel);
                self.combo(channel, InputSource::Local, frame, &modifiers, key)?;
            }
            Control::ReleaseAll => {
                // 显式“全部抬起”是停止动作，两来源都清（窗口关闭/异常收尾用）。
                report.release = Some(self.release_all(channel));
            }
            Control::Screenshot => {
                report.screenshot = Some(self.screenshot()?);
            }
            Control::PowerDown => {
                self.require_usable(channel, "system_powerdown")?;
                channel.execute("system_powerdown", None)?;
                report.power_down_sent = true;
                self.push_note("已发送正常关机请求；等待来宾退出与运行状态写回");
            }
            Control::Reset => {
                self.require_usable(channel, "system_reset")?;
                channel.execute("system_reset", None)?;
                report.reset_sent = true;
                self.push_note("已发送复位请求；是否回到设置助手取决于运行状态证据");
            }
        }
        report.held_keys = self.ledger.held_keys();
        report.held_buttons = self.ledger.held_buttons();
        report.absolute_pointer = self.absolute_pointer();
        // 命令可能改了视口或写入权（例如本地输入触发接管），报告必须反映执行后的
        // 事实，否则调用方会拿一个已经过期的权威状态去做下一步决定。
        report.viewport = self.viewport;
        report.ai_viewport = self.ai_viewport;
        report.ai_authority = self.gate.ai_authority();
        report.ai_grant = self.ai_grant;
        Ok(report)
    }

    fn dispatch_release(
        &mut self,
        channel: &mut dyn Channel,
        plan: ReleasePlan,
        source: InputSource,
    ) -> ReleaseReport {
        if plan.is_empty() {
            return ReleaseReport::empty();
        }
        let keys = plan.keys().to_vec();
        let buttons = plan.buttons().to_vec();
        let unsent = ReleaseReport {
            keys: keys.clone(),
            buttons: buttons.clone(),
            sent: false,
            detail: String::new(),
        };
        if !channel.is_usable() {
            self.restore_ledger(source, &keys, &buttons);
            return ReleaseReport {
                sent: false,
                detail: "transport is disconnected; release is deferred to the next session"
                    .to_owned(),
                ..unsent
            };
        }
        match self.send_events(channel, &plan.events(), "release") {
            Ok(_) => ReleaseReport {
                sent: true,
                detail: format!(
                    "released {} key(s) and {} button(s)",
                    keys.len(),
                    buttons.len()
                ),
                ..unsent
            },
            Err(_) => {
                self.restore_ledger(source, &keys, &buttons);
                ReleaseReport {
                    sent: false,
                    detail: format!(
                        "release failed and was deferred ({} key(s), {} button(s))",
                        keys.len(),
                        buttons.len()
                    ),
                    ..unsent
                }
            }
        }
    }

    fn restore_ledger(
        &mut self,
        source: InputSource,
        keys: &[&'static str],
        buttons: &[MouseButton],
    ) {
        for qcode in keys.iter().copied() {
            self.ledger.press_key(source, qcode);
        }
        for button in buttons.iter().copied() {
            self.ledger.press_button(source, button);
        }
    }

    /// 闸门统一入口：来源决定“谁有权写”，帧与新鲜度两条来源共用。
    ///
    /// 视口换算不在这里做：文本/按键/组合键不需要视口，只有指针需要，
    /// 把它们拆开才能让“没设视口”不会莫名其妙地挡住键盘。
    fn check_gate(
        &mut self,
        channel: &mut dyn Channel,
        source: InputSource,
        frame: FrameId,
    ) -> Result<()> {
        if !channel.is_usable() {
            self.gate.session_lost();
            return Err(ConsoleError::input(
                InputFail::SessionDead,
                false,
                "console session is disconnected; reopen after a new QMP session",
            ));
        }
        self.gate.check(source, frame, Instant::now())?;
        Ok(())
    }

    fn require_usable(&self, channel: &mut dyn Channel, command: &str) -> Result<()> {
        if channel.is_usable() {
            return Ok(());
        }
        Err(ConsoleError::qmp(
            "send",
            QmpFail::NotSent,
            Some(command),
            None,
            "console session is disconnected; reopen after a new QMP session",
        ))
    }

    /// 绝对坐标要求已确认当前设备，键盘和滚轮走各自的校验路径。
    fn require_absolute_pointer(&self) -> Result<()> {
        if self.absolute_pointer() {
            return Ok(());
        }
        Err(ConsoleError::input(
            InputFail::NotAbsolutePointer,
            false,
            "query-mice did not confirm a current absolute pointing device",
        ))
    }

    /// 发送一组事件；必要时按上限拆批，返回请求数。
    fn send_events(
        &mut self,
        channel: &mut dyn Channel,
        events: &[Value],
        phase: &str,
    ) -> Result<usize> {
        self.require_usable(channel, "input-send-event")?;
        let batches = batch_arguments(events.to_vec());
        let mut requests = 0usize;
        for batch in batches {
            match self.send_command(channel, "input-send-event", Some(batch), phase) {
                Ok(()) => requests += 1,
                Err(err) => {
                    if err.is_session_dead() {
                        return Err(err);
                    }
                    return Err(ConsoleError::input(
                        InputFail::EngineRejected,
                        requests > 0,
                        format!("engine rejected {phase} input: {err}"),
                    ));
                }
            }
        }
        Ok(requests)
    }

    fn send_command(
        &mut self,
        channel: &mut dyn Channel,
        command: &str,
        arguments: Option<Value>,
        _phase: &str,
    ) -> Result<()> {
        channel.execute(command, arguments).map(|_| ())
    }

    fn push_note(&mut self, note: &str) {
        const MAX_NOTES: usize = 8;
        if self.notes.iter().any(|existing| existing == note) {
            return;
        }
        if self.notes.len() >= MAX_NOTES {
            self.notes.remove(0);
        }
        self.notes.push(note.to_owned());
    }
}

fn unix_millis_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::QmpFail;
    use serde_json::json;
    use std::path::Path;

    /// 脚本化通道：只回固定 JSON，不启动任何进程。它用于验证核心状态机，
    /// 真实 stdio 适配由 `taovm-install` 的夹具子进程覆盖。
    struct ScriptedChannel {
        usable: bool,
        mice: MiceReport,
        reject_device: bool,
        ppm: Vec<u8>,
        dumps: Vec<Value>,
        events: Vec<Value>,
        requests: Vec<Vec<Value>>,
        request_times: Vec<Instant>,
        input_requests: usize,
        cancel_after_request: Option<(std::sync::Arc<TextCancelState>, usize)>,
        reject_input_once: bool,
    }

    impl ScriptedChannel {
        /// 使用确定的图像尺寸，以便验证视口映射和帧标记。
        fn new(width: u32, height: u32) -> Self {
            let mut ppm = format!("P6\n{width} {height}\n255\n").into_bytes();
            ppm.extend(std::iter::repeat_n(9u8, (width * height * 3) as usize));
            ScriptedChannel {
                usable: true,
                mice: MiceReport {
                    current: Some("tablet".to_owned()),
                    absolute: true,
                },
                reject_device: false,
                ppm,
                dumps: Vec::new(),
                events: Vec::new(),
                requests: Vec::new(),
                request_times: Vec::new(),
                input_requests: 0,
                cancel_after_request: None,
                reject_input_once: false,
            }
        }
    }

    impl Channel for ScriptedChannel {
        /// 返回解包后的 QMP 数据，并记录注入失败时收到的请求。
        fn execute(&mut self, command: &str, arguments: Option<Value>) -> Result<Value> {
            if !self.usable {
                return Err(ConsoleError::qmp(
                    "command",
                    QmpFail::NotSent,
                    Some(command),
                    None,
                    "scripted channel is closed",
                ));
            }
            match command {
                "query-mice" => Ok(json!([
                    {
                        "name": self.mice.current,
                        "index": 0,
                        "current": true,
                        "absolute": self.mice.absolute,
                    }
                ])),
                "screendump" => {
                    let Some(arguments) = arguments else {
                        return Err(ConsoleError::qmp(
                            "command",
                            QmpFail::Malformed,
                            Some(command),
                            None,
                            "missing arguments",
                        ));
                    };
                    self.dumps.push(arguments.clone());
                    if self.reject_device && arguments.get("device").is_some() {
                        return Err(ConsoleError::qmp(
                            "command",
                            QmpFail::CommandRejected,
                            Some(command),
                            Some("1"),
                            "GenericError: no such device",
                        ));
                    }
                    let path = arguments
                        .get("filename")
                        .and_then(Value::as_str)
                        .expect("filename");
                    std::fs::write(path, &self.ppm)
                        .map_err(|err| ConsoleError::io("scripted screendump", &err))?;
                    Ok(json!({}))
                }
                "input-send-event" => {
                    if self.reject_input_once {
                        self.reject_input_once = false;
                        return Err(ConsoleError::qmp(
                            "input-send-event",
                            QmpFail::CommandRejected,
                            Some("input-send-event"),
                            Some("1"),
                            "rejected by script",
                        ));
                    }
                    let events = arguments
                        .and_then(|value| value.get("events").cloned())
                        .and_then(|value| value.as_array().cloned())
                        .unwrap_or_default();
                    self.input_requests += 1;
                    self.requests.push(events.clone());
                    self.request_times.push(Instant::now());
                    self.events.extend(events);
                    if let Some((state, at)) = &self.cancel_after_request
                        && self.input_requests == *at
                    {
                        state
                            .epoch
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    Ok(json!({}))
                }
                "system_powerdown" | "system_reset" => Ok(json!({})),
                other => Err(ConsoleError::qmp(
                    "command",
                    QmpFail::CommandRejected,
                    Some(other),
                    None,
                    "scripted channel has no such command",
                )),
            }
        }

        fn is_usable(&self) -> bool {
            self.usable
        }
    }

    fn options(root: &Path) -> ConsoleOptions {
        ConsoleOptions {
            screendump_root: root.join("frames"),
            screenshot_root: root.join("shots"),
            ..ConsoleOptions::default()
        }
    }

    fn core(root: &Path) -> ConsoleCore {
        ConsoleCore::attach(1, options(root)).expect("core")
    }

    /// 只有当前会话和画布焦点都匹配时，方向键才作为一次完整的 QMP 按下与抬起发送。
    #[test]
    fn local_arrow_down_respects_focus_and_frame_binding() {
        let root = std::env::temp_dir().join(format!("taovm-core-arrow-{}", std::process::id()));
        let mut channel = ScriptedChannel::new(64, 48);
        let mut console = core(&root);
        let old = console.capture(&mut channel).unwrap().id();
        let down = |frame| Control::NamedKey {
            frame,
            key: NamedKey::ArrowDown,
        };
        let error = console.apply(&mut channel, down(old)).unwrap_err();
        assert_eq!(error.code(), "input_focus_lost");
        console.apply(&mut channel, Control::FocusGained).unwrap();
        console.apply(&mut channel, down(old)).unwrap();
        assert_eq!(
            channel.events,
            vec![key_event(true, "down"), key_event(false, "down")]
        );

        console.apply(&mut channel, Control::FocusLost).unwrap();
        console.apply(&mut channel, Control::FocusGained).unwrap();
        let error = console.apply(&mut channel, down(old)).unwrap_err();
        assert_eq!(error.code(), "input_no_frame");
        let fresh = console.capture(&mut channel).unwrap().id();
        console.apply(&mut channel, down(fresh)).unwrap();
        assert_eq!(channel.input_requests, 2);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// 正常路径：截图后可按视口换算点击并键入，像素只保留最新一帧。
    #[test]
    fn capture_click_and_type_use_the_same_session() {
        let root = std::env::temp_dir().join(format!("taovm-core-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(1280, 800);
        let mut console = core(&root);
        let mice = console.query_pointer(&mut channel).expect("mice");
        assert!(mice.absolute);
        console.set_viewport(1200.0, 800.0).expect("viewport");
        console.focus_gained();
        let marker = console.capture(&mut channel).expect("capture");
        assert_eq!((marker.width, marker.height), (1280, 800));
        assert_eq!(
            console.latest_frame().expect("frame").pixels.len(),
            1280 * 800 * 3
        );
        assert!(!root.join("frames").join("frame-1-1.ppm").exists());

        let click = console
            .pointer_click(
                &mut channel,
                InputSource::Local,
                marker.id(),
                ViewportPoint { x: 600.0, y: 400.0 },
                MouseButton::Left,
            )
            .expect("click");
        assert_eq!(click.guest, GuestPoint { x: 640, y: 400 });
        let typed = console
            .type_text(&mut channel, InputSource::Local, marker.id(), "uname -a")
            .expect("type");
        assert_eq!(typed.strokes, 8);
        assert!(
            !channel
                .events
                .iter()
                .any(|event| { event["data"]["key"]["data"].as_str() == Some("ret") })
        );
    }

    /// 设备参数被拒绝时只回退一次，并在状态里保留说明。
    #[test]
    fn device_rejection_falls_back_once_and_records_a_note() {
        let root = std::env::temp_dir().join(format!("taovm-core-device-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(64, 48);
        channel.reject_device = true;
        let mut options = options(&root);
        options.screendump_device = Some(ScreendumpDevice::Preferred("stela-console".to_owned()));
        let mut console = ConsoleCore::attach(1, options).expect("core");
        let marker = console.capture(&mut channel).expect("fallback capture");
        assert_eq!(marker.seq, 1);
        assert!(
            console
                .snapshot()
                .notes
                .iter()
                .any(|note| note.contains("回退默认控制台"))
        );
        // 回退后必须记住“不再发送 device”，否则下一帧会重复失败。
        let second = console.capture(&mut channel).expect("second capture");
        assert_eq!(second.seq, 2);
    }

    /// gfx 的尺寸决定键鼠绑定与截图，确保两个入口使用同一来宾帧。
    #[test]
    fn reims_capture_targets_head_zero_and_uses_the_selected_frame() {
        let root = std::env::temp_dir().join(format!("taovm-reims-frame-{}", std::process::id()));
        let mut channel = ScriptedChannel::new(1920, 1080);
        let mut options = options(&root);
        options.screendump_device = Some(ScreendumpDevice::Required { id: "gfx", head: 0 });
        let mut console = ConsoleCore::attach(1, options).expect("core");
        console.query_pointer(&mut channel).expect("pointer");
        console.set_viewport(960.0, 540.0).expect("viewport");
        console.focus_gained();
        let frame = console.capture(&mut channel).expect("gfx frame");
        assert_eq!(channel.dumps.len(), 1);
        assert_eq!(channel.dumps[0]["device"], "gfx");
        assert_eq!(channel.dumps[0]["head"], 0);
        assert_eq!(channel.dumps[0]["format"], "ppm");
        assert_eq!((frame.width, frame.height), (1920, 1080));
        let click = console
            .pointer_click(
                &mut channel,
                InputSource::Local,
                frame.id(),
                ViewportPoint { x: 480.0, y: 270.0 },
                MouseButton::Left,
            )
            .expect("click");
        assert_eq!(click.guest, GuestPoint { x: 960, y: 540 });
        let typed = console
            .type_text(&mut channel, InputSource::Local, frame.id(), "a")
            .expect("keyboard input");
        assert_eq!(typed.strokes, 1);
        assert_eq!(
            channel.events.last().expect("key up")["data"]["key"]["data"],
            "a"
        );
        let shot = console.screenshot().expect("screenshot");
        assert_eq!(shot.marker.id(), frame.id());
        assert_eq!(shot.marker.checksum, frame.checksum);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// gfx 不可用时绝不能把默认 VGA 像素绑定成可操作的 macOS 帧。
    #[test]
    fn reims_capture_rejects_instead_of_falling_back_to_vga() {
        let root = std::env::temp_dir().join(format!("taovm-reims-reject-{}", std::process::id()));
        let mut channel = ScriptedChannel::new(64, 48);
        channel.reject_device = true;
        let mut options = options(&root);
        options.screendump_device = Some(ScreendumpDevice::Required { id: "gfx", head: 0 });
        let mut console = ConsoleCore::attach(1, options).expect("core");
        assert!(console.capture(&mut channel).is_err());
        assert_eq!(channel.dumps.len(), 1);
        assert_eq!(channel.dumps[0]["device"], "gfx");
        assert!(console.latest_frame().is_none());
        assert!(console.capture(&mut channel).is_err());
        assert_eq!(channel.dumps.len(), 2);
        assert!(
            channel
                .dumps
                .iter()
                .all(|request| request["device"] == "gfx" && request["head"] == 0)
        );
        assert!(console.screenshot().is_err());
        channel.reject_device = false;
        assert!(console.capture(&mut channel).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 旧帧与失焦都被拒绝，且拒绝时一个输入事件都不发。
    #[test]
    fn stale_and_unfocused_input_is_refused_without_events() {
        let root = std::env::temp_dir().join(format!("taovm-core-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(64, 48);
        let mut console = core(&root);
        console.query_pointer(&mut channel).expect("mice");
        console.set_viewport(64.0, 48.0).expect("viewport");
        let marker = console.capture(&mut channel).expect("capture");
        let err = console
            .pointer_click(
                &mut channel,
                InputSource::Local,
                marker.id(),
                ViewportPoint { x: 10.0, y: 10.0 },
                MouseButton::Left,
            )
            .expect_err("no focus");
        assert_eq!(err.code(), "input_focus_lost");
        assert!(channel.events.is_empty());

        console.focus_gained();
        console.capture(&mut channel).expect("capture 2");
        let err = console
            .pointer_click(
                &mut channel,
                InputSource::Local,
                marker.id(),
                ViewportPoint { x: 10.0, y: 10.0 },
                MouseButton::Left,
            )
            .expect_err("old frame");
        assert_eq!(err.code(), "input_frame_mismatch");
        assert!(channel.events.is_empty());
    }

    /// 用户主动接管：先抬起 **AI 按住**的键，然后挡住 AI；用户自己的键鼠照常可用。
    ///
    /// 为什么不抬用户自己的键：接管是“让 AI 停手”，不是“把用户的拖拽拍断”。
    #[test]
    fn takeover_releases_and_blocks_ai_but_not_local_input() {
        let root = std::env::temp_dir().join(format!("taovm-core-takeover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(64, 48);
        let mut console = core(&root);
        let marker = ready_console(&mut console, &mut channel, VIEWPORT);
        console
            .apply(
                &mut channel,
                Control::SetAiViewport {
                    width: 64.0,
                    height: 48.0,
                },
            )
            .expect("ai viewport");
        console
            .apply(&mut channel, Control::AiClaim)
            .expect("ai claim");
        console
            .apply(
                &mut channel,
                Control::Ai(AiInput::PointerPress {
                    frame: marker,
                    at: ViewportPoint { x: 20.0, y: 20.0 },
                    button: MouseButton::Left,
                }),
            )
            .expect("ai press");
        assert_eq!(console.snapshot().held_buttons, vec![MouseButton::Left]);

        let report = console.user_takeover(&mut channel);
        assert!(report.sent);
        assert_eq!(report.buttons, vec![MouseButton::Left]);
        // 接管是“AI 停手”，不是“用户键鼠失效”：窗口里的下一次点击必须照常下发。
        let taken = console.snapshot();
        assert!(taken.taken_over);
        assert!(!taken.ai_authority);
        assert!(taken.held_buttons.is_empty(), "the AI button was released");
        let local = console
            .pointer_click(
                &mut channel,
                InputSource::Local,
                marker,
                ViewportPoint { x: 20.0, y: 20.0 },
                MouseButton::Left,
            )
            .expect("the local window keeps working after taking over");
        assert_eq!(local.guest, GuestPoint { x: 20, y: 20 });
        let shot = console.screenshot().expect("screenshot");
        assert!(shot.path.exists());
        assert!(shot.bytes > 0);
    }

    /// 统计某个鼠标键的“抬起”事件数，用来断言“谁抬了谁”。
    fn button_ups(events: &[Value], button: &str) -> usize {
        events
            .iter()
            .filter(|event| {
                event["type"] == json!("btn")
                    && event["data"]["down"] == json!(false)
                    && event["data"]["button"] == json!(button)
            })
            .count()
    }

    /// 取权并返回世代号。
    fn claim_ai(console: &mut ConsoleCore, channel: &mut ScriptedChannel) -> u64 {
        let report = console.apply(channel, Control::AiClaim).expect("ai claim");
        assert!(report.ai_grant > 0, "claim must hand out a grant");
        report.ai_grant
    }

    /// 过期的释放不能清掉新授权，也不能抬起新授权按下的键。
    ///
    /// 这是“延迟回调不能清新授权”的确定性交错：先取权 g1、放掉 g1、再取权 g2，
    /// 然后让 g1 的释放晚到。控制台必须整条忽略它。
    #[test]
    fn a_delayed_release_of_an_old_grant_is_ignored() {
        let root = std::env::temp_dir().join(format!("taovm-core-grant-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(64, 48);
        let mut console = core(&root);
        let frame = ready_console(&mut console, &mut channel, VIEWPORT);
        console
            .apply(
                &mut channel,
                Control::SetAiViewport {
                    width: 64.0,
                    height: 48.0,
                },
            )
            .expect("ai viewport");

        let first = claim_ai(&mut console, &mut channel);
        console
            .apply(&mut channel, Control::AiRelease { grant: first })
            .expect("release first");
        assert!(!console.snapshot().ai_authority);

        let second = claim_ai(&mut console, &mut channel);
        assert_ne!(first, second, "each claim gets a fresh grant");
        console
            .apply(
                &mut channel,
                Control::Ai(AiInput::PointerPress {
                    frame,
                    at: ViewportPoint { x: 5.0, y: 5.0 },
                    button: MouseButton::Left,
                }),
            )
            .expect("ai press");
        let before = channel.events.len();

        // 旧世代的释放晚到：必须无效。
        console
            .apply(&mut channel, Control::AiRelease { grant: first })
            .expect("stale release is a no-op");
        let after = console.snapshot();
        assert!(
            after.ai_authority,
            "a stale release must not clear a newer grant"
        );
        assert_eq!(after.ai_grant, second);
        assert_eq!(
            after.held_buttons,
            vec![MouseButton::Left],
            "it must not lift the key the current grant holds"
        );
        assert_eq!(button_ups(&channel.events[before..], "left"), 0);

        // 当前世代的释放才生效。
        console
            .apply(&mut channel, Control::AiRelease { grant: second })
            .expect("release current");
        let after = console.snapshot();
        assert!(!after.ai_authority);
        assert!(after.held_buttons.is_empty());
        assert_eq!(button_ups(&channel.events[before..], "left"), 1);
    }

    /// 延迟的 AI 释放不能抬起用户正按着的键（本例：鼠标键）。
    ///
    /// 两造断言：释放只清 AI 自己的账本；用户按住的左键在 AI 收尾前后都在。
    #[test]
    fn a_delayed_ai_release_never_lifts_the_users_button() {
        let root = std::env::temp_dir().join(format!("taovm-core-own-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(64, 48);
        let mut console = core(&root);
        let frame = ready_console(&mut console, &mut channel, VIEWPORT);
        console
            .apply(
                &mut channel,
                Control::SetAiViewport {
                    width: 64.0,
                    height: 48.0,
                },
            )
            .expect("ai viewport");

        // 用户先在本机按下左键（本地拖拽开始，于此时 AI 尚未取权）。
        console
            .apply(
                &mut channel,
                Control::PointerPress {
                    frame,
                    at: ViewportPoint { x: 10.0, y: 10.0 },
                    button: MouseButton::Left,
                },
            )
            .expect("local press");
        assert_eq!(console.snapshot().held_buttons, vec![MouseButton::Left]);

        // AI 取权并按右键（不同键，便于分辨）。
        let grant = claim_ai(&mut console, &mut channel);
        console
            .apply(
                &mut channel,
                Control::Ai(AiInput::PointerPress {
                    frame,
                    at: ViewportPoint { x: 20.0, y: 20.0 },
                    button: MouseButton::Right,
                }),
            )
            .expect("ai press");
        let before = channel.events.len();

        console
            .apply(&mut channel, Control::AiRelease { grant })
            .expect("ai release");

        let after = console.snapshot();
        assert!(!after.ai_authority);
        assert_eq!(
            after.held_buttons,
            vec![MouseButton::Left],
            "the user's left button must survive the AI release"
        );
        assert_eq!(
            button_ups(&channel.events[before..], "left"),
            0,
            "the AI release must not lift the user's left button"
        );
        assert_eq!(button_ups(&channel.events[before..], "right"), 1);
    }

    /// 指针掠过窗口既不能接管，也不能打断 AI 正在做的拖拽。
    #[test]
    fn passing_over_the_window_does_not_take_over_or_break_an_ai_drag() {
        let root = std::env::temp_dir().join(format!("taovm-core-hover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(64, 48);
        let mut console = core(&root);
        let frame = ready_console(&mut console, &mut channel, VIEWPORT);
        console
            .apply(
                &mut channel,
                Control::SetAiViewport {
                    width: 64.0,
                    height: 48.0,
                },
            )
            .expect("ai viewport");
        let grant = claim_ai(&mut console, &mut channel);
        console
            .apply(
                &mut channel,
                Control::Ai(AiInput::PointerPress {
                    frame,
                    at: ViewportPoint { x: 10.0, y: 10.0 },
                    button: MouseButton::Left,
                }),
            )
            .expect("ai drag start");
        let before = channel.events.len();

        // 用户的指针仅仅掠过窗口：不发事件、不接管。
        console
            .apply(
                &mut channel,
                Control::PointerMove {
                    frame,
                    at: ViewportPoint { x: 50.0, y: 40.0 },
                },
            )
            .expect("hover must be ignored, not an error");
        let after = console.snapshot();
        assert!(after.ai_authority, "hover must not revoke AI authority");
        assert!(!after.taken_over, "hover is not a takeover");
        assert_eq!(after.ai_grant, grant);
        assert_eq!(after.held_buttons, vec![MouseButton::Left]);
        assert_eq!(
            channel.events.len(),
            before,
            "hover must not move the guest pointer"
        );

        // AI 的拖拽继续完成。
        console
            .apply(
                &mut channel,
                Control::Ai(AiInput::PointerMove {
                    frame,
                    at: ViewportPoint { x: 40.0, y: 30.0 },
                }),
            )
            .expect("ai drag move");
        console
            .apply(
                &mut channel,
                Control::Ai(AiInput::PointerRelease {
                    button: MouseButton::Left,
                }),
            )
            .expect("ai drag end");
        assert!(console.snapshot().held_buttons.is_empty());

        // 真正的点击仍然优先。
        console
            .apply(
                &mut channel,
                Control::PointerPress {
                    frame,
                    at: ViewportPoint { x: 30.0, y: 30.0 },
                    button: MouseButton::Left,
                },
            )
            .expect("local press");
        let after = console.snapshot();
        assert!(after.taken_over, "an intentional click takes over");
        assert!(!after.ai_authority);
    }

    /// 本地抬手不会抬起 AI 按住的同一个键。
    #[test]
    fn a_local_release_does_not_lift_an_ai_button() {
        let root = std::env::temp_dir().join(format!("taovm-core-lrel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(64, 48);
        let mut console = core(&root);
        let frame = ready_console(&mut console, &mut channel, VIEWPORT);
        console
            .apply(
                &mut channel,
                Control::SetAiViewport {
                    width: 64.0,
                    height: 48.0,
                },
            )
            .expect("ai viewport");
        let _grant = claim_ai(&mut console, &mut channel);
        console
            .apply(
                &mut channel,
                Control::Ai(AiInput::PointerPress {
                    frame,
                    at: ViewportPoint { x: 10.0, y: 10.0 },
                    button: MouseButton::Left,
                }),
            )
            .expect("ai press");
        let before = channel.events.len();

        console
            .apply(
                &mut channel,
                Control::PointerRelease {
                    button: MouseButton::Left,
                },
            )
            .expect("a stray local release is harmless");

        assert_eq!(console.snapshot().held_buttons, vec![MouseButton::Left]);
        assert_eq!(
            button_ups(&channel.events[before..], "left"),
            0,
            "local release must not lift the AI's button"
        );
    }

    /// 截图目录必须是绝对路径，且不覆盖同名文件。
    #[test]
    fn screenshot_requires_absolute_root_and_no_overwrite() {
        let root = std::env::temp_dir().join(format!("taovm-core-shot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(2, 2);
        let mut console = core(&root);
        assert_eq!(
            console
                .screenshot()
                .expect_err("no frame before capture")
                .code(),
            "console_no_frame"
        );
        console.capture(&mut channel).expect("capture");
        let first = console.screenshot().expect("first");
        let second = console.screenshot().expect("second");
        assert_ne!(first.path, second.path);
        assert!(first.path.exists() && second.path.exists());
    }

    /// AI 测试用的本地窗口视口：与帧尺寸一致，坐标 1:1，避免留白干扰。
    const VIEWPORT: (f64, f64) = (64.0, 48.0);

    /// 搭好“窗口在观察 + 已有帧 + AI 取权”的状态，返回帧身份与通道。
    fn ready_console(
        console: &mut ConsoleCore,
        channel: &mut ScriptedChannel,
        viewport: (f64, f64),
    ) -> FrameId {
        console.query_pointer(channel).expect("mice");
        console
            .set_viewport(viewport.0, viewport.1)
            .expect("viewport");
        console.focus_gained();
        console.capture(channel).expect("capture").id()
    }

    /// 用户真实操作立即接管：收回 AI 写入权、先释放 AI 按住的键，再下发本地输入。
    ///
    /// 这条用例覆盖的正是 GPUI 窗口与 AI 共用的那条路径：窗口的按键最终就是一条
    /// `Control::Text`，所以“用户优先”在控制台里就是强制的，不依赖窗口自己记得询问。
    #[test]
    fn local_input_takes_over_from_ai_and_releases_held_keys() {
        let root = std::env::temp_dir().join(format!("taovm-core-priority-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(1280, 800);
        let mut console = core(&root);
        let frame = ready_console(&mut console, &mut channel, (1280.0, 800.0));

        console
            .apply(
                &mut channel,
                Control::SetAiViewport {
                    width: 1280.0,
                    height: 800.0,
                },
            )
            .expect("ai viewport");
        console
            .apply(&mut channel, Control::AiClaim)
            .expect("ai claim");
        assert!(console.snapshot().ai_write_allowed);
        console
            .apply(
                &mut channel,
                Control::Ai(AiInput::PointerPress {
                    frame,
                    at: ViewportPoint { x: 100.0, y: 100.0 },
                    button: MouseButton::Left,
                }),
            )
            .expect("ai press");
        assert_eq!(console.snapshot().held_buttons, vec![MouseButton::Left]);

        let before = channel.events.len();
        console
            .apply(
                &mut channel,
                Control::Text {
                    frame,
                    text: "a".to_owned(),
                },
            )
            .expect("local text");
        let after = console.snapshot();
        assert!(!after.ai_authority, "local input must revoke AI authority");
        assert!(after.taken_over, "local input is a sticky takeover");
        assert!(
            after.held_buttons.is_empty(),
            "the AI-held button must be released before the local key is delivered"
        );
        // 顺序：先抬起 AI 按住的键，再发本地按键。
        let local_events = &channel.events[before..];
        assert_eq!(local_events[0]["type"], json!("btn"));
        assert_eq!(local_events[0]["data"]["down"], json!(false));
        assert!(
            local_events
                .iter()
                .any(|event| event["type"] == json!("key")),
            "the user's own keystroke must still be delivered: {local_events:?}"
        );

        // 旧写入权不能复活：AI 的下一次输入直接被拒。
        let error = console
            .apply(
                &mut channel,
                Control::Ai(AiInput::PointerMove {
                    frame,
                    at: ViewportPoint { x: 10.0, y: 10.0 },
                }),
            )
            .expect_err("taken over");
        assert_eq!(error.code(), "input_taken_over");

        // 用户交回控制权 + 重新截图取权后，AI 才能继续。
        console
            .apply(&mut channel, Control::Resume)
            .expect("resume");
        let fresh = console.capture(&mut channel).expect("re-capture").id();
        console
            .apply(&mut channel, Control::AiClaim)
            .expect("claim again");
        console
            .apply(
                &mut channel,
                Control::Ai(AiInput::PointerMove {
                    frame: fresh,
                    at: ViewportPoint { x: 10.0, y: 10.0 },
                }),
            )
            .expect("ai input after resume");
    }

    /// AI 与窗口各用独立视口：同一个数字坐标在两边的来宾像素位置不同，
    /// 一边设视口不会改另一边（缩放窗口与 AI 取权互不干扰）。
    #[test]
    fn ai_and_window_viewports_are_independent() {
        let root = std::env::temp_dir().join(format!("taovm-core-views-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(1280, 800);
        let mut console = core(&root);
        let frame = ready_console(&mut console, &mut channel, (1200.0, 800.0));
        console
            .apply(
                &mut channel,
                Control::SetAiViewport {
                    width: 1280.0,
                    height: 800.0,
                },
            )
            .expect("ai viewport");
        console
            .apply(&mut channel, Control::AiClaim)
            .expect("ai claim");

        let snapshot = console.snapshot();
        assert_eq!(
            snapshot.viewport.map(|v| (v.width, v.height)),
            Some((1200.0, 800.0))
        );
        assert_eq!(
            snapshot.ai_viewport.map(|v| (v.width, v.height)),
            Some((1280.0, 800.0))
        );

        let ai = console
            .apply(
                &mut channel,
                Control::Ai(AiInput::PointerMove {
                    frame,
                    at: ViewportPoint { x: 700.0, y: 400.0 },
                }),
            )
            .expect("ai move")
            .pointer
            .expect("ai pointer");
        assert_eq!(ai.guest, GuestPoint { x: 700, y: 400 });

        // AI 持权时指针归 AI：本地掠过的移动被忽略（不改画面、不夺权）。
        let ignored = console
            .apply(
                &mut channel,
                Control::PointerMove {
                    frame,
                    at: ViewportPoint { x: 700.0, y: 400.0 },
                },
            )
            .expect("hover is not an error");
        assert!(ignored.pointer.is_none(), "the AI owns the pointer");

        // 用户接管后指针归本地：同一个数字坐标映到不同的来宾像素。
        console
            .apply(&mut channel, Control::Takeover)
            .expect("takeover");
        let local = console
            .apply(
                &mut channel,
                Control::PointerMove {
                    frame,
                    at: ViewportPoint { x: 700.0, y: 400.0 },
                },
            )
            .expect("local move")
            .pointer
            .expect("local pointer");
        assert!(
            local.guest != ai.guest && local.guest.x > ai.guest.x,
            "the local viewport is scaled: {} vs {}",
            local.guest.x,
            ai.guest.x
        );

        // 本地输入取走写入权后，AI 视口仍是它自己的，窗口视口也没变。
        console
            .apply(
                &mut channel,
                Control::Text {
                    frame,
                    text: "b".to_owned(),
                },
            )
            .expect("local text");
        let snapshot = console.snapshot();
        assert_eq!(
            snapshot.viewport.map(|v| (v.width, v.height)),
            Some((1200.0, 800.0))
        );
        assert_eq!(
            snapshot.ai_viewport.map(|v| (v.width, v.height)),
            Some((1280.0, 800.0))
        );
    }

    /// AI 不能靠“申请”绕过接管，也不能把焦点当作写入权。
    #[test]
    fn ai_cannot_claim_while_the_user_holds_control() {
        let root = std::env::temp_dir().join(format!("taovm-core-claim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(64, 48);
        let mut console = core(&root);
        let _frame = ready_console(&mut console, &mut channel, VIEWPORT);
        console
            .apply(
                &mut channel,
                Control::SetAiViewport {
                    width: 64.0,
                    height: 48.0,
                },
            )
            .expect("ai viewport");
        console
            .apply(&mut channel, Control::Takeover)
            .expect("takeover");
        let error = console
            .apply(&mut channel, Control::AiClaim)
            .expect_err("taken over");
        assert_eq!(error.code(), "input_taken_over");
        assert!(!console.snapshot().ai_write_allowed);

        // 没取权的 AI 输入被拒，即使窗口有焦点。
        console
            .apply(&mut channel, Control::Resume)
            .expect("resume");
        console.focus_gained();
        let frame = console.capture(&mut channel).expect("capture").id();
        let error = console
            .apply(
                &mut channel,
                Control::Ai(AiInput::NamedKey {
                    frame,
                    key: NamedKey::Return,
                }),
            )
            .expect_err("no authority");
        assert_eq!(error.code(), "input_no_write_authority");
    }

    /// AI 持权时窗口失焦仍须抬起本地按钮，并保留 AI 已按下的按钮和帧绑定。
    #[test]
    fn window_focus_loss_does_not_break_ai_input() {
        let root = std::env::temp_dir().join(format!("taovm-core-focus-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(64, 48);
        let mut console = core(&root);
        let frame = ready_console(&mut console, &mut channel, VIEWPORT);
        console
            .pointer_press(
                &mut channel,
                InputSource::Local,
                frame,
                ViewportPoint { x: 32.0, y: 24.0 },
                MouseButton::Left,
            )
            .expect("local button");
        console
            .apply(
                &mut channel,
                Control::SetAiViewport {
                    width: 64.0,
                    height: 48.0,
                },
            )
            .expect("ai viewport");
        console
            .apply(&mut channel, Control::AiClaim)
            .expect("ai claim");
        console
            .pointer_press(
                &mut channel,
                InputSource::Ai,
                frame,
                ViewportPoint { x: 32.0, y: 24.0 },
                MouseButton::Right,
            )
            .expect("AI button");

        let before_blur = channel.events.len();
        console
            .apply(&mut channel, Control::FocusLost)
            .expect("focus lost");
        assert_eq!(
            &channel.events[before_blur..],
            &[button_event(false, MouseButton::Left)]
        );
        assert!(
            console
                .ledger
                .holds_button(InputSource::Ai, MouseButton::Right)
        );
        assert!(console.snapshot().ai_authority, "AI keeps its authority");
        assert!(!console.snapshot().focus_owned);

        console
            .apply(
                &mut channel,
                Control::Ai(AiInput::NamedKey {
                    frame,
                    key: NamedKey::Return,
                }),
            )
            .expect("AI input does not need window focus");
    }

    /// 文本必须按完整字符组分批：大写字符的 Shift down/键 down/键 up/
    /// Shift up 在同一请求内，批界不拆组；末尾还有独立 Shift up 兜底。
    #[test]
    fn paced_typing_keeps_shift_groups_and_batches() {
        let root = std::env::temp_dir().join(format!("taovm-core-paced-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(1280, 800);
        let mut console = core(&root);
        console.focus_gained();
        let marker = console.capture(&mut channel).expect("capture").id();
        let typed = console
            .type_text(&mut channel, InputSource::Local, marker, "aA1")
            .expect("type");
        assert_eq!(typed.strokes, 3);
        assert_eq!(typed.events, 9);
        assert_eq!(typed.requests, 3);
        assert_eq!(channel.requests.len(), 3);

        let qcodes = |events: &[Value]| -> Vec<String> {
            events
                .iter()
                .map(|event| {
                    event["data"]["key"]["data"]
                        .as_str()
                        .unwrap_or("")
                        .to_owned()
                })
                .collect()
        };
        assert_eq!(channel.requests[0].len(), 6);
        assert_eq!(
            qcodes(&channel.requests[0]),
            ["a", "a", "shift", "a", "a", "shift"]
        );
        assert_eq!(qcodes(&channel.requests[1]), ["1", "1"]);
        assert_eq!(qcodes(&channel.requests[2]), ["shift"]);
    }

    /// 长文本（含 Shift 组与末尾独立 Shift up）返回前必须已经过末尾
    /// 批间边界；接续 Enter 只能以完整 down/up 出现一次，且与前一批有间隔。
    #[test]
    fn long_text_terminal_batch_settles_before_follow_up_enter() {
        let root = std::env::temp_dir().join(format!("taovm-core-settle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(1280, 800);
        let mut console = core(&root);
        console.focus_gained();
        let marker = console.capture(&mut channel).expect("capture").id();
        let line = "umask 077 && install -d -m 0700 /var/tmp/taovm-tools /var/tmp/taovm-tools/bin /var/tmp/taovm-tools/media";
        let typed = console
            .type_text(&mut channel, InputSource::Local, marker, line)
            .expect("type long line");
        assert_eq!(typed.strokes, line.chars().count());
        assert_eq!(
            channel.requests.last().expect("last text request")[0]["data"]["key"]["data"].as_str(),
            Some("shift")
        );
        let last_text_time = *channel.request_times.last().expect("text time");
        console
            .press_key(&mut channel, InputSource::Local, marker, NamedKey::Return)
            .expect("return");
        let ret_requests: Vec<_> = channel
            .requests
            .iter()
            .filter(|events| {
                events
                    .iter()
                    .any(|event| event["data"]["key"]["data"] == json!("ret"))
            })
            .collect();
        assert_eq!(
            ret_requests.len(),
            1,
            "trailing Return must be sent exactly once"
        );
        assert_eq!(
            ret_requests[0].len(),
            2,
            "Return must stay one complete key group"
        );
        assert_eq!(ret_requests[0][0]["data"]["down"], json!(true));
        assert_eq!(ret_requests[0][1]["data"]["down"], json!(false));
        let return_time = *channel.request_times.last().expect("return time");
        assert!(
            return_time.duration_since(last_text_time) >= Duration::from_millis(4),
            "final text request must be followed by a settle boundary before Return"
        );
    }

    /// 最后一批文本已写出、但在末尾边界等待时被取消：不能回报干净成功，
    /// 这样调用方不会继续发送 Enter；错误必须是可能已写出的 ambiguous。
    #[test]
    fn cancellation_during_terminal_settle_is_ambiguous_not_success() {
        let root =
            std::env::temp_dir().join(format!("taovm-core-tailcancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cancel = std::sync::Arc::new(TextCancelState {
            session: std::sync::atomic::AtomicU64::new(1),
            epoch: std::sync::atomic::AtomicU64::new(0),
            ai_grant: std::sync::atomic::AtomicU64::new(0),
            outstanding_local_texts: AtomicUsize::new(0),
            outstanding_ai_texts: AtomicUsize::new(0),
        });
        let mut console = core(&root);
        console.set_text_cancel_state(cancel.clone());
        console.focus_gained();
        let mut channel = ScriptedChannel::new(1280, 800);
        channel.cancel_after_request = Some((cancel, 2));
        let marker = console.capture(&mut channel).expect("capture").id();
        let error = console
            .type_text(&mut channel, InputSource::Local, marker, "A")
            .expect_err("cancel after final release");
        assert_eq!(error.code(), "input_cancelled");
        assert!(error.is_ambiguous());
        assert_eq!(
            channel.requests.len(),
            2,
            "one batch plus trailing Shift up"
        );
        assert!(
            channel
                .events
                .iter()
                .all(|event| event["data"]["key"]["data"] != json!("ret")),
            "a canceled text must never synthesize Enter"
        );
    }

    /// 取消发生在独立 Shift up 释放期间：即使原文本结果已是取消，也必须
    /// 先完成 Shift up 后的批间边界，保留下来的后续 Enter 不能紧贴它发送。
    #[test]
    fn canceled_shift_release_settles_before_follow_up_enter() {
        let root =
            std::env::temp_dir().join(format!("taovm-core-shiftboundary-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cancel = std::sync::Arc::new(TextCancelState {
            session: std::sync::atomic::AtomicU64::new(1),
            epoch: std::sync::atomic::AtomicU64::new(0),
            ai_grant: std::sync::atomic::AtomicU64::new(0),
            outstanding_local_texts: AtomicUsize::new(0),
            outstanding_ai_texts: AtomicUsize::new(0),
        });
        let mut console = core(&root);
        console.set_text_cancel_state(cancel.clone());
        console.focus_gained();
        let mut channel = ScriptedChannel::new(1280, 800);
        channel.cancel_after_request = Some((cancel, 2));
        let marker = console.capture(&mut channel).expect("capture").id();
        let error = console
            .type_text(&mut channel, InputSource::Local, marker, "A")
            .expect_err("cancel during Shift release");
        assert_eq!(error.code(), "input_cancelled");
        assert!(error.is_ambiguous());
        assert_eq!(channel.requests.len(), 2, "batch plus Shift up");
        let release_time = *channel.request_times.last().expect("release time");
        console
            .press_key(&mut channel, InputSource::Local, marker, NamedKey::Return)
            .expect("follow-up Enter");
        let return_time = *channel.request_times.last().expect("return time");
        assert!(
            return_time.duration_since(release_time) >= Duration::from_millis(4),
            "follow-up Enter must be separated from the standalone Shift up"
        );
        assert_eq!(channel.requests.len(), 3);
        let last: Vec<&str> = channel.requests[2]
            .iter()
            .filter_map(|event| event["data"]["key"]["data"].as_str())
            .collect();
        assert_eq!(last, vec!["ret", "ret"]);
    }

    /// 本地输入/接管/超时通过取消世代在下一批前结束长文本；已发送部分
    /// 返回 input_cancelled 且 ambiguous=true，不虚报完整输入。
    #[test]
    fn paced_typing_cancels_before_next_batch() {
        let root = std::env::temp_dir().join(format!("taovm-core-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cancel = std::sync::Arc::new(TextCancelState {
            session: std::sync::atomic::AtomicU64::new(1),
            epoch: std::sync::atomic::AtomicU64::new(0),
            ai_grant: std::sync::atomic::AtomicU64::new(0),
            outstanding_local_texts: AtomicUsize::new(0),
            outstanding_ai_texts: AtomicUsize::new(0),
        });
        let mut console = core(&root);
        console.set_text_cancel_state(cancel.clone());
        console.focus_gained();
        let mut channel = ScriptedChannel::new(1280, 800);
        channel.cancel_after_request = Some((cancel.clone(), 1));
        let marker = console.capture(&mut channel).expect("capture").id();
        let error = console
            .type_text(&mut channel, InputSource::Local, marker, "abcdef")
            .expect_err("cancel");
        assert_eq!(error.code(), "input_cancelled");
        assert!(error.is_ambiguous());
        assert_eq!(channel.requests.len(), 1);
        assert!(console.ledger.held_keys().is_empty());
    }

    /// 首批 QMP 明确拒绝时，当前批从未被接受；不能报 sent/ambiguous，
    /// 也不能发一条没有对应 down 的独立 Shift up。
    #[test]
    fn rejected_first_batch_is_not_reported_as_sent() {
        let root = std::env::temp_dir().join(format!("taovm-core-reject-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut console = core(&root);
        console.focus_gained();
        let mut channel = ScriptedChannel::new(1280, 800);
        channel.reject_input_once = true;
        let marker = console.capture(&mut channel).expect("capture").id();
        let error = console
            .type_text(&mut channel, InputSource::Local, marker, "A")
            .expect_err("rejected");
        assert_eq!(error.code(), "input_engine_rejected");
        assert!(!error.is_ambiguous());
        assert!(
            error.to_string().contains("after 0 character"),
            "rejected first batch must not claim accepted characters: {error}"
        );
        assert!(channel.requests.is_empty(), "no accepted input request");
        assert!(
            console.ledger.held_keys().is_empty(),
            "no synthetic modifier may remain"
        );
    }

    /// 排队文本使用入队时捕获的 epoch；执行前本地输入已推进 epoch 时，
    /// 首批前取消，绝不发裸 Shift up。
    #[test]
    fn queued_text_uses_enqueue_epoch_and_sends_no_bare_shift() {
        let root = std::env::temp_dir().join(format!("taovm-core-enqueue-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let cancel = std::sync::Arc::new(TextCancelState {
            session: std::sync::atomic::AtomicU64::new(1),
            epoch: std::sync::atomic::AtomicU64::new(5),
            ai_grant: std::sync::atomic::AtomicU64::new(0),
            outstanding_local_texts: AtomicUsize::new(0),
            outstanding_ai_texts: AtomicUsize::new(0),
        });
        let mut console = core(&root);
        console.set_text_cancel_state(cancel.clone());
        console.focus_gained();
        let mut channel = ScriptedChannel::new(1280, 800);
        let marker = console.capture(&mut channel).expect("capture").id();
        cancel.epoch.store(6, std::sync::atomic::Ordering::Relaxed);
        let error = console
            .type_text_with_epoch(&mut channel, InputSource::Local, marker, "A", 5)
            .expect_err("queued text cancelled before first batch");
        assert_eq!(error.code(), "input_cancelled");
        assert!(!error.is_ambiguous());
        assert!(channel.requests.is_empty());
        assert!(console.ledger.held_keys().is_empty());
    }

    /// 共享鼠标键：本地先按、AI 后按，本地抬手不能抬 AI 仍按住的键。
    #[test]
    fn shared_pointer_button_is_not_released_by_other_source() {
        let root =
            std::env::temp_dir().join(format!("taovm-core-shared-button-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut console = core(&root);
        let mut channel = ScriptedChannel::new(16, 16);
        console
            .ledger
            .press_button(InputSource::Local, MouseButton::Left);
        console
            .ledger
            .press_button(InputSource::Ai, MouseButton::Left);

        console
            .pointer_release(&mut channel, InputSource::Local, MouseButton::Left)
            .expect("local release");
        assert!(channel.events.is_empty(), "must not lift the shared button");
        assert!(
            console
                .ledger
                .holds_button(InputSource::Ai, MouseButton::Left)
        );
        assert!(
            !console
                .ledger
                .holds_button(InputSource::Local, MouseButton::Left)
        );

        console
            .pointer_release(&mut channel, InputSource::Ai, MouseButton::Left)
            .expect("ai release");
        assert!(
            channel.events.iter().any(|event| {
                event["type"] == "btn"
                    && event["data"]["button"] == "left"
                    && event["data"]["down"] == false
            }),
            "the last owner emits the btn up"
        );
    }

    /// 合成 Shift 释放只能抬起本来源的键；另一方仍按住同一物理键时
    /// 不能越权发 up，等另一方释放时再抬。
    #[test]
    fn synthetic_shift_release_never_lifts_other_sources_key() {
        let root =
            std::env::temp_dir().join(format!("taovm-core-shared-shift-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut console = core(&root);
        let mut channel = ScriptedChannel::new(1280, 800);
        console.ledger.press_key(InputSource::Local, "shift");
        console.ledger.press_key(InputSource::Ai, "shift");

        assert!(
            !console
                .release_synthetic_modifier(&mut channel, InputSource::Local, "shift")
                .expect("release")
        );
        assert!(channel.requests.is_empty());
        assert!(console.ledger.holds_key(InputSource::Ai, "shift"));
        assert!(!console.ledger.holds_key(InputSource::Local, "shift"));

        assert!(
            console
                .release_synthetic_modifier(&mut channel, InputSource::Ai, "shift")
                .expect("release")
        );
        assert_eq!(channel.requests.len(), 1);
        assert_eq!(channel.requests[0][0]["data"]["key"]["data"], "shift");
    }

    /// 审查回归：最终取消检查与帧入预算/闸门绑定受同一短提交锁保护；
    /// 取消标记在检查后但提交前到达时，旧帧不能进入预算也不能绑定输入闸门。
    #[test]
    fn capture_commit_is_atomic_with_final_cancellation() {
        let root =
            std::env::temp_dir().join(format!("taovm-core-commit-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut console = ConsoleCore::attach(1, options(&root)).expect("core");
        let mut channel = ScriptedChannel::new(8, 8);
        let gate = console.capture_commit.clone();
        let held = gate.lock().unwrap_or_else(|poison| poison.into_inner());
        let cancelled = Arc::new(AtomicBool::new(false));
        let checks = Arc::new(AtomicUsize::new(0));
        let cancel_for_thread = cancelled.clone();
        let checks_for_thread = checks.clone();
        let (console, result) = std::thread::scope(|scope| {
            let handle = scope.spawn(move || {
                let result = console.capture_cancellable(&mut channel, || {
                    checks_for_thread.fetch_add(1, Ordering::SeqCst);
                    cancel_for_thread.load(Ordering::SeqCst)
                });
                (console, result)
            });
            let deadline = Instant::now() + Duration::from_secs(2);
            while checks.load(Ordering::SeqCst) < 6 {
                assert!(
                    Instant::now() < deadline,
                    "capture did not reach the final commit boundary"
                );
                std::thread::yield_now();
            }
            cancelled.store(true, Ordering::SeqCst);
            drop(held);
            handle.join().expect("capture thread")
        });
        assert!(
            result.expect("capture result").is_none(),
            "final cancellation under commit lock must reject the frame"
        );
        assert!(
            console.latest_frame().is_none(),
            "cancelled frame must not enter the frame budget"
        );
        assert!(
            console.gate.binding().is_none(),
            "cancelled frame must not bind the input gate"
        );
    }
}
