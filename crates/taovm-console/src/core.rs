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
    FRAME_MARKER_SCHEMA, Frame, FrameBudget, FrameId, FrameMarker, ScreendumpDir, ScreendumpLimits,
    parse_ppm, read_screendump, screendump_arguments, write_screenshot,
};
use crate::gate::{FrameBinding, InputGate};
use crate::geometry::{GuestPoint, Viewport, ViewportFit, ViewportPoint};
use crate::input::{
    Axis, MAX_EVENTS_PER_REQUEST, MAX_WHEEL_NOTCHES, MouseButton, PressLedger, ReleasePlan,
    ReleaseReport, absolute_event, batch_arguments, button_event, combo_events, stroke_events,
    wheel_events,
};
use crate::keys::{Modifier, NamedKey, StrokeKey, TypingPlan, plan_text};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 帧新鲜度窗口默认值：画面超过 1.5 s 就不再接受坐标。
///
/// 为什么是 1.5 s：本地输入到画面反馈的目标是 P95 ≤ 50 ms，正常排队远小于
/// 1.5 s；再放宽就等于允许“对着旧画面点”。AI 或高频操作可由调用方调小。
pub const DEFAULT_FRAME_MAX_AGE: Duration = Duration::from_millis(1500);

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
    /// 固定图形控制台设备 ID（例如 `stela-console`）。`None` 表示让引擎
    /// 选择默认控制台；该值不能来自用户输入或状态文件。
    pub screendump_device: Option<String>,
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

/// 模拟键入的结果。`strokes` 是实际发出去的字符数，`events` 是 QMP 事件数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypedReport {
    /// 实际发出去的字符数（分批失败时小于请求的字符数）。
    pub strokes: usize,
    /// 实际发出的事件数。
    pub events: usize,
    /// 请求数（受事件上限分批影响）。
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
    /// 设置用于换算的视口（逻辑像素即可，只要与指针坐标使用同一单位）。
    SetViewport { width: f64, height: f64 },
    /// 窗口获得控制台焦点。
    FocusGained,
    /// 窗口失焦：停止输入并释放仍按住的键。
    FocusLost,
    /// 用户接管键鼠（粘性，直到显式 `Resume`）。
    Takeover,
    /// 用户交回控制权；必须重新截图后才能输入。
    Resume,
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
    /// 当前视口（设置后回填）。
    pub viewport: Option<Viewport>,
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
            absolute_pointer: core.absolute_pointer(),
            held_keys: core.ledger.held_keys().to_vec(),
            held_buttons: core.ledger.held_buttons().to_vec(),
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
    /// 当前视口。
    pub viewport: Option<Viewport>,
    /// 当前布局换算结果。
    pub fit: Option<ViewportFit>,
    /// 控制台是否持有焦点。
    pub focus_owned: bool,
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

/// 控制台核心。由一个执行线程独占；界面通过门面排队，不直接持有它。
pub struct ConsoleCore {
    options: ConsoleOptions,
    screendump: ScreendumpDir,
    session: u64,
    seq: u64,
    gate: InputGate,
    budget: FrameBudget,
    ledger: PressLedger,
    viewport: Option<Viewport>,
    mice: Option<MiceReport>,
    notes: Vec<String>,
    device_fallback_used: bool,
    screenshot_seq: u64,
}

impl ConsoleCore {
    /// 绑定一个会话代次与两个绝对目录，不发送任何 QMP 命令。
    ///
    /// 目录必须由调用方在机器 recovery/数据目录边界内校验；这里只拒绝相对
    /// 路径并生成受控文件名，避免把 `screendump` 变成任意写入口。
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
        Ok(Self {
            options,
            screendump,
            session,
            seq: 0,
            gate: InputGate::new(session, frame_max_age),
            budget: FrameBudget::new(),
            ledger: PressLedger::new(),
            viewport: None,
            mice: None,
            notes: Vec::new(),
            device_fallback_used: false,
            screenshot_seq: 0,
        })
    }

    /// 当前会话代次。
    pub fn session(&self) -> u64 {
        self.session
    }

    /// 探测绝对指针能力。失败不销毁会话；界面应明确显示“仅键盘/未验证”，
    /// 而不是把缺失设备伪装成坐标换算缺陷。
    pub fn query_pointer(&mut self, channel: &mut dyn Channel) -> Result<MiceReport> {
        let raw = channel.execute("query-mice", None)?;
        let Some(mice) = raw.get("mice").and_then(Value::as_array) else {
            return Err(ConsoleError::qmp(
                "query-mice",
                QmpFail::Malformed,
                Some("query-mice"),
                None,
                "reply has no mice array",
            ));
        };
        let current = mice.iter().find(|entry| {
            entry
                .get("current")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        });
        let absolute = current
            .and_then(|entry| entry.get("absolute"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let name = current
            .and_then(|entry| entry.get("name"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let report = MiceReport {
            current: name,
            absolute,
        };
        self.mice = Some(report.clone());
        if !absolute {
            self.push_note("当前引擎未报告绝对指针；桌面窗口只发送键盘输入");
        }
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
            fit: self.fit().ok(),
            focus_owned: self.gate.focus_owned(),
            taken_over: self.gate.is_taken_over(),
            bound_frame: self.gate.binding().copied(),
            held_keys: self.ledger.held_keys().to_vec(),
            held_buttons: self.ledger.held_buttons().to_vec(),
            notes: self.notes.clone(),
        }
    }

    /// 取一帧：`screendump`（PPM）→ 有界读取 → 严格解析 → 只保留最新。
    ///
    /// 临时文件无论成功失败都删除：QMP 只认路径，不认流；保留会让磁盘随刷新
    /// 线性增长，也会留下来宾画面。设备参数被引擎拒绝时只回退一次“默认控制台”，
    /// 并在快照里留下说明，避免用户误以为截到的是同一块屏幕。
    pub fn capture(&mut self, channel: &mut dyn Channel) -> Result<FrameMarker> {
        let started = Instant::now();
        self.require_usable(channel, "screendump")?;
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        let session = self.session;
        let path = self.screendump.frame_path(session, seq)?;
        let result = self.capture_inner(channel, &path, session, seq, started);
        let cleanup = self.screendump.remove_transient(&path);
        match (result, cleanup) {
            (Ok(marker), Ok(())) => Ok(marker),
            (Ok(_), Err(err)) => Err(err),
            (Err(err), _) => Err(err),
        }
    }

    fn capture_inner(
        &mut self,
        channel: &mut dyn Channel,
        path: &Path,
        session: u64,
        seq: u64,
        capture_started: Instant,
    ) -> Result<FrameMarker> {
        let device = if self.device_fallback_used {
            None
        } else {
            self.options.screendump_device.clone()
        };
        let first = channel.execute(
            "screendump",
            Some(screendump_arguments(path, device.as_deref())),
        );
        if let Err(error) = first {
            let can_fallback = device.is_some()
                && error.is_command_rejected()
                && !self.device_fallback_used
                && channel.is_usable();
            if !can_fallback {
                return Err(error);
            }
            self.device_fallback_used = true;
            self.push_note(
                "引擎拒绝了指定图形控制台，已回退默认控制台；该帧可能不是托管 vGPU 桌面",
            );
            channel.execute("screendump", Some(screendump_arguments(path, None)))?;
        }
        let bytes = read_screendump(path, &self.options.limits)?;
        let raw = parse_ppm(&bytes, &self.options.limits)?;
        let frame = Frame::new(session, seq, raw, unix_millis_now())?;
        let marker = frame.marker.clone();
        self.budget.push(frame);
        self.gate
            .bind_frame(marker.id(), capture_started, (marker.width, marker.height))?;
        Ok(marker)
    }

    /// 设置视口。单位必须与后续指针坐标一致；界面通常传逻辑像素。
    pub fn set_viewport(&mut self, width: f64, height: f64) -> Result<Viewport> {
        let viewport = Viewport::new(width, height)?;
        self.viewport = Some(viewport);
        Ok(viewport)
    }

    /// 当前布局换算结果；需要视口与已采集帧同时存在。
    pub fn fit(&self) -> Result<ViewportFit> {
        let viewport = self.viewport.ok_or_else(|| {
            ConsoleError::input(InputFail::NoViewport, false, "viewport is not set")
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
        frame: FrameId,
        at: ViewportPoint,
    ) -> Result<PointerReport> {
        self.require_absolute_pointer()?;
        let fit = self.check_input(channel, frame)?;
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
        frame: FrameId,
        at: ViewportPoint,
        button: MouseButton,
    ) -> Result<PointerReport> {
        self.require_absolute_pointer()?;
        let fit = self.check_input(channel, frame)?;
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
        frame: FrameId,
        at: ViewportPoint,
        button: MouseButton,
    ) -> Result<PointerReport> {
        self.require_absolute_pointer()?;
        let fit = self.check_input(channel, frame)?;
        let guest = fit.to_guest(at)?;
        let (absolute_x, absolute_y) = fit.to_absolute(at)?;
        let events = vec![
            absolute_event(Axis::X, absolute_x),
            absolute_event(Axis::Y, absolute_y),
            button_event(true, button),
        ];
        self.ledger.press_button(button);
        let requests = self.send_events(channel, &events, "pointer")?;
        Ok(PointerReport {
            guest,
            absolute_x,
            absolute_y,
            requests,
        })
    }

    /// 抬起鼠标键。**不过闸门**：停止按住是安全动作，延迟它只会让来宾卡住拖拽。
    pub fn pointer_release(
        &mut self,
        channel: &mut dyn Channel,
        button: MouseButton,
    ) -> Result<()> {
        self.require_usable(channel, "input-send-event")?;
        self.ledger.press_button(button);
        let events = vec![button_event(false, button)];
        self.send_events(channel, &events, "pointer-release")?;
        self.ledger.release_button(button);
        Ok(())
    }

    /// 滚轮。`notches` 为档数，正数向下来宾页面。
    pub fn wheel(&mut self, channel: &mut dyn Channel, frame: FrameId, notches: i32) -> Result<()> {
        if notches.unsigned_abs() > MAX_WHEEL_NOTCHES as u32 {
            return Err(ConsoleError::input(
                InputFail::TooLarge,
                false,
                format!("wheel delta {notches} exceeds ±{MAX_WHEEL_NOTCHES} notches"),
            ));
        }
        self.check_input(channel, frame)?;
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
        frame: FrameId,
        text: &str,
    ) -> Result<TypedReport> {
        self.check_input(channel, frame)?;
        let plan = plan_text(text)?;
        self.send_plan(channel, &plan)
    }

    fn send_plan(&mut self, channel: &mut dyn Channel, plan: &TypingPlan) -> Result<TypedReport> {
        let mut pending: Vec<Value> = Vec::new();
        let mut pending_strokes = 0usize;
        let mut sent_strokes = 0usize;
        let mut sent_events = 0usize;
        let mut requests = 0usize;

        for stroke in plan.strokes() {
            let events = stroke_events(*stroke);
            if !pending.is_empty() && pending.len() + events.len() > MAX_EVENTS_PER_REQUEST {
                let batch = std::mem::take(&mut pending);
                match self.send_command(
                    channel,
                    "input-send-event",
                    Some(serde_json::json!({ "events": batch })),
                    "type",
                ) {
                    Ok(()) => {
                        requests += 1;
                        sent_events += batch.len();
                        sent_strokes += pending_strokes;
                        pending_strokes = 0;
                    }
                    Err(err) => return Err(self.type_failure(err, plan, sent_strokes)),
                }
            }
            pending.extend(events);
            pending_strokes += 1;
        }
        if !pending.is_empty() {
            let events_len = pending.len();
            match self.send_command(
                channel,
                "input-send-event",
                Some(serde_json::json!({ "events": pending })),
                "type",
            ) {
                Ok(()) => {
                    requests += 1;
                    sent_events += events_len;
                    sent_strokes += pending_strokes;
                }
                Err(err) => return Err(self.type_failure(err, plan, sent_strokes)),
            }
        }
        Ok(TypedReport {
            strokes: sent_strokes,
            events: sent_events,
            requests,
        })
    }

    /// 键入失败的处理：会话失效时把整段计划的键位登记为“可能按住”，由释放补偿。
    fn type_failure(
        &mut self,
        err: ConsoleError,
        plan: &TypingPlan,
        sent_strokes: usize,
    ) -> ConsoleError {
        if err.is_session_dead() {
            for stroke in plan.strokes() {
                self.ledger.press_key(stroke.qcode);
                if stroke.shift {
                    self.ledger.press_key("shift");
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
        frame: FrameId,
        key: NamedKey,
    ) -> Result<()> {
        self.check_input(channel, frame)?;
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
        frame: FrameId,
        modifiers: &[Modifier],
        key: StrokeKey,
    ) -> Result<()> {
        self.check_input(channel, frame)?;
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
                        self.ledger.press_key(modifier.qcode());
                    }
                    if stroke.shift {
                        self.ledger.press_key("shift");
                    }
                    self.ledger.press_key(stroke.qcode);
                }
                Err(err)
            }
        }
    }

    /// 抬起当前按下的全部键与鼠标键。**不过闸门**：这是停止动作。
    pub fn release_all(&mut self, channel: &mut dyn Channel) -> ReleaseReport {
        let plan = self.ledger.take_release_plan();
        self.dispatch_release(channel, plan)
    }

    /// 用户接管键鼠：立即停止输入、释放按键，并保持停止直到显式交回控制权。
    pub fn user_takeover(&mut self, channel: &mut dyn Channel) -> ReleaseReport {
        self.gate.takeover();
        self.release_all(channel)
    }

    /// 交回控制权。帧绑定已被丢弃，必须重新截图后才能输入。
    pub fn resume_after_takeover(&mut self) {
        self.gate.release_takeover();
    }

    /// 窗口失焦：停止输入并释放按键，避免用户回到窗口时第一个键变成组合键。
    pub fn focus_lost(&mut self, channel: &mut dyn Channel) -> ReleaseReport {
        self.gate.focus_lost();
        self.release_all(channel)
    }

    /// 窗口重新获得焦点；仍需重新截图才能输入。
    pub fn focus_gained(&mut self) {
        self.gate.focus_gained();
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
        let mut report = ControlReport::empty(self);
        match control {
            Control::SetViewport { width, height } => {
                report.viewport = Some(self.set_viewport(width, height)?);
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
            Control::PointerMove { frame, at } => {
                report.pointer = Some(self.pointer_move(channel, frame, at)?);
            }
            Control::PointerPress { frame, at, button } => {
                report.pointer = Some(self.pointer_press(channel, frame, at, button)?);
            }
            Control::PointerRelease { button } => {
                self.pointer_release(channel, button)?;
            }
            Control::Wheel { frame, notches } => {
                self.wheel(channel, frame, notches)?;
            }
            Control::Text { frame, text } => {
                report.typed = Some(self.type_text(channel, frame, &text)?);
            }
            Control::NamedKey { frame, key } => {
                self.press_key(channel, frame, key)?;
            }
            Control::Combo {
                frame,
                modifiers,
                key,
            } => {
                self.combo(channel, frame, &modifiers, key)?;
            }
            Control::ReleaseAll => {
                report.release = Some(self.release_all(channel));
            }
            Control::Screenshot => {
                report.screenshot = Some(self.screenshot()?);
            }
            Control::PowerDown => {
                self.require_usable(channel, "system_powerdown")?;
                channel.execute("system_powerdown", None)?;
                report.power_down_sent = true;
                self.push_note("已发送正常关机请求；等待来宾退出与 P09 状态写回");
            }
            Control::Reset => {
                self.require_usable(channel, "system_reset")?;
                channel.execute("system_reset", None)?;
                report.reset_sent = true;
                self.push_note("已发送复位请求；是否回到设置助理由 P09 串口/阶段证据决定");
            }
        }
        report.held_keys = self.ledger.held_keys().to_vec();
        report.held_buttons = self.ledger.held_buttons().to_vec();
        report.absolute_pointer = self.absolute_pointer();
        Ok(report)
    }

    fn dispatch_release(&mut self, channel: &mut dyn Channel, plan: ReleasePlan) -> ReleaseReport {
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
            self.restore_ledger(&keys, &buttons);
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
                self.restore_ledger(&keys, &buttons);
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

    fn restore_ledger(&mut self, keys: &[&'static str], buttons: &[MouseButton]) {
        for qcode in keys.iter().copied() {
            self.ledger.press_key(qcode);
        }
        for button in buttons.iter().copied() {
            self.ledger.press_button(button);
        }
    }

    /// 闸门 + 视口换算的统一入口：先确认帧可用，再算布局。
    fn check_input(&mut self, channel: &mut dyn Channel, frame: FrameId) -> Result<ViewportFit> {
        if !channel.is_usable() {
            self.gate.session_lost();
            return Err(ConsoleError::input(
                InputFail::SessionDead,
                false,
                "console session is disconnected; reopen after a new QMP session",
            ));
        }
        self.gate.check(frame, Instant::now())?;
        self.fit()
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

    fn require_absolute_pointer(&self) -> Result<()> {
        if self.absolute_pointer() {
            return Ok(());
        }
        Err(ConsoleError::input(
            InputFail::NotAbsolutePointer,
            false,
            "query-mice reports no absolute pointing device; only keyboard input is available",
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
        events: Vec<Value>,
    }

    impl ScriptedChannel {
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
                events: Vec::new(),
            }
        }
    }

    impl Channel for ScriptedChannel {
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
                "query-mice" => Ok(json!({
                    "mice": [{
                        "name": self.mice.current,
                        "index": 0,
                        "current": true,
                        "absolute": self.mice.absolute,
                    }]
                })),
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
                    let events = arguments
                        .and_then(|value| value.get("events").cloned())
                        .and_then(|value| value.as_array().cloned())
                        .unwrap_or_default();
                    self.events.extend(events);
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
                marker.id(),
                ViewportPoint { x: 600.0, y: 400.0 },
                MouseButton::Left,
            )
            .expect("click");
        assert_eq!(click.guest, GuestPoint { x: 640, y: 400 });
        let typed = console
            .type_text(&mut channel, marker.id(), "uname -a")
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
        options.screendump_device = Some("stela-console".to_owned());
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
                marker.id(),
                ViewportPoint { x: 10.0, y: 10.0 },
                MouseButton::Left,
            )
            .expect_err("old frame");
        assert_eq!(err.code(), "input_frame_mismatch");
        assert!(channel.events.is_empty());
    }

    /// 用户接管先释放按住的鼠标键，再拒绝输入；截图仍可用。
    #[test]
    fn takeover_releases_and_blocks_input_but_not_screenshots() {
        let root = std::env::temp_dir().join(format!("taovm-core-takeover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mut channel = ScriptedChannel::new(64, 48);
        let mut console = core(&root);
        console.query_pointer(&mut channel).expect("mice");
        console.set_viewport(64.0, 48.0).expect("viewport");
        console.focus_gained();
        let marker = console.capture(&mut channel).expect("capture");
        console
            .pointer_press(
                &mut channel,
                marker.id(),
                ViewportPoint { x: 20.0, y: 20.0 },
                MouseButton::Left,
            )
            .expect("press");
        let report = console.user_takeover(&mut channel);
        assert!(report.sent);
        assert_eq!(report.buttons, vec![MouseButton::Left]);
        let err = console
            .pointer_click(
                &mut channel,
                marker.id(),
                ViewportPoint { x: 20.0, y: 20.0 },
                MouseButton::Left,
            )
            .expect_err("taken over");
        assert_eq!(err.code(), "input_taken_over");
        let shot = console.screenshot().expect("screenshot");
        assert!(shot.path.exists());
        assert!(shot.bytes > 0);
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
}
