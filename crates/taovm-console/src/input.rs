// @author kongweiguang
//! QMP `input-send-event` 事件构造、按键账本与安全释放计划。
//!
//! 为什么需要账本：QMP 只有"按下/抬起"两个动作，没有"组合键"这个概念。一旦某个
//! 按下事件写出去而抬起没写出去（用户接管、断连、命令超时），来宾就会一直认为 Shift
//! 按着，后续所有输入都会变形。因此这里记录"当前按下了什么"，并提供统一的释放计划。
//!
//! 事件形状按 QMP schema：
//! - 按键：`{"type":"key","data":{"down":bool,"key":{"type":"qcode","data":"a"}}}`
//! - 按键：`{"type":"btn","data":{"down":bool,"button":"left"}}`
//! - 绝对轴：`{"type":"abs","data":{"axis":"x","value":0..32767}}`
//! - 增量轴：`{"type":"rel","data":{"axis":"y","value":n}}`（滚轮）

use crate::error::{ConsoleError, InputFail, Result};
use crate::gate::InputSource;
use crate::keys::{KeyStroke, Modifier};
use serde_json::{Value, json};

/// 单次 `input-send-event` 允许携带的最大事件数。
///
/// 为什么批量而不是一事件一请求：一次 4000 字符的键入如果每个键位都往返一次 QMP，
/// 会产生上万次同步等待；但也不能把整段塞进一个请求，否则请求体无界。256 是一个
/// 既能摊平往返、又能让单请求体积保持在几千字节的折中值。
pub const MAX_EVENTS_PER_REQUEST: usize = 256;

/// 滚轮单次允许的档数。超过它说明调用方算错了单位（例如把像素当档数）。
pub const MAX_WHEEL_NOTCHES: i32 = 10;

/// 绝对/增量轴名。变体名即 QMP 的 `axis` 字符串，`as_str` 是唯一映射点。
#[allow(missing_docs)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Axis {
    X,
    Y,
}

impl Axis {
    /// 写入 QMP 事件的 `axis` 字段。
    pub fn as_str(self) -> &'static str {
        match self {
            Axis::X => "x",
            Axis::Y => "y",
        }
    }
}

/// 鼠标按键。滚轮不用按键模拟，而是走增量轴，避免依赖具体设备对 wheel-up/down 的支持。
///
/// 变体名与 QMP 的 `button` 字符串一一对应。
#[allow(missing_docs)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
}

impl MouseButton {
    /// 写入 QMP 事件的 `button` 字段。
    pub fn as_str(self) -> &'static str {
        match self {
            MouseButton::Left => "left",
            MouseButton::Middle => "middle",
            MouseButton::Right => "right",
        }
    }
}

/// 构造按下/抬起事件。
pub fn key_event(down: bool, qcode: &str) -> Value {
    json!({
        "type": "key",
        "data": { "down": down, "key": { "type": "qcode", "data": qcode } },
    })
}

/// 构造鼠标按键事件。
pub fn button_event(down: bool, button: MouseButton) -> Value {
    json!({
        "type": "btn",
        "data": { "down": down, "button": button.as_str() },
    })
}

/// 构造绝对轴事件。值域在调用前已由几何层保证；此处仍然钳位，防止手写调用越界。
pub fn absolute_event(axis: Axis, value: u16) -> Value {
    let value = value.min(crate::geometry::ABSOLUTE_AXIS_MAX);
    json!({
        "type": "abs",
        "data": { "axis": axis.as_str(), "value": value },
    })
}

/// 构造增量轴事件（滚轮）。0 不产生事件；超出 ±`MAX_WHEEL_NOTCHES` 直接拒绝。
pub fn wheel_events(delta: i32) -> Result<Vec<Value>> {
    if delta == 0 {
        return Ok(Vec::new());
    }
    if delta.abs() > MAX_WHEEL_NOTCHES {
        return Err(ConsoleError::input(
            InputFail::TooLarge,
            false,
            format!("wheel delta {delta} exceeds ±{MAX_WHEEL_NOTCHES} notches per request"),
        ));
    }
    Ok(vec![json!({
        "type": "rel",
        "data": { "axis": "y", "value": delta },
    })])
}

/// 组合键展开：修饰键按下 → 键按下 → 键抬起 → 修饰键逆序抬起。
///
/// 为什么把整组塞进一次请求：如果分两次请求，中间被用户接管或断连，就会留下"Shift
/// 还按着"的状态。一次请求让引擎要么整体收到、要么整体没收到；跨连接时由账本兜底。
pub fn combo_events(modifiers: &[Modifier], stroke: KeyStroke) -> Vec<Value> {
    let mut events = Vec::with_capacity(modifiers.len() * 2 + 2);
    for modifier in modifiers {
        events.push(key_event(true, modifier.qcode()));
    }
    if stroke.shift && !modifiers.contains(&Modifier::Shift) {
        events.push(key_event(true, Modifier::Shift.qcode()));
    }
    events.push(key_event(true, stroke.qcode));
    events.push(key_event(false, stroke.qcode));
    if stroke.shift && !modifiers.contains(&Modifier::Shift) {
        events.push(key_event(false, Modifier::Shift.qcode()));
    }
    for modifier in modifiers.iter().rev() {
        events.push(key_event(false, modifier.qcode()));
    }
    events
}

/// 单个字符/具名键的敲击事件（含必要的 Shift 包裹）。
pub fn stroke_events(stroke: KeyStroke) -> Vec<Value> {
    combo_events(&[], stroke)
}

/// 释放结果。
///
/// 为什么不用 `Result`：释放发生在错误处理与用户接管路径上；调用方此时更关心
/// “有没有发出去、还剩什么没释放”。把失败信息放进报告字段，避免调用方为了写 `?`
/// 而放弃释放。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseReport {
    /// 本次计划抬起的键位。
    pub keys: Vec<&'static str>,
    /// 本次计划抬起的鼠标键。
    pub buttons: Vec<MouseButton>,
    /// 是否真的发出去了；`false` 表示已延到下一次会话补偿。
    pub sent: bool,
    /// 人类可读说明，写进证据/日志。
    pub detail: String,
}

impl ReleaseReport {
    /// 没有任何键需要抬起。
    pub(crate) fn empty() -> Self {
        ReleaseReport {
            keys: Vec::new(),
            buttons: Vec::new(),
            sent: true,
            detail: "nothing was held".to_owned(),
        }
    }

    /// 是否没有任何键需要抬起。
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.buttons.is_empty()
    }
}

/// 按键账本：记录"当前仍被按下"的键位与鼠标键，顺序即按下顺序。
#[derive(Debug, Default)]
pub struct PressLedger {
    local: HeldSet,
    ai: HeldSet,
}

/// 单一来源按住的键与鼠标键。
#[derive(Debug, Default, Clone)]
struct HeldSet {
    keys: Vec<&'static str>,
    buttons: Vec<MouseButton>,
}

impl PressLedger {
    /// 空账本。初始状态没有任何键被按下。
    pub fn new() -> Self {
        PressLedger::default()
    }

    /// 取出来源的账本。
    ///
    /// 为什么要按来源分开：键鼠设备只有一个，但**所有权必须明确**。AI 的延迟
    /// 释放（旧租约断开、状态刷新、空闲收割）只能抬起它自己按下的键，否则会把
    /// 用户正按住的 Shift 或正在拖拽的左键打断。
    fn set_mut(&mut self, source: InputSource) -> &mut HeldSet {
        match source {
            InputSource::Local => &mut self.local,
            InputSource::Ai => &mut self.ai,
        }
    }

    /// 只读取出来源的账本。
    fn set(&self, source: InputSource) -> &HeldSet {
        match source {
            InputSource::Local => &self.local,
            InputSource::Ai => &self.ai,
        }
    }

    /// 记录一次按下。重复按下同一键位只保留一条，避免释放时重复发送。
    pub fn press_key(&mut self, source: InputSource, qcode: &'static str) {
        let set = self.set_mut(source);
        if !set.keys.contains(&qcode) {
            set.keys.push(qcode);
        }
    }

    /// 记录一次抬起。返回是否真的移除了记录。
    pub fn release_key(&mut self, source: InputSource, qcode: &str) -> bool {
        let set = self.set_mut(source);
        if let Some(index) = set.keys.iter().position(|held| *held == qcode) {
            set.keys.remove(index);
            return true;
        }
        false
    }

    /// 记录鼠标键按下（去重）。
    pub fn press_button(&mut self, source: InputSource, button: MouseButton) {
        let set = self.set_mut(source);
        if !set.buttons.contains(&button) {
            set.buttons.push(button);
        }
    }

    /// 记录鼠标键抬起。返回是否真的移除了记录。
    pub fn release_button(&mut self, source: InputSource, button: MouseButton) -> bool {
        let set = self.set_mut(source);
        if let Some(index) = set.buttons.iter().position(|held| *held == button) {
            set.buttons.remove(index);
            return true;
        }
        false
    }

    /// 这个来源是否正按着这个鼠标键。
    ///
    /// 抬手前必须先问这一句：一个没有对应按下的抬起事件（例如用户松开一个
    /// 本来就由 AI 按住的键）不能把另一方的按键状态搞乱。
    pub fn holds_button(&self, source: InputSource, button: MouseButton) -> bool {
        self.set(source).buttons.contains(&button)
    }

    /// 这个来源是否正按着这个键。
    ///
    /// 释放前用它检查另一方是否仍按住同一物理键；共享键不能由一方提前抬起。
    pub fn holds_key(&self, source: InputSource, qcode: &str) -> bool {
        self.set(source).keys.contains(&qcode)
    }

    /// 把**一个来源**的账本清空并生成释放计划。
    ///
    /// 顺序理由：先抬起鼠标键（结束可能正在进行的拖拽），再按"按下顺序的逆序"抬起
    /// 键盘（组合键先松普通键、后松修饰键）。逆序能保证修饰键不会作用到其它按键上。
    ///
    /// 同一物理键仍被另一方按住时，不生成抬起事件：本来源的记录会被移除，
    /// 但键保持按下，等另一方释放时再抬。这样 AI 的延迟释放不会越权抬起
    /// 用户仍按着的 Shift/鼠标键。
    pub fn take_release_plan(&mut self, source: InputSource) -> ReleasePlan {
        let other = match source {
            InputSource::Local => InputSource::Ai,
            InputSource::Ai => InputSource::Local,
        };
        let other_keys = self.set(other).keys.clone();
        let other_buttons = self.set(other).buttons.clone();
        let set = self.set_mut(source);
        let mut buttons = std::mem::take(&mut set.buttons);
        let mut keys = std::mem::take(&mut set.keys);
        keys.retain(|key| !other_keys.contains(key));
        buttons.retain(|button| !other_buttons.contains(button));
        keys.reverse();
        ReleasePlan { buttons, keys }
    }

    /// 把**两个来源**的账本全部清空。
    ///
    /// 只给“不再有任何发送方”的场景用：窗口关闭、会话结束。普通释放一律走
    /// [`Self::take_release_plan`]，否则 AI 的收尾会连用户的按键一起抬。
    pub fn take_all_release_plan(&mut self) -> ReleasePlan {
        let mut plan = self.take_release_plan(InputSource::Local);
        let ai = self.take_release_plan(InputSource::Ai);
        plan.buttons.extend(ai.buttons);
        plan.keys.extend(ai.keys);
        plan
    }

    /// 当前仍按下的键（两来源合并，诊断与测试用，不参与控制流）。
    pub fn held_keys(&self) -> Vec<&'static str> {
        let mut keys = self.local.keys.clone();
        keys.extend(self.ai.keys.iter().copied());
        keys
    }

    /// 当前仍按下的鼠标键（两来源合并，诊断与测试用）。
    pub fn held_buttons(&self) -> Vec<MouseButton> {
        let mut buttons = self.local.buttons.clone();
        buttons.extend(self.ai.buttons.iter().copied());
        buttons
    }

    /// 是否没有任何键或鼠标键被按住。
    pub fn is_empty(&self) -> bool {
        self.local.keys.is_empty()
            && self.local.buttons.is_empty()
            && self.ai.keys.is_empty()
            && self.ai.buttons.is_empty()
    }
}
/// 释放计划。可能只含一部分（会话已断时无法发送，见 `ConsoleError::Input`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReleasePlan {
    keys: Vec<&'static str>,
    buttons: Vec<MouseButton>,
}

impl ReleasePlan {
    /// 待抬起的键位（已按"按下顺序的逆序"排列）。
    pub fn keys(&self) -> &[&'static str] {
        &self.keys
    }

    /// 待抬起的鼠标键。
    pub fn buttons(&self) -> &[MouseButton] {
        &self.buttons
    }

    /// 是否无需释放。
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.buttons.is_empty()
    }

    /// 将产生的事件数（每个键/鼠标键一个抬起事件）。
    pub fn event_count(&self) -> usize {
        self.keys.len() + self.buttons.len()
    }

    /// 生成 QMP 事件序列。
    pub fn events(&self) -> Vec<Value> {
        let mut events = Vec::with_capacity(self.event_count());
        for button in &self.buttons {
            events.push(button_event(false, *button));
        }
        for qcode in &self.keys {
            events.push(key_event(false, qcode));
        }
        events
    }

    /// 拆成不超过 `MAX_EVENTS_PER_REQUEST` 的 `input-send-event` 参数对象。
    pub fn batches(&self) -> Vec<Value> {
        batch_arguments(self.events())
    }
}

/// 把事件序列拆成 `{"events":[...]}` 参数对象，每个对象不超过单请求上限。
///
/// 为什么返回值而不是直接发：发送属于传输层职责，这里保持纯函数，便于测试断言
/// "同一请求内的事件组合"，也避免事件构造与失败处理纠缠在一起。
pub fn batch_arguments(events: Vec<Value>) -> Vec<Value> {
    let mut batches = Vec::new();
    let mut chunk: Vec<Value> = Vec::new();
    for event in events {
        chunk.push(event);
        if chunk.len() == MAX_EVENTS_PER_REQUEST {
            batches.push(json!({ "events": std::mem::take(&mut chunk) }));
        }
    }
    if !chunk.is_empty() {
        batches.push(json!({ "events": chunk }));
    }
    batches
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{NamedKey, StrokeKey, char_stroke};

    /// 事件形状必须与 QMP schema 逐字段一致：字段名拼错会被引擎静默拒绝。
    #[test]
    fn event_shapes_match_qmp_schema() {
        assert_eq!(
            key_event(true, "a"),
            json!({"type":"key","data":{"down":true,"key":{"type":"qcode","data":"a"}}})
        );
        assert_eq!(
            button_event(false, MouseButton::Right),
            json!({"type":"btn","data":{"down":false,"button":"right"}})
        );
        assert_eq!(
            absolute_event(Axis::X, 1234),
            json!({"type":"abs","data":{"axis":"x","value":1234}})
        );
        assert_eq!(
            wheel_events(-1).expect("wheel"),
            vec![json!({"type":"rel","data":{"axis":"y","value":-1}})]
        );
        assert!(wheel_events(0).expect("zero").is_empty());
        assert_eq!(
            wheel_events(MAX_WHEEL_NOTCHES + 1)
                .expect_err("too many")
                .code(),
            "input_too_large"
        );
    }

    /// 组合键必须是"按下修饰键 → 按键 → 松开按键 → 逆序松开修饰键"。
    #[test]
    fn combo_presses_and_releases_in_order() {
        let events = combo_events(
            &[Modifier::Ctrl, Modifier::Shift],
            char_stroke('c').expect("c"),
        );
        let qcodes: Vec<String> = events
            .iter()
            .map(|event| {
                event["data"]["key"]["data"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect();
        assert_eq!(qcodes, vec!["ctrl", "shift", "c", "c", "shift", "ctrl"]);
        let downs: Vec<bool> = events
            .iter()
            .map(|event| event["data"]["down"].as_bool().expect("down"))
            .collect();
        assert_eq!(downs, vec![true, true, true, false, false, false]);
    }

    /// Shift 字符自动包裹 Shift 键；若调用方已显式给出 Shift，不能重复按两次。
    #[test]
    fn shifted_character_gets_a_synthetic_shift() {
        let events = stroke_events(char_stroke('!').expect("bang"));
        assert_eq!(events.len(), 4);
        assert_eq!(events[0]["data"]["key"]["data"], "shift");
        assert_eq!(events[1]["data"]["key"]["data"], "1");
        assert_eq!(events[2]["data"]["key"]["data"], "1");
        assert_eq!(events[3]["data"]["key"]["data"], "shift");

        let with_shift = combo_events(&[Modifier::Shift], char_stroke('!').expect("bang"));
        assert_eq!(with_shift.len(), 4, "explicit shift must not be doubled");
    }

    /// 账本必须"先鼠标键、后逆序键盘"释放，否则拖拽会漏掉抬起。
    #[test]
    fn release_plan_releases_buttons_first_then_keys_in_reverse() {
        let mut ledger = PressLedger::new();
        ledger.press_key(InputSource::Local, "ctrl");
        ledger.press_key(InputSource::Local, "shift");
        ledger.press_button(InputSource::Local, MouseButton::Left);
        assert_eq!(ledger.held_keys(), ["ctrl", "shift"]);
        assert!(!ledger.is_empty());

        let plan = ledger.take_release_plan(InputSource::Local);
        assert!(ledger.is_empty(), "taking the plan must clear the ledger");
        assert_eq!(plan.buttons(), [MouseButton::Left]);
        assert_eq!(plan.keys(), ["shift", "ctrl"]);
        let events = plan.events();
        assert_eq!(events[0], button_event(false, MouseButton::Left));
        assert_eq!(events[1], key_event(false, "shift"));
        assert_eq!(events[2], key_event(false, "ctrl"));
    }

    /// 重复按下只记一次；释放未知键位返回 false 而不是 panic。
    #[test]
    fn ledger_is_idempotent() {
        let mut ledger = PressLedger::new();
        ledger.press_key(InputSource::Local, "ctrl");
        ledger.press_key(InputSource::Local, "ctrl");
        ledger.press_button(InputSource::Local, MouseButton::Left);
        ledger.press_button(InputSource::Local, MouseButton::Left);
        assert_eq!(ledger.held_keys(), ["ctrl"]);
        assert_eq!(ledger.held_buttons(), [MouseButton::Left]);
        assert!(ledger.release_key(InputSource::Local, "ctrl"));
        assert!(!ledger.release_key(InputSource::Local, "ctrl"));
        assert!(ledger.release_button(InputSource::Local, MouseButton::Left));
    }

    /// 两个来源的账本互不影响：抬一方不会抬另一方。
    ///
    /// 这是“延迟的 AI 释放不能抬起用户的键”在账本层的确定性断言。
    #[test]
    fn ledger_keeps_sources_apart() {
        let mut ledger = PressLedger::new();
        ledger.press_key(InputSource::Local, "shift");
        ledger.press_button(InputSource::Local, MouseButton::Left);
        ledger.press_key(InputSource::Ai, "ctrl");
        ledger.press_button(InputSource::Ai, MouseButton::Right);
        // 两边诊断视图都能看到（不丢信息）。
        assert_eq!(ledger.held_keys().len(), 2);
        assert_eq!(ledger.held_buttons().len(), 2);
        assert!(ledger.holds_button(InputSource::Ai, MouseButton::Right));
        assert!(!ledger.holds_button(InputSource::Local, MouseButton::Right));

        let ai = ledger.take_release_plan(InputSource::Ai);
        assert_eq!(ai.keys(), ["ctrl"]);
        assert_eq!(ai.buttons(), [MouseButton::Right]);
        assert_eq!(
            ledger.held_keys(),
            ["shift"],
            "the user's key must survive an AI release"
        );
        assert_eq!(ledger.held_buttons(), [MouseButton::Left]);

        // 两边全清只用于“不再有任何发送方”（窗口关闭/会话结束）。
        let all = ledger.take_all_release_plan();
        assert!(ledger.is_empty());
        assert_eq!(all.keys(), ["shift"]);
        assert_eq!(all.buttons(), [MouseButton::Left]);
    }

    /// 两个来源同时按住同一物理键时，先释放的一方不能把键抬起；后释放的
    /// 一方才产生抬起事件。鼠标键同理。
    #[test]
    fn release_does_not_lift_a_key_held_by_the_other_source() {
        let mut ledger = PressLedger::new();
        ledger.press_key(InputSource::Local, "shift");
        ledger.press_key(InputSource::Ai, "shift");
        ledger.press_button(InputSource::Local, MouseButton::Left);
        ledger.press_button(InputSource::Ai, MouseButton::Left);

        let ai = ledger.take_release_plan(InputSource::Ai);
        assert!(ai.is_empty(), "shared keys must stay down");
        assert!(ledger.holds_key(InputSource::Local, "shift"));
        assert!(ledger.holds_button(InputSource::Local, MouseButton::Left));

        let local = ledger.take_release_plan(InputSource::Local);
        assert_eq!(local.keys(), ["shift"]);
        assert_eq!(local.buttons(), [MouseButton::Left]);
        assert!(ledger.is_empty());
    }

    /// 事件必须按上限分批，且顺序保持：分批不能打乱按键顺序。
    #[test]
    fn batches_respect_the_event_budget() {
        let events: Vec<Value> = (0..MAX_EVENTS_PER_REQUEST + 3)
            .map(|_| key_event(true, "a"))
            .collect();
        let batches = batch_arguments(events);
        assert_eq!(batches.len(), 2);
        assert_eq!(
            batches[0]["events"].as_array().expect("first").len(),
            MAX_EVENTS_PER_REQUEST
        );
        assert_eq!(batches[1]["events"].as_array().expect("second").len(), 3);
        assert!(batch_arguments(Vec::new()).is_empty());
    }

    /// 具名键同样走组合键路径（如 Ctrl+Return），且不额外插入 Shift。
    #[test]
    fn named_key_combo_has_no_implicit_shift() {
        let stroke = StrokeKey::Named(NamedKey::Return).resolve().expect("ret");
        let events = combo_events(&[Modifier::Ctrl], stroke);
        assert_eq!(events.len(), 4);
        assert_eq!(events[1]["data"]["key"]["data"], "ret");
        assert!(
            !events
                .iter()
                .any(|event| event["data"]["key"]["data"] == "shift")
        );
    }
}
