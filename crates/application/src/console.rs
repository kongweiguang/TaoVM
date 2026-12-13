// @author kongweiguang

//! P10 桌面控制台契约：按机器/会话代次绑定、单帧观察、键鼠控制与显式停止。
//!
//! 这层只描述“界面能请求什么、能观察到什么”。真实的 QMP 会话、PPM 解析、
//! 输入闸门与进程句柄都在 `taovm-install`/`taovm-console`；界面不接触文件、
//! 进程或 QMP，也不能通过关闭窗口停止虚拟机。
//!
//! 能力声明必须诚实：
//! - `pixel_source` 固定描述 QMP `screendump` 单帧来源；
//! - `verified_guest_pixels=false` 表示与托管 vGPU 桌面一致性尚未真机验收；
//! - `attached=false` 时窗口只能显示原因与重试，不能伪造画面或“已就绪”。

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use taovm_domain::MachineId;

/// 当前控制台画面来源。字段是稳定接入契约，不能把 QMP 单帧写成“原生桌面”。
pub const CONSOLE_PIXEL_SOURCE_QMP_SCREENDUMP: &str = "qmp_screendump_ppm";

/// 帧标记。与 `taovm-console` 的 schema 对齐；界面按 `session + seq` 绑定输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleFrameInfo {
    /// 标记 schema 版本。
    pub schema: u32,
    /// 会话代次。
    pub session: u64,
    /// 会话内帧序号。
    pub seq: u64,
    /// 来宾画面宽度。
    pub width: u32,
    /// 来宾画面高度。
    pub height: u32,
    /// 像素字节数（RGB24）。
    pub bytes: u64,
    /// 像素校验和（FNV-1a，仅用于同一画面判定）。
    pub checksum: u64,
    /// 本机采集 Unix 毫秒。
    pub captured_unix_ms: u64,
}

/// 一帧 RGB24 像素。多个观察者共享 `Arc`，界面负责转成自己的图像格式。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleFrame {
    /// 帧标记。
    pub info: ConsoleFrameInfo,
    /// RGB24 像素，行优先、无 padding。
    pub pixels: Arc<[u8]>,
}

/// 结构化控制台错误。`ambiguous=true` 表示请求可能已经写出，调用方不得自动
/// 重放（尤其不能把一次点击变成双击）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleErrorInfo {
    /// 稳定错误码（`input_stale_frame`、`console_busy` 等）。
    pub code: String,
    /// 用户可读说明。
    pub message: String,
    /// 是否可能已经发送/生效。
    pub ambiguous: bool,
}

/// 控制台状态。界面用这一份决定按钮与提示，不自行推断“有进程就有画面”。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsoleSessionStatus {
    /// 机器。
    pub machine_id: MachineId,
    /// 会话代次；0 表示没有可用会话。
    pub session: u64,
    /// 是否已绑定唯一 QMP 通道。
    pub attached: bool,
    /// 阶段标签（恢复/首次启动/设置助理/已就绪）。
    pub phase: String,
    /// 最新帧标记。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame: Option<ConsoleFrameInfo>,
    /// 是否支持绝对指针。
    pub absolute_pointer: bool,
    /// 当前指针设备名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer_device: Option<String>,
    /// 是否有窗口在观察。
    pub watching: bool,
    /// 视口尺寸（与界面指针坐标同一单位）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport: Option<(f64, f64)>,
    /// 控制台是否持有焦点。
    pub focus_owned: bool,
    /// 用户是否已接管。
    pub taken_over: bool,
    /// 是否已请求停止安装任务。
    pub stop_requested: bool,
    /// 是否已发送正常关机请求。
    pub power_down_sent: bool,
    /// 是否已发送复位请求。
    pub reset_sent: bool,
    /// 会话结束原因。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<String>,
    /// 最近一次失败。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<ConsoleErrorInfo>,
    /// 能力/降级说明。
    pub notes: Vec<String>,
    /// 固定画面来源说明。
    pub pixel_source: String,
    /// 是否已真机验证与托管 vGPU 桌面一致；当前恒为 false。
    pub verified_guest_pixels: bool,
}

impl ConsoleSessionStatus {
    /// 没有活动控制台时的稳定状态；必须带原因，不能只写“不可用”。
    pub fn absent(machine_id: MachineId, reason: impl Into<String>) -> Self {
        Self {
            machine_id,
            session: 0,
            attached: false,
            phase: "未连接".to_owned(),
            frame: None,
            absolute_pointer: false,
            pointer_device: None,
            watching: false,
            viewport: None,
            focus_owned: false,
            taken_over: false,
            stop_requested: false,
            power_down_sent: false,
            reset_sent: false,
            ended: Some(reason.into()),
            last_error: None,
            notes: Vec::new(),
            pixel_source: CONSOLE_PIXEL_SOURCE_QMP_SCREENDUMP.to_owned(),
            verified_guest_pixels: false,
        }
    }

    /// 是否允许发送键鼠：已连接、有帧、持有焦点且未被接管。绝对指针另由
    /// `absolute_pointer` 决定鼠标是否可用；键盘不受此限制。
    pub fn can_send_input(&self) -> bool {
        self.attached && self.frame.is_some() && self.focus_owned && !self.taken_over
    }
}

/// 鼠标按键。与 QMP `btn` 的 `button` 字段一一对应。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsolePointerButton {
    Left,
    Middle,
    Right,
}

/// 修饰键。与 QMP qcode 的稳定映射由后端负责。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleModifier {
    Ctrl,
    Alt,
    Shift,
    Meta,
}

/// 具名键。范围只覆盖控制台真正需要的导航/确认键。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleNamedKey {
    Return,
    Escape,
    Tab,
    Backspace,
    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,
}

/// 组合键目标：可打印 ASCII 或具名键。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleStrokeKey {
    Char(char),
    Named(ConsoleNamedKey),
}

/// 一条控制命令。`frame_seq` 必须来自界面刚渲染的那一帧；后端闸门会再次
/// 校验会话、帧、新鲜度、焦点与接管状态。
#[derive(Debug, Clone, PartialEq)]
pub enum ConsoleControl {
    /// 设置视口；单位与指针坐标一致。
    SetViewport { width: f64, height: f64 },
    /// 窗口获得焦点。
    FocusGained,
    /// 窗口失焦；后端释放仍按住的键。
    FocusLost,
    /// 用户接管（粘性）。
    Takeover,
    /// 交回控制权；必须重新截图。
    Resume,
    /// 绝对指针移动。
    PointerMove { frame_seq: u64, x: f64, y: f64 },
    /// 按下鼠标键。
    PointerPress {
        frame_seq: u64,
        x: f64,
        y: f64,
        button: ConsolePointerButton,
    },
    /// 抬起鼠标键；不要求帧与焦点。
    PointerRelease { button: ConsolePointerButton },
    /// 滚轮档数。
    Wheel { frame_seq: u64, notches: i32 },
    /// 模拟键入；永不追加回车。
    Text { frame_seq: u64, text: String },
    /// 显式具名键。
    NamedKey {
        frame_seq: u64,
        key: ConsoleNamedKey,
    },
    /// 组合键。
    Combo {
        frame_seq: u64,
        modifiers: Vec<ConsoleModifier>,
        key: ConsoleStrokeKey,
    },
    /// 释放全部按住的键。
    ReleaseAll,
    /// 保存当前帧为 PPM 截图。
    Screenshot,
    /// 来宾正常关机请求；等待 P09 观测到进程退出并写回。
    PowerDown,
    /// 来宾复位请求；是否回到设置助理由 P09 证据决定。
    Reset,
    /// 窗口关闭：停止观察并释放按键。**不得停止虚拟机**；Manager 只调用
    /// 门面 detach，不发送 quit、不取消安装令牌。
    Detach,
}

/// 控制结果。未发生的动作保持 `None`，不伪造成功。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsoleControlResult {
    /// 控制后的状态快照。
    pub status: ConsoleSessionStatus,
    /// 指针换算后的来宾像素位置。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer_guest: Option<(u32, u32)>,
    /// 实际键入字符数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typed_strokes: Option<usize>,
    /// 截图结果。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot: Option<ConsoleScreenshot>,
}

/// 截图回执；路径是机器数据目录内的真实文件，界面只展示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleScreenshot {
    /// 文件路径（用户可见）。
    pub path: String,
    /// 文件字节数。
    pub bytes: u64,
    /// 被截取的帧标记。
    pub frame: ConsoleFrameInfo,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 没有连接/帧/焦点时不能发送输入；三个条件必须同时成立。
    #[test]
    fn input_requires_attachment_frame_and_focus() {
        let id = MachineId::new_v4();
        let mut status = ConsoleSessionStatus::absent(id, "没有安装会话");
        assert!(!status.can_send_input());
        status.attached = true;
        status.frame = Some(ConsoleFrameInfo {
            schema: 1,
            session: 1,
            seq: 1,
            width: 1280,
            height: 800,
            bytes: 1280 * 800 * 3,
            checksum: 1,
            captured_unix_ms: 1,
        });
        status.focus_owned = true;
        assert!(status.can_send_input());
        status.taken_over = true;
        assert!(!status.can_send_input());
        status.taken_over = false;
        status.focus_owned = false;
        assert!(!status.can_send_input());
    }

    /// 能力声明不能把 QMP 单帧写成已验收的真实桌面。
    #[test]
    fn capability_is_not_overstated() {
        let status = ConsoleSessionStatus::absent(MachineId::new_v4(), "未运行");
        assert_eq!(status.pixel_source, CONSOLE_PIXEL_SOURCE_QMP_SCREENDUMP);
        assert!(!status.verified_guest_pixels);
    }
}
