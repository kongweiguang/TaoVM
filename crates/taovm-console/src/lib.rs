// @author kongweiguang
#![forbid(unsafe_code)]

//! TaoVM 控制台后端：单帧观察、等比换算、键鼠注入、输入闸门与有界门面。
//!
//! 这个 crate 只做“借用唯一 QMP 通道”的控制台逻辑：
//! - [`channel::Channel`] 由 P09 `RealMachineDriver` 适配，控制台不建连接；
//! - [`core::ConsoleCore`] 负责截图解析、坐标换算、按键账本与闸门；
//! - [`hub::ConsoleHub`] 负责界面与监督线程之间的有界队列与最新帧；
//! - [`frame`] 始终只保留一帧，临时 PPM 解析后即删。
//! - 模拟键入按完整字符组小批发送；批间节奏只在执行线程，本地输入通过
//!   取消世代打断长文本；计数只是 QMP 提交，不是来宾已消费的证明。
//!
//! 未验证边界（不得写成可用）：真实 Stambha 托管 vGPU 下 `screendump` 是否
//! 返回与桌面一致的画面、非 US 布局/输入法、真实来宾分辨率下的输入延迟。
//! 测试中的像素来自合成夹具，`real_guest_pixels` 必须保持 `false`。

pub mod channel;
pub mod core;
pub mod error;
pub mod frame;
pub mod gate;
pub mod geometry;
pub mod hub;
pub mod input;
pub mod keys;

pub use channel::Channel;
pub use core::{
    AiInput, ConsoleCore, ConsoleOptions, Control, ControlReport, CoreSnapshot,
    DEFAULT_FRAME_MAX_AGE, MiceReport, PointerReport, ScreenshotReceipt, TypedReport,
};
pub use error::{ConsoleError, FrameFail, HubFail, InputFail, QmpFail, Result};
pub use frame::{
    FRAME_MARKER_SCHEMA, Frame, FrameBudget, FrameId, FrameMarker, ScreendumpDevice,
    ScreendumpLimits,
};
pub use gate::{FrameBinding, InputGate, InputSource};
pub use geometry::{GuestPoint, Viewport, ViewportFit, ViewportPoint};
pub use hub::{
    CAPTURE_INTERVAL, ConsoleHub, ErrorInfo, HubStatus, INPUT_REFRESH_GRACE,
    INTERACTIVE_CAPTURE_INTERVAL, MAX_CONTROLS_PER_TICK, MAX_PENDING_CONTROLS,
};
pub use input::{MouseButton, ReleaseReport};
pub use keys::{Modifier, NamedKey, StrokeKey};
