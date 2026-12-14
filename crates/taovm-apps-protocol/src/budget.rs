// @author kongweiguang

//! Frame budgets and a deterministic admission ledger.
//!
//! A proxy window must never let a guest decide how much host memory or upload
//! bandwidth to consume. The budget travels with `start_capture`, the helper
//! clips its stream to it, and the host re-admits every frame with the same
//! numbers. Admission is pure and time-injected (`now_micros`), so it is fully
//! testable without sleeping and without a real capture.

use crate::error::{ProtocolErrorCode, ProtocolResult, invalid};
use serde::{Deserialize, Serialize};

/// Smallest stream edge the helper is allowed to produce. Below this the
/// window is unreadable and the correct action is to report a limitation.
pub const MIN_EDGE: u32 = 160;
/// Largest edge accepted from any helper. Retina windows above this are scaled.
pub const MAX_EDGE: u32 = 8192;
/// Absolute pixel ceiling (16 Mi px), independent of the byte budget.
pub const MAX_PIXELS: u32 = 16_777_216;
/// One frame per second is the slowest useful proxy refresh.
pub const MIN_FPS: u32 = 1;
/// Sixty frames per second is the ceiling; higher values only burn budget.
pub const MAX_FPS: u32 = 60;
/// Below 64 KiB even a tiny window's frame is meaningless.
pub const MIN_FRAME_BYTES: usize = 64 * 1024;
/// Hard protocol ceiling for one frame; larger payloads are never buffered.
pub const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;
/// Hard protocol ceiling for one second of frames from one stream.
pub const MAX_BYTES_PER_SECOND: usize = 128 * 1024 * 1024;

/// Negotiated limits for one proxy stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrameBudget {
    pub max_width: u32,
    pub max_height: u32,
    pub max_fps: u32,
    pub max_bytes_per_frame: u32,
    pub max_bytes_per_second: u32,
}

impl FrameBudget {
    /// 默认值面向单个应用窗口：2.5K 宽、30 fps、每帧 8 MiB。它不是性能承诺，
    /// 只是有界起点；真实帧率在 macOS 实机验收时单独测量。
    pub const fn single_app() -> Self {
        Self {
            max_width: 2560,
            max_height: 1600,
            max_fps: 30,
            max_bytes_per_frame: 8 * 1024 * 1024,
            max_bytes_per_second: 64 * 1024 * 1024,
        }
    }

    /// 校验来自对端的预算。上限是协议硬边界，任何一项越界都整体拒绝，
    /// 不做“取较小值”的静默修正，避免双方对实际预算理解不一致。
    pub fn validate(&self) -> ProtocolResult<()> {
        if !(MIN_EDGE..=MAX_EDGE).contains(&self.max_width)
            || !(MIN_EDGE..=MAX_EDGE).contains(&self.max_height)
        {
            return Err(invalid(
                ProtocolErrorCode::InvalidBudget,
                "窗口宽高必须在 160 至 8192 之间",
            ));
        }
        if u64::from(self.max_width) * u64::from(self.max_height) > u64::from(MAX_PIXELS) {
            return Err(invalid(
                ProtocolErrorCode::InvalidBudget,
                "宽高乘积超过协议像素上限",
            ));
        }
        if !(MIN_FPS..=MAX_FPS).contains(&self.max_fps) {
            return Err(invalid(
                ProtocolErrorCode::InvalidBudget,
                "帧率必须在 1 至 60 之间",
            ));
        }
        let bytes_per_frame = self.max_bytes_per_frame as usize;
        let bytes_per_second = self.max_bytes_per_second as usize;
        if !(MIN_FRAME_BYTES..=MAX_FRAME_BYTES).contains(&bytes_per_frame) {
            return Err(invalid(
                ProtocolErrorCode::InvalidBudget,
                "每帧字节数必须在 64 KiB 至 32 MiB 之间",
            ));
        }
        if bytes_per_second < bytes_per_frame || bytes_per_second > MAX_BYTES_PER_SECOND {
            return Err(invalid(
                ProtocolErrorCode::InvalidBudget,
                "每秒字节数不得小于每帧字节数且不得超过 128 MiB",
            ));
        }
        Ok(())
    }

    /// 像素格式 BGRA8 下，一行字节数必须与宽度匹配；这里给出统一计算，
    /// 避免多处重复乘法与溢出分支。
    pub fn row_bytes(&self) -> Option<usize> {
        usize::try_from(self.max_width)
            .ok()
            .and_then(|width| width.checked_mul(4))
    }
}

impl Default for FrameBudget {
    /// 默认只允许单应用档位；调用方必须显式放宽。
    fn default() -> Self {
        Self::single_app()
    }
}

/// Why a frame was not admitted to the window surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThrottleReason {
    EmptyFrame,
    FrameTooLarge,
    TooFast,
    FpsLimit,
    Bandwidth,
}

impl ThrottleReason {
    /// 稳定代码用于计数与诊断。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmptyFrame => "empty_frame",
            Self::FrameTooLarge => "frame_too_large",
            Self::TooFast => "too_fast",
            Self::FpsLimit => "fps_limit",
            Self::Bandwidth => "bandwidth",
        }
    }
}

/// Result of admitting one frame. Rejection is normal flow, not an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameAdmission {
    Accepted,
    Rejected(ThrottleReason),
}

impl FrameAdmission {
    /// 调用方据此决定丢弃还是绘制；拒绝从不触发采集重启。
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// Sliding one-second accounting for a single proxy stream.
///
/// The ledger is deliberately not a queue: the surface keeps the newest frame
/// only (plan §9.1), so admitting a frame replaces the previous one and uses no
/// extra memory. It also never blocks the capture callback.
#[derive(Debug, Clone)]
pub struct BudgetLedger {
    budget: FrameBudget,
    window_start_micros: u64,
    bytes_in_window: usize,
    frames_in_window: u32,
    last_frame_micros: Option<u64>,
    accepted_frames: u64,
    rejected_frames: u64,
}

impl BudgetLedger {
    /// 账本绑定一份已校验预算，避免运行期换算出未定义的上下限。
    pub fn new(budget: FrameBudget) -> Self {
        Self {
            budget,
            window_start_micros: 0,
            bytes_in_window: 0,
            frames_in_window: 0,
            last_frame_micros: None,
            accepted_frames: 0,
            rejected_frames: 0,
        }
    }

    /// 当前预算；展示与诊断只读。
    pub const fn budget(&self) -> FrameBudget {
        self.budget
    }

    /// 已接受帧数，用于诊断与验收证据。
    pub const fn accepted_frames(&self) -> u64 {
        self.accepted_frames
    }

    /// 已拒绝帧数；正常节流也会计数，不代表故障。
    pub const fn rejected_frames(&self) -> u64 {
        self.rejected_frames
    }

    /// 当前一秒窗口内已占用字节数。
    pub const fn bytes_in_window(&self) -> usize {
        self.bytes_in_window
    }

    /// 重置一秒窗口与上帧时间，但保留累计接受/拒绝计数。
    ///
    /// 重连或重开流后，上一代的时间基准不再可比；不清掉会让新会话的首帧
    /// 被旧间隔误判为“过快”。累计计数是诊断数据，不应随会话边界丢失。
    pub fn reset_timing(&mut self) {
        self.window_start_micros = 0;
        self.bytes_in_window = 0;
        self.frames_in_window = 0;
        self.last_frame_micros = None;
    }

    /// 判断一帧是否可以绘制。`now_micros` 由调用方注入，保证可测试。
    ///
    /// 顺序是固定的：先拒绝空帧和超限帧，再按最小帧间隔、帧率、带宽节流。
    /// 时钟倒退按会话重启处理，同时清掉上帧时间，避免宿主注入的单调时钟异常
    /// 让采集永久停帧；时钟来自宿主而非来宾，重置不构成绕过预算的通道。
    pub fn admit(&mut self, bytes: usize, now_micros: u64) -> FrameAdmission {
        if bytes == 0 {
            self.rejected_frames += 1;
            return FrameAdmission::Rejected(ThrottleReason::EmptyFrame);
        }
        if bytes > self.budget.max_bytes_per_frame as usize {
            self.rejected_frames += 1;
            return FrameAdmission::Rejected(ThrottleReason::FrameTooLarge);
        }
        self.roll_window(now_micros);
        if let Some(last) = self.last_frame_micros {
            let interval = 1_000_000_u64 / u64::from(self.budget.max_fps);
            if now_micros - last < interval {
                self.rejected_frames += 1;
                return FrameAdmission::Rejected(ThrottleReason::TooFast);
            }
        }
        if self.frames_in_window >= self.budget.max_fps {
            self.rejected_frames += 1;
            return FrameAdmission::Rejected(ThrottleReason::FpsLimit);
        }
        if self.bytes_in_window.saturating_add(bytes) > self.budget.max_bytes_per_second as usize {
            self.rejected_frames += 1;
            return FrameAdmission::Rejected(ThrottleReason::Bandwidth);
        }
        self.bytes_in_window += bytes;
        self.frames_in_window += 1;
        self.last_frame_micros = Some(now_micros);
        self.accepted_frames += 1;
        FrameAdmission::Accepted
    }

    /// 一秒窗口滚动只清理计数，不重置最小帧间隔；间隔用于限制抖动，
    /// 与窗口统计是两个独立约束。时钟倒退是唯一的例外：整组计时一起重启，
    /// 否则“之前那一帧”永远在未来，任何后续帧都会被拒绝。
    fn roll_window(&mut self, now_micros: u64) {
        let backwards = now_micros < self.window_start_micros
            || self.last_frame_micros.is_some_and(|last| now_micros < last);
        if backwards {
            self.window_start_micros = now_micros;
            self.bytes_in_window = 0;
            self.frames_in_window = 0;
            self.last_frame_micros = None;
        } else if now_micros - self.window_start_micros >= 1_000_000 {
            self.window_start_micros = now_micros;
            self.bytes_in_window = 0;
            self.frames_in_window = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The default budget must itself pass validation; otherwise every stream
    /// would fail before the helper is even contacted.
    #[test]
    fn default_budget_is_valid_and_bounded() {
        let budget = FrameBudget::single_app();
        budget.validate().unwrap();
        assert!(budget.max_fps <= MAX_FPS);
        assert!(budget.max_bytes_per_frame as usize <= MAX_FRAME_BYTES);
    }

    /// Any single out-of-range field rejects the whole budget. Silently clamping
    /// would let host and helper disagree about the real frame size.
    #[test]
    fn budget_validation_rejects_each_out_of_range_field() {
        let mut budget = FrameBudget::single_app();
        budget.max_fps = 0;
        assert!(budget.validate().is_err());

        let mut budget = FrameBudget::single_app();
        budget.max_width = MAX_EDGE + 1;
        assert!(budget.validate().is_err());

        let mut budget = FrameBudget::single_app();
        budget.max_bytes_per_frame = (MIN_FRAME_BYTES - 1) as u32;
        assert!(budget.validate().is_err());

        let mut budget = FrameBudget::single_app();
        budget.max_bytes_per_second = budget.max_bytes_per_frame - 1;
        assert!(budget.validate().is_err());

        let mut budget = FrameBudget::single_app();
        budget.max_width = 8000;
        budget.max_height = 8000;
        assert!(budget.validate().is_err());
    }

    /// Normal flow: one frame per interval is accepted, a faster second frame
    /// is throttled, and the ledger reports both counts without erroring.
    #[test]
    fn enforces_minimum_interval_and_counts_throttles() {
        let budget = FrameBudget {
            max_fps: 10,
            ..FrameBudget::single_app()
        };
        let mut ledger = BudgetLedger::new(budget);
        assert_eq!(ledger.admit(1024, 0), FrameAdmission::Accepted);
        assert_eq!(
            ledger.admit(1024, 50_000),
            FrameAdmission::Rejected(ThrottleReason::TooFast)
        );
        assert_eq!(ledger.admit(1024, 100_000), FrameAdmission::Accepted);
        assert_eq!(ledger.accepted_frames(), 2);
        assert_eq!(ledger.rejected_frames(), 1);
    }

    /// The per-second frame count is a second, independent cap. At 60 fps the
    /// integer frame interval rounds down, so the 61st frame of a second can
    /// arrive after the minimum interval yet still exceed the count.
    #[test]
    fn enforces_per_second_frame_cap() {
        let budget = FrameBudget {
            max_fps: 60,
            ..FrameBudget::single_app()
        };
        let mut ledger = BudgetLedger::new(budget);
        for index in 0..60_u64 {
            assert!(
                ledger.admit(1024, index * 16_666).is_accepted(),
                "frame {index}"
            );
        }
        assert_eq!(
            ledger.admit(1024, 60 * 16_666),
            FrameAdmission::Rejected(ThrottleReason::FpsLimit)
        );
    }

    /// Bandwidth is enforced with the same payload size the renderer will copy;
    /// a frame that would cross the byte ceiling is dropped before allocation.
    #[test]
    fn enforces_bytes_per_second() {
        let budget = FrameBudget {
            max_fps: 30,
            max_bytes_per_frame: 900,
            max_bytes_per_second: 1000,
            ..FrameBudget::single_app()
        };
        let mut ledger = BudgetLedger::new(budget);
        assert!(ledger.admit(600, 0).is_accepted());
        assert_eq!(
            ledger.admit(600, 40_000),
            FrameAdmission::Rejected(ThrottleReason::Bandwidth)
        );
        assert!(ledger.admit(600, 1_000_000).is_accepted());
    }

    /// A frame above the per-frame limit is rejected even when the ledger is
    /// empty, so one oversized payload cannot slip through the window check.
    #[test]
    fn oversized_frame_is_rejected_before_accounting() {
        let budget = FrameBudget {
            max_bytes_per_frame: 4096,
            ..FrameBudget::single_app()
        };
        let mut ledger = BudgetLedger::new(budget);
        assert_eq!(
            ledger.admit(4097, 0),
            FrameAdmission::Rejected(ThrottleReason::FrameTooLarge)
        );
        assert_eq!(
            ledger.admit(0, 100_000),
            FrameAdmission::Rejected(ThrottleReason::EmptyFrame)
        );
        assert_eq!(ledger.bytes_in_window(), 0);
    }

    /// After one second the window resets, so a steady stream is not starved by
    /// earlier traffic; a backwards clock also starts a fresh window.
    #[test]
    fn window_rolls_forward_and_tolerates_backwards_clock() {
        let budget = FrameBudget {
            max_fps: 1,
            max_bytes_per_frame: 1024,
            max_bytes_per_second: 1024,
            ..FrameBudget::single_app()
        };
        let mut ledger = BudgetLedger::new(budget);
        assert!(ledger.admit(1024, 1_000_000).is_accepted());
        assert!(ledger.admit(1024, 2_000_000).is_accepted());
        assert_eq!(ledger.bytes_in_window(), 1024);
        assert!(ledger.admit(1024, 10).is_accepted());
    }
}
