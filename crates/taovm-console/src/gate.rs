// @author kongweiguang
//! 输入闸门：只有"当前会话 + 当前帧 + 新鲜 + 控制台持有焦点 + 未被用户接管"才允许输入。
//!
//! 为什么需要独立的一层：屏幕坐标是相对某一帧算出来的。如果用户在 AI 计算点击位置的
//! 几百毫秒里操作了鼠标、切走了窗口，或者画面已经刷新，那么这组坐标指向的是**旧画面**。
//! 直接发出去就是"按错按钮"。闸门把这些前置条件集中判定，任何一条不满足就拒绝，并且
//! 由后端随即释放已经按下的键与鼠标键，避免来宾卡住 Shift。
//!
//! 失败方向一律是"关"：重绑后焦点视为未知、用户接管后必须显式解除，宁可让用户多点
//! 一次，也不让过期的点击落到新画面上。

use crate::error::{ConsoleError, InputFail, Result};
use crate::frame::{FrameId, FrameMarker};
use std::time::{Duration, Instant};

/// 已绑定的帧：身份、采集时刻与来宾尺寸（坐标换算需要后者）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameBinding {
    /// 被绑定的帧身份；输入必须携带同一个身份。
    pub id: FrameId,
    /// 本机采集时刻（单调时钟），过期判断只用它。
    pub captured_at: Instant,
    /// 来宾画面宽度，用于坐标换算。
    pub guest_width: u32,
    /// 来宾画面高度。
    pub guest_height: u32,
}

impl FrameBinding {
    /// 从帧标记与本机采集时刻构造绑定。
    ///
    /// 为什么采集时刻用 `Instant` 而不是标记里的 Unix 毫秒：判断"过期"必须用单调时钟，
    /// 系统时间被校准时 Unix 毫秒会跳变，可能把刚采的帧判成过期（或反之）。
    pub fn from_marker(marker: &FrameMarker, captured_at: Instant) -> Self {
        FrameBinding {
            id: marker.id(),
            captured_at,
            guest_width: marker.width,
            guest_height: marker.height,
        }
    }
}

/// 输入闸门。所有判定都要求调用方显式传入 `now`，使回归测试不必依赖真实睡眠。
#[derive(Debug)]
pub struct InputGate {
    session: u64,
    focus_owned: bool,
    taken_over: bool,
    binding: Option<FrameBinding>,
    max_age: Duration,
}

impl InputGate {
    /// 新建闸门。初始状态为"没有帧、没有焦点"，第一次截图与聚焦之后才可能放行。
    pub fn new(session: u64, max_age: Duration) -> Self {
        InputGate {
            session,
            focus_owned: false,
            taken_over: false,
            binding: None,
            max_age,
        }
    }

    /// 当前会话代次。
    pub fn session(&self) -> u64 {
        self.session
    }

    /// 帧新鲜度窗口。
    pub fn max_age(&self) -> Duration {
        self.max_age
    }

    /// 当前绑定的帧（无则为 `None`）。
    pub fn binding(&self) -> Option<&FrameBinding> {
        self.binding.as_ref()
    }

    /// 用户是否已接管键鼠。
    pub fn is_taken_over(&self) -> bool {
        self.taken_over
    }

    /// 控制台窗口是否持有焦点。
    pub fn focus_owned(&self) -> bool {
        self.focus_owned
    }

    /// 绑定刚采集的帧。跨会话的帧一律拒绝：重绑后旧帧的坐标没有意义。
    pub fn bind_frame(
        &mut self,
        id: FrameId,
        captured_at: Instant,
        guest: (u32, u32),
    ) -> Result<()> {
        if id.session != self.session {
            return Err(ConsoleError::input(
                InputFail::SessionMismatch,
                false,
                format!(
                    "frame belongs to session {} but the console is on session {}",
                    id.session, self.session
                ),
            ));
        }
        self.binding = Some(FrameBinding {
            id,
            captured_at,
            guest_width: guest.0,
            guest_height: guest.1,
        });
        Ok(())
    }

    /// 校验一次输入是否允许，并返回可以用于坐标换算的绑定。
    ///
    /// 判定顺序按"越不可能自行恢复的越先报"：接管 > 失焦 > 会话不符 > 无帧 > 帧不符 >
    /// 过期。这样用户接管时看到的是 `input_taken_over`，而不是被后续条件盖住。
    pub fn check(&self, id: FrameId, now: Instant) -> Result<&FrameBinding> {
        if self.taken_over {
            return Err(ConsoleError::input(
                InputFail::TakenOver,
                false,
                "user took over keyboard and mouse; console input is stopped",
            ));
        }
        if !self.focus_owned {
            return Err(ConsoleError::input(
                InputFail::FocusLost,
                false,
                "console window does not own the focus",
            ));
        }
        if id.session != self.session {
            return Err(ConsoleError::input(
                InputFail::SessionMismatch,
                false,
                format!(
                    "frame belongs to session {} but the console is on session {}",
                    id.session, self.session
                ),
            ));
        }
        let Some(binding) = self.binding.as_ref() else {
            return Err(ConsoleError::input(
                InputFail::NoFrame,
                false,
                "no frame is bound; capture before sending input",
            ));
        };
        if binding.id != id {
            return Err(ConsoleError::input(
                InputFail::FrameMismatch,
                false,
                format!(
                    "input targets frame {}/{} but frame {}/{} is bound",
                    id.session, id.seq, binding.id.session, binding.id.seq
                ),
            ));
        }
        let age = now.saturating_duration_since(binding.captured_at);
        if age > self.max_age {
            return Err(ConsoleError::input(
                InputFail::StaleFrame,
                false,
                format!(
                    "frame is {} ms old, freshness window is {} ms",
                    age.as_millis(),
                    self.max_age.as_millis()
                ),
            ));
        }
        Ok(binding)
    }

    /// 窗口获得控制台焦点。重绑之后必须由 UI 重新调用一次（失败方向是"关"）。
    pub fn focus_gained(&mut self) {
        self.focus_owned = true;
    }

    /// 窗口失焦：立即停止输入并丢弃绑定，恢复后必须重新截图。
    pub fn focus_lost(&mut self) {
        self.focus_owned = false;
        self.binding = None;
    }

    /// 用户接管键鼠：粘性标志，必须由用户显式解除；同时丢弃帧绑定。
    pub fn takeover(&mut self) {
        self.taken_over = true;
        self.binding = None;
    }

    /// 用户交回控制权。清掉帧绑定，要求重新截图后再输入。
    pub fn release_takeover(&mut self) {
        self.taken_over = false;
        self.binding = None;
    }

    /// 切换到新会话（重绑）。焦点与帧都回到未知状态，调用方必须重新聚焦与截图。
    pub fn rebind(&mut self, session: u64) {
        self.session = session;
        self.focus_owned = false;
        self.taken_over = false;
        self.binding = None;
    }

    /// 会话断开：停止输入但保留"曾经按住什么"的账本（由后端负责补偿释放）。
    pub fn session_lost(&mut self) {
        self.focus_owned = false;
        self.binding = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker(session: u64, seq: u64) -> FrameId {
        FrameId { session, seq }
    }

    /// 正常路径：绑定 + 聚焦 + 新鲜帧才放行。
    #[test]
    fn allows_only_fresh_bound_frames_with_focus() {
        let now = Instant::now();
        let mut gate = InputGate::new(1, Duration::from_millis(500));
        gate.focus_gained();
        assert_eq!(
            gate.check(marker(1, 1), now).expect_err("no frame").code(),
            "input_no_frame"
        );
        gate.bind_frame(marker(1, 1), now, (1280, 720))
            .expect("bind");
        gate.focus_lost();
        assert_eq!(
            gate.check(marker(1, 1), now).expect_err("no focus").code(),
            "input_focus_lost"
        );
        gate.focus_gained();
        gate.bind_frame(marker(1, 1), now, (1280, 720))
            .expect("rebind frame after focus loss");
        let binding = gate.check(marker(1, 1), now).expect("allowed");
        assert_eq!(binding.guest_width, 1280);
        assert_eq!(binding.guest_height, 720);
    }

    /// 帧过期必须停止输入：这是"过期帧不点"的核心断言。
    #[test]
    fn stale_frame_is_refused() {
        let now = Instant::now();
        let mut gate = InputGate::new(1, Duration::from_millis(100));
        gate.focus_gained();
        gate.bind_frame(marker(1, 2), now, (800, 600))
            .expect("bind");
        assert!(gate.check(marker(1, 2), now).is_ok());
        let later = now + Duration::from_millis(101);
        let err = gate.check(marker(1, 2), later).expect_err("stale");
        assert_eq!(err.code(), "input_stale_frame");
    }

    /// 用户接管是粘性停止：解除前即使帧与焦点都合适也拒绝，解除后必须重新截图。
    #[test]
    fn takeover_is_sticky_until_released() {
        let now = Instant::now();
        let mut gate = InputGate::new(1, Duration::from_secs(5));
        gate.focus_gained();
        gate.bind_frame(marker(1, 1), now, (1024, 768))
            .expect("bind");
        gate.takeover();
        assert!(gate.is_taken_over());
        assert_eq!(
            gate.check(marker(1, 1), now).expect_err("taken").code(),
            "input_taken_over"
        );
        gate.release_takeover();
        assert!(!gate.is_taken_over());
        assert_eq!(
            gate.check(marker(1, 1), now)
                .expect_err("must re-capture")
                .code(),
            "input_no_frame"
        );
        gate.focus_gained();
        gate.bind_frame(marker(1, 2), now, (1024, 768))
            .expect("bind");
        assert!(gate.check(marker(1, 2), now).is_ok());
    }

    /// 失焦同时丢弃绑定；重新聚焦后不能复用旧帧坐标。
    #[test]
    fn focus_loss_drops_the_binding() {
        let now = Instant::now();
        let mut gate = InputGate::new(1, Duration::from_secs(5));
        gate.focus_gained();
        gate.bind_frame(marker(1, 4), now, (640, 480))
            .expect("bind");
        gate.focus_lost();
        assert!(gate.binding().is_none());
        gate.focus_gained();
        assert_eq!(
            gate.check(marker(1, 4), now).expect_err("no frame").code(),
            "input_no_frame"
        );
    }

    /// 重绑后旧会话的帧一律拒绝，且焦点回到未知（失败方向是关）。
    #[test]
    fn rebind_invalidates_old_session_frames() {
        let now = Instant::now();
        let mut gate = InputGate::new(1, Duration::from_secs(5));
        gate.focus_gained();
        gate.bind_frame(marker(1, 1), now, (800, 600))
            .expect("bind");
        gate.rebind(2);
        assert_eq!(gate.session(), 2);
        assert!(!gate.focus_owned());
        assert!(gate.binding().is_none());
        // 重绑后焦点未知：先报失焦，避免把"还没聚焦"误报成"帧过期"。
        assert_eq!(
            gate.check(marker(1, 1), now).expect_err("no focus").code(),
            "input_focus_lost"
        );
        gate.focus_gained();
        let err = gate.check(marker(1, 1), now).expect_err("old session");
        assert_eq!(err.code(), "input_session_mismatch");
    }

    /// 帧不符与"绑定失败"必须给出不同错误码：前者说明调用方用了旧坐标。
    #[test]
    fn mismatched_frame_id_is_reported_separately() {
        let now = Instant::now();
        let mut gate = InputGate::new(7, Duration::from_secs(5));
        gate.focus_gained();
        gate.bind_frame(marker(7, 3), now, (800, 600))
            .expect("bind");
        assert_eq!(
            gate.check(marker(7, 2), now).expect_err("old frame").code(),
            "input_frame_mismatch"
        );
        assert_eq!(
            gate.bind_frame(marker(8, 3), now, (800, 600))
                .expect_err("other session")
                .code(),
            "input_session_mismatch"
        );
    }
}
