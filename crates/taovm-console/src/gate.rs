// @author kongweiguang
//! 输入闸门：只有"当前会话 + 当前帧 + 新鲜 + 该来源持有输入权"才允许输入。
//!
//! 为什么需要独立的一层：屏幕坐标是相对某一帧算出来的。如果用户在 AI 计算点击位置
//! 的几百毫秒里操作了鼠标、切走了窗口，或者画面已经刷新，那么这组坐标指向的是**旧画面**。
//! 直接发出去就是"按错按钮"。闸门把这些前置条件集中判定，任何一条不满足就拒绝，并且
//! 由后端随即释放已经按下的键与鼠标键，避免来宾卡住 Shift。
//!
//! P16b 起闸门区分**来源**，因为本地窗口和 AI 的输入权不是同一个东西：
//!
//! * [`InputSource::Local`]（本机控制台窗口）只要求窗口持有焦点；`taken_over` 是
//!   用户自己的状态，绝不反过来挡住用户自己的键盘；
//! * [`InputSource::Ai`]（已授权的无窗口控制）要求显式的 AI 写入权，且**不看焦点**——
//!   焦点是窗口的属性，AI 不能靠自报焦点获得写入能力，也不能靠它绕过接管。
//!
//! 失败方向一律是"关"：重绑后焦点视为未知、用户接管后 AI 必须显式重新取权，宁可让
//! 调用方多点一次，也不让过期的点击落到新画面上。

use crate::error::{ConsoleError, InputFail, Result};
use crate::frame::{FrameId, FrameMarker};
use std::time::{Duration, Instant};

/// 一次输入来自哪一方。本地窗口永远优先于 AI。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputSource {
    /// 本机控制台窗口里的真实键鼠事件。
    Local,
    /// 经控制面申请的 AI 写入权。
    Ai,
}

impl InputSource {
    /// 稳定标签，用于错误说明与审计行。
    pub fn as_str(self) -> &'static str {
        match self {
            InputSource::Local => "local",
            InputSource::Ai => "ai",
        }
    }
}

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
    /// AI 是否持有写入权。只有显式申请才能置真；本地输入、接管、释放都会清掉它。
    ai_authority: bool,
    binding: Option<FrameBinding>,
    max_age: Duration,
}

impl InputGate {
    /// 新建闸门。初始状态为"没有帧、没有焦点、AI 没有写入权"。
    pub fn new(session: u64, max_age: Duration) -> Self {
        InputGate {
            session,
            focus_owned: false,
            taken_over: false,
            ai_authority: false,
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

    /// 控制台窗口是否持有焦点（本地输入的前置条件）。
    pub fn focus_owned(&self) -> bool {
        self.focus_owned
    }

    /// AI 是否持有写入权。
    pub fn ai_authority(&self) -> bool {
        self.ai_authority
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
    /// 判定顺序按"越不可能自行恢复的越先报"，并且按来源分别判定：
    /// AI 先看接管与写入权，本地先看焦点。这样错误码说明的是真正的原因，
    /// 而不是被后续条件盖住。
    pub fn check(&self, source: InputSource, id: FrameId, now: Instant) -> Result<&FrameBinding> {
        match source {
            InputSource::Ai => {
                if self.taken_over {
                    return Err(ConsoleError::input(
                        InputFail::TakenOver,
                        false,
                        "user took over keyboard and mouse; AI input is stopped",
                    ));
                }
                if !self.ai_authority {
                    return Err(ConsoleError::input(
                        InputFail::NoWriteAuthority,
                        false,
                        "AI does not hold write authority; request it with AiClaim first",
                    ));
                }
            }
            // 本地窗口：`taken_over` 是用户自己按下的状态，不能反过来禁止用户输入。
            InputSource::Local => {
                if !self.focus_owned {
                    return Err(ConsoleError::input(
                        InputFail::FocusLost,
                        false,
                        "console window does not own the focus",
                    ));
                }
            }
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

    /// 窗口失焦：立即停止本地输入，恢复后必须重新截图。
    ///
    /// AI 持权时只清焦点、不丢帧绑定：失去焦点是窗口事件，AI 没有窗口，
    /// 把它的绑定一起作废会让一次普通的 Alt+Tab 把 AI 的拖拽打断。
    pub fn focus_lost(&mut self) {
        self.focus_owned = false;
        if !self.ai_authority {
            self.binding = None;
        }
    }

    /// 用户接管键鼠：粘性标志，必须由用户显式解除；同时收回 AI 写入权并丢弃帧绑定。
    ///
    /// 为什么**不**丢帧绑定：接管通常由用户自己的第一个键/点击触发，那一下必须还能落地。
    /// 旧坐标对 AI 无意义，因为 AI 已经被 `taken_over` 拦住；而交回控制权时（
    /// [`Self::release_takeover`]）才丢掉绑定，强迫 AI 重新截图取权。
    pub fn takeover(&mut self) {
        self.taken_over = true;
        self.ai_authority = false;
    }

    /// 用户交回控制权。清掉帧绑定，要求重新截图后再输入（AI 不能拿接管前的画面继续）。
    pub fn release_takeover(&mut self) {
        self.taken_over = false;
        self.binding = None;
    }

    /// 授予 AI 写入权。用户已接管时拒绝——接管是粘性停止，不能靠重新申请绕过。
    pub fn grant_ai_authority(&mut self) -> bool {
        if self.taken_over {
            return false;
        }
        self.ai_authority = true;
        true
    }

    /// 收回 AI 写入权。返回之前是否持有。
    pub fn revoke_ai_authority(&mut self) -> bool {
        std::mem::replace(&mut self.ai_authority, false)
    }

    /// 切换到新会话（重绑）。焦点、帧与 AI 写入权都回到未知状态。
    pub fn rebind(&mut self, session: u64) {
        self.session = session;
        self.focus_owned = false;
        self.taken_over = false;
        self.ai_authority = false;
        self.binding = None;
    }

    /// 会话断开：停止输入但保留"曾经按住什么"的账本（由后端负责补偿释放）。
    pub fn session_lost(&mut self) {
        self.focus_owned = false;
        self.ai_authority = false;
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
            gate.check(InputSource::Local, marker(1, 1), now)
                .expect_err("no frame")
                .code(),
            "input_no_frame"
        );
        gate.bind_frame(marker(1, 1), now, (1280, 720))
            .expect("bind");
        gate.focus_lost();
        assert_eq!(
            gate.check(InputSource::Local, marker(1, 1), now)
                .expect_err("no focus")
                .code(),
            "input_focus_lost"
        );
        gate.focus_gained();
        gate.bind_frame(marker(1, 1), now, (1280, 720))
            .expect("rebind frame after focus loss");
        let binding = gate
            .check(InputSource::Local, marker(1, 1), now)
            .expect("allowed");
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
        assert!(gate.check(InputSource::Local, marker(1, 2), now).is_ok());
        let later = now + Duration::from_millis(101);
        let err = gate
            .check(InputSource::Local, marker(1, 2), later)
            .expect_err("stale");
        assert_eq!(err.code(), "input_stale_frame");
    }

    /// 用户接管是粘性停止：AI 即使重新申请也拿不到写入权，本地输入仍然可用。
    #[test]
    fn takeover_is_sticky_for_ai_but_not_for_the_local_user() {
        let now = Instant::now();
        let mut gate = InputGate::new(1, Duration::from_secs(5));
        gate.focus_gained();
        gate.bind_frame(marker(1, 1), now, (1024, 768))
            .expect("bind");
        assert!(gate.grant_ai_authority());
        assert!(gate.check(InputSource::Ai, marker(1, 1), now).is_ok());
        gate.takeover();
        assert!(gate.is_taken_over());
        assert!(!gate.ai_authority(), "takeover must revoke AI authority");
        assert!(
            !gate.grant_ai_authority(),
            "AI must not re-grant itself while the user holds control"
        );
        assert_eq!(
            gate.check(InputSource::Ai, marker(1, 1), now)
                .expect_err("taken")
                .code(),
            "input_taken_over"
        );
        // 触发接管的那一下本地输入必须还能落地：否则用户第一次按键就丢了。
        assert!(
            gate.check(InputSource::Local, marker(1, 1), now).is_ok(),
            "the user's own input must keep working after taking over"
        );

        gate.release_takeover();
        assert!(!gate.is_taken_over());
        assert!(gate.grant_ai_authority(), "resume hands control back");
        // 交回控制权丢掉绑定：AI 必须重新截图，不能沿用接管前的画面。
        assert_eq!(
            gate.check(InputSource::Ai, marker(1, 1), now)
                .expect_err("binding dropped")
                .code(),
            "input_no_frame"
        );
        gate.bind_frame(marker(1, 3), now, (1024, 768))
            .expect("rebind");
        assert!(gate.check(InputSource::Ai, marker(1, 3), now).is_ok());
    }

    /// AI 不能靠焦点获得写入权：没有授权时即使窗口有焦点，AI 输入也被拒绝。
    #[test]
    fn ai_authority_is_not_focus() {
        let now = Instant::now();
        let mut gate = InputGate::new(1, Duration::from_secs(5));
        gate.focus_gained();
        gate.bind_frame(marker(1, 1), now, (800, 600))
            .expect("bind");
        assert_eq!(
            gate.check(InputSource::Ai, marker(1, 1), now)
                .expect_err("no authority")
                .code(),
            "input_no_write_authority"
        );
        // 反过来：AI 有授权时也不需要（也拿不到）窗口焦点。
        assert!(gate.grant_ai_authority());
        gate.focus_lost();
        gate.bind_frame(marker(1, 2), now, (800, 600))
            .expect("rebind");
        assert!(
            gate.check(InputSource::Ai, marker(1, 2), now).is_ok(),
            "AI input does not depend on window focus"
        );
        assert_eq!(
            gate.check(InputSource::Local, marker(1, 2), now)
                .expect_err("no focus")
                .code(),
            "input_focus_lost",
            "the local window still needs focus"
        );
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
            gate.check(InputSource::Local, marker(1, 4), now)
                .expect_err("no frame")
                .code(),
            "input_no_frame"
        );
    }

    /// 重绑后旧会话的帧一律拒绝，且焦点、AI 写入权都回到未知（失败方向是关）。
    #[test]
    fn rebind_invalidates_old_session_frames() {
        let now = Instant::now();
        let mut gate = InputGate::new(1, Duration::from_secs(5));
        gate.focus_gained();
        assert!(gate.grant_ai_authority());
        gate.bind_frame(marker(1, 1), now, (800, 600))
            .expect("bind");
        gate.rebind(2);
        assert_eq!(gate.session(), 2);
        assert!(!gate.focus_owned());
        assert!(!gate.ai_authority());
        assert!(gate.binding().is_none());
        // 重绑后焦点未知：先报失焦，避免把"还没聚焦"误报成"帧过期"。
        assert_eq!(
            gate.check(InputSource::Local, marker(1, 1), now)
                .expect_err("no focus")
                .code(),
            "input_focus_lost"
        );
        gate.focus_gained();
        let err = gate
            .check(InputSource::Local, marker(1, 1), now)
            .expect_err("old session");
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
            gate.check(InputSource::Local, marker(7, 2), now)
                .expect_err("old frame")
                .code(),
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
