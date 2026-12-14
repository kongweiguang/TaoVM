// @author kongweiguang

//! Machine lifecycle state.
//!
//! The state machine is explicit because TaoVM must never equate "the process
//! exists" with "the guest is running". `Unknown` exists specifically for the
//! window after a client restart, when a persisted session may still be alive
//! but no engine observation has confirmed it yet.

use crate::{
    error::{DomainError, DomainResult, ErrorCode},
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Observability state of one machine.
///
/// `Starting`, `Pausing`, `Resuming` and `Stopping` are *intent* states owned by
/// the application; the engine only reports `Running`, `Paused`, `Stopped` or
/// `Crashed`. `Unknown` is produced by recovery and must be reconciled by an
/// engine observation before any control action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LifecycleState {
    Stopped,
    Starting,
    Running,
    Pausing,
    Paused,
    Resuming,
    Stopping,
    Unknown,
    Crashed,
}

impl LifecycleState {
    /// Active means the machine may hold resources. `Unknown` is included because
    /// a client restart does not stop the engine; dangerous changes must wait for
    /// an observation even when the state is not yet confirmed.
    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::Starting
                | Self::Running
                | Self::Pausing
                | Self::Paused
                | Self::Resuming
                | Self::Stopping
                | Self::Unknown
        )
    }

    /// Settled states can be started directly (after a runtime lock exists).
    pub const fn is_settled(self) -> bool {
        matches!(self, Self::Stopped | Self::Crashed)
    }

    /// `Unknown` is neither active nor settled: start must observe first, which
    /// is what prevents a restarted client from starting a second engine process
    /// for a machine that is already running.
    pub const fn needs_observation(self) -> bool {
        matches!(self, Self::Unknown)
    }

    /// Intent states owned by an in-flight use case (start/pause/resume/stop).
    ///
    /// These are neither "ended" (`is_settled`) nor "unconfirmed" (`Unknown`):
    /// an independent observation must not overwrite them, and recovery may only
    /// release them once the engine is no longer executing. Keeping the predicate
    /// here avoids each caller re-deriving the set differently.
    pub const fn is_intent(self) -> bool {
        matches!(
            self,
            Self::Starting | Self::Pausing | Self::Resuming | Self::Stopping
        )
    }

    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Stopped => "已关机",
            Self::Starting => "正在启动",
            Self::Running => "运行中",
            Self::Pausing => "正在暂停",
            Self::Paused => "已暂停",
            Self::Resuming => "正在继续",
            Self::Stopping => "正在关机",
            Self::Unknown => "状态待确认",
            Self::Crashed => "异常退出",
        }
    }

    /// 稳定的持久化与日志文本；未知值不会被接受。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "STOPPED",
            Self::Starting => "STARTING",
            Self::Running => "RUNNING",
            Self::Pausing => "PAUSING",
            Self::Paused => "PAUSED",
            Self::Resuming => "RESUMING",
            Self::Stopping => "STOPPING",
            Self::Unknown => "UNKNOWN",
            Self::Crashed => "CRASHED",
        }
    }

    /// The transition table is data, not scattered `match` arms in callers, so
    /// tests can enumerate every pair and reviewers can see the whole graph.
    pub fn transition_allowed(from: Self, to: Self) -> bool {
        use LifecycleState::{
            Crashed, Paused, Pausing, Resuming, Running, Starting, Stopped, Stopping, Unknown,
        };
        match (from, to) {
            // Observations repeat; accepting the same state refreshes `since`.
            _ if from == to => true,
            (Stopped, Starting)
            | (Starting, Running | Stopped | Crashed | Unknown)
            | (Running, Pausing | Paused | Stopping | Stopped | Crashed | Unknown)
            | (Pausing, Paused | Running | Stopping | Stopped | Crashed | Unknown)
            | (Paused, Resuming | Running | Stopping | Stopped | Crashed | Unknown)
            | (Resuming, Running | Paused | Stopping | Stopped | Crashed | Unknown)
            | (Stopping, Stopped | Running | Crashed | Unknown)
            | (Unknown, Running | Paused | Stopped | Crashed)
            | (Crashed, Starting | Stopped) => true,
            _ => false,
        }
    }

    /// 在状态迁移前统一拒绝非法边，避免调用方各自判断。
    pub fn ensure_transition(from: Self, to: Self) -> DomainResult<()> {
        if Self::transition_allowed(from, to) {
            return Ok(());
        }
        Err(DomainError::new(
            ErrorCode::InvalidTransition,
            format!("虚拟机状态不能从「{}」变为「{}」", from.label(), to.label()),
        )
        .with_hint("先确认当前实机状态，再执行允许的操作"))
    }
}

impl fmt::Display for LifecycleState {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// Last observed state plus when and why it was recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedState {
    state: LifecycleState,
    since: Timestamp,
    detail: Option<String>,
}

impl ObservedState {
    /// A newly created machine has never run, so `Stopped` is factual rather
    /// than an assumption about a backend.
    pub fn new(state: LifecycleState, now: Timestamp) -> Self {
        Self {
            state,
            since: now,
            detail: None,
        }
    }

    /// 附加引擎观测细节，供诊断显示而不影响状态判定。
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// 只读生命周期状态；迁移只能经过状态机。
    pub fn state(&self) -> LifecycleState {
        self.state
    }

    /// 状态进入时间；重复观测会刷新该时间。
    pub fn since(&self) -> Timestamp {
        self.since
    }

    /// 只读诊断细节；不参与状态判定。
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    /// Replace the value only when the state machine allows it. Repeating the
    /// same state refreshes the timestamp, which keeps "since" meaningful for
    /// long-running sessions.
    pub fn set(
        &mut self,
        next: LifecycleState,
        now: Timestamp,
        detail: Option<String>,
    ) -> DomainResult<()> {
        LifecycleState::ensure_transition(self.state, next)?;
        self.state = next;
        self.since = now;
        self.detail = detail;
        Ok(())
    }

    /// Restart recovery rewinds to `Unknown` from any active state. Doing it
    /// through the table keeps recovery from inventing a state the engine never
    /// reported.
    pub fn mark_unknown(&mut self, now: Timestamp, reason: String) -> DomainResult<()> {
        self.set(LifecycleState::Unknown, now, Some(reason))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use LifecycleState::*;

    /// Recovery is only honest if a client restart cannot claim a machine is
    /// running or stopped without a fresh engine observation.
    #[test]
    fn active_states_can_be_rewound_to_unknown() {
        for state in [Starting, Running, Pausing, Paused, Resuming, Stopping] {
            assert!(
                LifecycleState::transition_allowed(state, Unknown),
                "{state:?} -> UNKNOWN"
            );
        }
    }

    /// A stale UI must not jump from Stopped straight to Running; the engine
    /// confirmation path must pass through Starting/Resuming.
    #[test]
    fn stopped_cannot_jump_to_running() {
        assert!(!LifecycleState::transition_allowed(Stopped, Running));
        let mut observed = ObservedState::new(Stopped, Timestamp::from_millis(1));
        let error = observed
            .set(Running, Timestamp::from_millis(2), None)
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidTransition);
        assert_eq!(observed.state(), Stopped);
    }

    /// Unknown must be reconciled before start; otherwise a reopened client
    /// could launch a second engine for a still-running machine.
    #[test]
    fn unknown_must_be_observed_before_start() {
        assert!(!LifecycleState::transition_allowed(Unknown, Starting));
        assert!(Unknown.needs_observation());
        assert!(Unknown.is_active());
        assert!(!Unknown.is_settled());
    }

    /// 意图、已结束与待确认是三个互斥的集合：恢复入口只能释放意图态，
    /// 不能把正在执行的意图当成已结束，也不能把待确认当成回退。
    #[test]
    fn intent_ended_and_unconfirmed_are_disjoint() {
        for state in [Starting, Pausing, Resuming, Stopping] {
            assert!(state.is_intent(), "{state:?}");
            assert!(!state.is_settled(), "{state:?}");
            assert!(!state.needs_observation(), "{state:?}");
        }
        for state in [Stopped, Crashed] {
            assert!(state.is_settled(), "{state:?}");
            assert!(!state.is_intent(), "{state:?}");
            assert!(!state.needs_observation(), "{state:?}");
        }
        assert!(Unknown.needs_observation());
        assert!(!Unknown.is_intent());
        assert!(!Unknown.is_settled());
        // Running/Paused 既不是意图也不是待确认；它们只由引擎观测拥有。
        for state in [Running, Paused] {
            assert!(!state.is_intent(), "{state:?}");
            assert!(!state.needs_observation(), "{state:?}");
        }
    }

    /// Repeating an observation is normal and must refresh `since` without
    /// failing the transition check.
    #[test]
    fn repeated_state_refreshes_timestamp() {
        let mut observed = ObservedState::new(Running, Timestamp::from_millis(10));
        observed
            .set(Running, Timestamp::from_millis(20), None)
            .unwrap();
        assert_eq!(observed.since(), Timestamp::from_millis(20));
    }
}
