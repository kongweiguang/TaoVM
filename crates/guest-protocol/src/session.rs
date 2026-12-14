// @author kongweiguang
//! 连接阶段、心跳策略、通道策略与重试退避。
//!
//! 阶段机只允许单向推进，防止「已关闭」的连接被重新标记为活跃；任何非法
//! 转换都返回协议错误，而不是静默纠正。心跳与重试参数有上下界，避免把
//! 等待时间设成 0 或极大值导致忙等或断线感知过慢。

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{ProtocolError, ProtocolResult};
use crate::pairing::PairingPolicy;

/// 连接阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// 未连接。
    Disconnected,
    /// TCP 已连接，尚未完成 TLS。
    TcpConnected,
    /// TLS 已完成，身份已校验。
    SecureChannel,
    /// 版本与能力已协商。
    Negotiated,
    /// 会话可收发心跳与关闭帧。
    Active,
    /// 正在关闭。
    Closing,
    /// 已正常关闭。
    Closed,
    /// 失败终止。
    Failed,
}

/// 阶段跟踪器。
#[derive(Debug, Clone)]
pub struct PhaseTracker {
    phase: Phase,
}

impl PhaseTracker {
    /// 从「未连接」开始。
    pub fn new() -> Self {
        Self {
            phase: Phase::Disconnected,
        }
    }

    /// 当前阶段。
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// 推进到下一阶段。
    ///
    /// 失败与关闭可以从任意非终态进入；正常阶段必须按固定顺序推进。
    /// 这样网络错误不必伪造一个「活跃」状态，同时防止状态倒退。
    pub fn transition(&mut self, next: Phase) -> ProtocolResult<()> {
        let allowed = match (self.phase, next) {
            (Phase::Disconnected, Phase::TcpConnected) => true,
            (Phase::TcpConnected, Phase::SecureChannel) => true,
            (Phase::SecureChannel, Phase::Negotiated) => true,
            (Phase::Negotiated, Phase::Active) => true,
            (Phase::Negotiated, Phase::Closing) => true,
            (Phase::Active, Phase::Closing) => true,
            (Phase::Closing, Phase::Closed) => true,
            (current, Phase::Failed) if !matches!(current, Phase::Closed | Phase::Failed) => true,
            (
                Phase::TcpConnected | Phase::SecureChannel | Phase::Negotiated | Phase::Active,
                Phase::Closed,
            ) => true,
            _ => false,
        };
        if !allowed {
            return Err(ProtocolError::ProtocolViolation {
                reason: "illegal connection phase transition",
            });
        }
        self.phase = next;
        Ok(())
    }
}

impl Default for PhaseTracker {
    /// 默认从未连接开始。
    fn default() -> Self {
        Self::new()
    }
}

/// 心跳策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartbeatPolicy {
    /// 发送间隔。
    pub interval: Duration,
    /// 静默超时。
    pub timeout: Duration,
}

impl HeartbeatPolicy {
    /// 默认 5 秒间隔、15 秒超时：足够覆盖普通调度抖动，又能在秒级发现断线。
    pub const DEFAULT: Self = Self {
        interval: Duration::from_secs(5),
        timeout: Duration::from_secs(15),
    };

    /// 以毫秒构造并校验边界。
    pub fn from_millis(interval_ms: u64, timeout_ms: u64) -> ProtocolResult<Self> {
        let policy = Self {
            interval: Duration::from_millis(interval_ms),
            timeout: Duration::from_millis(timeout_ms),
        };
        policy.validate()?;
        Ok(policy)
    }

    /// 校验间隔与超时。
    ///
    /// 下限 50ms 避免忙等；上限 5 分钟避免「永远察觉不到断线」的配置。
    pub fn validate(&self) -> ProtocolResult<()> {
        if self.interval < Duration::from_millis(50) || self.interval > Duration::from_secs(60) {
            return Err(ProtocolError::InvalidInput {
                reason: "heartbeat interval out of range",
            });
        }
        if self.timeout <= self.interval || self.timeout > Duration::from_secs(300) {
            return Err(ProtocolError::InvalidInput {
                reason: "heartbeat timeout out of range",
            });
        }
        Ok(())
    }

    /// 间隔毫秒数。
    pub fn interval_ms(&self) -> u64 {
        crate::pairing::duration_ms(self.interval)
    }

    /// 超时毫秒数。
    pub fn timeout_ms(&self) -> u64 {
        crate::pairing::duration_ms(self.timeout)
    }

    /// 单次阻塞读取的切片长度。
    ///
    /// 取超时的四分之一并封顶 500ms：切片足够短，才能在静默期按截止时间
    /// 主动断开；又不至于把套接字读超时设得过小造成频繁唤醒。
    pub fn poll_slice(&self) -> Duration {
        let quarter = self.timeout / 4;
        quarter
            .min(Duration::from_millis(500))
            .max(Duration::from_millis(20))
    }
}

/// 通道策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelPolicy {
    /// 心跳。
    pub heartbeat: HeartbeatPolicy,
    /// TLS 握手期限。
    pub handshake_timeout: Duration,
    /// 首帧与协议阶段读取期限。
    pub frame_timeout: Duration,
    /// 配对窗口策略。
    pub pairing: PairingPolicy,
    /// 同时处理的连接上限；超过时以 `busy` 拒绝，避免无界并发。
    pub max_concurrent_connections: usize,
}

impl ChannelPolicy {
    /// 默认策略。
    pub const DEFAULT: Self = Self {
        heartbeat: HeartbeatPolicy::DEFAULT,
        handshake_timeout: Duration::from_secs(10),
        frame_timeout: Duration::from_secs(10),
        pairing: PairingPolicy {
            ttl: Duration::from_secs(180),
            max_attempts: 5,
        },
        max_concurrent_connections: 4,
    };

    /// 校验所有时间参数与并发上限，避免零值造成忙等或永不到期。
    pub fn validate(&self) -> ProtocolResult<()> {
        self.heartbeat.validate()?;
        if self.handshake_timeout.is_zero() || self.frame_timeout.is_zero() {
            return Err(ProtocolError::InvalidInput {
                reason: "channel timeouts must be positive",
            });
        }
        if self.pairing.ttl.is_zero() || self.pairing.max_attempts == 0 {
            return Err(ProtocolError::InvalidInput {
                reason: "pairing policy must allow at least one attempt",
            });
        }
        if !(1..=64).contains(&self.max_concurrent_connections) {
            return Err(ProtocolError::InvalidInput {
                reason: "max concurrent connections out of range",
            });
        }
        Ok(())
    }
}

impl Default for ChannelPolicy {
    /// 默认策略。
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// 重连退避策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// 最多尝试次数（含首次）。
    pub max_attempts: u32,
    /// 首次退避。
    pub initial_delay: Duration,
    /// 退避上限。
    pub max_delay: Duration,
}

impl RetryPolicy {
    /// 默认 3 次尝试、200ms 起、2s 封顶。
    pub const DEFAULT: Self = Self {
        max_attempts: 3,
        initial_delay: Duration::from_millis(200),
        max_delay: Duration::from_secs(2),
    };

    /// 第 `attempt` 次失败后的退避时间（attempt 从 1 开始）。
    ///
    /// 指数增长并封顶，避免断线时形成重连风暴；乘法使用饱和运算，
    /// 大 attempt 不会溢出。
    pub fn delay(&self, attempt: u32) -> Duration {
        let shift = attempt.saturating_sub(1).min(16);
        let factor = 1u32 << shift;
        self.initial_delay
            .saturating_mul(factor)
            .min(self.max_delay)
    }

    /// 是否还能重试。
    pub fn allows(&self, attempt: u32) -> bool {
        attempt < self.max_attempts
    }
}

impl Default for RetryPolicy {
    /// 默认退避。
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 正常路径按顺序推进到活跃。
    #[test]
    fn happy_path_transitions() {
        let mut tracker = PhaseTracker::new();
        for phase in [
            Phase::TcpConnected,
            Phase::SecureChannel,
            Phase::Negotiated,
            Phase::Active,
            Phase::Closing,
            Phase::Closed,
        ] {
            tracker.transition(phase).unwrap();
        }
        assert_eq!(tracker.phase(), Phase::Closed);
    }

    /// 已关闭连接不能被重新标记为活跃或再次失败。
    #[test]
    fn closed_is_terminal() {
        let mut tracker = PhaseTracker::new();
        tracker.transition(Phase::TcpConnected).unwrap();
        tracker.transition(Phase::Closed).unwrap();
        assert!(tracker.transition(Phase::Active).is_err());
        assert!(tracker.transition(Phase::Failed).is_err());
        assert!(tracker.transition(Phase::Closed).is_err());
    }

    /// 跳过 TLS 直接活跃属于非法推进。
    #[test]
    fn cannot_skip_secure_channel() {
        let mut tracker = PhaseTracker::new();
        tracker.transition(Phase::TcpConnected).unwrap();
        assert!(tracker.transition(Phase::Active).is_err());
    }

    /// 心跳边界：间隔必须小于超时，且不能为零。
    #[test]
    fn heartbeat_bounds_are_enforced() {
        assert!(HeartbeatPolicy::from_millis(1000, 3000).is_ok());
        assert!(HeartbeatPolicy::from_millis(0, 3000).is_err());
        assert!(HeartbeatPolicy::from_millis(3000, 1000).is_err());
        assert!(HeartbeatPolicy::from_millis(1000, 301_000).is_err());
    }

    /// 退避指数增长并封顶，attempt 很大时也不溢出。
    #[test]
    fn retry_backoff_is_bounded() {
        let policy = RetryPolicy::DEFAULT;
        assert_eq!(policy.delay(1), Duration::from_millis(200));
        assert_eq!(policy.delay(2), Duration::from_millis(400));
        assert_eq!(policy.delay(10), Duration::from_secs(2));
        assert_eq!(policy.delay(u32::MAX), Duration::from_secs(2));
        assert!(policy.allows(2));
        assert!(!policy.allows(3));
    }
}
