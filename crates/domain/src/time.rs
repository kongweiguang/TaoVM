// @author kongweiguang

//! Domain time.
//!
//! The domain never reads the clock: the application passes a `Timestamp` in,
//! so persisted transitions and tests are reproducible. Milliseconds since the
//! Unix epoch are enough for ordering and human display; monotonic durations
//! belong to the caller that owns the process.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Wall-clock instant in Unix milliseconds.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(transparent)]
pub struct Timestamp(i64);

impl Timestamp {
    /// 从持久化或外部时钟构造时间，不在此处校验时钟来源。
    pub const fn from_millis(millis: i64) -> Self {
        Self(millis)
    }

    /// 毫秒值用于排序与持久化，不引入系统时钟依赖。
    pub const fn millis(self) -> i64 {
        self.0
    }

    /// Lease expiry and recovery cut-offs need addition without pulling a full
    /// date-time crate into the domain.
    pub fn saturating_add_millis(self, delta: i64) -> Self {
        Self(self.0.saturating_add(delta))
    }
}

impl fmt::Display for Timestamp {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ordering is the only property persisted code relies on; saturation keeps
    /// a hostile stored value from wrapping around and looking recent.
    #[test]
    fn timestamps_order_and_saturate() {
        assert!(Timestamp::from_millis(1) < Timestamp::from_millis(2));
        assert_eq!(
            Timestamp::from_millis(i64::MAX).saturating_add_millis(10),
            Timestamp::from_millis(i64::MAX)
        );
    }
}
