// @author kongweiguang
//!
//! 无外部时钟依赖的 UTC 时间戳。
//!
//! 状态文件需要同时给人看和给超时逻辑算，所以持久化 Unix 毫秒作为唯一计算依据，
//! RFC3339 字符串只作展示。这样重启后不依赖本地时区，也不引入 chrono/time 依赖。

use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// 状态文件中的时间点。两个字段由构造函数同时生成，禁止单独改其中一个。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timestamp {
    pub unix_ms: i64,
    pub rfc3339: String,
}

impl Timestamp {
    /// 取当前 UTC 时间。系统时钟早于 epoch 时回退到 epoch，避免负时间导致排序异常。
    pub fn now() -> Self {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
            .unwrap_or(0);
        Self::from_unix_ms(ms)
    }

    /// 从 Unix 毫秒构造，保证展示字符串与计算值永远一致。
    pub fn from_unix_ms(unix_ms: i64) -> Self {
        Self {
            unix_ms,
            rfc3339: format_unix_ms(unix_ms),
        }
    }

    /// 返回计算用毫秒，调用方不要解析 `rfc3339`。
    pub const fn unix_ms(&self) -> i64 {
        self.unix_ms
    }
}

impl fmt::Display for Timestamp {
    /// 人类可读输出统一使用 RFC3339，避免不同平台本地化格式。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.rfc3339)
    }
}

/// 计算两个时间点的毫秒差；负值表示 `later` 早于 `earlier`。
pub fn elapsed_ms(later: &Timestamp, earlier: &Timestamp) -> i64 {
    later.unix_ms.saturating_sub(earlier.unix_ms)
}

/// 把 Unix 毫秒格式化为 `YYYY-MM-DDTHH:MM:SS.mmmZ`，不依赖本地时区数据库。
fn format_unix_ms(unix_ms: i64) -> String {
    const MS_PER_DAY: i64 = 86_400_000;
    let days = unix_ms.div_euclid(MS_PER_DAY);
    let ms_of_day = unix_ms.rem_euclid(MS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    let hour = ms_of_day / 3_600_000;
    let minute = (ms_of_day % 3_600_000) / 60_000;
    let second = (ms_of_day % 60_000) / 1_000;
    let millis = ms_of_day % 1_000;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant 的 civil_from_days 算法：把 1970-01-01 起的日数转为公历日期。
/// 这里只处理正年份；运行时时钟不会产生公元前时间，越界时由格式化宽度兜底。
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 验证 epoch 与真实日期，防止手写历法在状态文件名/排序中悄然偏移。
    #[test]
    fn formats_known_utc_instants() {
        assert_eq!(
            Timestamp::from_unix_ms(0).rfc3339,
            "1970-01-01T00:00:00.000Z"
        );
        assert_eq!(
            Timestamp::from_unix_ms(1_767_225_600_000).rfc3339,
            "2026-01-01T00:00:00.000Z"
        );
        assert_eq!(
            Timestamp::from_unix_ms(1_767_225_600_123).rfc3339,
            "2026-01-01T00:00:00.123Z"
        );
    }

    /// 验证负毫秒按欧几里得取余，避免 1969 年时间被格式化成 23:59 的前一天。
    #[test]
    fn formats_pre_epoch_instant() {
        assert_eq!(
            Timestamp::from_unix_ms(-1).rfc3339,
            "1969-12-31T23:59:59.999Z"
        );
    }

    /// 验证时间差使用饱和运算，损坏的极端时间戳不会 panic。
    #[test]
    fn elapsed_is_saturating() {
        let a = Timestamp::from_unix_ms(i64::MIN);
        let b = Timestamp::from_unix_ms(i64::MAX);
        assert_eq!(elapsed_ms(&b, &a), i64::MAX);
    }
}
