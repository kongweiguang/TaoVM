// @author kongweiguang

//! 探测入口的致命错误。
//!
//! 取舍：单个分区查询失败写进报告的三态结果，只有“整个探测无法继续”的情况才
//! 返回错误。这样 UI 可以展示部分结果，而取消、总超时和非法参数不会被伪装成
//! 某台机器“不可用”。

use std::error::Error;
use std::fmt;
use std::io;
use std::time::Duration;

/// 探测入口错误。
#[derive(Debug)]
pub enum ProbeError {
    /// 调用方通过 [`crate::CancelToken`] 请求取消。
    Cancelled,
    /// 整体超时。`stage` 是当时正在执行的阶段，便于定位慢点。
    TimedOut {
        stage: &'static str,
        timeout: Duration,
    },
    /// 参数无法规范化，例如空路径或当前目录不可读。
    InvalidOptions(String),
    /// 读取当前目录等入口级 I/O 失败；分区 I/O 失败通常降级为 `Unknown`。
    Io {
        stage: &'static str,
        source: io::Error,
    },
}

impl fmt::Display for ProbeError {
    /// 错误文本直接给 CLI/日志使用，包含阶段和超时秒数，便于复跑定位。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("宿主探测已取消"),
            Self::TimedOut { stage, timeout } => write!(
                formatter,
                "宿主探测在阶段“{stage}”超时（{} 秒）",
                timeout.as_secs_f64()
            ),
            Self::InvalidOptions(message) => write!(formatter, "宿主探测参数无效: {message}"),
            Self::Io { stage, source } => {
                write!(formatter, "宿主探测在阶段“{stage}”读取失败: {source}")
            }
        }
    }
}

impl Error for ProbeError {
    /// 只暴露入口级 I/O 的底层错误；其他错误本身已包含足够上下文。
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Cancelled | Self::TimedOut { .. } | Self::InvalidOptions(_) => None,
        }
    }
}
