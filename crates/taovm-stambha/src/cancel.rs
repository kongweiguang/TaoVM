// @author kongweiguang
//! 取消令牌。
//!
//! 为什么不用 `std::thread::JoinHandle` 或信号：探测流程在"等 QMP 帧"这种阻塞点上
//! 必须能被外部打断（用户 Ctrl-C 或测试的 `--cancel-after-ms`）。用一个共享原子标志，
//! 让读取循环以固定小片轮询，就能在不引入 async 运行时、不加依赖的前提下做到 25 ms
//! 级响应，并且取消后的清理仍然走同一条"按句柄 kill + wait"路径。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// 共享取消标志。克隆出的句柄都指向同一份状态。
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// 与产品的取消令牌共享同一原子标志。适配器只能观察取消，不能替用户写入。
    pub fn from_flag(flag: Arc<AtomicBool>) -> Self {
        Self { flag }
    }

    /// 请求取消。可重复调用；第一次之后状态不再变化。
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    /// 在后台线程里按延时自动取消。用于回归测试与"探测最多跑 N 秒"的上限。
    pub fn cancel_after(&self, delay: Duration) {
        let handle = self.clone();
        std::thread::spawn(move || {
            std::thread::sleep(delay);
            handle.cancel();
        });
    }
}

/// 轮询取消标志的间隔。25 ms 足够细，也不会让 CPU 忙等。
pub const CANCEL_POLL: Duration = Duration::from_millis(25);

#[cfg(test)]
mod tests {
    use super::*;

    /// 取消必须能在后台线程触发并被主线程观察到。
    #[test]
    fn background_cancel_is_observable() {
        let token = CancelToken::new();
        assert!(!token.is_cancelled());
        token.cancel_after(Duration::from_millis(20));
        let started = std::time::Instant::now();
        while !token.is_cancelled() && started.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(CANCEL_POLL);
        }
        assert!(token.is_cancelled());
    }
}
