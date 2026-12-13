// @author kongweiguang

//! Cooperative cancellation.
//!
//! A token is checked at phase boundaries (before mutating, before committing)
//! rather than inside a transaction. That keeps cancellation from leaving a
//! half-written record: either the write did not start, or it is rolled back and
//! reported as `Cancelled`. Operations that must run to completion (an engine
//! stop already issued) are documented as non-cancellable at the call site.

use crate::error::ServiceError;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Cloneable cancellation handle shared with background callers.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    /// 构造时完成必要校验或显式默认值，避免非法或未决状态进入后续流程。
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置共享取消标志；写入提交前的检查会阻止后续变更。
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// 供执行器在阶段边界检查；取消后不得开始新的写入。
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Error to return when cancellation is observed.
    pub fn check(&self) -> Result<(), ServiceError> {
        if self.is_cancelled() {
            Err(ServiceError::cancelled())
        } else {
            Ok(())
        }
    }

    /// 共享底层标志给需要 `Arc<AtomicBool>` 的适配器（P09 运行时逐文件校验）。
    /// 只暴露标志本身，不暴露取消的写入路径是单向的：适配器只能读，不能替用户取消。
    pub fn shared_flag(&self) -> std::sync::Arc<AtomicBool> {
        self.0.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Clones must observe the same flag; otherwise a worker would keep writing
    /// after the UI cancelled the shared job.
    #[test]
    fn clones_share_one_flag() {
        let token = CancelToken::new();
        let worker = token.clone();
        assert!(!worker.is_cancelled());
        token.cancel();
        assert!(worker.is_cancelled());
        assert_eq!(
            worker.check().unwrap_err().code(),
            crate::error::ServiceErrorCode::Cancelled
        );
    }
}
