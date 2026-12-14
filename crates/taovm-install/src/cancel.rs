// @author kongweiguang
//!
//! 适配器统一取消令牌。
//!
//! 为什么需要桥接：镜像哈希/介质校验使用 `taovm-images` 的取消令牌，QMP 帧等待
//! 使用 `taovm-stambha` 的取消令牌，两者是独立类型且没有共享标志的构造入口。
//! 本类型同时持有两者，`cancel()` 一次设置两边；调用方只需要传递一个值。
//!
//! 约束：取消只表示“请求停止”，不代表进程已经停止。状态机仍要求先按句柄停止
//! QEMU、再调用 `on_process_exit`，才能把阶段写成 Stopped/Retry。

/// 同时驱动镜像层与 QMP 层的取消令牌。克隆共享同一份状态。
#[derive(Debug, Clone, Default)]
pub struct InstallCancelToken {
    images: taovm_images::CancelToken,
    qemu: taovm_stambha::CancelToken,
}

impl InstallCancelToken {
    /// 新建未取消令牌。
    pub fn new() -> Self {
        Self::default()
    }

    /// 从应用层取消标志构造：镜像哈希与 QMP 等待共享同一原子量。
    ///
    /// 为什么用标志而不是直接依赖应用层类型：本 crate 不得依赖
    /// `taovm-application`（架构门禁锁定依赖方向），而两个底层令牌都已经有
    /// “只观察外部标志”的构造入口。
    pub fn from_shared_flag(flag: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Self {
        Self {
            images: taovm_images::CancelToken::from_flag(flag.clone()),
            qemu: taovm_stambha::CancelToken::from_flag(flag),
        }
    }

    /// 请求取消。可重复调用；第一次之后两边都保持已取消。
    pub fn cancel(&self) {
        self.images.cancel();
        self.qemu.cancel();
    }

    /// 任一层观察到取消都视为取消；避免只取消镜像层时监督循环继续等待。
    pub fn is_cancelled(&self) -> bool {
        self.images.is_cancelled() || self.qemu.is_cancelled()
    }

    /// 镜像哈希/介质校验使用的副本。
    pub(crate) fn images(&self) -> taovm_images::CancelToken {
        self.images.clone()
    }

    /// QMP 帧等待使用的副本。
    pub(crate) fn qemu(&self) -> taovm_stambha::CancelToken {
        self.qemu.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一次 cancel 必须同时覆盖两套令牌，否则 QMP 会在用户停止后继续等满超时。
    #[test]
    fn cancel_covers_both_layers() {
        let token = InstallCancelToken::new();
        assert!(!token.is_cancelled());
        assert!(!token.images().is_cancelled());
        assert!(!token.qemu().is_cancelled());
        token.cancel();
        assert!(token.is_cancelled());
        assert!(token.images().is_cancelled());
        assert!(token.qemu().is_cancelled());
    }
}
