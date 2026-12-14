// @author kongweiguang
//! 资源上限。
//!
//! 所有上限都有硬上界：配置可以收紧，但不能把内存、帧大小或并发传输放大到
//! 通道无法承载的程度。文本上限与通道单帧 64 KiB 相关，超长文本应改走附件
//! 流，而不是把超大 JSON 塞进一帧。

use crate::error::TransferError;

/// 一次认证会话可使用的资源上限。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferLimits {
    /// 内联纯文本的最大 UTF-8 字节数。
    pub max_clipboard_text_bytes: usize,
    /// 单张剪贴板图片的最大字节数。
    pub max_clipboard_image_bytes: u64,
    /// 剪贴板文件条目的最大数量。
    pub max_clipboard_files: usize,
    /// 剪贴板文件条目的总字节数。
    pub max_clipboard_files_bytes: u64,
    /// 单个挂载文件的最大字节数。
    pub max_file_bytes: u64,
    /// 文件流分块大小；也决定接收端单次分配上限。
    pub chunk_bytes: usize,
    /// 单会话同时待确认的剪贴板内容数量。
    pub max_pending_clipboard_offers: usize,
    /// 单会话同时活跃的收发传输数量。
    pub max_active_transfers: usize,
    /// 单会话剪贴板附件暂存的累计字节上限（含已提交、在途和发送源）。
    pub max_clipboard_staging_bytes: u64,
    /// 单会话剪贴板附件暂存条目上限。
    pub max_clipboard_staging_entries: usize,
    /// 可跨连接恢复的共享文件传输条目上限。
    pub max_recoverable_transfers: usize,
    /// 可跨连接恢复的接收暂存累计字节上限。
    pub max_recoverable_bytes: u64,
    /// 去重账本保留的条目数量。
    pub max_dedup_entries: usize,
    /// 文件名最大字节数。
    pub max_name_bytes: usize,
}

impl Default for TransferLimits {
    /// 默认值覆盖常见文本、16 MiB 图片和 64 个文件条目。
    ///
    /// 文本取 24 KiB，为 JSON 转义与帧头留出余量；图片和文件默认关闭由策略
    /// 控制，这里的上限只在用户显式启用后生效。
    fn default() -> Self {
        Self {
            max_clipboard_text_bytes: 24 * 1024,
            max_clipboard_image_bytes: crate::DEFAULT_MAX_CLIPBOARD_IMAGE_BYTES,
            max_clipboard_files: 64,
            max_clipboard_files_bytes: 64 * 1024 * 1024,
            max_file_bytes: 4 * 1024 * 1024 * 1024,
            chunk_bytes: 16 * 1024,
            max_pending_clipboard_offers: 8,
            max_active_transfers: 4,
            max_clipboard_staging_bytes: 64 * 1024 * 1024,
            max_clipboard_staging_entries: 64,
            max_recoverable_transfers: 8,
            max_recoverable_bytes: 8 * 1024 * 1024 * 1024,
            max_dedup_entries: 256,
            max_name_bytes: 255,
        }
    }
}

impl TransferLimits {
    /// 校验配置边界。
    ///
    /// 上界对应通道与内存预算：文本必须能进单帧，分块经 Base64 后仍要留
    /// 余量，去重账本不能无限增长。下界避免 0 值导致空转或除零。
    pub fn validate(&self) -> Result<(), TransferError> {
        if !(1..=24 * 1024).contains(&self.max_clipboard_text_bytes) {
            return Err(TransferError::LimitExceeded {
                limit: "clipboard_text_bytes",
            });
        }
        if !(1..=64 * 1024 * 1024).contains(&self.max_clipboard_image_bytes) {
            return Err(TransferError::LimitExceeded {
                limit: "clipboard_image_bytes",
            });
        }
        if self.max_clipboard_files > 256 {
            return Err(TransferError::LimitExceeded {
                limit: "clipboard_files",
            });
        }
        if self.max_clipboard_files > 0
            && !(1..=256 * 1024 * 1024).contains(&self.max_clipboard_files_bytes)
        {
            return Err(TransferError::LimitExceeded {
                limit: "clipboard_files_bytes",
            });
        }
        if !(1..=64 * 1024 * 1024 * 1024).contains(&self.max_file_bytes) {
            return Err(TransferError::LimitExceeded {
                limit: "file_bytes",
            });
        }
        if !(4096..=32 * 1024).contains(&self.chunk_bytes) {
            return Err(TransferError::LimitExceeded {
                limit: "chunk_bytes",
            });
        }
        if !(1..=32).contains(&self.max_pending_clipboard_offers) {
            return Err(TransferError::LimitExceeded {
                limit: "pending_clipboard_offers",
            });
        }
        if !(1..=16).contains(&self.max_active_transfers) {
            return Err(TransferError::LimitExceeded {
                limit: "active_transfers",
            });
        }
        if !(1..=256 * 1024 * 1024).contains(&self.max_clipboard_staging_bytes) {
            return Err(TransferError::LimitExceeded {
                limit: "clipboard_staging_bytes",
            });
        }
        if !(1..=256).contains(&self.max_clipboard_staging_entries) {
            return Err(TransferError::LimitExceeded {
                limit: "clipboard_staging_entries",
            });
        }
        if !(1..=32).contains(&self.max_recoverable_transfers) {
            return Err(TransferError::LimitExceeded {
                limit: "recoverable_transfers",
            });
        }
        if !(1..=64 * 1024 * 1024 * 1024).contains(&self.max_recoverable_bytes) {
            return Err(TransferError::LimitExceeded {
                limit: "recoverable_bytes",
            });
        }
        if !(16..=4096).contains(&self.max_dedup_entries) {
            return Err(TransferError::LimitExceeded {
                limit: "dedup_entries",
            });
        }
        if !(1..=255).contains(&self.max_name_bytes) {
            return Err(TransferError::LimitExceeded {
                limit: "name_bytes",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 默认配置是后续测试与集成的基线，必须始终能通过校验。
    #[test]
    fn defaults_are_valid() {
        assert!(TransferLimits::default().validate().is_ok());
    }

    /// 上限不能通过配置绕开：超大文本与超小分块都必须拒绝。
    #[test]
    fn hard_bounds_are_enforced() {
        let limits = TransferLimits {
            max_clipboard_text_bytes: 1024 * 1024,
            ..TransferLimits::default()
        };
        assert!(limits.validate().is_err());
        let limits = TransferLimits {
            chunk_bytes: 0,
            ..TransferLimits::default()
        };
        assert!(limits.validate().is_err());
    }
}
