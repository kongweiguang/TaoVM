// @author kongweiguang
//! 未适配平台的明确不可用实现。
//!
//! 不提供文件剪贴板、shell 命令或空操作回退；TaoVM 只支持已验证的平台。

use std::fmt;

use taovm_transfer_session::{ClipboardReadiness, SinkError, TextClipboardIo};

/// 未适配平台上的占位适配器；所有操作明确失败。
pub struct PlatformTextClipboard;

impl PlatformTextClipboard {
    /// 构造失败；不打开任何系统资源。
    pub fn new() -> Self {
        Self
    }
}

impl Default for PlatformTextClipboard {
    /// 默认构造。
    fn default() -> Self {
        Self
    }
}

impl TextClipboardIo for PlatformTextClipboard {
    /// 明确不可用，不写入。
    fn write_text(&mut self, _text: &str) -> Result<(), SinkError> {
        Err(SinkError::new("clipboard_unavailable"))
    }

    /// 明确不可用，不读取。
    fn read_text(&mut self) -> Result<Option<String>, SinkError> {
        Err(SinkError::new("clipboard_unavailable"))
    }

    /// 未适配平台永不报告就绪。
    fn readiness(&self) -> ClipboardReadiness {
        ClipboardReadiness::AdapterUnavailable
    }
}

impl fmt::Debug for PlatformTextClipboard {
    /// 只报告平台不支持。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PlatformTextClipboard")
            .field("readiness", &ClipboardReadiness::AdapterUnavailable)
            .finish()
    }
}
