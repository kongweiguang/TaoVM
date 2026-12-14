// @author kongweiguang
//! Windows / macOS 的真实文本剪贴板适配。

use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};

use taovm_transfer_session::{ClipboardReadiness, SinkError, TextClipboardIo};

/// 真实系统文本剪贴板。
///
/// 只做 UTF-8 纯文本的读写。构造失败或运行中遇到“不支持”错误时标记为不可用；
/// 临时占用（另一个程序正持有剪贴板）只返回可重试错误，不改变就绪状态。
pub struct PlatformTextClipboard {
    clipboard: Option<arboard::Clipboard>,
    readiness: AtomicU8,
}

impl PlatformTextClipboard {
    /// 打开系统剪贴板；不读取、不写入手内容。
    ///
    /// macOS 在 LaunchAgent/无图形会话下可能拿不到 `NSPasteboard`，此时直接
    /// 返回未就绪，不会退化成文件或空操作。Windows 的 `Clipboard::new()` 只
    /// 建立句柄，实际打开失败会发生在第一次操作。
    pub fn new() -> Self {
        match arboard::Clipboard::new() {
            Ok(clipboard) => Self {
                clipboard: Some(clipboard),
                readiness: AtomicU8::new(readiness_code(ClipboardReadiness::Ready)),
            },
            Err(error) => {
                let readiness = readiness_for_error(&error);
                Self {
                    clipboard: None,
                    readiness: AtomicU8::new(readiness_code(readiness)),
                }
            }
        }
    }

    /// 当前就绪状态；每次查询重新探测系统权限/会话，不缓存一次性的 Ready。
    ///
    /// 测试构建不执行真实探测，避免开发测试打开系统剪贴板；生产构建在
    /// Windows 上用 OpenClipboard/CloseClipboard 做无内容探测，在 macOS 上
    /// 重新构造 NSPasteboard 句柄。
    pub fn state(&self) -> ClipboardReadiness {
        let stored = readiness_from_code(self.readiness.load(Ordering::Relaxed));
        if stored != ClipboardReadiness::Ready {
            return stored;
        }
        #[cfg(test)]
        {
            stored
        }
        #[cfg(not(test))]
        {
            probe_readiness()
        }
    }

    /// 记录不可用；只由真实平台错误调用。
    fn mark(&self, readiness: ClipboardReadiness) {
        self.readiness
            .store(readiness_code(readiness), Ordering::Relaxed);
    }

    /// 把 arboard 错误映射成稳定原因码；正文与系统消息都不进入错误。
    fn sink_error(&self, error: arboard::Error) -> SinkError {
        match error {
            arboard::Error::ClipboardOccupied => SinkError::new("clipboard_busy"),
            arboard::Error::ClipboardNotSupported => {
                self.mark(ClipboardReadiness::AdapterUnavailable);
                SinkError::new("clipboard_unavailable")
            }
            arboard::Error::ContentNotAvailable => SinkError::new("clipboard_empty"),
            arboard::Error::ConversionFailure => SinkError::new("clipboard_conversion_failed"),
            _ => {
                // 未知错误不能当成“已授权”；标成需要权限，避免继续读写。
                self.mark(ClipboardReadiness::PermissionRequired);
                SinkError::new("clipboard_permission_required")
            }
        }
    }
}

impl Default for PlatformTextClipboard {
    /// 默认打开系统剪贴板。
    fn default() -> Self {
        Self::new()
    }
}

impl TextClipboardIo for PlatformTextClipboard {
    /// 写入纯文本；未就绪时不尝试打开系统剪贴板。
    fn write_text(&mut self, text: &str) -> Result<(), SinkError> {
        if self.state() != ClipboardReadiness::Ready {
            return Err(SinkError::new(self.state().code()));
        }
        let Some(clipboard) = self.clipboard.as_mut() else {
            return Err(SinkError::new("clipboard_unavailable"));
        };
        clipboard
            .set_text(text)
            .map_err(|error| self.sink_error(error))
    }

    /// 读取纯文本；没有文本/类型不匹配返回 `None`，不把空剪贴板当错误。
    fn read_text(&mut self) -> Result<Option<String>, SinkError> {
        if self.state() != ClipboardReadiness::Ready {
            return Err(SinkError::new(self.state().code()));
        }
        let Some(clipboard) = self.clipboard.as_mut() else {
            return Err(SinkError::new("clipboard_unavailable"));
        };
        match clipboard.get_text() {
            Ok(text) => Ok(Some(text)),
            Err(arboard::Error::ContentNotAvailable) => Ok(None),
            Err(error) => Err(self.sink_error(error)),
        }
    }

    /// 返回构造时或最近一次错误更新后的就绪状态。
    fn readiness(&self) -> ClipboardReadiness {
        self.state()
    }
}

impl fmt::Debug for PlatformTextClipboard {
    /// 不输出正文；只说明是否持有平台句柄与当前就绪状态。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PlatformTextClipboard")
            .field("opened", &self.clipboard.is_some())
            .field("readiness", &self.state())
            .finish()
    }
}

/// 无内容探测平台是否仍允许取得剪贴板。
///
/// Windows 只打开/关闭剪贴板，不读取正文；失败按权限/占用处理。macOS 重新
/// 构造 `NSPasteboard` 句柄，失败时按平台错误分类。
#[cfg(all(not(test), windows))]
fn probe_readiness() -> ClipboardReadiness {
    match clipboard_win::with_clipboard(|| {}) {
        Ok(()) => ClipboardReadiness::Ready,
        Err(_) => ClipboardReadiness::Busy,
    }
}

/// macOS 没有可查询的剪贴板 TCC 权限；重新构造句柄是当前能做的无内容探测。
#[cfg(all(not(test), target_os = "macos"))]
fn probe_readiness() -> ClipboardReadiness {
    match arboard::Clipboard::new() {
        Ok(_) => ClipboardReadiness::Ready,
        Err(error) => readiness_for_error(&error),
    }
}

/// 构造失败时的就绪分类。
fn readiness_for_error(error: &arboard::Error) -> ClipboardReadiness {
    match error {
        arboard::Error::ClipboardNotSupported => ClipboardReadiness::AdapterUnavailable,
        // 构造阶段被占用只说明暂时无法取得剪贴板，不是权限撤销；
        // 调用方按 busy 重试，不取消 pending。
        arboard::Error::ClipboardOccupied => ClipboardReadiness::Busy,
        _ => ClipboardReadiness::PermissionRequired,
    }
}

/// 就绪状态 → 原子存储值；只用于本文件的内部编码。
fn readiness_code(readiness: ClipboardReadiness) -> u8 {
    match readiness {
        ClipboardReadiness::Ready => 0,
        ClipboardReadiness::PermissionRequired => 1,
        ClipboardReadiness::AdapterUnavailable => 2,
        ClipboardReadiness::Busy => 3,
    }
}

/// 原子存储值 → 就绪状态。
fn readiness_from_code(code: u8) -> ClipboardReadiness {
    match code {
        0 => ClipboardReadiness::Ready,
        1 => ClipboardReadiness::PermissionRequired,
        2 => ClipboardReadiness::AdapterUnavailable,
        _ => ClipboardReadiness::Busy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 平台错误必须 fail closed：不支持→不可用，未知→需要权限，不报告就绪。
    #[test]
    fn platform_errors_are_never_reported_as_ready() {
        assert_eq!(
            readiness_for_error(&arboard::Error::ClipboardNotSupported),
            ClipboardReadiness::AdapterUnavailable
        );
        assert_eq!(
            readiness_for_error(&arboard::Error::ClipboardOccupied),
            ClipboardReadiness::Busy
        );
        assert_eq!(
            readiness_for_error(&arboard::Error::ConversionFailure),
            ClipboardReadiness::PermissionRequired
        );
    }

    /// 没有平台句柄时读写都必须失败，不能退化成内存或空操作。
    #[test]
    fn missing_platform_handle_fails_closed() {
        let mut adapter = PlatformTextClipboard {
            clipboard: None,
            readiness: AtomicU8::new(readiness_code(ClipboardReadiness::Ready)),
        };
        assert!(adapter.write_text("不会写入").is_err());
        assert!(adapter.read_text().is_err());
    }

    /// 运行中未知错误会把状态降为需要权限，后续读写被拒绝。
    #[test]
    fn unknown_runtime_error_stops_future_access() {
        let adapter = PlatformTextClipboard {
            clipboard: None,
            readiness: AtomicU8::new(readiness_code(ClipboardReadiness::Ready)),
        };
        let error = adapter.sink_error(arboard::Error::Unknown {
            description: "test".into(),
        });
        assert_eq!(error.reason(), "clipboard_permission_required");
        assert_eq!(adapter.readiness(), ClipboardReadiness::PermissionRequired);
    }
}
