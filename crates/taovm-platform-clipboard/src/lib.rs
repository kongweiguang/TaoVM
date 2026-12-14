// @author kongweiguang
//! 平台剪贴板适配器。
//!
//! 系统交互只在这里出现：上层通过 [`TextClipboardIo`] 读写文本/图片和查询
//! 各自就绪，不直接调用 OS API，也不执行 shell 剪贴板命令。Windows 使用系统
//! 剪贴板（文本与已校验 PNG 图片，经 `arboard`/`image` 安全封装），macOS 的
//! 文本使用 `NSPasteboard`，图片路径未在真实机器验证因此明确报告不可用；
//! 本 crate 不写 unsafe FFI。
//!
//! 测试环境不得实例化 [`PlatformTextClipboard`]：它会真正访问系统剪贴板。
//! 单元测试与回环 TLS 验收必须使用 `taovm_transfer_session::InMemoryTextClipboard`
//! 或其它 fake 适配器。

#![deny(unsafe_code)]

use taovm_transfer_session::SharedTextClipboard;
#[cfg(all(not(test), any(windows, target_os = "macos")))]
use taovm_transfer_session::shared_text_clipboard;

#[cfg(any(windows, target_os = "macos"))]
mod desktop;
#[cfg(any(windows, target_os = "macos"))]
pub use desktop::PlatformTextClipboard;

#[cfg(not(any(windows, target_os = "macos")))]
mod unsupported;
#[cfg(not(any(windows, target_os = "macos")))]
pub use unsupported::PlatformTextClipboard;

mod session;
pub use session::{platform_session_lock_probe, session_lock_state};
pub use taovm_transfer_session::SessionLockState;

/// 构造可共享的平台剪贴板句柄。
///
/// 仅在 Windows/macOS 返回 `Some`；即使系统适配器当前未授权，也返回句柄，
/// 让上层能如实报告 `permission_required`，而不是把“未授权”隐藏成“未配置”。
pub fn shared_platform_text_clipboard() -> Option<SharedTextClipboard> {
    // 产品代码永远走真实适配器；单元测试/开发测试绝不打开系统剪贴板，
    // 统一返回 `None`，让测试只能选择 fake 适配器。
    #[cfg(test)]
    {
        None
    }
    #[cfg(not(test))]
    {
        #[cfg(any(windows, target_os = "macos"))]
        {
            Some(shared_text_clipboard(PlatformTextClipboard::new()))
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            None
        }
    }
}
