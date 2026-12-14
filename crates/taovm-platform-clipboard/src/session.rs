// @author kongweiguang
//! 系统会话锁定状态。
//!
//! 这里只用官方会话状态 API，不枚举进程、不读取桌面内容、不执行 shell：
//! - Windows：`WTSQuerySessionInformationW(..., WTSSessionInfoEx)` 返回当前
//!   会话的 `SessionFlags`；
//! - macOS：`CGSessionCopyCurrentDictionary` 返回的 `CGSSessionScreenIsLocked`。
//!
//! 两者都只回答“这个用户会话是否锁屏”，不触碰剪贴板正文。`Unknown` 由上层
//! 按“停止同步”处理：无法确定锁屏状态时继续读写敏感剪贴板，等于在无人看管
//! 的会话里泄露内容。
//!
//! macOS 特别说明：CGSession 字典只对“有图形登录会话”的进程存在。LaunchAgent、
//! 无桌面登录或权限受限进程拿到的字典可能为空、缺键，或键值不是布尔；这三种
//! 情况一律 `Unknown`，因此文本同步在这些环境下明确不可用，而不是猜测为解锁。

use std::sync::Arc;

use taovm_transfer_session::{SessionLockProbe, SessionLockState};

/// 平台查询端口；数据面在每次实际读写前调用它，而不是只依赖定时器。
/// 只在 Windows/macOS 编译；Linux 等未适配平台没有可注入的锁屏探测，
/// `platform_session_lock_probe()` 明确返回 `None`。
#[cfg(any(windows, target_os = "macos"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct PlatformSessionLockProbe;

#[cfg(any(windows, target_os = "macos"))]
impl SessionLockProbe for PlatformSessionLockProbe {
    /// 返回当前 WTS/CGSession 证据；失败为 `Unknown`。
    fn state(&self) -> SessionLockState {
        session_lock_state()
    }
}

/// 仅在 Windows/macOS 返回真实查询端口；其他平台返回 None。
///
/// 为什么返回 `Option` 而不是“永远可用”：没有该平台会话 API 的宿主不应
/// 假装能判断锁屏；上层拿到 `None` 时保持锁定（见数据面的解锁证据规则）。
pub fn platform_session_lock_probe() -> Option<Arc<dyn SessionLockProbe>> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        Some(Arc::new(PlatformSessionLockProbe))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        None
    }
}

/// 查询当前会话锁屏状态。
#[cfg(windows)]
pub fn session_lock_state() -> SessionLockState {
    windows_session::query()
}

/// macOS 使用 CoreGraphics 的公开会话字典读取锁屏标志；查询失败/缺键/类型
/// 不符都返回 `Unknown`，由上层停止同步。
#[cfg(target_os = "macos")]
pub fn session_lock_state() -> SessionLockState {
    macos_session::query()
}

/// 其他平台没有对应的会话状态探测；明确返回 `Unknown`，让上层停止文本同步。
#[cfg(not(any(windows, target_os = "macos")))]
pub fn session_lock_state() -> SessionLockState {
    SessionLockState::Unknown
}

/// 把“锁屏标志是否存在、是否为 true”统一映射成会话状态。
///
/// 为什么抽成纯函数：macOS 的真实分支既不能在本机运行，也不该靠阅读代码
/// 相信“缺键会 fail closed”。把它缩成 `Option<bool>` 的纯映射后，缺键、
/// 非布尔值（调用方转成 `None`）与明确 false 三种输入都能在离线测试里固定。
#[cfg(any(target_os = "macos", test))]
fn lock_state_from_flag(flag: Option<bool>) -> SessionLockState {
    match flag {
        Some(true) => SessionLockState::Locked,
        Some(false) => SessionLockState::Unlocked,
        None => SessionLockState::Unknown,
    }
}

#[cfg(target_os = "macos")]
mod macos_session {
    // 唯一 unsafe：把公开 CGSession 字典的泛型参数换成“键 CFString / 值任意
    // CFType”的描述。CGSessionCopyCurrentDictionary 本身是安全包装，对象确实
    // 是 CFDictionary；换泛型不改变对象，取值后仍用安全 downcast 校验类型。
    #![allow(unsafe_code)]

    use super::{SessionLockState, lock_state_from_flag};
    use objc2_core_foundation::{CFBoolean, CFDictionary, CFRetained, CFString, CFType};
    use objc2_core_graphics::CGSessionCopyCurrentDictionary;

    /// 读取 `CGSSessionScreenIsLocked`；只有明确 false 才是 Unlocked。
    ///
    /// 为什么不直接按 `CFDictionary<CFString, CFBoolean>` 读取：Apple 只保证
    /// 这个键“通常是”布尔值。若实际值不是布尔（缺键、异常客户端写入），按
    /// CFBoolean 强行解读会把不确定状态说成“未锁定”，正好是最危险的方向。
    /// 这里取 `CFType` 再 `downcast::<CFBoolean>`，失败即 `Unknown`。
    pub(super) fn query() -> SessionLockState {
        let Some(dict) = CGSessionCopyCurrentDictionary() else {
            return SessionLockState::Unknown;
        };
        // SAFETY: CGSession 返回的始终是 CFDictionary；这里只替换泛型描述，
        // 不改变对象身份、所有权或键值类型。
        let dict = unsafe { CFRetained::cast_unchecked::<CFDictionary<CFString, CFType>>(dict) };
        let key = CFString::from_str("CGSSessionScreenIsLocked");
        let flag = dict
            .get(&key)
            .and_then(|value| value.downcast::<CFBoolean>().ok())
            .map(|boolean| boolean.as_bool());
        lock_state_from_flag(flag)
    }
}

#[cfg(windows)]
mod windows_session {
    // 唯一允许 unsafe 的位置：调用 Windows WTS API 读取会话状态。
    // 安全性依据：
    // - 缓冲区由 WTSQuerySessionInformationW 分配，必须先检查返回值与长度；
    // - 读取前要求 bytes >= size_of::<WTSINFOEXW>()，且 Level == 1；
    // - 无论成功与否，只要缓冲区非空就用 WTSFreeMemory 释放一次；
    // - 不把指针或系统消息带出本函数。
    #![allow(unsafe_code)]

    use super::{SessionLockState, lock_state_from_session_flags};
    use std::mem::size_of;
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSFreeMemory, WTSINFOEXW,
        WTSQuerySessionInformationW, WTSSessionInfoEx,
    };

    /// 查询当前会话的 `SessionFlags`；失败/未知一律 `Unknown`。
    pub(super) fn query() -> SessionLockState {
        let mut buffer: *mut u16 = std::ptr::null_mut();
        let mut bytes: u32 = 0;
        let ok = unsafe {
            WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                WTS_CURRENT_SESSION,
                WTSSessionInfoEx,
                &mut buffer,
                &mut bytes,
            )
        };
        if ok == 0 || buffer.is_null() {
            return SessionLockState::Unknown;
        }
        // SAFETY: 返回值非 0 时缓冲区由系统分配且至少 `bytes` 字节；这里先校验
        // 长度与 Level 再读取联合体成员，读取范围不超出系统声明的长度。
        let result = unsafe {
            if (bytes as usize) < size_of::<WTSINFOEXW>() {
                SessionLockState::Unknown
            } else {
                let info = &*(buffer.cast::<WTSINFOEXW>());
                if info.Level != 1 {
                    SessionLockState::Unknown
                } else {
                    lock_state_from_session_flags(info.Data.WTSInfoExLevel1.SessionFlags)
                }
            }
        };
        // SAFETY: 缓冲区来自上面同一次 WTS 查询，且本函数只释放一次。
        unsafe {
            WTSFreeMemory(buffer.cast());
        }
        result
    }
}

/// 把 WTS `SessionFlags` 映射成会话状态。
///
/// 为什么不用“非 0 即锁定”：`WTS_SESSIONSTATE_UNLOCK` 的数值是 1，而
/// `WTS_SESSIONSTATE_UNKNOWN` 是 -1；按布尔判断会把“未知”当成已解锁。
/// 这里只接受两个已定义常量，其他值一律 `Unknown`。
#[cfg(windows)]
fn lock_state_from_session_flags(flags: i32) -> SessionLockState {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK,
    };

    if flags == WTS_SESSIONSTATE_LOCK as i32 {
        SessionLockState::Locked
    } else if flags == WTS_SESSIONSTATE_UNLOCK as i32 {
        SessionLockState::Unlocked
    } else {
        SessionLockState::Unknown
    }
}

#[cfg(test)]
mod tests {
    //! 只测纯映射与 fail-closed 规则；绝不调用真实 WTS/CGSession。
    //!
    //! 为什么不在测试里查询真实会话：测试进程可能运行在没有图形会话的
    //! 环境里，结果既不稳定，也会把“本机当前是否锁屏”变成测试输入。

    use super::*;

    /// 只有明确 Unlocked 才允许继续；Locked/Unknown 都必须停止。
    #[test]
    fn only_explicit_unlock_allows_sync() {
        assert!(SessionLockState::Locked.blocks_sync());
        assert!(!SessionLockState::Unlocked.blocks_sync());
        assert!(SessionLockState::Unknown.blocks_sync());
    }

    /// macOS 的三种“读不到”输入都必须映射到 Unknown（随后阻止同步）。
    ///
    /// 缺键/非布尔值是 LaunchAgent 与受限会话的真实形状；映射成 Unlocked
    /// 会让无人看管的会话继续读写剪贴板，因此这里把三个分支钉死。
    #[test]
    fn missing_or_non_boolean_flag_is_unknown() {
        assert_eq!(lock_state_from_flag(None), SessionLockState::Unknown);
        assert!(lock_state_from_flag(None).blocks_sync());
        assert_eq!(lock_state_from_flag(Some(true)), SessionLockState::Locked);
        assert_eq!(
            lock_state_from_flag(Some(false)),
            SessionLockState::Unlocked
        );
        assert!(!lock_state_from_flag(Some(false)).blocks_sync());
    }

    /// WTS 的未知标志值不能被当成解锁。
    #[cfg(windows)]
    #[test]
    fn undefined_wts_flags_are_unknown() {
        use windows_sys::Win32::System::RemoteDesktop::{
            WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK,
        };

        assert_eq!(
            lock_state_from_session_flags(WTS_SESSIONSTATE_LOCK as i32),
            SessionLockState::Locked
        );
        assert_eq!(
            lock_state_from_session_flags(WTS_SESSIONSTATE_UNLOCK as i32),
            SessionLockState::Unlocked
        );
        // WTS_SESSIONSTATE_UNKNOWN 是 -1；其它未定义值同样不可信。
        assert_eq!(lock_state_from_session_flags(-1), SessionLockState::Unknown);
        assert_eq!(lock_state_from_session_flags(7), SessionLockState::Unknown);
    }

    /// 未适配平台不提供探测端口；上层因此保持锁定。
    #[cfg(not(any(windows, target_os = "macos")))]
    #[test]
    fn unsupported_platform_has_no_probe() {
        assert!(platform_session_lock_probe().is_none());
        assert_eq!(session_lock_state(), SessionLockState::Unknown);
    }
}
