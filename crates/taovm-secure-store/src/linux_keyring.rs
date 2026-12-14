// @author kongweiguang
//! Linux 内核用户 keyring 窄适配层。
//!
//! 为什么只用内核 keyring 而不用 Secret Service/gnome-keyring/KWallet：后者需要
//! 桌面会话、D-Bus 和用户解锁登录密钥环，会读取或唤起用户已有密钥环与密码；
//! 本模块仅通过 `add_key`/`keyctl` 在 `KEY_SPEC_USER_KEYRING` 中操作 TaoVM
//! 命名空间下的专用 `user` key，不枚举或读取其他 key，也不接触密码、账户数据库
//! 或任何明文文件。内核 keyring 不可用（容器/seccomp/禁用）时返回
//! `Unsupported`，上层必须 fail closed，绝不回退到文件或明文。
//!
//! 取舍与边界：
//! - `user` key 的生命周期绑定当前内核启动与当前用户；同一用户下的交互式终端
//!   与后续进程（例如同一次开机内的后台入口）可共享，**不承诺跨重启持久化**。
//!   重启后密钥消失等价于身份缺失，必须重新通过终端输入一次性配对码。
//! - key 描述包含数据根命名空间的 SHA-256 与槽位名的 SHA-256，因此不同数据根
//!   或槽位不会撞键，磁盘/描述中也不出现原始路径或槽位名。
//! - 该层只做内核系统调用；不写磁盘、不读用户环境、不执行外部命令。所有槽位
//!   名称合法性由 `lib.rs` 在进入本模块前校验。

#![allow(unsafe_code)]

use std::ffi::CString;
use std::io::ErrorKind;
use std::ptr;

use guest_protocol::secure_store::StoreError;
use zeroize::Zeroizing;

/// 当前用户的内核 keyring 串（`linux/keyctl.h` 的 `KEY_SPEC_USER_KEYRING`）。
///
/// 不用会话 keyring：交互式终端与后续后台进程往往不在同一会话 keyring，而用户
/// keyring 对同一 UID 的内核进程稳定可见。
const KEY_SPEC_USER_KEYRING: libc::c_long = -4;

/// keyctl 命令号（与 Linux UAPI `linux/keyctl.h` 一致）。
const KEYCTL_GET_KEYRING_ID: libc::c_long = 0;
const KEYCTL_UNLINK: libc::c_long = 9;
const KEYCTL_SEARCH: libc::c_long = 10;
const KEYCTL_READ: libc::c_long = 11;
const KEYCTL_INVALIDATE: libc::c_long = 21;

/// 单个槽位载荷与读取分配的硬上界。内核 user key 默认限额远小于此值；
/// 这里只防止异常/损坏返回值导致超大分配。
const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;

/// 探测用临时 key 载荷大小：接近身份记录的典型体积，用于同时探测当前 key
/// 配额是否足够；探测 key 使用后立即解除并作废，不留下任何槽位。
const PROBE_PAYLOAD_BYTES: usize = 4096;

/// 固定的探测 key 描述：正常探测后删除；若进程在 add 与 unlink 之间被强杀，
/// 留下的是同一条可复用探测 key，下次探测先清理再新建，不会按进程无限累积配额。
const PROBE_DESCRIPTION: &str = "taovm:guest-secret:v1:probe";

/// Linux 内核 keyring 后端；无状态，调用方每次操作都重新查询内核。
#[derive(Debug, Default)]
pub(super) struct KeyringBackend;

impl KeyringBackend {
    /// 创建后端句柄；不在构造时访问内核，真正探测由 [`Self::probe`] 完成。
    pub(super) fn new() -> Self {
        Self
    }

    /// 完整探测当前用户 keyring 的可用性：取 keyring、add_key、search、read 与
    /// unlink/invalidate 都必须成功，探测 key 在返回前清理。
    ///
    /// 为什么不能只查 `KEYCTL_GET_KEYRING_ID`：seccomp/LSM 可能只拦截 `add_key`，
    /// 或当前配额不足以写入身份记录；只查 keyring 串会让 `open` 通过，随后创建
    /// 身份时落到普通 IO 错误。这里用 4096 字节临时 key 走完整往返，把这类
    /// “不可用/配额不足”统一映射为 `Unsupported`（上层得到 secure_store_unavailable）。
    /// 探测只操作固定 TaoVM 探测描述，不枚举、不读取任何已有槽位 key，也不写磁盘。
    /// 每次先清理上次崩溃可能遗留的同名探测 key，避免强杀累积占用配额；若下一次
    /// 探测清理失败，同样按平台不可用阻断。
    pub(super) fn probe(&self) -> Result<(), StoreError> {
        let result = (|| -> Result<(), StoreError> {
            let ring = keyctl_get_keyring_id(KEY_SPEC_USER_KEYRING, true);
            if ring < 0 {
                return Err(map_io_error());
            }
            // 先回收上次在 add 与 cleanup 之间被强杀遗留的固定探测 key；
            // remove_serial 对不存在返回成功，不会触碰任何正式槽位。
            if let Some(stale) = search_user_key(PROBE_DESCRIPTION)? {
                remove_serial(stale)?;
            }
            let key_type = CString::new("user").map_err(|_| StoreError::InvalidSlot)?;
            let description_c =
                CString::new(PROBE_DESCRIPTION).map_err(|_| StoreError::InvalidSlot)?;
            let payload = vec![0xA5u8; PROBE_PAYLOAD_BYTES];
            let serial = add_user_key(
                &key_type,
                &description_c,
                &payload,
                KEY_SPEC_USER_KEYRING as usize,
            );
            if serial < 0 {
                return Err(map_io_error());
            }
            let verified = (|| -> Result<(), StoreError> {
                let found = search_user_key(PROBE_DESCRIPTION)?;
                if found != Some(serial) {
                    return Err(StoreError::Decrypt);
                }
                let loaded = read_key_payload(serial)?;
                if loaded.as_slice() != payload.as_slice() {
                    return Err(StoreError::Decrypt);
                }
                Ok(())
            })();
            let cleanup = remove_serial(serial);
            verified.and(cleanup)
        })();
        result.map_err(|_| StoreError::Io {
            kind: ErrorKind::Unsupported,
        })
    }

    /// 读取专用槽位；不存在返回 `None`，权限/内核错误按稳定类别返回。
    pub(super) fn get(&self, description: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let Some(serial) = search_user_key(description)? else {
            return Ok(None);
        };
        read_key_payload(serial).map(Some)
    }

    /// 写入/覆盖专用槽位。`add_key` 在内核内更新同类型同描述的已有 key；
    /// 失败时不留任何磁盘文件，也不返回半成功状态。
    pub(super) fn put(&self, description: &str, value: &[u8]) -> Result<(), StoreError> {
        if value.len() > MAX_PAYLOAD_BYTES {
            return Err(StoreError::Encoding);
        }
        let key_type = CString::new("user").map_err(|_| StoreError::InvalidSlot)?;
        let description = CString::new(description).map_err(|_| StoreError::InvalidSlot)?;
        let serial = add_user_key(
            &key_type,
            &description,
            value,
            KEY_SPEC_USER_KEYRING as usize,
        );
        if serial < 0 {
            return Err(map_io_error());
        }
        Ok(())
    }

    /// 从用户 keyring 解除并作废专用 key；不存在视为成功，保证重置幂等。
    pub(super) fn remove(&self, description: &str) -> Result<(), StoreError> {
        let Some(serial) = search_user_key(description)? else {
            return Ok(());
        };
        remove_serial(serial)
    }
}

/// 按内核 key 串读取完整载荷；长度变化时重试，拒绝截断/超限返回。
fn read_key_payload(serial: libc::c_long) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let length = keyctl_read(serial, ptr::null_mut(), 0);
    if length < 0 {
        return Err(map_io_error());
    }
    let mut capacity = length as usize;
    if capacity > MAX_PAYLOAD_BYTES {
        return Err(StoreError::Encoding);
    }
    if capacity == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    // 同一用户的另一个进程可能并发更新该 key；长度在两次查询之间变化时
    // 重试几次，仍不一致则明确失败，不能返回截断/半截载荷。
    for _ in 0..4 {
        let mut buffer = Zeroizing::new(vec![0u8; capacity]);
        let read = keyctl_read(serial, buffer.as_mut_ptr(), buffer.len());
        if read < 0 {
            return Err(map_io_error());
        }
        let read = read as usize;
        if read > capacity {
            capacity = read;
            if capacity > MAX_PAYLOAD_BYTES {
                return Err(StoreError::Encoding);
            }
            continue;
        }
        buffer.truncate(read);
        return Ok(buffer);
    }
    Err(StoreError::Decrypt)
}

/// 解除并从内核回收指定 key 串；已不存在时视为成功。
fn remove_serial(serial: libc::c_long) -> Result<(), StoreError> {
    let unlinked = keyctl_unlink(serial, KEY_SPEC_USER_KEYRING);
    if unlinked < 0 {
        let error = std::io::Error::last_os_error();
        if matches!(error.raw_os_error(), Some(libc::ENOKEY)) {
            return Ok(());
        }
        return Err(map_error(error));
    }
    // 解除链接后该 key 已不可搜索；invalidate 让内核尽快回收载荷。失败只
    // 影响回收时机，不影响“槽位已不存在”的语义，因此忽略返回值。
    let _ = keyctl_invalidate(serial);
    Ok(())
}

/// 在用户 keyring 中按完整描述搜索专用 key；不存在返回 `None`。
fn search_user_key(description: &str) -> Result<Option<libc::c_long>, StoreError> {
    let key_type = CString::new("user").map_err(|_| StoreError::InvalidSlot)?;
    let description = CString::new(description).map_err(|_| StoreError::InvalidSlot)?;
    let serial = keyctl_search(KEY_SPEC_USER_KEYRING as usize, &key_type, &description);
    if serial >= 0 {
        return Ok(Some(serial));
    }
    let error = std::io::Error::last_os_error();
    if matches!(error.raw_os_error(), Some(libc::ENOKEY)) {
        return Ok(None);
    }
    Err(map_error(error))
}

/// 内核错误折叠：平台不支持必须保留为 `Unsupported` 供上层给出 `secure_store_unavailable`，
/// 其余只保留 `ErrorKind`，不把 errno 文本或路径带到界面/日志。
fn map_io_error() -> StoreError {
    map_error(std::io::Error::last_os_error())
}

/// 将 `std::io::Error` 映射为存储错误；只保留稳定类别。
fn map_error(error: std::io::Error) -> StoreError {
    if matches!(
        error.raw_os_error(),
        Some(libc::ENOSYS | libc::EPERM | libc::EACCES | libc::ENODEV | libc::EDQUOT)
    ) {
        return StoreError::Io {
            kind: ErrorKind::Unsupported,
        };
    }
    StoreError::from(error)
}

/// 调用 `keyctl(KEYCTL_GET_KEYRING_ID, ...)`；`create` 为 true 时确保用户 keyring 存在。
fn keyctl_get_keyring_id(keyring: libc::c_long, create: bool) -> libc::c_long {
    syscall3(
        libc::SYS_keyctl,
        KEYCTL_GET_KEYRING_ID as usize,
        keyring as usize,
        usize::from(create),
    )
}

/// 调用 `keyctl(KEYCTL_SEARCH, keyring, type, description, 0)`。
fn keyctl_search(keyring: usize, key_type: &CString, description: &CString) -> libc::c_long {
    syscall5(
        libc::SYS_keyctl,
        KEYCTL_SEARCH as usize,
        keyring,
        key_type.as_ptr() as usize,
        description.as_ptr() as usize,
        0,
    )
}

/// 调用 `keyctl(KEYCTL_READ, key, buffer, buflen)`。
fn keyctl_read(key: libc::c_long, buffer: *mut u8, buffer_len: usize) -> libc::c_long {
    syscall4(
        libc::SYS_keyctl,
        KEYCTL_READ as usize,
        key as usize,
        buffer as usize,
        buffer_len,
    )
}

/// 调用 `keyctl(KEYCTL_UNLINK, key, keyring)`。
fn keyctl_unlink(key: libc::c_long, keyring: libc::c_long) -> libc::c_long {
    syscall3(
        libc::SYS_keyctl,
        KEYCTL_UNLINK as usize,
        key as usize,
        keyring as usize,
    )
}

/// 调用 `keyctl(KEYCTL_INVALIDATE, key)`。
fn keyctl_invalidate(key: libc::c_long) -> libc::c_long {
    syscall2(libc::SYS_keyctl, KEYCTL_INVALIDATE as usize, key as usize)
}

/// 调用 `add_key(type, description, payload, plen, keyring)`；成功返回 key 串。
fn add_user_key(
    key_type: &CString,
    description: &CString,
    payload: &[u8],
    keyring: usize,
) -> libc::c_long {
    syscall5(
        libc::SYS_add_key,
        key_type.as_ptr() as usize,
        description.as_ptr() as usize,
        payload.as_ptr() as usize,
        payload.len(),
        keyring,
    )
}

/// 仅封装 `syscall` 2 个实参，避免在每个调用点散落 `unsafe` 块。
fn syscall2(number: libc::c_long, arg1: usize, arg2: usize) -> libc::c_long {
    // SAFETY: 纯整数/指针值直接透传给内核；调用方负责让指针在调用期间有效。
    unsafe { libc::syscall(number, arg1, arg2) }
}

/// 仅封装 `syscall` 3 个实参。
fn syscall3(number: libc::c_long, arg1: usize, arg2: usize, arg3: usize) -> libc::c_long {
    // SAFETY: 同上；这是本模块唯一允许的 FFI 边界。
    unsafe { libc::syscall(number, arg1, arg2, arg3) }
}

/// 仅封装 `syscall` 4 个实参。
fn syscall4(
    number: libc::c_long,
    arg1: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
) -> libc::c_long {
    // SAFETY: 同上；参数均为内核 syscall 的整数/指针宽度值。
    unsafe { libc::syscall(number, arg1, arg2, arg3, arg4) }
}

/// 仅封装 `syscall` 5 个实参。
fn syscall5(
    number: libc::c_long,
    arg1: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
    arg5: usize,
) -> libc::c_long {
    // SAFETY: 同上；仅 `add_key`/`keyctl_search` 使用五参数调用。
    unsafe { libc::syscall(number, arg1, arg2, arg3, arg4, arg5) }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 生成只属于当前测试的 key 描述，避免触及系统里任何已有 key。
    fn unique_description(label: &str) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        format!(
            "taovm:guest-secret:test:{}:{label}:{nanos}",
            std::process::id()
        )
    }

    /// Linux keyring 可用时验证真实往返、覆盖与删除；不可用时必须明确报
    /// `Unsupported`（fail closed），测试不跳过成“可用”，也不写任何文件。
    #[test]
    fn keyring_round_trips_or_reports_unavailable() {
        let backend = KeyringBackend::new();
        if let Err(error) = backend.probe() {
            assert!(crate::is_platform_unsupported(&error), "{error:?}");
            return;
        }
        let description = unique_description("roundtrip");
        if let Err(error) = backend.put(&description, b"secret-value") {
            if crate::is_platform_unsupported(&error) {
                return;
            }
            panic!("unexpected put failure: {error:?}");
        }
        let loaded = backend.get(&description).unwrap().unwrap();
        assert_eq!(loaded.as_slice(), b"secret-value");
        backend.put(&description, b"updated").unwrap();
        assert_eq!(
            backend.get(&description).unwrap().unwrap().as_slice(),
            b"updated"
        );
        backend.remove(&description).unwrap();
        assert!(backend.get(&description).unwrap().is_none());
        // 重复删除必须幂等。
        backend.remove(&description).unwrap();
    }
}
