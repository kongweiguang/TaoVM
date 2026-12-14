// @author kongweiguang

//! 平台安全存储：把持久身份与配对注册表交给操作系统保护。
//!
//! 设计约束（刻意收窄）：
//! - Windows 只用 DPAPI 的用户范围（`Scope::User`）：密文只能由同一台机器上的
//!   同一用户解开，换机器或换用户都解不开；
//! - macOS 只用登录 Keychain 的 generic password 槽位（Security.framework 的
//!   公开 SecItem API），service 固定、account = 命名空间 + 槽位名；
//! - Linux 只用内核用户 keyring 下 TaoVM 专用 `user` key（命名空间 + 槽位哈希
//!   作为描述），不读取密码、现有密钥环条目或账户数据库；keyring 不可用即
//!   `Unsupported`，不落明文文件；
//! - 槽位名参与保护域（DPAPI 附加熵 / Keychain account / keyring 描述），同一
//!   机器或同一内核启动内的不同槽位不能互换；
//! - 文件内容只有密文，不写任何明文密钥、不以命令行或日志传递秘密；
//! - 没有平台安全存储时明确返回"不可用"，**不**提供明文或仅靠 ACL 的回退路径。
//!
//! Linux keyring 的具体能力与未验证边界见模块注释：只保证同一内核启动内同一用户
//! 的进程可见，不承诺跨重启持久化；macOS/Linux 适配器均未在真实来宾上验收，
//! 交付说明与文档必须继续标注为未验证。

#[cfg(windows)]
use std::fs;
use std::io::ErrorKind;
#[cfg(windows)]
use std::io::{Read, Write};
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

use guest_protocol::secure_store::{SecureStore, StoreError};
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
mod linux_keyring;

/// 密封文件头；格式变化时必须提升版本，旧文件会被拒绝而不是误读。
#[cfg(windows)]
const MAGIC: &[u8] = b"TAOVMGST1";

/// DPAPI 附加熵前缀：与槽位名一起参与保护，避免两个槽位的密文被互换使用。
#[cfg(windows)]
const ENTROPY_PREFIX: &[u8] = b"TaoVM/guest-secret/v1/";

/// 宿主身份 UUID 的存储槽位。
///
/// 单独保存 UUID 是因为证书 SAN 里已经写入了它；若只从证书反推，密钥轮换或
/// 迁移时容易把"读不到"当成"新机器"，从而静默换掉持久身份。
pub const HOST_UUID_SLOT: &str = "guest.host.uuid.v1";

/// 槽位 → 文件名。使用 SHA-256 避免槽位名直接出现在磁盘路径上。
#[cfg(windows)]
fn sealed_path(root: &Path, slot: &str) -> PathBuf {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(slot.as_bytes());
    let mut name = String::with_capacity(64 + 6);
    for byte in digest {
        name.push_str(&format!("{byte:02x}"));
    }
    name.push_str(".dpapi");
    root.join(name)
}

/// 槽位名校验：只允许字母、数字与 `._-`，长度 1..=128。
///
/// 槽位名来自协议常量，但仍然拒绝异常值：它会被拼进 DPAPI 熵和磁盘文件名，
/// 不能让调用方用路径片段或空串改变目标文件。
fn validate_slot(slot: &str) -> Result<(), StoreError> {
    let valid = !slot.is_empty()
        && slot.len() <= 128
        && slot
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(StoreError::InvalidSlot)
    }
}

/// DPAPI 附加熵：固定前缀 + 槽位名。
#[cfg(windows)]
fn entropy_for(slot: &str) -> Vec<u8> {
    let mut entropy = Vec::with_capacity(ENTROPY_PREFIX.len() + slot.len());
    entropy.extend_from_slice(ENTROPY_PREFIX);
    entropy.extend_from_slice(slot.as_bytes());
    entropy
}

/// 原子替换目标文件。
///
/// 先写同目录临时文件再 rename：直接覆盖会在崩溃窗口留下半个密封文件，
/// 而身份记录损坏意味着已配对来宾全部失效。临时文件同样是密文。
#[cfg(windows)]
fn write_atomic(target: &Path, sealed: &[u8]) -> Result<(), StoreError> {
    let file_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(StoreError::InvalidSlot)?;
    let temp = target.with_file_name(format!("{file_name}.tmp-{}", std::process::id()));
    {
        let mut file = fs::File::create(&temp)?;
        file.write_all(sealed)?;
        file.sync_all()?;
    }
    if let Err(error) = fs::rename(&temp, target) {
        let _ = fs::remove_file(&temp);
        return Err(error.into());
    }
    Ok(())
}

#[cfg(windows)]
mod platform {
    use super::*;
    use windows_dpapi::{Scope, decrypt_data, encrypt_data};

    /// Windows DPAPI 保护的槽位存储。
    ///
    /// 这是产品的持久身份实现；它不保存任何密钥，解密能力来自当前 Windows
    /// 用户的登录凭据，因此"复制目录到另一台机器"不会得到可用的身份。
    #[derive(Debug)]
    pub struct PlatformSecretStore {
        root: PathBuf,
    }

    impl PlatformSecretStore {
        /// 打开某台虚拟机的存储目录。
        ///
        /// 只在写入时创建目录：只读状态查询（例如离线列出已配对来宾）
        /// 不应该因为打开一个空目录而改变数据根。
        pub fn open(root: impl AsRef<Path>) -> Result<Self, StoreError> {
            Ok(Self {
                root: root.as_ref().to_path_buf(),
            })
        }
    }

    impl SecureStore for PlatformSecretStore {
        /// 读取并解密；文件不存在返回 `None`，其余失败归类为解密或 IO。
        fn get(&mut self, slot: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
            validate_slot(slot)?;
            let path = sealed_path(&self.root, slot);
            let mut file = match fs::File::open(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            let mut sealed = Vec::new();
            file.read_to_end(&mut sealed)?;
            if sealed.len() <= MAGIC.len() || !sealed.starts_with(MAGIC) {
                return Err(StoreError::Decrypt);
            }
            let entropy = entropy_for(slot);
            let plaintext = decrypt_data(&sealed[MAGIC.len()..], Scope::User, Some(&entropy))
                .map_err(|_| StoreError::Decrypt)?;
            Ok(Some(Zeroizing::new(plaintext)))
        }

        /// 加密后原子替换；文件名与熵都绑定槽位。目录在写入时才创建。
        fn put(&mut self, slot: &str, value: &[u8]) -> Result<(), StoreError> {
            validate_slot(slot)?;
            fs::create_dir_all(&self.root)?;
            let entropy = entropy_for(slot);
            let ciphertext = encrypt_data(value, Scope::User, Some(&entropy))
                .map_err(|_| StoreError::Encoding)?;
            let mut sealed = Vec::with_capacity(MAGIC.len() + ciphertext.len());
            sealed.extend_from_slice(MAGIC);
            sealed.extend_from_slice(&ciphertext);
            write_atomic(&sealed_path(&self.root, slot), &sealed)
        }

        /// 删除槽位文件；不存在视为成功。
        fn remove(&mut self, slot: &str) -> Result<(), StoreError> {
            validate_slot(slot)?;
            match fs::remove_file(sealed_path(&self.root, slot)) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error.into()),
            }
        }
    }
}

/// 生成“域前缀 + 数据根路径”的稳定 SHA-256 命名空间。
///
/// 作用与 DPAPI 的附加熵相同：同一登录账号/内核用户下可能有多台虚拟机，各机
/// 数据根不同；用数据根的哈希作为命名空间，既保证同一路径重启后映射到同一条
/// 平台记录，又不把用户目录路径写进 Keychain account 或 keyring 描述。
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn platform_namespace(prefix: &[u8], root: &Path) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    hasher.update(root.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let mut namespace = String::with_capacity(digest.len() * 2);
    for byte in digest {
        namespace.push_str(&format!("{byte:02x}"));
    }
    namespace
}

/// Keychain account 命名空间：SHA-256(域前缀 || 数据根路径)。
///
/// 只在 macOS 与测试构建中编译，Windows 构建不包含这段路径。
#[cfg(any(target_os = "macos", test))]
pub(crate) fn keychain_namespace(root: &Path) -> String {
    platform_namespace(b"taovm-keychain-namespace-v1", root)
}

/// Linux keyring 描述命名空间：与 Keychain 同构但使用独立域前缀，避免把
/// 数据根路径写进内核 key 描述；只在 Linux 与测试构建中编译。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn keyring_namespace(root: &Path) -> String {
    platform_namespace(b"taovm-keyring-namespace-v1", root)
}

/// Linux keyring 的完整 key 描述：固定前缀 + 数据根命名空间 + 槽位哈希。
///
/// 槽位名本身不直接进入描述，既避免特殊字符，也让不同槽位不可能撞到同一条
/// key；真正的槽位合法性在进入本函数前已经由 `validate_slot` 拒绝。
#[cfg(target_os = "linux")]
fn keyring_description(namespace: &str, slot: &str) -> Result<String, StoreError> {
    use sha2::{Digest, Sha256};
    validate_slot(slot)?;
    let digest = Sha256::digest(slot.as_bytes());
    let mut slot_hash = String::with_capacity(digest.len() * 2);
    for byte in digest {
        slot_hash.push_str(&format!("{byte:02x}"));
    }
    Ok(format!("taovm:guest-secret:v1:{namespace}:{slot_hash}"))
}

/// macOS 登录 Keychain 适配器（仅在 macOS 上编译）。
///
/// 使用 Security.framework 的 generic password 槽位：service 固定，account 为
/// 「命名空间 + 槽位名」。与 Windows 一样，它不提供明文回退；Keychain 不可用
/// 或用户拒绝访问时返回 `store_failed`，上游保持配对未就绪。
#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use security_framework::passwords::{
        PasswordOptions, delete_generic_password, generic_password, set_generic_password,
    };
    use security_framework_sys::base::errSecItemNotFound;

    /// Keychain service 名；所有 TaoVM 来宾槽位共用，靠 account 区分数据根与槽位。
    const KEYCHAIN_SERVICE: &str = "TaoVM/guest-secret/v1";

    /// macOS 登录 Keychain 保护的槽位存储。
    #[derive(Debug)]
    pub struct PlatformSecretStore {
        namespace: String,
    }

    impl PlatformSecretStore {
        /// 打开某台虚拟机的槽位命名空间。
        ///
        /// 不创建目录、不探测 Keychain：真正的访问只发生在首次读写，
        /// 这样“列出已配对来宾”不会弹出任何系统权限对话框。
        pub fn open(root: impl AsRef<Path>) -> Result<Self, StoreError> {
            Ok(Self {
                namespace: keychain_namespace(root.as_ref()),
            })
        }

        /// 槽位 → Keychain account；槽位名仍按共享规则校验。
        fn account(&self, slot: &str) -> Result<String, StoreError> {
            validate_slot(slot)?;
            Ok(format!("{}/{slot}", self.namespace))
        }

        /// Keychain 读写失败统一折叠为 IO 错误：原因码只保留“存储不可用”，
        /// 不把系统错误文本（可能含条目标识）带到界面或日志。
        fn keychain_failure() -> StoreError {
            StoreError::Io {
                kind: ErrorKind::Other,
            }
        }
    }

    impl SecureStore for PlatformSecretStore {
        /// 读取槽位；条目不存在返回 `None`，其他失败返回存储错误。
        fn get(&mut self, slot: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
            let account = self.account(slot)?;
            match generic_password(PasswordOptions::new_generic_password(
                KEYCHAIN_SERVICE,
                &account,
            )) {
                Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
                Err(error) if error.code() == errSecItemNotFound => Ok(None),
                Err(_) => Err(Self::keychain_failure()),
            }
        }

        /// 写入或覆盖槽位；Security.framework 在重复条目上走 update 路径。
        fn put(&mut self, slot: &str, value: &[u8]) -> Result<(), StoreError> {
            let account = self.account(slot)?;
            set_generic_password(KEYCHAIN_SERVICE, &account, value)
                .map_err(|_| Self::keychain_failure())
        }

        /// 删除槽位；不存在视为成功，保证“撤销/重置”可重复执行。
        fn remove(&mut self, slot: &str) -> Result<(), StoreError> {
            let account = self.account(slot)?;
            match delete_generic_password(KEYCHAIN_SERVICE, &account) {
                Ok(()) => Ok(()),
                Err(error) if error.code() == errSecItemNotFound => Ok(()),
                Err(_) => Err(Self::keychain_failure()),
            }
        }
    }
}

/// Linux 内核 keyring 适配器（仅在 Linux 上编译）。
///
/// `open` 会在内核用户 keyring 中写入一个固定描述的 4096 字节临时 `user` 探测 key，
/// 完成 add/search/read/unlink 校验后立即删除，以确认当前权限与配额确实可承载身份；
/// 正常无残留；若进程在 add 与 unlink 间被强杀，下次 `open` 会先清理同一个固定
/// 探测 key 再重试，因此只可能残留至多一条探测 key，不会按进程无限累积配额。
/// 本适配器不创建/读取数据根目录，数据根只参与 key 描述命名空间哈希，也不读取
/// 现有正式槽位或任何其他 key 内容。
#[cfg(target_os = "linux")]
mod platform {
    use super::linux_keyring::KeyringBackend;
    use super::*;

    /// Linux 内核用户 keyring 保护的槽位存储。
    #[derive(Debug)]
    pub struct PlatformSecretStore {
        namespace: String,
        backend: KeyringBackend,
    }

    impl PlatformSecretStore {
        /// 打开某台虚拟机/数据根的 keyring 命名空间，并探测 keyring 是否可用。
        ///
        /// `root` 只用于稳定命名空间哈希，不执行文件 I/O；同一路径在交互式终端
        /// 与后续同用户进程中得到同一命名空间。
        pub fn open(root: impl AsRef<Path>) -> Result<Self, StoreError> {
            let backend = KeyringBackend::new();
            backend.probe()?;
            Ok(Self {
                namespace: keyring_namespace(root.as_ref()),
                backend,
            })
        }

        /// 槽位 → 内核 key 描述；校验槽位并绑定命名空间。
        fn description(&self, slot: &str) -> Result<String, StoreError> {
            keyring_description(&self.namespace, slot)
        }
    }

    impl SecureStore for PlatformSecretStore {
        /// 读取槽位；key 不存在返回 `None`，其余错误 fail closed。
        fn get(&mut self, slot: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
            let description = self.description(slot)?;
            self.backend.get(&description)
        }

        /// 写入或覆盖槽位；只进内核 keyring，不在磁盘留下任何身份或密钥。
        fn put(&mut self, slot: &str, value: &[u8]) -> Result<(), StoreError> {
            let description = self.description(slot)?;
            self.backend.put(&description, value)
        }

        /// 删除槽位；不存在视为成功，保证重置与撤销幂等。
        fn remove(&mut self, slot: &str) -> Result<(), StoreError> {
            let description = self.description(slot)?;
            self.backend.remove(&description)
        }
    }
}

/// 其他平台的安全存储占位。
///
/// 这里**不**回退到文件权限或自造密钥：那会把"没有安全存储"伪装成可用。
/// 未适配的平台在适配前保持未就绪。
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod platform {
    use super::*;

    /// 非 Windows / 非 macOS 平台的安全存储占位。
    ///
    /// 这里**不**回退到文件权限或自造密钥：那会把"没有安全存储"伪装成可用。
    /// Linux 密钥环适配接入前，配对身份保持未持久化，界面必须显示阻断原因。
    #[derive(Debug)]
    pub struct PlatformSecretStore;

    impl PlatformSecretStore {
        /// 明确拒绝打开。
        pub fn open(_root: impl AsRef<Path>) -> Result<Self, StoreError> {
            Err(StoreError::Io {
                kind: ErrorKind::Unsupported,
            })
        }
    }

    impl SecureStore for PlatformSecretStore {
        /// 未实现平台无法提供任何槽位。
        fn get(&mut self, _slot: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
            Err(StoreError::Io {
                kind: ErrorKind::Unsupported,
            })
        }

        /// 未实现平台拒绝写入，避免产生不可解的密文。
        fn put(&mut self, _slot: &str, _value: &[u8]) -> Result<(), StoreError> {
            Err(StoreError::Io {
                kind: ErrorKind::Unsupported,
            })
        }

        /// 未实现平台没有可删除的槽位。
        fn remove(&mut self, _slot: &str) -> Result<(), StoreError> {
            Err(StoreError::Io {
                kind: ErrorKind::Unsupported,
            })
        }
    }
}

pub use platform::PlatformSecretStore;

/// 判断某个存储错误是否表示"该平台没有安全存储适配"。
///
/// 上层需要把这种情况与"文件损坏"分开：前者要提示平台未适配，后者要提示
/// 身份记录损坏并走重新配对，而不是让用户重试。
pub fn is_platform_unsupported(error: &StoreError) -> bool {
    matches!(error, StoreError::Io { kind } if *kind == ErrorKind::Unsupported)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 测试目录放在系统临时目录下，用例结束后显式删除。
    #[cfg(windows)]
    fn temp_root(label: &str) -> PathBuf {
        let unique =
            guest_protocol::crypto::to_hex(&guest_protocol::crypto::random_nonce().unwrap()[..8]);
        let root = std::env::temp_dir().join(format!("taovm-secure-store-{label}-{unique}"));
        fs::create_dir_all(&root).unwrap();
        root
    }

    /// Keychain 命名空间必须稳定、区分数据根，且不把路径明文写进 account。
    ///
    /// 该函数与平台无关，因此在 Windows 上也能验证 macOS 侧的命名规则；
    /// 它只证明“命名不会串机”，不证明 Keychain 访问本身。
    #[test]
    fn keychain_namespace_is_stable_and_path_free() {
        let first = keychain_namespace(Path::new("C:/data/TaoVM/guest/aaaa"));
        let same = keychain_namespace(Path::new("C:/data/TaoVM/guest/aaaa"));
        let other = keychain_namespace(Path::new("C:/data/TaoVM/guest/bbbb"));
        assert_eq!(first, same);
        assert_ne!(first, other);
        assert_eq!(first.len(), 64);
        assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(!first.contains("TaoVM"));
    }

    /// Linux keyring 命名空间必须与 Keychain 域隔离、稳定且不含路径明文；
    /// 这些规则在 Windows 上也能验证，但真实内核 keyring 访问仍需 Linux 实测。
    #[test]
    fn keyring_namespace_is_stable_distinct_and_path_free() {
        let first = keyring_namespace(Path::new("/home/user/.local/share/TaoVM/Tools"));
        let same = keyring_namespace(Path::new("/home/user/.local/share/TaoVM/Tools"));
        let other = keyring_namespace(Path::new("/home/user/.local/share/TaoVM/Other"));
        assert_eq!(first, same);
        assert_ne!(first, other);
        assert_eq!(first.len(), 64);
        assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(!first.contains("TaoVM"));
        assert_ne!(
            first,
            keychain_namespace(Path::new("/home/user/.local/share/TaoVM/Tools"))
        );
    }

    /// Linux 真机路径：内核 keyring 可用时完成真实写入/读取/删除；被容器或
    /// 内核策略禁用时必须明确返回 `Unsupported`，绝不退化成磁盘明文。
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_store_round_trips_or_fails_closed() {
        let unique =
            guest_protocol::crypto::to_hex(&guest_protocol::crypto::random_nonce().unwrap()[..8]);
        let root = std::env::temp_dir().join(format!("taovm-keyring-{unique}"));
        let mut store = match PlatformSecretStore::open(&root) {
            Ok(store) => store,
            Err(error) => {
                assert!(is_platform_unsupported(&error), "{error:?}");
                return;
            }
        };
        if let Err(error) = store.put("identity.guest.v1", b"secret-identity") {
            if is_platform_unsupported(&error) {
                return;
            }
            panic!("unexpected put failure: {error:?}");
        }
        let loaded = store.get("identity.guest.v1").unwrap().unwrap();
        assert_eq!(&*loaded, b"secret-identity");
        store.remove("identity.guest.v1").unwrap();
        assert!(store.get("identity.guest.v1").unwrap().is_none());
        assert!(!root.exists(), "Linux keyring store must not create files");
    }

    /// 场景名与断言：槽位名校验在写盘前完成，路径片段 / 空串都不能成为文件名。
    #[test]
    fn slot_names_are_validated() {
        for slot in ["", "../x", "a/b", "a\\b", "with space", &"x".repeat(129)] {
            assert!(
                validate_slot(slot).is_err(),
                "{slot:?} unexpectedly accepted"
            );
        }
        assert!(validate_slot("pairing.host.v1").is_ok());
        assert!(validate_slot(HOST_UUID_SLOT).is_ok());
    }

    /// 同一槽位名必须得到同一文件；不同槽位名不能撞到同一路径。
    #[cfg(windows)]
    #[test]
    fn sealed_paths_are_stable_and_distinct() {
        let root = Path::new("root");
        assert_eq!(
            sealed_path(root, "pairing.host.v1"),
            sealed_path(root, "pairing.host.v1")
        );
        assert_ne!(
            sealed_path(root, "pairing.host.v1"),
            sealed_path(root, "identity.host.v1")
        );
    }

    /// Windows 上真实 DPAPI 往返：磁盘上不得出现明文，换槽位读取必须失败。
    ///
    /// 这条用例直接验证"密钥按系统保护保存"，而不是只验证文件能被写入。
    #[cfg(windows)]
    #[test]
    fn dpapi_store_round_trips_and_binds_slot() {
        let root = temp_root("dpapi-roundtrip");
        let mut store = PlatformSecretStore::open(&root).unwrap();
        store.put("identity.host.v1", b"secret-identity").unwrap();
        let loaded = store.get("identity.host.v1").unwrap().unwrap();
        assert_eq!(&*loaded, b"secret-identity");
        drop(loaded);

        let stored = fs::read(sealed_path(&root, "identity.host.v1")).unwrap();
        assert!(stored.starts_with(MAGIC));
        assert!(
            !stored
                .windows(b"secret-identity".len())
                .any(|window| window == b"secret-identity"),
            "sealed file must not contain the plaintext"
        );

        // 交换两个槽位的密文必须解密失败：槽位名参与 DPAPI 附加熵。
        fs::copy(
            sealed_path(&root, "identity.host.v1"),
            sealed_path(&root, "pairing.host.v1"),
        )
        .unwrap();
        assert!(store.get("pairing.host.v1").is_err());

        store.remove("identity.host.v1").unwrap();
        assert!(store.get("identity.host.v1").unwrap().is_none());
        let _ = fs::remove_dir_all(&root);
    }

    /// 密封文件被改动时必须失败，而不是返回垃圾数据。
    #[cfg(windows)]
    #[test]
    fn dpapi_store_rejects_tampered_file() {
        let root = temp_root("dpapi-tamper");
        let mut store = PlatformSecretStore::open(&root).unwrap();
        store.put("identity.host.v1", b"value").unwrap();
        let path = sealed_path(&root, "identity.host.v1");
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&path, bytes).unwrap();
        assert!(store.get("identity.host.v1").is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
