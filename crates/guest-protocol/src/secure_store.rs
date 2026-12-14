// @author kongweiguang
//! 安全存储端口与仅限测试的受保护临时实现。
//!
//! 产品路径由 `taovm-secure-store` 的平台适配器（Windows DPAPI、macOS 登录
//! Keychain）实现，不提供任何明文或仅靠文件权限的实现：没有平台安全存储时，
//! 宿主配对服务与来宾工具都返回"未就绪"，不会退化成把私钥写进普通文件。本 crate 只提供：
//! - [`MemorySecureStore`]：进程内，密钥只在内存（测试与不要求持久化的场景）；
//! - [`ProtectedFileStore`]：**只在 `test-store` feature 或本 crate 自身测试中编译**，
//!   还要求环境变量显式开启、目录位于系统临时目录之内；它不会进入发布构建。

use std::collections::BTreeMap;
use std::io::ErrorKind;

use thiserror::Error;
use zeroize::Zeroizing;

#[cfg(any(test, feature = "test-store"))]
use std::fs::{self, File, OpenOptions};
#[cfg(any(test, feature = "test-store"))]
use std::io::{Read, Write};
#[cfg(any(test, feature = "test-store"))]
use std::path::{Path, PathBuf};

#[cfg(any(test, feature = "test-store"))]
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
#[cfg(any(test, feature = "test-store"))]
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
#[cfg(any(test, feature = "test-store"))]
use ring::rand::{SecureRandom, SystemRandom};
#[cfg(any(test, feature = "test-store"))]
use sha2::{Digest, Sha256};
#[cfg(any(test, feature = "test-store"))]
use zeroize::Zeroize;

#[cfg(any(test, feature = "test-store"))]
use crate::crypto::{from_hex, to_hex};
#[cfg(any(test, feature = "test-store"))]
use crate::error::{ProtocolError, ProtocolResult};

/// 密封文件头；版本变化时必须提升，旧文件会被明确拒绝而不是误读。
#[cfg(any(test, feature = "test-store"))]
const MAGIC: &[u8] = b"TAOVMSEC1";

/// XChaCha20-Poly1305 nonce 长度。
#[cfg(any(test, feature = "test-store"))]
const NONCE_LEN: usize = 24;

/// 安全存储错误。原因码固定，不携带路径或内容。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StoreError {
    /// IO 失败；只保留种类。
    #[error("secure store io error: {kind:?}")]
    Io {
        /// 错误种类。
        kind: ErrorKind,
    },
    /// 密钥长度或格式不合法。
    #[error("secure store key invalid")]
    KeyInvalid,
    /// 槽位名不合法。
    #[error("secure store slot invalid")]
    InvalidSlot,
    /// 文件头或密文无法验证（密钥错误或文件被改动）。
    #[error("secure store sealing invalid")]
    Decrypt,
    /// 序列化失败。
    #[error("secure store encoding failed")]
    Encoding,
    /// 测试存储的路径不在系统临时目录内。
    #[error("secure store path is not an isolated temp directory")]
    UnsafePath,
    /// 未显式开启测试存储。
    #[error("secure store test gate is not enabled")]
    GateClosed,
}

impl StoreError {
    /// 稳定的原因码，供上层协议错误折叠使用。
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io { .. } => "store_io",
            Self::KeyInvalid => "store_key_invalid",
            Self::InvalidSlot => "store_slot_invalid",
            Self::Decrypt => "store_decrypt_failed",
            Self::Encoding => "store_encoding_failed",
            Self::UnsafePath => "store_unsafe_path",
            Self::GateClosed => "store_test_gate_closed",
        }
    }
}

impl From<std::io::Error> for StoreError {
    /// 丢弃路径与系统文本，只保留可判断的错误种类。
    fn from(error: std::io::Error) -> Self {
        Self::Io { kind: error.kind() }
    }
}

/// 持久身份与配对记录的存储端口。
///
/// `Send` 是必要约束：宿主接受连接时会跨线程读取注册表；实现内部必须自行
/// 保证互斥，调用方不应假设跨实现的可重入语义。
pub trait SecureStore: Send {
    /// 读取槽位；不存在返回 `None`。
    fn get(&mut self, slot: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError>;

    /// 写入槽位；实现必须覆盖旧值。
    fn put(&mut self, slot: &str, value: &[u8]) -> Result<(), StoreError>;

    /// 删除槽位；不存在视为成功。
    fn remove(&mut self, slot: &str) -> Result<(), StoreError>;
}

/// 进程内存储，仅供演示与不要求跨进程持久化的场景。
///
/// 值在内存中清零，进程退出即丢失；不能当作持久身份后端。
#[derive(Debug, Default)]
pub struct MemorySecureStore {
    slots: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

impl MemorySecureStore {
    /// 创建空存储。
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecureStore for MemorySecureStore {
    /// 返回副本，调用方负责在释放前保持其生命周期最短。
    fn get(&mut self, slot: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        Ok(self
            .slots
            .get(slot)
            .map(|value| Zeroizing::new(value.to_vec())))
    }

    /// 覆盖写入并持有清零缓冲区。
    fn put(&mut self, slot: &str, value: &[u8]) -> Result<(), StoreError> {
        self.slots
            .insert(slot.to_owned(), Zeroizing::new(value.to_vec()));
        Ok(())
    }

    /// 删除槽位。
    fn remove(&mut self, slot: &str) -> Result<(), StoreError> {
        self.slots.remove(slot);
        Ok(())
    }
}

/// 32 字节存储主密钥，只从内存或匿名管道获得。
///
/// 只在 `test-store` feature（或本 crate 测试）下编译；产品密钥由平台安全
/// 存储直接保护，不存在这样一份可打印的主密钥。
#[cfg(any(test, feature = "test-store"))]
pub struct SecureStoreKey(Zeroizing<[u8; 32]>);

#[cfg(any(test, feature = "test-store"))]
impl SecureStoreKey {
    /// 从 64 位十六进制构造。生产环境应由平台安全存储适配器提供。
    pub fn from_hex(value: &str) -> ProtocolResult<Self> {
        let mut bytes = Zeroizing::new(from_hex(value)?);
        let array: [u8; 32] =
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| ProtocolError::InvalidInput {
                    reason: "secure store key must be exactly 32 bytes",
                })?;
        bytes.zeroize();
        Ok(Self(Zeroizing::new(array)))
    }

    /// 从系统随机源生成，供测试隔离存储使用。
    pub fn generate() -> ProtocolResult<Self> {
        let mut bytes = [0u8; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| ProtocolError::Crypto {
                reason: "system random source unavailable",
            })?;
        Ok(Self(Zeroizing::new(bytes)))
    }

    /// 暴露字节给加密实现；不提供字符串化接口。
    fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

#[cfg(any(test, feature = "test-store"))]
impl std::fmt::Debug for SecureStoreKey {
    /// 固定打码，避免测试日志泄漏存储主密钥。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecureStoreKey(«redacted»)")
    }
}

/// 仅限测试的加密文件存储。
///
/// 约束是刻意的：只有显式设置 `TAOVM_TEST_ONLY_SECURE_STORE=1` 且目录位于
/// 系统临时目录内部时才允许打开。它不会读取或写入任何真实用户密钥库，
/// 文件内容始终是 XChaCha20-Poly1305 密文，主密钥不落盘。
#[cfg(any(test, feature = "test-store"))]
#[derive(Debug)]
pub struct ProtectedFileStore {
    root: PathBuf,
    cipher: XChaCha20Poly1305,
}

#[cfg(any(test, feature = "test-store"))]
impl ProtectedFileStore {
    /// 测试门禁环境变量名，必须在启动子进程时显式传入。
    pub const TEST_GATE_ENV: &str = "TAOVM_TEST_ONLY_SECURE_STORE";

    /// 打开隔离临时目录作为加密存储。
    pub fn open_for_test(root: impl AsRef<Path>, key: SecureStoreKey) -> Result<Self, StoreError> {
        let gate_open = std::env::var(Self::TEST_GATE_ENV)
            .map(|value| value == "1")
            .unwrap_or(false);
        if !gate_open {
            return Err(StoreError::GateClosed);
        }
        Self::open_isolated(root, key)
    }

    /// 只做「目录位于系统临时目录且不是临时目录本身」的隔离检查。
    ///
    /// 拆开是为了让单元测试在不修改进程环境（edition 2024 下 `set_var` 是
    /// unsafe，本 crate 全面禁用 unsafe）的前提下验证密封逻辑；生产入口仍必须
    /// 先过环境门禁。
    fn open_isolated(root: impl AsRef<Path>, key: SecureStoreKey) -> Result<Self, StoreError> {
        let root = root.as_ref();
        fs::create_dir_all(root)?;
        let canonical_root = fs::canonicalize(root)?;
        let canonical_temp = fs::canonicalize(std::env::temp_dir())?;
        if canonical_root == canonical_temp || !canonical_root.starts_with(&canonical_temp) {
            return Err(StoreError::UnsafePath);
        }

        let key_array = Key::from(*key.expose());
        let cipher = XChaCha20Poly1305::new(&key_array);
        Ok(Self {
            root: canonical_root,
            cipher,
        })
    }

    /// 单元测试入口：跳过环境门禁但仍执行临时目录检查。
    #[cfg(test)]
    fn open_for_unit_test(root: impl AsRef<Path>, key: SecureStoreKey) -> Result<Self, StoreError> {
        Self::open_isolated(root, key)
    }

    /// 槽位 → 文件名，使用 SHA-256 避免槽位名直接出现在磁盘路径。
    fn path_for(&self, slot: &str) -> Result<PathBuf, StoreError> {
        if slot.is_empty()
            || slot.len() > 128
            || !slot
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(StoreError::InvalidSlot);
        }
        let digest = Sha256::digest(slot.as_bytes());
        Ok(self.root.join(format!("{}.sealed", to_hex(&digest))))
    }

    /// 构造附加认证数据：文件头 + 明文槽位名。
    ///
    /// 这样即使攻击者交换两个密文文件，解密也会失败，不会把 A 槽位的内容
    /// 当成 B 槽位使用。
    fn aad(slot: &str) -> Vec<u8> {
        let mut aad = Vec::with_capacity(MAGIC.len() + slot.len());
        aad.extend_from_slice(MAGIC);
        aad.extend_from_slice(slot.as_bytes());
        aad
    }

    /// 随机 nonce；每个槽位每次写入都必须重新生成。
    fn fresh_nonce() -> Result<XNonce, StoreError> {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| StoreError::Encoding)?;
        Ok(XNonce::from(nonce))
    }
}

#[cfg(any(test, feature = "test-store"))]
impl SecureStore for ProtectedFileStore {
    /// 读取并认证解密；任何头、nonce 或 MAC 异常都归为 Decrypt。
    fn get(&mut self, slot: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let path = self.path_for(slot)?;
        let mut file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut sealed = Vec::new();
        file.read_to_end(&mut sealed)?;
        let minimum = MAGIC.len() + NONCE_LEN + 16;
        if sealed.len() < minimum || !sealed.starts_with(MAGIC) {
            return Err(StoreError::Decrypt);
        }
        let nonce = XNonce::try_from(&sealed[MAGIC.len()..MAGIC.len() + NONCE_LEN])
            .map_err(|_| StoreError::Decrypt)?;
        let ciphertext = &sealed[MAGIC.len() + NONCE_LEN..];
        let plaintext = self
            .cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &Self::aad(slot),
                },
            )
            .map_err(|_| StoreError::Decrypt)?;
        Ok(Some(Zeroizing::new(plaintext)))
    }

    /// 加密后原子替换目标文件；临时文件同样是密文。
    fn put(&mut self, slot: &str, value: &[u8]) -> Result<(), StoreError> {
        let path = self.path_for(slot)?;
        let nonce = Self::fresh_nonce()?;
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: value,
                    aad: &Self::aad(slot),
                },
            )
            .map_err(|_| StoreError::Encoding)?;
        let mut sealed = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ciphertext.len());
        sealed.extend_from_slice(MAGIC);
        sealed.extend_from_slice(nonce.as_slice());
        sealed.extend_from_slice(&ciphertext);

        let temp_path = path.with_extension(format!(
            "tmp-{}-{}",
            std::process::id(),
            to_hex(&crate::crypto::random_nonce().map_err(|_| StoreError::Encoding)?[..8])
        ));
        {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut temp = options.open(&temp_path)?;
            temp.write_all(&sealed)?;
            temp.sync_all()?;
        }
        // 同卷 rename 是原子替换：Windows 使用 MoveFileEx(REPLACE_EXISTING)，
        // Unix 使用 rename。不能先删除旧文件再改名，否则崩溃窗口会丢失身份
        // 记录，且与“密封写入成功后再提交内存”的授权顺序矛盾。
        if let Err(error) = fs::rename(&temp_path, &path) {
            // 替换失败时清理临时密文，避免遗留半成品。
            let _ = fs::remove_file(&temp_path);
            return Err(error.into());
        }
        Ok(())
    }

    /// 删除密封文件；不存在视为成功。
    fn remove(&mut self, slot: &str) -> Result<(), StoreError> {
        let path = self.path_for(slot)?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 临时目录按用例唯一化，避免并行测试互相覆盖。
    fn temp_root(label: &str) -> PathBuf {
        let unique = crate::crypto::to_hex(&crate::crypto::random_nonce().unwrap()[..8]);
        let root = std::env::temp_dir().join(format!("taovm-p12-store-{label}-{unique}"));
        fs::create_dir_all(&root).unwrap();
        root
    }

    /// 往返加解密成功，且磁盘上的字节不含明文。
    #[test]
    fn protected_store_round_trip_and_ciphertext() {
        let root = temp_root("roundtrip");
        let key = SecureStoreKey::generate().unwrap();
        let mut store = ProtectedFileStore::open_for_unit_test(&root, key).unwrap();
        store.put("identity.guest.v1", b"secret-identity").unwrap();
        let loaded = store.get("identity.guest.v1").unwrap().unwrap();
        assert_eq!(&*loaded, b"secret-identity");
        drop(loaded);

        let mut any_file = None;
        for entry in fs::read_dir(&root).unwrap() {
            any_file = Some(entry.unwrap().path());
        }
        let bytes = fs::read(any_file.unwrap()).unwrap();
        assert!(!bytes.windows(9).any(|window| window == b"secret-id"));
        fs::remove_dir_all(&root).unwrap();
    }

    /// 换一个主密钥读取同一文件必须失败，证明密钥确实参与保护。
    #[test]
    fn protected_store_rejects_wrong_key() {
        let root = temp_root("wrongkey");
        let key = SecureStoreKey::generate().unwrap();
        {
            let mut store = ProtectedFileStore::open_for_unit_test(&root, key).unwrap();
            store.put("slot", b"value").unwrap();
        }
        let other = SecureStoreKey::generate().unwrap();
        let mut store = ProtectedFileStore::open_for_unit_test(&root, other).unwrap();
        assert_eq!(store.get("slot"), Err(StoreError::Decrypt));
        fs::remove_dir_all(&root).unwrap();
    }

    /// 覆盖写入必须原子替换旧值，且不遗留临时文件。
    #[test]
    fn protected_store_overwrites_without_temp_leftovers() {
        let root = temp_root("overwrite");
        let key = SecureStoreKey::generate().unwrap();
        let mut store = ProtectedFileStore::open_for_unit_test(&root, key).unwrap();
        store.put("slot", b"value-one").unwrap();
        store.put("slot", b"value-two").unwrap();
        let loaded = store.get("slot").unwrap().unwrap();
        assert_eq!(&*loaded, b"value-two");
        // 原子替换后目录中应只剩一个密封文件，不能出现临时文件。
        let entries: Vec<PathBuf> = fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .collect();
        assert_eq!(entries.len(), 1, "unexpected leftover files: {entries:?}");
        assert!(
            entries[0]
                .extension()
                .is_some_and(|extension| extension == "sealed")
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// 没有门禁变量时公开入口必须拒绝，避免误用测试存储承载真实身份。
    #[test]
    fn test_store_requires_gate() {
        if std::env::var(ProtectedFileStore::TEST_GATE_ENV).is_ok() {
            return;
        }
        let root = temp_root("gate");
        let key = SecureStoreKey::generate().unwrap();
        assert_eq!(
            ProtectedFileStore::open_for_test(&root, key).unwrap_err(),
            StoreError::GateClosed
        );
        fs::remove_dir_all(&root).unwrap();
    }
}
