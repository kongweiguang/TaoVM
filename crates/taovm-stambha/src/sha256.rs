// @author kongweiguang
//! SHA-256 与有界文件哈希（基于 sha2）。
//!
//! 为什么用 sha2 而不是自实现：产品仓要求 `forbid(unsafe_code)`、依赖成熟库；自写
//! 密码学既难复核也难保证常量时间等性质。本模块只保留三件与信任边界相关的事：
//! - 单文件大小上限，先 `metadata` 再分块读，拒绝把不受信任的大文件整个读进内存；
//! - 只读打开、分段喂入，调用方无法借哈希过程写入运行时目录；
//! - 哈希文本格式校验（64 位小写 hex），避免"期望值随便填"导致校验恒假。

use crate::error::{Error, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// 单文件哈希上限。运行时包最大文件约 66 MiB，1 GiB 足够宽裕又能挡住异常输入。
pub const MAX_HASH_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;

/// 字节串哈希（测试向量、清单摘要、标记文件都用它）。
pub fn hash_bytes(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// 小写 hex 编码。sha2 的摘要实现了 `LowerHex`，但显式编码更直观且不受版本影响。
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// 计算文件哈希并返回 (hex, 字节数)。
///
/// 取舍：先看 `metadata` 再读，读取过程中也累计计数并复查上限——
/// 文件在哈希期间被追加时同样会失败，而不是无界读取。
pub fn hash_file(path: &Path, max_bytes: u64) -> Result<(String, u64)> {
    let meta = std::fs::metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            Error::MissingFile {
                path: path.display().to_string(),
            }
        } else {
            Error::io(format!("stat {}", path.display()), &err)
        }
    })?;
    if !meta.is_file() {
        return Err(Error::verification(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(Error::TooLarge {
            path: path.display().to_string(),
            limit: max_bytes,
            actual: Some(meta.len()),
        });
    }
    let mut file =
        File::open(path).map_err(|err| Error::io(format!("open {}", path.display()), &err))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0u64;
    loop {
        let read = file
            .read(&mut buf)
            .map_err(|err| Error::io(format!("read {}", path.display()), &err))?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > max_bytes {
            return Err(Error::TooLarge {
                path: path.display().to_string(),
                limit: max_bytes,
                actual: Some(total),
            });
        }
        hasher.update(&buf[..read]);
    }
    Ok((hex(&hasher.finalize()), total))
}

/// 校验一个"看起来像 SHA-256"的十六进制串。清单、锁与批准清单的哈希字段都过这一关。
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil;

    /// 用 FIPS/NIST 公开向量确认底层实现接线正确（空串、abc、448 位串、百万个 a）。
    #[test]
    fn matches_nist_vectors() {
        assert_eq!(
            hash_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hash_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hash_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let million = vec![b'a'; 1_000_000];
        assert_eq!(
            hash_bytes(&million),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    /// 分块读取必须与一次性哈希一致；文件哈希正是走分块路径。
    #[test]
    fn file_hash_matches_in_memory_hash() {
        let dir = fsutil::unique_dir(&std::env::temp_dir(), "taovm-hash").expect("dir");
        let path = dir.join("sample.bin");
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &data).expect("write");
        let (digest, size) = hash_file(&path, MAX_HASH_FILE_BYTES).expect("hash");
        assert_eq!(size, data.len() as u64);
        assert_eq!(digest, hash_bytes(&data));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 超过上限必须拒绝，且报告实际大小，便于定位"传错了文件"。
    #[test]
    fn rejects_oversized_file_and_bad_digest_text() {
        let dir = fsutil::unique_dir(&std::env::temp_dir(), "taovm-hash").expect("dir");
        let path = dir.join("big.bin");
        std::fs::write(&path, vec![0u8; 128]).expect("write");
        let err = hash_file(&path, 127).expect_err("too large");
        assert_eq!(err.code(), "too_large");
        assert!(!is_sha256_hex("dbe45f25"));
        assert!(!is_sha256_hex(&"z".repeat(64)));
        assert!(is_sha256_hex(
            "dbe45f257cf158e39ccc80a4f618966dffb0eba09dd846cd052a42ca91e5d06a"
        ));
        std::fs::remove_dir_all(&dir).ok();
    }
}
