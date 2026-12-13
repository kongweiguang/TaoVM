// @author kongweiguang

//! SHA-256 实测。
//!
//! 运行时包有数百个文件、固件可达数十 MB，因此采用固定 64 KiB 缓冲流式计算，
//! 不在内存中保留整个文件。每个分块前检查取消与截止时间，让大目录校验也能被
//! UI 取消；I/O、取消、超时三种失败分开返回，调用方才能决定是记 `Unknown` 还是
//! 直接终止整个探测。

use crate::CancelToken;
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;
use std::time::Instant;

/// 文件哈希与大小。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileDigest {
    pub sha256: String,
    pub size_bytes: u64,
}

/// 哈希失败分类。`TimedOut` 只影响当前文件所在分区，取消则终止整个探测。
#[derive(Debug)]
pub(crate) enum HashError {
    Io(io::Error),
    Cancelled,
    TimedOut,
}

impl fmt::Display for HashError {
    /// 供分区报告拼装原因；不包含文件内容或绝对路径。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "读取失败: {error}"),
            Self::Cancelled => formatter.write_str("哈希计算已取消"),
            Self::TimedOut => formatter.write_str("哈希计算超时"),
        }
    }
}

/// 流式计算文件 SHA-256 和字节数。
///
/// 约束：调用方传入的 `deadline` 是整个探测的截止时间，而不是单文件超时；
/// 这样多个文件累计耗时也不会突破总预算。
pub(crate) fn hash_file(
    path: &Path,
    cancel: &CancelToken,
    deadline: Instant,
) -> Result<FileDigest, HashError> {
    if cancel.is_cancelled() {
        return Err(HashError::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(HashError::TimedOut);
    }

    let file = File::open(path).map_err(HashError::Io)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut size_bytes = 0_u64;

    loop {
        if cancel.is_cancelled() {
            return Err(HashError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(HashError::TimedOut);
        }

        let read = reader.read(&mut buffer).map_err(HashError::Io)?;
        if read == 0 {
            break;
        }
        let chunk = buffer.get(..read).ok_or_else(|| {
            HashError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "读取长度超出缓冲区",
            ))
        })?;
        hasher.update(chunk);
        size_bytes = size_bytes.saturating_add(read as u64);
    }

    Ok(FileDigest {
        sha256: to_hex(&hasher.finalize()),
        size_bytes,
    })
}

/// 对已经在内存中的小文件（清单）计算哈希，避免重复打开同一文件。
pub(crate) fn hash_bytes(bytes: &[u8]) -> String {
    to_hex(&Sha256::digest(bytes))
}

/// 小写十六进制输出。报告和清单比较统一使用小写，避免大小写造成假不一致。
fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::{hash_bytes, to_hex};

    /// 用 NIST 的 “abc” 向量固定十六进制输出，防止将来换实现时悄悄改变报告口径。
    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            hash_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// 空输入也应有稳定结果，覆盖 `to_hex` 长度为零的边界。
    #[test]
    fn sha256_empty_vector() {
        assert_eq!(
            hash_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// 固定十六进制映射，避免报告使用大写而清单使用小写导致误判。
    #[test]
    fn hex_is_lowercase() {
        assert_eq!(to_hex(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
    }
}
