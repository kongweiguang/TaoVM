// @author kongweiguang
//! SHA-256 内容摘要与十六进制线格式。
//!
//! 摘要是文件提交、剪贴板回执和去重的唯一内容凭据。比较使用常量时间实现，
//! 避免把摘要比较变成可计时的旁路；线上统一小写十六进制，便于跨语言核对。
//! 摘要不可逆，Debug 输出不包含原始内容。

use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;

use crate::error::TransferError;

/// 32 字节 SHA-256 摘要。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Digest([u8; 32]);

impl Digest {
    /// 计算一段字节的摘要。
    pub fn of_bytes(bytes: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        digest_from_output(hasher.finalize())
    }

    /// 严格解析 64 位十六进制摘要。
    ///
    /// 只接受 ASCII 十六进制，拒绝空白、`0x` 前缀和分隔符；宽松解析会让
    /// 不同实现写出不同线格式，回执核对时容易误判。
    pub fn from_hex(value: &str) -> Result<Self, TransferError> {
        if value.len() != 64 {
            return Err(TransferError::InvalidInput {
                reason: "digest must be 64 hexadecimal characters",
            });
        }
        let source = value.as_bytes();
        let mut bytes = [0u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            let high = nibble(source[index * 2]).ok_or(TransferError::InvalidInput {
                reason: "digest contains a non-hexadecimal character",
            })?;
            let low = nibble(source[index * 2 + 1]).ok_or(TransferError::InvalidInput {
                reason: "digest contains a non-hexadecimal character",
            })?;
            *byte = (high << 4) | low;
        }
        Ok(Self(bytes))
    }

    /// 输出小写十六进制，作为线上与日志中的稳定表示。
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut output = String::with_capacity(64);
        for byte in self.0 {
            output.push(char::from(HEX[usize::from(byte >> 4)]));
            output.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        output
    }

    /// 只读字节视图，供文件校验与测试使用。
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// 常量时间比较。
    ///
    /// 摘要不是密钥，但比较结果会影响“是否提交文件”，仍按不可信输入处理。
    pub fn equals(&self, other: &Self) -> bool {
        bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

impl std::fmt::Debug for Digest {
    /// 摘要可以进入诊断；它不能还原内容，也不包含路径。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Digest(")?;
        formatter.write_str(&self.to_hex())?;
        formatter.write_str(")")
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

impl Serialize for Digest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_hex(&value).map_err(serde::de::Error::custom)
    }
}

/// 按解码后的 RGBA 像素与尺寸计算图片稳定摘要。
///
/// 为什么不用 PNG 文件字节：系统剪贴板往返（RGBA → PNG 重编码）可能改变
/// 压缩级别、过滤与辅助块，但同一像素内容必须视为同一张图片；否则回环抑制
/// 会把刚写入的图片当成新内容反复回传。域分隔前缀避免与普通文件/文本摘要
/// 语义混用。
pub fn digest_rgba_image(width: u32, height: u32, rgba: &[u8]) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(b"taovm-image-rgba-v1\0");
    hasher.update(width.to_be_bytes());
    hasher.update(height.to_be_bytes());
    hasher.update((rgba.len() as u64).to_be_bytes());
    hasher.update(rgba);
    digest_from_output(hasher.finalize())
}

/// 读取普通文件并流式计算长度与 SHA-256。
///
/// 用于调用方在接收完成后核对目标文件；不返回路径，错误只保留 I/O 种类。
/// 调用方必须自己确认路径所属的落点，不能把任意用户路径交给本函数做删除或
/// 替换。
pub fn digest_file(path: &Path) -> Result<(u64, Digest), TransferError> {
    let mut file = File::open(path).map_err(TransferError::io)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut length = 0u64;
    loop {
        let read = file.read(&mut buffer).map_err(TransferError::io)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        length = length.saturating_add(read as u64);
    }
    Ok((length, digest_from_output(hasher.finalize())))
}

/// 流式摘要器。
///
/// 文件按块读取与哈希共用同一份数据，避免为了摘要再读一遍磁盘；接收端也在
/// 写入暂存文件的同时累积摘要，提交前一次核对。
pub(crate) struct DigestHasher(Sha256);

impl DigestHasher {
    /// 创建空摘要器。
    pub(crate) fn new() -> Self {
        Self(Sha256::new())
    }

    /// 追加一段已读取或已接收的字节。
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    /// 结束并输出摘要。
    pub(crate) fn finish(self) -> Digest {
        digest_from_output(self.0.finalize())
    }

    /// 在不移动哈希器的情况下取当前摘要快照。
    ///
    /// 用于会话断开时记录已接收部分的摘要；恢复时重新读取暂存文件并比对，
    /// 以便发现暂存被截断或篡改，而不是直接信任字节数。
    pub(crate) fn snapshot(&self) -> Digest {
        let hasher = self.0.clone();
        digest_from_output(hasher.finalize())
    }
}

/// 把 sha2 输出复制为固定数组，避免依赖泛型数组的内部布局。
fn digest_from_output(output: sha2::digest::Output<Sha256>) -> Digest {
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&output);
    Digest(bytes)
}

/// 解析单个十六进制半字节。
fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 已知向量能固定线格式，防止摘要实现或大小写漂移。
    #[test]
    fn known_vector_and_hex_roundtrip() {
        let digest = Digest::of_bytes(b"abc");
        assert_eq!(
            digest.to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(Digest::from_hex(&digest.to_hex()).unwrap(), digest);
        assert!(digest.equals(&Digest::of_bytes(b"abc")));
        assert!(!digest.equals(&Digest::of_bytes(b"abd")));
    }

    /// 摘要解析必须拒绝长度错误和非十六进制字符，避免接受半截凭据。
    #[test]
    fn malformed_hex_is_rejected() {
        assert!(Digest::from_hex("").is_err());
        assert!(Digest::from_hex(&"z".repeat(64)).is_err());
        assert!(Digest::from_hex(&"a".repeat(63)).is_err());
    }
}
