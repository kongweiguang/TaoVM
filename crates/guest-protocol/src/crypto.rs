// @author kongweiguang
//! 配对凭证、通道绑定证明与十六进制工具。
//!
//! 组合方式遵守标准构造：先由 TLS 1.3 导出通道绑定密钥材料（RFC 5705），
//! 再用 HKDF-SHA256 把一次性凭证与导出材料绑定，最后用 HMAC-SHA256 对
//! 配对转录做双向确认。凭证本身不在网络上传输，也不落盘明文：
//! 宿主只在配对窗口内持有内存副本，持久层只保存哈希。
//!
//! 这样做的原因：一次性凭证可能只有几十位熵，若直接对转录做 HMAC，被动
//! 窃听者可以离线暴力猜测；混入只有两端知道的 TLS exporter 后，猜测必须
//! 重新握手，且无法伪造通道绑定。

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{ProtocolError, ProtocolResult};

/// 配对证明长度。
pub const PROOF_LEN: usize = 32;

/// TLS 导出标签；改动会让新旧端无法配对，必须随主版本一起升级。
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-TaoVM-pairing-v1";

/// 来宾方向证明的 HKDF 用途标签，与宿主方向分开避免证明可互换。
pub const GUEST_PROOF_DOMAIN: &[u8] = b"taovm/pairing/v1/guest-proof";

/// 宿主方向证明的 HKDF 用途标签。
pub const HOST_PROOF_DOMAIN: &[u8] = b"taovm/pairing/v1/host-proof";

/// 转录前缀，避免同一密钥被其它用途复用。
const TRANSCRIPT_PREFIX: &[u8] = b"taovm-pairing-transcript-v1";

/// 一次性配对凭证。
///
/// 只允许从系统随机源生成或由测试经匿名管道注入；不实现 `Display`，
/// `Debug` 固定打码，降低被日志意外记录的机会。
#[derive(Clone)]
pub struct PairingToken([u8; 32]);

impl PairingToken {
    /// 从系统随机源生成 256 位凭证。
    ///
    /// 用 ring 的 `SystemRandom` 而不是时间或 PID 派生：配对凭证是唯一
    /// 能证明“用户同意配对”的秘密，熵不足会让在线猜测变得可行。
    pub fn generate() -> ProtocolResult<Self> {
        let mut bytes = [0u8; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| ProtocolError::Crypto {
                reason: "system random source unavailable",
            })?;
        Ok(Self(bytes))
    }

    /// 从 64 位十六进制字符串恢复凭证（测试或安全注入通道使用）。
    ///
    /// 该入口不校验熵，调用方必须保证来源可信；生产路径应使用
    /// [`PairingToken::generate`] 并在宿主端显示给用户确认。
    pub fn from_hex(value: &str) -> ProtocolResult<Self> {
        let mut bytes = Zeroizing::new(from_hex(value)?);
        let array: [u8; 32] =
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| ProtocolError::InvalidInput {
                    reason: "pairing token must be exactly 32 bytes",
                })?;
        bytes.zeroize();
        Ok(Self(array))
    }

    /// 导出凭证字节，仅供配对证明与宿主内存校验使用。
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// 导出 64 位十六进制表示。
    ///
    /// 只在宿主界面展示、或经匿名管道做安全测试注入时使用；禁止写入命令行、
    /// 环境变量、普通日志或明文文件。
    pub fn to_hex(&self) -> String {
        to_hex(&self.0)
    }

    /// 计算用于持久层比对与日志关联的哈希；不暴露原凭证。
    pub fn hash(&self) -> TokenHash {
        let digest = Sha256::digest(self.0);
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&digest);
        TokenHash(bytes)
    }
}

impl Drop for PairingToken {
    /// 凭证离开作用域时清零，减少内存转储与调试器残留的机会。
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for PairingToken {
    /// 固定打码，禁止通过 `{:?}` 意外打印凭证。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PairingToken(«redacted»)")
    }
}

/// 配对凭证的 SHA-256 哈希，用于单次消费判断与常量时间比较。
#[derive(Clone, PartialEq, Eq)]
pub struct TokenHash([u8; 32]);

impl TokenHash {
    /// 常量时间比较，避免按字节提前返回泄漏哈希前缀。
    pub fn matches(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }

    /// 计算令牌哈希，供宿主在收到证明时比对。
    pub fn of(token: &PairingToken) -> Self {
        token.hash()
    }

    /// 调试输出不含哈希本体，避免把可离线比对的材料写进日志。
    pub fn debug_label(&self) -> &'static str {
        "token-hash"
    }
}

impl std::fmt::Debug for TokenHash {
    /// 固定打码，避免把可离线比对的哈希写入日志。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("TokenHash(«redacted»)")
    }
}

/// 计算某方向的配对证明。
///
/// `exporter` 必须来自当前 TLS 会话；`transcript` 必须覆盖双方身份、绑定、
/// 版本、能力与随机数。任何一项缺失都会让证明可跨会话重放。
pub fn pairing_proof(
    token: &PairingToken,
    exporter: &[u8; 32],
    domain: &[u8],
    transcript: &[u8],
) -> ProtocolResult<[u8; PROOF_LEN]> {
    let hkdf = Hkdf::<Sha256>::new(Some(exporter), token.as_bytes());
    let mut key = [0u8; 32];
    hkdf.expand(domain, &mut key)
        .map_err(|_| ProtocolError::Crypto {
            reason: "pairing key derivation failed",
        })?;
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(&key).map_err(|_| ProtocolError::Crypto {
            reason: "pairing MAC initialization failed",
        })?;
    mac.update(TRANSCRIPT_PREFIX);
    mac.update(transcript);
    let tag = mac.finalize().into_bytes();
    key.zeroize();
    let mut output = [0u8; PROOF_LEN];
    output.copy_from_slice(&tag);
    Ok(output)
}

/// 常量时间校验配对证明。
pub fn verify_pairing_proof(expected: &[u8; PROOF_LEN], received: &[u8]) -> bool {
    if received.len() != PROOF_LEN {
        return false;
    }
    expected.ct_eq(received).into()
}

/// 宿主本次运行的秘密。
///
/// 由宿主在每次运行启动时生成或注入，只提供给本次运行的可信来宾启动路径；
/// 不写入持久存储，也不由客户端上报。旧快照即使知道旧秘密、甚至篡改任何
/// 数字字段，也无法证明当前运行秘密。
#[derive(Clone)]
pub struct RunSecret([u8; 32]);

impl RunSecret {
    /// 从系统随机源生成 256 位秘密。
    pub fn generate() -> ProtocolResult<Self> {
        let mut bytes = [0u8; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| ProtocolError::Crypto {
                reason: "system random source unavailable",
            })?;
        Ok(Self(bytes))
    }

    /// 从 32 字节恢复；用于宿主内部把「本次运行会话」给出的凭据装上，
    /// 不经过十六进制文本，避免秘密被多复制一份到可打印形式。
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// 从 64 位十六进制恢复；用于宿主/工具启动期的受保护注入。
    pub fn from_hex(value: &str) -> ProtocolResult<Self> {
        let mut bytes = Zeroizing::new(from_hex(value)?);
        let array: [u8; 32] =
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| ProtocolError::InvalidInput {
                    reason: "run secret must be exactly 32 bytes",
                })?;
        bytes.zeroize();
        Ok(Self(array))
    }

    /// 导出字节供运行证明使用。
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// 导出 64 位十六进制，用于安全测试注入或宿主/工具启动期传递。
    ///
    /// 禁止写入普通日志、命令行或明文文件。
    pub fn to_hex(&self) -> String {
        crate::crypto::to_hex(&self.0)
    }
}

impl Drop for RunSecret {
    /// 离开作用域时清零，避免运行秘密长期驻留。
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for RunSecret {
    /// 固定打码，禁止通过 Debug 泄漏运行秘密。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RunSecret(«redacted»)")
    }
}

/// 运行绑定证明前缀。
const RUN_PROOF_PREFIX: &[u8] = b"taovm-run-proof-v1";

/// 计算本次运行绑定证明。
///
/// 密钥是宿主本次运行的高熵秘密，消息包含 TLS exporter 与调用方转录，
/// 因此旧运行的证明不能跨会话重放，旧快照也不能靠改数字字段获得当前权限。
pub fn run_proof(
    secret: &RunSecret,
    exporter: &[u8; 32],
    transcript: &[u8],
) -> ProtocolResult<[u8; 32]> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).map_err(|_| {
        ProtocolError::Crypto {
            reason: "run proof MAC initialization failed",
        }
    })?;
    mac.update(RUN_PROOF_PREFIX);
    mac.update(exporter);
    mac.update(transcript);
    let tag = mac.finalize().into_bytes();
    let mut output = [0u8; 32];
    output.copy_from_slice(&tag);
    Ok(output)
}

/// 常量时间校验运行绑定证明。
pub fn verify_run_proof(expected: &[u8; 32], received: &[u8]) -> bool {
    if received.len() != 32 {
        return false;
    }
    expected.ct_eq(received).into()
}

/// 生成 32 字节随机数（会话 nonce 等），失败即拒绝继续，不退回弱随机。
pub fn random_nonce() -> ProtocolResult<[u8; 32]> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ProtocolError::Crypto {
            reason: "system random source unavailable",
        })?;
    Ok(bytes)
}

/// 字节转小写十六进制。
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

/// 小写或大写十六进制转字节。
///
/// 只接受偶数长度，避免截断半个字节；错误信息不包含输入内容，
/// 防止把密钥片段带进错误日志。
pub fn from_hex(value: &str) -> ProtocolResult<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return Err(ProtocolError::InvalidInput {
            reason: "hex input has odd length",
        });
    }
    let mut output = Vec::with_capacity(value.len() / 2);
    let bytes = value.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

/// 单个十六进制字符转半字节。
fn hex_value(byte: u8) -> ProtocolResult<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ProtocolError::InvalidInput {
            reason: "hex input contains non-hex character",
        }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 证明必须对转录与 exporter 敏感，修改任一字节即失效。
    #[test]
    fn proof_binds_transcript_and_exporter() {
        let token = PairingToken::from_hex(&"11".repeat(32)).unwrap();
        let exporter_a = [0x22u8; 32];
        let exporter_b = [0x23u8; 32];
        let transcript = b"pairing-transcript";
        let proof = pairing_proof(&token, &exporter_a, GUEST_PROOF_DOMAIN, transcript).unwrap();
        let same = pairing_proof(&token, &exporter_a, GUEST_PROOF_DOMAIN, transcript).unwrap();
        assert!(verify_pairing_proof(&proof, &same));
        assert!(!verify_pairing_proof(
            &proof,
            &pairing_proof(&token, &exporter_b, GUEST_PROOF_DOMAIN, transcript).unwrap()
        ));
        assert!(!verify_pairing_proof(
            &proof,
            &pairing_proof(&token, &exporter_a, GUEST_PROOF_DOMAIN, b"other").unwrap()
        ));
    }

    /// 两个方向的证明不能互换。
    #[test]
    fn guest_and_host_domains_are_separated() {
        let token = PairingToken::from_hex(&"33".repeat(32)).unwrap();
        let exporter = [0x44u8; 32];
        let guest = pairing_proof(&token, &exporter, GUEST_PROOF_DOMAIN, b"t").unwrap();
        let host = pairing_proof(&token, &exporter, HOST_PROOF_DOMAIN, b"t").unwrap();
        assert_ne!(guest, host);
    }

    /// 调试输出不得出现凭证或哈希内容。
    #[test]
    fn debug_output_is_redacted() {
        let token = PairingToken::from_hex(&"55".repeat(32)).unwrap();
        let rendered = format!("{token:?} {:?}", token.hash());
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains("55"));
    }

    /// 运行证明必须绑定运行秘密、TLS exporter 与转录。
    #[test]
    fn run_proof_binds_secret_channel_and_transcript() {
        let secret = RunSecret::from_hex(&"66".repeat(32)).unwrap();
        let other = RunSecret::from_hex(&"77".repeat(32)).unwrap();
        let exporter = [0x88u8; 32];
        let proof = run_proof(&secret, &exporter, b"run-transcript").unwrap();
        assert!(verify_run_proof(&proof, &proof));
        assert!(!verify_run_proof(
            &proof,
            &run_proof(&other, &exporter, b"run-transcript").unwrap()
        ));
        assert!(!verify_run_proof(
            &proof,
            &run_proof(&secret, &[0x89u8; 32], b"run-transcript").unwrap()
        ));
        assert!(!verify_run_proof(
            &proof,
            &run_proof(&secret, &exporter, b"other").unwrap()
        ));
    }

    /// 运行秘密 Debug 必须打码。
    #[test]
    fn run_secret_debug_is_redacted() {
        let secret = RunSecret::from_hex(&"99".repeat(32)).unwrap();
        let rendered = format!("{secret:?}");
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains("99"));
    }

    /// 从字节构造与从十六进制构造必须等价；否则宿主注入路径与工具注入路径
    /// 会算出不同的运行证明，只会在真实连接时才暴露。
    #[test]
    fn run_secret_from_bytes_matches_hex() {
        let raw = [0x5au8; 32];
        let from_bytes = RunSecret::from_bytes(raw);
        let from_hex = RunSecret::from_hex(&to_hex(&raw)).unwrap();
        let exporter = [0x11u8; 32];
        assert_eq!(
            run_proof(&from_bytes, &exporter, b"t").unwrap(),
            run_proof(&from_hex, &exporter, b"t").unwrap()
        );
    }
}
