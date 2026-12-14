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

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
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

/// 运行凭据包装密钥的 HKDF 用途标签。
///
/// 与 guest/host 两个方向的配对证明分开，保证同一份「凭证 + TLS 导出材料」
/// 不会被复用到另一条协议路径上。
pub const RUN_CREDENTIAL_KEY_DOMAIN: &[u8] = b"taovm/pairing/v1/run-credential-key";

/// 运行凭据附加认证数据前缀；变更必须同时升级协议次版本。
const RUN_CREDENTIAL_PREFIX: &[u8] = b"taovm-run-credential-v1";

/// 运行凭据回执的用途前缀，与密封/证明域分开。
const RUN_CREDENTIAL_RECEIPT_PREFIX: &[u8] = b"taovm-run-credential-receipt-v1";

/// 运行凭据 nonce 长度（XChaCha20-Poly1305）。
const RUN_CREDENTIAL_NONCE_LEN: usize = 24;

/// 设备续期包装密钥的 HKDF 用途标签。
///
/// 与配对交付分开：同一 TLS exporter 在两个用途上派生出的密钥互不等价。
pub const REFRESH_CREDENTIAL_KEY_DOMAIN: &[u8] = b"taovm/device-refresh/v1/run-credential-key";

/// 设备续期 HKDF 的固定输入密钥材料。
///
/// 不含秘密：真正的熵来自每连接唯一的 TLS exporter（作为 salt）。
const REFRESH_CREDENTIAL_IKM: &[u8] = b"taovm-device-refresh-v1";

/// 设备续期附加认证数据前缀；变更必须同时升级协议次版本。
const REFRESH_CREDENTIAL_PREFIX: &[u8] = b"taovm-device-refresh-grant-v1";

/// 设备刷新证明的签名领域前缀。
///
/// 与 TLS 握手签名、配对证明分开，同一身份密钥不会在不同协议路径上产生
/// 可互換的签名。
pub const REFRESH_PROOF_PREFIX: &[u8] = b"taovm-device-refresh-proof-v1";

/// 密封运行凭据长度：32 字节秘密 + 16 字节认证标签。
const RUN_CREDENTIAL_LEN: usize = 48;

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

/// 一次性凭证派生的运行凭据包装密钥。
///
/// 运行秘密不能长期保存在来宾配置里：首次配对时由宿主在**已认证的 TLS 通道**
/// 上用这份密钥加密交付，来宾解密后只留在受保护内存。因此密钥必须同时绑定
/// 「用户输入的一次性凭证」与「本次 TLS 会话导出材料」：只有真正持有凭证、
/// 且处于同一条已认证通道的对端才能解开，被动窃听者即使看到密文也无法离线
/// 猜测。`Debug` 打码，离开作用域由 `Zeroizing` 清零。
pub struct RunCredentialKey(Zeroizing<[u8; 32]>);

impl RunCredentialKey {
    /// 由一次性凭证与当前 TLS exporter 派生包装密钥。
    ///
    /// 参数顺序遵循 HKDF 的标准用法：exporter 作为 salt（每连接唯一），
    /// 凭证作为输入密钥材料。这样同一凭证在不同连接上得到不同密钥，
    /// 跨连接重放密文必然解不开。
    pub fn derive(token: &PairingToken, exporter: &[u8; 32]) -> ProtocolResult<Self> {
        let hkdf = Hkdf::<Sha256>::new(Some(exporter), token.as_bytes());
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf.expand(RUN_CREDENTIAL_KEY_DOMAIN, key.as_mut())
            .map_err(|_| ProtocolError::Crypto {
                reason: "run credential key derivation failed",
            })?;
        Ok(Self(key))
    }

    /// 构造 AEAD 实例；密钥只在构造函数内部短暂存在。
    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&Key::from(*self.0))
    }

    /// 构造附加认证数据：固定前缀 + 配对转录。
    ///
    /// 转录已包含双方身份、TLS 会话、配对标识、宿主代次与能力，因此密文
    /// 不能跨会话、跨代次、跨机器搬用。
    fn aad(transcript: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(RUN_CREDENTIAL_PREFIX.len() + transcript.len());
        aad.extend_from_slice(RUN_CREDENTIAL_PREFIX);
        aad.extend_from_slice(transcript);
        aad
    }

    /// 加密运行秘密；nonce 每次重新随机生成。
    pub fn seal(
        &self,
        transcript: &[u8],
        secret: &RunSecret,
    ) -> ProtocolResult<SealedRunCredential> {
        let nonce_bytes = random_nonce()?;
        let nonce = XNonce::from({
            let mut bytes = [0u8; RUN_CREDENTIAL_NONCE_LEN];
            bytes.copy_from_slice(&nonce_bytes[..RUN_CREDENTIAL_NONCE_LEN]);
            bytes
        });
        let aad = Self::aad(transcript);
        let ciphertext = self
            .cipher()
            .encrypt(
                &nonce,
                Payload {
                    msg: secret.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| ProtocolError::Crypto {
                reason: "run credential sealing failed",
            })?;
        let ciphertext: [u8; RUN_CREDENTIAL_LEN] =
            ciphertext
                .as_slice()
                .try_into()
                .map_err(|_| ProtocolError::Crypto {
                    reason: "run credential length is unexpected",
                })?;
        Ok(SealedRunCredential {
            nonce: *nonce.as_ref(),
            ciphertext,
        })
    }

    /// 解密运行秘密；凭证错误、通道不同或转录不一致都返回固定原因。
    pub fn open(
        &self,
        transcript: &[u8],
        sealed: &SealedRunCredential,
    ) -> ProtocolResult<RunSecret> {
        let aad = Self::aad(transcript);
        let plaintext = Zeroizing::new(
            self.cipher()
                .decrypt(
                    &XNonce::from(sealed.nonce),
                    Payload {
                        msg: &sealed.ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| ProtocolError::Crypto {
                    reason: "run credential decryption failed",
                })?,
        );
        let bytes: [u8; 32] =
            plaintext
                .as_slice()
                .try_into()
                .map_err(|_| ProtocolError::Crypto {
                    reason: "run credential plaintext length is unexpected",
                })?;
        Ok(RunSecret::from_bytes(bytes))
    }

    /// 计算「已解出本次运行秘密」的回执。
    ///
    /// 回执绑定配对转录与**解密后的秘密**：只有真正拿到并解出秘密的来宾才能
    /// 算出它。宿主据此才把身份写入注册表，避免“宿主已显示已配对、来宾却没拿到
    /// 凭据”的伪状态；断线、崩溃或撤销都不能靠一条早到的登记绕过它。
    pub fn receipt(&self, transcript: &[u8], secret: &RunSecret) -> ProtocolResult<[u8; 32]> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0[..]).map_err(|_| {
            ProtocolError::Crypto {
                reason: "run credential receipt MAC initialization failed",
            }
        })?;
        mac.update(RUN_CREDENTIAL_RECEIPT_PREFIX);
        mac.update(transcript);
        mac.update(secret.as_bytes());
        let tag = mac.finalize().into_bytes();
        let mut output = [0u8; 32];
        output.copy_from_slice(&tag);
        Ok(output)
    }

    /// 常量时间校验回执；长度不符或计算失败一律返回 false。
    pub fn verify_receipt(&self, transcript: &[u8], secret: &RunSecret, received: &[u8]) -> bool {
        let Ok(expected) = self.receipt(transcript, secret) else {
            return false;
        };
        received.len() == expected.len() && expected.ct_eq(received).into()
    }
}

impl std::fmt::Debug for RunCredentialKey {
    /// 固定打码，禁止通过 Debug 把包装密钥写进日志。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RunCredentialKey(«redacted»)")
    }
}

/// 设备续期（P12i）的运行凭据包装密钥。
///
/// 与配对交付的区别：没有一次性凭证可用，密钥只能来自**本连接**的 TLS
/// exporter。因此它保证“只有这条已由持久身份完成双向认证的连接能解出宿主
/// 本次运行的秘密”；跨连接重放密文必然解不开。授权本身由证书、注册表、
/// 单次活跃会话回执与本机用户批准决定，这个密钥只负责交付的机密性与通道绑定。`Debug` 打码，
/// 离开作用域由 `Zeroizing` 清零。
pub struct RefreshCredentialKey(Zeroizing<[u8; 32]>);

impl RefreshCredentialKey {
    /// 由 TLS exporter 派生刷新包装密钥。
    ///
    /// HKDF 用 exporter 作为 salt，固定领域标签作为输入密钥材料；不引入
    /// 任何长期共享秘密，避免把“设备续期”变成一个新的可泄露凭证。
    pub fn derive(exporter: &[u8; 32]) -> ProtocolResult<Self> {
        let hkdf = Hkdf::<Sha256>::new(Some(exporter), REFRESH_CREDENTIAL_IKM);
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf.expand(REFRESH_CREDENTIAL_KEY_DOMAIN, key.as_mut())
            .map_err(|_| ProtocolError::Crypto {
                reason: "refresh credential key derivation failed",
            })?;
        Ok(Self(key))
    }

    /// 构造 AEAD 实例；密钥只在构造函数内部短暂存在。
    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&Key::from(*self.0))
    }

    /// 附加认证数据：固定前缀 + 刷新签署转录。
    fn aad(transcript: &[u8]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(REFRESH_CREDENTIAL_PREFIX.len() + transcript.len());
        aad.extend_from_slice(REFRESH_CREDENTIAL_PREFIX);
        aad.extend_from_slice(transcript);
        aad
    }

    /// 加密运行秘密；nonce 每次重新随机生成。
    pub fn seal(
        &self,
        transcript: &[u8],
        secret: &RunSecret,
    ) -> ProtocolResult<SealedRunCredential> {
        let nonce_bytes = random_nonce()?;
        let nonce = XNonce::from({
            let mut bytes = [0u8; RUN_CREDENTIAL_NONCE_LEN];
            bytes.copy_from_slice(&nonce_bytes[..RUN_CREDENTIAL_NONCE_LEN]);
            bytes
        });
        let ciphertext = self
            .cipher()
            .encrypt(
                &nonce,
                Payload {
                    msg: secret.as_bytes(),
                    aad: &Self::aad(transcript),
                },
            )
            .map_err(|_| ProtocolError::Crypto {
                reason: "refresh credential sealing failed",
            })?;
        let ciphertext: [u8; RUN_CREDENTIAL_LEN] =
            ciphertext
                .as_slice()
                .try_into()
                .map_err(|_| ProtocolError::Crypto {
                    reason: "refresh credential length is unexpected",
                })?;
        Ok(SealedRunCredential {
            nonce: *nonce.as_ref(),
            ciphertext,
        })
    }

    /// 解密运行秘密；通道不同、转录不一致或密文被改都返回固定原因。
    pub fn open(
        &self,
        transcript: &[u8],
        sealed: &SealedRunCredential,
    ) -> ProtocolResult<RunSecret> {
        let plaintext = Zeroizing::new(
            self.cipher()
                .decrypt(
                    &XNonce::from(sealed.nonce),
                    Payload {
                        msg: &sealed.ciphertext,
                        aad: &Self::aad(transcript),
                    },
                )
                .map_err(|_| ProtocolError::Crypto {
                    reason: "refresh credential decryption failed",
                })?,
        );
        let mut bytes: [u8; 32] =
            plaintext
                .as_slice()
                .try_into()
                .map_err(|_| ProtocolError::Crypto {
                    reason: "refresh credential plaintext length is unexpected",
                })?;
        let secret = RunSecret::from_bytes(bytes);
        bytes.zeroize();
        Ok(secret)
    }
}

impl std::fmt::Debug for RefreshCredentialKey {
    /// 固定打码，禁止通过 Debug 把包装密钥写进日志。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RefreshCredentialKey(«redacted»)")
    }
}

/// 已密封的运行凭据。
///
/// 只出现在配对确认帧里：网络与日志中都看不到运行秘密本身。`Debug` 只输出
/// 长度，避免把可离线比对的密文写进普通日志。
#[derive(Clone, PartialEq, Eq)]
pub struct SealedRunCredential {
    nonce: [u8; RUN_CREDENTIAL_NONCE_LEN],
    ciphertext: [u8; RUN_CREDENTIAL_LEN],
}

impl SealedRunCredential {
    /// 从线上十六进制字段恢复；长度不符属于协议违规，不做截断。
    pub fn from_hex(nonce: &str, ciphertext: &str) -> ProtocolResult<Self> {
        let nonce = Zeroizing::new(from_hex(nonce)?);
        let nonce: [u8; RUN_CREDENTIAL_NONCE_LEN] =
            nonce
                .as_slice()
                .try_into()
                .map_err(|_| ProtocolError::InvalidInput {
                    reason: "run credential nonce must be 24 bytes",
                })?;
        let ciphertext = from_hex(ciphertext)?;
        let ciphertext: [u8; RUN_CREDENTIAL_LEN] =
            ciphertext
                .as_slice()
                .try_into()
                .map_err(|_| ProtocolError::InvalidInput {
                    reason: "run credential must be 48 bytes",
                })?;
        Ok(Self { nonce, ciphertext })
    }

    /// 线上 nonce 字段。
    pub fn nonce_hex(&self) -> String {
        to_hex(&self.nonce)
    }

    /// 线上密文字段（含认证标签）。
    pub fn ciphertext_hex(&self) -> String {
        to_hex(&self.ciphertext)
    }
}

impl std::fmt::Debug for SealedRunCredential {
    /// 只输出长度，不输出密文内容。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealedRunCredential")
            .field("nonce_len", &RUN_CREDENTIAL_NONCE_LEN)
            .field("ciphertext_len", &RUN_CREDENTIAL_LEN)
            .finish()
    }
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

    /// 回执必须绑定秘密本体：只拿到凭证/转录而没有解出秘密的端算不出来。
    #[test]
    fn run_credential_receipt_binds_the_secret() {
        let token = PairingToken::from_hex(&"51".repeat(32)).unwrap();
        let exporter = [0x52u8; 32];
        let secret = RunSecret::from_hex(&"53".repeat(32)).unwrap();
        let other = RunSecret::from_hex(&"54".repeat(32)).unwrap();
        let transcript = b"pairing-transcript";

        let key = RunCredentialKey::derive(&token, &exporter).unwrap();
        let receipt = key.receipt(transcript, &secret).unwrap();
        assert!(key.verify_receipt(transcript, &secret, &receipt));
        assert!(!key.verify_receipt(transcript, &other, &receipt));
        assert!(!key.verify_receipt(b"other", &secret, &receipt));
        assert!(!key.verify_receipt(transcript, &secret, &receipt[..31]));

        // 另一条通道（exporter 不同）的回执不能在本通道使用。
        let other_key = RunCredentialKey::derive(&token, &[0x55u8; 32]).unwrap();
        assert!(!other_key.verify_receipt(transcript, &secret, &receipt));
    }

    /// 密封运行凭据只能在同一条通道、同一份转录上解开。
    #[test]
    fn run_credential_round_trip_binds_token_channel_and_transcript() {
        let token = PairingToken::from_hex(&"12".repeat(32)).unwrap();
        let other_token = PairingToken::from_hex(&"13".repeat(32)).unwrap();
        let exporter = [0x31u8; 32];
        let other_exporter = [0x32u8; 32];
        let secret = RunSecret::from_hex(&"34".repeat(32)).unwrap();
        let transcript = b"pairing-transcript";

        let key = RunCredentialKey::derive(&token, &exporter).unwrap();
        let sealed = key.seal(transcript, &secret).unwrap();
        let opened = key.open(transcript, &sealed).unwrap();
        assert_eq!(opened.as_bytes(), secret.as_bytes());

        // 另一条通道、另一份转录或错误的凭证都必须解不开。
        let other_channel = RunCredentialKey::derive(&token, &other_exporter).unwrap();
        assert!(other_channel.open(transcript, &sealed).is_err());
        assert!(key.open(b"other-transcript", &sealed).is_err());
        let wrong_token = RunCredentialKey::derive(&other_token, &exporter).unwrap();
        assert!(wrong_token.open(transcript, &sealed).is_err());

        // 线上往返不改变密文字节，且 Debug 不输出密文。
        let restored =
            SealedRunCredential::from_hex(&sealed.nonce_hex(), &sealed.ciphertext_hex()).unwrap();
        assert_eq!(restored, sealed);
        assert!(!format!("{sealed:?}").contains(&sealed.ciphertext_hex()));
    }

    /// 密文被篡改一个字节必须被认证标签拒绝；换一份秘密也不可能得到同一密文。
    #[test]
    fn run_credential_rejects_tampering_and_a_different_secret() {
        let token = PairingToken::from_hex(&"41".repeat(32)).unwrap();
        let exporter = [0x42u8; 32];
        let first = RunSecret::from_hex(&"43".repeat(32)).unwrap();
        let second = RunSecret::from_hex(&"44".repeat(32)).unwrap();
        let key = RunCredentialKey::derive(&token, &exporter).unwrap();
        let sealed = key.seal(b"t", &first).unwrap();
        assert_ne!(
            key.open(b"t", &sealed).unwrap().as_bytes(),
            second.as_bytes()
        );

        let mut ciphertext = from_hex(&sealed.ciphertext_hex()).unwrap();
        ciphertext[0] ^= 0xff;
        let tampered =
            SealedRunCredential::from_hex(&sealed.nonce_hex(), &to_hex(&ciphertext)).unwrap();
        assert!(key.open(b"t", &tampered).is_err());

        // 线上字段长度错误属于协议违规，不做截断或补零。
        assert!(SealedRunCredential::from_hex(&"00".repeat(16), &"00".repeat(48)).is_err());
        assert!(SealedRunCredential::from_hex(&"00".repeat(24), &"00".repeat(32)).is_err());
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
