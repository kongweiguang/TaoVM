// @author kongweiguang
//! 持久机器身份、证书事实与证书续期。
//!
//! 设计取舍：
//! - 持久身份只绑定机器 UUID，不再把运行代次写进证书。代次属于每次运行的
//!   生命周期信息，写在连接声明与注册表里，用于拒绝旧运行实例，不应迫使
//!   正常重启后重新生成密钥或重新配对。
//! - 身份密钥使用 ECDSA P-256 自签证书，复用 rustls/ring 的成熟实现；
//! - 证书 SAN 写入 `host|guest.<uuid>.taovm.invalid`，连接时比对指纹和 UUID；
//! - 通过「同一密钥重新签发证书」续期，SPKI 指纹不变，因此已配对对端无需
//!   重新配对；更换密钥则视为新身份，旧指纹必须撤销并重新配对。
//! - 本模块不提供任何导入真实系统密钥库的路径，持久化只经 `SecureStore`。

use std::fmt;

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, SigningKey,
};
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CertificateProblem, ProtocolError, ProtocolResult};
use crate::secure_store::SecureStore;

/// 默认证书有效期。
///
/// 五年只是初始值；`renew_identity_certificate` 支持用同一密钥续期，
/// 避免到期时所有已配对身份同时失效。
pub const DEFAULT_CERTIFICATE_VALIDITY: Duration = Duration::days(365 * 5);

/// 续期允许的最小有效期。
const MIN_CERTIFICATE_VALIDITY: Duration = Duration::hours(1);

/// 续期允许的最大有效期。
const MAX_CERTIFICATE_VALIDITY: Duration = Duration::days(3650);

/// 身份角色。方向固定：宿主只出示宿主证书，来宾只出示来宾证书。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityRole {
    /// 虚拟机宿主侧身份。
    Host,
    /// 来宾工具侧身份。
    Guest,
}

impl IdentityRole {
    /// SAN 前缀，用于把角色写进证书事实。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Guest => "guest",
        }
    }

    /// 该角色证书必须具备的扩展密钥用途。
    fn expected_eku(self) -> &'static str {
        match self {
            Self::Host => "server_auth",
            Self::Guest => "client_auth",
        }
    }
}

impl fmt::Display for IdentityRole {
    /// 输出协议中的角色名。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// 持久机器身份：只包含虚拟机 UUID。
///
/// 与运行代次分开的原因：代次每次运行可递增，但密钥与配对关系应保持稳定。
/// 若把代次写进证书，任何一次重启都要换密钥、换指纹并重新配对。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct MachineIdentity {
    /// 虚拟机 UUID。
    pub machine_uuid: Uuid,
}

impl MachineIdentity {
    /// 构造并校验机器身份；nil UUID 表示调用方漏填，直接拒绝。
    pub fn new(machine_uuid: Uuid) -> ProtocolResult<Self> {
        let identity = Self { machine_uuid };
        identity.validate()?;
        Ok(identity)
    }

    /// 校验机器 UUID 非 nil。
    pub fn validate(&self) -> ProtocolResult<()> {
        if self.machine_uuid.is_nil() {
            return Err(ProtocolError::InvalidInput {
                reason: "machine uuid must not be nil",
            });
        }
        Ok(())
    }

    /// 生成写入证书 SAN 的 DNS 名。
    ///
    /// 使用 `.invalid` 顶级域，确保该名称不会被公共 DNS 解析；SAN 只包含
    /// 角色与 UUID，不含运行代次。
    pub fn san(self, role: IdentityRole) -> String {
        format!("{}.{}.taovm.invalid", role.as_str(), self.machine_uuid)
    }

    /// 解析 SAN DNS 名，严格校验角色与 UUID 格式。
    fn from_san(name: &str) -> Result<(IdentityRole, Self), CertificateProblem> {
        let parts: Vec<&str> = name.split('.').collect();
        if parts.len() != 4 || parts[2] != "taovm" || parts[3] != "invalid" {
            return Err(CertificateProblem::MalformedMachineIdentity);
        }
        let role = match parts[0] {
            "host" => IdentityRole::Host,
            "guest" => IdentityRole::Guest,
            _ => return Err(CertificateProblem::MalformedMachineIdentity),
        };
        let machine_uuid =
            Uuid::parse_str(parts[1]).map_err(|_| CertificateProblem::MalformedMachineIdentity)?;
        if machine_uuid.is_nil() {
            return Err(CertificateProblem::MalformedMachineIdentity);
        }
        Ok((role, Self { machine_uuid }))
    }
}

impl fmt::Display for MachineIdentity {
    /// 输出机器 UUID，便于状态显示；不包含任何密钥材料。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.machine_uuid)
    }
}

/// 证书公钥指纹：证书 SPKI 的 SHA-256 小写十六进制。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Fingerprint(String);

impl Fingerprint {
    /// 从十六进制字符串构造并校验长度与字符集。
    pub fn from_hex(value: &str) -> ProtocolResult<Self> {
        if value.len() != 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ProtocolError::InvalidInput {
                reason: "fingerprint must be 64 lowercase hex characters",
            });
        }
        Ok(Self(value.to_owned()))
    }

    /// 计算证书 SPKI 的 SHA-256 指纹。
    ///
    /// 用 SPKI 而不是整张证书：证书续期会改变序列号与有效期，但持久身份
    /// 不应因此改变；只有公钥变化才算新身份。
    fn from_spki(spki_der: &[u8]) -> Self {
        let digest = Sha256::digest(spki_der);
        Self(crate::crypto::to_hex(&digest))
    }

    /// 返回小写十六进制表示，用于存储、比较与事件输出。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    /// 输出指纹十六进制。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// 从证书解析出的事实，不包含私钥。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateFacts {
    /// 证书声明的角色。
    pub role: IdentityRole,
    /// 证书声明的持久机器身份。
    pub machine_uuid: Uuid,
    /// SPKI 指纹。
    pub fingerprint: Fingerprint,
    /// 是否包含 serverAuth 用途。
    pub server_auth: bool,
    /// 是否包含 clientAuth 用途。
    pub client_auth: bool,
}

impl CertificateFacts {
    /// 解析并校验自签证书。
    ///
    /// 这里不接受 CA 链：TaoVM 的来宾身份是每机自签身份，信任来自配对时
    /// 固定的指纹，而不是公共 CA。若允许任意链，会把「谁签发」误当成
    /// 「是哪台机器」。因此要求证书能用自身公钥验证签名，并携带唯一 UUID。
    pub fn parse(der: &[u8]) -> Result<Self, CertificateProblem> {
        Self::parse_inner(der, true)
    }

    /// 解析证书但跳过有效期检查，仅供证书续期使用。
    ///
    /// 证书到期后仍需用原私钥重新签发；若这里强制有效期，续期入口会被
    /// 自己的过期证书挡住，导致只能换钥并重新配对。
    pub(crate) fn parse_allow_expired(der: &[u8]) -> Result<Self, CertificateProblem> {
        Self::parse_inner(der, false)
    }

    /// 解析证书事实；`check_validity` 为 false 时跳过时间检查。
    fn parse_inner(der: &[u8], check_validity: bool) -> Result<Self, CertificateProblem> {
        let (rest, certificate) =
            X509Certificate::from_der(der).map_err(|_| CertificateProblem::Malformed)?;
        if !rest.is_empty() {
            return Err(CertificateProblem::Malformed);
        }
        if check_validity && !certificate.validity().is_valid() {
            return Err(CertificateProblem::NotValidYet);
        }
        certificate
            .verify_signature(None)
            .map_err(|_| CertificateProblem::NotSelfSigned)?;

        let san = certificate
            .subject_alternative_name()
            .map_err(|_| CertificateProblem::Malformed)?
            .ok_or(CertificateProblem::MissingMachineIdentity)?;
        if san.value.general_names.len() != 1 {
            return Err(CertificateProblem::MalformedMachineIdentity);
        }
        let dns_name = match san.value.general_names.first() {
            Some(GeneralName::DNSName(name)) => *name,
            _ => return Err(CertificateProblem::MissingMachineIdentity),
        };
        let (role, machine) = MachineIdentity::from_san(dns_name)?;

        let (server_auth, client_auth) = match certificate.extended_key_usage() {
            Ok(Some(usage)) => (usage.value.server_auth, usage.value.client_auth),
            Ok(None) => (false, false),
            Err(_) => return Err(CertificateProblem::Malformed),
        };
        let expected = role.expected_eku();
        if (expected == "server_auth" && !server_auth)
            || (expected == "client_auth" && !client_auth)
        {
            return Err(CertificateProblem::MissingExtendedKeyUsage);
        }

        let spki = certificate.public_key().raw;
        Ok(Self {
            role,
            machine_uuid: machine.machine_uuid,
            fingerprint: Fingerprint::from_spki(spki),
            server_auth,
            client_auth,
        })
    }

    /// 校验角色与本方向要求一致。
    ///
    /// 方向必须显式检查：否则一把来宾密钥可以伪装成宿主证书，反向亦然，
    /// 双方身份校验就退化成只看指纹。
    pub fn require_role(&self, role: IdentityRole) -> Result<(), CertificateProblem> {
        if self.role != role {
            return Err(CertificateProblem::WrongRole);
        }
        if role == IdentityRole::Host && !self.server_auth {
            return Err(CertificateProblem::MissingExtendedKeyUsage);
        }
        if role == IdentityRole::Guest && !self.client_auth {
            return Err(CertificateProblem::MissingExtendedKeyUsage);
        }
        Ok(())
    }
}

/// 对端身份：持久机器 UUID 与证书指纹，用于线上声明与配对记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PeerIdentity {
    /// 对端机器 UUID。
    pub machine_uuid: Uuid,
    /// 对端证书指纹。
    pub fingerprint: Fingerprint,
}

/// 本地长期身份（含私钥），仅在进程内存在。
pub struct Identity {
    role: IdentityRole,
    machine_uuid: Uuid,
    key_pkcs8: Zeroizing<Vec<u8>>,
    cert_der: CertificateDer<'static>,
    facts: CertificateFacts,
}

impl fmt::Debug for Identity {
    /// 手写 Debug，确保私钥与证书内容不会因调试输出泄漏。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Identity")
            .field("role", &self.role)
            .field("machine_uuid", &self.machine_uuid)
            .field("fingerprint", &self.facts.fingerprint)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// 生成新的自签身份。
    ///
    /// 有效期取默认五年并留 5 分钟回拨余量，避免机器时间轻微漂移导致刚生成
    /// 的证书被判为未生效；到期前用同一密钥续期，指纹不变。
    pub fn generate(role: IdentityRole, machine_uuid: Uuid) -> ProtocolResult<Self> {
        let machine = MachineIdentity::new(machine_uuid)?;
        let key_pair =
            KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|_| ProtocolError::Crypto {
                reason: "identity key generation failed",
            })?;
        let (cert_der, facts) =
            build_self_signed_certificate(role, machine, &key_pair, DEFAULT_CERTIFICATE_VALIDITY)?;
        Ok(Self {
            role,
            machine_uuid,
            key_pkcs8: Zeroizing::new(key_pair.serialize_der()),
            cert_der,
            facts,
        })
    }

    /// 从持久记录恢复身份，并核对角色、机器 UUID 与私钥。
    ///
    /// 记录损坏或密钥与证书不匹配时直接失败，绝不“重新生成覆盖”：
    /// 静默换身份会让所有已配对对端把它当成陌生设备。
    pub fn from_record(record: &IdentityRecord) -> ProtocolResult<Self> {
        Self::from_record_inner(record, false)
    }

    /// 恢复身份时允许证书已过期，仅供续期流程使用。
    fn from_record_for_renewal(record: &IdentityRecord) -> ProtocolResult<Self> {
        Self::from_record_inner(record, true)
    }

    /// 恢复身份主体；`allow_expired` 只影响证书有效期检查。
    fn from_record_inner(record: &IdentityRecord, allow_expired: bool) -> ProtocolResult<Self> {
        let machine = MachineIdentity::new(record.machine_uuid)?;
        let key_bytes = Zeroizing::new(crate::crypto::from_hex(&record.key_pkcs8_hex)?);
        let cert_bytes = crate::crypto::from_hex(&record.cert_der_hex)?;
        let parsed = if allow_expired {
            CertificateFacts::parse_allow_expired(&cert_bytes)
        } else {
            CertificateFacts::parse(&cert_bytes)
        };
        let facts = parsed.map_err(ProtocolError::CertificateRejected)?;
        if facts.role != record.role {
            return Err(ProtocolError::CertificateRejected(
                CertificateProblem::WrongRole,
            ));
        }
        if facts.machine_uuid != machine.machine_uuid {
            // 证书 SAN 与记录自身的 UUID 不一致：身份记录已损坏或被拼接。
            return Err(match record.role {
                IdentityRole::Guest => ProtocolError::GuestIdentityResetRequired {
                    reason: "stored guest certificate does not match its record",
                },
                IdentityRole::Host => ProtocolError::HostIdentityResetRequired {
                    reason: "stored host certificate does not match its record",
                },
            });
        }
        let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(key_bytes.as_slice()),
            &PKCS_ECDSA_P256_SHA256,
        )
        .map_err(|_| ProtocolError::CertificateRejected(CertificateProblem::KeyMismatch))?;
        let certificate = X509Certificate::from_der(&cert_bytes)
            .map_err(|_| ProtocolError::CertificateRejected(CertificateProblem::Malformed))?
            .1;
        let key_matches = matches!(
            certificate.public_key().parsed(),
            Ok(PublicKey::EC(point)) if point.data() == key_pair.public_key_raw()
        );
        if !key_matches {
            return Err(ProtocolError::CertificateRejected(
                CertificateProblem::KeyMismatch,
            ));
        }
        Ok(Self {
            role: record.role,
            machine_uuid: record.machine_uuid,
            key_pkcs8: key_bytes,
            cert_der: CertificateDer::from(cert_bytes),
            facts,
        })
    }

    /// 用同一密钥重新签发证书。
    ///
    /// 续期不改变 SPKI 指纹，因此已配对对端继续信任本机；这是避免证书到期
    /// 时全体设备同时失效的关键。更换密钥必须走重新配对并撤销旧指纹。
    pub fn renew_certificate(&mut self, validity: Duration) -> ProtocolResult<()> {
        if validity < MIN_CERTIFICATE_VALIDITY || validity > MAX_CERTIFICATE_VALIDITY {
            return Err(ProtocolError::InvalidInput {
                reason: "certificate validity out of range",
            });
        }
        let machine = MachineIdentity::new(self.machine_uuid)?;
        let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(self.key_pkcs8.as_slice()),
            &PKCS_ECDSA_P256_SHA256,
        )
        .map_err(|_| ProtocolError::Crypto {
            reason: "stored identity key could not be loaded",
        })?;
        let (cert_der, facts) =
            build_self_signed_certificate(self.role, machine, &key_pair, validity)?;
        if facts.fingerprint != self.facts.fingerprint {
            return Err(ProtocolError::Crypto {
                reason: "certificate renewal changed public key fingerprint",
            });
        }
        self.cert_der = cert_der;
        self.facts = facts;
        Ok(())
    }

    /// 导出持久记录（含私钥十六进制），调用方必须立即密封写入安全存储。
    ///
    /// 返回的字符串无法自动清零，因此该函数只在持久化路径使用，禁止打印。
    pub fn record(&self) -> IdentityRecord {
        IdentityRecord {
            role: self.role,
            machine_uuid: self.machine_uuid,
            key_pkcs8_hex: crate::crypto::to_hex(&self.key_pkcs8),
            cert_der_hex: crate::crypto::to_hex(self.cert_der.as_ref()),
        }
    }

    /// 角色。
    pub fn role(&self) -> IdentityRole {
        self.role
    }

    /// 持久机器 UUID。
    pub fn machine_uuid(&self) -> Uuid {
        self.machine_uuid
    }

    /// 证书指纹。
    pub fn fingerprint(&self) -> &Fingerprint {
        &self.facts.fingerprint
    }

    /// 证书链（单张自签证书）。
    pub fn cert_chain(&self) -> Vec<CertificateDer<'static>> {
        vec![self.cert_der.clone()]
    }

    /// 私钥 DER 的副本，供 rustls 配置使用。
    ///
    /// rustls 的 ring provider 会在加载后把 DER 包在 `Zeroizing` 中并清零，
    /// 本方法只产生一次移交副本；不向其它调用方暴露私钥。配置释放后由
    /// rustls 负责密钥生命周期，产品阶段应由系统安全存储中的不可导出密钥替代。
    pub(crate) fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_pkcs8.to_vec()))
    }

    /// 对端可见的身份声明。
    pub fn peer_identity(&self) -> PeerIdentity {
        PeerIdentity {
            machine_uuid: self.machine_uuid,
            fingerprint: self.facts.fingerprint.clone(),
        }
    }

    /// 用持久身份私钥签一份设备刷新转录（P12i）。
    ///
    /// 只允许来宾身份：宿主用自己的私钥签的是 TLS 握手与配对证明，不应与
    /// 设备续期共用同一个签名入口。签名内容前置领域前缀，防止这里产生的
    /// 签名被当成其他协议路径的证明。返回 ASN.1 DER 编码的 ECDSA P-256 签名。
    pub fn sign_refresh_proof(&self, transcript: &[u8]) -> ProtocolResult<Vec<u8>> {
        if self.role != IdentityRole::Guest {
            return Err(ProtocolError::InvalidInput {
                reason: "only guest identities may sign device refresh proofs",
            });
        }
        let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(self.key_pkcs8.as_slice()),
            &PKCS_ECDSA_P256_SHA256,
        )
        .map_err(|_| ProtocolError::Crypto {
            reason: "stored identity key could not be loaded for signing",
        })?;
        let mut message =
            Vec::with_capacity(crate::crypto::REFRESH_PROOF_PREFIX.len() + transcript.len());
        message.extend_from_slice(crate::crypto::REFRESH_PROOF_PREFIX);
        message.extend_from_slice(transcript);
        key_pair.sign(&message).map_err(|_| ProtocolError::Crypto {
            reason: "device refresh proof signing failed",
        })
    }
}

/// 用对端证书公钥校验设备刷新签名。
///
/// 只接受 ECDSA P-256：证书角色与机器绑定已由 TLS 校验器完成，这里只回答
/// “这份签名与该证书、该转录是否匹配”。任何解析/算法/验签失败都返回
/// `false`，不区分原因，避免把内部细节交给拒绝帧。
///
/// 之所以用证书再解析一次而不是只看指纹：指纹证明“是哪张证书”，签名需要
/// 公钥本体；重新从已认证的 DER 取公钥不会引入新的信任输入。
pub fn verify_refresh_proof(cert_der: &[u8], transcript: &[u8], signature: &[u8]) -> bool {
    let Ok((_, certificate)) = X509Certificate::from_der(cert_der) else {
        return false;
    };
    let Ok(PublicKey::EC(point)) = certificate.public_key().parsed() else {
        return false;
    };
    let mut message =
        Vec::with_capacity(crate::crypto::REFRESH_PROOF_PREFIX.len() + transcript.len());
    message.extend_from_slice(crate::crypto::REFRESH_PROOF_PREFIX);
    message.extend_from_slice(transcript);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point.data())
        .verify(&message, signature)
        .is_ok()
}

/// 构建自签证书并解析事实，集中处理有效期、SAN 与 EKU。
///
/// 生成与续期共用同一段逻辑，避免续期时漏掉角色或 SAN 校验。
fn build_self_signed_certificate(
    role: IdentityRole,
    machine: MachineIdentity,
    key_pair: &KeyPair,
    validity: Duration,
) -> ProtocolResult<(CertificateDer<'static>, CertificateFacts)> {
    let san = machine.san(role);
    let mut params =
        CertificateParams::new(vec![san.clone()]).map_err(|_| ProtocolError::Crypto {
            reason: "certificate parameters rejected",
        })?;
    let mut name = DistinguishedName::new();
    name.push(
        DnType::CommonName,
        format!("TaoVM {} identity", role.as_str()),
    );
    params.distinguished_name = name;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![match role {
        IdentityRole::Host => ExtendedKeyUsagePurpose::ServerAuth,
        IdentityRole::Guest => ExtendedKeyUsagePurpose::ClientAuth,
    }];
    params.subject_alt_names = vec![SanType::DnsName(san.try_into().map_err(|_| {
        ProtocolError::Crypto {
            reason: "certificate SAN rejected",
        }
    })?)];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::minutes(5);
    params.not_after = params.not_before + validity;
    let certificate = params
        .self_signed(key_pair)
        .map_err(|_| ProtocolError::Crypto {
            reason: "self-signed certificate creation failed",
        })?;
    let cert_der = CertificateDer::from(certificate.der().to_vec());
    let facts =
        CertificateFacts::parse(cert_der.as_ref()).map_err(ProtocolError::CertificateRejected)?;
    Ok((cert_der, facts))
}

/// 可持久化的身份记录。字段含私钥，只在安全存储内序列化。
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct IdentityRecord {
    /// 身份角色。
    pub role: IdentityRole,
    /// 持久机器 UUID。
    pub machine_uuid: Uuid,
    /// PKCS#8 私钥 DER（十六进制）。
    pub key_pkcs8_hex: String,
    /// 自签证书 DER（十六进制）。
    pub cert_der_hex: String,
}

impl fmt::Debug for IdentityRecord {
    /// 手写 Debug：私钥与证书内容固定打码，防止日志泄漏。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdentityRecord")
            .field("role", &self.role)
            .field("machine_uuid", &self.machine_uuid)
            .field("key_pkcs8_hex", &"«redacted»")
            .field("cert_der_hex", &"«redacted»")
            .finish()
    }
}

impl Drop for IdentityRecord {
    /// 尽最大努力清空私钥字符串，降低意外长期驻留的机会。
    fn drop(&mut self) {
        self.key_pkcs8_hex.zeroize();
    }
}

/// 持久身份槽位名；按角色分开，避免宿主与来宾误读同一记录。
pub fn identity_slot(role: IdentityRole) -> &'static str {
    match role {
        IdentityRole::Host => "identity.host.v1",
        IdentityRole::Guest => "identity.guest.v1",
    }
}

/// 读取或创建长期身份。
///
/// 约束：
/// - 同一槽位已有身份时，配置中的机器 UUID 必须与记录一致，否则报机器身份
///   不一致；这防止复制机器目录或误用旧磁盘后继续使用旧身份。
/// - 创建成功后立即写入安全存储；写入失败则不返回身份，避免出现
///   「本次可用、下次消失」的隐式状态。
pub fn load_or_create_identity(
    store: &mut dyn SecureStore,
    role: IdentityRole,
    machine_uuid: Uuid,
) -> ProtocolResult<Identity> {
    machine_uuid_check(machine_uuid)?;
    let slot = identity_slot(role);
    if let Some(bytes) = store.get(slot).map_err(|error| ProtocolError::Store {
        reason: error.code(),
    })? {
        let record: IdentityRecord =
            serde_json::from_slice(&bytes).map_err(|_| ProtocolError::Store {
                reason: "stored identity is not valid JSON",
            })?;
        if record.role != role {
            return Err(ProtocolError::Store {
                reason: "stored identity role mismatch",
            });
        }
        if record.machine_uuid != machine_uuid {
            // 已持久化的身份属于另一台机器（克隆磁盘/跨机复制数据根）。
            // 重新配对无法修好旧 SAN，必须指向显式重置入口。
            return Err(match role {
                IdentityRole::Guest => ProtocolError::GuestIdentityResetRequired {
                    reason: "stored identity machine uuid does not match this machine",
                },
                IdentityRole::Host => ProtocolError::HostIdentityResetRequired {
                    reason: "stored host identity machine uuid does not match this machine",
                },
            });
        }
        return Identity::from_record(&record);
    }

    let identity = Identity::generate(role, machine_uuid)?;
    let record = identity.record();
    let bytes = Zeroizing::new(
        serde_json::to_vec(&record).map_err(|_| ProtocolError::Store {
            reason: "identity record serialization failed",
        })?,
    );
    store
        .put(slot, bytes.as_slice())
        .map_err(|error| ProtocolError::Store {
            reason: error.code(),
        })?;
    Ok(identity)
}

/// 续期已持久化证书，保持私钥与指纹不变。
///
/// 先读取现有记录并签发新证书，只有安全存储写入成功后才认为续期完成；
/// 写入失败时旧证书仍在，不影响当前配对。
pub fn renew_identity_certificate(
    store: &mut dyn SecureStore,
    role: IdentityRole,
    machine_uuid: Uuid,
    validity: Duration,
) -> ProtocolResult<()> {
    let slot = identity_slot(role);
    let bytes = store
        .get(slot)
        .map_err(|error| ProtocolError::Store {
            reason: error.code(),
        })?
        .ok_or(ProtocolError::NotPaired)?;
    let record: IdentityRecord =
        serde_json::from_slice(&bytes).map_err(|_| ProtocolError::Store {
            reason: "stored identity is not valid JSON",
        })?;
    if record.role != role || record.machine_uuid != machine_uuid {
        return Err(ProtocolError::MachineIdentityMismatch {
            context: "certificate renewal",
        });
    }
    let mut identity = Identity::from_record_for_renewal(&record)?;
    identity.renew_certificate(validity)?;
    let renewed = identity.record();
    let bytes = Zeroizing::new(
        serde_json::to_vec(&renewed).map_err(|_| ProtocolError::Store {
            reason: "identity record serialization failed",
        })?,
    );
    store
        .put(slot, bytes.as_slice())
        .map_err(|error| ProtocolError::Store {
            reason: error.code(),
        })
}

/// 校验 UUID 非 nil，并给出固定输入错误。
fn machine_uuid_check(machine_uuid: Uuid) -> ProtocolResult<()> {
    MachineIdentity::new(machine_uuid).map(|_| ())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 生成身份的持久记录可往返恢复，且指纹稳定。
    #[test]
    fn identity_round_trips_through_record() {
        let machine_uuid = Uuid::from_u128(7);
        let identity = Identity::generate(IdentityRole::Guest, machine_uuid).unwrap();
        let restored = Identity::from_record(&identity.record()).unwrap();
        assert_eq!(restored.fingerprint(), identity.fingerprint());
        assert_eq!(restored.machine_uuid(), machine_uuid);
        assert_eq!(restored.role(), IdentityRole::Guest);
    }

    /// 证书角色不可互换：来宾证书必须被宿主方向校验拒绝。
    #[test]
    fn certificate_role_is_enforced() {
        let identity = Identity::generate(IdentityRole::Guest, Uuid::from_u128(11)).unwrap();
        let facts = CertificateFacts::parse(identity.cert_chain()[0].as_ref()).unwrap();
        assert_eq!(facts.role, IdentityRole::Guest);
        assert_eq!(facts.machine_uuid, Uuid::from_u128(11));
        assert!(facts.require_role(IdentityRole::Guest).is_ok());
        assert_eq!(
            facts.require_role(IdentityRole::Host),
            Err(CertificateProblem::WrongRole)
        );
    }

    /// 记录中的机器 UUID 与证书不一致必须失败，不能把旧身份挪给另一台机器。
    #[test]
    fn machine_identity_mismatch_in_record_is_rejected() {
        let identity = Identity::generate(IdentityRole::Host, Uuid::from_u128(21)).unwrap();
        let mut record = identity.record();
        record.machine_uuid = Uuid::from_u128(22);
        // 分类从笼统的 `MachineIdentityMismatch` 改为专用重置入口：
        // 旧 SAN 不会因重新配对而改变，必须明确指向宿主侧重置。
        assert!(matches!(
            Identity::from_record(&record),
            Err(ProtocolError::HostIdentityResetRequired { .. })
        ));
    }

    /// 修改证书字节后自签校验失败，不能仅靠指纹蒙混。
    #[test]
    fn tampered_certificate_is_rejected() {
        let identity = Identity::generate(IdentityRole::Host, Uuid::from_u128(31)).unwrap();
        let mut der = identity.cert_chain()[0].as_ref().to_vec();
        let last = der.len() - 1;
        der[last] ^= 0xff;
        assert!(matches!(
            CertificateFacts::parse(&der),
            Err(CertificateProblem::Malformed | CertificateProblem::NotSelfSigned)
        ));
    }

    /// 恢复时会核对私钥与证书公钥，密钥不匹配不能静默继续。
    #[test]
    fn mismatched_private_key_is_rejected() {
        let machine_uuid = Uuid::from_u128(41);
        let first = Identity::generate(IdentityRole::Guest, machine_uuid).unwrap();
        let second = Identity::generate(IdentityRole::Guest, machine_uuid).unwrap();
        let mut record = first.record();
        record.key_pkcs8_hex = second.record().key_pkcs8_hex.clone();
        assert!(matches!(
            Identity::from_record(&record),
            Err(ProtocolError::CertificateRejected(
                CertificateProblem::KeyMismatch
            ))
        ));
    }

    /// 同一密钥续期后指纹不变，证书有效期延长；持久记录同步更新。
    #[test]
    fn certificate_renewal_preserves_fingerprint() {
        let machine_uuid = Uuid::from_u128(51);
        let identity = Identity::generate(IdentityRole::Guest, machine_uuid).unwrap();
        let fingerprint = identity.fingerprint().clone();
        let mut store = crate::secure_store::MemorySecureStore::new();
        store
            .put(
                identity_slot(IdentityRole::Guest),
                &serde_json::to_vec(&identity.record()).unwrap(),
            )
            .unwrap();
        renew_identity_certificate(
            &mut store,
            IdentityRole::Guest,
            machine_uuid,
            Duration::days(30),
        )
        .unwrap();
        let record = store
            .get(identity_slot(IdentityRole::Guest))
            .unwrap()
            .unwrap();
        let renewed: IdentityRecord = serde_json::from_slice(&record).unwrap();
        let restored = Identity::from_record(&renewed).unwrap();
        assert_eq!(restored.fingerprint(), &fingerprint);
        assert_eq!(restored.machine_uuid(), machine_uuid);
    }

    /// 已过期证书不能正常加载，但可以用原私钥续期并恢复指纹。
    #[test]
    fn expired_certificate_can_be_renewed() {
        use rcgen::{
            CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
            KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
        };
        let machine_uuid = Uuid::from_u128(81);
        let machine = MachineIdentity::new(machine_uuid).unwrap();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec![machine.san(IdentityRole::Guest)]).unwrap();
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, "TaoVM guest identity");
        params.distinguished_name = name;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.subject_alt_names = vec![SanType::DnsName(
            machine.san(IdentityRole::Guest).try_into().unwrap(),
        )];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(10);
        params.not_after = now - Duration::days(1);
        let certificate = params.self_signed(&key).unwrap();
        let record = IdentityRecord {
            role: IdentityRole::Guest,
            machine_uuid,
            key_pkcs8_hex: crate::crypto::to_hex(&key.serialize_der()),
            cert_der_hex: crate::crypto::to_hex(certificate.der()),
        };
        assert!(Identity::from_record(&record).is_err());
        let cert_bytes = crate::crypto::from_hex(&record.cert_der_hex).unwrap();
        let old = CertificateFacts::parse_allow_expired(&cert_bytes).unwrap();

        let mut store = crate::secure_store::MemorySecureStore::new();
        store
            .put(
                identity_slot(IdentityRole::Guest),
                &serde_json::to_vec(&record).unwrap(),
            )
            .unwrap();
        renew_identity_certificate(
            &mut store,
            IdentityRole::Guest,
            machine_uuid,
            Duration::days(30),
        )
        .unwrap();
        let renewed = store
            .get(identity_slot(IdentityRole::Guest))
            .unwrap()
            .unwrap();
        let renewed: IdentityRecord = serde_json::from_slice(&renewed).unwrap();
        let restored = Identity::from_record(&renewed).unwrap();
        assert_eq!(restored.fingerprint(), &old.fingerprint);
        assert_eq!(restored.machine_uuid(), machine_uuid);
    }

    /// 记录 Debug 不得输出私钥或证书十六进制。
    #[test]
    fn identity_record_debug_is_redacted() {
        let identity = Identity::generate(IdentityRole::Guest, Uuid::from_u128(61)).unwrap();
        let record = identity.record();
        let rendered = format!("{record:?}");
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains(&record.key_pkcs8_hex));
        assert!(!rendered.contains(&record.cert_der_hex));
    }

    /// 私钥与证书不匹配时续期不能静默换钥。
    #[test]
    fn renewal_rejects_wrong_validity() {
        let identity = Identity::generate(IdentityRole::Host, Uuid::from_u128(71)).unwrap();
        let mut identity = identity;
        assert!(identity.renew_certificate(Duration::minutes(1)).is_err());
        assert!(identity.renew_certificate(Duration::days(4000)).is_err());
    }
    /// 存储的来宾身份属于另一台机器（克隆磁盘/跨机复制数据根）时，错误必须
    /// 指向显式重置入口，而不是笼统的“重新配对”。
    #[test]
    fn stored_guest_identity_for_another_machine_points_to_reset() {
        let mut store = crate::secure_store::MemorySecureStore::new();
        let old_machine = Uuid::from_u128(101);
        let identity = Identity::generate(IdentityRole::Guest, old_machine).unwrap();
        store
            .put(
                identity_slot(IdentityRole::Guest),
                &serde_json::to_vec(&identity.record()).unwrap(),
            )
            .unwrap();

        let error = load_or_create_identity(&mut store, IdentityRole::Guest, Uuid::from_u128(102))
            .unwrap_err();
        assert_eq!(error.code(), "guest_identity_reset_required");
        assert!(error.user_action().contains("reset_guest_identity"));
    }

    /// 宿主身份属于另一台机器时必须指向宿主侧重置，不误带来宾标志。
    #[test]
    fn stored_host_identity_for_another_machine_points_to_host_reset() {
        let mut store = crate::secure_store::MemorySecureStore::new();
        let identity = Identity::generate(IdentityRole::Host, Uuid::from_u128(201)).unwrap();
        store
            .put(
                identity_slot(IdentityRole::Host),
                &serde_json::to_vec(&identity.record()).unwrap(),
            )
            .unwrap();

        let error = load_or_create_identity(&mut store, IdentityRole::Host, Uuid::from_u128(202))
            .unwrap_err();
        assert_eq!(error.code(), "host_identity_reset_required");
        assert!(error.user_action().contains("重置本机通道身份"));
    }

    /// 证书 SAN 与记录 UUID 不一致（记录损坏/被拼接）也走重置入口。
    #[test]
    fn mismatched_certificate_and_record_require_reset() {
        let identity = Identity::generate(IdentityRole::Guest, Uuid::from_u128(301)).unwrap();
        let mut record = identity.record();
        // 只改记录里的 UUID：证书 SAN 仍是旧值，恢复时必须失败关闭。
        record.machine_uuid = Uuid::from_u128(302);
        let error = Identity::from_record(&record).unwrap_err();
        assert_eq!(error.code(), "guest_identity_reset_required");
        assert!(error.user_action().contains("reset_guest_identity"));
    }

    /// 设备刷新签名只对“这张证书 + 这份转录”成立。
    ///
    /// 回归点：刷新证明必须包含 TLS exporter 与客户端随机数；抹掉其中任何
    /// 一项都会让旧连接的签名在新连接上可用，等于把新鲜性证明降级成长期凭证。
    #[test]
    fn refresh_proof_is_bound_to_the_transcript_and_certificate() {
        let guest = Identity::generate(IdentityRole::Guest, Uuid::from_u128(401)).unwrap();
        let host = Identity::generate(IdentityRole::Host, Uuid::from_u128(402)).unwrap();
        let transcript = b"refresh-proof-transcript";
        let signature = guest.sign_refresh_proof(transcript).unwrap();
        let cert = guest.cert_chain()[0].as_ref().to_vec();
        assert!(verify_refresh_proof(&cert, transcript, &signature));
        assert!(!verify_refresh_proof(&cert, b"other", &signature));
        // 换成宿主证书（或其他身份）必须验不过。
        assert!(!verify_refresh_proof(
            host.cert_chain()[0].as_ref(),
            transcript,
            &signature
        ));
        // 截断/篡改签名必须验不过。
        assert!(!verify_refresh_proof(
            &cert,
            transcript,
            &signature[..signature.len() - 1]
        ));
    }

    /// 宿主身份不能签设备刷新证明：签名入口按角色收窄。
    #[test]
    fn only_guest_identities_sign_refresh_proofs() {
        let host = Identity::generate(IdentityRole::Host, Uuid::from_u128(403)).unwrap();
        assert_eq!(
            host.sign_refresh_proof(b"transcript").unwrap_err().code(),
            "invalid_input"
        );
    }
}
