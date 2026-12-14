// @author kongweiguang
//! TLS 1.3 配置与自签身份校验。
//!
//! 这里不实现任何密码学原语，只把 rustls 的成熟实现接到「固定指纹 +
//! 机器绑定」的信任模型上：
//! - 配对阶段允许未知但对端结构合法的自签证书，随后由一次性凭证证明身份；
//! - 已配对阶段只接受注册表中的指纹，未知身份在握手期即被拒绝；
//! - 已撤销身份仍允许完成握手，但应用层立即以 `identity_revoked` 拒绝，
//!   这样来宾能区分「被撤销」和「配置错误」，握手本身不会授予任何能力。
//!
//! 证书校验要求自签、有效期正确、SAN 唯一绑定、方向性 EKU 正确；CA 链
//! 不参与信任判断，避免把「谁签发」误当成「是哪台机器」。

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    OtherError, ServerConfig, SignatureScheme,
};

use crate::error::{CertificateProblem, ProtocolError, ProtocolResult};
use crate::identity::{CertificateFacts, Fingerprint, Identity, IdentityRole, PeerIdentity};
use crate::wire::ALPN_PROTOCOL;

/// 对端证书是否已知。
///
/// 宿主注册表可能包含多个来宾，因此不能用单个指纹表达；该端口只回答
/// 「是否已经配对或已撤销」，具体权限在应用层判断。
pub(crate) trait PeerResolver: Send + Sync {
    /// 返回该指纹是否在注册表中（含已撤销，以便应用层给出准确原因）。
    fn is_known(&self, fingerprint: &Fingerprint) -> bool;
}

/// 来宾验证宿主证书的策略。
#[derive(Clone)]
pub(crate) enum ClientPeerPolicy {
    /// 配对窗口：接受结构合法的宿主自签证书，随后由凭证证明绑定。
    AnyValidSelfSigned,
    /// 已配对：只接受固定指纹与机器绑定。
    Pinned(PeerIdentity),
}

impl fmt::Debug for ClientPeerPolicy {
    /// 只描述策略种类，不打印身份值，便于日志安全。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AnyValidSelfSigned => formatter.write_str("ClientPeerPolicy::AnyValidSelfSigned"),
            Self::Pinned(_) => formatter.write_str("ClientPeerPolicy::Pinned(«redacted»)"),
        }
    }
}

/// 宿主验证来宾证书的策略。
#[derive(Clone)]
pub(crate) enum ServerPeerPolicy {
    /// 配对窗口：接受结构合法的来宾自签证书，随后由凭证证明绑定。
    AnyValidSelfSigned,
    /// 已配对：只接受注册表已知的指纹；撤销身份在应用层拒绝。
    Known(Arc<dyn PeerResolver>),
}

impl fmt::Debug for ServerPeerPolicy {
    /// 不打印注册表内容，只描述策略种类。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AnyValidSelfSigned => formatter.write_str("ServerPeerPolicy::AnyValidSelfSigned"),
            Self::Known(_) => formatter.write_str("ServerPeerPolicy::Known(«registry»)"),
        }
    }
}

/// 证书问题的可传递包装；只输出稳定原因码。
#[derive(Debug)]
struct PeerCertificateProblem(CertificateProblem);

impl fmt::Display for PeerCertificateProblem {
    /// 输出原因码而不是证书内容。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0.code())
    }
}

impl std::error::Error for PeerCertificateProblem {}

/// 把证书问题映射为 rustls 的 `bad_certificate` 类错误，避免对端看到内部细节。
fn certificate_error(problem: CertificateProblem) -> TlsError {
    TlsError::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
        PeerCertificateProblem(problem),
    ))))
}

/// 未知身份同样以证书类错误拒绝；不把注册表规模或指纹回传对端。
fn unknown_identity_error() -> TlsError {
    TlsError::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
        PeerCertificateProblem(CertificateProblem::WrongRole),
    ))))
}

/// 来宾侧证书校验器。
#[derive(Debug)]
struct GuestServerVerifier {
    policy: ClientPeerPolicy,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for GuestServerVerifier {
    /// 校验宿主证书事实，并在已配对时固定指纹与绑定。
    ///
    /// 不校验 DNS 主机名：连接目标是本机回环地址，信任来自证书指纹而不是
    /// 可被 hosts 文件改写的名字。
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if !intermediates.is_empty() {
            return Err(certificate_error(CertificateProblem::Malformed));
        }
        let facts = CertificateFacts::parse(end_entity.as_ref()).map_err(certificate_error)?;
        facts
            .require_role(IdentityRole::Host)
            .map_err(certificate_error)?;
        match &self.policy {
            ClientPeerPolicy::AnyValidSelfSigned => {}
            ClientPeerPolicy::Pinned(expected) => {
                if facts.fingerprint != expected.fingerprint
                    || facts.machine_uuid != expected.machine_uuid
                {
                    return Err(unknown_identity_error());
                }
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    /// TLS 1.2 握手签名委托给 rustls 的成熟校验；本实现只启用 TLS 1.3，
    /// 保留该方法是 trait 要求，避免未来误开 TLS 1.2 时静默跳过校验。
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, signature, &self.algorithms)
    }

    /// TLS 1.3 握手签名委托给 rustls，证书链已在上一步校验。
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    /// 返回后端支持的签名方案，保证握手签名与证书密钥类型一致。
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// 宿主侧来宾证书校验器。
#[derive(Debug)]
struct HostClientVerifier {
    policy: ServerPeerPolicy,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for HostClientVerifier {
    /// 始终要求客户端证书：没有证书就没有身份，匿名连接不进入应用层。
    fn client_auth_mandatory(&self) -> bool {
        true
    }

    /// 不回传任何 CA 提示；信任来自指纹而不是证书颁发机构。
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    /// 校验来宾证书事实，并在已配对时要求指纹在注册表中。
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        if !intermediates.is_empty() {
            return Err(certificate_error(CertificateProblem::Malformed));
        }
        let facts = CertificateFacts::parse(end_entity.as_ref()).map_err(certificate_error)?;
        facts
            .require_role(IdentityRole::Guest)
            .map_err(certificate_error)?;
        match &self.policy {
            ServerPeerPolicy::AnyValidSelfSigned => {}
            ServerPeerPolicy::Known(resolver) => {
                if !resolver.is_known(&facts.fingerprint) {
                    return Err(unknown_identity_error());
                }
            }
        }
        Ok(ClientCertVerified::assertion())
    }

    /// TLS 1.2 签名校验委托 rustls；正常路径只使用 TLS 1.3。
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, signature, &self.algorithms)
    }

    /// TLS 1.3 签名校验委托 rustls。
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, signature, &self.algorithms)
    }

    /// 返回后端支持的签名方案。
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// 构建来宾 TLS 配置。
///
/// 只启用 TLS 1.3 与一个 ALPN：旧 TLS 版本和未知 ALPN 都可能在握手后
/// 产生语义差异，直接排除可减少状态组合。
///
/// ring provider 在本机离线可用；它被上游标记为不支持后量子套件，但本条
/// 通道只承载固定身份之间的状态帧，且依赖 TLS 1.3 与证书指纹，不依赖 PQ。
#[allow(deprecated)]
pub(crate) fn client_config(
    identity: &Identity,
    policy: ClientPeerPolicy,
) -> ProtocolResult<Arc<ClientConfig>> {
    if identity.role() != IdentityRole::Guest {
        return Err(ProtocolError::InvalidInput {
            reason: "client config requires guest identity",
        });
    }
    let provider = rustls::crypto::ring::default_provider();
    let algorithms = provider.signature_verification_algorithms;
    let verifier = GuestServerVerifier { policy, algorithms };
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| ProtocolError::Tls {
            stage: "client-config",
            detail: error.to_string(),
        })?;
    let mut config = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(identity.cert_chain(), identity.private_key())
        .map_err(|error| ProtocolError::Tls {
            stage: "client-config",
            detail: error.to_string(),
        })?;
    config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    Ok(Arc::new(config))
}

/// 构建宿主 TLS 配置。
///
/// 与客户端对称：TLS 1.3、固定 ALPN、必须客户端证书。`policy` 由调用方
/// 在每条连接上按当前配对窗口与注册表快照决定。
#[allow(deprecated)]
pub(crate) fn server_config(
    identity: &Identity,
    policy: ServerPeerPolicy,
) -> ProtocolResult<Arc<ServerConfig>> {
    if identity.role() != IdentityRole::Host {
        return Err(ProtocolError::InvalidInput {
            reason: "server config requires host identity",
        });
    }
    let provider = rustls::crypto::ring::default_provider();
    let algorithms = provider.signature_verification_algorithms;
    let verifier = HostClientVerifier { policy, algorithms };
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| ProtocolError::Tls {
            stage: "server-config",
            detail: error.to_string(),
        })?
        .with_client_cert_verifier(Arc::new(verifier))
        .with_single_cert(identity.cert_chain(), identity.private_key())
        .map_err(|error| ProtocolError::Tls {
            stage: "server-config",
            detail: error.to_string(),
        })?;
    config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    Ok(Arc::new(config))
}
