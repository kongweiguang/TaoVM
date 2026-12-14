// @author kongweiguang
//! 来宾侧配对与连接客户端。
//!
//! 只使用宿主配置的目标机器身份、已配对记录中的宿主指纹与本次运行秘密；
//! 未配对、宿主身份变化、撤销、运行绑定不符与版本/能力不匹配都返回明确错误。
//! 会话层只提供心跳与关闭，不向上层暴露任意请求执行入口。
//!
//! 代次模型（协议 3.2）：来宾不上报代次；宿主在挑战/接受中提供权威代次。
//! 来宾只记录宿主代次下界，用于拒绝宿主回滚。
//!
//! 运行秘密不再要求“受保护启动路径”：首次配对时宿主把本次运行秘密密封在
//! 配对确认帧里，来宾用一次性凭证与当前 TLS exporter 解出，只留在内存中，
//! 并且只用于**同一个宿主代次**的重连。旧运行秘密在宿主拒绝后立即丢弃，
//! 不能静默留到下一次连接；新进程 / 新运行仍需要一份新的配对码。

use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::application::validate_application_payload;
use crate::capability::{Capability, CapabilityOffer};
use crate::crypto::{
    GUEST_PROOF_DOMAIN, HOST_PROOF_DOMAIN, PairingToken, RunCredentialKey, RunSecret,
    SealedRunCredential, from_hex, pairing_proof, random_nonce, run_proof, to_hex,
    verify_pairing_proof,
};
use crate::error::{CloseReason, DenialReason, ProtocolError, ProtocolResult};
use crate::identity::{Fingerprint, Identity, IdentityRole, PeerIdentity};
use crate::pairing::{PairingTranscript, PairingTranscriptInput};
use crate::secure_store::SecureStore;
use crate::session::{ChannelPolicy, HeartbeatPolicy, Phase, PhaseTracker, RetryPolicy};
use crate::tls::{self, ClientPeerPolicy};
use crate::transport::TlsChannel;
use crate::version::{ProtocolRange, ProtocolVersion};
use crate::wire::{
    Close, DataFrame, GuestFrame, Hello, HostFrame, Intent, PairingChallenge, PairingGrant,
    PairingProof, PairingReceipt, Ping, RunProofTranscript, SessionDenied, SessionOpen,
};

/// 来宾配对记录槽位。
const GUEST_REGISTRY_SLOT: &str = "pairing.guest.v1";

/// 对外暴露的来宾配对槽位名，供诊断与测试预置记录使用。
pub const GUEST_PAIRING_SLOT: &str = GUEST_REGISTRY_SLOT;

/// 固定 TLS 服务器名；信任来自证书指纹，主机名不参与判断。
const TLS_SERVER_NAME: &str = "taovm-host.invalid";

/// 已配对宿主记录。只保存宿主暴露的权威代次下界，不保存来宾代次。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct PairedHostRecord {
    /// 宿主持久身份。
    pub host: PeerIdentity,
    /// 配对标识。
    pub pairing_id: Uuid,
    /// 配对时间（Unix 毫秒）。
    pub paired_at_unix_ms: u64,
    /// 配对时协商的版本。
    pub protocol: ProtocolVersion,
    /// 配对时协商的能力。
    pub capabilities: Vec<String>,
    /// 已见过的宿主运行代次下界；低于它的宿主实例被拒绝。
    pub host_generation_floor: u64,
}

/// 配对成功报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingReport {
    /// 宿主身份。
    pub host: PeerIdentity,
    /// 配对标识。
    pub pairing_id: Uuid,
    /// 协商版本。
    pub protocol: ProtocolVersion,
    /// 协商能力。
    pub capabilities: Vec<String>,
    /// 宿主本次运行代次（权威值）。
    pub host_generation: u64,
}

/// 来宾配对与连接客户端。
pub struct GuestClient {
    identity: Identity,
    store: Box<dyn SecureStore>,
    peer_addr: SocketAddr,
    /// 本次运行的秘密；由配对通道交付或测试/引擎种子提供。
    ///
    /// `None` 表示尚未获得本次运行凭据：此时只能配对，不能建立会话。
    run_secret: Option<RunSecret>,
    /// 运行秘密所属的宿主代次。
    ///
    /// 只有在配对确认里解出的凭据才带代次；种子路径不写代次，由运行证明
    /// 自身绑定代次。同代次比较是防御纵深，不是唯一认证手段。
    credential_generation: Option<u64>,
    /// 用户在配对前提供的宿主证书指纹（由宿主记录/管理员提供）。
    ///
    /// 给出后在 TLS 握手完成后、提交任何凭证之前就比对：不一致则连配对证明
    /// 都不发，防止用户看着一台机器的记录却把一次性码交给了另一台。
    expected_host: Option<Fingerprint>,
    policy: ChannelPolicy,
    record: Option<PairedHostRecord>,
    versions: ProtocolRange,
    capabilities: CapabilityOffer,
    retry: RetryPolicy,
}

impl std::fmt::Debug for GuestClient {
    /// 不输出存储、运行秘密与配对记录内容。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuestClient")
            .field("peer", &self.peer_addr)
            .field("machine_uuid", &self.identity.machine_uuid())
            .field("paired", &self.record.is_some())
            .finish_non_exhaustive()
    }
}

impl GuestClient {
    /// 创建客户端并加载已有配对记录。
    ///
    /// 不在构造时要求运行秘密：首次配对（无 SSH、无共享通道）时来宾根本
    /// 还没有它，必须由配对通道交付。没有凭据时 [`Self::open_session`] 返回
    /// `run_credential_missing`，而不是先开 TCP 再失败。
    pub fn new(
        identity: Identity,
        mut store: Box<dyn SecureStore>,
        peer_addr: SocketAddr,
        policy: ChannelPolicy,
    ) -> ProtocolResult<Self> {
        if identity.role() != IdentityRole::Guest {
            return Err(ProtocolError::InvalidInput {
                reason: "guest client requires guest identity",
            });
        }
        policy.validate()?;
        let record = match store
            .get(GUEST_REGISTRY_SLOT)
            .map_err(|error| ProtocolError::Store {
                reason: error.code(),
            })? {
            Some(bytes) => {
                let record: PairedHostRecord =
                    serde_json::from_slice(&bytes).map_err(|_| ProtocolError::Store {
                        reason: "guest pairing record is not valid JSON",
                    })?;
                if record.host.machine_uuid.is_nil()
                    || record.host_generation_floor == 0
                    || Fingerprint::from_hex(record.host.fingerprint.as_str()).is_err()
                {
                    return Err(ProtocolError::Store {
                        reason: "guest pairing record has invalid host identity or generation",
                    });
                }
                Some(record)
            }
            None => None,
        };
        Ok(Self {
            identity,
            store,
            peer_addr,
            run_secret: None,
            credential_generation: None,
            expected_host: None,
            policy,
            record,
            versions: ProtocolRange::CURRENT,
            capabilities: CapabilityOffer::implemented(),
            retry: RetryPolicy::DEFAULT,
        })
    }

    /// 装入由受保护启动路径提供的运行秘密（测试/引擎种子路径）。
    ///
    /// 产品里的 TaoVM Tools **不使用**这条路径：它的运行秘密只能由配对通道
    /// 交付，以免把秘密写进配置、参数、环境或日志。本方法保留给后续经过
    /// 验证的 Virtio Serial/引擎投递，以及进程内测试。
    pub fn with_run_secret(mut self, run_secret: RunSecret) -> Self {
        self.run_secret = Some(run_secret);
        self
    }

    /// 固定宿主证书指纹（可选）。
    ///
    /// 只在配对路径生效；已配对会话本来就只接受记录里的指纹。它不能替代
    /// 一次性凭证：指纹只回答“是不是这台机器”，凭证才回答“是否经过用户授权”。
    pub fn expect_host_fingerprint(&mut self, fingerprint: Fingerprint) {
        self.expected_host = Some(fingerprint);
    }

    /// 当前是否持有本次运行凭据（不暴露秘密本体）。
    pub fn has_run_credential(&self) -> bool {
        self.run_secret.is_some()
    }

    /// 当前运行凭据所属的宿主代次；种子路径为 `None`。
    pub fn run_credential_generation(&self) -> Option<u64> {
        self.credential_generation
    }

    /// 丢弃内存中的运行凭据。
    ///
    /// 宿主拒绝运行绑定、代次已换或调用方显式重置时使用：旧秘密不能继续
    /// 用于下一次连接，必须重新配对。
    pub fn clear_run_credential(&mut self) {
        self.run_secret = None;
        self.credential_generation = None;
    }

    /// 来宾身份。
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// 连接目标。
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// 更新连接目标。
    ///
    /// 宿主每次启动都在回环上随机取端口，重启后地址会变；上层（Tools 或界面）
    /// 必须显式给出新地址，不能假设“地址不变”。本方法只改目标，不改变信任模型：
    /// 已配对会话仍只接受记录里的宿主指纹，地址策略由调用方（Tools 的传输模式）
    /// 在调用前完成。
    pub fn set_peer_addr(&mut self, peer_addr: SocketAddr) {
        self.peer_addr = peer_addr;
    }

    /// 当前配对记录。
    pub fn paired_host(&self) -> Option<&PairedHostRecord> {
        self.record.as_ref()
    }

    /// 覆盖协议版本区间。
    pub fn set_protocol_range(&mut self, range: ProtocolRange) -> ProtocolResult<()> {
        range.validate()?;
        self.versions = range;
        Ok(())
    }

    /// 覆盖能力声明。
    pub fn set_capabilities(&mut self, capabilities: CapabilityOffer) -> ProtocolResult<()> {
        capabilities.validate_shape()?;
        self.capabilities = capabilities;
        Ok(())
    }

    /// 设置重试策略。
    pub fn set_retry_policy(&mut self, retry: RetryPolicy) {
        self.retry = retry;
    }

    /// 清除本地配对记录。
    pub fn forget_host(&mut self) -> ProtocolResult<()> {
        self.store
            .remove(GUEST_REGISTRY_SLOT)
            .map_err(|error| ProtocolError::Store {
                reason: error.code(),
            })?;
        self.record = None;
        Ok(())
    }

    /// 使用一次性凭证完成配对，并在同一已认证通道上取得本次运行凭据。
    ///
    /// 配对 Hello **不**提交运行证明：首次配对时来宾根本没有本次运行的秘密，
    /// 而它若拿着上一次运行的旧秘密提交证明，只会让宿主在授权前拒绝一次。
    /// 授权完全来自用户输入的一次性凭证（单次、短时、带预算），配对本身
    /// 不打开会话；会话仍然必须提交运行证明。
    pub fn pair(&mut self, token: &PairingToken) -> ProtocolResult<PairingReport> {
        map_first_response(self.pair_inner(token))
    }

    /// 打开已配对会话。
    ///
    /// 宿主明确拒绝运行绑定时，旧秘密立即作废；否则下一次调用会拿着已经
    /// 无效的秘密反复试探同一通道，把“需要重新配对”拖成一场重试风暴。
    pub fn open_session(&mut self) -> ProtocolResult<GuestSession> {
        let result = self.open_session_inner();
        if let Err(error) = &result
            && revokes_run_credential(error)
        {
            self.clear_run_credential();
        }
        map_first_response(result)
    }

    /// 配对主体。
    fn pair_inner(&mut self, token: &PairingToken) -> ProtocolResult<PairingReport> {
        let tcp = TcpStream::connect_timeout(&self.peer_addr, self.policy.handshake_timeout)?;
        let _ = tcp.set_nodelay(true);
        let config = tls::client_config(&self.identity, ClientPeerPolicy::AnyValidSelfSigned)?;
        let server_name =
            ServerName::try_from(TLS_SERVER_NAME).map_err(|_| ProtocolError::InvalidInput {
                reason: "tls server name rejected",
            })?;
        let mut channel = TlsChannel::connect(
            tcp,
            config,
            server_name,
            self.policy.handshake_timeout,
            self.policy.frame_timeout,
        )?;
        let facts = channel.peer_facts()?;
        if let Some(expected) = &self.expected_host
            && &facts.fingerprint != expected
        {
            // 用户给的指纹与证书不一致：不发 Hello、不提交证明。
            channel.shutdown();
            return Err(ProtocolError::HostIdentityMismatch);
        }
        let host = PeerIdentity {
            machine_uuid: facts.machine_uuid,
            fingerprint: facts.fingerprint.clone(),
        };
        let exporter = channel.exporter()?;
        let client_nonce = random_nonce()?;
        let client_nonce_hex = to_hex(&client_nonce);
        channel.send(&GuestFrame::Hello(Hello {
            intent: Intent::Pair,
            versions: self.versions,
            capabilities: self.capabilities.clone(),
            machine_uuid: self.identity.machine_uuid(),
            fingerprint: self.identity.fingerprint().clone(),
            client_nonce: client_nonce_hex.clone(),
            // 配对不提交运行证明：本次运行的秘密可能还没有（首次配对），
            // 旧秘密也不该成为授权的先决条件。
            run_proof: None,
        }))?;

        let challenge = self.read_challenge(&mut channel)?;
        if challenge.host != host {
            channel.shutdown();
            return Err(ProtocolError::HostIdentityMismatch);
        }
        if challenge.protocol < self.versions.min || challenge.protocol > self.versions.max {
            channel.shutdown();
            return Err(ProtocolError::VersionUnsupported {
                local: self.versions,
                peer: ProtocolRange {
                    min: challenge.protocol,
                    max: challenge.protocol,
                },
            });
        }
        if let Some(record) = &self.record
            && challenge.host_generation < record.host_generation_floor
        {
            channel.shutdown();
            return Err(ProtocolError::StaleGeneration);
        }
        validate_capabilities(&self.capabilities, &challenge.capabilities)?;

        let transcript = PairingTranscript::new(PairingTranscriptInput {
            protocol: challenge.protocol,
            pairing_id: challenge.pairing_id,
            session_id: challenge.session_id,
            host: &host,
            guest: &self.identity.peer_identity(),
            host_generation: challenge.host_generation,
            host_nonce: &challenge.host_nonce,
            guest_nonce: &client_nonce_hex,
            capabilities: &challenge.capabilities,
        });
        let transcript_bytes = transcript.to_bytes()?;
        let guest_proof = pairing_proof(token, &exporter, GUEST_PROOF_DOMAIN, &transcript_bytes)?;
        channel.send(&GuestFrame::PairingProof(PairingProof {
            guest_proof: to_hex(&guest_proof),
        }))?;

        let grant = self.read_grant(&mut channel)?;
        if grant.pairing_id != challenge.pairing_id
            || grant.host_generation != challenge.host_generation
        {
            channel.shutdown();
            return Err(ProtocolError::ProtocolViolation {
                reason: "pairing grant does not match challenge",
            });
        }
        let expected_host = pairing_proof(token, &exporter, HOST_PROOF_DOMAIN, &transcript_bytes)?;
        let received_host = from_hex(&grant.host_proof)?;
        if !verify_pairing_proof(&expected_host, &received_host) {
            channel.shutdown();
            return Err(ProtocolError::PairingConfirmationFailed);
        }

        // 宿主证明通过后才解封运行凭据：凭证错误、通道不同或转录不一致时
        // 已经返回了固定原因，不会把任何“看起来能用”的秘密写进内存。
        let credential_key = match RunCredentialKey::derive(token, &exporter) {
            Ok(key) => key,
            Err(error) => {
                channel.shutdown();
                return Err(error);
            }
        };
        let credential = match open_run_credential(&credential_key, &transcript_bytes, &grant) {
            Ok(credential) => credential,
            Err(error) => {
                channel.shutdown();
                return Err(error);
            }
        };

        // 回执证明“已解出秘密”；宿主收到它才会登记。宿主登记后回 `pairing_committed`，
        // 只有收到它才保存本地记录：断线时不会出现“一方已配对、另一方没有”的静默偏差。
        let receipt = match credential_key.receipt(&transcript_bytes, &credential) {
            Ok(receipt) => receipt,
            Err(error) => {
                channel.shutdown();
                return Err(error);
            }
        };
        channel.send(&GuestFrame::PairingReceipt(PairingReceipt {
            receipt_proof: to_hex(&receipt),
        }))?;
        let committed = match channel.recv::<HostFrame>() {
            Ok(HostFrame::PairingCommitted(committed)) => committed,
            Ok(HostFrame::SessionDenied(SessionDenied { reason, .. })) => {
                channel.shutdown();
                return Err(ProtocolError::Denied(reason));
            }
            Ok(_) => {
                channel.shutdown();
                return Err(ProtocolError::ProtocolViolation {
                    reason: "unexpected frame before pairing commit",
                });
            }
            Err(error) => {
                channel.shutdown();
                return Err(error);
            }
        };
        if committed.pairing_id != challenge.pairing_id
            || committed.host_generation != challenge.host_generation
        {
            channel.shutdown();
            return Err(ProtocolError::ProtocolViolation {
                reason: "pairing commit does not match challenge",
            });
        }

        let host_floor = self
            .record
            .as_ref()
            .map(|record| record.host_generation_floor)
            .unwrap_or(0)
            .max(challenge.host_generation);
        let record = PairedHostRecord {
            host: host.clone(),
            pairing_id: challenge.pairing_id,
            paired_at_unix_ms: grant.paired_at_unix_ms,
            protocol: challenge.protocol,
            capabilities: challenge.capabilities.clone(),
            host_generation_floor: host_floor,
        };
        save_record(&mut *self.store, &record)?;
        self.record = Some(record);
        // 只在配对记录落盘成功后才把凭据留在内存：否则一个失败的配对
        // 会让进程看起来“已配对且有运行凭据”，而重启后又什么都没有。
        self.run_secret = Some(credential);
        self.credential_generation = Some(challenge.host_generation);

        let _ = channel.send(&GuestFrame::Close(Close {
            reason: CloseReason::ClientClosed,
        }));
        channel.shutdown();
        Ok(PairingReport {
            host,
            pairing_id: challenge.pairing_id,
            protocol: challenge.protocol,
            capabilities: challenge.capabilities,
            host_generation: challenge.host_generation,
        })
    }

    /// 读取配对挑战。
    fn read_challenge(&self, channel: &mut TlsChannel) -> ProtocolResult<PairingChallenge> {
        match channel.recv::<HostFrame>()? {
            HostFrame::PairingChallenge(challenge) => {
                challenge.validate()?;
                Ok(challenge)
            }
            HostFrame::SessionDenied(SessionDenied { reason, .. }) => {
                Err(ProtocolError::Denied(reason))
            }
            other => Err(ProtocolError::ProtocolViolation {
                reason: match other {
                    HostFrame::Pong(_) => "unexpected heartbeat response",
                    HostFrame::Close(_) => "host closed before pairing challenge",
                    _ => "unexpected frame during pairing",
                },
            }),
        }
    }

    /// 读取配对确认。
    fn read_grant(&self, channel: &mut TlsChannel) -> ProtocolResult<PairingGrant> {
        match channel.recv::<HostFrame>()? {
            HostFrame::PairingGrant(grant) => Ok(grant),
            HostFrame::SessionDenied(SessionDenied { reason, .. }) => {
                Err(ProtocolError::Denied(reason))
            }
            other => Err(ProtocolError::ProtocolViolation {
                reason: match other {
                    HostFrame::Close(_) => "host closed before pairing grant",
                    _ => "unexpected frame during pairing confirmation",
                },
            }),
        }
    }

    /// 会话建立主体。
    fn open_session_inner(&mut self) -> ProtocolResult<GuestSession> {
        let mut record = self.record.clone().ok_or(ProtocolError::NotPaired)?;
        // 先看本地凭据，再碰网络：没有凭据时直接给出“需要一次性配对”的
        // 明确原因，不把失败伪装成宿主拒绝或网络问题。
        let run_secret = self
            .run_secret
            .clone()
            .ok_or(ProtocolError::RunCredentialMissing)?;
        let tcp = TcpStream::connect_timeout(&self.peer_addr, self.policy.handshake_timeout)?;
        let _ = tcp.set_nodelay(true);
        let config = tls::client_config(
            &self.identity,
            ClientPeerPolicy::Pinned(record.host.clone()),
        )?;
        let server_name =
            ServerName::try_from(TLS_SERVER_NAME).map_err(|_| ProtocolError::InvalidInput {
                reason: "tls server name rejected",
            })?;
        let mut tracker = PhaseTracker::new();
        let mut channel = TlsChannel::connect(
            tcp,
            config,
            server_name,
            self.policy.handshake_timeout,
            self.policy.frame_timeout,
        )
        .map_err(|error| match error {
            // 只有“服务端证书没通过本机固定指纹校验”才是宿主身份变化。
            // 其他握手失败（对端拒绝来宾证书、注册表丢失、连接中断）不能
            // 伪装成身份变更，否则会给出“已换了宿主身份”的错误建议。
            ProtocolError::Tls { detail, .. } if server_certificate_rejected(&detail) => {
                ProtocolError::HostIdentityMismatch
            }
            other => other,
        })?;
        tracker.transition(Phase::TcpConnected)?;

        let facts = channel.peer_facts()?;
        if facts.fingerprint != record.host.fingerprint
            || facts.machine_uuid != record.host.machine_uuid
        {
            channel.shutdown();
            return Err(ProtocolError::HostIdentityMismatch);
        }
        tracker.transition(Phase::SecureChannel)?;

        let exporter = channel.exporter()?;
        let client_nonce_hex = to_hex(&random_nonce()?);
        let run_transcript = RunProofTranscript {
            intent: Intent::Connect,
            machine_uuid: self.identity.machine_uuid(),
            client_nonce: client_nonce_hex.clone(),
        };
        let run_binding = run_proof(&run_secret, &exporter, &run_transcript.to_bytes()?)?;
        channel.send(&GuestFrame::Hello(Hello {
            intent: Intent::Connect,
            versions: self.versions,
            capabilities: self.capabilities.clone(),
            machine_uuid: self.identity.machine_uuid(),
            fingerprint: self.identity.fingerprint().clone(),
            client_nonce: client_nonce_hex,
            run_proof: Some(to_hex(&run_binding)),
        }))?;
        channel.send(&GuestFrame::SessionOpen(SessionOpen {
            pairing_id: record.pairing_id,
            machine_uuid: self.identity.machine_uuid(),
            fingerprint: self.identity.fingerprint().clone(),
        }))?;

        let accept = match channel.recv::<HostFrame>()? {
            HostFrame::SessionAccept(accept) => accept,
            HostFrame::SessionDenied(SessionDenied { reason, .. }) => {
                channel.shutdown();
                return Err(ProtocolError::Denied(reason));
            }
            other => {
                channel.shutdown();
                return Err(ProtocolError::ProtocolViolation {
                    reason: match other {
                        HostFrame::Close(_) => "host closed before session accept",
                        _ => "unexpected frame during session open",
                    },
                });
            }
        };
        accept.validate()?;
        if accept.peer != record.host {
            channel.shutdown();
            return Err(ProtocolError::HostIdentityMismatch);
        }
        if accept.protocol < self.versions.min || accept.protocol > self.versions.max {
            channel.shutdown();
            return Err(ProtocolError::VersionUnsupported {
                local: self.versions,
                peer: ProtocolRange {
                    min: accept.protocol,
                    max: accept.protocol,
                },
            });
        }
        if accept.host_generation < record.host_generation_floor {
            channel.shutdown();
            return Err(ProtocolError::StaleGeneration);
        }
        // 配对交付的凭据只对同一代次有效：宿主换代后即使碰巧复用秘密，
        // 也不能把旧凭据当成新运行的授权。
        if let Some(expected) = self.credential_generation
            && accept.host_generation != expected
        {
            channel.shutdown();
            return Err(ProtocolError::StaleGeneration);
        }
        validate_capabilities(&self.capabilities, &accept.capabilities)?;

        let host_floor = record.host_generation_floor.max(accept.host_generation);
        if host_floor != record.host_generation_floor {
            record.host_generation_floor = host_floor;
            if let Err(error) = save_record(&mut *self.store, &record) {
                channel.shutdown();
                return Err(error);
            }
            self.record = Some(record);
        }

        let heartbeat = HeartbeatPolicy::from_millis(
            accept.heartbeat_interval_ms,
            accept.heartbeat_timeout_ms,
        )?;
        channel.set_io_timeout(heartbeat.poll_slice())?;
        tracker.transition(Phase::Negotiated)?;
        tracker.transition(Phase::Active)?;
        Ok(GuestSession {
            channel,
            tracker,
            session_id: accept.session_id,
            host_generation: accept.host_generation,
            local_machine_uuid: self.identity.machine_uuid(),
            peer: self
                .record
                .as_ref()
                .ok_or(ProtocolError::NotPaired)?
                .host
                .clone(),
            protocol: accept.protocol,
            capabilities: accept.capabilities,
            heartbeat,
        })
    }

    /// 带退避的连接重试；认证/代次/撤销错误立即返回。
    pub fn connect_with_retry(&mut self) -> ProtocolResult<GuestSession> {
        let mut attempt = 0u32;
        loop {
            attempt = attempt.saturating_add(1);
            match self.open_session() {
                Ok(session) => return Ok(session),
                Err(error) => {
                    if !error.retryable() || !self.retry.allows(attempt) {
                        return Err(error);
                    }
                    std::thread::sleep(self.retry.delay(attempt));
                }
            }
        }
    }
}

/// 校验宿主确认的能力列表。
fn validate_capabilities(offer: &CapabilityOffer, confirmed: &[String]) -> ProtocolResult<()> {
    if confirmed.len() > 32 {
        return Err(ProtocolError::ProtocolViolation {
            reason: "capability list too long",
        });
    }
    for name in confirmed {
        if Capability::from_name(name).is_none() {
            return Err(ProtocolError::ProtocolViolation {
                reason: "host confirmed an unsupported capability",
            });
        }
    }
    let mut missing = Vec::new();
    for required in &offer.required {
        if !confirmed.iter().any(|name| name == required) {
            missing.push(required.clone());
        }
    }
    if !missing.is_empty() {
        return Err(ProtocolError::CapabilityRequiredUnsupported { missing });
    }
    Ok(())
}

/// 从配对确认中解出本次运行凭据。
///
/// 这里做三道检查而不是直接解密：代次一致性（不能拿另一代的密文）、
/// 字段长度（畸形输入不能进入 AEAD）、以及解密本身（凭证/通道/转录绑定）。
/// 任何一项失败都返回稳定错误，调用方据此要求用户重新生成配对码。
fn open_run_credential(
    key: &RunCredentialKey,
    transcript: &[u8],
    grant: &PairingGrant,
) -> ProtocolResult<RunSecret> {
    if grant.run_credential.host_generation != grant.host_generation {
        return Err(ProtocolError::ProtocolViolation {
            reason: "run credential generation does not match grant",
        });
    }
    grant.run_credential.validate()?;
    let sealed = SealedRunCredential::from_hex(
        &grant.run_credential.nonce,
        &grant.run_credential.ciphertext,
    )?;
    key.open(transcript, &sealed)
}

/// 哪些错误必须立即作废内存中的运行凭据。
///
/// 只有“宿主明确表示这次运行不认这份秘密”与“宿主已换代”两类：其余错误
/// （撤销、身份不符、超时）不改变秘密本身的有效性，保留它可以让用户在修复
/// 原因后于同一次运行内重连，而不必重新输入配对码。
fn revokes_run_credential(error: &ProtocolError) -> bool {
    matches!(
        error,
        ProtocolError::Denied(DenialReason::RunBindingMismatch)
            | ProtocolError::RunBindingMismatch
            | ProtocolError::Denied(DenialReason::StaleGeneration)
            | ProtocolError::StaleGeneration
    )
}

/// 持久化配对记录。
fn save_record(store: &mut dyn SecureStore, record: &PairedHostRecord) -> ProtocolResult<()> {
    let bytes = serde_json::to_vec(record).map_err(|_| ProtocolError::Store {
        reason: "pairing record serialization failed",
    })?;
    store
        .put(GUEST_REGISTRY_SLOT, &bytes)
        .map_err(|error| ProtocolError::Store {
            reason: error.code(),
        })
}

/// 把「首个响应前被关闭」折叠成可操作的拒绝原因。
/// 判断握手失败是否来自“服务端证书未通过本机验证”。
///
/// rustls 把证书校验失败统一显示为 `invalid peer certificate: ...`；
/// 其他握手错误（对端收到我们的证书后发 alert、TCP 中断）不带该前缀。
/// 这里只用来选错误分类，不参与信任判断——真正的信任仍由固定指纹完成。
fn server_certificate_rejected(detail: &str) -> bool {
    detail.contains("invalid peer certificate")
}

/// 把“首帧阶段的关闭/拒绝”折叠为稳定原因，便于工具区分可重试与需重新配对。
fn map_first_response<T>(result: ProtocolResult<T>) -> ProtocolResult<T> {
    result.map_err(|error| match error {
        ProtocolError::PeerClosed | ProtocolError::Tls { .. } => ProtocolError::PeerRejectedChannel,
        ProtocolError::Io {
            kind:
                std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::UnexpectedEof,
        } => ProtocolError::PeerRejectedChannel,
        ProtocolError::Io { kind }
            if !matches!(
                kind,
                std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::Interrupted
            ) =>
        {
            ProtocolError::PeerRejectedChannel
        }
        other => other,
    })
}

/// 已建立的来宾会话。
pub struct GuestSession {
    channel: TlsChannel,
    tracker: PhaseTracker,
    session_id: Uuid,
    host_generation: u64,
    local_machine_uuid: Uuid,
    peer: PeerIdentity,
    protocol: ProtocolVersion,
    capabilities: Vec<String>,
    heartbeat: HeartbeatPolicy,
}

impl std::fmt::Debug for GuestSession {
    /// 只输出协议与阶段。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuestSession")
            .field("protocol", &self.protocol)
            .field("phase", &self.tracker.phase())
            .finish_non_exhaustive()
    }
}

impl GuestSession {
    /// 对端宿主身份。
    pub fn peer(&self) -> &PeerIdentity {
        &self.peer
    }

    /// 协商版本。
    pub fn protocol(&self) -> ProtocolVersion {
        self.protocol
    }

    /// 协商能力。
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    /// 心跳策略。
    pub fn heartbeat(&self) -> HeartbeatPolicy {
        self.heartbeat
    }

    /// 当前阶段。
    pub fn phase(&self) -> Phase {
        self.tracker.phase()
    }

    /// P12 会话标识；数据面必须用它绑定自己的会话，旧连接不能复用。
    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    /// 宿主本次运行代次（P12 权威值）。
    pub fn host_generation(&self) -> u64 {
        self.host_generation
    }

    /// 本端持久机器 UUID。
    pub fn local_machine_uuid(&self) -> Uuid {
        self.local_machine_uuid
    }

    /// 发送一个应用数据帧。
    ///
    /// 仅做大小上限与通道转交；语义由数据面解释。应用数据与心跳共用同一
    /// 认证连接，但仍受帧大小和会话关闭检查约束。
    pub fn send_data(&mut self, payload: &serde_json::Value) -> ProtocolResult<()> {
        validate_application_payload(payload)?;
        self.channel.send(&GuestFrame::Data(DataFrame {
            payload: payload.clone(),
        }))
    }

    /// 接收一个应用数据帧。
    ///
    /// 心跳响应会被跳过；对端关闭转换为稳定错误；其它控制帧属于协议违规。
    /// 返回 `Some` 表示收到数据，`None` 仅为将来无数据路径保留。
    pub fn recv_data(&mut self) -> ProtocolResult<Option<serde_json::Value>> {
        loop {
            match self.channel.recv::<HostFrame>()? {
                HostFrame::Data(frame) => {
                    validate_application_payload(&frame.payload)?;
                    return Ok(Some(frame.payload));
                }
                HostFrame::Pong(_) => {}
                HostFrame::Close(close) => return Err(map_close(close.reason)),
                other => {
                    return Err(ProtocolError::ProtocolViolation {
                        reason: match other {
                            HostFrame::SessionAccept(_) => "duplicate session accept",
                            HostFrame::SessionDenied(_) => "unexpected session denial",
                            HostFrame::PairingChallenge(_) | HostFrame::PairingGrant(_) => {
                                "unexpected pairing frame"
                            }
                            _ => "unexpected frame while waiting for application data",
                        },
                    });
                }
            }
        }
    }

    /// 发送一个请求并等待单个应用响应。
    pub fn request_data(
        &mut self,
        payload: &serde_json::Value,
    ) -> ProtocolResult<serde_json::Value> {
        self.send_data(payload)?;
        self.recv_data()?.ok_or(ProtocolError::ProtocolViolation {
            reason: "application response missing",
        })
    }

    /// 发送心跳。
    pub fn ping(&mut self, seq: u64) -> ProtocolResult<()> {
        self.channel.send(&GuestFrame::Ping(Ping { seq }))
    }

    /// 等待指定序号的心跳响应。
    pub fn wait_pong(&mut self, seq: u64) -> ProtocolResult<()> {
        let started = Instant::now();
        loop {
            match self.channel.recv::<HostFrame>() {
                Ok(HostFrame::Pong(pong)) if pong.seq == seq => return Ok(()),
                Ok(HostFrame::Pong(_)) => {
                    return Err(ProtocolError::ProtocolViolation {
                        reason: "unexpected pong sequence",
                    });
                }
                Ok(HostFrame::Close(close)) => return Err(map_close(close.reason)),
                Ok(_) => {
                    return Err(ProtocolError::ProtocolViolation {
                        reason: "unexpected frame while waiting for pong",
                    });
                }
                Err(ProtocolError::Timeout { .. }) => {
                    if started.elapsed() >= self.heartbeat.timeout {
                        return Err(ProtocolError::HeartbeatTimeout);
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// 运行固定次数心跳后正常关闭。
    pub fn run_heartbeats(&mut self, count: u32) -> ProtocolResult<()> {
        if count == 0 || count > 10_000 {
            return Err(ProtocolError::InvalidInput {
                reason: "heartbeat count out of range",
            });
        }
        for seq in 1..=u64::from(count) {
            self.ping(seq)?;
            self.wait_pong(seq)?;
            if seq < u64::from(count) {
                std::thread::sleep(self.heartbeat.interval);
            }
        }
        self.close()
    }

    /// 正常关闭会话。
    pub fn close(&mut self) -> ProtocolResult<()> {
        if matches!(self.tracker.phase(), Phase::Closed | Phase::Failed) {
            self.channel.shutdown();
            return Ok(());
        }
        if self.tracker.phase() == Phase::Active {
            self.tracker.transition(Phase::Closing)?;
        }
        let _ = self.channel.send(&GuestFrame::Close(Close {
            reason: CloseReason::ClientClosed,
        }));
        let _ = self.channel.set_io_timeout(Duration::from_millis(200));
        let _ = self.channel.recv::<HostFrame>();
        self.channel.shutdown();
        self.tracker.transition(Phase::Closed)?;
        Ok(())
    }
}

impl Drop for GuestSession {
    /// 异常丢弃时也关闭套接字。
    fn drop(&mut self) {
        self.channel.shutdown();
    }
}

/// 把宿主关闭原因映射为来宾错误。
fn map_close(reason: CloseReason) -> ProtocolError {
    match reason {
        CloseReason::Revoked => ProtocolError::Denied(DenialReason::IdentityRevoked),
        CloseReason::HeartbeatTimeout => ProtocolError::HeartbeatTimeout,
        CloseReason::ProtocolError => ProtocolError::ProtocolViolation {
            reason: "host reported protocol error",
        },
        CloseReason::ServerShutdown => ProtocolError::Closed(reason),
        CloseReason::ClientClosed
        | CloseReason::HostClosed
        | CloseReason::Superseded
        | CloseReason::Unknown => ProtocolError::Closed(reason),
    }
}
