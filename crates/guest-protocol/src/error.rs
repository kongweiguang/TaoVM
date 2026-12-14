// @author kongweiguang
//! 稳定的错误分类与拒绝原因。
//!
//! 错误文本只描述原因和下一步动作，不携带令牌、私钥、剪贴板内容或路径等敏感值；
//! 这些值一旦进入日志就无法撤回，因此错误类型在构造上不保存原文。类别码用于
//! 工具端与宿主端的自动化判断，也用于验收断言，属于对外契约，改动需同步文档。
//!
//! 本版本把「持久机器身份」与「运行代次」分开建模：机器身份不一致与代次陈旧
//! 是两类拒绝，前者需要重新配对，后者需要用新的运行实例，不能混为一个错误。

use std::io::ErrorKind;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::version::ProtocolRange;

/// 协议层统一结果类型。
pub type ProtocolResult<T> = Result<T, ProtocolError>;

/// 宿主拒绝来宾请求的稳定原因，单独建模以便两端按机器可读的原因决定重试或提示。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenialReason {
    /// 双方没有共同支持的主版本区间。
    VersionUnsupported,
    /// 对端声明了必须实现、但本端尚未实现的能力。
    CapabilityRequiredUnsupported,
    /// 宿主当前没有开启配对窗口。
    PairingNotArmed,
    /// 配对凭证已超过有效期。
    PairingExpired,
    /// 一次性配对凭证已经被成功消费。
    PairingAlreadyUsed,
    /// 令牌证明不匹配；不区分「猜错」与「凭证错误」，避免侧信道。
    PairingTokenMismatch,
    /// 同一配对窗口内的失败次数已用尽。
    PairingAttemptsExhausted,
    /// 来宾没有在时限内回执“已收到运行秘密”，宿主因此没有登记本次配对。
    PairingNotConfirmed,
    /// 已配对设备的刷新证明不合法（签名、转录或通道绑定不匹配）。
    RefreshProofInvalid,
    /// 本机用户拒绝了本次续接请求，或批准已过期/已被消费。
    RefreshRejected,
    /// 已经有另一条待处理/已批准的续接请求占用这台来宾；本次不覆盖它。
    RefreshConflict,
    /// 对端证书的机器身份未在宿主注册表中。
    IdentityUnknown,
    /// 对端身份已被撤销；长期凭据立即失效。
    IdentityRevoked,
    /// 机器 UUID 或证书指纹与已配对记录不一致（常见于密钥轮换后未重新配对）。
    MachineIdentityMismatch,
    /// 运行代次低于该机器已接受的代次下界，旧运行实例不能复用权限。
    StaleGeneration,
    /// 未证明持有宿主本次运行秘密；旧快照或旧运行实例被拒绝。
    RunBindingMismatch,
    /// 请求结构合法但当前状态不允许，例如未配对就要求会话。
    MalformedRequest,
    /// 宿主并发连接达到上限或正在退出。
    Busy,
    /// 宿主内部失败，细节只留在宿主侧。
    Internal,
    /// 未知原因：来自更新版本的对端，保留连接层解析能力，按不可重试处理。
    #[serde(other)]
    Unknown,
}

impl DenialReason {
    /// 返回用于 JSON 与测试断言的稳定类别码。
    pub fn code(self) -> &'static str {
        match self {
            Self::VersionUnsupported => "version_unsupported",
            Self::CapabilityRequiredUnsupported => "capability_required_unsupported",
            Self::PairingNotArmed => "pairing_not_armed",
            Self::PairingExpired => "pairing_expired",
            Self::PairingAlreadyUsed => "pairing_already_used",
            Self::PairingTokenMismatch => "pairing_token_mismatch",
            Self::PairingAttemptsExhausted => "pairing_attempts_exhausted",
            Self::PairingNotConfirmed => "pairing_not_confirmed",
            Self::RefreshProofInvalid => "refresh_proof_invalid",
            Self::RefreshRejected => "refresh_rejected",
            Self::RefreshConflict => "refresh_conflict",
            Self::IdentityUnknown => "identity_unknown",
            Self::IdentityRevoked => "identity_revoked",
            Self::MachineIdentityMismatch => "machine_identity_mismatch",
            Self::StaleGeneration => "stale_generation",
            Self::RunBindingMismatch => "run_binding_mismatch",
            Self::MalformedRequest => "malformed_request",
            Self::Busy => "busy",
            Self::Internal => "internal",
            Self::Unknown => "unknown",
        }
    }

    /// 是否可以由客户端自动重试。
    ///
    /// 身份、代次与认证类拒绝必须人工处理；`RefreshConflict` 是“另一条请求
    /// 正在占用”的临时状态，可以按退避重试，不能覆盖已有批准。
    pub fn retryable(self) -> bool {
        matches!(self, Self::Busy | Self::Internal | Self::RefreshConflict)
    }

    /// 给用户的下一步动作，保持固定文案以避免把内部状态或敏感值带进界面。
    pub fn user_action(self) -> &'static str {
        match self {
            Self::VersionUnsupported => "升级 TaoVM Tools 或宿主，使协议版本有交集",
            Self::CapabilityRequiredUnsupported => "移除本版未实现的能力要求，或升级对应一端",
            Self::PairingNotArmed => "在宿主端重新发起配对并核对配对凭证",
            Self::PairingExpired => "配对凭证已过期，请在宿主端重新生成",
            Self::PairingAlreadyUsed => "一次性配对凭证已被使用，请在宿主端重新生成",
            Self::PairingTokenMismatch => "核对宿主显示的配对凭证后重试",
            Self::PairingAttemptsExhausted => "配对尝试次数已用尽，请在宿主端重新生成凭证",
            Self::PairingNotConfirmed => {
                "来宾未确认收到运行秘密，本次没有登记；请在来宾完成输入后重试或重新生成配对码"
            }
            Self::RefreshProofInvalid => {
                "刷新证明无效；不要在多个进程间复制身份文件，必要时重新配对"
            }
            Self::RefreshRejected => {
                "本次接入请求已被拒绝或已过期；请在互通页重新发起并选择允许，或重新配对"
            }
            Self::RefreshConflict => {
                "这台来宾已有待处理的接入请求；请先在互通页处理它，或等待它过期后再试"
            }
            Self::IdentityUnknown => "先在宿主端确认配对，再建立连接",
            Self::IdentityRevoked => "来宾身份已被撤销，需在宿主端重新配对",
            Self::MachineIdentityMismatch => "机器身份与已配对记录不一致，需重新配对",
            Self::StaleGeneration => "旧运行代次已被取代，请使用新的运行实例，不要复用旧快照",
            Self::RunBindingMismatch => "使用宿主本次启动提供的运行绑定；旧快照不能复用当前通道",
            Self::MalformedRequest => "检查客户端版本与请求内容",
            Self::Busy => "稍后重试",
            Self::Internal => "查看宿主诊断日志后重试",
            Self::Unknown => "升级到协议兼容的一端后重试",
        }
    }
}

/// 本地主动关闭连接的原因，用于两端状态对齐与验收断言。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    /// 来宾正常结束会话。
    ClientClosed,
    /// 宿主主动结束会话。
    HostClosed,
    /// 有心跳策略但超过允许的静默时间。
    HeartbeatTimeout,
    /// 身份在会话期间被撤销。
    Revoked,
    /// 收到无法解析或状态不允许的帧。
    ProtocolError,
    /// 宿主进程正在退出。
    ServerShutdown,
    /// 同一机器的更新会话已建立，旧会话必须停止，不能继续复用。
    Superseded,
    /// 未知关闭原因：来自更新版本的对端，按普通关闭处理。
    #[serde(other)]
    Unknown,
}

impl CloseReason {
    /// 返回稳定的关闭原因码，避免界面依赖自由文本。
    pub fn code(self) -> &'static str {
        match self {
            Self::ClientClosed => "client_closed",
            Self::HostClosed => "host_closed",
            Self::HeartbeatTimeout => "heartbeat_timeout",
            Self::Revoked => "revoked",
            Self::ProtocolError => "protocol_error",
            Self::ServerShutdown => "server_shutdown",
            Self::Superseded => "superseded",
            Self::Unknown => "unknown",
        }
    }
}

/// 证书事实无法满足校验要求的原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CertificateProblem {
    /// DER 解析失败或存在尾随字节。
    #[error("certificate malformed")]
    Malformed,
    /// 当前时间不在证书有效期内。
    #[error("certificate not valid at current time")]
    NotValidYet,
    /// 证书不是自签（签名无法用自身公钥验证）。
    #[error("certificate is not self-signed")]
    NotSelfSigned,
    /// SAN 中缺少唯一的机器身份绑定。
    #[error("certificate machine identity missing")]
    MissingMachineIdentity,
    /// SAN 中的机器身份绑定格式不正确。
    #[error("certificate machine identity malformed")]
    MalformedMachineIdentity,
    /// 证书角色与当前方向不符（宿主证书不能用来当来宾身份）。
    #[error("certificate role mismatch")]
    WrongRole,
    /// 缺少对应方向的扩展密钥用途。
    #[error("certificate extended key usage missing")]
    MissingExtendedKeyUsage,
    /// 证书公钥与本地私钥不匹配（持久身份损坏）。
    #[error("certificate public key does not match private key")]
    KeyMismatch,
    /// 证书序列化内容不是预期的 DER 形式。
    #[error("certificate encoding unsupported")]
    UnsupportedEncoding,
}

impl CertificateProblem {
    /// 稳定的证书错误码，便于工具端提示而不暴露证书内容。
    pub fn code(self) -> &'static str {
        match self {
            Self::Malformed => "certificate_malformed",
            Self::NotValidYet => "certificate_not_valid",
            Self::NotSelfSigned => "certificate_not_self_signed",
            Self::MissingMachineIdentity => "certificate_machine_identity_missing",
            Self::MalformedMachineIdentity => "certificate_machine_identity_malformed",
            Self::WrongRole => "certificate_role_mismatch",
            Self::MissingExtendedKeyUsage => "certificate_eku_missing",
            Self::KeyMismatch => "certificate_key_mismatch",
            Self::UnsupportedEncoding => "certificate_encoding_unsupported",
        }
    }
}

/// 协议、通道与状态机的统一错误。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    /// 没有共同支持的协议版本。
    #[error("no common protocol version (local {local}, peer {peer})")]
    VersionUnsupported {
        /// 本端支持区间。
        local: ProtocolRange,
        /// 对端声明区间。
        peer: ProtocolRange,
    },
    /// 对端要求了本端未实现的能力。
    #[error("required capabilities unsupported: {missing:?}")]
    CapabilityRequiredUnsupported {
        /// 未实现且被要求的能力名。
        missing: Vec<String>,
    },
    /// 宿主明确拒绝，携带稳定原因。
    #[error("peer denied request: {}", .0.code())]
    Denied(DenialReason),
    /// 证书事实校验失败。
    #[error("certificate rejected: {}", .0.code())]
    CertificateRejected(CertificateProblem),
    /// 对端证书指纹不在信任集合中（非配对窗口）。
    #[error("peer identity unknown")]
    IdentityUnknown,
    /// 对端身份已被撤销。
    #[error("peer identity revoked")]
    IdentityRevoked,
    /// 机器 UUID 或证书指纹与已配对记录不一致。
    #[error("machine identity mismatch at {context}")]
    MachineIdentityMismatch {
        /// 发生不一致的检查点，便于定位但不含身份值。
        context: &'static str,
    },
    /// 运行代次低于该机器已接受的下界。
    #[error("stale runtime generation")]
    StaleGeneration,
    /// 未证明持有宿主本次运行秘密。
    #[error("run binding mismatch")]
    RunBindingMismatch,
    /// 本地没有本次运行凭据（尚未配对，或配对后旧秘密已作废）。
    ///
    /// 单列这个原因，是为了让工具把“需要用户重新生成一次性配对码”与
    /// “宿主拒绝了这份秘密”分开；两者面对的动作相同，但诊断含义不同。
    #[error("no run credential for the current host run")]
    RunCredentialMissing,
    /// 续接请求已送达宿主，但需要本机用户在互通页明确批准。
    ///
    /// 它不是认证失败：身份、注册表、目标与当前代次都已校验通过，缺的只是
    /// 宿主用户对“这台已配对设备接入本次运行”的一次性同意。调用方应带着
    /// `request_id` 在有效期内重试，而不是重新配对或隐式代批。
    #[error("device continuation awaits local user approval")]
    RefreshApprovalPending {
        /// 宿主分配的请求标识。
        request_id: Uuid,
        /// 当前请求的剩余有效期。
        expires_in_ms: u64,
    },
    /// 已配对记录的宿主身份与当前对端不一致。
    #[error("host identity does not match paired record")]
    HostIdentityMismatch,
    /// 宿主未能证明自己持有同一配对凭证；可能是中间人、时钟或实现不一致。
    #[error("host pairing confirmation failed")]
    PairingConfirmationFailed,
    /// 已配对的来宾在收到首个响应前被对端关闭；常见于宿主不承认本机身份。
    #[error("peer rejected the channel before responding")]
    PeerRejectedChannel,
    /// 本地来宾身份属于另一台机器（克隆磁盘/跨机复制数据根）。
    ///
    /// 这条路径必须指向显式重置入口，而不是笼统的“重新配对”：旧的
    /// SAN/私钥不会因为重新配对而失效。
    #[error("stored guest identity belongs to another machine: {reason}")]
    GuestIdentityResetRequired {
        /// 固定原因。
        reason: &'static str,
    },
    /// 本地宿主身份与当前机器不匹配（跨机/跨用户复制数据根）。
    #[error("stored host identity belongs to another machine: {reason}")]
    HostIdentityResetRequired {
        /// 固定原因。
        reason: &'static str,
    },
    /// 本地没有配对记录。
    #[error("peer is not paired")]
    NotPaired,
    /// TLS 层失败；detail 来自库的固定描述，不含密钥。
    #[error("secure channel failure at {stage}: {detail}")]
    Tls {
        /// 失败阶段。
        stage: &'static str,
        /// 库返回的描述。
        detail: String,
    },
    /// 底层 IO 错误分类。
    #[error("io error: {kind:?}")]
    Io {
        /// 只保留错误种类，避免路径与系统文本进入日志。
        kind: ErrorKind,
    },
    /// 有界等待超时。
    #[error("timeout at {stage}")]
    Timeout {
        /// 超时阶段。
        stage: &'static str,
    },
    /// 心跳静默超过策略上限。
    #[error("heartbeat timeout")]
    HeartbeatTimeout,
    /// 单帧超过上限，直接断开而不是继续分配内存。
    #[error("frame too large: {size} bytes (limit {limit})")]
    FrameTooLarge {
        /// 声明的长度。
        size: usize,
        /// 上限。
        limit: usize,
    },
    /// 帧结构或 JSON 无法解析。
    #[error("frame invalid: {reason}")]
    FrameInvalid {
        /// 固定原因。
        reason: &'static str,
    },
    /// 对端已关闭传输。
    #[error("peer closed the channel")]
    PeerClosed,
    /// 本地按原因关闭。
    #[error("channel closed: {}", .0.code())]
    Closed(CloseReason),
    /// 状态机或消息顺序不符合协议。
    #[error("protocol violation: {reason}")]
    ProtocolViolation {
        /// 固定原因。
        reason: &'static str,
    },
    /// 密码学组合失败（参数或长度错误），不携带密钥材料。
    #[error("cryptographic operation failed: {reason}")]
    Crypto {
        /// 固定原因。
        reason: &'static str,
    },
    /// 安全存储失败。
    #[error("secure store failure: {reason}")]
    Store {
        /// 固定原因。
        reason: &'static str,
    },
    /// 调用方输入不合法（十六进制、UUID、地址等）。
    #[error("invalid input: {reason}")]
    InvalidInput {
        /// 固定原因。
        reason: &'static str,
    },
}

impl ProtocolError {
    /// 返回稳定的错误码，供工具端 JSON 事件与验收断言使用。
    pub fn code(&self) -> &'static str {
        match self {
            Self::VersionUnsupported { .. } => "version_unsupported",
            Self::CapabilityRequiredUnsupported { .. } => "capability_required_unsupported",
            Self::Denied(reason) => reason.code(),
            Self::CertificateRejected(problem) => problem.code(),
            Self::IdentityUnknown => "identity_unknown",
            Self::IdentityRevoked => "identity_revoked",
            Self::MachineIdentityMismatch { .. } => "machine_identity_mismatch",
            Self::StaleGeneration => "stale_generation",
            Self::RunBindingMismatch => "run_binding_mismatch",
            Self::RunCredentialMissing => "run_credential_missing",
            Self::RefreshApprovalPending { .. } => "refresh_requires_approval",
            Self::HostIdentityMismatch => "host_identity_mismatch",
            Self::PairingConfirmationFailed => "pairing_confirmation_failed",
            Self::PeerRejectedChannel => "peer_rejected_channel",
            Self::GuestIdentityResetRequired { .. } => "guest_identity_reset_required",
            Self::HostIdentityResetRequired { .. } => "host_identity_reset_required",
            Self::NotPaired => "not_paired",
            Self::Tls { .. } => "secure_channel_failed",
            Self::Io { .. } => "io_error",
            Self::Timeout { .. } => "timeout",
            Self::HeartbeatTimeout => "heartbeat_timeout",
            Self::FrameTooLarge { .. } => "frame_too_large",
            Self::FrameInvalid { .. } => "frame_invalid",
            Self::PeerClosed => "peer_closed",
            Self::Closed(reason) => reason.code(),
            Self::ProtocolViolation { .. } => "protocol_violation",
            Self::Crypto { .. } => "crypto_failure",
            Self::Store { .. } => "secure_store_failure",
            Self::InvalidInput { .. } => "invalid_input",
        }
    }

    /// 是否适合自动重连重试。
    ///
    /// 身份、代次、版本与能力问题必须人工处理；超时与对端关闭可以重建会话，
    /// 但重试仍由上层策略限制次数，避免放大失败。
    pub fn retryable(&self) -> bool {
        match self {
            Self::Denied(reason) => reason.retryable(),
            Self::Timeout { .. } | Self::HeartbeatTimeout | Self::PeerClosed => true,
            Self::Io { kind } => matches!(
                kind,
                ErrorKind::WouldBlock
                    | ErrorKind::TimedOut
                    | ErrorKind::Interrupted
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::ConnectionReset
                    | ErrorKind::BrokenPipe
                    | ErrorKind::UnexpectedEof
                    // 宿主暂时不可达（通道未启动、端口重新绑定中）属于可重试的
                    // 连接层问题：把它当成身份拒绝会让代理误要求重新配对。
                    | ErrorKind::ConnectionRefused
                    | ErrorKind::HostUnreachable
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::NetworkDown
            ),
            _ => false,
        }
    }

    /// 给用户的下一步动作；错误文本本身不拼入身份或路径。
    pub fn user_action(&self) -> &'static str {
        match self {
            Self::VersionUnsupported { .. } => "升级 TaoVM Tools 或宿主，使协议版本有交集",
            Self::CapabilityRequiredUnsupported { .. } => {
                "移除本版未实现的能力要求，或升级对应一端"
            }
            Self::Denied(reason) => reason.user_action(),
            Self::CertificateRejected(_) => "重新生成或重新配对来宾身份",
            Self::IdentityUnknown => "先在宿主端确认配对，再建立连接",
            Self::IdentityRevoked => "来宾身份已被撤销，需在宿主端重新配对",
            Self::MachineIdentityMismatch { .. } => "机器身份与记录不一致，检查存储或重新配对",
            Self::StaleGeneration => "旧运行代次已被取代，请使用新的运行实例，不要复用旧快照",
            Self::RunBindingMismatch => "使用宿主本次启动提供的运行绑定；旧快照不能复用当前通道",
            Self::RunCredentialMissing => {
                "在宿主互通页生成一次性配对码，并在 TaoVM Tools 的受保护输入中重新输入一次"
            }
            Self::RefreshApprovalPending { .. } => {
                "在宿主互通页查看请求接入的设备并选择允许或拒绝；不要在命令行或配置里代批"
            }
            Self::HostIdentityMismatch => "宿主身份已变化，需在宿主端重新配对",
            Self::PairingConfirmationFailed => "宿主未能证明配对凭证，核对凭证与系统时间后重试",
            Self::PeerRejectedChannel => "确认宿主已保留本机配对记录；必要时重新配对",
            Self::GuestIdentityResetRequired { .. } => {
                "使用 reset_guest_identity 丢弃旧来宾身份后重新配对；不要复用克隆的身份文件"
            }
            Self::HostIdentityResetRequired { .. } => {
                "在宿主端重置本机通道身份（会删除宿主身份与配对记录）后重新配对"
            }
            Self::NotPaired => "先完成一次性配对",
            Self::Tls { .. } => "检查身份、系统时间与安全通道配置",
            Self::Io { .. } | Self::Timeout { .. } => "检查来宾管理通道后重试",
            Self::HeartbeatTimeout => "来宾通道静默超时，可自动重连",
            Self::FrameTooLarge { .. }
            | Self::FrameInvalid { .. }
            | Self::ProtocolViolation { .. } => "升级到协议兼容的一端后重试",
            Self::PeerClosed => "对端已断开，可重建会话",
            Self::Closed(_) => "会话已关闭，可重建会话",
            Self::Crypto { .. } | Self::Store { .. } => "检查本地安全存储与运行环境",
            Self::InvalidInput { .. } => "检查配置输入",
        }
    }

    /// 将错误映射为可发送给对端的拒绝原因；仅用于协议阶段可安全暴露的错误。
    ///
    /// 未明确建模的错误返回 `Internal`，避免把本端细节经网络泄露给未认证对端。
    pub fn denial_reason(&self) -> DenialReason {
        match self {
            Self::VersionUnsupported { .. } => DenialReason::VersionUnsupported,
            Self::CapabilityRequiredUnsupported { .. } => {
                DenialReason::CapabilityRequiredUnsupported
            }
            Self::Denied(reason) => *reason,
            Self::IdentityUnknown => DenialReason::IdentityUnknown,
            Self::IdentityRevoked => DenialReason::IdentityRevoked,
            Self::MachineIdentityMismatch { .. } => DenialReason::MachineIdentityMismatch,
            Self::StaleGeneration => DenialReason::StaleGeneration,
            Self::RunBindingMismatch => DenialReason::RunBindingMismatch,
            // 来宾本地缺少凭据不是宿主可判断的状态；不能借拒绝帧把它报给对端。
            Self::RunCredentialMissing => DenialReason::MalformedRequest,
            // 等待用户批准是本地与宿主的交互状态，不是可发送的拒绝原因。
            Self::RefreshApprovalPending { .. } => DenialReason::MalformedRequest,
            Self::NotPaired => DenialReason::MalformedRequest,
            _ => DenialReason::Internal,
        }
    }
}

impl From<std::io::Error> for ProtocolError {
    /// 把 IO 错误折叠成种类码：保留可重试判断，丢弃可能含路径的操作系统文本。
    fn from(error: std::io::Error) -> Self {
        let kind = error.kind();
        match kind {
            ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset => Self::PeerClosed,
            _ => Self::Io { kind },
        }
    }
}
