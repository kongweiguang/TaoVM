// @author kongweiguang

//! 来宾互通用例（P12c/P12e）：配对前置条件、一次性配对码、运行秘密签发、连接能力与撤销。
//!
//! 这个模块只做三件事，刻意不做第四件：
//!
//! 1. **把"由用户主动发起"变成代码约束**：首次配对只在虚拟机处于已观测运行
//!    状态、且运行会话被引擎确认后才允许开始；界面上的一个按钮不能绕过它。
//! 2. **把运行秘密的来源限定为引擎确认的受控存活代次**：凭据只能通过
//!    [`GuestRunCredentials`] 端口取得；签发由 [`RunSecretIssuer`] 在用户主动
//!    开始配对时完成，而“存活”只来自引擎适配器调用的 [`RunSessionAuthority`]。
//!    仓储里的会话记录、界面点击都不能代替存活证明；没有它就 fail closed。
//! 3. **把适配器事实整理成界面可渲染的只读快照**：监听状态、配对窗口、
//!    已配对来宾、当前连接的协商能力与最后错误，都在快照里，界面不推断。
//!
//! 不做的事：不绑定端口、不读写密钥存储、不接触系统剪贴板、不启动虚拟机。
//! 监听与持久化都在 `taovm-guest-host` 适配器里，application 只经端口调用，
//! 所以它的源码里没有 `std::net` 或文件 IO（architecture 门禁同样检查）。

mod remote_login;

use std::any::Any;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use taovm_domain::{ClipboardPolicy, GuestFamily, LifecycleState, Machine, MachineId, Timestamp};

use crate::cancel::CancelToken;
use crate::error::{ServiceError, ServiceErrorCode};
use crate::ports::MachineRepository;
use crate::remote_login::{
    RemoteLoginAdmission, RemoteLoginCapabilities, RemoteLoginCommand, RemoteLoginPersistence,
    RemoteLoginView, authorization_guidance, is_missing_program_error, is_permission_denied_output,
    is_taken_over_error, parse_macos_version, parse_remote_login_switch, sanitize_command_detail,
};

/// Ubuntu Continue + Tools 的固定来宾端点（QEMU guestfwd 的固定别名与端口）。
///
/// 与 `taovm-install::ubuntu::TOOLS_GUEST_ENDPOINT` 及 `taovm-tools` 的
/// `UbuntuGuestfwd` 策略必须保持同值；界面只把它当候选手抄端点，在真实来宾
/// 验收前 `guest_endpoint_verified` 始终为 false。
pub const UBUNTU_TOOLS_GUEST_ENDPOINT: &str = "10.0.2.100:47823";

/// 宿主本次运行的绑定参数：权威运行代次与 32 字节运行秘密。
///
/// 不实现 `Clone`，`Debug` 固定打码，离开作用域即清零。它只能由
/// [`RunSecretIssuer`] 按引擎确认的受控存活代次签发，或由测试夹具构造；
/// 不接受调用方传入秘密的入口。
pub struct GuestRunCredential {
    generation: u64,
    secret: [u8; 32],
}

impl GuestRunCredential {
    /// 由运行会话提供者构造。代次 0 没有语义（域内运行代次从 1 开始）。
    pub fn new(generation: u64, secret: [u8; 32]) -> Option<Self> {
        if generation == 0 {
            return None;
        }
        Some(Self { generation, secret })
    }

    /// 宿主权威运行代次。
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// 交给宿主适配器的秘密副本；调用方必须立刻用完，不得转存或打印。
    pub fn expose_secret(&self) -> [u8; 32] {
        self.secret
    }
}

impl fmt::Debug for GuestRunCredential {
    /// 只输出代次，绝不输出秘密。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GuestRunCredential")
            .field("generation", &self.generation)
            .field("secret", &"«redacted»")
            .finish()
    }
}

impl Drop for GuestRunCredential {
    /// 凭据只应存在于一次启动调用的短窗口内。
    fn drop(&mut self) {
        self.secret.fill(0);
    }
}

/// 运行凭据的当前可用性。
///
/// 四种状态必须分开，因为界面给出的下一步完全不同：没有会话要去启动；引擎
/// 还没确认受控存活要检查引擎接线；已确认但尚未签发是正常状态（开始配对时
/// 才签发）；已签发才是可直接启动通道的凭据。
///
/// `ReadyToIssue` 不是阻断：快照只读、不得生成秘密，因此“可以配对但还没有
/// 秘密”必须在快照里表现为可开始配对，而不是把按钮永久禁用。
pub enum GuestRunCredentialState {
    /// 可以配对：已经签发、来自引擎确认代次的秘密。
    Available(GuestRunCredential),
    /// 引擎已确认该代次受控存活，但还没签发本次运行秘密；签发发生在用户
    /// 发起配对，或引擎确认后自动监听已配对设备时（两者都不产生新授权）。
    ReadyToIssue {
        /// 引擎确认的运行代次。
        generation: u64,
    },
    /// 没有活动运行会话。
    NoSession {
        /// 面向用户的原因。
        reason: String,
    },
    /// 有会话，但引擎尚未确认受控存活、或签发失败。
    Unavailable {
        /// 面向用户的原因。
        reason: String,
        /// 可执行的下一步。
        hint: String,
    },
}

impl fmt::Debug for GuestRunCredentialState {
    /// 不打印凭据内容，只显示状态类别。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Available(_) => formatter.write_str("Available(«redacted»)"),
            Self::ReadyToIssue { generation } => formatter
                .debug_struct("ReadyToIssue")
                .field("generation", generation)
                .finish(),
            Self::NoSession { reason } => formatter
                .debug_struct("NoSession")
                .field("reason", reason)
                .finish(),
            Self::Unavailable { reason, hint } => formatter
                .debug_struct("Unavailable")
                .field("reason", reason)
                .field("hint", hint)
                .finish(),
        }
    }
}

/// 运行凭据端口。
///
/// 读与签发分开是刻意的：界面刷新可以高频调用 `state`，但它**不得**生成秘密；
/// 只有用户主动开始配对/重连时，用例才调用 `issue_for_pairing`。
pub trait GuestRunCredentials: Send + Sync {
    /// 只读状态；实现不得生成、缓存或持久化秘密。
    fn state(&self, id: MachineId) -> GuestRunCredentialState;

    /// 用户主动开始配对/重连时调用；只有引擎确认过的受控存活代次才会签发。
    fn issue_for_pairing(&self, id: MachineId) -> GuestRunCredentialState;
}

/// 引擎适配器可写的唯一“受控存活”事实。
///
/// 设计约束（不可放宽）：
/// - 只有引擎在**真实启动/接管成功且仍受本进程控制**后调用 `confirm_live`；
/// - 仓储里的 `RunSession`/生命周期记录只是应用层的一致性与展示事实，**不能**
///   代替这里；UI、CLI、MCP 和普通服务层都不得调用；
/// - `terminate` 只清除同代次记录，迟到的旧会话关闭不能抹掉新会话；
/// - 没有这条事实时发放器 fail closed，配对保持未就绪。
pub trait RunSessionAuthority: Send + Sync {
    /// 记录某代次已由引擎确认受控存活；重复调用是幂等的，旧代次的迟到确认不会降级。
    fn confirm_live(&self, machine: MachineId, generation: u64) -> Result<(), ServiceError>;

    /// 会话终止、崩溃或被取代：只清除同代次的存活记录与秘密。
    fn terminate(&self, machine: MachineId, generation: u64);
}

/// 32 字节运行秘密的随机源端口。
///
/// 应用层不引入加密库：装配层提供系统 CSPRNG（guest-protocol 的 ring 实现），
/// 失败时发放器 fail closed，绝不退化为时间/PID 派生。
pub trait RunSecretSource: Send + Sync {
    /// 生成 32 字节高熵秘密；失败原因不含秘密本身。
    fn generate(&self) -> Result<[u8; 32], ServiceError>;
}

/// 进程内的运行秘密发放器。
///
/// 生命周期：
/// - `confirm_live` 记录引擎确认的代次（新代次覆盖旧代次并清掉旧秘密）；
/// - 已终止的代次永远不会被重新声明为存活（代次水位只增不减）；
/// - `issue_for_pairing` 在同一代次上只签发一次，重发配对码、同代次重连复用
///   同一秘密；签发后只在内存；
/// - `terminate` 清除同代次并抬高水位；应用退出时进程内存自然消失；
/// - 没有存活记录时任何路径都不签发（fail closed）。
pub struct RunSecretIssuer {
    source: std::sync::Arc<dyn RunSecretSource>,
    inner: Mutex<IssuerState>,
}

#[derive(Default)]
struct IssuerState {
    live: BTreeMap<MachineId, u64>,
    secrets: BTreeMap<MachineId, GuestRunCredential>,
    /// 已终止（或已被取代）的最高代次水位，只增不减。
    ///
    /// 为什么必须有这个水位：`terminate` 与 `confirm_live` 的到达顺序不由引擎控制。
    /// 监督线程会在 `runtime.start` 向调用方返回之前就把“来宾立刻关机/崩溃”写成
    /// 终态并通知一次终止，于是 `terminate(g)` 合法地先于 `confirm_live(g)` 到达。
    /// 只看 `live` 会让这条迟到的确认把一个已经结束的代次重新登记为存活，之后
    /// 仓储写成 Running，`issue_for_pairing` + `channels.start` 就能给一条已死的
    /// 运行绑上回环监听和配对窗口。水位让“同一代次结束后永不复活”成为单调事实。
    retired: BTreeMap<MachineId, u64>,
}

impl RunSecretIssuer {
    /// 用系统 CSPRNG 端口构造；构造本身不生成任何秘密。
    pub fn new(source: std::sync::Arc<dyn RunSecretSource>) -> Self {
        Self {
            source,
            inner: Mutex::new(IssuerState::default()),
        }
    }

    /// 引擎确认的受控存活代次；没有时为 `None`。
    pub fn live_generation(&self, machine: MachineId) -> Option<u64> {
        lock_issuer(&self.inner).live.get(&machine).copied()
    }

    /// 是否没有任何已确认存活代次与已签发秘密（诊断用，不暴露秘密）。
    ///
    /// 为什么需要：装配层要能断言“打开工作台、启动、失败启动都不会凭空产生
    /// 授权”，而这正是“配对前必须先有引擎确认”的负向证据。
    pub fn is_empty(&self) -> bool {
        let state = lock_issuer(&self.inner);
        state.live.is_empty() && state.secrets.is_empty()
    }

    /// 只读状态；不生成秘密。
    fn state_for(&self, machine: MachineId) -> GuestRunCredentialState {
        let state = lock_issuer(&self.inner);
        let Some(generation) = state.live.get(&machine).copied() else {
            return GuestRunCredentialState::Unavailable {
                reason: "引擎尚未确认受控存活的运行代次".to_owned(),
                hint: "引擎适配器必须在真实启动/接管成功后调用 RunSessionAuthority::confirm_live；仓储里的会话记录不能代替存活证明"
                    .to_owned(),
            };
        };
        match state.secrets.get(&machine) {
            Some(credential) if credential.generation() == generation => available_copy(credential),
            _ => GuestRunCredentialState::ReadyToIssue { generation },
        }
    }

    /// 签发（或复用）本次运行秘密。
    ///
    /// 秘密生成可能失败；生成期间会话也可能被终止。两种情况都不留下秘密，
    /// 并返回可解释的不可用状态。
    fn issue_for(&self, machine: MachineId) -> GuestRunCredentialState {
        let generation = {
            let state = lock_issuer(&self.inner);
            let Some(generation) = state.live.get(&machine).copied() else {
                return GuestRunCredentialState::Unavailable {
                    reason: "引擎尚未确认受控存活的运行代次".to_owned(),
                    hint: "引擎适配器必须在真实启动/接管成功后调用 RunSessionAuthority::confirm_live；仓储里的会话记录不能代替存活证明"
                        .to_owned(),
                };
            };
            if let Some(existing) = state.secrets.get(&machine)
                && existing.generation() == generation
            {
                return available_copy(existing);
            }
            generation
        };

        let secret = match self.source.generate() {
            Ok(secret) => secret,
            Err(error) => {
                return GuestRunCredentialState::Unavailable {
                    reason: format!("无法生成运行秘密：{}", error.message()),
                    hint: "系统随机源不可用；TaoVM 不会退化为弱随机或固定值，稍后重试".to_owned(),
                };
            }
        };

        let mut state = lock_issuer(&self.inner);
        if state.live.get(&machine) != Some(&generation) {
            // 签发期间会话结束/换代：秘密立即丢弃，不能交给任何调用方。
            return GuestRunCredentialState::Unavailable {
                reason: "运行会话在签发过程中结束".to_owned(),
                hint: "重新启动虚拟机并等待引擎确认后再开始配对".to_owned(),
            };
        }
        if let Some(existing) = state.secrets.get(&machine)
            && existing.generation() == generation
        {
            // 并发签发：保留先写入的那份，让所有调用方拿到同一秘密。
            return available_copy(existing);
        }
        let Some(credential) = GuestRunCredential::new(generation, secret) else {
            return GuestRunCredentialState::Unavailable {
                reason: "运行代次不合法，无法签发秘密".to_owned(),
                hint: "引擎必须使用已确认的会话代次".to_owned(),
            };
        };
        let response = available_copy(&credential);
        state.secrets.insert(machine, credential);
        response
    }
}

impl GuestRunCredentials for RunSecretIssuer {
    /// 快照路径：只读，不生成秘密。
    fn state(&self, id: MachineId) -> GuestRunCredentialState {
        self.state_for(id)
    }

    /// 签发或复用同代次秘密。
    ///
    /// 调用点只有两个：用户发起配对/重连，或引擎确认运行后自动监听（只为
    /// 已配对设备重连与请求批准；不开启配对窗口，也不授予新设备任何权限）。
    fn issue_for_pairing(&self, id: MachineId) -> GuestRunCredentialState {
        self.issue_for(id)
    }
}

impl RunSessionAuthority for RunSecretIssuer {
    /// 记录受控存活代次；代次 0 无意义，直接拒绝。
    ///
    /// 迟到的旧代次确认不会把当前代次降级；新代次会立即作废旧秘密。
    /// 已终止代次的迟到确认（监督线程的终态通知先于 `start` 返回）不但不登记，
    /// 而且如实返回错误：调用方必须知道“这段运行已经结束”，不能把启动成功当成
    /// 仍然存活。只有严格更新的代次才能越过水位。
    fn confirm_live(&self, machine: MachineId, generation: u64) -> Result<(), ServiceError> {
        if generation == 0 {
            return Err(
                ServiceError::new(ServiceErrorCode::InvalidRequest, "运行代次必须大于 0")
                    .with_hint("引擎必须使用已确认的会话代次"),
            );
        }
        let mut state = lock_issuer(&self.inner);
        if let Some(retired) = state.retired.get(&machine).copied()
            && generation <= retired
        {
            // 不再插入 live，也不碰 secrets：这一段授权已经被终止，任何“重新确认”
            // 都只能是落后者，不能把它复活。
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                format!("运行代次 {generation} 已终止，不能再声明为受控存活"),
            )
            .with_hint("等待引擎确认新的启动代次；已终止代次不会重新获得配对授权"));
        }
        if state
            .live
            .get(&machine)
            .is_some_and(|current| *current >= generation)
        {
            return Ok(());
        }
        state.live.insert(machine, generation);
        // 旧代次的秘密不能继续用于新代次；即使引擎漏发 terminate 也一样。
        if state
            .secrets
            .get(&machine)
            .is_some_and(|credential| credential.generation() != generation)
        {
            state.secrets.remove(&machine);
        }
        Ok(())
    }

    /// 结束某代次；只影响匹配的代次，迟到关闭不能抹掉新会话。
    ///
    /// 水位取“已终止的最高代次”：迟到的旧代次终止（`terminate(1)` 在
    /// `terminate(2)` 之后到达）不会把水位降低，也不会误清新一代。
    fn terminate(&self, machine: MachineId, generation: u64) {
        let mut state = lock_issuer(&self.inner);
        if state
            .retired
            .get(&machine)
            .is_none_or(|retired| *retired < generation)
        {
            state.retired.insert(machine, generation);
        }
        if state.live.get(&machine) == Some(&generation) {
            state.live.remove(&machine);
        }
        if state
            .secrets
            .get(&machine)
            .is_some_and(|credential| credential.generation() == generation)
        {
            state.secrets.remove(&machine);
        }
    }
}

/// 发放器互斥锁的中毒恢复：一个 panic 不应让所有机器永久无法配对。
fn lock_issuer(mutex: &Mutex<IssuerState>) -> std::sync::MutexGuard<'_, IssuerState> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 复制一份凭据给调用方；代次非法时返回不可用而不是 panic。
fn available_copy(credential: &GuestRunCredential) -> GuestRunCredentialState {
    match GuestRunCredential::new(credential.generation(), credential.expose_secret()) {
        Some(copy) => GuestRunCredentialState::Available(copy),
        None => GuestRunCredentialState::Unavailable {
            reason: "运行代次不合法".to_owned(),
            hint: "引擎必须使用已确认的会话代次".to_owned(),
        },
    }
}

/// 配对窗口（不含配对码本体）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestPairingWindow {
    /// 距离过期的毫秒数。
    pub expires_in_ms: u64,
    /// 剩余失败额度。
    pub attempts_left: u32,
}

/// 已配对来宾记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestPairedIdentity {
    /// 来宾机器 UUID（等于本虚拟机 UUID）。
    pub machine_uuid: String,
    /// 来宾证书指纹。
    pub fingerprint: String,
    /// 配对标识。
    pub pairing_id: String,
    /// 配对时间。
    pub paired_at: Timestamp,
    /// 配对时协商的协议版本，例如 `3.0`。
    pub protocol: String,
    /// 配对时协商的能力名。
    pub capabilities: Vec<String>,
}

/// 一条连接（进行中或最近结束）的已认证事实。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestConnection {
    /// P12 会话标识。
    pub session_id: String,
    /// 对端机器 UUID。
    pub peer_machine_uuid: String,
    /// 对端证书指纹。
    pub peer_fingerprint: String,
    /// 协商后协议版本，例如 `3.0`。
    pub protocol: String,
    /// 协商后的能力交集。
    pub capabilities: Vec<String>,
    /// 宿主本次运行代次。
    pub host_generation: u64,
    /// 会话建立时间。
    pub opened_at: Timestamp,
    /// 会话结束时间；仍在进行为 `None`。
    pub closed_at: Option<Timestamp>,
    /// 关闭原因码；仍在进行为 `None`。
    pub close_reason: Option<String>,
    /// 本次会话收到的心跳数。
    pub heartbeats: u64,
}

impl GuestConnection {
    /// 是否仍在进行。界面用它决定显示"已连接"还是"最后一条连接"。
    pub fn is_open(&self) -> bool {
        self.closed_at.is_none()
    }
}

/// 通道最近一次失败。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestChannelFailure {
    /// 稳定错误码（协议码或适配器码）。
    pub code: String,
    /// 给用户的下一步动作。
    pub action: String,
    /// 发生时间。
    pub at: Timestamp,
}

/// 待批准的续接请求（界面展示用，不含任何凭据）。
///
/// 它对应一台**已配对**设备请求接入当前运行的请求；用户必须看清设备身份与
/// 临时确认码后选择允许或拒绝。批准只对这条请求与当前代次有效，且会被一次
/// 续接消费；`confirmation_code` 只用于来宾/宿主用户相互对照，不进入序列化、
/// 事件或日志。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub struct GuestRefreshRequest {
    /// 请求标识（批准/拒绝/重新请求时回传）。
    pub request_id: String,
    /// 请求接入的来宾机器 UUID。
    pub guest_machine_uuid: String,
    /// 请求接入的来宾证书指纹（完整）。
    pub guest_fingerprint: String,
    /// 当前受控运行代次。
    pub host_generation: u64,
    /// 请求时间。
    pub requested_at: Timestamp,
    /// 当前阶段（待批或已批准）的绝对到期时间；界面据此逐帧计算倒计时。
    pub expires_at: Timestamp,
    /// 是否已批准、等待设备重试接入。
    pub approved: bool,
    /// 发起请求的来宾进程是否已在同一条活跃会话上回执单次确认码。
    ///
    /// 只有为 `true` 时界面才允许批准；长期密钥只证明设备身份，
    /// 不能单独构成本次接入的授权。
    #[serde(default)]
    pub confirmed: bool,
    /// 本次续接握手协商出的能力交集（来自宿主握手事实）。
    ///
    /// 界面必须据此明确显示是否协商了 `guest_exec` 命令能力及风险；未协商时
    /// 不得暗示仍有命令能力。缺省为空（旧快照/旧宿主），按“未协商”展示。
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// 来宾与宿主对照用的单次会话确认码；不参与序列化。
    #[serde(skip)]
    pub confirmation_code: String,
}

impl std::fmt::Debug for GuestRefreshRequest {
    /// 确认码固定打码，避免调试输出把它带进日志或测试证据。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuestRefreshRequest")
            .field("request_id", &self.request_id)
            .field("guest_machine_uuid", &self.guest_machine_uuid)
            .field("guest_fingerprint", &self.guest_fingerprint)
            .field("host_generation", &self.host_generation)
            .field("requested_at", &self.requested_at)
            .field("expires_at", &self.expires_at)
            .field("approved", &self.approved)
            .field("confirmed", &self.confirmed)
            .field("capabilities", &self.capabilities)
            .field("confirmation_code", &"«redacted»")
            .finish()
    }
}

/// 通道状态快照（适配器事实）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestChannelStatus {
    /// 是否正在监听。
    pub listening: bool,
    /// 监听地址（回环）；不监听时为 `None`。
    pub address: Option<String>,
    /// 监听失败原因；成功监听时为 `None`。
    pub listener_error: Option<String>,
    /// 本通道宿主身份 UUID。
    pub host_uuid: Option<String>,
    /// 本通道宿主证书指纹（SPKI SHA-256）。
    ///
    /// 只在通道运行中（宿主权威已加载）时提供；互通页用它给用户核对，来宾可
    /// 在配对前把该值作为 `host_fingerprint` 预固定。离线状态不推断。
    pub host_fingerprint: Option<String>,
    /// 宿主权威运行代次。
    pub run_generation: Option<u64>,
    /// 当前待批/已批的续接请求；只在本机用户需要决定时存在。
    pub pending_refresh: Option<GuestRefreshRequest>,
    /// 本机固定回环端口（首次开始配对时选取并持久化）。
    ///
    /// 通道未启动时也能读到它：互通页与后台入口据此给出手抄端点。
    pub listener_port: Option<u16>,
    /// 来宾可见的候选端点（Stambha 固定别名 + 本机端口）。
    ///
    /// 只是候选值，必须同时看 `guest_endpoint_verified`。
    pub guest_endpoint: Option<String>,
    /// 候选端点是否经过实测验证（当前没有证据时恒为 false）。
    pub guest_endpoint_verified: bool,
    /// 当前配对窗口。
    pub pairing: Option<GuestPairingWindow>,
    /// 已配对来宾；通道未启动时来自平台安全存储的离线视图。
    pub paired_guests: Vec<GuestPairedIdentity>,
    /// 进行中或最近结束的连接。
    pub session: Option<GuestConnection>,
    /// 最近一次失败。
    pub last_failure: Option<GuestChannelFailure>,
    /// 离线读取注册表失败的原因；有值时 `paired_guests` 不能当成“没有配对”。
    pub registry_error: Option<String>,
}

/// 适配器错误（由 `taovm-manager` 从宿主服务映射而来）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestChannelError {
    code: String,
    message: String,
    hint: Option<String>,
}

impl GuestChannelError {
    /// 构造稳定码错误。
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            hint: None,
        }
    }

    /// 附加下一步动作。
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// 稳定错误码。
    pub fn code(&self) -> &str {
        &self.code
    }

    /// 面向用户的说明。
    pub fn message(&self) -> &str {
        &self.message
    }

    /// 可执行的下一步。
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }
}

/// 撤销结果：区分“本次确实移除了记录”与“此前已撤销，无更改”。
///
/// 界面不能把后者提示为成功；接口保留它以便 UI/CLI 给出准确反馈。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestRevokeOutcome {
    /// 本次移除了一条配对记录。
    Revoked,
    /// 该指纹已在撤销表中；没有发生任何更改。
    AlreadyRevoked,
}

/// 撤销动作的结果：快照 + 是否实际更改。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestRevokeResult {
    /// 动作后的快照。
    pub snapshot: GuestInteropSnapshot,
    /// 是否实际移除了配对记录。
    pub outcome: GuestRevokeOutcome,
}

/// 文本同步就绪状态（宿主适配器事实）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestTextStatus {
    /// 只有系统适配器、会话、焦点、锁屏、方向都允许时才为 true。
    pub ready: bool,
    /// 未就绪原因码；ready 时为 `None`。
    pub blocker: Option<String>,
    /// 方向码：`off` / `host_to_guest` / `guest_to_host` / `both`。
    pub direction: String,
    /// 尚未确认的文本条数。
    pub pending: usize,
    /// 已写入本地剪贴板的文本数。
    pub applied: u64,
    /// 因重复/回环抑制的条数。
    pub suppressed: u64,
    /// 因生命周期事件取消的条数。
    pub cancelled: u64,
    /// 最近一次自动同步被“内容本身”拒绝的稳定原因码。
    ///
    /// 只保存码（如 `limit_exceeded`、`duplicate_content`），不保存正文、
    /// 摘要或路径；内容变化或成功发送后由协调器清空。界面用它给出可见、
    /// 准确的下一步，而不是让一次被拒的复制静默消失。
    #[serde(default)]
    pub last_error: Option<String>,
}

impl GuestTextStatus {
    /// 未启用/未绑定时的明确状态；不能显示就绪。
    pub fn unavailable(blocker: impl Into<String>) -> Self {
        Self {
            ready: false,
            blocker: Some(blocker.into()),
            direction: "off".to_owned(),
            ..Self::default()
        }
    }
}

impl Default for GuestTextStatus {
    /// 默认关闭且未就绪；避免序列化出空方向。
    fn default() -> Self {
        Self {
            ready: false,
            blocker: None,
            direction: "off".to_owned(),
            pending: 0,
            applied: 0,
            suppressed: 0,
            cancelled: 0,
            last_error: None,
        }
    }
}

/// 图片剪贴板就绪状态（宿主适配器事实）。
///
/// 与文本分开报告：默认关闭、能力未协商、权限缺失或未验证平台都必须在这里
/// 明确未就绪，不能因为文本就绪就推断图片可用。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuestImageStatus {
    /// 用户是否在该机器配置中显式开启了图片剪贴板。
    pub enabled: bool,
    /// 只有能力、会话、焦点、锁屏、权限、方向与图片开关都满足才为 true。
    pub ready: bool,
    /// 未就绪原因码；ready 时为 `None`。
    pub blocker: Option<String>,
    /// 方向码：`off` / `host_to_guest` / `guest_to_host` / `both`。
    pub direction: String,
    /// 尚未确认的图片条数（含传输中的附件）。
    pub pending: usize,
    /// 已写入本地图片剪贴板的条数。
    pub applied: u64,
    /// 因重复/回环抑制的条数。
    pub suppressed: u64,
    /// 因生命周期事件取消的条数。
    pub cancelled: u64,
    /// 最近一次自动同步被内容级拒绝的稳定原因码。
    pub last_error: Option<String>,
}

impl GuestImageStatus {
    /// 未启用/未绑定时的明确状态；不能显示就绪。
    pub fn unavailable(blocker: impl Into<String>) -> Self {
        Self {
            ready: false,
            blocker: Some(blocker.into()),
            direction: "off".to_owned(),
            ..Self::default()
        }
    }
}

impl Default for GuestImageStatus {
    /// 默认关闭且未就绪；保持与文本状态一致的稳定方向值。
    fn default() -> Self {
        Self {
            enabled: false,
            ready: false,
            blocker: None,
            direction: "off".to_owned(),
            pending: 0,
            applied: 0,
            suppressed: 0,
            cancelled: 0,
            last_error: None,
        }
    }
}

/// 来宾终端相位（应用层视图，与规则层状态一一对应）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestExecPhase {
    /// 已受理，等待来宾确认开始。
    Queued,
    /// 来宾已确认开始。
    Running,
    /// 正常退出。
    Exited,
    /// 来宾侧失败或拒绝。
    Failed,
    /// 调用方取消/关闭。
    Cancelled,
    /// 超时。
    TimedOut,
    /// 输出超限被截断。
    Truncated,
    /// 用户接管。
    TakenOver,
    /// 被新会话取代。
    Superseded,
}

impl GuestExecPhase {
    /// 稳定名称；控制面应答与诊断输出使用它，不依赖 `Debug` 格式。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Exited => "exited",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::Truncated => "truncated",
            Self::TakenOver => "taken_over",
            Self::Superseded => "superseded",
        }
    }

    /// 是否已有终局结果。
    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::Queued | Self::Running)
    }
}

/// 来宾命令模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestExecMode {
    /// 一次性命令：开始即关闭 stdin。
    OneShot,
    /// 交互终端：保留 stdin，直到关闭或取消。
    Terminal,
}

impl GuestExecMode {
    /// 稳定名称。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OneShot => "one_shot",
            Self::Terminal => "terminal",
        }
    }
}

/// 一个来宾终端的只读视图；程序、参数、工作目录与标签已由适配器脱敏。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestExecTerminal {
    /// 终端标识。
    pub terminal: String,
    /// 所属 P12 会话标识。
    pub session_id: String,
    /// 宿主权威运行代次。
    pub host_generation: u64,
    /// 创建它的控制面客户端；仅用于归属与“当前操作目标”展示。
    pub owner: Option<String>,
    /// 程序（已脱敏）。
    pub program: String,
    /// 参数（逐项脱敏）。
    pub args: Vec<String>,
    /// 工作目录（已脱敏）。
    pub cwd: Option<String>,
    /// 标签（已脱敏）。
    pub label: Option<String>,
    /// 执行模式。
    pub mode: GuestExecMode,
    /// 当前相位。
    pub phase: GuestExecPhase,
    /// 稳定结束码。
    pub code: Option<String>,
    /// 退出码。
    pub exit_code: Option<i32>,
    /// 受理时间。
    pub created_at: Timestamp,
    /// 开始时间（来宾确认后才有）。
    pub started_at: Option<Timestamp>,
    /// 结束时间。
    pub ended_at: Option<Timestamp>,
    /// 超时截止时间（开始后计算）。
    pub deadline_at: Option<Timestamp>,
    /// 已接受的标准输出字节数。
    pub stdout_bytes: u64,
    /// 已接受的标准错误字节数。
    pub stderr_bytes: u64,
    /// 输出是否被截断。
    pub truncated: bool,
    /// 是否发生过编码替换。
    pub encoding_recovered: bool,
}

impl GuestExecTerminal {
    /// 是否已有终局结果。
    ///
    /// 受理成功（`queued`）与正在运行（`running`）都不是结果：调用方必须用
    /// [`Self::succeeded`] 判断执行是否真正成功。
    pub fn finished(&self) -> bool {
        self.phase.is_terminal()
    }

    /// 仅在“正常退出、退出码为 0 且输出未被截断”时为真。
    ///
    /// 受理成功、已开始、退出码非零、超时、取消、接管、被取代与截断都不算成功。
    pub fn succeeded(&self) -> bool {
        self.phase == GuestExecPhase::Exited && self.exit_code == Some(0) && !self.truncated
    }
}

/// 执行面最近一次失败。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestExecFailure {
    /// 稳定原因码。
    pub code: String,
    /// 面向用户的下一步动作。
    pub action: String,
    /// 发生时间。
    pub at: Timestamp,
}

/// 执行面状态快照。未配置执行面时 `enabled=false`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestExecStatus {
    /// 这台机器的通道是否配置了执行面。
    pub enabled: bool,
    /// 是否有已认证的 Tools 会话绑定了执行面。
    pub connected: bool,
    /// 绑定的 P12 会话标识。
    pub session_id: Option<String>,
    /// 宿主权威运行代次。
    pub host_generation: Option<u64>,
    /// 用户是否已接管（新提交会被拒绝，直到恢复）。
    pub taken_over: bool,
    /// 仍在排队/运行的终端数。
    pub live: usize,
    /// 排队中的动作数。
    pub queued: usize,
    /// 终端视图（新的在前）。
    pub terminals: Vec<GuestExecTerminal>,
    /// 最近一次失败（旧代次的预期拒绝不计入）。
    pub last_error: Option<GuestExecFailure>,
}

impl GuestExecStatus {
    /// 未配置执行面的默认快照。
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            connected: false,
            session_id: None,
            host_generation: None,
            taken_over: false,
            live: 0,
            queued: 0,
            terminals: Vec::new(),
            last_error: None,
        }
    }
}

/// 文件面最近一次失败；只保留稳定码与下一步，不含宿主路径或来宾文件内容。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestFileFailure {
    /// 稳定原因码。
    pub code: String,
    /// 面向用户的下一步动作。
    pub action: String,
    /// 发生时间。
    pub at: Timestamp,
}

/// 来宾文件面状态快照。
///
/// 为什么与控制面分开放：文件操作能否调用取决于同一 P12 TLS 会话是否协商并绑定了
/// `guest_files`，不能只看执行面的 `guest_exec` 连接或控制入口开关。该视图只读，
/// 不打开通道、不读写宿主文件，也不暴露来宾根路径。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestFileStatus {
    /// 是否配置了文件面。
    pub enabled: bool,
    /// 是否有已认证的 Tools 会话绑定了文件面。
    pub connected: bool,
    /// 绑定的 P12 会话标识。
    pub session_id: Option<String>,
    /// 宿主权威运行代次。
    pub host_generation: Option<u64>,
    /// 排队中的文件动作数。
    pub queued: usize,
    /// 尚未终局的文件操作数。
    pub live: usize,
    /// 最近一次失败。
    pub last_error: Option<GuestFileFailure>,
}

impl GuestFileStatus {
    /// 未配置文件面的默认快照；调用方必须把它显示为不可用而不是空状态成功。
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            connected: false,
            session_id: None,
            host_generation: None,
            queued: 0,
            live: 0,
            last_error: None,
        }
    }
}

/// 结构化来宾命令请求（程序与参数分离，不经过 shell）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestExecRequest {
    /// 幂等键（可选）；同一键只对应同一条已归一化的命令与同一个调用方。
    pub request_id: Option<String>,
    /// 程序名或绝对路径。
    pub program: String,
    /// 参数列表。
    pub args: Vec<String>,
    /// 绝对工作目录（可选）。
    pub cwd: Option<String>,
    /// 只传名字的来宾环境变量。
    pub env: Vec<String>,
    /// 超时毫秒数（可选，策略默认）。
    pub timeout_ms: Option<u64>,
    /// 输出字节上限（可选，策略默认）。
    pub max_output_bytes: Option<u64>,
    /// 人类可读标签（可选，已脱敏才进入审计/视图）。
    pub label: Option<String>,
    /// 执行模式。
    pub mode: GuestExecMode,
}

/// 一段输出分块。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestExecOutputChunk {
    /// 分块序号（从 1 开始）。
    pub seq: u64,
    /// 来源流：`stdout` 或 `stderr`。
    pub stream: String,
    /// UTF-8 文本（非法字节已替换）。
    pub data: String,
}

/// 增量读取结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestExecOutput {
    /// 终端标识。
    pub terminal: String,
    /// 本次返回的分块。
    pub chunks: Vec<GuestExecOutputChunk>,
    /// 下一次读取应使用的游标。
    pub next_seq: u64,
    /// 终端是否已结束。
    pub finished: bool,
    /// 输出是否被截断。
    pub truncated: bool,
}

/// 一个来宾受控根目录条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestFileEntry {
    /// 单段名称。
    pub name: String,
    /// 类型：file/directory/link/other。
    pub kind: String,
    /// 普通文件大小。
    pub size: u64,
}

/// 目录一层列举结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestFileListing {
    /// 来宾授权根标识。
    pub root: String,
    /// 根内相对目录（省略表示根）。
    pub path: Option<String>,
    /// 条目（目录在前、名称排序）。
    pub entries: Vec<GuestFileEntry>,
    /// 是否因上限截断。
    pub truncated: bool,
    /// 被跳过的非法名称条数。
    pub skipped: usize,
}

/// 有界读取分块结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestFileRead {
    /// 根标识。
    pub root: String,
    /// 相对路径。
    pub path: String,
    /// 本次起始偏移。
    pub offset: u64,
    /// 下次读取游标。
    pub next_offset: u64,
    /// 是否到达文件尾。
    pub eof: bool,
    /// 文件总字节数。
    pub size: u64,
    /// 分块 SHA-256。
    pub chunk_sha256: String,
    /// base64 内容。
    pub data_base64: String,
}

/// 一次性原子写入结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestFileWriteResult {
    /// 根标识。
    pub root: String,
    /// 相对路径。
    pub path: String,
    /// 写入字节数。
    pub bytes: u64,
    /// 完整内容 SHA-256。
    pub sha256: String,
    /// 是否覆盖了既有文件。
    pub overwritten: bool,
}

/// 上传分块结果（未提交时 `committed=false`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestFileUploadResult {
    /// 根标识。
    pub root: String,
    /// 相对路径。
    pub path: String,
    /// 上传会话标识（后续分块复用）。
    pub upload_id: String,
    /// 下次应发送的偏移。
    pub next_offset: u64,
    /// 是否已提交。
    pub committed: bool,
    /// 已接收字节数。
    pub bytes: u64,
    /// 提交后的完整 SHA-256。
    pub sha256: Option<String>,
    /// 是否覆盖了既有文件。
    pub overwritten: bool,
}

/// 同根移动结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestFileMoveResult {
    /// 根标识。
    pub root: String,
    /// 源相对路径。
    pub from: String,
    /// 目标相对路径。
    pub to: String,
    /// 是否覆盖了既有目标。
    pub overwritten: bool,
}

/// 来宾下载目录的展示名；不把来宾绝对路径暴露给宿主界面或通道。
pub const GUEST_DROP_DIRECTORY_LABEL: &str = "下载目录";

/// 预检通过的一个普通文件（只含名称与大小，不含宿主路径）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct GuestDropFile {
    /// 单段文件名。
    pub name: String,
    /// 普通文件字节数。
    pub byte_len: u64,
}

/// 预检明确拒绝的一个拖入项。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct GuestDropRejected {
    /// 展示名（不含宿主路径）。
    pub name: String,
    /// 稳定原因码。
    pub code: String,
    /// 面向用户的中文原因。
    pub message: String,
}

/// 拖放预检结果：界面在真正发送前展示目标机器、目标目录与已有拒绝原因。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct GuestDropPreview {
    /// 本次预检作业标识。
    pub job_id: String,
    /// 目标机器标识。
    pub machine_id: MachineId,
    /// 目标机器名称。
    pub machine_name: String,
    /// 来宾已授权下载目录的展示名（不暴露来宾绝对路径）。
    pub directory_label: String,
    /// 可发送的普通文件。
    pub files: Vec<GuestDropFile>,
    /// 明确拒绝的项与中文原因。
    pub rejected: Vec<GuestDropRejected>,
    /// 可发送文件总字节数。
    pub total_bytes: u64,
}

/// 拖放作业阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestDropPhase {
    /// 等待用户确认。
    Queued,
    /// 正在分块发送。
    Running,
    /// 全部提交成功。
    Completed,
    /// 用户取消或切焦点/断开清理。
    Cancelled,
    /// 被拒绝或失败；原因在 progress.error。
    Failed,
}

/// 拖放上传进度与结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct GuestDropProgress {
    /// 作业标识。
    pub job_id: String,
    /// 目标机器。
    pub machine_id: MachineId,
    /// 目标机器名称。
    pub machine_name: String,
    /// 来宾下载目录展示名。
    pub directory_label: String,
    /// 当前阶段。
    pub phase: GuestDropPhase,
    /// 文件总数。
    pub total_files: usize,
    /// 已提交文件数。
    pub completed_files: usize,
    /// 当前文件名。
    pub current_file: Option<String>,
    /// 当前文件已发送字节数。
    pub current_bytes_sent: u64,
    /// 当前文件总字节数。
    pub current_bytes_total: u64,
    /// 失败文件名（若有）。
    pub failed_file: Option<String>,
    /// 稳定原因码（若有）。
    pub error: Option<String>,
    /// 面向用户的中文失败原因（若有）。
    pub message: Option<String>,
    /// 是否被取消/清理中止。
    pub cancelled: bool,
}

/// 把拖放/传输稳定原因码翻成面向用户的中文说明。
///
/// 界面不解析内部错误文本；未知码保留原因码本体，便于诊断且不伪造失败。
pub fn guest_drop_message(code: &str) -> String {
    match code {
        "drop_not_absolute" => "只支持本地绝对路径文件".to_owned(),
        "drop_directory" => "首版不支持拖放文件夹；请拖入普通文件".to_owned(),
        "drop_link_or_reparse" => "符号链接或 Windows 重解析点不能拖入".to_owned(),
        "drop_not_regular_file" => "只能拖入普通文件".to_owned(),
        "drop_hard_link" => "拒绝硬链接文件，避免把范围外内容带入".to_owned(),
        "drop_invalid_name" => "文件名不符合跨平台命名限制".to_owned(),
        "drop_too_large" | "limit_exceeded" => "文件超过大小上限".to_owned(),
        "drop_io_error" => "无法读取该文件".to_owned(),
        "drop_file_changed" => "文件在发送前发生变化，请重新拖入".to_owned(),
        "drop_not_connected" => "来宾尚未连接已配对 Tools".to_owned(),
        "drop_capability_missing" | "unsupported_capability" => "双方未协商文件传输能力".to_owned(),
        "drop_no_download_mount" => {
            "来宾没有公布可写的下载挂载；请在来宾 Tools 配置可写的 download_root".to_owned()
        }
        "drop_download_mount_read_only" => "来宾公布的下载挂载是只读的，传输前已拒绝".to_owned(),
        "drop_download_mount_ambiguous" => "来宾公布了多个可写挂载且未指定当前下载目录".to_owned(),
        "drop_download_mount_changed" => "来宾当前下载挂载已变化，请重新连接或重新拖入".to_owned(),
        "outcome_unknown" => {
            "最终提交结果不确定：文件可能已写入来宾下载目录，请先确认后再重试".to_owned()
        }
        "session_closed_partial" => {
            "连接已断开：已提交的前缀文件保留在来宾下载目录，其余未完成并已清理".to_owned()
        }
        "already_exists" | "drop_already_exists" => {
            "来宾下载目录已有同名文件，默认不覆盖".to_owned()
        }
        "access_denied" | "drop_access_denied" => "来宾拒绝写入目标下载目录".to_owned(),
        "digest_mismatch" => "摘要核对失败，未提交目标文件".to_owned(),
        "session_closed" | "drop_not_found" => "连接已断开，未提交的半成品已清理".to_owned(),
        "focus_lost" => "窗口失焦或已切换到其它虚拟机，上传已取消".to_owned(),
        "suspended" => "虚拟机已暂停，上传已取消".to_owned(),
        "cancelled" => "已取消上传".to_owned(),
        "drop_rejected" => "来宾拒绝本次拖放上传".to_owned(),
        other => format!("传输被拒绝（{other}）"),
    }
}

/// 票面携带的不透明等待资源（进程内 Any，不进入协议）。
///
/// 应用层不依赖 guest-host，因此用类型擦除资源让装配层把实际持有原操作身份与
/// 文件面的等待句柄带回 `guest_file_wait`；等待不再按机器重查当前通道，也不会
/// 因同机后续提交而丢失旧票面。
#[derive(Clone)]
pub struct GuestFileWaitResource(Arc<dyn Any + Send + Sync>);

impl GuestFileWaitResource {
    /// 包装一个只在本进程内使用的等待资源；资源类型由装配层解释。
    pub fn new<T: Any + Send + Sync + 'static>(resource: T) -> Self {
        Self(Arc::new(resource))
    }

    /// 按期望类型取回等待资源；跨层误用返回 `None`，不跨会话混用。
    pub fn get<T: Any + Send + Sync + 'static>(&self) -> Option<&T> {
        self.0.downcast_ref::<T>()
    }
}

impl fmt::Debug for GuestFileWaitResource {
    /// 不打印内部句柄状态，避免调试输出牵出宿主实现细节。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GuestFileWaitResource(<opaque>)")
    }
}

impl PartialEq for GuestFileWaitResource {
    /// 同一资源句柄才相等；不比较被擦除类型内部状态。
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for GuestFileWaitResource {}

/// 已短提交到宿主队列的写类文件操作票面。
///
/// 为什么需要票面：控制面策略闸门只能在“活策略复核 + 入队”短临界区内持有，
/// 等待来宾轮询可能持续到请求超时（默认 15 秒、最大 60 秒）。票面只在本机
/// 控制/应用/装配层间传递操作 id、请求超时、结果换算上下文与可选等待资源，
/// 不序列化给控制面客户端，也不包含任何宿主路径。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestFilePending {
    operation: String,
    timeout_ms: Option<u64>,
    context: GuestFilePendingContext,
    wait_resource: Option<GuestFileWaitResource>,
}

/// 票面对应的请求类型与协议相对路径；只用于等待完成后还原既有结果 DTO。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestFilePendingContext {
    /// 原子写入。
    Write { root: String, path: String },
    /// 分块上传。
    Upload { root: String, path: String },
    /// 同根移动。
    Move {
        root: String,
        from: String,
        to: String,
    },
}

impl GuestFilePending {
    /// 构造票面；调用方必须已完成请求校验与短提交。
    pub fn new(
        operation: String,
        timeout_ms: Option<u64>,
        context: GuestFilePendingContext,
    ) -> Self {
        Self {
            operation,
            timeout_ms,
            context,
            wait_resource: None,
        }
    }

    /// 附带装配层捕获的实际等待资源（原文件面与操作身份）；仅进程内流转。
    pub fn with_wait_resource(mut self, resource: GuestFileWaitResource) -> Self {
        self.wait_resource = Some(resource);
        self
    }

    /// 取得可选等待资源；未附带时由装配层回退旧的分机器查找路径。
    pub fn wait_resource(&self) -> Option<&GuestFileWaitResource> {
        self.wait_resource.as_ref()
    }

    /// 宿主文件面操作 id；只用于同一进程内等待，不属于线上协议。
    pub fn operation(&self) -> &str {
        &self.operation
    }

    /// 原请求的相对超时，等待阶段据此维持与规则层一致的等待上界。
    pub fn timeout_ms(&self) -> Option<u64> {
        self.timeout_ms
    }

    /// 结果换算上下文。
    pub fn context(&self) -> &GuestFilePendingContext {
        &self.context
    }
}

/// 写类文件操作等待完成后的类型化结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestFileCompletion {
    /// 写入结果。
    Written(GuestFileWriteResult),
    /// 上传分块结果。
    Uploaded(GuestFileUploadResult),
    /// 移动结果。
    Moved(GuestFileMoveResult),
}

/// 一条执行审计记录（已脱敏）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestExecAuditEntry {
    /// 审计条目标识。
    pub audit_id: u64,
    /// 终端标识。
    pub terminal: String,
    /// 创建者（控制面客户端）。
    pub owner: Option<String>,
    /// 程序（已脱敏）。
    pub program: String,
    /// 参数（逐项脱敏）。
    pub args: Vec<String>,
    /// 工作目录（已脱敏）。
    pub cwd: Option<String>,
    /// 标签（已脱敏）。
    pub label: Option<String>,
    /// 模式。
    pub mode: GuestExecMode,
    /// 最终相位。
    pub phase: GuestExecPhase,
    /// 稳定结束码。
    pub code: Option<String>,
    /// 退出码。
    pub exit_code: Option<i32>,
    /// 受理时间。
    pub created_at: Timestamp,
    /// 最近一次状态变更时间。
    pub updated_at: Timestamp,
    /// 标准输出字节数。
    pub stdout_bytes: u64,
    /// 标准错误字节数。
    pub stderr_bytes: u64,
    /// 是否被截断。
    pub truncated: bool,
}
/// 通道宿主端口：由 `taovm-guest-host` 适配器实现。
///
/// 端口只接受来自应用层的运行凭据；实现必须拒绝非回环监听，并把持久身份
/// 交给平台安全存储。`status` 允许在未启动时返回默认值。
pub trait GuestChannelHost: Send + Sync {
    /// 当前状态；不启动、不写盘。
    fn status(&self, id: MachineId) -> GuestChannelStatus;

    /// 以本次运行绑定启动（或复用）通道。
    fn start(
        &self,
        id: MachineId,
        credential: &GuestRunCredential,
    ) -> Result<GuestChannelStatus, GuestChannelError>;

    /// 启动通道并应用该机器的剪贴板方向；`avoided_ports` 是这台机器已配置的
    /// 宿主端口转发，固定回环端口不得与它们冲突。
    ///
    /// 默认实现忽略方向与避让端口，供旧适配器兼容；产品适配器必须实现它们。
    fn start_with_clipboard(
        &self,
        id: MachineId,
        credential: &GuestRunCredential,
        _clipboard: ClipboardPolicy,
        _avoided_ports: &[u16],
    ) -> Result<GuestChannelStatus, GuestChannelError> {
        self.start(id, credential)
    }

    /// 在 QEMU 启动前预绑定并持久化固定回环监听端口，供 guestfwd chardev
    /// 连接；此时尚未授权，不开启配对窗口。
    fn prepare_listener(
        &self,
        _id: MachineId,
        _avoided_ports: &[u16],
    ) -> Result<u16, GuestChannelError> {
        Err(GuestChannelError::new(
            "listener_prepare_unsupported",
            "当前宿主适配器不支持预绑定固定回环端口",
        ))
    }

    /// Explicitly prepare a host fingerprint and fixed port without issuing a
    /// run credential or opening a pairing window; unsupported adapters refuse.
    fn prepare_macos_bootstrap(
        &self,
        _id: MachineId,
        _avoided_ports: &[u16],
    ) -> Result<(String, u16), GuestChannelError> {
        Err(GuestChannelError::new(
            "bootstrap_unsupported",
            "当前宿主不支持 macOS Tools 首次准备",
        ))
    }

    /// 释放启动前预绑定但没有被会话接管/启动失败的监听。
    fn release_prepared_listener(&self, _id: MachineId) -> Result<(), GuestChannelError> {
        Ok(())
    }

    /// 启动通道并应用该机器的剪贴板方向与独立图片开关。
    ///
    /// 默认实现回退到旧入口（图片保持关闭），保证旧适配器兼容；产品适配器
    /// 必须显式实现，把 `images` 传入真正的能力协商与策略。
    fn start_with_clipboard_options(
        &self,
        id: MachineId,
        credential: &GuestRunCredential,
        clipboard: ClipboardPolicy,
        _images: bool,
        avoided_ports: &[u16],
    ) -> Result<GuestChannelStatus, GuestChannelError> {
        self.start_with_clipboard(id, credential, clipboard, avoided_ports)
    }

    /// 运行中同步剪贴板方向与图片开关；旧适配器默认无操作。
    fn clipboard_policy_changed(
        &self,
        _id: MachineId,
        _clipboard: ClipboardPolicy,
        _images: bool,
    ) -> Result<(), GuestChannelError> {
        Ok(())
    }

    /// 开启一次性配对窗口并返回配对码；这是用户的显式动作。
    fn begin_pairing(&self, id: MachineId) -> Result<GuestPairingCode, GuestChannelError>;

    /// 关闭配对窗口。
    fn cancel_pairing(&self, id: MachineId) -> Result<(), GuestChannelError>;

    /// 撤销来宾指纹；返回“本次撤销”或“此前已撤销”。
    ///
    /// 实现必须支持通道未启动的离线撤销（应用重启后仍可撤销），并与
    /// `start` 互斥。对已撤销指纹必须返回 `AlreadyRevoked`，不得伪装成
    /// 一次成功的移除。
    fn revoke(
        &self,
        id: MachineId,
        fingerprint: &str,
    ) -> Result<GuestRevokeOutcome, GuestChannelError>;

    /// 重置本机通道身份与配对记录（需要用户确认；通道必须已停止）。
    fn reset_identity(&self, id: MachineId) -> Result<GuestChannelStatus, GuestChannelError>;

    /// 重置本机固定回环端口（需要用户确认；通道必须已停止）。
    ///
    /// 它不会删除身份或配对记录；下次启动重新选取端口，来宾配置里的
    /// 端点会变，因此必须由用户显式触发。
    fn reset_listener_port(&self, id: MachineId) -> Result<GuestChannelStatus, GuestChannelError>;

    /// 批准当前一条续接请求（只能由本机用户在互通页操作）。
    fn approve_refresh(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<GuestChannelStatus, GuestChannelError>;

    /// 拒绝当前一条续接请求；对该请求终局。
    fn reject_refresh(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<GuestChannelStatus, GuestChannelError>;

    /// 清除当前**未批准**的请求，让设备按退避重新发起（界面的“重新请求”）。
    fn restart_refresh(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<GuestChannelStatus, GuestChannelError>;

    /// 停止通道（关闭监听与会话）；不删除持久身份。
    ///
    /// 返回错误时不得当作已停止：另一个实例持有通道时是 `channel_busy`。
    fn stop(&self, id: MachineId) -> Result<(), GuestChannelError>;

    /// 仅当通道仍绑定到 `expected_generation` 时停止它。
    ///
    /// 用于清理“发现失效后可能已被替换”的旧通道：读取 `status` 与执行清理
    /// 之间，另一个动作（重连、重新配对）可能已经建立了同机的新一代通道。
    /// 实现必须在同一把锁里比较代次并移除那条被比较的通道，而不是先查再停；
    /// 因此
    /// - 代次已不是 `expected_generation` 时返回 `Ok(false)` 且不做任何修改；
    /// - 确实关闭了那条旧通道时返回 `Ok(true)`；
    /// - 没有通道时也返回 `Ok(false)`。
    ///
    /// 用户的显式“停止通道”仍走 [`Self::stop`]，不受这里影响。
    fn stop_if_generation(
        &self,
        id: MachineId,
        expected_generation: u64,
    ) -> Result<bool, GuestChannelError>;

    /// 当前文本同步状态；未启用/未连接时返回明确的未就绪状态。
    fn text_status(&self, _id: MachineId) -> Result<GuestTextStatus, GuestChannelError> {
        Ok(GuestTextStatus::unavailable("not_configured"))
    }

    /// 纯只读文本同步状态；不得触发刷新、取消、基线读取或平台剪贴板探测。
    fn text_status_read_only(&self, _id: MachineId) -> Result<GuestTextStatus, GuestChannelError> {
        Ok(GuestTextStatus::unavailable("read_only_snapshot"))
    }

    /// 当前图片同步状态；默认明确未配置，不能让旧适配器看起来支持图片。
    fn image_status(&self, _id: MachineId) -> Result<GuestImageStatus, GuestChannelError> {
        Ok(GuestImageStatus::unavailable("not_configured"))
    }

    /// 纯只读图片同步状态；不得触发刷新、取消、基线读取或平台剪贴板探测。
    fn image_status_read_only(
        &self,
        _id: MachineId,
    ) -> Result<GuestImageStatus, GuestChannelError> {
        Ok(GuestImageStatus::unavailable("read_only_snapshot"))
    }

    /// 显式发送一张合成/用户选择的图片；必须经过宿主图片协调器准入。
    fn image_send(
        &self,
        _id: MachineId,
        _name: &str,
        _bytes: Vec<u8>,
    ) -> Result<(), GuestChannelError> {
        Err(GuestChannelError::new(
            "image_sync_unavailable",
            "该宿主适配器没有启用图片剪贴板",
        ))
    }

    /// 用户显式发送文本；必须经过宿主文本协调器的全部准入。
    fn text_send(&self, _id: MachineId, _text: String) -> Result<(), GuestChannelError> {
        Err(GuestChannelError::new(
            "text_sync_unavailable",
            "该宿主适配器没有启用文本剪贴板",
        ))
    }

    /// 报告窗口焦点；失焦/锁屏应取消滞留文本。
    fn text_focus(&self, _id: MachineId, _focused: bool) -> Result<(), GuestChannelError> {
        Ok(())
    }

    /// 报告虚拟机暂停/恢复；暂停应取消滞留文本。
    fn text_suspend(&self, _id: MachineId, _suspended: bool) -> Result<(), GuestChannelError> {
        Ok(())
    }

    /// 轮询真实系统剪贴板；只有内容变化才返回 `true`。
    fn text_poll_local(&self, _id: MachineId) -> Result<bool, GuestChannelError> {
        Ok(false)
    }

    /// 系统锁屏/解锁（独立于窗口焦点）；锁屏时取消所有通道的滞留文本。
    fn text_locked(&self, _locked: bool) -> Result<(), GuestChannelError> {
        Ok(())
    }

    /// 把已确认的共享目录集合同步到运行中的已认证数据面。
    ///
    /// 默认实现明确报“不支持”，而不是静默成功：没有通道适配器时，界面不能
    /// 把“已撤销”显示成已对数据面生效。
    fn share_grants_changed(
        &self,
        _id: MachineId,
        _records: &[taovm_transfer::ShareRecord],
    ) -> Result<(), GuestChannelError> {
        Err(GuestChannelError::new(
            "share_not_supported",
            "当前通道未实现共享目录同步",
        ))
    }

    /// 执行面状态；未配置时返回 `GuestExecStatus::disabled()`。
    fn exec_status(&self, _id: MachineId) -> GuestExecStatus {
        GuestExecStatus::disabled()
    }

    /// 执行面纯只读状态；默认不触达任何状态机，返回未配置。
    fn exec_status_read_only(&self, _id: MachineId) -> GuestExecStatus {
        GuestExecStatus::disabled()
    }

    /// 文件面状态；未配置时返回 `GuestFileStatus::disabled()`。
    fn file_status(&self, _id: MachineId) -> GuestFileStatus {
        GuestFileStatus::disabled()
    }

    /// 文件面纯只读状态；默认不触达任何状态机，返回未配置。
    fn file_status_read_only(&self, _id: MachineId) -> GuestFileStatus {
        GuestFileStatus::disabled()
    }

    /// 受理一条属于 `owner` 的结构化命令；只表示已受理，不代表已执行成功。
    fn exec_submit(
        &self,
        _id: MachineId,
        _request: GuestExecRequest,
        _owner: &str,
    ) -> Result<GuestExecTerminal, GuestChannelError> {
        Err(exec_port_unavailable())
    }

    /// 写入终端 stdin；只有创建者可以写。
    fn exec_write(
        &self,
        _id: MachineId,
        _terminal: &str,
        _data: String,
        _owner: &str,
    ) -> Result<GuestExecTerminal, GuestChannelError> {
        Err(exec_port_unavailable())
    }

    /// 关闭终端 stdin；只有创建者可以关。
    fn exec_close_input(
        &self,
        _id: MachineId,
        _terminal: &str,
        _owner: &str,
    ) -> Result<GuestExecTerminal, GuestChannelError> {
        Err(exec_port_unavailable())
    }

    /// 取消/关闭终端；只有创建者可以取消。
    fn exec_cancel(
        &self,
        _id: MachineId,
        _terminal: &str,
        _owner: &str,
    ) -> Result<GuestExecTerminal, GuestChannelError> {
        Err(exec_port_unavailable())
    }

    /// 增量读取终端输出。
    fn exec_read(
        &self,
        _id: MachineId,
        _terminal: &str,
        _after_seq: u64,
        _max_chunks: usize,
    ) -> Result<GuestExecOutput, GuestChannelError> {
        Err(exec_port_unavailable())
    }

    /// 最近的执行审计（已脱敏、有界）。
    fn exec_audit(&self, _id: MachineId, _limit: usize) -> Vec<GuestExecAuditEntry> {
        Vec::new()
    }

    /// 仅供 macOS 远程登录结构化操作提交固定命令；调用方不能传入任意程序/参数。
    ///
    /// 默认拒绝，产品适配器在通过来宾系统家族检查后构造固定请求并复用同一
    /// 执行面（归属、接管、撤销与审计）。它不绕过通用 `guest_exec` 的产品
    /// 允许列表，因为通用入口仍只接受按家族收窄的只读诊断集合。
    fn exec_fixed_submit(
        &self,
        _id: MachineId,
        _command: RemoteLoginCommand,
        _owner: &str,
    ) -> Result<GuestExecTerminal, GuestChannelError> {
        Err(exec_port_unavailable())
    }

    /// 停止指定客户端的在跑终端（撤销授权/关闭入口/关停）：只取消终端，**不**置
    /// “用户接管”态。`None` 为停全部。
    fn exec_stop_client(&self, _id: MachineId, _client: Option<&str>) -> usize {
        0
    }

    /// 用户显式接管：所有在跑终端置 `taken_over`、下发取消，并阻止新提交直到恢复。
    ///
    /// 与 `exec_stop_client` 分开：只有这一项会设置“已接管”阻断，所以 disable、
    /// revoke all、关停不会把 AI 永久挡在 `exec_user_takeover` 外面。
    fn exec_takeover(&self, _id: MachineId) -> Result<usize, GuestChannelError> {
        Ok(0)
    }

    /// 结束用户接管；返回是否真的改变了状态。
    fn exec_resume(&self, _id: MachineId) -> bool {
        false
    }

    /// 列举来宾授权根内的目录一层。
    #[allow(clippy::too_many_arguments)]
    fn file_list(
        &self,
        _id: MachineId,
        _root: &str,
        _path: Option<&str>,
        _timeout_ms: Option<u64>,
        _owner: &str,
        _cancel: &CancelToken,
    ) -> Result<GuestFileListing, GuestChannelError> {
        Err(file_port_unavailable())
    }

    /// 读取来宾受控文件的有界分块。
    #[allow(clippy::too_many_arguments)]
    fn file_read(
        &self,
        _id: MachineId,
        _root: &str,
        _path: &str,
        _offset: u64,
        _max_bytes: u32,
        _timeout_ms: Option<u64>,
        _owner: &str,
        _cancel: &CancelToken,
    ) -> Result<GuestFileRead, GuestChannelError> {
        Err(file_port_unavailable())
    }

    /// 一次性原子写入手宾文件。
    #[allow(clippy::too_many_arguments)]
    fn file_write(
        &self,
        _id: MachineId,
        _root: &str,
        _path: &str,
        _data: &[u8],
        _overwrite: bool,
        _sha256: Option<&str>,
        _owner: &str,
        _timeout_ms: Option<u64>,
        _cancel: &CancelToken,
    ) -> Result<GuestFileWriteResult, GuestChannelError> {
        Err(file_port_unavailable())
    }

    /// 上传一个分块；`upload_id` 为空时创建新会话。
    #[allow(clippy::too_many_arguments)]
    fn file_upload(
        &self,
        _id: MachineId,
        _root: &str,
        _path: &str,
        _upload_id: Option<&str>,
        _offset: u64,
        _data: &[u8],
        _finish: bool,
        _overwrite: bool,
        _sha256: Option<&str>,
        _owner: &str,
        _timeout_ms: Option<u64>,
        _cancel: &CancelToken,
    ) -> Result<GuestFileUploadResult, GuestChannelError> {
        Err(file_port_unavailable())
    }

    /// 同一来宾授权根内移动文件。
    #[allow(clippy::too_many_arguments)]
    fn file_move(
        &self,
        _id: MachineId,
        _root: &str,
        _from: &str,
        _to: &str,
        _overwrite: bool,
        _owner: &str,
        _timeout_ms: Option<u64>,
        _cancel: &CancelToken,
    ) -> Result<GuestFileMoveResult, GuestChannelError> {
        Err(file_port_unavailable())
    }

    /// 短提交一次来宾文件写入，返回等待票面；不等待来宾轮询。
    #[allow(clippy::too_many_arguments)]
    fn file_write_submit(
        &self,
        _id: MachineId,
        _root: &str,
        _path: &str,
        _data: &[u8],
        _overwrite: bool,
        _sha256: Option<&str>,
        _owner: &str,
        _timeout_ms: Option<u64>,
        _cancel: &CancelToken,
    ) -> Result<GuestFilePending, GuestChannelError> {
        Err(file_port_unavailable())
    }

    /// 短提交一个来宾上传分块，返回等待票面；不等待来宾轮询。
    #[allow(clippy::too_many_arguments)]
    fn file_upload_submit(
        &self,
        _id: MachineId,
        _root: &str,
        _path: &str,
        _upload_id: Option<&str>,
        _offset: u64,
        _data: &[u8],
        _finish: bool,
        _overwrite: bool,
        _sha256: Option<&str>,
        _owner: &str,
        _timeout_ms: Option<u64>,
        _cancel: &CancelToken,
    ) -> Result<GuestFilePending, GuestChannelError> {
        Err(file_port_unavailable())
    }

    /// 短提交一次来宾文件移动，返回等待票面；不等待来宾轮询。
    #[allow(clippy::too_many_arguments)]
    fn file_move_submit(
        &self,
        _id: MachineId,
        _root: &str,
        _from: &str,
        _to: &str,
        _overwrite: bool,
        _owner: &str,
        _timeout_ms: Option<u64>,
        _cancel: &CancelToken,
    ) -> Result<GuestFilePending, GuestChannelError> {
        Err(file_port_unavailable())
    }

    /// 在策略闸门外等待已提交文件操作完成；取消/撤销/禁用/接管由等待层收敛。
    fn file_wait(
        &self,
        _id: MachineId,
        _pending: GuestFilePending,
        _cancel: &CancelToken,
    ) -> Result<GuestFileCompletion, GuestChannelError> {
        Err(file_port_unavailable())
    }

    /// 停止某客户端的活跃文件操作（撤销/禁用/关停）；不置接管态。
    fn file_stop_client(&self, _id: MachineId, _client: Option<&str>) -> usize {
        0
    }

    /// 预检用户拖放的宿主文件，绑定目标来宾已公布的可写下载挂载。
    ///
    /// 与 `file_*` 不同，拖放是用户显式动作，不经过 AI 控制面策略；实现只
    /// 应调用专用拖放口，不得自动授权宿主共享目录。
    fn drop_prepare(
        &self,
        _id: MachineId,
        _paths: &[String],
    ) -> Result<GuestDropPreview, GuestChannelError> {
        Err(GuestChannelError::new(
            "drop_not_supported",
            "该宿主适配器没有接入拖放上传",
        ))
    }

    /// 确认并开始已预检的拖放作业；返回当前进度。
    fn drop_confirm(
        &self,
        _id: MachineId,
        _job_id: &str,
    ) -> Result<GuestDropProgress, GuestChannelError> {
        Err(GuestChannelError::new(
            "drop_not_supported",
            "该宿主适配器没有接入拖放上传",
        ))
    }

    /// 读取拖放进度或终态。
    fn drop_progress(
        &self,
        _id: MachineId,
        _job_id: &str,
    ) -> Result<GuestDropProgress, GuestChannelError> {
        Err(GuestChannelError::new(
            "drop_not_supported",
            "该宿主适配器没有接入拖放上传",
        ))
    }

    /// 取消拖放作业并请求来宾清理未提交暂存。
    fn drop_cancel(
        &self,
        _id: MachineId,
        _job_id: &str,
    ) -> Result<GuestDropProgress, GuestChannelError> {
        Err(GuestChannelError::new(
            "drop_not_supported",
            "该宿主适配器没有接入拖放上传",
        ))
    }

    /// 释放终态进度条目。
    fn drop_dismiss(&self, _id: MachineId, _job_id: &str) -> Result<(), GuestChannelError> {
        Err(GuestChannelError::new(
            "drop_not_supported",
            "该宿主适配器没有接入拖放上传",
        ))
    }
}

/// 适配器没有执行面时的统一拒绝；应用层映射成 `exec_not_enabled`。
fn exec_port_unavailable() -> GuestChannelError {
    GuestChannelError::new("exec_not_enabled", "该宿主适配器没有启用来宾命令")
}

/// 适配器没有文件面时的统一拒绝；应用层映射成 `file_not_enabled`。
fn file_port_unavailable() -> GuestChannelError {
    GuestChannelError::new("file_not_enabled", "该宿主适配器没有启用来宾文件接口")
}

/// 一次性配对码。
///
/// `hex` 是规范形式，`grouped` 只用于显示。它不是长期秘密，但一次配对窗口
/// 内等同于授权，因此 `Debug` 打码，且应用层不持久化它。
#[derive(Clone, PartialEq, Eq)]
pub struct GuestPairingCode {
    /// 规范十六进制形式。
    pub hex: String,
    /// 四位一组的展示形式。
    pub grouped: String,
    /// 窗口剩余毫秒。
    pub expires_in_ms: u64,
    /// 剩余失败额度。
    pub attempts_left: u32,
}

impl fmt::Debug for GuestPairingCode {
    /// 只显示窗口信息，避免配对码进入日志或调试输出。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GuestPairingCode")
            .field("code", &"«redacted»")
            .field("expires_in_ms", &self.expires_in_ms)
            .field("attempts_left", &self.attempts_left)
            .finish()
    }
}

/// 首次配对或重新连接的前置条件阻断。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestBlockerCode {
    /// 虚拟机不在运行/暂停状态。
    MachineNotRunning,
    /// 这台虚拟机的配置关闭了 TaoVM Tools。
    GuestToolsDisabled,
    /// 有会话但没有被引擎观测确认。
    SessionUnverified,
    /// 没有活动运行会话。
    NoRunSession,
    /// 后端尚未提供本次运行秘密。
    RunCredentialUnavailable,
    /// 通道监听失败。
    ListenerFailed,
    /// 通道绑定的是已经失效的运行（旧代次），且未能关闭。
    ChannelBindingStale,
}

impl GuestBlockerCode {
    /// 稳定文本，供界面分支与测试断言。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MachineNotRunning => "machine_not_running",
            Self::GuestToolsDisabled => "guest_tools_disabled",
            Self::SessionUnverified => "session_unverified",
            Self::NoRunSession => "no_run_session",
            Self::RunCredentialUnavailable => "run_credential_unavailable",
            Self::ListenerFailed => "listener_failed",
            Self::ChannelBindingStale => "channel_binding_stale",
        }
    }
}

/// 一条阻断：为什么现在不能配对/连接，以及下一步。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestBlocker {
    /// 稳定原因。
    pub code: GuestBlockerCode,
    /// 面向用户的说明。
    pub message: String,
    /// 可执行的下一步。
    pub hint: String,
}

impl GuestBlocker {
    /// 构造阻断项。
    pub fn new(
        code: GuestBlockerCode,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            hint: hint.into(),
        }
    }
}

/// 安装引导步骤的状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestStepState {
    /// 本版本真的可以做（例如打开配对窗口）。
    Ready,
    /// 需要用户在来宾里操作。
    NeedsUser,
    /// 本版本不提供该能力（例如安装介质）。
    Unavailable,
    /// 尚未在真实来宾/通道上验证。
    Unverified,
}

impl GuestStepState {
    /// 稳定的界面展示文本。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ready => "可用",
            Self::NeedsUser => "需要你在来宾中操作",
            Self::Unavailable => "本版本不提供",
            Self::Unverified => "未验证",
        }
    }
}

/// 一条引导步骤。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestBootstrapStep {
    /// 步骤标题。
    pub title: String,
    /// 说明（包含限制，不用"已完成"掩盖）。
    pub detail: String,
    /// 当前状态。
    pub state: GuestStepState,
}

/// 无 SSH 的首次引导说明。
///
/// 计划要求不依赖 SSH 也能完成配对：这里给出的是"宿主显示一次性码、用户在
/// 来宾中把它交给 Tools"的路径。安装介质与真实来宾链路不在本快照，因此对应
/// 步骤明确标注为不可用/未验证，而不是假装已可用。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestBootstrap {
    /// 来宾系统家族。
    pub family: GuestFamily,
    /// 步骤列表。
    pub steps: Vec<GuestBootstrapStep>,
}

/// 来宾互通快照：界面唯一的渲染输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestInteropSnapshot {
    /// 虚拟机标识。
    pub machine_id: MachineId,
    /// 虚拟机名称。
    pub machine_name: String,
    /// 真实生命周期状态（不推断）。
    pub lifecycle: LifecycleState,
    /// 运行会话是否已被引擎确认。
    pub observation_confirmed: bool,
    /// 当前通道状态。
    pub channel: GuestChannelStatus,
    /// 当前阻断项。
    pub blockers: Vec<GuestBlocker>,
    /// 文本剪贴板真实就绪状态。
    pub text: GuestTextStatus,
    /// 图片剪贴板真实就绪状态（默认关闭，独立协商）。
    #[serde(default)]
    pub image: GuestImageStatus,
    /// 安装与首次配对引导。
    pub bootstrap: GuestBootstrap,
    /// 只读说明（监听范围、能力边界、安全存储平台差异）。
    pub notes: Vec<String>,
    /// 现在是否可以由用户发起首次配对/重新生成配对码。
    pub can_begin_pairing: bool,
}

impl GuestInteropSnapshot {
    /// 是否存在仍在进行的连接。
    pub fn connected(&self) -> bool {
        self.channel
            .session
            .as_ref()
            .is_some_and(GuestConnection::is_open)
    }
}

/// 控制通道只读诊断使用的统一无副作用快照。
///
/// 为什么把执行面/文件面也放进同一个快照：失效通道绑定时 `snapshot` 副本会
/// 抑制旧通道，若调用方再分别读取旧平面的 `connected`，会出现顶层断开但 exec/
/// files 仍可用的矛盾。这里的四项都基于同一台机器、同一可信代次与同一只读
/// 判定生成，且所有子查询都不触发刷新、取消、剪贴板或状态机推进。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestInteropReadOnly {
    /// 纯只读互通快照（已抑制失效活绑定）。
    pub snapshot: GuestInteropSnapshot,
    /// 执行面纯读取状态；失效绑定时 connected 强制为 false。
    pub exec: GuestExecStatus,
    /// 文件面纯读取状态；失效绑定时 connected 强制为 false。
    pub files: GuestFileStatus,
    /// 是否检测到失效运行代次的通道绑定（未关闭，仅在视图中抑制）。
    pub binding_stale: bool,
}

/// 配对动作结果：快照 + 只显示一次的配对码。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestPairingStarted {
    /// 动作后的快照。
    pub snapshot: GuestInteropSnapshot,
    /// 一次性配对码。
    pub code: GuestPairingCode,
}

/// 一次“按机器代次收敛互通状态”的结果。
///
/// 为什么单独返回这些事实：清理可能“确实关了旧代次”或“代次已被替换、什么都不
/// 用做”，也可能“端口被另一个进程持有、无法关闭”。调用方（启动/停止/观察/
/// 恢复/重开）需要区分它们，才能在不误伤新一代的同时把未关闭的旧监听报给用户。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuestRunReconciliation {
    /// 被关闭的旧通道所绑定的代次；没有关闭任何通道时为 `None`。
    pub closed_generation: Option<u64>,
    /// 本进程仍持有、但已不再对应当前会话的运行秘密代次（若有）。
    ///
    /// 秘密的废止由引擎通过 [`RunSessionAuthority::terminate`] 完成；这里只如实
    /// 报告“这一段授权已经不属于当前运行”，不自行删秘密，避免应用层成为第二条
    /// 可以撤销/恢复授权的通道。
    pub stale_generation: Option<u64>,
    /// 清理后仍能证明存在失效绑定（端口被其它进程持有或没有代次可定位）。
    /// true 表示不能把这次收敛当成完成。
    pub unclosed_stale: bool,
}

/// 来宾互通用例。
pub struct GuestInteropService {
    machines: std::sync::Arc<dyn MachineRepository>,
    channels: std::sync::Arc<dyn GuestChannelHost>,
    credentials: std::sync::Arc<dyn GuestRunCredentials>,
    /// 每台机器串行化远程登录的结构化查询/修改，避免并发重复调用同时提交
    /// 多条修改命令；锁只在查询/修改期间持有，不跨进程、不持久化。
    remote_login_locks: Mutex<BTreeMap<MachineId, Arc<Mutex<()>>>>,
}

impl GuestInteropService {
    /// 组装用例；三个端口都必须由装配层提供具体实现。
    pub fn new(
        machines: std::sync::Arc<dyn MachineRepository>,
        channels: std::sync::Arc<dyn GuestChannelHost>,
        credentials: std::sync::Arc<dyn GuestRunCredentials>,
    ) -> Self {
        Self {
            machines,
            channels,
            credentials,
            remote_login_locks: Mutex::new(BTreeMap::new()),
        }
    }

    /// 读取快照：不启动通道、不生成秘密、不写盘。唯一的副作用是关闭已经与
    /// 当前会话代次不符（或机器已不在运行）的旧通道——那是失效状态，必须清掉。
    ///
    /// 通道状态按真实生命周期呈现：虚拟机不在运行/暂停时，适配器即使还抱着
    /// 旧监听或旧会话，也不能显示成“已连接”——否则界面会与引擎事实相反。
    /// 已配对来宾与离线注册表错误属于持久事实，继续保留，供离线撤销使用。
    ///
    /// 另一件事也必须在这里做：`stop → start` 后，别的实例可能已经开了新运行，
    /// 而本进程还抱着上一代（g1）的通道。那条通道用的是已失效的运行秘密，
    /// 却仍会接受旧来宾。服务端一旦发现通道绑定的代次与当前会话不符，就通过
    /// `stop_if_generation` 关闭这条旧通道（适配器在同一把锁内比较代次再移除，
    /// 读与停之间新建的新一代通道不会被误关）；条件要求“代次不同或机器已不在
    /// 运行”，同机同代次的新通道也不会被误关。旧码、旧会话与旧监听也不得继续
    /// 出现在快照里。
    /// 同样的收敛也会在启动/停止/观察/恢复/重开时由 [`Self::reconcile_run`] 执行，
    /// 而引擎确认代次已终止时由 [`Self::run_terminated`] 直接关闭，因此清理不依赖
    /// 用户先打开互通页，也不依赖界面刷新。
    pub fn snapshot(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        self.snapshot_inner(id, true).map(|(snapshot, _)| snapshot)
    }

    /// 纯只读互通快照：与 `snapshot` 返回同样的安全字段，但绝不关闭通道、调用
    /// `stop_if_generation` 或触发任何生命周期收敛。
    ///
    /// 为什么需要单独入口：控制通道的 `tools_status` / `vm_diagnose` 在用户接管
    /// 期间仍可调用，必须是严格只读；失效绑定只在返回值里被抑制并标为 stale，
    /// 不在查询路径上修改适配器状态。
    pub fn snapshot_read_only(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        self.snapshot_inner(id, false).map(|(snapshot, _)| snapshot)
    }

    /// 统一只读诊断快照：同一可信代次/失效判定下返回互通、执行面与文件面状态。
    ///
    /// 全部子查询走无副作用只读路径（不刷新、不取消、不探测平台剪贴板、不推进
    /// 终端/文件状态机）；失效绑定、关闭 Tools 或当前没有同代次已验证会话时同时
    /// 抑制所有依赖能力，避免顶层 connected=false 而 exec/files 仍报告
    /// enabled/connected 或发现清单误报可用。关闭 Tools 时连纯状态也不触达，
    /// 只用配置事实返回 disabled，确保不依赖适配器自行记得检查开关。
    pub fn read_only_status(&self, id: MachineId) -> Result<GuestInteropReadOnly, ServiceError> {
        let machine = self.machine(id)?;
        let (snapshot, binding_stale) = self.snapshot_for_machine(&machine, false)?;
        if !machine.spec().guest_tools {
            return Ok(GuestInteropReadOnly {
                snapshot,
                exec: GuestExecStatus::disabled(),
                files: GuestFileStatus::disabled(),
                binding_stale,
            });
        }
        let expected_generation = current_generation(&machine);
        let session_current = snapshot.connected()
            && snapshot.channel.run_generation == expected_generation
            && snapshot.channel.session.as_ref().is_some_and(|session| {
                session.is_open() && Some(session.host_generation) == expected_generation
            });
        let live_session = !binding_stale && session_current;
        let raw_exec = self.channels.exec_status_read_only(id);
        let raw_files = self.channels.file_status_read_only(id);
        let exec =
            suppress_exec_status_without_live_session(raw_exec, live_session, expected_generation);
        let files =
            suppress_file_status_without_live_session(raw_files, live_session, expected_generation);
        Ok(GuestInteropReadOnly {
            snapshot,
            exec,
            files,
            binding_stale,
        })
    }

    /// `snapshot` 与 `snapshot_read_only` 的共同实现；仅 `reconcile_stale` 区分
    /// 是否允许关闭失效通道。false 路径不得执行任何写/终止调用。
    fn snapshot_inner(
        &self,
        id: MachineId,
        reconcile_stale: bool,
    ) -> Result<(GuestInteropSnapshot, bool), ServiceError> {
        let machine = self.machine(id)?;
        self.snapshot_for_machine(&machine, reconcile_stale)
    }

    /// 基于已加载机器生成快照；只读诊断与普通快照共用同一份机器状态、Tools
    /// 开关和运行代次，避免两次读仓储之间配置变化造成顶层与平面结论分裂。
    fn snapshot_for_machine(
        &self,
        machine: &Machine,
        reconcile_stale: bool,
    ) -> Result<(GuestInteropSnapshot, bool), ServiceError> {
        let id = machine.id();
        let tools_enabled = machine.spec().guest_tools;
        let mut channel = self.channels.status(id);
        let mut stale_channel_unclosed = false;
        if channel_binding_is_stale(machine, &channel) {
            if reconcile_stale {
                match self.close_stale_channel(machine, &channel) {
                    StaleChannelOutcome::NotStale => {}
                    StaleChannelOutcome::Closed(_) => {
                        channel = self.channels.status(id);
                    }
                    StaleChannelOutcome::Unclosed { still_stale, .. } => {
                        channel = self.channels.status(id);
                        // 关闭失败（例如另一个进程持有旧通道）或绑定仍是失效状态时，必须
                        // 让快照收敛：不能把旧监听/旧会话/旧配对窗口当现状。
                        if still_stale {
                            stale_channel_unclosed = true;
                            suppress_live_channel(&mut channel);
                        }
                    }
                }
            } else {
                // 纯读取路径只隐藏失效活绑定，不关闭或修改适配器状态。
                suppress_live_channel(&mut channel);
                stale_channel_unclosed = true;
            }
        }
        let observation_confirmed = machine
            .session()
            .is_some_and(taovm_domain::RunSession::is_verified);
        if !is_running(machine) {
            suppress_live_channel(&mut channel);
        }
        if !tools_enabled {
            // 配置明确关闭 Tools 时，即使适配器仍抱着旧通道也不能在顶层显示
            // 已连接；这里只抑制视图，不关闭通道，保持只读契约。顺便隐藏旧
            // 监听端口/固定端点/待批续接，避免配置已关闭却展示下一次连接线索。
            suppress_live_channel(&mut channel);
            channel.listener_port = None;
            channel.guest_endpoint = None;
            channel.guest_endpoint_verified = false;
            channel.pending_refresh = None;
        }
        // Ubuntu x64 的 Continue+Tools 不走 Stambha 的 10.0.2.2 转发，而是固定
        // guestfwd 别名；界面显示的端点必须与实际 argv 一致。没有真实来宾验收
        // 前仍保持“未验证”，不因为参数已生成就宣称可达。
        if machine.spec().ubuntu_continue_tools_enabled() && channel.listener_port.is_some() {
            channel.guest_endpoint = Some(UBUNTU_TOOLS_GUEST_ENDPOINT.to_owned());
            channel.guest_endpoint_verified = false;
        }
        let credential_state = self.credentials.state(id);
        let (mut blockers, _) =
            self.blockers(machine, observation_confirmed, &credential_state, &channel);
        if stale_channel_unclosed {
            blockers.push(if reconcile_stale {
                GuestBlocker::new(
                    GuestBlockerCode::ChannelBindingStale,
                    "上一个运行代次的来宾通道未能关闭",
                    "另一个 TaoVM 进程可能仍在监听旧秘密；请关闭该进程，或在它的互通页停止通道后重试",
                )
            } else {
                GuestBlocker::new(
                    GuestBlockerCode::ChannelBindingStale,
                    "来宾通道绑定已失效（只读检查未关闭它）",
                    "在互通页或生命周期操作中收敛旧通道；本只读查询不会关闭通道",
                )
            });
        }
        let can_begin_pairing = blockers.is_empty();
        let mut text = if tools_enabled {
            match if reconcile_stale {
                self.channels.text_status(id)
            } else {
                self.channels.text_status_read_only(id)
            } {
                Ok(status) => status,
                Err(error) => GuestTextStatus::unavailable(error.code()),
            }
        } else {
            // Tools 明确关闭时不查询适配器状态（避免任何平台/剪贴板触达），
            // 直接给出配置层的稳定不可用原因。
            GuestTextStatus::unavailable("guest_tools_disabled")
        };
        let mut image = if tools_enabled {
            match if reconcile_stale {
                self.channels.image_status(id)
            } else {
                self.channels.image_status_read_only(id)
            } {
                Ok(status) => status,
                Err(error) => GuestImageStatus::unavailable(error.code()),
            }
        } else {
            GuestImageStatus::unavailable("guest_tools_disabled")
        };
        image.enabled = machine.spec().clipboard_images;
        if tools_enabled && !is_running(machine) {
            // 通道停止后不能沿用上一代的“已就绪”；保留计数但明确不可用。
            let cancelled = text.cancelled;
            text = GuestTextStatus::unavailable("not_running");
            text.cancelled = cancelled;
            let cancelled = image.cancelled;
            let enabled = image.enabled;
            image = GuestImageStatus::unavailable("not_running");
            image.cancelled = cancelled;
            image.enabled = enabled;
        }
        if tools_enabled && stale_channel_unclosed && !reconcile_stale {
            // 只读路径不关闭旧通道，也不允许旧绑定继续支撑剪贴板就绪。
            text = GuestTextStatus::unavailable("channel_binding_stale");
            image = GuestImageStatus::unavailable("channel_binding_stale");
            image.enabled = machine.spec().clipboard_images;
        }
        let bootstrap = bootstrap_for(machine.spec().guest.family);
        let mut notes = vec![
            "通道只在 127.0.0.1 上监听，不会对局域网或公网开放。".to_owned(),
            "配对必须由你主动开始；TaoVM 不会自动信任未知证书。".to_owned(),
            "能力按双方协商启用：当前包含配对、连接状态、心跳、撤销与纯文本剪贴板；图片剪贴板需在机器配置中显式开启且平台适配器就绪；文件剪贴板与拖放尚未接入。"
                .to_owned(),
            "持久身份按平台保护：Windows 使用 DPAPI；其他平台在 Keychain 适配前保持未就绪。"
                .to_owned(),
        ];
        if stale_channel_unclosed {
            notes.push(if reconcile_stale {
                "上一次运行的通道绑定已失效，但端口仍被另一个进程持有；旧监听不会被当作当前通道。"
                    .to_owned()
            } else {
                "检测到失效的运行代次通道绑定；只读查询不会关闭或修改通道。".to_owned()
            });
        }
        if channel.listening && channel.paired_guests.is_empty() {
            notes.push("正在等待来宾发起首次配对；未配对的证书不会完成握手。".to_owned());
        }
        if channel.listener_error.is_some() {
            notes.push("通道监听失败；不会回退到非回环地址。".to_owned());
        }
        // 文本状态由专用卡片展示（带真实原因码的中文说明与计数）；不再把
        // 原始 `not_running` 之类的原因码写进说明，也不在关机时重复报一次。
        Ok((
            GuestInteropSnapshot {
                machine_id: machine.id(),
                machine_name: machine.name().as_str().to_owned(),
                lifecycle: machine.state(),
                observation_confirmed,
                channel,
                blockers,
                text,
                image,
                bootstrap,
                notes,
                can_begin_pairing,
            },
            stale_channel_unclosed,
        ))
    }

    /// 按机器当前代次收敛互通状态：关闭旧代次的监听与会话。
    ///
    /// 为什么不能只由“打开互通页”触发：用户可能在安装/启动/停止/观察后直接关掉
    /// 应用，而上一代监听仍用已失效的秘密接受旧来宾。因此启动、停止、观察、恢复
    /// 与重开都会调用本用例；它不启动通道、不生成秘密、不写盘。
    ///
    /// “不误关新一代”的保证来自端口契约：`stop_if_generation` 在适配器内部同一把
    /// 锁里比较代次再移除，因此即使读取与关闭之间重连或重新配对建立了同机新一
    /// 代通道，也不会被当成旧通道关掉。没有代次的活通道无法安全定位，此时不改动
    /// 端口，但如实报告“未关闭”，而不是假称已收敛。
    ///
    /// 运行秘密的废止不在本用例里做：`terminate` 只由引擎调用（见
    /// [`RunSessionAuthority`]），应用层不得到第二条撤销/恢复授权的通道。
    /// 仓储状态只用来判断“哪个代次已经不可能属于当前运行”——这是只往失效方向
    /// 读取原始通道活动，不做“关机即抑制监听”的展示处理。
    ///
    /// 列表移除/永久删除需要知道是否有仍在监听的来宾通道、打开中的连接、
    /// 配对窗口或待批续接；这些事实可能属于旧代次，不能像页面快照那样被
    /// 隐藏成“已停止”。只读，不启动、不关闭、不发送任何消息。
    pub fn channel_activity_blocker(&self, id: MachineId) -> Result<Option<String>, ServiceError> {
        let _machine = self.machine(id)?;
        let channel = self.channels.status(id);
        let open_session = channel
            .session
            .as_ref()
            .is_some_and(GuestConnection::is_open);
        let mut reasons = Vec::new();
        if channel.listening {
            reasons.push("通道仍在监听");
        }
        if open_session {
            reasons.push("存在打开中的来宾连接");
        }
        if channel.pairing.is_some() {
            reasons.push("配对窗口仍开启");
        }
        if channel.pending_refresh.is_some() {
            reasons.push("存在待处理的续接请求");
        }
        if reasons.is_empty() {
            return Ok(None);
        }
        Ok(Some(format!("来宾通道仍有活动：{}", reasons.join("、"))))
    }

    /// 推导，不会因为记录陈旧而延长一次授权。
    pub fn reconcile_run(&self, id: MachineId) -> Result<GuestRunReconciliation, ServiceError> {
        let machine = self.machine(id)?;
        let channel = self.channels.status(id);
        // 只有“运行/暂停且会话已被引擎确认”的代次才算当前代次；无法证明失效的
        // 活通道保留它自己绑定过的代次，避免“只报失效、却还开着端口”。
        let keep = current_generation(&machine).or_else(|| {
            channel
                .run_generation
                .filter(|_| !channel_binding_is_stale(&machine, &channel))
        });
        // 仍然持有、但已不属于当前会话的秘密代次：只报告，不在这里删。
        let stale_generation = match self.credentials.state(id) {
            GuestRunCredentialState::Available(credential)
                if Some(credential.generation()) != keep =>
            {
                Some(credential.generation())
            }
            _ => None,
        };
        let mut result = GuestRunReconciliation {
            closed_generation: None,
            stale_generation,
            unclosed_stale: false,
        };
        match self.close_stale_channel(&machine, &channel) {
            StaleChannelOutcome::NotStale => Ok(result),
            StaleChannelOutcome::Closed(generation) => {
                result.closed_generation = Some(generation);
                Ok(result)
            }
            StaleChannelOutcome::Unclosed { still_stale, error } => {
                result.unclosed_stale = still_stale;
                match error {
                    // 端口被另一个进程持有：旧监听仍可能接受旧来宾，调用方必须
                    // 把它当成未完成，而不是“虚拟机已停就什么都清干净了”。
                    Some(error) => Err(error),
                    None => Ok(result),
                }
            }
        }
    }

    /// 引擎确认某代次已终止：关闭仍绑定该代次的监听与会话，废止在途授权。
    ///
    /// 为什么不能等“下一次快照/下一次启动”再收：来宾自然关机或引擎崩溃时
    /// 没有用户动作，旧监听会带着本次运行的秘密继续接受已配对来宾，而这条授权
    /// 已经不再对应当前任何受控运行。引擎的终态回调直接给出已终止的代次，因此
    /// 这里的判定只来自凭据端口：`credentials.state` 先问“这台机器当前会话代次
    /// 是多少”（产品实现为此做一次**只读**的仓储一致性读取），再问发放器该代次
    /// 是否仍被授权。两件事都在同一个端口里完成，应用层不自己读仓储、也不写盘；
    /// 仓储里的 `Running` 同样不能当作授权依据。
    ///
    /// 不碰同机其它代次：`stop_if_generation` 在同一把锁里比较代次，若关闭前已经
    /// 建立了新一代通道（`Ok(false)`），本调用不修改任何东西。
    ///
    /// 只接受“已经不被授权”的代次。发放器仍返回该代次可用时，说明调用方跳过了
    /// 权威的 `terminate`：此时关端口只会掩盖问题——秘密还在，下一次 `begin_pairing`
    /// 会重新绑定同一代次并拿到同一个秘密。所以这里如实报错，让调用顺序不可颠倒。
    pub fn run_terminated(
        &self,
        id: MachineId,
        generation: u64,
    ) -> Result<GuestRunReconciliation, ServiceError> {
        if matches!(
            self.credentials.state(id),
            GuestRunCredentialState::Available(current) if current.generation() == generation
        ) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                format!("运行代次 {generation} 的授权仍然有效，不能只关闭它的监听"),
            )
            .with_hint(
                "先由引擎调用 RunSessionAuthority::terminate 废止该代次的授权，再关闭它的通道",
            ));
        }
        let mut result = GuestRunReconciliation::default();
        match self.channels.stop_if_generation(id, generation) {
            Ok(true) => result.closed_generation = Some(generation),
            Ok(false) => {}
            Err(error) => {
                // 重新读取才能区分“已被换代”与“仍然失效”：只能证明仍绑在该代次时
                // 才能把失败报上去，否则会给用户一个已经不存在的问题。
                let latest = self.channels.status(id);
                let still_stale = latest.run_generation == Some(generation)
                    && (latest.listening || latest.session.is_some() || latest.pairing.is_some());
                result.unclosed_stale = still_stale;
                if still_stale {
                    return Err(map_channel_error(error));
                }
            }
        }
        Ok(result)
    }

    /// 关闭与当前会话代次不符的旧通道。
    ///
    /// 快照与生命周期收敛共用这一处，避免两份“哪个代次算旧”的判定逐渐漂移。
    fn close_stale_channel(
        &self,
        machine: &Machine,
        channel: &GuestChannelStatus,
    ) -> StaleChannelOutcome {
        if !channel_binding_is_stale(machine, channel) {
            return StaleChannelOutcome::NotStale;
        }
        // 只关闭“刚才读到的那一代”：读取状态与停止之间，重连/重新配对可能已经
        // 建立了同机新一代通道。没有代次的活通道无法安全定位（正常适配器不会
        // 出现）；此时不改动端口，宁可当作旧通道仍未关闭。
        let Some(generation) = channel.run_generation else {
            return StaleChannelOutcome::Unclosed {
                still_stale: true,
                error: None,
            };
        };
        match self.channels.stop_if_generation(machine.id(), generation) {
            Ok(true) => StaleChannelOutcome::Closed(generation),
            Ok(false) => {
                // 代次已被替换或没有通道：重新读取后再判断是否仍失效。
                let latest = self.channels.status(machine.id());
                StaleChannelOutcome::Unclosed {
                    still_stale: channel_binding_is_stale(machine, &latest),
                    error: None,
                }
            }
            Err(error) => {
                let latest = self.channels.status(machine.id());
                StaleChannelOutcome::Unclosed {
                    still_stale: channel_binding_is_stale(machine, &latest),
                    error: Some(map_channel_error(error)),
                }
            }
        }
    }

    /// 在 Ubuntu Continue 启动 QEMU 前储备固定 Tools 回环端口。
    ///
    /// 约束：只对 Linux x86_64 且用户启用 Tools 的机器开放；端口持久化并
    /// 避开用户已配置的宿主转发端口。此调用不签发运行秘密、不开启配对窗口，
    /// 只有真实启动确认后 `ensure_listening` 才把它接管为已认证通道。
    pub fn prepare_ubuntu_listener(&self, id: MachineId) -> Result<u16, ServiceError> {
        let machine = self.machine(id)?;
        // 与启动计划一致，按“当前提交 + 待生效”投影判断通道和避让端口；
        // 否则待生效开启通道时会被旧提交值错误阻断。
        let spec = machine.pending().apply_to(machine.spec())?;
        if !spec.ubuntu_continue_tools_enabled() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "Ubuntu 受限 Tools 通道未启用",
            )
            .with_hint("在配置页主动启用 Tools 与「Ubuntu 受限 Tools 通道」；旧机器默认保持断网"));
        }
        let avoided: Vec<u16> = spec
            .port_forwards
            .iter()
            .map(|forward| forward.host_port())
            .collect();
        self.channels
            .prepare_listener(id, &avoided)
            .map_err(map_channel_error)
    }

    /// This explicit preparation only reserves host facts; it never enables
    /// Tools, starts a VM or authorizes a guest on the user's behalf. The
    /// generated package uses the NAT alias, so other network modes are blocked.
    pub fn prepare_macos_bootstrap(&self, id: MachineId) -> Result<(String, u16), ServiceError> {
        let machine = self.machine(id)?;
        if machine.spec().guest.family != taovm_domain::GuestFamily::Macos
            || machine.spec().guest.arch != taovm_domain::GuestArch::Aarch64
        {
            return Err(ServiceError::new(
                ServiceErrorCode::CapabilityUnverified,
                "只支持 macOS ARM64",
            ));
        }
        self.require_guest_tools(&machine)?;
        let spec = machine.pending().apply_to(machine.spec())?;
        if !spec.guest_tools || spec.network != taovm_domain::NetworkMode::Nat {
            return Err(ServiceError::new(
                ServiceErrorCode::GuestChannelUnavailable,
                "待生效配置必须启用 Tools 并使用 NAT",
            ));
        }
        let avoided: Vec<u16> = spec
            .port_forwards
            .iter()
            .map(|forward| forward.host_port())
            .collect();
        self.channels
            .prepare_macos_bootstrap(id, &avoided)
            .map_err(map_channel_error)
    }

    /// 释放未被启动会话接管（或启动失败/取消）的预绑定监听。
    pub fn release_prepared_listener(&self, id: MachineId) -> Result<(), ServiceError> {
        self.channels
            .release_prepared_listener(id)
            .map_err(map_channel_error)
    }

    /// 用户主动发起首次配对（或重新生成配对码）。
    ///
    /// 顺序是刻意的：先校验真实运行状态与会话确认，再取运行凭据，最后才让
    /// 适配器绑定端口并开启窗口。任何一步失败都不会留下"看似已开启"的窗口。
    pub fn begin_pairing(&self, id: MachineId) -> Result<GuestPairingStarted, ServiceError> {
        // 先校验真实运行状态与 Tools 开关，再取运行凭据；任一步不成立都不会
        // 触达适配器（不会绑端口、不会生成配对码）。
        self.require_running_machine(id)?;
        let machine = self.machine(id)?;
        self.require_guest_tools(&machine)?;
        let credential = self.require_credential(id)?;
        self.start_channel_checked(id, &credential)?;
        let code = self.channels.begin_pairing(id).map_err(map_channel_error)?;
        let snapshot = self.snapshot(id)?;
        Ok(GuestPairingStarted { snapshot, code })
    }

    /// 重新连接路径：确保回环通道在监听。
    ///
    /// 来宾已配对时无需重新配对，它会用同一持久身份重建会话；宿主侧要做的
    /// 只是把监听与服务恢复，并沿用当前运行会话的绑定。运行凭据不可用时
    /// 明确失败，不用旧秘密顶替。
    pub fn reconnect(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        self.require_running_machine(id)?;
        let machine = self.machine(id)?;
        self.require_guest_tools(&machine)?;
        let credential = self.require_credential(id)?;
        self.start_channel_checked(id, &credential)?;
        self.snapshot(id)
    }

    /// 绑定回环通道，并在绑定后复核“授权仍然属于这一代”。
    ///
    /// 为什么不能只依赖终止回调：`require_credential` 复制凭据之后、适配器真正
    /// 绑端口之前，引擎可能已经判定该代次终止。终止回调关的是“当时存在的通道”，
    /// 而这条监听是在它之后才建立的，`stop_if_generation` 会落空，于是一条已死的
    /// 运行拿到了回环监听与 180 秒配对窗口。
    ///
    /// 复核读的是发放器同一把锁里的权威状态，因此只有两种顺序：
    /// - 终止发生在复核前 → 这里自己关掉刚绑的那一代并报错，绝不留端口；
    /// - 终止发生在复核后 → 通道已存在，回调的 `stop_if_generation` 能命中它。
    ///
    /// 复核失败时不伪装成“通道未建立”：端口确实曾经绑上过，所以在关掉它之后
    /// 返回“授权在建立通道时失效”，让用户看到真实的下一步。复核本身也包括仓储
    /// 读不到的情况（`state` 返回不可用），两者都不能证明“授权仍属于这一代”，
    /// 一律按未授权处理，不能带着无法证明的授权留着监听。
    fn start_channel_checked(
        &self,
        id: MachineId,
        credential: &GuestRunCredential,
    ) -> Result<(), ServiceError> {
        let generation = credential.generation();
        let machine = self.machine(id)?;
        // 固定回环端口不能与这台机器的宿主端口转发抢同一个端口：否则下次
        // 启动时转发预检会以“端口被占用”失败，而占用者正是 TaoVM 自己。
        let avoided: Vec<u16> = machine
            .spec()
            .port_forwards
            .iter()
            .map(|forward| forward.host_port())
            .collect();
        self.channels
            .start_with_clipboard_options(
                id,
                credential,
                machine.spec().clipboard,
                machine.spec().clipboard_images,
                &avoided,
            )
            .map_err(map_channel_error)?;
        let still_authorized = matches!(
            self.credentials.state(id),
            GuestRunCredentialState::Available(current) if current.generation() == generation
        );
        if still_authorized {
            return Ok(());
        }
        // 先关自己刚绑定的那一代；关不掉（端口被其它进程持有）时把适配器错误
        // 原样报上去，不能把“端口仍开着”当成已失效。
        if let Err(error) = self.channels.stop_if_generation(id, generation) {
            return Err(map_channel_error(error));
        }
        Err(ServiceError::new(
            ServiceErrorCode::GuestChannelUnavailable,
            "运行授权在建立通道时失效",
        )
        .with_hint("这次运行的代次已被引擎判定结束；重新启动虚拟机并等待引擎确认后再开始配对"))
    }

    /// 关闭配对窗口（用户取消）。未启动时是空操作。
    pub fn cancel_pairing(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        self.machine(id)?;
        match self.channels.cancel_pairing(id) {
            Ok(()) => self.snapshot(id),
            // 没启动通道时取消窗口没有意义，但也不是错误：界面直接显示未启动。
            Err(error) if error.code() == "channel_not_started" => self.snapshot(id),
            Err(error) => Err(map_channel_error(error)),
        }
    }

    /// 撤销一个已配对的来宾。
    ///
    /// 通道未启动（例如应用刚重启）时也允许：撤销读取的是持久注册表，
    /// 适配器负责与运行中的通道互斥。对已撤销指纹返回 `AlreadyRevoked`，
    /// 调用方不得提示“已撤销”。
    pub fn revoke(
        &self,
        id: MachineId,
        fingerprint: &str,
    ) -> Result<GuestRevokeResult, ServiceError> {
        self.machine(id)?;
        if fingerprint.len() != 64
            || !fingerprint
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "来宾指纹必须是 64 位小写十六进制",
            )
            .with_hint("从已配对列表选择来宾；不要手工输入指纹"));
        }
        let outcome = self
            .channels
            .revoke(id, fingerprint)
            .map_err(map_channel_error)?;
        Ok(GuestRevokeResult {
            snapshot: self.snapshot(id)?,
            outcome,
        })
    }

    /// 重置本机通道身份：删除宿主身份与配对记录，来宾必须重新配对。
    ///
    /// 这是用户确认后的破坏性恢复路径（身份损坏/数据根被替换），不降低任何
    /// 认证要求：新的身份仍需要一次性凭证才能建立配对。
    pub fn reset_identity(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        self.machine(id)?;
        self.channels
            .reset_identity(id)
            .map_err(map_channel_error)?;
        self.snapshot(id)
    }

    /// 重置本机固定回环端口（用户确认后的恢复路径，不删除身份与配对）。
    ///
    /// 用于端口被其他进程长期占用或端口记录损坏；它必须是用户显式动作，
    /// 因为来宾配置里的端点会随之变化。通道运行中由适配器拒绝。
    pub fn reset_channel_port(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        self.machine(id)?;
        self.channels
            .reset_listener_port(id)
            .map_err(map_channel_error)?;
        self.snapshot(id)
    }

    /// 批准一台已配对设备的续接请求（用户在互通页的显式动作）。
    ///
    /// 批准只对当前请求与当前代次有效，短时、一次消费；拒绝/撤销/接管或
    /// 通道停止都会让请求作废。控制面不暴露该入口。
    pub fn approve_refresh(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<GuestInteropSnapshot, ServiceError> {
        self.machine(id)?;
        self.channels
            .approve_refresh(id, request_id)
            .map_err(map_channel_error)?;
        self.snapshot(id)
    }

    /// 拒绝一台已配对设备的续接请求；对该请求终局。
    pub fn reject_refresh(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<GuestInteropSnapshot, ServiceError> {
        self.machine(id)?;
        self.channels
            .reject_refresh(id, request_id)
            .map_err(map_channel_error)?;
        self.snapshot(id)
    }

    /// 清除当前未批准的续接请求，让设备重新发起（界面“重新请求”）。
    ///
    /// 它不批准、不拒绝，也不删除配对；已批准的请求不能被清除，
    /// 界面会看到 `refresh_request_unknown` 并保留原请求。
    pub fn restart_refresh(
        &self,
        id: MachineId,
        request_id: &str,
    ) -> Result<GuestInteropSnapshot, ServiceError> {
        self.machine(id)?;
        self.channels
            .restart_refresh(id, request_id)
            .map_err(map_channel_error)?;
        self.snapshot(id)
    }

    /// 当前运行已具备条件时确保通道已监听（不开启配对窗口、不生成配对码）。
    ///
    /// 为什么由用例自动做：后台代理可能在来宾登录时就要连上；如果监听必须
    /// 等用户点“重新连接”，代理会先耗尽重试预算。监听本身不授权新设备：
    /// 配对窗口仍由用户主动开启，同代次连接仍需运行证明，跨代次仍需用户在
    /// 互通页批准续接。
    pub fn ensure_listening(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        let machine = self.machine(id)?;
        if !is_running(&machine) {
            return self.snapshot(id);
        }
        let confirmed = machine
            .session()
            .is_some_and(taovm_domain::RunSession::is_verified);
        if !confirmed {
            return self.snapshot(id);
        }
        self.require_guest_tools(&machine)?;
        if self.channels.status(id).listening {
            return self.snapshot(id);
        }
        let credential = match self.credentials.state(id) {
            GuestRunCredentialState::Available(credential) => credential,
            // 引擎已确认当前代次；为已配对设备签发本次运行秘密不是新授权，
            // 只是让同代次重连与续接流程有可用通道。
            GuestRunCredentialState::ReadyToIssue { .. } => {
                match self.credentials.issue_for_pairing(id) {
                    GuestRunCredentialState::Available(credential) => credential,
                    _ => return self.snapshot(id),
                }
            }
            _ => return self.snapshot(id),
        };
        self.start_channel_checked(id, &credential)?;
        self.snapshot(id)
    }

    /// 停止通道。不删除持久身份与配对记录；下次运行可继续使用。
    ///
    /// 未能真正停止（例如另一个实例持有通道）时返回错误，界面不得提示“已停止”。
    pub fn stop(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        self.machine(id)?;
        self.channels.stop(id).map_err(map_channel_error)?;
        self.snapshot(id)
    }

    /// 配置保存后把最新方向与图片开关同步到已运行的通道。
    ///
    /// 关闭授权不能等下次重连：适配器会立即更新活跃协调器与数据面策略并
    /// 取消滞留任务；通道未启动时是空操作，下次启动按新配置协商能力。
    pub fn clipboard_policy_changed(&self, id: MachineId) -> Result<(), ServiceError> {
        let machine = self.machine(id)?;
        self.channels
            .clipboard_policy_changed(
                id,
                machine.spec().clipboard,
                machine.spec().clipboard_images,
            )
            .map_err(map_channel_error)
    }

    /// 报告窗口焦点；这是文本同步停止/清除的入口之一。
    pub fn text_focus(&self, id: MachineId, focused: bool) -> Result<(), ServiceError> {
        self.machine(id)?;
        self.channels
            .text_focus(id, focused)
            .map_err(map_channel_error)
    }

    /// 报告虚拟机暂停/恢复；暂停取消滞留文本。
    pub fn text_suspend(&self, id: MachineId, suspended: bool) -> Result<(), ServiceError> {
        self.machine(id)?;
        self.channels
            .text_suspend(id, suspended)
            .map_err(map_channel_error)
    }

    /// 轮询真实系统剪贴板并排入当前焦点机器的文本队列。
    pub fn text_poll_local(&self, id: MachineId) -> Result<bool, ServiceError> {
        self.machine(id)?;
        self.channels.text_poll_local(id).map_err(map_channel_error)
    }

    /// 系统锁屏/解锁：不依赖窗口焦点，锁屏时取消全部通道的滞留文本。
    pub fn text_set_locked(&self, locked: bool) -> Result<(), ServiceError> {
        self.channels.text_locked(locked).map_err(map_channel_error)
    }

    /// 把用户刚确认/撤销的共享集合同步到运行中的通道。
    ///
    /// 只校验收机器存在，不要求虚拟机正在运行；未启动的通道由适配器返回明确
    /// 错误，调用方据此提示“下次连接生效”，而不是伪称已经生效。
    pub fn apply_share_grants(
        &self,
        id: MachineId,
        records: &[taovm_transfer::ShareRecord],
    ) -> Result<(), ServiceError> {
        self.machine(id)?;
        self.channels
            .share_grants_changed(id, records)
            .map_err(map_channel_error)
    }

    /// 用户显式发送图片；PNG 校验、图片开关、方向、焦点、锁屏与权限由宿主协调器校验。
    pub fn image_send(
        &self,
        id: MachineId,
        name: &str,
        bytes: Vec<u8>,
    ) -> Result<(), ServiceError> {
        let machine = self.machine(id)?;
        self.require_guest_tools(&machine)?;
        if !is_running(&machine) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "虚拟机不在运行/暂停状态，不能发送图片",
            )
            .with_hint("启动虚拟机并完成配对后再发送"));
        }
        self.channels
            .image_send(id, name, bytes)
            .map_err(map_channel_error)
    }

    /// 用户显式发送文本；长度、方向、焦点、锁屏与系统权限均由宿主协调器校验。
    pub fn text_send(&self, id: MachineId, text: String) -> Result<(), ServiceError> {
        let machine = self.machine(id)?;
        self.require_guest_tools(&machine)?;
        if !is_running(&machine) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "虚拟机不在运行/暂停状态，不能发送文本",
            )
            .with_hint("启动虚拟机并完成配对后再发送"));
        }
        self.channels.text_send(id, text).map_err(map_channel_error)
    }

    /// 来宾执行面状态：只读；不启动通道、不签发凭据。
    pub fn exec_status(&self, id: MachineId) -> Result<GuestExecStatus, ServiceError> {
        let machine = self.machine(id)?;
        self.require_guest_tools(&machine)?;
        Ok(self.channels.exec_status(id))
    }

    /// 来宾执行面纯只读状态：不推进终端/超时状态机。
    pub fn exec_status_read_only(&self, id: MachineId) -> Result<GuestExecStatus, ServiceError> {
        let machine = self.machine(id)?;
        self.require_guest_tools(&machine)?;
        Ok(self.channels.exec_status_read_only(id))
    }

    /// 来宾文件面纯只读状态：不推进文件操作/超时状态机。
    pub fn file_status_read_only(&self, id: MachineId) -> Result<GuestFileStatus, ServiceError> {
        let machine = self.machine(id)?;
        self.require_guest_tools(&machine)?;
        Ok(self.channels.file_status_read_only(id))
    }

    /// 来宾文件面状态：只读；同样先核对 Tools 开关与机器存在性。
    ///
    /// 与执行面分开查询，避免把 `guest_exec` 已协商误报成 `guest_files` 已协商；
    /// 未配置或未绑定时由适配器返回 `enabled/connected=false`。
    pub fn file_status(&self, id: MachineId) -> Result<GuestFileStatus, ServiceError> {
        let machine = self.machine(id)?;
        self.require_guest_tools(&machine)?;
        Ok(self.channels.file_status(id))
    }

    /// 受理一条来宾命令。只表示“已受理”：执行结果必须用 [`Self::exec_read`] 或
    /// 状态查询另行确认。
    ///
    /// 前置条件与文本发送一致（Tools 启用、在运行、会话经引擎确认），另外要求
    /// 调用方有非空标识：执行面按调用方归属终端，匿名调用无法满足归属校验。
    pub fn exec_submit(
        &self,
        id: MachineId,
        request: GuestExecRequest,
        owner: &str,
    ) -> Result<GuestExecTerminal, ServiceError> {
        self.require_exec_machine(id)?;
        if owner.trim().is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "来宾命令需要已配对的调用方标识",
            )
            .with_hint("经受信控制通道调用；未配对客户端不能受理或操作终端"));
        }
        self.channels
            .exec_submit(id, request, owner)
            .map_err(map_channel_error)
    }

    /// 写入终端 stdin；只有创建它的调用方可以写。
    pub fn exec_write(
        &self,
        id: MachineId,
        terminal: &str,
        data: String,
        owner: &str,
    ) -> Result<GuestExecTerminal, ServiceError> {
        self.require_exec_machine(id)?;
        self.channels
            .exec_write(id, terminal, data, owner)
            .map_err(map_channel_error)
    }

    /// 关闭终端 stdin；只有创建它的调用方可以关。
    pub fn exec_close_input(
        &self,
        id: MachineId,
        terminal: &str,
        owner: &str,
    ) -> Result<GuestExecTerminal, ServiceError> {
        self.require_exec_machine(id)?;
        self.channels
            .exec_close_input(id, terminal, owner)
            .map_err(map_channel_error)
    }

    /// 取消/关闭终端；只有创建它的调用方可以取消。
    pub fn exec_cancel(
        &self,
        id: MachineId,
        terminal: &str,
        owner: &str,
    ) -> Result<GuestExecTerminal, ServiceError> {
        self.require_exec_machine(id)?;
        self.channels
            .exec_cancel(id, terminal, owner)
            .map_err(map_channel_error)
    }

    /// 增量读取终端输出；只读，任何已配对客户端都可以观察。
    pub fn exec_read(
        &self,
        id: MachineId,
        terminal: &str,
        after_seq: u64,
        max_chunks: usize,
    ) -> Result<GuestExecOutput, ServiceError> {
        self.require_exec_machine(id)?;
        self.channels
            .exec_read(id, terminal, after_seq, max_chunks)
            .map_err(map_channel_error)
    }

    /// 最近的执行审计（已脱敏、有界）；只读。
    pub fn exec_audit(
        &self,
        id: MachineId,
        limit: usize,
    ) -> Result<Vec<GuestExecAuditEntry>, ServiceError> {
        let machine = self.machine(id)?;
        self.require_guest_tools(&machine)?;
        Ok(self.channels.exec_audit(id, limit))
    }

    /// 用户级“一键接管”：停止所有在跑终端并拒绝新提交，直到 [`Self::exec_resume`]。
    ///
    /// 这是用户动作（桌面/控制台接管），不是 AI 工具；机器不在运行时返回 0。
    pub fn exec_takeover(&self, id: MachineId) -> Result<usize, ServiceError> {
        let machine = self.machine(id)?;
        self.require_guest_tools(&machine)?;
        if !is_running(&machine) {
            return Ok(0);
        }
        self.channels.exec_takeover(id).map_err(map_channel_error)
    }

    /// 结束用户接管；机器不在运行时返回 `false`。
    pub fn exec_resume(&self, id: MachineId) -> Result<bool, ServiceError> {
        let machine = self.machine(id)?;
        self.require_guest_tools(&machine)?;
        if !is_running(&machine) {
            return Ok(false);
        }
        Ok(self.channels.exec_resume(id))
    }

    /// 停掉某个客户端的在跑终端（撤销授权/关闭入口时用）；`None` 停全部。
    ///
    /// 只取消终端，**不**置“用户接管”态：disable/revoke all 之后重新启用或
    /// 重新配对，AI 仍能正常提交命令；只有 [`Self::exec_takeover`] 会置位阻断。
    /// 只作用于 Tools 已启用的机器；返回被停止的终端总数。
    pub fn exec_stop_client(&self, owner: Option<&str>) -> usize {
        let Ok(loaded) = self.machines.load_all() else {
            return 0;
        };
        loaded
            .machines
            .iter()
            .filter(|machine| machine.spec().guest_tools)
            .map(|machine| self.channels.exec_stop_client(machine.id(), owner))
            .sum()
    }

    /// 用户级一键接管（跨所有机器）：把在跑的终端置 `taken_over` 并阻止新提交。
    ///
    /// 只对已启用 Tools 且正在运行的机器生效；机器未运行/通道未启动时返回 0
    /// （没有需要阻断的会话）。
    pub fn exec_takeover_all(&self) -> usize {
        let Ok(loaded) = self.machines.load_all() else {
            return 0;
        };
        loaded
            .machines
            .iter()
            .filter(|machine| machine.spec().guest_tools && is_running(machine))
            .map(|machine| self.channels.exec_takeover(machine.id()).unwrap_or(0))
            .sum()
    }

    /// 恢复所有机器上由用户接管造成的执行面阻断；返回恢复的机器数。
    pub fn exec_resume_all(&self) -> usize {
        let Ok(loaded) = self.machines.load_all() else {
            return 0;
        };
        loaded
            .machines
            .iter()
            .filter(|machine| machine.spec().guest_tools && is_running(machine))
            .filter(|machine| self.channels.exec_resume(machine.id()))
            .count()
    }

    /// 列举来宾授权根内目录；只读。
    #[allow(clippy::too_many_arguments)]
    pub fn file_list(
        &self,
        id: MachineId,
        root: &str,
        path: Option<&str>,
        timeout_ms: Option<u64>,
        owner: &str,
        cancel: &CancelToken,
    ) -> Result<GuestFileListing, ServiceError> {
        self.require_file_machine(id)?;
        self.channels
            .file_list(id, root, path, timeout_ms, owner, cancel)
            .map_err(map_channel_error)
    }

    /// 读取来宾受控文件分块；只读。
    #[allow(clippy::too_many_arguments)]
    pub fn file_read(
        &self,
        id: MachineId,
        root: &str,
        path: &str,
        offset: u64,
        max_bytes: u32,
        timeout_ms: Option<u64>,
        owner: &str,
        cancel: &CancelToken,
    ) -> Result<GuestFileRead, ServiceError> {
        self.require_file_machine(id)?;
        self.channels
            .file_read(id, root, path, offset, max_bytes, timeout_ms, owner, cancel)
            .map_err(map_channel_error)
    }

    /// 原子写入来宾受控文件；只有写权限根与已配对调用方可用。
    #[allow(clippy::too_many_arguments)]
    pub fn file_write(
        &self,
        id: MachineId,
        root: &str,
        path: &str,
        data: &[u8],
        overwrite: bool,
        sha256: Option<&str>,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFileWriteResult, ServiceError> {
        self.require_file_machine(id)?;
        if owner.trim().is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "来宾文件写入需要已配对的调用方标识",
            ));
        }
        self.channels
            .file_write(
                id, root, path, data, overwrite, sha256, owner, timeout_ms, cancel,
            )
            .map_err(map_channel_error)
    }

    /// 上传一个分块；未提交内容留在来宾侧临时文件，结束时原子提交。
    #[allow(clippy::too_many_arguments)]
    pub fn file_upload(
        &self,
        id: MachineId,
        root: &str,
        path: &str,
        upload_id: Option<&str>,
        offset: u64,
        data: &[u8],
        finish: bool,
        overwrite: bool,
        sha256: Option<&str>,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFileUploadResult, ServiceError> {
        self.require_file_machine(id)?;
        if owner.trim().is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "来宾文件上传需要已配对的调用方标识",
            ));
        }
        self.channels
            .file_upload(
                id, root, path, upload_id, offset, data, finish, overwrite, sha256, owner,
                timeout_ms, cancel,
            )
            .map_err(map_channel_error)
    }

    /// 同一来宾授权根内移动文件；只有写权限根可用。
    #[allow(clippy::too_many_arguments)]
    pub fn file_move(
        &self,
        id: MachineId,
        root: &str,
        from: &str,
        to: &str,
        overwrite: bool,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFileMoveResult, ServiceError> {
        self.require_file_machine(id)?;
        if owner.trim().is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "来宾文件移动需要已配对的调用方标识",
            ));
        }
        self.channels
            .file_move(id, root, from, to, overwrite, owner, timeout_ms, cancel)
            .map_err(map_channel_error)
    }

    /// 短提交一次来宾文件写入；要求与 [`Self::file_write`] 相同，但不等待完成。
    #[allow(clippy::too_many_arguments)]
    pub fn file_write_submit(
        &self,
        id: MachineId,
        root: &str,
        path: &str,
        data: &[u8],
        overwrite: bool,
        sha256: Option<&str>,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFilePending, ServiceError> {
        self.require_file_machine(id)?;
        if owner.trim().is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "来宾文件写入需要已配对的调用方标识",
            ));
        }
        self.channels
            .file_write_submit(
                id, root, path, data, overwrite, sha256, owner, timeout_ms, cancel,
            )
            .map_err(map_channel_error)
    }

    /// 短提交一个来宾上传分块；不等待来宾轮询，也不在策略闸门内阻塞。
    #[allow(clippy::too_many_arguments)]
    pub fn file_upload_submit(
        &self,
        id: MachineId,
        root: &str,
        path: &str,
        upload_id: Option<&str>,
        offset: u64,
        data: &[u8],
        finish: bool,
        overwrite: bool,
        sha256: Option<&str>,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFilePending, ServiceError> {
        self.require_file_machine(id)?;
        if owner.trim().is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "来宾文件上传需要已配对的调用方标识",
            ));
        }
        self.channels
            .file_upload_submit(
                id, root, path, upload_id, offset, data, finish, overwrite, sha256, owner,
                timeout_ms, cancel,
            )
            .map_err(map_channel_error)
    }

    /// 短提交一次来宾文件移动；不等待来宾轮询，也不在策略闸门内阻塞。
    #[allow(clippy::too_many_arguments)]
    pub fn file_move_submit(
        &self,
        id: MachineId,
        root: &str,
        from: &str,
        to: &str,
        overwrite: bool,
        owner: &str,
        timeout_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<GuestFilePending, ServiceError> {
        self.require_file_machine(id)?;
        if owner.trim().is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "来宾文件移动需要已配对的调用方标识",
            ));
        }
        self.channels
            .file_move_submit(id, root, from, to, overwrite, owner, timeout_ms, cancel)
            .map_err(map_channel_error)
    }

    /// 等待已提交文件操作完成；不持有控制面策略闸门。
    pub fn file_wait(
        &self,
        id: MachineId,
        pending: GuestFilePending,
        cancel: &CancelToken,
    ) -> Result<GuestFileCompletion, ServiceError> {
        self.channels
            .file_wait(id, pending, cancel)
            .map_err(map_channel_error)
    }

    /// 停止某客户端（或全部）的活跃文件操作；不置接管态。
    pub fn file_stop_client(&self, owner: Option<&str>) -> usize {
        let Ok(loaded) = self.machines.load_all() else {
            return 0;
        };
        loaded
            .machines
            .iter()
            .filter(|machine| machine.spec().guest_tools)
            .map(|machine| self.channels.file_stop_client(machine.id(), owner))
            .sum()
    }

    /// 预检一次用户拖放：校验宿主普通文件并确认来宾公布了可写下载挂载。
    ///
    /// 走专用拖放入口，不经过 AI 控制面策略，也不创建宿主共享挂载；返回值
    /// 只含文件名/大小与目标展示名，宿主路径留在进程内。
    pub fn drop_prepare(
        &self,
        id: MachineId,
        paths: &[String],
    ) -> Result<GuestDropPreview, ServiceError> {
        let machine = self.require_file_machine(id)?;
        let mut preview = self
            .channels
            .drop_prepare(id, paths)
            .map_err(map_channel_error)?;
        preview.machine_id = id;
        preview.machine_name = machine.name().as_str().to_owned();
        preview.directory_label = GUEST_DROP_DIRECTORY_LABEL.to_owned();
        for rejected in &mut preview.rejected {
            rejected.message = guest_drop_message(&rejected.code);
        }
        preview.total_bytes = preview
            .files
            .iter()
            .fold(0u64, |sum, file| sum.saturating_add(file.byte_len));
        Ok(preview)
    }

    /// 用户确认后开始拖放作业；返回起始进度。
    pub fn drop_confirm(
        &self,
        id: MachineId,
        job_id: &str,
    ) -> Result<GuestDropProgress, ServiceError> {
        let machine = self.require_file_machine(id)?;
        let mut progress = self
            .channels
            .drop_confirm(id, job_id)
            .map_err(map_channel_error)?;
        self.fill_drop_progress(&machine, &mut progress);
        Ok(progress)
    }

    /// 读取拖放进度；即使机器已停止也允许读回终态原因。
    pub fn drop_progress(
        &self,
        id: MachineId,
        job_id: &str,
    ) -> Result<GuestDropProgress, ServiceError> {
        let machine = self.machine(id)?;
        let mut progress = self
            .channels
            .drop_progress(id, job_id)
            .map_err(map_channel_error)?;
        self.fill_drop_progress(&machine, &mut progress);
        Ok(progress)
    }

    /// 取消拖放作业；连接已断时仍返回终态或明确断开原因。
    pub fn drop_cancel(
        &self,
        id: MachineId,
        job_id: &str,
    ) -> Result<GuestDropProgress, ServiceError> {
        let machine = self.machine(id)?;
        let mut progress = self
            .channels
            .drop_cancel(id, job_id)
            .map_err(map_channel_error)?;
        self.fill_drop_progress(&machine, &mut progress);
        Ok(progress)
    }

    /// 关闭终态进度面板；运行中作业由适配器拒绝，必须先取消。
    pub fn drop_dismiss(&self, id: MachineId, job_id: &str) -> Result<(), ServiceError> {
        let _ = self.machine(id)?;
        self.channels
            .drop_dismiss(id, job_id)
            .map_err(map_channel_error)
    }

    /// 统一补齐目标名称与中文错误说明，避免每个适配器重复拼 UI 文案。
    fn fill_drop_progress(&self, machine: &Machine, progress: &mut GuestDropProgress) {
        progress.machine_id = machine.id();
        progress.machine_name = machine.name().as_str().to_owned();
        progress.directory_label = GUEST_DROP_DIRECTORY_LABEL.to_owned();
        if let Some(code) = progress.error.clone() {
            progress.message = Some(guest_drop_message(&code));
        }
    }

    /// 来宾命令类用例的共同前置：Tools 启用、虚拟机在运行/暂停且会话已确认。
    ///
    /// 与文本发送同一套门槛；不复用 `require_credential`（那是配对/运行秘密
    /// 路径，执行面只接受已认证的既有会话，不需要签发新凭据）。
    fn require_exec_machine(&self, id: MachineId) -> Result<Machine, ServiceError> {
        let machine = self.machine(id)?;
        self.require_guest_tools(&machine)?;
        if !is_running(&machine) {
            return Err(ServiceError::new(
                ServiceErrorCode::GuestNotRunning,
                format!(
                    "「{}」当前不在运行，不能执行来宾命令",
                    machine.name().as_str()
                ),
            )
            .with_hint("先启动虚拟机并等待引擎确认；来宾命令只通过已认证 Tools 会话执行"));
        }
        if !machine
            .session()
            .is_some_and(taovm_domain::RunSession::is_verified)
        {
            return Err(ServiceError::new(
                ServiceErrorCode::GuestChannelUnavailable,
                "运行会话尚未被引擎观测确认",
            )
            .with_hint("重新观察当前会话后再执行来宾命令"));
        }
        Ok(machine)
    }
    /// 来宾文件类用例的共同前置：Tools 启用、虚拟机在运行/暂停且会话已确认。
    fn require_file_machine(&self, id: MachineId) -> Result<Machine, ServiceError> {
        let machine = self.machine(id)?;
        self.require_guest_tools(&machine)?;
        if !is_running(&machine) {
            return Err(ServiceError::new(
                ServiceErrorCode::GuestNotRunning,
                format!(
                    "「{}」当前不在运行，不能访问来宾文件",
                    machine.name().as_str()
                ),
            )
            .with_hint("先启动虚拟机并等待引擎确认；来宾文件只通过已认证 Tools 会话访问"));
        }
        if !machine
            .session()
            .is_some_and(taovm_domain::RunSession::is_verified)
        {
            return Err(ServiceError::new(
                ServiceErrorCode::GuestChannelUnavailable,
                "运行会话尚未被引擎观测确认",
            )
            .with_hint("重新观察当前会话后再访问来宾文件"));
        }
        Ok(machine)
    }

    /// 拒绝在关闭了 Tools 的机器上开始配对/重连。
    ///
    /// 配置里的 `guest_tools=false` 是用户明确关掉的能力；它不能因为本次运行
    /// 恰好有运行秘密就重新打开，也不能在未启用时绑监听或生成配对码。
    fn require_guest_tools(&self, machine: &Machine) -> Result<(), ServiceError> {
        if machine.spec().guest_tools {
            return Ok(());
        }
        Err(ServiceError::new(
            ServiceErrorCode::GuestChannelUnavailable,
            format!("「{}」没有启用 TaoVM Tools", machine.name().as_str()),
        )
        .with_hint("在虚拟机配置里打开 Tools 后再开始配对；未启用时不会建立来宾通道"))
    }

    /// 读取虚拟机；不存在时给出可执行的提示。
    fn machine(&self, id: MachineId) -> Result<Machine, ServiceError> {
        self.machines
            .load(id)
            .map_err(ServiceError::from)?
            .ok_or_else(|| ServiceError::not_found(id))
    }

    /// 要求虚拟机处于运行/暂停且会话已被引擎确认。
    ///
    /// 这是"仅在真实已观察运行的虚拟机上配对"的唯一入口；恢复后的
    /// `Unknown` 状态与未确认会话都会被拒绝。
    fn require_running_machine(&self, id: MachineId) -> Result<Machine, ServiceError> {
        let machine = self.machine(id)?;
        if !is_running(&machine) {
            return Err(ServiceError::new(
                ServiceErrorCode::GuestNotRunning,
                format!(
                    "「{}」当前是{}，不能开始来宾配对",
                    machine.name().as_str(),
                    machine.state().label()
                ),
            )
            .with_hint("先启动虚拟机并等待引擎确认运行状态；TaoVM 不会假装已启动"));
        }
        if !machine
            .session()
            .is_some_and(taovm_domain::RunSession::is_verified)
        {
            return Err(ServiceError::new(
                ServiceErrorCode::GuestChannelUnavailable,
                "运行会话尚未被引擎观测确认",
            )
            .with_hint("重新观察当前会话；未确认的会话不能作为配对依据"));
        }
        Ok(machine)
    }

    /// 取得本次运行秘密；不可用时返回明确分类，绝不生成替代值。
    ///
    /// 这里调用签发路径（用户主动动作）：只有引擎确认的受控存活代次才会生成
    /// 32 字节秘密，且同代次复用同一份。快照读取走只读的 `state`，不会因为
    /// 刷新页面就生成秘密。
    ///
    /// 代次必须与当前会话一致：端口若返回另一个代次的秘密（旧会话、错配），
    /// 用它绑定出来的通道会被快照立即判为失效并关闭，而用户已经拿到了配对码。
    /// 宁可在启动前拒绝，也不要把一个注定失效的绑定当成可用。
    fn require_credential(&self, id: MachineId) -> Result<GuestRunCredential, ServiceError> {
        let machine = self.machine(id)?;
        let session_generation = machine.session().map(|session| session.generation());
        match self.credentials.issue_for_pairing(id) {
            GuestRunCredentialState::Available(credential) => {
                if session_generation != Some(credential.generation()) {
                    return Err(ServiceError::new(
                        ServiceErrorCode::GuestChannelUnavailable,
                        "运行凭据代次与当前会话不一致",
                    )
                    .with_hint(
                        "重新启动虚拟机并等待引擎交付本次运行的秘密；旧代次的凭据不能用于配对",
                    ));
                }
                Ok(credential)
            }
            // 签发路径必须给出凭据；返回“可签发”说明实现没有完成签发，
            // 按不可用处理，不能拿一个没有秘密的状态去启动通道。
            GuestRunCredentialState::ReadyToIssue { .. } => Err(ServiceError::new(
                ServiceErrorCode::GuestChannelUnavailable,
                "运行秘密尚未签发",
            )
            .with_hint("重试开始配对；若一直失败，检查引擎适配器的存活确认接线")),
            GuestRunCredentialState::NoSession { reason } => Err(ServiceError::new(
                ServiceErrorCode::GuestChannelUnavailable,
                format!("没有可用的运行会话：{reason}"),
            )
            .with_hint("先启动虚拟机并等待引擎确认；没有运行绑定就不能配对")),
            GuestRunCredentialState::Unavailable { reason, hint } => Err(ServiceError::new(
                ServiceErrorCode::GuestChannelUnavailable,
                format!("后端尚未提供本次运行秘密：{reason}"),
            )
            .with_hint(hint)),
        }
    }

    /// 计算阻断项与"能否开始配对"。
    ///
    /// 运行绑定是必要条件，因此凭据不可用时一律视为阻断；监听失败也会阻断，
    /// 因为来宾根本无法完成握手。
    fn blockers(
        &self,
        machine: &Machine,
        observation_confirmed: bool,
        credential: &GuestRunCredentialState,
        channel: &GuestChannelStatus,
    ) -> (Vec<GuestBlocker>, bool) {
        let mut blockers = Vec::new();
        let running = is_running(machine);
        if !running {
            blockers.push(GuestBlocker::new(
                GuestBlockerCode::MachineNotRunning,
                format!("虚拟机{}", machine.state().label()),
                "先启动虚拟机；还没有安装的，请先完成安装",
            ));
        } else if !observation_confirmed {
            blockers.push(GuestBlocker::new(
                GuestBlockerCode::SessionUnverified,
                "运行会话尚未被引擎观测确认",
                "在概览页重新观察当前会话后再发起配对",
            ));
        }
        // Tools 关掉时不再讨论会话/凭据：那会让用户以为“再等等就能配对”。
        if !machine.spec().guest_tools {
            blockers.push(GuestBlocker::new(
                GuestBlockerCode::GuestToolsDisabled,
                "这台虚拟机的配置关闭了 TaoVM Tools",
                "启用 Tools 后先在来宾中完成首次配对；关闭期间不会建立通道",
            ));
        }
        match credential {
            // 已签发或引擎已确认“可以签发”都不是阻断：后者是首次配对的正常
            // 状态，真正的签发发生在用户点击后的 `require_credential`。
            GuestRunCredentialState::Available(_)
            | GuestRunCredentialState::ReadyToIssue { .. } => {}
            // 机器未运行时，“没有会话”与上一条“先启动”是同一个原因；会话未经
            // 引擎确认时，凭据侧也会给出同一句“尚未确认”。这两种情况都不再
            // 重复报一条，只保留最具体的阻断。
            GuestRunCredentialState::NoSession { reason } if running && observation_confirmed => {
                blockers.push(GuestBlocker::new(
                    GuestBlockerCode::NoRunSession,
                    reason.clone(),
                    "在概览页确认运行会话后再发起配对",
                ));
            }
            GuestRunCredentialState::NoSession { .. } => {}
            GuestRunCredentialState::Unavailable { reason, hint }
                if running && observation_confirmed =>
            {
                blockers.push(GuestBlocker::new(
                    GuestBlockerCode::RunCredentialUnavailable,
                    reason.clone(),
                    hint.clone(),
                ));
            }
            GuestRunCredentialState::Unavailable { .. } => {}
        }
        if let Some(error) = &channel.listener_error {
            blockers.push(GuestBlocker::new(
                GuestBlockerCode::ListenerFailed,
                format!("通道监听失败：{error}"),
                "检查端口与安全软件后重试连接；不会改为对局域网监听",
            ));
        }
        let can_begin = blockers.is_empty();
        (blockers, can_begin)
    }
}

/// 旧通道清理的内部结果。
///
/// 为什么把“未关闭”与“关闭失败”分开：`Ok(false)` 表示代次已被替换（正常情况，
/// 不需要报错），而端口持有错误意味着旧监听仍在，必须向上传递；两者都不能与
/// “确实关闭了旧通道”混为一谈。
enum StaleChannelOutcome {
    /// 没有失效绑定，或已在读取后变作当前代次。
    NotStale,
    /// 确实关闭了绑定到该代次的旧通道。
    Closed(u64),
    /// 未能清理；`still_stale` 为 true 表示重新读取后绑定仍然失效。
    Unclosed {
        still_stale: bool,
        error: Option<ServiceError>,
    },
}

/// 虚拟机是否处于可互通的运行状态。
///
/// 暂停仍算运行（来宾在此状态下不可交互，但会话与监听并未消失）；只有
/// 这两个状态能承载通道，其他状态一律按“已停止”呈现。
fn is_running(machine: &Machine) -> bool {
    matches!(
        machine.state(),
        LifecycleState::Running | LifecycleState::Paused
    )
}

/// 仅当顶层会话仍打开且与本机当前运行代次一致时保留执行面实时事实。
///
/// 为什么按纯读取路径再收敛一次：适配器状态可能来自旧会话或旧代次；若只
/// 看平面自己的 `connected`，顶层已经因失效绑定/关机/未验证被抑制时仍会
/// 报出可用。收敛只改视图，不调用 `tick`、关闭通道或清状态；保留配置
/// 事实（enabled/taken_over/last_error），但把连接、会话标识、代次和活动
/// 计数清零，供发现层与诊断层得到一致结论。
fn suppress_exec_status_without_live_session(
    raw: GuestExecStatus,
    live_session: bool,
    expected_generation: Option<u64>,
) -> GuestExecStatus {
    let connected = live_session
        && raw.connected
        && expected_generation.is_some()
        && raw.host_generation == expected_generation;
    if connected {
        return raw;
    }
    GuestExecStatus {
        enabled: raw.enabled,
        connected: false,
        session_id: None,
        host_generation: None,
        taken_over: raw.taken_over,
        live: 0,
        queued: 0,
        terminals: Vec::new(),
        last_error: raw.last_error,
    }
}

/// 文件面与执行面共用同一顶层会话/代次判定；不一致时只清零活动绑定字段。
///
/// 约束与执行面相同：不触碰文件系统、剪贴板或任何状态机，只保留适配器
/// 是否配置了文件面及最近失败，避免失效代次继续显示 queued/live/围栏。
fn suppress_file_status_without_live_session(
    raw: GuestFileStatus,
    live_session: bool,
    expected_generation: Option<u64>,
) -> GuestFileStatus {
    let connected = live_session
        && raw.connected
        && expected_generation.is_some()
        && raw.host_generation == expected_generation;
    if connected {
        return raw;
    }
    GuestFileStatus {
        enabled: raw.enabled,
        connected: false,
        session_id: None,
        host_generation: None,
        queued: 0,
        live: 0,
        last_error: raw.last_error,
    }
}

/// 抹掉“当前通道正在工作”的事实，保留持久的已配对列表与注册表错误。
///
/// 已配对来宾与离线注册表错误属于持久事实（离线撤销仍要用），不能随监听
/// 一起隐藏；地址、会话、配对窗口与运行代次则代表一段活的绑定，必须清掉。
fn suppress_live_channel(channel: &mut GuestChannelStatus) {
    channel.listening = false;
    channel.address = None;
    channel.listener_error = None;
    channel.run_generation = None;
    channel.pairing = None;
    channel.session = None;
}

/// 通道绑定过的运行是否已经失效。
///
/// - 机器不在运行/暂停：任何监听、会话或配对窗口都属于上一次运行；
/// - 机器在运行但通道绑定过另一个代次：中间发生过 `stop → start`（典型是
///   另一个实例停的机），旧通道用的是已失效的运行秘密，必须关闭；
/// - 通道没绑定过代次，或当前会话未确认：无法证明绑定失效，保持现状，
///   避免把同机正在使用的新通道误关。
fn channel_binding_is_stale(machine: &Machine, channel: &GuestChannelStatus) -> bool {
    let bound = channel.run_generation;
    if !is_running(machine) {
        return bound.is_some()
            || channel.listening
            || channel.session.is_some()
            || channel.pairing.is_some();
    }
    bound
        .zip(current_generation(machine))
        .is_some_and(|(bound, current)| bound != current)
}

/// 当前机器经引擎确认的运行代次；未运行或会话未确认时为 `None`。
///
/// 未确认的会话不能作为配对依据，它的代次也不能用来判定通道失效。
fn current_generation(machine: &Machine) -> Option<u64> {
    if !is_running(machine) {
        return None;
    }
    machine
        .session()
        .filter(|session| session.is_verified())
        .map(|session| session.generation())
}

/// 适配器错误 → 服务错误。
///
/// 保留原始码到消息里，便于界面显示"最后错误"与诊断；分类到服务层码，
/// 使 UI/CLI/MCP 能以同一套码判断是否需要重试。
fn map_channel_error(error: GuestChannelError) -> ServiceError {
    let retryable = matches!(
        error.code(),
        "channel_not_started"
            | "listener_bind_failed"
            | "pairing_failed"
            | "channel_busy"
            | "registry_failed"
    );
    let code = match error.code() {
        "reset_requires_stop" => ServiceErrorCode::InvalidState,
        "invalid_input" => ServiceErrorCode::InvalidRequest,
        "secure_store_unavailable"
        | "secure_store_failed"
        | "channel_not_started"
        | "channel_not_listening"
        | "channel_thread_failed"
        | "listener_bind_failed"
        | "channel_open_failed"
        | "channel_busy"
        | "registry_failed"
        | "reset_failed"
        | "host_uuid_corrupt"
        | "host_identity_missing"
        | "exec_not_enabled"
        | "exec_not_connected"
        | "file_not_enabled"
        | "file_not_connected"
        | "drop_not_connected"
        | "drop_capability_missing"
        | "drop_not_supported" => ServiceErrorCode::GuestChannelUnavailable,
        "drop_not_found" => ServiceErrorCode::InvalidState,
        "drop_no_download_mount"
        | "drop_download_mount_read_only"
        | "drop_download_mount_ambiguous"
        | "drop_download_mount_changed"
        | "drop_rejected" => ServiceErrorCode::InvalidRequest,
        // 文件请求级取消/撤销保持 CANCELLED；已派发目标变更结果不确定映射为
        // 不可盲目重试的状态错误，消息仍保留具体 file_* 原因码。
        "file_rejected" if error.message().contains("file_cancelled") => {
            ServiceErrorCode::Cancelled
        }
        "file_rejected" if error.message().contains("file_outcome_unknown") => {
            ServiceErrorCode::InvalidState
        }
        // 执行面/文件面的拒绝保持“请求被拒”的语义：消息里带着具体原因码。
        "exec_rejected" | "file_rejected" => ServiceErrorCode::InvalidRequest,
        _ => ServiceErrorCode::GuestPairingFailed,
    };
    let mut mapped = ServiceError::new(code, format!("{}（{}）", error.message(), error.code()));
    if let Some(hint) = error.hint() {
        mapped = mapped.with_hint(hint.to_owned());
    }
    mapped.retryable(retryable)
}

/// 按来宾家族生成安装与首次配对引导。
///
/// 内容只描述本版本真的能做的事：安装介质与真实来宾链路缺席时，相关步骤
/// 标注为"本版本不提供/未验证"，而不是给出一条无法执行的命令。
fn bootstrap_for(family: GuestFamily) -> GuestBootstrap {
    let mut steps = vec![
        GuestBootstrapStep {
            title: "安装 TaoVM Tools".to_owned(),
            detail: "安装包由安装流程提供；当前快照不内置安装介质。".to_owned(),
            state: GuestStepState::Unavailable,
        },
        GuestBootstrapStep {
            title: "在来宾中启动 Tools 并选择配对".to_owned(),
            detail: "不需要 SSH；Tools 主动连接宿主回环地址。".to_owned(),
            state: GuestStepState::Unverified,
        },
        GuestBootstrapStep {
            title: "输入一次性配对码并确认身份".to_owned(),
            detail: "配对码只在本窗口有效、成功后作废；确认后登记来宾 UUID 与证书指纹。".to_owned(),
            state: GuestStepState::NeedsUser,
        },
        GuestBootstrapStep {
            title: "协商能力并连接".to_owned(),
            detail: "本版本协商配对、连接状态、心跳、撤销与纯文本剪贴板；图片与文件传输尚未接入。"
                .to_owned(),
            state: GuestStepState::Ready,
        },
    ];
    if family == GuestFamily::Macos {
        steps.push(GuestBootstrapStep {
            title: "完成 macOS 首次登录与系统授权".to_owned(),
            detail: "系统密码、Apple 许可与辅助功能授权由你完成；TCC/Accessibility 尚未验收。"
                .to_owned(),
            state: GuestStepState::Unverified,
        });
    }
    GuestBootstrap { family, steps }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use taovm_domain::{
        CapabilityEntry, CapabilityId, CapabilityReport, CapabilitySource, CapabilityStatus,
        ClientHolder, ClientKind, EngineObservation, EngineState, FirmwareDigests,
        FirmwareSelection, GuestArch, GuestProfile, HostPlatform, MachineName, MachineSpec,
        PortForward, RebindPolicy, RuntimeApiVersion, RuntimeChannel, RuntimeDescriptor, RuntimeId,
        RuntimeKind, RuntimeVersion, Sha256Hex,
    };

    mod remote_login_tests;

    /// 单机仓储：只保存一台测试机器，按需返回。
    struct OneMachine {
        machine: Mutex<Option<Machine>>,
    }

    impl MachineRepository for OneMachine {
        fn load_all(&self) -> Result<crate::ports::LoadedMachines, crate::ports::StoreError> {
            Ok(crate::ports::LoadedMachines {
                machines: self
                    .machine
                    .lock()
                    .unwrap()
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>(),
                issues: Vec::new(),
            })
        }

        fn load(&self, id: MachineId) -> Result<Option<Machine>, crate::ports::StoreError> {
            Ok(self
                .machine
                .lock()
                .unwrap()
                .as_ref()
                .filter(|machine| machine.id() == id)
                .cloned())
        }

        fn insert(
            &self,
            machine: &Machine,
            _cancel: &crate::CancelToken,
        ) -> Result<(), crate::ports::StoreError> {
            *self.machine.lock().unwrap() = Some(machine.clone());
            Ok(())
        }

        fn save(
            &self,
            machine: &Machine,
            _expected_revision: u64,
            _cancel: &crate::CancelToken,
        ) -> Result<u64, crate::ports::StoreError> {
            *self.machine.lock().unwrap() = Some(machine.clone());
            Ok(machine.revision())
        }
    }

    /// 记录调用的宿主端口；返回值由用例控制。
    #[derive(Default)]
    struct RecordingHost {
        remote: Mutex<Option<remote_login_tests::State>>,
        calls: Mutex<Vec<&'static str>>,
        status: Mutex<GuestChannelStatus>,
        start_error: Mutex<Option<GuestChannelError>>,
        pairing_error: Mutex<Option<GuestChannelError>>,
        revoke_error: Mutex<Option<GuestChannelError>>,
        revoke_already: Mutex<bool>,
        reset_error: Mutex<Option<GuestChannelError>>,
        stop_error: Mutex<Option<GuestChannelError>>,
        /// 模拟“检查之后、停止之前”同机新一代通道已替换旧绑定。
        replace_before_stop: Mutex<Option<u64>>,
        /// 每次 `stop_if_generation` 收到的预期代次（按调用顺序）。
        stop_if_generation_calls: Mutex<Vec<u64>>,
        /// 在 `start` 末尾执行的钩子：用于确定性地模拟“端口已绑、终止刚到达”。
        ///
        /// 为什么需要钩子而不是起线程定时：并发交错必须可重现。测试在这里同步
        /// 把发放器置为非授权，就得到“凭据已复制、端口刚绑上、授权已被终止”
        /// 这一唯一要防的顺序，而不用睡将来赌调度。
        after_start: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
        /// 每次启动收到的“需要避开的宿主端口”；用于验证与端口转发互斥。
        avoided_ports: Mutex<Vec<Vec<u16>>>,
        /// 批准/拒绝续接收到的请求标识（按调用顺序）。
        refresh_requests: Mutex<Vec<String>>,
        /// 运行中剪贴板策略更新记录（方向, 图片开关）。
        clipboard_changes: Mutex<Vec<(ClipboardPolicy, bool)>>,
        /// 纯只读状态原语被调用的次数；证明只读快照不走带副作用的旧入口。
        read_only_status_calls: AtomicUsize,
        /// 带 refresh/平台探测副作用的旧状态入口调用次数；只读路径必须保持 0。
        old_status_calls: AtomicUsize,
    }

    impl GuestChannelHost for RecordingHost {
        /// 使用纯内存脚本模拟固定命令；其他测试继续走默认拒绝。
        fn exec_fixed_submit(
            &self,
            _id: MachineId,
            command: RemoteLoginCommand,
            _owner: &str,
        ) -> Result<GuestExecTerminal, GuestChannelError> {
            remote_login_tests::submit(&self.remote, command)
        }

        /// 固定命令的分块只来自内存夹具，不读取真实进程。
        fn exec_read(
            &self,
            _id: MachineId,
            terminal: &str,
            after: u64,
            _max: usize,
        ) -> Result<GuestExecOutput, GuestChannelError> {
            remote_login_tests::read(&self.remote, terminal, after)
        }

        /// 模拟 SSH 关闭后仍可使用普通受限命令。
        fn exec_submit(
            &self,
            _id: MachineId,
            _request: GuestExecRequest,
            _owner: &str,
        ) -> Result<GuestExecTerminal, GuestChannelError> {
            remote_login_tests::ordinary(&self.remote)
        }

        /// 模拟已授权的来宾文件根，拒绝未授权根。
        fn file_read(
            &self,
            _id: MachineId,
            root: &str,
            path: &str,
            offset: u64,
            _max: u32,
            _timeout: Option<u64>,
            _owner: &str,
            _cancel: &CancelToken,
        ) -> Result<GuestFileRead, GuestChannelError> {
            remote_login_tests::file_read(&self.remote, root, path, offset)
        }

        /// 模拟来宾已授权根内的写入，数据只留在测试内存中。
        fn file_write(
            &self,
            _id: MachineId,
            root: &str,
            path: &str,
            data: &[u8],
            _overwrite: bool,
            _sha256: Option<&str>,
            _owner: &str,
            _timeout: Option<u64>,
            _cancel: &CancelToken,
        ) -> Result<GuestFileWriteResult, GuestChannelError> {
            remote_login_tests::file_write(&self.remote, root, path, data)
        }

        fn status(&self, _id: MachineId) -> GuestChannelStatus {
            self.status.lock().unwrap().clone()
        }

        /// 只记录预留调用与避让端口，确保测试不会建立监听或签发授权。
        fn prepare_macos_bootstrap(
            &self,
            _id: MachineId,
            avoided_ports: &[u16],
        ) -> Result<(String, u16), GuestChannelError> {
            self.calls.lock().unwrap().push("prepare_macos_bootstrap");
            self.avoided_ports
                .lock()
                .unwrap()
                .push(avoided_ports.to_vec());
            Ok(("ab".repeat(32), 43210))
        }

        fn start(
            &self,
            _id: MachineId,
            credential: &GuestRunCredential,
        ) -> Result<GuestChannelStatus, GuestChannelError> {
            assert!(credential.generation() > 0);
            self.calls.lock().unwrap().push("start");
            if let Some(error) = self.start_error.lock().unwrap().clone() {
                return Err(error);
            }
            let mut status = self.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.run_generation = Some(credential.generation());
            let snapshot = status.clone();
            drop(status);
            // 端口已绑定后、返回前：让测试模拟终止回调正好在这一刻到达。
            if let Some(hook) = self.after_start.lock().unwrap().as_ref() {
                hook();
            }
            Ok(snapshot)
        }

        fn start_with_clipboard(
            &self,
            id: MachineId,
            credential: &GuestRunCredential,
            _clipboard: ClipboardPolicy,
            avoided_ports: &[u16],
        ) -> Result<GuestChannelStatus, GuestChannelError> {
            // 用例把机器配置里的端口转发转成避让列表；这里只记录，供测试断言。
            self.avoided_ports
                .lock()
                .unwrap()
                .push(avoided_ports.to_vec());
            self.start(id, credential)
        }

        fn clipboard_policy_changed(
            &self,
            _id: MachineId,
            clipboard: ClipboardPolicy,
            images: bool,
        ) -> Result<(), GuestChannelError> {
            self.clipboard_changes
                .lock()
                .unwrap()
                .push((clipboard, images));
            self.calls.lock().unwrap().push("clipboard_policy_changed");
            Ok(())
        }

        fn reset_listener_port(
            &self,
            _id: MachineId,
        ) -> Result<GuestChannelStatus, GuestChannelError> {
            self.calls.lock().unwrap().push("reset_listener_port");
            if let Some(error) = self.reset_error.lock().unwrap().clone() {
                return Err(error);
            }
            let mut status = self.status.lock().unwrap();
            status.listener_port = None;
            status.guest_endpoint = None;
            Ok(status.clone())
        }

        fn approve_refresh(
            &self,
            _id: MachineId,
            request_id: &str,
        ) -> Result<GuestChannelStatus, GuestChannelError> {
            self.calls.lock().unwrap().push("approve_refresh");
            self.refresh_requests
                .lock()
                .unwrap()
                .push(request_id.to_owned());
            let mut status = self.status.lock().unwrap();
            if let Some(request) = status.pending_refresh.as_mut() {
                request.approved = true;
            }
            Ok(status.clone())
        }

        fn reject_refresh(
            &self,
            _id: MachineId,
            request_id: &str,
        ) -> Result<GuestChannelStatus, GuestChannelError> {
            self.calls.lock().unwrap().push("reject_refresh");
            self.refresh_requests
                .lock()
                .unwrap()
                .push(request_id.to_owned());
            let mut status = self.status.lock().unwrap();
            status.pending_refresh = None;
            Ok(status.clone())
        }

        fn restart_refresh(
            &self,
            _id: MachineId,
            request_id: &str,
        ) -> Result<GuestChannelStatus, GuestChannelError> {
            self.calls.lock().unwrap().push("restart_refresh");
            self.refresh_requests
                .lock()
                .unwrap()
                .push(request_id.to_owned());
            let mut status = self.status.lock().unwrap();
            status.pending_refresh = None;
            Ok(status.clone())
        }

        fn begin_pairing(&self, _id: MachineId) -> Result<GuestPairingCode, GuestChannelError> {
            self.calls.lock().unwrap().push("begin_pairing");
            if let Some(error) = self.pairing_error.lock().unwrap().clone() {
                return Err(error);
            }
            let code = GuestPairingCode {
                hex: "ab".repeat(32),
                grouped: "abab-abab".to_owned(),
                expires_in_ms: 180_000,
                attempts_left: 5,
            };
            self.status.lock().unwrap().pairing = Some(GuestPairingWindow {
                expires_in_ms: 180_000,
                attempts_left: 5,
            });
            Ok(code)
        }

        fn cancel_pairing(&self, _id: MachineId) -> Result<(), GuestChannelError> {
            self.calls.lock().unwrap().push("cancel_pairing");
            self.status.lock().unwrap().pairing = None;
            Ok(())
        }

        fn revoke(
            &self,
            _id: MachineId,
            fingerprint: &str,
        ) -> Result<GuestRevokeOutcome, GuestChannelError> {
            self.calls.lock().unwrap().push("revoke");
            assert_eq!(fingerprint.len(), 64);
            if let Some(error) = self.revoke_error.lock().unwrap().clone() {
                return Err(error);
            }
            if *self.revoke_already.lock().unwrap() {
                // 已撤销：不改变任何状态，也不伪装成一次成功移除。
                return Ok(GuestRevokeOutcome::AlreadyRevoked);
            }
            self.status.lock().unwrap().paired_guests.clear();
            Ok(GuestRevokeOutcome::Revoked)
        }

        fn stop(&self, _id: MachineId) -> Result<(), GuestChannelError> {
            self.calls.lock().unwrap().push("stop");
            if let Some(error) = self.stop_error.lock().unwrap().clone() {
                return Err(error);
            }
            *self.status.lock().unwrap() = GuestChannelStatus::default();
            Ok(())
        }

        /// 与真实适配器同义的窄操作：先比较代次，只有仍匹配才停止。
        fn stop_if_generation(
            &self,
            _id: MachineId,
            expected_generation: u64,
        ) -> Result<bool, GuestChannelError> {
            self.stop_if_generation_calls
                .lock()
                .unwrap()
                .push(expected_generation);
            // 先把状态改成并发替换后的样子：这就是要防的“检查后已被替换”。
            if let Some(replacement) = *self.replace_before_stop.lock().unwrap() {
                let mut status = self.status.lock().unwrap();
                status.listening = true;
                status.address = Some("127.0.0.1:50000".to_owned());
                status.run_generation = Some(replacement);
                status.pairing = None;
                status.session = None;
            }
            if let Some(error) = self.stop_error.lock().unwrap().clone() {
                return Err(error);
            }
            let mut status = self.status.lock().unwrap();
            if status.run_generation == Some(expected_generation) {
                *status = GuestChannelStatus::default();
                Ok(true)
            } else {
                // 代次已被替换：新通道保持不动。
                Ok(false)
            }
        }

        fn reset_identity(&self, _id: MachineId) -> Result<GuestChannelStatus, GuestChannelError> {
            self.calls.lock().unwrap().push("reset_identity");
            if let Some(error) = self.reset_error.lock().unwrap().clone() {
                return Err(error);
            }
            let mut status = self.status.lock().unwrap();
            status.paired_guests.clear();
            status.pairing = None;
            Ok(status.clone())
        }

        /// 文本同步状态：记录旧入口被调用，证明只读路径不会误入它。
        fn text_status(&self, _id: MachineId) -> Result<GuestTextStatus, GuestChannelError> {
            self.old_status_calls.fetch_add(1, Ordering::SeqCst);
            Ok(GuestTextStatus::unavailable("not_configured"))
        }

        /// 图片同步状态：记录旧入口被调用。
        fn image_status(&self, _id: MachineId) -> Result<GuestImageStatus, GuestChannelError> {
            self.old_status_calls.fetch_add(1, Ordering::SeqCst);
            Ok(GuestImageStatus::unavailable("not_configured"))
        }

        /// 纯只读文本状态：测试不触达真实剪贴板。
        fn text_status_read_only(
            &self,
            _id: MachineId,
        ) -> Result<GuestTextStatus, GuestChannelError> {
            self.read_only_status_calls.fetch_add(1, Ordering::SeqCst);
            Ok(GuestTextStatus::unavailable("read_only_snapshot"))
        }

        /// 纯只读图片状态：测试不触达真实剪贴板。
        fn image_status_read_only(
            &self,
            _id: MachineId,
        ) -> Result<GuestImageStatus, GuestChannelError> {
            self.read_only_status_calls.fetch_add(1, Ordering::SeqCst);
            Ok(GuestImageStatus::unavailable("read_only_snapshot"))
        }

        /// 纯只读执行面状态：故意报告 connected=true，代次跟随当前通道夹具，
        /// 既验证同代次会被保留，也验证失效/关闭 Tools 时会被统一抑制。
        fn exec_status_read_only(&self, _id: MachineId) -> GuestExecStatus {
            self.read_only_status_calls.fetch_add(1, Ordering::SeqCst);
            let generation = self.status.lock().unwrap().run_generation.or(Some(2));
            GuestExecStatus {
                enabled: true,
                connected: true,
                session_id: Some("00000000-0000-4000-8000-000000000007".to_owned()),
                host_generation: generation,
                taken_over: false,
                live: 1,
                queued: 0,
                terminals: Vec::new(),
                last_error: None,
            }
        }

        /// 纯只读文件面状态：故意报告 connected=true，代次跟随当前通道夹具，
        /// 供同一机器状态/代次与关闭 Tools 的回归核对。
        fn file_status_read_only(&self, _id: MachineId) -> GuestFileStatus {
            self.read_only_status_calls.fetch_add(1, Ordering::SeqCst);
            let generation = self.status.lock().unwrap().run_generation.or(Some(2));
            GuestFileStatus {
                enabled: true,
                connected: true,
                session_id: Some("00000000-0000-4000-8000-000000000007".to_owned()),
                host_generation: generation,
                queued: 0,
                live: 0,
                last_error: None,
            }
        }
    }

    /// 可控的运行凭据端口。每次查询都返回同一预设（真实端口必须稳定：
    /// 一次快照读取不能把下一次启动需要的凭据吃掉）。
    #[derive(Clone)]
    enum Preset {
        Available { generation: u64, secret: [u8; 32] },
        Unavailable { reason: String, hint: String },
        NoSession { reason: String },
    }

    struct FixedCredentials {
        preset: Preset,
        calls: AtomicUsize,
        /// 签发路径被调用的次数；快照刷新只能增加 `calls`。
        issue_calls: AtomicUsize,
    }

    impl FixedCredentials {
        /// 把预设折叠成状态；两种路径共用，区别只在调用计数与是否允许签发。
        fn preset_state(&self) -> GuestRunCredentialState {
            match &self.preset {
                Preset::Available { generation, secret } => GuestRunCredentialState::Available(
                    GuestRunCredential::new(*generation, *secret).unwrap(),
                ),
                Preset::Unavailable { reason, hint } => GuestRunCredentialState::Unavailable {
                    reason: reason.clone(),
                    hint: hint.clone(),
                },
                Preset::NoSession { reason } => GuestRunCredentialState::NoSession {
                    reason: reason.clone(),
                },
            }
        }
    }

    impl GuestRunCredentials for FixedCredentials {
        fn state(&self, _id: MachineId) -> GuestRunCredentialState {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.preset_state()
        }

        fn issue_for_pairing(&self, _id: MachineId) -> GuestRunCredentialState {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.issue_calls.fetch_add(1, Ordering::SeqCst);
            self.preset_state()
        }
    }

    /// 测试用确定摘要，避免依赖真实固件。
    fn digest(seed: &str) -> Sha256Hex {
        let byte = seed.bytes().fold(0u8, |acc, value| acc.wrapping_add(value));
        Sha256Hex::parse(&format!("{byte:02x}").repeat(32)).unwrap()
    }

    /// 已校验的运行时描述；测试不引入真实运行时包。
    fn descriptor() -> RuntimeDescriptor {
        RuntimeDescriptor {
            id: RuntimeId::new_v4(),
            kind: RuntimeKind::Stambha,
            version: RuntimeVersion::parse("preview.3").unwrap(),
            build: "c3f40085".to_owned(),
            api: RuntimeApiVersion::parse("0.1.0").unwrap(),
            channel: RuntimeChannel::Alpha,
            manifest_sha256: digest("manifest"),
            install_rel: "stambha/preview.3".to_owned(),
            verified: true,
            registered_at: Timestamp::from_millis(1),
        }
    }

    /// 测试用固件摘要（合成值）。
    fn digests() -> FirmwareDigests {
        FirmwareDigests {
            edk2_code: digest("edk2"),
            edk2_vars: Some(digest("vars")),
            boot_efi: Some(digest("efi")),
        }
    }

    /// 带引擎来源的可用能力报告；没有来源的报告不能解锁启动。
    fn capable_report() -> CapabilityReport {
        CapabilityReport::from_engine(
            CapabilitySource::new("stub-engine", "0.0.0").unwrap(),
            vec![CapabilityEntry {
                id: CapabilityId::MachineStart,
                status: CapabilityStatus::available("stub engine start verified in test").unwrap(),
            }],
        )
        .unwrap()
    }

    /// 测试配置：Linux ARM64 来宾。
    fn spec() -> MachineSpec {
        MachineSpec::new(
            MachineName::parse("来宾互通").unwrap(),
            GuestProfile::new(GuestFamily::Linux, GuestArch::Aarch64),
        )
    }

    /// 桌面入口持有者。
    fn desktop() -> ClientHolder {
        ClientHolder::new(ClientKind::Desktop, "测试").unwrap()
    }

    /// 走真实领域用例造一台“已确认运行”的机器。
    ///
    /// 不直接构造字段，也不使用测试专用捷径：前置条件测试验证的必须是
    /// 产品路径确实能到达的状态。
    fn running_machine() -> Machine {
        running_machine_with(spec())
    }

    /// 构造“已确认运行”的机器；配置由调用方给，用于验证配置开关。
    fn running_machine_with(spec: MachineSpec) -> Machine {
        let mut machine = Machine::create(
            MachineId::new_v4(),
            spec,
            HostPlatform::WindowsX64,
            Timestamp::from_millis(1),
        )
        .unwrap();
        machine
            .bind_runtime(
                &descriptor(),
                FirmwareSelection::RuntimeDefault,
                digests(),
                RebindPolicy::refuse(),
                Timestamp::from_millis(2),
            )
            .unwrap();
        machine
            .set_capabilities(capable_report(), Timestamp::from_millis(3))
            .unwrap();
        let plan = machine
            .begin_start(desktop(), machine.revision(), Timestamp::from_millis(4))
            .unwrap();
        let observation = EngineObservation::from_engine(
            EngineState::Running,
            plan.generation,
            "stub-engine 0.0.0",
        );
        machine
            .confirm_running(&observation, Timestamp::from_millis(5))
            .unwrap();
        machine
    }

    /// 已创建但从未运行的机器。
    fn stopped_machine() -> Machine {
        Machine::create(
            MachineId::new_v4(),
            spec(),
            HostPlatform::WindowsX64,
            Timestamp::from_millis(1),
        )
        .unwrap()
    }

    /// 组装用例：一台机器、一个记录型宿主与一个凭据端口。
    fn service(
        machine: Machine,
        preset: Preset,
    ) -> (
        GuestInteropService,
        Arc<OneMachine>,
        Arc<RecordingHost>,
        Arc<FixedCredentials>,
    ) {
        let store = Arc::new(OneMachine {
            machine: Mutex::new(Some(machine)),
        });
        let host = Arc::new(RecordingHost::default());
        let credentials = Arc::new(FixedCredentials {
            preset,
            calls: AtomicUsize::new(0),
            issue_calls: AtomicUsize::new(0),
        });
        let service = GuestInteropService::new(store.clone(), host.clone(), credentials.clone());
        (service, store, host, credentials)
    }

    /// 已终止（引擎已 `terminate`）的代次：发放器不再返回可用凭据。
    fn terminated() -> Preset {
        Preset::Unavailable {
            reason: "引擎已确认该运行代次结束".to_owned(),
            hint: "重新启动虚拟机并等待引擎确认".to_owned(),
        }
    }

    /// 可用凭据；代次来自运行会话。
    ///
    /// 必须与 `running_machine()` 的会话代次一致：真实端口（`ManagerRunCredentials`）
    /// 只会返回同代次的秘密，而快照会用“通道绑定代次 == 当前会话代次”判断
    /// 旧通道是否失效。夹具若随便给一个代次，就会把新启动的通道当成过期。
    fn available() -> Preset {
        Preset::Available {
            generation: 1,
            secret: [4u8; 32],
        }
    }

    /// 只有启用 Tools 且使用 NAT 的目标才能预留；准备过程不能发证或配对。
    #[test]
    fn macos_tools_prepare_requires_enabled_nat_and_no_pairing() {
        let mac = MachineSpec::new(
            MachineName::parse("mac fixture").unwrap(),
            GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
        )
        .with_memory_mib(16_384)
        .with_guest_tools(true);
        for (candidate, allowed) in [
            (mac.clone(), true),
            (mac.clone().with_guest_tools(false), false),
            (
                mac.with_network(taovm_domain::NetworkMode::Disconnected),
                false,
            ),
        ] {
            let machine = Machine::create(
                MachineId::new_v4(),
                candidate,
                HostPlatform::WindowsX64,
                Timestamp::from_millis(1),
            )
            .unwrap();
            let id = machine.id();
            let (interop, _, host, credentials) = service(machine, available());
            assert_eq!(interop.prepare_macos_bootstrap(id).is_ok(), allowed);
            assert_eq!(!host.calls.lock().unwrap().is_empty(), allowed);
            assert_eq!(credentials.issue_calls.load(Ordering::SeqCst), 0);
        }
    }

    /// 配置保存后应用用例必须把机器当前方向与图片开关传给运行通道。
    #[test]
    fn clipboard_policy_change_forwards_machine_spec() {
        let mut spec = spec();
        spec.clipboard = ClipboardPolicy::GuestToHost;
        spec.clipboard_images = true;
        let machine = running_machine_with(spec);
        let id = machine.id();
        let (service, _, host, _) = service(machine, available());
        service.clipboard_policy_changed(id).unwrap();
        assert_eq!(
            *host.clipboard_changes.lock().unwrap(),
            vec![(ClipboardPolicy::GuestToHost, true)]
        );
    }

    #[test]
    fn stopped_machine_reports_explicit_blocker() {
        let machine = stopped_machine();
        let id = machine.id();
        let (service, _, host, _) = service(machine, available());
        let snapshot = service.snapshot(id).unwrap();
        assert_eq!(snapshot.lifecycle, LifecycleState::Stopped);
        assert!(!snapshot.can_begin_pairing);
        assert_eq!(
            snapshot.blockers[0].code,
            GuestBlockerCode::MachineNotRunning
        );
        // 关机只有一个原因：不再额外报一条“没有运行会话”。
        assert_eq!(snapshot.blockers.len(), 1, "{:?}", snapshot.blockers);
        assert!(
            !snapshot
                .blockers
                .iter()
                .any(|blocker| blocker.code == GuestBlockerCode::NoRunSession)
        );
        // 一句话告诉用户先启动或先安装。
        assert!(snapshot.blockers[0].hint.contains("启动"));
        assert!(snapshot.blockers[0].hint.contains("安装"));
        let error = service.begin_pairing(id).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::GuestNotRunning);
        assert!(
            host.calls.lock().unwrap().is_empty(),
            "a stopped machine must not reach the host adapter"
        );
    }

    /// 真实管理器在关机时给“无会话”凭据；这一条不能与“先启动”重复。
    #[test]
    fn stopped_machine_does_not_repeat_the_no_session_cause() {
        let machine = stopped_machine();
        let id = machine.id();
        let (service, _, _, _) = service(
            machine,
            Preset::NoSession {
                reason: "虚拟机当前是已关机".to_owned(),
            },
        );
        let snapshot = service.snapshot(id).unwrap();
        assert_eq!(snapshot.blockers.len(), 1, "{:?}", snapshot.blockers);
        assert_eq!(
            snapshot.blockers[0].code,
            GuestBlockerCode::MachineNotRunning
        );
    }

    /// 普通文案不得再声称“剪贴板后续接入”，也不得把关机原因码写进说明。
    #[test]
    fn interop_copy_matches_the_negotiated_text_capability() {
        let machine = stopped_machine();
        let id = machine.id();
        let (service, _, _, _) = service(machine, available());
        let snapshot = service.snapshot(id).unwrap();
        assert!(
            snapshot
                .notes
                .iter()
                .all(|note| !note.contains("在后续阶段接入") && !note.contains("当前只协商")),
            "stale capability copy: {:?}",
            snapshot.notes
        );
        assert!(
            snapshot
                .notes
                .iter()
                .any(|note| note.contains("纯文本剪贴板")),
            "text capability must be named: {:?}",
            snapshot.notes
        );
        assert!(
            snapshot
                .notes
                .iter()
                .all(|note| !note.contains("not_running")),
            "raw reason codes must stay out of user copy: {:?}",
            snapshot.notes
        );
        let negotiation = snapshot
            .bootstrap
            .steps
            .iter()
            .find(|step| step.state == GuestStepState::Ready)
            .expect("negotiation step");
        assert!(negotiation.detail.contains("纯文本剪贴板"));
        assert!(!negotiation.detail.contains("在后续阶段接入"));
    }

    /// 首次引导保持“可执行步骤 + 真实状态”，不堆叠开发叙述。
    #[test]
    fn bootstrap_steps_stay_actionable_and_honest() {
        let linux = bootstrap_for(GuestFamily::Linux);
        assert_eq!(linux.steps.len(), 4);
        assert_eq!(linux.steps[0].state, GuestStepState::Unavailable);
        assert_eq!(linux.steps[1].state, GuestStepState::Unverified);
        assert_eq!(linux.steps[2].state, GuestStepState::NeedsUser);
        assert_eq!(linux.steps[3].state, GuestStepState::Ready);
        assert!(!linux.steps.iter().any(|step| step.title.contains("macOS")));
        let macos = bootstrap_for(GuestFamily::Macos);
        assert_eq!(macos.steps.len(), linux.steps.len() + 1);
        assert!(macos.steps.last().is_some_and(
            |step| step.title.contains("macOS") && step.state == GuestStepState::Unverified
        ));
    }

    /// 配置关闭 Tools 时：即使有真实运行会话与运行秘密，也不能开始配对。
    ///
    /// 回归点：互通用例曾经从不读 `spec.guest_tools`，关闭后仍会绑端口。
    #[test]
    fn disabled_guest_tools_block_pairing_even_with_a_credential() {
        let machine = running_machine_with(spec().with_guest_tools(false));
        let id = machine.id();
        let (service, _, host, credentials) = service(machine, available());

        let snapshot = service.snapshot(id).unwrap();
        assert!(!snapshot.can_begin_pairing);
        assert!(
            snapshot
                .blockers
                .iter()
                .any(|blocker| blocker.code == GuestBlockerCode::GuestToolsDisabled),
            "the snapshot must name the disabled switch: {:?}",
            snapshot.blockers
        );
        // 凭据确实可用：阻断必须来自 Tools 开关，而不是缺少运行会话。
        assert!(credentials.calls.load(Ordering::SeqCst) > 0);

        let error = service.begin_pairing(id).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::GuestChannelUnavailable);
        assert!(
            error.hint().is_some_and(|hint| hint.contains("打开 Tools")),
            "hint must point at the switch: {error:?}"
        );
        assert_eq!(
            service.reconnect(id).unwrap_err().code(),
            ServiceErrorCode::GuestChannelUnavailable
        );
        assert!(
            host.calls.lock().unwrap().is_empty(),
            "disabled tools must not bind a listener or start pairing"
        );
    }

    /// 虚拟机停止后，适配器即使还抱着旧监听/旧会话，也只能显示为未连接。
    ///
    /// 回归点：停止虚拟机曾经只停 MachineService，快照原样透传 listening/session。
    #[test]
    fn stopped_machine_never_reports_a_live_channel() {
        let machine = stopped_machine();
        let id = machine.id();
        let (service, _, host, _) = service(
            machine,
            Preset::NoSession {
                reason: "虚拟机没有活动运行会话".to_owned(),
            },
        );
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.run_generation = Some(3);
            status.pairing = Some(GuestPairingWindow {
                expires_in_ms: 60_000,
                attempts_left: 3,
            });
            status.session = Some(GuestConnection {
                session_id: "00000000-0000-4000-8000-000000000003".to_owned(),
                peer_machine_uuid: id.canonical(),
                peer_fingerprint: "ef".repeat(32),
                protocol: "3.0".to_owned(),
                capabilities: vec!["pairing".to_owned()],
                host_generation: 3,
                opened_at: Timestamp::from_millis(200),
                closed_at: None,
                close_reason: None,
                heartbeats: 1,
            });
        }

        let snapshot = service.snapshot(id).unwrap();
        // 服务端不能只“不显示”：旧运行的监听必须被关闭。
        assert_eq!(*host.stop_if_generation_calls.lock().unwrap(), vec![3]);
        assert!(
            !host.calls.lock().unwrap().contains(&"stop"),
            "stale cleanup must not use the instance-wide stop"
        );
        assert!(!snapshot.channel.listening, "no listener for a stopped VM");
        assert!(snapshot.channel.address.is_none());
        assert!(snapshot.channel.session.is_none(), "no live session either");
        assert!(
            snapshot.channel.pairing.is_none(),
            "no pairing window either"
        );
        assert!(snapshot.channel.run_generation.is_none());
        assert!(!snapshot.connected());
        assert!(!snapshot.can_begin_pairing);
    }

    /// Ubuntu Continue+Tools 的端点必须显示固定 guestfwd 别名/端口，且仍标未验证。
    #[test]
    fn ubuntu_tools_snapshot_uses_fixed_guestfwd_endpoint() {
        let spec = MachineSpec::new(
            MachineName::parse("Ubuntu Tools").unwrap(),
            GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64),
        )
        .with_guest_tools(true)
        .with_ubuntu_tools_network(true);
        let machine = running_machine_with(spec);
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, _) = service(machine, available());
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.listener_port = Some(50_000);
            status.guest_endpoint = Some("10.0.2.2:50000".to_owned());
            status.guest_endpoint_verified = true;
            status.run_generation = Some(current);
        }
        let snapshot = service.snapshot(id).unwrap();
        assert_eq!(
            snapshot.channel.guest_endpoint.as_deref(),
            Some(UBUNTU_TOOLS_GUEST_ENDPOINT)
        );
        assert!(
            !snapshot.channel.guest_endpoint_verified,
            "offline generation must not claim the endpoint is measured reachable"
        );
    }

    /// 旧 Ubuntu 记录只有 `guest_tools=true`：不得把 Stambha 的 10.0.2.2 端点
    /// 改写成固定 guestfwd 端点，因为当前未启用受限通道位。
    #[test]
    fn legacy_ubuntu_tools_does_not_overwrite_guest_endpoint() {
        let spec = MachineSpec::new(
            MachineName::parse("旧 Ubuntu Tools").unwrap(),
            GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64),
        )
        .with_guest_tools(true);
        let machine = running_machine_with(spec);
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, _) = service(machine, available());
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.listener_port = Some(50_000);
            status.guest_endpoint = Some("10.0.2.2:50000".to_owned());
            status.run_generation = Some(current);
        }
        let snapshot = service.snapshot(id).unwrap();
        assert_eq!(
            snapshot.channel.guest_endpoint.as_deref(),
            Some("10.0.2.2:50000")
        );
    }

    /// 纯只读快照不得关闭失效通道：只隐藏失效活绑定并报告 stale，不调用
    /// `stop_if_generation`/`stop`；真正带收敛的 `snapshot` 行为保持原样。
    #[test]
    fn snapshot_read_only_reports_stale_binding_without_closing_channel() {
        let machine = running_machine();
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, _) = service(machine, available());
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.run_generation = Some(current + 1);
            status.pairing = Some(GuestPairingWindow {
                expires_in_ms: 60_000,
                attempts_left: 3,
            });
            status.session = Some(GuestConnection {
                session_id: "00000000-0000-4000-8000-000000000006".to_owned(),
                peer_machine_uuid: id.canonical(),
                peer_fingerprint: "cc".repeat(32),
                protocol: "3.0".to_owned(),
                capabilities: vec!["pairing".to_owned()],
                host_generation: current + 1,
                opened_at: Timestamp::from_millis(200),
                closed_at: None,
                close_reason: None,
                heartbeats: 1,
            });
        }

        let snapshot = service.snapshot_read_only(id).unwrap();
        let read_only = service.read_only_status(id).unwrap();
        assert!(
            host.stop_if_generation_calls.lock().unwrap().is_empty(),
            "read-only snapshot must never stop a channel"
        );
        assert!(
            host.calls.lock().unwrap().is_empty(),
            "read-only snapshot must not call any mutating host method"
        );
        assert!(
            host.read_only_status_calls.load(Ordering::SeqCst) >= 4,
            "snapshot/read_only_status must use pure status methods"
        );
        assert_eq!(
            host.old_status_calls.load(Ordering::SeqCst),
            0,
            "read-only snapshots must not use text/image status paths with refresh side effects"
        );
        let remaining = host.status.lock().unwrap().clone();
        assert!(
            remaining.listening,
            "the adapter channel must stay untouched"
        );
        assert_eq!(remaining.run_generation, Some(current + 1));
        assert!(remaining.pairing.is_some());
        assert!(remaining.session.is_some());
        assert!(!snapshot.channel.listening);
        assert!(snapshot.channel.session.is_none());
        assert!(snapshot.channel.pairing.is_none());
        assert!(snapshot.channel.run_generation.is_none());
        assert!(!snapshot.can_begin_pairing);
        assert_eq!(
            snapshot.text.blocker.as_deref(),
            Some("channel_binding_stale")
        );
        assert_eq!(
            snapshot.image.blocker.as_deref(),
            Some("channel_binding_stale")
        );
        assert!(
            snapshot
                .blockers
                .iter()
                .any(|blocker| blocker.code == GuestBlockerCode::ChannelBindingStale),
            "read-only caller must see the stale binding is still present: {:?}",
            snapshot.blockers
        );
        assert!(
            snapshot
                .notes
                .iter()
                .any(|note| note.contains("只读查询不会关闭")),
            "notes must state the read-only guarantee: {:?}",
            snapshot.notes
        );
        assert!(read_only.binding_stale);
        assert!(!read_only.snapshot.connected());
        assert!(
            !read_only.exec.connected,
            "stale binding must suppress exec"
        );
        assert!(
            !read_only.files.connected,
            "stale binding must suppress files"
        );
        assert_eq!(read_only.exec.live, 0);

        // 原入口仍执行收敛，证明拆分没有改变既有生命周期语义。
        let closed = service.snapshot(id).unwrap();
        assert_eq!(
            *host.stop_if_generation_calls.lock().unwrap(),
            vec![current + 1]
        );
        assert!(!closed.channel.listening);
    }

    /// 关闭 Tools 的 Linux 机器：即使适配器仍抱着活的同代次通道并自报
    /// exec/files enabled+connected，只读状态也必须统一为禁用，且不关闭通道、
    /// 不调用带副作用旧状态或平台剪贴板路径。
    #[test]
    fn read_only_status_disabled_tools_suppresses_snapshot_exec_files_without_side_effects() {
        let machine = running_machine_with(spec().with_guest_tools(false));
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, _) = service(machine, available());
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.listener_port = Some(50_000);
            status.guest_endpoint = Some("10.0.2.2:50000".to_owned());
            status.guest_endpoint_verified = true;
            status.pending_refresh = Some(GuestRefreshRequest {
                request_id: "disabled-refresh".to_owned(),
                guest_machine_uuid: id.canonical(),
                guest_fingerprint: "dd".repeat(32),
                host_generation: current,
                requested_at: Timestamp::from_millis(100),
                expires_at: Timestamp::from_millis(200),
                approved: false,
                confirmed: false,
                capabilities: vec!["guest_exec".to_owned()],
                confirmation_code: "redacted".to_owned(),
            });
            status.run_generation = Some(current);
            status.session = Some(GuestConnection {
                session_id: "00000000-0000-4000-8000-000000000004".to_owned(),
                peer_machine_uuid: id.canonical(),
                peer_fingerprint: "dd".repeat(32),
                protocol: "3.0".to_owned(),
                capabilities: vec!["guest_exec".to_owned(), "guest_files".to_owned()],
                host_generation: current,
                opened_at: Timestamp::from_millis(200),
                closed_at: None,
                close_reason: None,
                heartbeats: 1,
            });
        }

        let read_only = service.read_only_status(id).unwrap();
        assert!(!read_only.binding_stale);
        assert!(!read_only.snapshot.connected());
        assert!(!read_only.snapshot.channel.listening);
        assert!(read_only.snapshot.channel.address.is_none());
        assert!(read_only.snapshot.channel.listener_port.is_none());
        assert!(read_only.snapshot.channel.guest_endpoint.is_none());
        assert!(!read_only.snapshot.channel.guest_endpoint_verified);
        assert!(read_only.snapshot.channel.pending_refresh.is_none());
        assert!(read_only.snapshot.channel.session.is_none());
        assert!(!read_only.snapshot.can_begin_pairing);
        assert!(
            read_only
                .snapshot
                .blockers
                .iter()
                .any(|blocker| blocker.code == GuestBlockerCode::GuestToolsDisabled),
            "disabled Tools must carry the stable blocker: {:?}",
            read_only.snapshot.blockers
        );
        assert_eq!(
            read_only.snapshot.text.blocker.as_deref(),
            Some("guest_tools_disabled")
        );
        assert!(!read_only.snapshot.image.ready);
        assert_eq!(
            read_only.snapshot.image.blocker.as_deref(),
            Some("guest_tools_disabled")
        );
        assert!(!read_only.exec.enabled);
        assert!(!read_only.exec.connected);
        assert!(read_only.exec.session_id.is_none());
        assert!(read_only.exec.host_generation.is_none());
        assert_eq!(read_only.exec.live, 0);
        assert_eq!(read_only.exec.queued, 0);
        assert!(!read_only.files.enabled);
        assert!(!read_only.files.connected);
        assert!(read_only.files.session_id.is_none());
        assert!(read_only.files.host_generation.is_none());
        assert_eq!(read_only.files.live, 0);
        assert_eq!(read_only.files.queued, 0);
        assert!(host.calls.lock().unwrap().is_empty());
        assert!(host.stop_if_generation_calls.lock().unwrap().is_empty());
        assert_eq!(host.old_status_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            host.read_only_status_calls.load(Ordering::SeqCst),
            0,
            "disabled Tools must not even query adapter status planes"
        );
        let remaining = host.status.lock().unwrap().clone();
        assert!(
            remaining.listening,
            "disabled view must not close the channel"
        );
        assert_eq!(remaining.run_generation, Some(current));
        assert!(remaining.session.is_some());
    }

    /// 顶层与 exec/files 使用同一当前代次：同代次有效会话保留连接；一旦
    /// 绑定换成旧代次，三个平面同时抑制且不触发关闭/旧状态副作用。
    #[test]
    fn read_only_status_aligns_exec_files_with_top_level_generation() {
        let machine = running_machine();
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, _) = service(machine, available());
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.run_generation = Some(current);
            status.session = Some(GuestConnection {
                session_id: "00000000-0000-4000-8000-000000000005".to_owned(),
                peer_machine_uuid: id.canonical(),
                peer_fingerprint: "ee".repeat(32),
                protocol: "3.0".to_owned(),
                capabilities: vec!["guest_exec".to_owned(), "guest_files".to_owned()],
                host_generation: current,
                opened_at: Timestamp::from_millis(200),
                closed_at: None,
                close_reason: None,
                heartbeats: 1,
            });
        }

        let current_view = service.read_only_status(id).unwrap();
        assert!(!current_view.binding_stale);
        assert!(current_view.snapshot.connected());
        assert_eq!(current_view.snapshot.channel.run_generation, Some(current));
        assert!(current_view.exec.enabled);
        assert!(current_view.exec.connected);
        assert_eq!(current_view.exec.host_generation, Some(current));
        assert_eq!(current_view.exec.live, 1);
        assert!(current_view.files.enabled);
        assert!(current_view.files.connected);
        assert_eq!(current_view.files.host_generation, Some(current));

        {
            let mut status = host.status.lock().unwrap();
            status.run_generation = Some(current + 1);
            if let Some(session) = status.session.as_mut() {
                session.host_generation = current + 1;
            }
        }
        let stale_view = service.read_only_status(id).unwrap();
        assert!(stale_view.binding_stale);
        assert!(!stale_view.snapshot.connected());
        assert!(!stale_view.exec.connected);
        assert_eq!(stale_view.exec.live, 0);
        assert!(stale_view.exec.session_id.is_none());
        assert!(stale_view.exec.host_generation.is_none());
        assert!(!stale_view.files.connected);
        assert!(stale_view.files.session_id.is_none());
        assert!(stale_view.files.host_generation.is_none());
        assert!(host.calls.lock().unwrap().is_empty());
        assert!(host.stop_if_generation_calls.lock().unwrap().is_empty());
        assert_eq!(host.old_status_calls.load(Ordering::SeqCst), 0);
    }

    /// `stop → start` 后本进程仍抱着上一代（g1）通道：快照必须关闭它。
    ///
    /// 回归点：快照只在未运行时抑制，不校验 `run_generation`，旧监听会继续
    /// 接受旧秘密，界面也会在两代之间反复刷新。
    #[test]
    fn snapshot_closes_a_channel_bound_to_an_older_run() {
        let machine = running_machine();
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, _) = service(machine, available());
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.run_generation = Some(current + 1);
            status.pairing = Some(GuestPairingWindow {
                expires_in_ms: 60_000,
                attempts_left: 3,
            });
            status.session = Some(GuestConnection {
                session_id: "00000000-0000-4000-8000-000000000004".to_owned(),
                peer_machine_uuid: id.canonical(),
                peer_fingerprint: "aa".repeat(32),
                protocol: "3.0".to_owned(),
                capabilities: vec!["pairing".to_owned()],
                host_generation: current + 1,
                opened_at: Timestamp::from_millis(200),
                closed_at: None,
                close_reason: None,
                heartbeats: 1,
            });
        }

        let snapshot = service.snapshot(id).unwrap();
        assert_eq!(
            *host.stop_if_generation_calls.lock().unwrap(),
            vec![current + 1],
            "the stale cleanup must target the generation it read"
        );
        assert!(
            !host.calls.lock().unwrap().contains(&"stop"),
            "instance-wide stop must not be used for stale cleanup"
        );
        assert!(!snapshot.channel.listening);
        assert!(snapshot.channel.session.is_none());
        assert!(
            snapshot.channel.pairing.is_none(),
            "an old pairing window must not leak into the current run"
        );
        assert!(snapshot.channel.run_generation.is_none());
        // 旧通道已关掉，当前运行没有阻断，也不会有反复刷新的依据。
        assert!(snapshot.can_begin_pairing);
    }

    /// 同机同代次的通道是新通道：不能被旧代次检查误关。
    #[test]
    fn snapshot_keeps_a_channel_bound_to_the_current_run() {
        let machine = running_machine();
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, _) = service(machine, available());
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.run_generation = Some(current);
        }

        let snapshot = service.snapshot(id).unwrap();
        assert!(
            host.calls.lock().unwrap().is_empty(),
            "a channel bound to the current run must not be closed"
        );
        assert!(snapshot.channel.listening);
        assert_eq!(snapshot.channel.run_generation, Some(current));
    }

    /// 端口返回别的代次：启动前就拒绝，不绑定注定失效的通道。
    #[test]
    fn credential_from_another_generation_is_rejected_before_start() {
        let machine = running_machine();
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, _) = service(
            machine,
            Preset::Available {
                generation: current + 1,
                secret: [9u8; 32],
            },
        );
        let error = service.begin_pairing(id).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::GuestChannelUnavailable);
        assert!(
            error.hint().is_some_and(|hint| hint.contains("旧代次")),
            "hint must explain why an old credential cannot be used: {error:?}"
        );
        assert!(
            host.calls.lock().unwrap().is_empty(),
            "a mismatched credential must not bind a listener"
        );
    }

    /// 旧通道关不掉（另一个进程持有）时：仍要让快照收敛，不暴露旧码与旧会话。
    #[test]
    fn unclosable_stale_channel_is_reported_without_leaking_its_facts() {
        let machine = running_machine();
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, _) = service(machine, available());
        *host.stop_error.lock().unwrap() = Some(
            GuestChannelError::new("channel_busy", "通道被另一个实例持有")
                .with_hint("先停止那个通道"),
        );
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.pairing = Some(GuestPairingWindow {
                expires_in_ms: 60_000,
                attempts_left: 3,
            });
            status.run_generation = Some(current + 1);
            status.session = Some(GuestConnection {
                session_id: "00000000-0000-4000-8000-000000000005".to_owned(),
                peer_machine_uuid: id.canonical(),
                peer_fingerprint: "bb".repeat(32),
                protocol: "3.0".to_owned(),
                capabilities: vec!["pairing".to_owned()],
                host_generation: current + 1,
                opened_at: Timestamp::from_millis(200),
                closed_at: None,
                close_reason: None,
                heartbeats: 1,
            });
        }

        let snapshot = service.snapshot(id).unwrap();
        assert_eq!(
            *host.stop_if_generation_calls.lock().unwrap(),
            vec![current + 1]
        );
        assert!(!snapshot.channel.listening);
        assert!(snapshot.channel.session.is_none());
        assert!(
            snapshot.channel.pairing.is_none(),
            "the stale pairing window must never be shown"
        );
        assert!(
            snapshot.channel.run_generation.is_none(),
            "no generation left for the UI to keep refreshing on"
        );
        assert!(!snapshot.can_begin_pairing);
        assert!(
            snapshot
                .blockers
                .iter()
                .any(|blocker| blocker.code == GuestBlockerCode::ChannelBindingStale),
            "the user must see that the old channel is still held: {:?}",
            snapshot.blockers
        );
        assert!(
            snapshot
                .notes
                .iter()
                .any(|note| note.contains("另一个进程")),
            "notes must explain where the old listener lives: {:?}",
            snapshot.notes
        );
    }

    /// 读到旧代次后、停止前已被新一代替换：放弃停止，不能误关新通道。
    ///
    /// 回归点：`status`（g1）与 `stop` 之间如果有一次 `start`（g2），不带代次的
    /// 停止会把新通道一起关掉。窄操作必须在同一把锁里比较代次后再停。
    #[test]
    fn stale_cleanup_never_closes_a_channel_replaced_after_the_check() {
        let machine = running_machine();
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, _) = service(machine, available());
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.run_generation = Some(current + 1);
            status.pairing = Some(GuestPairingWindow {
                expires_in_ms: 60_000,
                attempts_left: 3,
            });
        }
        // 模拟并发：比较之前，同机新一代（当前代次）已经替换了旧绑定。
        *host.replace_before_stop.lock().unwrap() = Some(current);

        let snapshot = service.snapshot(id).unwrap();
        // 仍按读到的旧代次发起停止，但适配器比较后拒绝。
        assert_eq!(
            *host.stop_if_generation_calls.lock().unwrap(),
            vec![current + 1]
        );
        // 新通道未被关闭，也没有被旧事实覆盖。
        assert!(snapshot.channel.listening);
        assert_eq!(snapshot.channel.run_generation, Some(current));
        assert!(
            !snapshot
                .blockers
                .iter()
                .any(|blocker| blocker.code == GuestBlockerCode::ChannelBindingStale),
            "a surviving new channel must not be reported as a stale leftover"
        );
        // 实例级 stop 不得被用来清理旧代次。
        assert!(!host.calls.lock().unwrap().contains(&"stop"));
    }

    /// 生命周期收敛：不打开互通页也能按代次关掉旧监听（P10d 能力保留）。
    ///
    /// 为什么需要这条用例：快照只在用户打开互通页时被调用；启动/停止/观察/恢复
    /// 与重开走的是 `reconcile_run`，它必须自己关掉指定代次，且只用
    /// `stop_if_generation`，不能用实例级 `stop`。
    #[test]
    fn reconcile_run_closes_a_stale_channel_without_the_ui() {
        let machine = running_machine();
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, _) = service(machine, available());
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.run_generation = Some(current + 1);
        }

        let reconciled = service.reconcile_run(id).unwrap();
        assert_eq!(reconciled.closed_generation, Some(current + 1));
        assert!(!reconciled.unclosed_stale);
        assert_eq!(
            *host.stop_if_generation_calls.lock().unwrap(),
            vec![current + 1]
        );
        assert!(
            !host.calls.lock().unwrap().contains(&"stop"),
            "lifecycle cleanup must not use the instance-wide stop"
        );
    }

    /// 同代次的监听是新的，不能被生命周期收敛误关。
    #[test]
    fn reconcile_run_keeps_a_channel_bound_to_the_current_run() {
        let machine = running_machine();
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, _) = service(machine, available());
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.run_generation = Some(current);
        }

        let reconciled = service.reconcile_run(id).unwrap();
        assert_eq!(reconciled, GuestRunReconciliation::default());
        assert!(
            host.stop_if_generation_calls.lock().unwrap().is_empty(),
            "the current run's channel must stay open"
        );
    }

    /// 停机后的旧秘密不能被当成当前授权：收敛要如实报告它已不属于当前运行。
    #[test]
    fn reconcile_run_reports_the_secret_of_a_stopped_run_as_stale() {
        let machine = stopped_machine();
        let id = machine.id();
        let (service, _, host, _) = service(
            machine,
            Preset::Available {
                generation: 3,
                secret: [9u8; 32],
            },
        );
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.run_generation = Some(3);
        }

        let reconciled = service.reconcile_run(id).unwrap();
        assert_eq!(reconciled.stale_generation, Some(3));
        assert_eq!(reconciled.closed_generation, Some(3));
        assert!(!reconciled.unclosed_stale);
    }

    /// 引擎确认某代次终止时，直接关闭该代次的监听（异步退出路径）。
    ///
    /// 这条路径不能等下一次快照：来宾自然关机或引擎崩溃时没有用户动作，旧监听
    /// 会带着本次运行的秘密继续接受已配对来宾。前置条件是引擎已经 `terminate`
    /// 过该代次（喂的端口状态就是“已不可用”），否则本用例拒绝只关端口。
    #[test]
    fn run_terminated_closes_only_the_generation_the_engine_confirmed() {
        let machine = running_machine();
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, _) = service(machine, terminated());
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.run_generation = Some(current);
        }

        // 不是这一代：什么都不动（同机新一代不能被旧终态误关）。
        let other = service.run_terminated(id, current + 5).unwrap();
        assert_eq!(other, GuestRunReconciliation::default());
        assert!(host.status.lock().unwrap().listening);

        let terminated = service.run_terminated(id, current).unwrap();
        assert_eq!(terminated.closed_generation, Some(current));
        assert!(!terminated.unclosed_stale);
        assert!(!host.status.lock().unwrap().listening);
    }

    /// 授权仍然有效时，`run_terminated` 不得只关端口：先终止授权，再关通道。
    ///
    /// 回归点：只关监听会让“秘密还在、端口没了”变成假收敛，下一次
    /// `begin_pairing` 会重新绑同一代次并拿到同一个秘密。
    #[test]
    fn run_terminated_refuses_a_generation_that_is_still_authorized() {
        let machine = running_machine();
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, _) = service(machine, available());
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.run_generation = Some(current);
        }

        let error = service.run_terminated(id, current).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
        assert!(
            error.hint().is_some_and(|hint| hint.contains("terminate")),
            "the hint must name the authoritative call: {error:?}"
        );
        assert!(
            host.status.lock().unwrap().listening,
            "a still-authorized channel must not be closed by the terminal path"
        );
    }

    /// 终态关闭失败时必须报错：旧监听仍可能接受旧来宾，不能假称已失效。
    #[test]
    fn run_terminated_reports_a_listener_it_cannot_close() {
        let machine = running_machine();
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, _) = service(machine, terminated());
        *host.stop_error.lock().unwrap() = Some(GuestChannelError::new(
            "channel_busy",
            "这台虚拟机的通道正被另一个实例占用",
        ));
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.run_generation = Some(current);
        }

        let error = service.run_terminated(id, current).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::GuestChannelUnavailable);
        assert!(error.message().contains("channel_busy"));
    }

    /// 同一启动代次结束后不能被重新声明为存活。
    ///
    /// 顺序是监督线程的真实顺序：`runtime.start` 还在返回路上，来宾已经关机/崩溃，
    /// 终态通知先把 `terminate(g)` 送进发放器。迟到的 `confirm_live(g)` 必须被拒绝，
    /// 否则仓储写成 Running 后又能给已死的运行签发秘密、绑回环监听。
    #[test]
    fn a_terminated_generation_cannot_be_declared_live_again() {
        let source = CountingSource::new();
        let issuer = RunSecretIssuer::new(source.clone());
        let machine = MachineId::new_v4();

        issuer.confirm_live(machine, 4).unwrap();
        let first = secret_of(issuer.issue_for_pairing(machine));
        issuer.terminate(machine, 4);

        let error = issuer
            .confirm_live(machine, 4)
            .expect_err("a terminated generation must not be resurrected");
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
        assert!(matches!(
            issuer.state(machine),
            GuestRunCredentialState::Unavailable { .. }
        ));
        assert!(matches!(
            issuer.issue_for_pairing(machine),
            GuestRunCredentialState::Unavailable { .. }
        ));
        // 复活路径不能生成新秘密（同一代次只签发一次）。
        assert_eq!(source.calls.load(Ordering::SeqCst), 1);

        // 真实的新代次仍然可以确认并拿到不同的秘密。
        issuer.confirm_live(machine, 5).unwrap();
        assert!(matches!(
            issuer.state(machine),
            GuestRunCredentialState::ReadyToIssue { generation: 5 }
        ));
        assert_ne!(secret_of(issuer.issue_for_pairing(machine)), first);
    }

    /// 前一轮的死会话通知先到（无需先确认过），同一代次仍然不得进入可用状态。
    #[test]
    fn a_dead_session_notification_before_the_start_confirmation_keeps_pairing_blocked() {
        let source = CountingSource::new();
        let issuer = RunSecretIssuer::new(source);
        let machine = MachineId::new_v4();

        // 上一轮的会话在本次启动确认之前就结束了。
        issuer.terminate(machine, 7);
        assert!(issuer.confirm_live(machine, 7).is_err());
        assert!(matches!(
            issuer.state(machine),
            GuestRunCredentialState::Unavailable { .. }
        ));
        // 迟到的更低代次同样拒绝（水位只增不减）。
        assert!(issuer.confirm_live(machine, 6).is_err());

        // 真实的新代次：可以确认，并且不会被旧代次的迟到确认降级。
        issuer.confirm_live(machine, 8).unwrap();
        let secret = secret_of(issuer.issue_for_pairing(machine));
        assert!(issuer.confirm_live(machine, 7).is_err());
        assert_eq!(secret_of(issuer.state(machine)), secret);
        assert_eq!(issuer.live_generation(machine), Some(8));
    }

    /// 确定性交错：端口刚绑上、授权已被终止 → 必须自己关掉刚绑的那一代。
    ///
    /// 为什么不能只靠终止回调：回调关的是“当时存在的通道”，而这条监听是在
    /// 回调之后才建立的，`stop_if_generation` 会落空，于是已死的运行拿到了
    /// 回环监听与配对窗口。这里用宿主钩子把终止排在“绑完端口、返回之前”，
    /// 不依赖线程调度，因此每次都能复现同一个交错。
    #[test]
    fn begin_pairing_closes_a_listener_bound_during_termination() {
        let machine = running_machine();
        let id = machine.id();
        let generation = machine.session().unwrap().generation();
        let issuer = Arc::new(RunSecretIssuer::new(CountingSource::new()));
        issuer.confirm_live(id, generation).unwrap();
        let host = Arc::new(RecordingHost::default());
        {
            let issuer = issuer.clone();
            *host.after_start.lock().unwrap() =
                Some(Box::new(move || issuer.terminate(id, generation)));
        }
        let store = Arc::new(OneMachine {
            machine: Mutex::new(Some(machine)),
        });
        let service = GuestInteropService::new(store, host.clone(), issuer.clone());

        let error = service.begin_pairing(id).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::GuestChannelUnavailable);
        assert!(
            error.hint().is_some_and(|hint| hint.contains("重新启动")),
            "the user needs the next step: {error:?}"
        );
        assert_eq!(
            *host.stop_if_generation_calls.lock().unwrap(),
            vec![generation],
            "the fence must close the generation it just bound"
        );
        {
            let status = host.status.lock().unwrap();
            assert!(!status.listening, "no listener may survive the fence");
            assert!(status.pairing.is_none(), "no pairing window may be opened");
        }
        let snapshot = service.snapshot(id).unwrap();
        assert!(!snapshot.can_begin_pairing);
        assert!(!snapshot.channel.listening);
        assert!(
            snapshot
                .blockers
                .iter()
                .any(|blocker| { blocker.code == GuestBlockerCode::RunCredentialUnavailable })
        );
    }

    /// 重连路径也必须做同一道绑定后复核（否则重连会绕过配对入口）。
    #[test]
    fn reconnect_also_drops_a_channel_that_lost_its_authorisation() {
        let machine = running_machine();
        let id = machine.id();
        let generation = machine.session().unwrap().generation();
        let issuer = Arc::new(RunSecretIssuer::new(CountingSource::new()));
        issuer.confirm_live(id, generation).unwrap();
        let host = Arc::new(RecordingHost::default());
        {
            let issuer = issuer.clone();
            *host.after_start.lock().unwrap() =
                Some(Box::new(move || issuer.terminate(id, generation)));
        }
        let store = Arc::new(OneMachine {
            machine: Mutex::new(Some(machine)),
        });
        let service = GuestInteropService::new(store, host.clone(), issuer);

        let error = service.reconnect(id).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::GuestChannelUnavailable);
        assert_eq!(
            *host.stop_if_generation_calls.lock().unwrap(),
            vec![generation]
        );
        assert!(!host.status.lock().unwrap().listening);
    }

    /// 另一个实例持有通道时，停止必须报错，不得返回“已停止”。
    #[test]
    fn channel_busy_on_stop_is_not_reported_as_stopped() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, host, _) = service(machine, available());
        *host.stop_error.lock().unwrap() = Some(
            GuestChannelError::new("channel_busy", "这台虚拟机的通道正被另一个实例占用")
                .with_hint("先停止那个实例的通道，或等它退出后重试"),
        );
        let error = service.stop(id).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::GuestChannelUnavailable);
        assert!(error.message().contains("channel_busy"));
        assert!(
            error.hint().is_some(),
            "the user needs the next step for a foreign channel"
        );
    }

    #[test]
    fn unconfirmed_session_is_a_blocker() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, host, _) = service(machine.clone(), available());
        // 真实聚合只有在被引擎确认后才会进入 Running，所以这里直接验证阻断
        // 规则本身：观测未确认时必须阻断，并且不能触达适配器。
        let (blockers, can_begin) = service.blockers(
            &machine,
            false,
            &GuestRunCredentialState::Available(GuestRunCredential::new(1, [4u8; 32]).unwrap()),
            &GuestChannelStatus::default(),
        );
        assert!(!can_begin);
        assert!(
            blockers
                .iter()
                .any(|blocker| blocker.code == GuestBlockerCode::SessionUnverified)
        );
        assert!(host.calls.lock().unwrap().is_empty());
        assert!(service.snapshot(id).unwrap().observation_confirmed);
    }

    /// 会话未确认时，凭据侧会返回同义的“未确认”；不能因此多报一条。
    #[test]
    fn unconfirmed_session_does_not_repeat_the_credential_cause() {
        let machine = running_machine();
        let (service, _, host, _) = service(machine.clone(), available());
        let credential = GuestRunCredentialState::Unavailable {
            reason: "运行会话尚未被引擎观测确认".to_owned(),
            hint: "在概览页重新观察当前会话；未确认的会话不能作为配对依据".to_owned(),
        };
        let (blockers, can_begin) =
            service.blockers(&machine, false, &credential, &GuestChannelStatus::default());
        assert!(!can_begin);
        assert_eq!(blockers.len(), 1, "{blockers:?}");
        assert_eq!(blockers[0].code, GuestBlockerCode::SessionUnverified);
        assert!(
            !blockers
                .iter()
                .any(|blocker| blocker.code == GuestBlockerCode::RunCredentialUnavailable)
        );
        assert!(host.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn no_run_session_is_a_blocker_even_when_running() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, host, _) = service(
            machine,
            Preset::NoSession {
                reason: "虚拟机没有活动运行会话".to_owned(),
            },
        );
        let credential = GuestRunCredentialState::NoSession {
            reason: "虚拟机没有活动运行会话".to_owned(),
        };
        let (blockers, can_begin) = service.blockers(
            &service.machine(id).unwrap(),
            true,
            &credential,
            &GuestChannelStatus::default(),
        );
        assert!(!can_begin);
        assert!(
            blockers
                .iter()
                .any(|blocker| blocker.code == GuestBlockerCode::NoRunSession)
        );
        let error = service.begin_pairing(id).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::GuestChannelUnavailable);
        assert!(host.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn missing_run_credential_blocks_pairing() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, host, _) = service(
            machine,
            Preset::Unavailable {
                reason: "运行引擎尚未接入".to_owned(),
                hint: "等待引擎提供运行秘密".to_owned(),
            },
        );
        let snapshot = service.snapshot(id).unwrap();
        assert!(!snapshot.can_begin_pairing);
        assert!(
            snapshot
                .blockers
                .iter()
                .any(|blocker| blocker.code == GuestBlockerCode::RunCredentialUnavailable)
        );
        let error = service.begin_pairing(id).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::GuestChannelUnavailable);
        assert!(error.message().contains("运行秘密"));
        assert!(error.hint().is_some_and(|hint| hint.contains("引擎")));
        assert!(host.calls.lock().unwrap().is_empty());
    }

    /// 快照只读：刷新页面不得触达签发路径；只有用户动作才签发一次。
    #[test]
    fn snapshot_never_issues_a_run_secret() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, _, credentials) = service(machine, available());
        let _ = service.snapshot(id).unwrap();
        let _ = service.snapshot(id).unwrap();
        assert_eq!(
            credentials.issue_calls.load(Ordering::SeqCst),
            0,
            "reading a snapshot must not generate a run secret"
        );
        assert!(credentials.calls.load(Ordering::SeqCst) > 0);

        let _ = service.begin_pairing(id).unwrap();
        assert_eq!(credentials.issue_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn begin_pairing_starts_channel_and_returns_one_time_code() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, host, _) = service(machine, available());
        let started = service.begin_pairing(id).unwrap();
        assert_eq!(*host.calls.lock().unwrap(), vec!["start", "begin_pairing"]);
        assert!(started.snapshot.channel.listening);
        assert_eq!(
            started.snapshot.channel.address.as_deref(),
            Some("127.0.0.1:50000")
        );
        assert_eq!(started.snapshot.channel.run_generation, Some(1));
        assert_eq!(
            started.snapshot.channel.pairing,
            Some(GuestPairingWindow {
                expires_in_ms: 180_000,
                attempts_left: 5
            })
        );
        assert_eq!(started.code.hex.len(), 64);
        // 配对码不得出现在 Debug 输出中。
        let rendered = format!("{:?}", started.code);
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains("abab"));
    }

    /// 已确认运行就自动监听：代理不必等用户点“重新连接”。
    #[test]
    fn ensure_listening_starts_channel_for_a_confirmed_run() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, host, _) = service(machine, available());
        let snapshot = service.ensure_listening(id).unwrap();
        assert!(snapshot.channel.listening);
        assert_eq!(*host.calls.lock().unwrap(), vec!["start"]);
        // 已监听时不重复绑定，也不开启配对窗口。
        let again = service.ensure_listening(id).unwrap();
        assert!(again.channel.pairing.is_none());
        assert_eq!(*host.calls.lock().unwrap(), vec!["start"]);
    }

    /// 机器未运行时不自动监听，也不触达适配器。
    #[test]
    fn ensure_listening_does_nothing_for_a_stopped_machine() {
        let machine = stopped_machine();
        let id = machine.id();
        let (service, _, host, _) = service(machine, available());
        let snapshot = service.ensure_listening(id).unwrap();
        assert!(!snapshot.channel.listening);
        assert!(host.calls.lock().unwrap().is_empty());
    }

    /// 固定端口启动必须把已配置的宿主端口转发作为避让列表。
    #[test]
    fn start_receives_configured_host_ports_to_avoid() {
        let mut spec = spec();
        spec.port_forwards = vec![PortForward::new(5555, 22).unwrap()];
        let machine = running_machine_with(spec);
        let id = machine.id();
        let (service, _, host, _) = service(machine, available());
        service.begin_pairing(id).unwrap();
        assert_eq!(
            *host.avoided_ports.lock().unwrap(),
            vec![vec![5555u16]],
            "the channel must avoid the machine's forwarded host ports"
        );
    }

    /// 批准/拒绝续接只携带页面上的请求标识，不自行生成或代批。
    #[test]
    fn refresh_decisions_forward_the_request_id() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, host, _) = service(machine, available());
        host.status.lock().unwrap().pending_refresh = Some(GuestRefreshRequest {
            request_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            guest_machine_uuid: "22222222-2222-4222-8222-222222222222".to_owned(),
            guest_fingerprint: "ab".repeat(32),
            host_generation: 3,
            requested_at: Timestamp::from_millis(10),
            expires_at: Timestamp::from_millis(70_000),
            approved: false,
            confirmed: true,
            capabilities: vec!["pairing".to_owned(), "guest_exec".to_owned()],
            confirmation_code: "123456".to_owned(),
        });
        let snapshot = service
            .approve_refresh(id, "11111111-1111-4111-8111-111111111111")
            .unwrap();
        assert!(
            snapshot
                .channel
                .pending_refresh
                .as_ref()
                .is_some_and(|request| {
                    request.approved
                        && request.capabilities
                            == vec!["pairing".to_owned(), "guest_exec".to_owned()]
                })
        );
        service
            .reject_refresh(id, "11111111-1111-4111-8111-111111111111")
            .unwrap();
        assert_eq!(
            *host.refresh_requests.lock().unwrap(),
            vec![
                "11111111-1111-4111-8111-111111111111".to_owned(),
                "11111111-1111-4111-8111-111111111111".to_owned()
            ]
        );
    }

    /// 重置端口走适配器的显式恢复入口，不删除身份/配对。
    #[test]
    fn reset_channel_port_delegates_to_the_adapter() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, host, _) = service(machine, available());
        host.status.lock().unwrap().listener_port = Some(50000);
        let snapshot = service.reset_channel_port(id).unwrap();
        assert_eq!(snapshot.channel.listener_port, None);
        assert!(host.calls.lock().unwrap().contains(&"reset_listener_port"));
    }

    #[test]
    fn pairing_error_is_classified_and_keeps_protocol_code() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, host, _) = service(machine, available());
        *host.pairing_error.lock().unwrap() = Some(GuestChannelError::new(
            "pairing_failed",
            "配对窗口无法开启：crypto_failure",
        ));
        let error = service.begin_pairing(id).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::GuestPairingFailed);
        assert!(error.message().contains("crypto_failure"));
        assert!(error.is_retryable());
    }

    #[test]
    fn reconnect_restarts_the_stopped_channel() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, host, _) = service(machine, available());
        let snapshot = service.reconnect(id).unwrap();
        assert_eq!(*host.calls.lock().unwrap(), vec!["start"]);
        assert!(snapshot.channel.listening);
        assert!(snapshot.can_begin_pairing);
    }

    #[test]
    fn reset_identity_maps_stop_requirement_to_invalid_state() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, host, _) = service(machine, available());
        *host.reset_error.lock().unwrap() = Some(
            GuestChannelError::new("reset_requires_stop", "通道仍在运行").with_hint("先停止通道"),
        );
        let error = service.reset_identity(id).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
        assert!(error.hint().is_some_and(|hint| hint.contains("停止")));
    }

    /// 测试用随机源：计数并支持失败，验证发放器不生成替身秘密。
    struct CountingSource {
        calls: AtomicUsize,
        fail: AtomicBool,
    }

    impl CountingSource {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                fail: AtomicBool::new(false),
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl RunSecretSource for CountingSource {
        /// 返回与调用序号相关的可识别秘密，便于断言“同一代次只签发一次”。
        fn generate(&self) -> Result<[u8; 32], ServiceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return Err(ServiceError::new(
                    ServiceErrorCode::GuestChannelUnavailable,
                    "随机源不可用",
                ));
            }
            let value = (self.calls.load(Ordering::SeqCst) as u8).max(1);
            Ok([value; 32])
        }
    }

    fn secret_of(state: GuestRunCredentialState) -> [u8; 32] {
        match state {
            GuestRunCredentialState::Available(credential) => credential.expose_secret(),
            other => panic!("expected an available credential, got {other:?}"),
        }
    }

    /// 没有引擎存活事实时，读与签发都要 fail closed，且绝不生成秘密。
    #[test]
    fn run_secret_issuer_fails_closed_without_engine_liveness() {
        let source = CountingSource::new();
        let issuer = RunSecretIssuer::new(source.clone());
        let machine = MachineId::new_v4();

        assert!(matches!(
            issuer.state(machine),
            GuestRunCredentialState::Unavailable { .. }
        ));
        assert!(matches!(
            issuer.issue_for_pairing(machine),
            GuestRunCredentialState::Unavailable { .. }
        ));
        assert_eq!(
            source.calls(),
            0,
            "no secret may be generated without liveness"
        );
        assert!(issuer.live_generation(machine).is_none());
    }

    /// 同一受控存活代次只签发一次；新代次换新秘密；终止后失效。
    #[test]
    fn run_secret_issuer_issues_lazily_once_per_generation() {
        let source = CountingSource::new();
        let issuer = RunSecretIssuer::new(source.clone());
        let machine = MachineId::new_v4();

        issuer.confirm_live(machine, 7).unwrap();
        // 快照路径只读：不得生成秘密。
        assert!(matches!(
            issuer.state(machine),
            GuestRunCredentialState::ReadyToIssue { generation: 7 }
        ));
        assert_eq!(source.calls(), 0);

        let first = secret_of(issuer.issue_for_pairing(machine));
        assert_eq!(first, [1u8; 32]);
        assert_eq!(source.calls(), 1);
        // 重发配对码/同代次重连复用同一秘密。
        assert_eq!(secret_of(issuer.issue_for_pairing(machine)), first);
        assert_eq!(source.calls(), 1);

        // 新代次：旧秘密作废，签发新秘密。
        issuer.confirm_live(machine, 8).unwrap();
        assert!(matches!(
            issuer.state(machine),
            GuestRunCredentialState::ReadyToIssue { generation: 8 }
        ));
        let second = secret_of(issuer.issue_for_pairing(machine));
        assert_ne!(second, first);
        assert_eq!(source.calls(), 2);

        // 终止后不再可用，也不能再签发。
        issuer.terminate(machine, 8);
        assert!(matches!(
            issuer.state(machine),
            GuestRunCredentialState::Unavailable { .. }
        ));
        assert!(matches!(
            issuer.issue_for_pairing(machine),
            GuestRunCredentialState::Unavailable { .. }
        ));
        assert_eq!(source.calls(), 2);
    }

    /// 迟到的旧代次确认与关闭不能降级或抹掉新会话。
    #[test]
    fn stale_liveness_events_do_not_downgrade_the_current_run() {
        let source = CountingSource::new();
        let issuer = RunSecretIssuer::new(source);
        let machine = MachineId::new_v4();

        issuer.confirm_live(machine, 5).unwrap();
        let secret = secret_of(issuer.issue_for_pairing(machine));
        // 旧会话迟到的确认与关闭。
        issuer.confirm_live(machine, 3).unwrap();
        issuer.terminate(machine, 4);
        assert_eq!(issuer.live_generation(machine), Some(5));
        assert_eq!(secret_of(issuer.state(machine)), secret);

        // 只有匹配代次的终止才清除。
        issuer.terminate(machine, 5);
        assert!(issuer.live_generation(machine).is_none());
    }

    /// 随机源失败时保持阻断（ReadyToIssue），不退化为弱随机或固定秘密。
    #[test]
    fn run_secret_source_failure_keeps_pairing_blocked() {
        let source = CountingSource::new();
        let issuer = RunSecretIssuer::new(source.clone());
        let machine = MachineId::new_v4();
        issuer.confirm_live(machine, 2).unwrap();

        source.fail.store(true, Ordering::SeqCst);
        let state = issuer.issue_for_pairing(machine);
        match state {
            GuestRunCredentialState::Unavailable { reason, .. } => {
                assert!(reason.contains("随机源"), "{reason}");
            }
            other => panic!("expected an unavailable state, got {other:?}"),
        }
        assert!(matches!(
            issuer.state(machine),
            GuestRunCredentialState::ReadyToIssue { generation: 2 }
        ));

        source.fail.store(false, Ordering::SeqCst);
        assert_eq!(secret_of(issuer.issue_for_pairing(machine)).len(), 32);
    }

    /// 代次 0 无意义：确认必须拒绝，发放器不会记录它。
    #[test]
    fn run_secret_issuer_rejects_generation_zero() {
        let issuer = RunSecretIssuer::new(CountingSource::new());
        let machine = MachineId::new_v4();
        assert_eq!(
            issuer.confirm_live(machine, 0).unwrap_err().code(),
            ServiceErrorCode::InvalidRequest
        );
        assert!(issuer.live_generation(machine).is_none());
    }

    #[test]
    fn revoke_requires_fingerprint_and_reports_success() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, host, _) = service(machine, available());
        let invalid = service.revoke(id, "not-a-fingerprint").unwrap_err();
        assert_eq!(invalid.code(), ServiceErrorCode::InvalidRequest);
        assert!(host.calls.lock().unwrap().is_empty());

        let fingerprint = "ab".repeat(32);
        let result = service.revoke(id, &fingerprint).unwrap();
        assert_eq!(result.outcome, GuestRevokeOutcome::Revoked);
        assert!(result.snapshot.channel.paired_guests.is_empty());
        assert_eq!(*host.calls.lock().unwrap(), vec!["revoke"]);
    }

    /// 已撤销指纹再次撤销必须返回 no-op，而不是可提示成功的撤销。
    #[test]
    fn revoking_an_already_revoked_fingerprint_is_a_reported_no_op() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, host, _) = service(machine, available());
        *host.revoke_already.lock().unwrap() = true;
        let result = service.revoke(id, &"ab".repeat(32)).unwrap();
        assert_eq!(result.outcome, GuestRevokeOutcome::AlreadyRevoked);
        // 快照仍可读回，但状态没有任何变化。
        assert!(result.snapshot.channel.paired_guests.is_empty());
        assert_eq!(*host.calls.lock().unwrap(), vec!["revoke"]);
    }

    #[test]
    fn snapshot_preserves_capabilities_and_last_error_per_connection() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, host, _) = service(machine, available());
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.paired_guests.push(GuestPairedIdentity {
                machine_uuid: id.canonical(),
                fingerprint: "cd".repeat(32),
                pairing_id: "00000000-0000-4000-8000-000000000001".to_owned(),
                paired_at: Timestamp::from_millis(100),
                protocol: "3.0".to_owned(),
                capabilities: vec!["pairing".to_owned(), "heartbeat".to_owned()],
            });
            status.session = Some(GuestConnection {
                session_id: "00000000-0000-4000-8000-000000000002".to_owned(),
                peer_machine_uuid: id.canonical(),
                peer_fingerprint: "cd".repeat(32),
                protocol: "3.0".to_owned(),
                capabilities: vec!["pairing".to_owned(), "connection_state".to_owned()],
                host_generation: 7,
                opened_at: Timestamp::from_millis(200),
                closed_at: Some(Timestamp::from_millis(300)),
                close_reason: Some("client_closed".to_owned()),
                heartbeats: 3,
            });
            status.last_failure = Some(GuestChannelFailure {
                code: "run_binding_mismatch".to_owned(),
                action: "使用宿主本次启动提供的运行绑定".to_owned(),
                at: Timestamp::from_millis(150),
            });
        }
        let snapshot = service.snapshot(id).unwrap();
        assert!(!snapshot.connected());
        let session = snapshot.channel.session.unwrap();
        assert_eq!(session.capabilities, vec!["pairing", "connection_state"]);
        assert_eq!(session.close_reason.as_deref(), Some("client_closed"));
        assert_eq!(session.heartbeats, 3);
        assert_eq!(
            snapshot.channel.last_failure.unwrap().code,
            "run_binding_mismatch"
        );
        assert_eq!(snapshot.channel.paired_guests[0].protocol, "3.0");
        assert!(
            snapshot
                .bootstrap
                .steps
                .iter()
                .any(|step| step.state == GuestStepState::Unavailable)
        );
        assert!(snapshot.notes.iter().any(|note| note.contains("127.0.0.1")));
    }

    #[test]
    fn macos_bootstrap_adds_system_authorization_step() {
        let bootstrap = bootstrap_for(GuestFamily::Macos);
        assert!(
            bootstrap.steps.iter().any(
                |step| step.title.contains("macOS") && step.state == GuestStepState::Unverified
            )
        );
        let linux = bootstrap_for(GuestFamily::Linux);
        assert!(!linux.steps.iter().any(|step| step.title.contains("macOS")));
    }

    #[test]
    fn credential_debug_is_redacted_and_generation_zero_is_rejected() {
        let credential = GuestRunCredential::new(3, [0x42u8; 32]).unwrap();
        let rendered = format!("{credential:?}");
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains("42"));
        assert!(GuestRunCredential::new(0, [0u8; 32]).is_none());
    }

    /// 拖放原因的稳定映射：目录/链接/目标缺失/只读/同名都有明确中文说明；
    /// 未接入拖放口的替身后端返回可分类的通道错误而不是假成功。
    #[test]
    fn drop_messages_and_default_port_fail_closed() {
        for (code, needle) in [
            ("drop_directory", "文件夹"),
            ("drop_link_or_reparse", "重解析点"),
            ("drop_no_download_mount", "download_root"),
            ("drop_download_mount_read_only", "只读"),
            ("already_exists", "不覆盖"),
            ("session_closed", "清理"),
        ] {
            let message = guest_drop_message(code);
            assert!(message.contains(needle), "{code}: {message}");
        }
        let machine = running_machine();
        let id = machine.id();
        let (service, _, _host, _) = service(machine, available());
        let error = service
            .drop_prepare(id, &["/tmp/not-used".to_owned()])
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::GuestChannelUnavailable);
        assert!(error.message().contains("drop_not_supported"));
    }

    /// 文件端口默认拒绝明确返回 `file_not_enabled`，匿名写请求在应用层拒绝。
    #[test]
    fn file_port_default_rejects_and_requires_owner_for_writes() {
        let machine = running_machine();
        let id = machine.id();
        let (service, _, _host, _) = service(machine, available());
        let cancel = CancelToken::new();
        let denied = service
            .file_list(id, "work", None, None, "client-a", &cancel)
            .unwrap_err();
        assert_eq!(denied.code(), ServiceErrorCode::GuestChannelUnavailable);
        assert!(
            denied.message().contains("file_not_enabled"),
            "{}",
            denied.message()
        );
        let anonymous = service
            .file_write(id, "work", "a.txt", b"x", false, None, "", None, &cancel)
            .unwrap_err();
        assert_eq!(anonymous.code(), ServiceErrorCode::InvalidRequest);
        let moved = service
            .file_move(id, "work", "a", "b", false, "", None, &cancel)
            .unwrap_err();
        assert_eq!(moved.code(), ServiceErrorCode::InvalidRequest);
        assert_eq!(service.file_stop_client(Some("client-a")), 0);
    }
}
