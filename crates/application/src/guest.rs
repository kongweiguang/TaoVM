// @author kongweiguang

//! 来宾互通用例（P12c）：配对前置条件、一次性配对码、连接能力与撤销。
//!
//! 这个模块只做三件事，刻意不做第四件：
//!
//! 1. **把"由用户主动发起"变成代码约束**：首次配对只在虚拟机处于已观测运行
//!    状态、且运行会话被引擎确认后才允许开始；界面上的一个按钮不能绕过它。
//! 2. **把运行秘密的来源限定为真实后端会话**：配对需要宿主本次运行秘密，
//!    它只能来自 [`GuestRunCredentials`] 端口。应用层不生成秘密，也不接受
//!    调用方传入的秘密，因此不存在"任意调用者伪造一次运行"的入口。
//! 3. **把适配器事实整理成界面可渲染的只读快照**：监听状态、配对窗口、
//!    已配对来宾、当前连接的协商能力与最后错误，都在快照里，界面不推断。
//!
//! 不做的事：不绑定端口、不读写密钥存储、不接触系统剪贴板、不启动虚拟机。
//! 监听与持久化都在 `taovm-guest-host` 适配器里，application 只经端口调用，
//! 所以它的源码里没有 `std::net` 或文件 IO（architecture 门禁同样检查）。

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use taovm_domain::{GuestFamily, LifecycleState, Machine, MachineId, Timestamp};

use crate::error::{ServiceError, ServiceErrorCode};
use crate::ports::MachineRepository;

/// 宿主本次运行的绑定参数：权威运行代次与 32 字节运行秘密。
///
/// 不实现 `Clone`，`Debug` 固定打码，离开作用域即清零。它只能由
/// [`GuestRunCredentials`] 的实现构造，且该实现必须把秘密来源绑定到真实
/// 运行会话（引擎启动时下发的那份），不能从配置、命令行或缓存里编造。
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
/// 三种状态必须分开，因为界面给出的下一步完全不同：没有会话要去启动，
/// 会话未被确认要去观察，后端没提供秘密则必须等引擎接入。
pub enum GuestRunCredentialState {
    /// 可以配对：来自已确认运行会话的代次与秘密。
    Available(GuestRunCredential),
    /// 没有活动运行会话。
    NoSession {
        /// 面向用户的原因。
        reason: String,
    },
    /// 有会话，但后端尚未提供本次运行秘密。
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

/// 运行秘密端口。
///
/// 实现必须按虚拟机读取真实运行会话：只有引擎启动并确认过的会话才可能提供
/// 本次运行秘密。应用层用它决定"能否配对"，不把任何用户输入当作秘密。
pub trait GuestRunCredentials: Send + Sync {
    /// 查询某台虚拟机的运行凭据。
    fn credential(&self, id: MachineId) -> GuestRunCredentialState;

    /// 只保留 `keep_generation` 的运行秘密，其它代次的记录立即清除。
    ///
    /// 为什么不给调用方先读再清：读取与清除之间可能已经交付了新会话的秘密。
    /// 实现必须在一把锁里比较代次并删除，因此调用方只提供"哪一代仍有效"，
    /// 不能在旧代次上误删新一代，也不要求先打开互通页才收敛。
    fn retain_generation(&self, id: MachineId, keep_generation: Option<u64>);
}

/// 引擎在会话开始/结束时调用的最小接口。
///
/// 这是 engine→manager 交付运行秘密的**唯一**窄契约：
/// - 引擎在会话真正开始（进程已启动、代次已固定）后调用 `begin` 交付代次与 32 字节秘密；
/// - 会话停止、崩溃或代次被取代时调用 `end`；`end` 只清除**同代次**的记录，
///   迟到/重复的关闭不能抹掉新会话的秘密；
/// - 秘密只保存在内存，不落盘、不进日志/命令行；缺少交付时上层保持“未就绪”。
///
/// 产品当前的正常运行引擎没有受保护的通道把秘密送进来宾，因此它不调用这个接口；
/// 互通在“会话已确认但无交付秘密”时保持未就绪（不会回退到明文 token）。接入受
/// 保护的注入通道后，由装配层在会话确认后调用。调用方不能是 UI/CLI/MCP。
pub trait RunSessionCredentialSink: Send + Sync {
    /// 交付本次运行代次与秘密；调用前引擎必须已确认会话代次。
    fn begin(
        &self,
        machine: MachineId,
        generation: u64,
        secret: [u8; 32],
    ) -> Result<(), ServiceError>;

    /// 结束本次运行；只清除同一代次的记录。
    fn end(&self, machine: MachineId, generation: u64);
}

/// 只读查询侧：只返回与指定代次完全匹配的凭据。
pub trait RunSessionCredentialQuery: Send + Sync {
    /// 本次运行的凭据；代次不匹配或已结束时返回 `None`。
    fn credential(&self, machine: MachineId, generation: u64) -> Option<GuestRunCredential>;
}

/// 进程内的运行秘密账本。
///
/// 实现 [`RunSessionCredentialSink`] 与 [`RunSessionCredentialQuery`]。秘密只在内存，
/// 每台虚拟机只保留最新一次运行；新代次覆盖旧代次，`end` 只删除匹配代次。
#[derive(Default)]
pub struct RunSessionCredentialLedger {
    entries: Mutex<BTreeMap<MachineId, GuestRunCredential>>,
}

impl RunSessionCredentialLedger {
    /// 创建空账本。
    pub fn new() -> Self {
        Self::default()
    }

    /// 交付一次运行凭据；代次 0 无意义，直接拒绝。
    ///
    /// 同一虚拟机的新交付覆盖旧记录：多一次运行不能同时有效。
    pub fn issue(
        &self,
        machine: MachineId,
        generation: u64,
        secret: [u8; 32],
    ) -> Result<(), ServiceError> {
        if generation == 0 {
            return Err(
                ServiceError::new(ServiceErrorCode::InvalidRequest, "运行代次必须大于 0")
                    .with_hint("引擎必须使用已确认的会话代次"),
            );
        }
        let credential = GuestRunCredential::new(generation, secret).ok_or_else(|| {
            ServiceError::new(ServiceErrorCode::InvalidRequest, "运行凭据不合法")
                .with_hint("引擎必须交付本次运行的代次与秘密")
        })?;
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.insert(machine, credential);
        Ok(())
    }

    /// 结束一次运行；只有代次匹配才删除，避免旧会话的关闭误删新会话。
    pub fn close(&self, machine: MachineId, generation: u64) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if entries
            .get(&machine)
            .is_some_and(|credential| credential.generation() == generation)
        {
            entries.remove(&machine);
        }
    }

    /// 无条件清空一台虚拟机的凭据（例如应用退出）。
    pub fn clear(&self, machine: MachineId) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.remove(&machine);
    }

    /// 只保留 `keep_generation` 的运行秘密；代次不匹配时删除，`None` 表示结束。
    ///
    /// 与 [`Self::close`] 的分工：`close` 由引擎在“已知哪一代结束”时调用；这里
    /// 用于启动/停止/观察/恢复时主动收敛，调用方只需声明“哪一代仍有效”。比较与
    /// 删除在同一把锁内完成，因此迟到的旧代次清理不会抹掉新一代的秘密。
    pub fn retain_generation(&self, machine: MachineId, keep_generation: Option<u64>) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let stale = entries
            .get(&machine)
            .is_some_and(|credential| Some(credential.generation()) != keep_generation);
        if stale {
            entries.remove(&machine);
        }
    }

    /// 当前是否有任何已交付凭据（诊断用，不暴露秘密）。
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl RunSessionCredentialSink for RunSessionCredentialLedger {
    /// 引擎在会话开始时交付秘密。
    fn begin(
        &self,
        machine: MachineId,
        generation: u64,
        secret: [u8; 32],
    ) -> Result<(), ServiceError> {
        self.issue(machine, generation, secret)
    }

    /// 引擎在会话结束时撤销秘密；只影响同一代次。
    fn end(&self, machine: MachineId, generation: u64) {
        self.close(machine, generation);
    }
}

impl RunSessionCredentialQuery for RunSessionCredentialLedger {
    /// 只返回代次完全匹配的凭据；不生成、不猜测、不重用旧秘密。
    fn credential(&self, machine: MachineId, generation: u64) -> Option<GuestRunCredential> {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let credential = entries.get(&machine)?;
        if credential.generation() != generation {
            return None;
        }
        GuestRunCredential::new(credential.generation(), credential.expose_secret())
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
    /// 宿主权威运行代次。
    pub run_generation: Option<u64>,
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
/// 恢复）需要区分它们，才能在不误伤新一代的同时把未关闭的旧监听报给用户。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuestRunReconciliation {
    /// 被关闭的旧通道所绑定的代次；没有关闭任何通道时为 `None`。
    pub closed_generation: Option<u64>,
    /// 清除掉的运行秘密代次（若有）。
    pub cleared_credential: Option<u64>,
    /// 清理后仍能证明存在失效绑定（端口被其它进程持有或没有代次可定位）。
    /// true 表示不能把这次收敛当成完成。
    pub unclosed_stale: bool,
}

/// 来宾互通用例。
pub struct GuestInteropService {
    machines: std::sync::Arc<dyn MachineRepository>,
    channels: std::sync::Arc<dyn GuestChannelHost>,
    credentials: std::sync::Arc<dyn GuestRunCredentials>,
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
        }
    }

    /// 读取快照：不启动通道、不生成秘密、不写盘。唯一的副作用是收敛已经与
    /// 当前会话代次不符（或机器已不在运行）的旧监听与旧秘密。
    ///
    /// 通道状态按真实生命周期呈现：虚拟机不在运行/暂停时，适配器即使还抱着
    /// 旧监听或旧会话，也不能显示成"已连接"——否则界面会与引擎事实相反。
    /// 已配对来宾与离线注册表错误属于持久事实，继续保留，供离线撤销使用。
    ///
    /// 另一件事也必须在这里做：`stop → start` 后，别的实例可能已经开了新运行，
    /// 而本进程还抱着上一代（g1）的通道。那条通道用的是已失效的运行秘密，
    /// 却仍会接受旧来宾。服务端一旦发现通道绑定的代次与当前会话不符，就通过
    /// `stop_if_generation` 关闭这条旧通道（适配器在同一把锁内比较代次再移除，
    /// 读与停之间新建的新一代通道不会被误关）；条件要求"代次不同或机器已不在
    /// 运行"，同机同代次的新通道也不会被误关。旧码、旧会话与旧监听也不得继续
    /// 出现在快照里。
    ///
    /// 同样的收敛也会在启动/停止/观察/恢复时由 [`Self::reconcile_run`] 执行，
    /// 因此清理不依赖用户先打开互通页。
    pub fn snapshot(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        let machine = self.machine(id)?;
        let mut channel = self.channels.status(id);
        let mut stale_channel_unclosed = false;
        match self.close_stale_channel(&machine, &channel) {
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
        let observation_confirmed = machine
            .session()
            .is_some_and(taovm_domain::RunSession::is_verified);
        if !is_running(&machine) {
            suppress_live_channel(&mut channel);
        }
        let credential_state = self.credentials.credential(id);
        let (mut blockers, _) =
            self.blockers(&machine, observation_confirmed, &credential_state, &channel);
        if stale_channel_unclosed {
            blockers.push(GuestBlocker::new(
                GuestBlockerCode::ChannelBindingStale,
                "上一个运行代次的来宾通道未能关闭",
                "另一个 TaoVM 进程可能仍在监听旧秘密；请关闭该进程，或在它的互通页停止通道后重试",
            ));
        }
        let can_begin_pairing = blockers.is_empty();
        let bootstrap = bootstrap_for(machine.spec().guest.family);
        let mut notes = vec![
            "通道只在 127.0.0.1 上监听；TaoVM 不会为来宾通道开放局域网或公网地址。".to_owned(),
            "传输能力（剪贴板/文件）在后续阶段接入；当前只协商配对、连接状态、心跳与撤销。"
                .to_owned(),
            "持久身份按平台保护：Windows 使用 DPAPI；其他平台在 Keychain 适配前保持未就绪。"
                .to_owned(),
        ];
        if stale_channel_unclosed {
            notes.push(
                "上一次运行的通道绑定已失效，但端口仍被另一个进程持有；旧监听不会被当作当前通道。"
                    .to_owned(),
            );
        }
        if channel.listening && channel.paired_guests.is_empty() {
            notes.push("正在回环地址等待来宾发起首次配对；未配对的证书不会完成握手。".to_owned());
        }
        if channel.listener_error.is_some() {
            notes.push("通道监听失败；不会回退到非回环地址，也不会把失败当成已启动。".to_owned());
        }
        Ok(GuestInteropSnapshot {
            machine_id: machine.id(),
            machine_name: machine.name().as_str().to_owned(),
            lifecycle: machine.state(),
            observation_confirmed,
            channel,
            blockers,
            bootstrap,
            notes,
            can_begin_pairing,
        })
    }

    /// 按机器当前代次收敛互通状态：关闭旧代次的监听、结束旧代次的运行秘密。
    ///
    /// 为什么不能只由“打开互通页”触发：用户可能在安装/启动/停止/观察后直接关掉
    /// 应用，而上一代监听仍用已失效的秘密接受旧来宾。因此启动、停止、观察与恢复
    /// 都会调用本用例；它不启动通道、不生成秘密、不写盘。
    ///
    /// “不误关新一代”的保证来自端口契约：`stop_if_generation` 在适配器内部同一把
    /// 锁里比较代次再移除，因此即使读取与关闭之间重连或重新配对建立了同机新一
    /// 代通道，也不会被当成旧通道关掉。没有代次的活通道无法安全定位，此时不改动
    /// 端口，但如实报告“未关闭”，而不是假称已收敛。
    ///
    /// 凭据收敛与监听清理共用同一份“代次是否仍有效”事实，但顺序是凭据先行：
    /// 端口清理失败时，也不能让已失效的旧秘密继续可用。反过来，无法证明绑定
    /// 已失效（例如会话尚未确认）时也不提前结束它的秘密：适配器已经把秘密带进
    /// 通道，提前删账本只会让一道可能仍在工作的通道失去授权依据，却仍开着端口。
    pub fn reconcile_run(&self, id: MachineId) -> Result<GuestRunReconciliation, ServiceError> {
        let machine = self.machine(id)?;
        let channel = self.channels.status(id);
        // 只有“运行/暂停且会话已被引擎确认”的代次才算有效；其余一律结束秘密。
        // 无法证明失效的活通道保留它自己绑定过的代次，避免“删秘密、留端口”。
        let keep = current_generation(&machine).or_else(|| {
            channel
                .run_generation
                .filter(|_| !channel_binding_is_stale(&machine, &channel))
        });
        let cleared_credential = match self.credentials.credential(id) {
            GuestRunCredentialState::Available(credential)
                if Some(credential.generation()) != keep =>
            {
                Some(credential.generation())
            }
            _ => None,
        };
        self.credentials.retain_generation(id, keep);
        let mut result = GuestRunReconciliation {
            closed_generation: None,
            cleared_credential,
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
        self.channels
            .start(id, &credential)
            .map_err(map_channel_error)?;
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
        self.channels
            .start(id, &credential)
            .map_err(map_channel_error)?;
        self.snapshot(id)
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

    /// 停止通道。不删除持久身份与配对记录；下次运行可继续使用。
    ///
    /// 未能真正停止（例如另一个实例持有通道）时返回错误，界面不得提示“已停止”。
    pub fn stop(&self, id: MachineId) -> Result<GuestInteropSnapshot, ServiceError> {
        self.machine(id)?;
        self.channels.stop(id).map_err(map_channel_error)?;
        self.snapshot(id)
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
    /// 代次必须与当前会话一致：端口若返回另一个代次的秘密（旧会话、错配），
    /// 用它绑定出来的通道会被快照立即判为失效并关闭，而用户已经拿到了配对码。
    /// 宁可在启动前拒绝，也不要把一个注定失效的绑定当成可用。
    fn require_credential(&self, id: MachineId) -> Result<GuestRunCredential, ServiceError> {
        let machine = self.machine(id)?;
        let session_generation = machine.session().map(|session| session.generation());
        match self.credentials.credential(id) {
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
                format!("虚拟机当前是{}", machine.state().label()),
                "启动虚拟机并等待引擎确认运行状态；TaoVM 不会显示假运行状态",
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
            GuestRunCredentialState::Available(_) => {}
            GuestRunCredentialState::NoSession { reason } => blockers.push(GuestBlocker::new(
                GuestBlockerCode::NoRunSession,
                reason.clone(),
                "先启动虚拟机；没有运行会话就没有本次运行绑定",
            )),
            GuestRunCredentialState::Unavailable { reason, hint } => {
                blockers.push(GuestBlocker::new(
                    GuestBlockerCode::RunCredentialUnavailable,
                    reason.clone(),
                    hint.clone(),
                ));
            }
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
        | "host_identity_missing" => ServiceErrorCode::GuestChannelUnavailable,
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
            title: "准备 TaoVM Tools 安装介质".to_owned(),
            detail: "来宾安装包与只读挂载属于安装/镜像阶段；本快照不内置安装包，也不会假装已挂载。"
                .to_owned(),
            state: GuestStepState::Unavailable,
        },
        GuestBootstrapStep {
            title: "在来宾中启动 Tools 并选择配对".to_owned(),
            detail: "首次引导不依赖 SSH：Tools 主动连接宿主的回环转发地址。真实来宾与转发通道尚未验收。"
                .to_owned(),
            state: GuestStepState::Unverified,
        },
        GuestBootstrapStep {
            title: "输入宿主显示的一次性配对码".to_owned(),
            detail: "只在本窗口有效，成功后立即作废；输入时去掉分组分隔符，不要把配对码写入文件、命令行或日志。"
                .to_owned(),
            state: GuestStepState::NeedsUser,
        },
        GuestBootstrapStep {
            title: "确认并建立持久身份".to_owned(),
            detail: "确认后登记来宾机器 UUID 与证书指纹；Windows 上用 DPAPI 保护，换机器或换用户都无法解开。"
                .to_owned(),
            state: GuestStepState::NeedsUser,
        },
        GuestBootstrapStep {
            title: "协商能力并显示连接状态".to_owned(),
            detail: "本版本协商配对、连接状态、心跳与撤销；剪贴板与文件传输在后续阶段接入，未协商就不会被使用。"
                .to_owned(),
            state: GuestStepState::Ready,
        },
    ];
    if family == GuestFamily::Macos {
        steps.push(GuestBootstrapStep {
            title: "完成 macOS 首次登录与系统授权".to_owned(),
            detail:
                "系统密码、Apple 许可与辅助功能授权由用户自行完成；TCC/Accessibility 路径尚未验收。"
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use taovm_domain::{
        CapabilityEntry, CapabilityId, CapabilityReport, CapabilitySource, CapabilityStatus,
        ClientHolder, ClientKind, EngineObservation, EngineState, FirmwareDigests,
        FirmwareSelection, GuestArch, GuestProfile, HostPlatform, MachineName, MachineSpec,
        RebindPolicy, RuntimeApiVersion, RuntimeChannel, RuntimeDescriptor, RuntimeId, RuntimeKind,
        RuntimeVersion, Sha256Hex,
    };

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
    }

    impl GuestChannelHost for RecordingHost {
        fn status(&self, _id: MachineId) -> GuestChannelStatus {
            self.status.lock().unwrap().clone()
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
        /// `retain_generation` 的调用记录；用于验证启动/停止/观察/恢复的收敛
        /// 不依赖用户先打开互通页，也不会拿旧代次误删新代次。
        retain_calls: Mutex<Vec<Option<u64>>>,
    }

    impl GuestRunCredentials for FixedCredentials {
        fn credential(&self, _id: MachineId) -> GuestRunCredentialState {
            self.calls.fetch_add(1, Ordering::SeqCst);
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

        /// 记录“哪一代仍有效”。真实适配器在同一把锁里比较并删除；测试只验证
        /// 用例传入的代次，秘密本身的删除由账本测试覆盖。
        fn retain_generation(&self, _id: MachineId, keep_generation: Option<u64>) {
            self.retain_calls.lock().unwrap().push(keep_generation);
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
            retain_calls: Mutex::new(Vec::new()),
        });
        let service = GuestInteropService::new(store.clone(), host.clone(), credentials.clone());
        (service, store, host, credentials)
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
        let error = service.begin_pairing(id).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::GuestNotRunning);
        assert!(
            host.calls.lock().unwrap().is_empty(),
            "a stopped machine must not reach the host adapter"
        );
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

    /// 生命周期收敛：不打开互通页也能按代次关掉旧监听、结束旧秘密。
    ///
    /// 为什么需要这条用例：P12d 的清理原本只在 `snapshot` 里做，用户不打开互通页
    /// 时旧监听会持用已失效的运行秘密继续接受旧来宾。启动/停止/观察/恢复现在调
    /// 用同一个用例，因此这里验证它自己就能关闭指定代次，且只使用
    /// `stop_if_generation`。
    #[test]
    fn reconcile_run_closes_a_stale_channel_and_ends_its_secret() {
        let machine = running_machine();
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, credentials) = service(
            machine,
            Preset::Available {
                generation: current + 1,
                secret: [5u8; 32],
            },
        );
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

        let reconciled = service.reconcile_run(id).unwrap();
        assert_eq!(
            *host.stop_if_generation_calls.lock().unwrap(),
            vec![current + 1],
            "cleanup must target the generation it read"
        );
        assert!(
            !host.calls.lock().unwrap().contains(&"stop"),
            "lifecycle cleanup must not use the instance-wide stop"
        );
        assert_eq!(reconciled.closed_generation, Some(current + 1));
        assert_eq!(reconciled.cleared_credential, Some(current + 1));
        assert!(!reconciled.unclosed_stale);
        assert_eq!(
            *credentials.retain_calls.lock().unwrap(),
            vec![Some(current)],
            "only the verified running generation may keep its secret"
        );
        assert!(!host.status.lock().unwrap().listening);
    }

    /// 同代次的监听是新的，不能被生命周期收敛误关。
    #[test]
    fn reconcile_run_keeps_a_channel_bound_to_the_current_run() {
        let machine = running_machine();
        let id = machine.id();
        let current = machine.session().unwrap().generation();
        let (service, _, host, credentials) = service(machine, available());
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.run_generation = Some(current);
        }

        let reconciled = service.reconcile_run(id).unwrap();
        assert!(
            host.stop_if_generation_calls.lock().unwrap().is_empty(),
            "a channel bound to the current run must not be closed"
        );
        assert!(reconciled.closed_generation.is_none());
        assert!(reconciled.cleared_credential.is_none());
        assert_eq!(
            *credentials.retain_calls.lock().unwrap(),
            vec![Some(current)]
        );
        assert!(host.status.lock().unwrap().listening);
    }

    /// 停机后旧秘密必须结束；否则下一次启动前仍能拿旧代次发起配对。
    #[test]
    fn reconcile_run_ends_the_secret_of_a_stopped_machine() {
        let machine = stopped_machine();
        let id = machine.id();
        let (service, _, host, credentials) = service(machine, available());
        let reconciled = service.reconcile_run(id).unwrap();
        assert!(reconciled.closed_generation.is_none());
        assert_eq!(reconciled.cleared_credential, Some(1));
        assert_eq!(*credentials.retain_calls.lock().unwrap(), vec![None]);
        assert!(
            host.stop_if_generation_calls.lock().unwrap().is_empty(),
            "no channel means nothing to close"
        );
    }

    /// 端口被另一个进程持有：必须返回错误（旧监听仍可能在跑），而不是把
    /// “虚拟机已停”当作清理完成。
    #[test]
    fn reconcile_run_reports_a_listener_it_cannot_close() {
        let machine = stopped_machine();
        let id = machine.id();
        let (service, _, host, credentials) = service(machine, available());
        {
            let mut status = host.status.lock().unwrap();
            status.listening = true;
            status.address = Some("127.0.0.1:50000".to_owned());
            status.run_generation = Some(3);
        }
        *host.stop_error.lock().unwrap() = Some(GuestChannelError::new(
            "channel_busy",
            "another process holds the channel",
        ));

        let error = service.reconcile_run(id).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::GuestChannelUnavailable);
        assert!(
            error.message().contains("channel_busy"),
            "the port error must not be hidden: {error:?}"
        );
        assert_eq!(
            *credentials.retain_calls.lock().unwrap(),
            vec![None],
            "credentials are cleaned even when the listener cannot be closed"
        );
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

    /// 账本只交付与代次完全匹配的凭据；迟到/旧代次的关闭不能抹掉新会话。
    #[test]
    fn run_credential_ledger_is_generation_bound() {
        let ledger = RunSessionCredentialLedger::new();
        let machine = MachineId::new_v4();
        ledger.issue(machine, 7, [0x11u8; 32]).unwrap();
        assert_eq!(
            ledger
                .credential(machine, 7)
                .expect("matching generation")
                .expose_secret(),
            [0x11u8; 32]
        );
        assert!(ledger.credential(machine, 6).is_none());
        assert!(ledger.credential(machine, 8).is_none());

        // 旧代次的关闭不能删除当前凭据。
        ledger.end(machine, 6);
        assert!(ledger.credential(machine, 7).is_some());
        // 新一次运行覆盖旧记录；旧代次查询失效。
        ledger.issue(machine, 8, [0x22u8; 32]).unwrap();
        assert!(ledger.credential(machine, 7).is_none());
        assert_eq!(
            ledger.credential(machine, 8).unwrap().expose_secret(),
            [0x22u8; 32]
        );
        // 匹配代次的关闭才真正失效。
        ledger.end(machine, 8);
        assert!(ledger.is_empty());
    }

    /// 按代次收敛：只保留有效代次，迟到的旧代次清理不能抹掉新一代。
    #[test]
    fn retaining_one_generation_keeps_newer_secrets() {
        let ledger = RunSessionCredentialLedger::new();
        let machine = MachineId::new_v4();
        ledger.issue(machine, 9, [0x44u8; 32]).unwrap();
        // 声明仍有效的是 9：秘密保留。
        ledger.retain_generation(machine, Some(9));
        assert!(ledger.credential(machine, 9).is_some());
        // 声明有效的是另一个代次（例如已重新启动到 10）：旧秘密失效。
        ledger.retain_generation(machine, Some(10));
        assert!(ledger.credential(machine, 9).is_none());
        assert!(ledger.is_empty());
        // 没有有效代次（已停机）也清空，不能把"没有会话"当成保留。
        ledger.issue(machine, 11, [0x55u8; 32]).unwrap();
        ledger.retain_generation(machine, None);
        assert!(ledger.is_empty());
    }

    #[test]
    fn run_credential_ledger_rejects_zero_generation_and_redacts() {
        let ledger = RunSessionCredentialLedger::new();
        let machine = MachineId::new_v4();
        assert_eq!(
            ledger.issue(machine, 0, [0u8; 32]).unwrap_err().code(),
            ServiceErrorCode::InvalidRequest
        );
        ledger.issue(machine, 3, [0x33u8; 32]).unwrap();
        let credential = ledger.credential(machine, 3).unwrap();
        let rendered = format!("{credential:?}");
        assert!(rendered.contains("redacted"));
        assert!(!rendered.contains("33"));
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
}
