// @author kongweiguang

//! Ports the application depends on and the infrastructure layer implements.
//!
//! Ports are deliberately small and synchronous. The desktop shell can run a use
//! case on a worker thread, while CLI/MCP call the same service directly; making
//! the port async would force a runtime into every entry point. Cancellation is
//! explicit so a caller can abandon a use case before it commits.

use crate::cancel::CancelToken;
use serde::{Deserialize, Serialize};
use std::{error::Error, fmt};
use taovm_domain::{
    CapabilityReport, ConfigField, EngineObservation, GuestProfile, Machine, MachineId,
    MachineSpec, NetworkMode, RuntimeCatalog, RuntimeDescriptor, RuntimeId, RuntimeKind,
    RuntimeLock, Timestamp,
};

/// Storage failure categories. `transient` is set only when a retry can
/// plausibly succeed (busy database, temporarily locked file).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StoreErrorCode {
    Io,
    Corrupt,
    IncompatibleFormat,
    Conflict,
    NotFound,
    DuplicateName,
    DuplicateEntry,
    InvalidValue,
    UnsafePath,
    ForeignData,
    Cancelled,
    Busy,
    Internal,
}

/// One storage failure with a stable category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreError {
    code: StoreErrorCode,
    message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
    #[serde(default)]
    transient: bool,
}

impl StoreError {
    /// 构造时完成必要校验或显式默认值，避免非法或未决状态进入后续流程。
    pub fn new(code: StoreErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            transient: false,
        }
    }

    /// 附加可执行的下一步；错误消息本身不重复建议。
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// 仅对可恢复的存储忙或锁冲突标记瞬时失败。
    pub fn transient(mut self) -> Self {
        self.transient = true;
        self
    }

    /// 稳定错误码，调用方按码分支而不是解析消息。
    pub fn code(&self) -> StoreErrorCode {
        self.code
    }

    /// 面向用户的中文说明；日志与 MCP 响应复用该文本。
    pub fn message(&self) -> &str {
        &self.message
    }

    /// 可执行的处理建议，没有建议时保持为空。
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    /// 只有存储忙等可恢复错误返回 true。
    pub fn is_transient(&self) -> bool {
        self.transient
    }
}

impl fmt::Display for StoreError {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.code, self.message)?;
        if let Some(hint) = &self.hint {
            write!(formatter, "（{hint}）")?;
        }
        Ok(())
    }
}

impl Error for StoreError {}

/// Engine failure categories. `Unavailable` means "no backend registered or
/// reachable"; it must never be presented as a successful start. `Unverified`
/// is the distinct "the backend cannot prove this fact from evidence" case: a
/// restart after a crash must not be turned into a guess about the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EngineErrorCode {
    Unavailable,
    Failed,
    Protocol,
    Rejected,
    Unverified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineError {
    code: EngineErrorCode,
    message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
}

impl EngineError {
    /// 构造时完成必要校验或显式默认值，避免非法或未决状态进入后续流程。
    pub fn new(code: EngineErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
        }
    }

    /// 不可用项必须说明原因与处理方式，不能只返回 false。
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(EngineErrorCode::Unavailable, message)
            .with_hint("当前版本未接入运行引擎；该能力在 P06 之后才可能可用")
    }

    /// 附加可执行的下一步；错误消息本身不重复建议。
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// 稳定错误码，调用方按码分支而不是解析消息。
    pub fn code(&self) -> EngineErrorCode {
        self.code
    }

    /// 面向用户的中文说明；日志与 MCP 响应复用该文本。
    pub fn message(&self) -> &str {
        &self.message
    }

    /// 可执行的处理建议，没有建议时保持为空。
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }
}

impl fmt::Display for EngineError {
    /// 统一以稳定文本输出，日志、错误与界面依赖该形式，不随内部结构变化。
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.code, self.message)?;
        if let Some(hint) = &self.hint {
            write!(formatter, "（{hint}）")?;
        }
        Ok(())
    }
}

impl Error for EngineError {}

/// A machine record that could not be decoded. The row is preserved; callers can
/// still use the healthy machines and must show the issue to the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadIssue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<MachineId>,
    pub message: String,
}

/// Result of listing all machines without letting one damaged record hide the
/// rest. `issues` is part of the result, not a log side channel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedMachines {
    pub machines: Vec<Machine>,
    pub issues: Vec<LoadIssue>,
}

/// Persistence of machine aggregates.
///
/// `save` is compare-and-swap: it must write only if the stored revision equals
/// `expected_revision`, and report `Conflict` otherwise. `load_all` decodes each
/// row independently so one corrupt payload yields an issue rather than blocking
/// list, create or recovery for every machine.
pub trait MachineRepository: Send + Sync {
    /// 仓储端口实现：逐条解码；损坏项进入 issues，不遮蔽其他记录。
    fn load_all(&self) -> Result<LoadedMachines, StoreError>;
    /// 仓储端口实现：按标识读取，缺失返回 None。
    fn load(&self, id: MachineId) -> Result<Option<Machine>, StoreError>;
    /// 仓储端口实现：新记录插入，名称唯一性由数据库再次保证。
    fn insert(&self, machine: &Machine, cancel: &CancelToken) -> Result<(), StoreError>;
    /// 仓储端口实现：修订 CAS 保存，冲突不覆盖。
    fn save(
        &self,
        machine: &Machine,
        expected_revision: u64,
        cancel: &CancelToken,
    ) -> Result<u64, StoreError>;
}

/// Installed runtimes and the active selection per kind.
///
/// Registering a version must not modify any machine lock, and activating a
/// version must not either; those are separate application use cases.
pub trait RuntimeRegistry: Send + Sync {
    /// 运行时注册表实现：从持久化行重建目录。
    fn catalog(&self) -> Result<RuntimeCatalog, StoreError>;
    /// 运行时注册表实现：版本并存，重复身份被拒绝。
    fn register(
        &self,
        descriptor: RuntimeDescriptor,
        cancel: &CancelToken,
    ) -> Result<RuntimeCatalog, StoreError>;
    /// 运行时注册表实现：只改默认选择，不触碰机器锁。
    fn activate(
        &self,
        kind: RuntimeKind,
        id: RuntimeId,
        cancel: &CancelToken,
    ) -> Result<RuntimeCatalog, StoreError>;
}

/// 引擎支持的网络范围。网络能力按引擎解释：能保存不等于能启动，所以配置写入
/// 阶段就要用真实范围校验，而不是等到 start 才发现不支持。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkScope {
    pub nat: bool,
    pub bridged: bool,
    pub host_only: bool,
    pub disconnected: bool,
}

impl NetworkScope {
    /// 只支持 NAT 的引擎（当前 Stambha 正常运行引擎）。
    pub const fn nat_only() -> Self {
        Self {
            nat: true,
            bridged: false,
            host_only: false,
            disconnected: false,
        }
    }

    /// 只支持断开网络的引擎（Ubuntu x64 的 `-nic none` 路径）。
    ///
    /// 为什么不能把 NAT 也标成可用：Ubuntu 引擎没有实现用户态网络，真实的
    /// argv 是 `-nic none`；允许保存 NAT 会让界面显示一个有地址的网卡，而
    /// 来宾实际完全断网。
    pub const fn disconnected_only() -> Self {
        Self {
            nat: false,
            bridged: false,
            host_only: false,
            disconnected: true,
        }
    }

    /// 当前范围内最安全、最容易成功的默认模式：NAT 优先（如需地址），否则
    /// 断开。只用于“用户没有显式选择”时的建机默认值。
    pub const fn preferred_mode(&self) -> NetworkMode {
        if self.nat {
            NetworkMode::Nat
        } else if self.disconnected {
            NetworkMode::Disconnected
        } else if self.host_only {
            NetworkMode::HostOnly
        } else {
            NetworkMode::Disconnected
        }
    }

    /// 不对网络做限制。没有可归属引擎（如 `NoEngine`）时使用：不凭一个占位
    /// 适配器缩小用户可保存的配置范围；真正的引擎接入后再声明范围。
    pub const fn unrestricted() -> Self {
        Self {
            nat: true,
            bridged: true,
            host_only: true,
            disconnected: true,
        }
    }

    /// 指定模式是否在本引擎的支持范围内。
    pub const fn supports(&self, mode: &NetworkMode) -> bool {
        match mode {
            NetworkMode::Nat => self.nat,
            NetworkMode::Bridged { .. } => self.bridged,
            NetworkMode::HostOnly => self.host_only,
            NetworkMode::Disconnected => self.disconnected,
        }
    }
}

/// Explicit one-run input. The source paths and trusted digests are carried to
/// the engine rather than saved as a machine preference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosToolsInput {
    pub archive: std::path::PathBuf,
    pub archive_sha256: String,
    pub installer: std::path::PathBuf,
    pub installer_sha256: String,
    /// Filled by the owning manager from its secure identity and port, not the caller.
    #[serde(default)]
    pub host_fingerprint: String,
    #[serde(default)]
    pub tools_port: u16,
}

/// Public, non-secret bootstrap facts from the manager that owns this machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosToolsEndpoint {
    pub machine_id: String,
    pub host_fingerprint: String,
    pub tools_port: u16,
}

/// The spec already includes pending changes and the runtime lock is passed by
/// value so the engine cannot silently consult a newer configuration. Optional
/// media remains a transient input rather than a saved setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartRequest {
    pub machine_id: MachineId,
    pub generation: u64,
    pub spec: MachineSpec,
    pub runtime: RuntimeLock,
    #[serde(default)]
    pub macos_tools: Option<MacosToolsInput>,
}

/// Pause/resume/stop are generation-bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlRequest {
    pub machine_id: MachineId,
    pub generation: u64,
}

/// Status polling. `generation` is the session the caller believes is current;
/// an engine must reject a query for a generation it does not own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObserveRequest {
    pub machine_id: MachineId,
    pub generation: Option<u64>,
}

/// Machine-scoped capability probe. Capabilities must be bound to one machine and
/// its pinned runtime: a global "engine exists" answer would let a machine that
/// was never installed, or whose boot chain is incomplete, inherit another
/// machine's green report. The spec and lock are passed by value so the adapter
/// cannot silently consult a newer configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeRequest {
    pub machine_id: MachineId,
    pub spec: MachineSpec,
    pub runtime: RuntimeLock,
}

/// Virtualization backend contract.
///
/// Two adapters exist: `NoEngine` (truthful refusal, never a `Running`
/// observation) and the normal-run engine for an install that reached `Ready`.
pub trait EngineGateway: Send + Sync {
    /// 引擎支持的网络范围；配置保存会用它在写入前阻断未支持的网络模式。
    fn network_scope(&self) -> NetworkScope;

    /// 按来宾家族解释的网络范围。默认沿用引擎级范围；能区分家族的适配器（例如
    /// Windows 上同时承载 macOS 与 Ubuntu 路径的引擎）应覆盖它。
    ///
    /// 为什么必须按家族：同一引擎为 macOS 提供 NAT，为 Ubuntu 只提供 `-nic none`。
    /// 一个全局范围会让其中一条路径被错误拒绝或错误放行。
    fn network_scope_for(&self, _guest: GuestProfile) -> NetworkScope {
        self.network_scope()
    }

    /// Build-level availability of this adapter, as shown by CLI/MCP discovery.
    ///
    /// This is deliberately separate from [`Self::probe`]: the capability probe is
    /// machine-scoped (it reads one machine's install/runtime evidence), while
    /// discovery needs "is an engine wired here at all". A default answer is
    /// required so a new adapter cannot be silently reported as ready; an adapter
    /// that can really run machines overrides it. It never bypasses the
    /// per-machine gates — `start` still consults `probe`.
    fn availability(&self) -> crate::workbench::EngineAvailability {
        crate::workbench::EngineAvailability::unavailable(
            "当前构建未接入运行引擎",
            "接入运行引擎前只能读写配置与任务记录",
        )
    }
    /// 下次启动时本引擎真正会消费（进入启动参数、资源或启动计划）的待生效字段。
    ///
    /// 默认空集：新适配器或未接入引擎不得默认声称能应用任何待生效字段。应用层
    /// 只会在这些字段范围内允许启动/重启提交待生效值，其余字段必须明确拒绝并保留
    /// 待应用配置，不能把引擎没有消费的字段写成“已生效”。
    fn supported_pending_fields(&self) -> &'static [ConfigField] {
        &[]
    }

    /// 按来宾家族解释的下次启动消费字段。
    ///
    /// 默认沿用引擎级声明；同时承载 macOS 与 Ubuntu 的适配器按家族覆盖，
    /// 避免把 Ubuntu 已有的受限 Tools 通道开关误当成 macOS 的未消费字段。
    fn supported_pending_fields_for(&self, _guest: GuestProfile) -> &'static [ConfigField] {
        self.supported_pending_fields()
    }
    /// Machine-scoped capability report. Absence of `MachineStart` keeps
    /// `Machine::begin_start` from reserving a generation, so an adapter that
    /// cannot prove the install/binding chain never starts a process.
    fn probe(&self, request: &ProbeRequest) -> Result<CapabilityReport, EngineError>;

    /// 关机前完整启动预检。
    ///
    /// 契约：必须覆盖 `start` 在写入启动意图或启动进程之前会拒绝的宿主、资源与
    /// 启动计划条件（包括真实引擎的 WHPX 临时分区自检和可提交内存判断），但不得
    /// 写启动许可、创建虚拟机进程或改变机器状态。用于“重启并应用”在停止运行中
    /// 虚拟机之前证明它能够重新启动；失败时调用方必须保持虚拟机与待应用配置原样。
    /// 默认回退到 `probe`，只适用于没有额外宿主条件的替身；真实适配器必须覆盖。
    fn preflight_start(
        &self,
        request: &ProbeRequest,
        cancel: &CancelToken,
    ) -> Result<CapabilityReport, EngineError> {
        let _ = cancel;
        self.probe(request)
    }
    /// 占位引擎不产生启动观测，绝不伪造 Running。
    fn start(&self, request: &StartRequest) -> Result<EngineObservation, EngineError>;
    /// 占位引擎不产生停止观测，状态只能由真实引擎确认。
    fn stop(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError>;
    /// 占位引擎不产生暂停观测，避免虚假生命周期。
    fn pause(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError>;
    /// 占位引擎不产生继续观测，避免虚假生命周期。
    fn resume(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError>;
    /// Reboot the guest inside the same engine process and generation.
    ///
    /// A "restart" is not a second boot: stopping and starting again would mint a
    /// new generation and turn one user action into two lifecycle transitions
    /// that can fail independently. Adapters therefore keep the process and
    /// report `Running` for the same generation; a failed request must leave the
    /// machine running instead of pretending it stopped.
    fn restart(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError>;
    /// 占位引擎不返回状态，调用方必须看到不可用而不是猜测。
    fn observe(&self, request: &ObserveRequest) -> Result<EngineObservation, EngineError>;
}

/// Guard held for a per-machine lifecycle operation or an active session. The
/// implementation must release the OS lock when dropped/closed; the OS releases
/// it if the process dies.
pub trait OperationGuard: Send {}

/// Cross-process lifecycle exclusion per machine.
///
/// `try_acquire` is intentionally non-blocking: a second connection must not wait
/// for an engine call to finish, and must not interpret "busy" as "owner gone".
/// `None` means another live owner holds the lock. The lock must be an OS-level
/// file lock so a crash releases it without stale-lock timeout logic.
pub trait MachineOperationLock: Send + Sync {
    /// Try to acquire the per-machine OS lock without blocking. `None` means a
    /// live owner exists; a crashed owner's lock has already been released by the
    /// operating system.
    fn try_acquire(&self, id: MachineId) -> Result<Option<Box<dyn OperationGuard>>, StoreError>;
}

/// Time source. Tests use a fixed/step clock; production uses the system clock.
pub trait Clock: Send + Sync {
    /// 统一时间来源；领域层不直接读系统时钟。
    fn now(&self) -> Timestamp;
}

/// 每台虚拟机一份 SSH 连接记录。
///
/// 只存已校验的地址、用户、私钥路径、指纹与服务持久性声明，不存密码或会话事实。
/// 读取缺失返回 `None`，读取不得创建文件；写入必须原子替换，不能留下半份 JSON。
pub trait SshRecordStore: Send + Sync {
    /// 读取一台机器的记录；没有记录时返回 `None`。
    fn load(&self, machine: MachineId) -> Result<Option<crate::connection::SshRecord>, StoreError>;
    /// 覆盖写入一台机器的记录；同目录临时文件加重命名保证原子性。
    fn save(
        &self,
        machine: MachineId,
        record: &crate::connection::SshRecord,
    ) -> Result<(), StoreError>;
}

/// 单次、有界、无认证的 SSH 服务探测。
///
/// 约束来自计划 §5.6 与技术验证清单 H2/H4：只连接调用方给出的单个端点，
/// 不扫描网段、不做端口枚举；只读取对端首行，不发送任何字节，因此不会触发
/// 认证或密码尝试；观察取消令牌时必须尽快返回 `Cancelled`，由上层决定不落盘。
pub trait SshServiceProbe: Send + Sync {
    /// 检测一个已校验的端点；网络失败是结果而不是错误，实现不得 panic。
    fn probe(
        &self,
        endpoint: &crate::connection::SshEndpoint,
        cancel: &CancelToken,
    ) -> crate::connection::SshProbeOutcome;
}

/// 把一份经应用层严格校验的 Kerminal 公开链接交给系统默认处理程序的平台端口。
///
/// 为什么只接受 [`crate::connection::KerminalSshLink`] 而不是 `&str`：平台边界
/// 必须无法接收任意 URL、shell 命令或附加参数；scheme/查询参数的子集限制在
/// 应用层完成，适配器只负责一次系统分发。实现不得调用 shell 解释器、拼接参数、
/// 检查或启动 Kerminal 自身，也不得把返回成功解释为远端已连接或已登录。
/// `Ok(())` 只表示操作系统受理了打开请求。
pub trait KerminalLinkOpener: Send + Sync {
    /// 将已校验的 `kerminal://ssh?host=...&port=...&user=...` 交给系统默认处理程序。
    fn open_kerminal_ssh(
        &self,
        link: &crate::connection::KerminalSshLink,
    ) -> Result<(), crate::error::ServiceError>;
}
