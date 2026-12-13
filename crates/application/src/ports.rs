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
    CapabilityReport, EngineObservation, Machine, MachineId, MachineSpec, RuntimeCatalog,
    RuntimeDescriptor, RuntimeId, RuntimeKind, RuntimeLock, Timestamp,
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
/// reachable"; it must never be presented as a successful start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EngineErrorCode {
    Unavailable,
    Failed,
    Protocol,
    Rejected,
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

/// What the engine needs to launch one session. The spec already includes
/// pending changes; the runtime lock is passed by value so the adapter cannot
/// silently consult a newer runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartRequest {
    pub machine_id: MachineId,
    pub generation: u64,
    pub spec: MachineSpec,
    pub runtime: RuntimeLock,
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

/// Virtualization backend contract.
///
/// P04 ships only a "no engine" adapter: it reports `Unavailable` and never
/// returns a `Running` observation. Real adapters arrive in P06/P08.
pub trait EngineGateway: Send + Sync {
    /// 占位引擎只返回不可用；真实能力必须由后续适配器提供。
    fn probe(&self) -> Result<CapabilityReport, EngineError>;
    /// 占位引擎不产生启动观测，绝不伪造 Running。
    fn start(&self, request: &StartRequest) -> Result<EngineObservation, EngineError>;
    /// 占位引擎不产生停止观测，状态只能由真实引擎确认。
    fn stop(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError>;
    /// 占位引擎不产生暂停观测，避免虚假生命周期。
    fn pause(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError>;
    /// 占位引擎不产生继续观测，避免虚假生命周期。
    fn resume(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError>;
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
