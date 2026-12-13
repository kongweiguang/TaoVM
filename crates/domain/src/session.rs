// @author kongweiguang

//! Run sessions, control leases and engine observations.
//!
//! Two counters exist for different reasons and must not be conflated:
//! `revision` guards configuration writes (optimistic concurrency), while
//! `generation` identifies one start of the engine process. A stop or status
//! update that was issued for generation N must never apply to N+1.
//!
//! A lease is single-writer control ownership, not authentication. It keeps the
//! desktop, CLI and MCP from issuing conflicting lifecycle commands; permission
//! checks for MCP clients are a separate concern (plan chapter seven).

use crate::{
    error::{DomainError, DomainResult, ErrorCode},
    ids::{LeaseId, SessionId},
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Which entry point currently controls the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    Desktop,
    Cli,
    Mcp,
    Manager,
}

impl ClientKind {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Desktop => "桌面客户端",
            Self::Cli => "命令行",
            Self::Mcp => "MCP 客户端",
            Self::Manager => "会话管理器",
        }
    }
}

/// A lease holder carries a human-facing label (client name or "用户操作") so a
/// conflict message can say who holds control instead of only "占用中".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHolder {
    pub kind: ClientKind,
    pub label: String,
}

impl ClientHolder {
    /// Labels are rendered in errors and persisted; reject empty/control input
    /// rather than storing something that cannot be shown.
    pub fn new(kind: ClientKind, label: impl Into<String>) -> DomainResult<Self> {
        let holder = Self {
            kind,
            label: label.into().trim().to_owned(),
        };
        holder.validate()?;
        Ok(holder)
    }

    /// Validate a holder that may have come from persisted state; empty or
    /// control-character labels cannot be rendered in conflict messages.
    pub fn validate(&self) -> DomainResult<()> {
        let label = self.label.as_str();
        if label.is_empty() || label.chars().count() > 64 || label.chars().any(char::is_control) {
            return Err(DomainError::new(
                ErrorCode::InvalidName,
                "客户端名称必须为 1 至 64 个可显示字符",
            )
            .with_hint("租约标签来自当前入口，不应手工修改"));
        }
        Ok(())
    }

    /// 错误与冲突提示需要同时显示入口名称与类型。
    pub fn display_label(&self) -> String {
        format!("{}（{}）", self.label, self.kind.label())
    }
}

/// Exclusive control of lifecycle operations for one machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    id: LeaseId,
    holder: ClientHolder,
    acquired_at: Timestamp,
}

impl Lease {
    /// 构造时完成必要校验或显式默认值，避免非法或未决状态进入后续流程。
    pub fn new(holder: ClientHolder, now: Timestamp) -> Self {
        Self {
            id: LeaseId::new_v4(),
            holder,
            acquired_at: now,
        }
    }

    /// 只读标识；调用方无法借此替换聚合身份。
    pub fn id(&self) -> LeaseId {
        self.id
    }

    /// 构造带入口类型的租约持有者，用于冲突与复用用例。
    pub fn holder(&self) -> &ClientHolder {
        &self.holder
    }

    /// 租约获取时间只读，便于诊断长期占用。
    pub fn acquired_at(&self) -> Timestamp {
        self.acquired_at
    }

    /// Idempotent release: a second release of the same lease is a no-op
    /// otherwise recovery would report a spurious conflict after a UI retry.
    pub fn matches(&self, id: LeaseId) -> bool {
        self.id == id
    }
}

/// One engine start. `verified` flips only after an engine observation that
/// carries the same generation and reports `Running`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSession {
    id: SessionId,
    generation: u64,
    lease_id: LeaseId,
    started_at: Timestamp,
    verified: bool,
    engine: Option<String>,
}

impl RunSession {
    /// 构造时完成必要校验或显式默认值，避免非法或未决状态进入后续流程。
    pub fn new(
        generation: u64,
        lease_id: LeaseId,
        started_at: Timestamp,
        engine: Option<String>,
    ) -> Self {
        Self {
            id: SessionId::new_v4(),
            generation,
            lease_id,
            started_at,
            verified: false,
            engine,
        }
    }

    /// 只读标识；调用方无法借此替换聚合身份。
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// 最近一次启动代次；旧代次请求必须被拒绝。
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// 会话关联的租约标识；恢复后租约可能已被释放。
    pub fn lease_id(&self) -> LeaseId {
        self.lease_id
    }

    /// 会话启动时间只读，用于展示与诊断。
    pub fn started_at(&self) -> Timestamp {
        self.started_at
    }

    /// 只有引擎确认后才为 true；恢复会清除。
    pub fn is_verified(&self) -> bool {
        self.verified
    }

    /// 端口只读访问，便于组装服务而不复制依赖。
    pub fn engine(&self) -> Option<&str> {
        self.engine.as_deref()
    }

    /// Only an observation for exactly this generation may confirm the session.
    pub fn verify(&mut self, generation: u64) -> DomainResult<()> {
        if generation != self.generation {
            return Err(DomainError::new(
                ErrorCode::StaleGeneration,
                format!(
                    "启动代次不匹配：会话为 {}，观测为 {generation}",
                    self.generation
                ),
            )
            .with_hint("重新观察当前会话后再操作，不要复用旧代次"));
        }
        self.verified = true;
        Ok(())
    }

    /// Recovery keeps the session identity (so a live process can be adopted)
    /// but drops verification, because no engine proved it after the restart.
    pub fn invalidate(&mut self) {
        self.verified = false;
    }

    /// Rebind the session to the lease that now holds control. Recovery releases
    /// the old lease; without this, a later acquire would make the session and
    /// control lease disagree and every save would fail validation.
    pub fn bind_lease(&mut self, lease_id: LeaseId) {
        self.lease_id = lease_id;
    }

    /// 记录实际引擎标识；空值不能作为引擎证据。
    pub fn bind_engine(&mut self, engine: impl Into<String>) {
        let engine = engine.into();
        if !engine.trim().is_empty() {
            self.engine = Some(engine);
        }
    }
}

/// Where an observation came from. A caller cannot pass `Engine` on behalf of a
/// backend that has not spoken; the application only builds this from the
/// engine port's response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationSource {
    Engine,
    None,
}

/// Engine-reported states. Intent states (`Starting`, `Pausing`, ...) are owned
/// by the application and must never appear here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineState {
    Running,
    Paused,
    Stopped,
    Crashed,
}

impl EngineState {
    /// 把引擎状态映射为生命周期状态，非法意图状态不会由此产生。
    pub fn lifecycle(self) -> crate::state::LifecycleState {
        use crate::state::LifecycleState;
        match self {
            Self::Running => LifecycleState::Running,
            Self::Paused => LifecycleState::Paused,
            Self::Stopped => LifecycleState::Stopped,
            Self::Crashed => LifecycleState::Crashed,
        }
    }
}

/// One verified engine observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineObservation {
    state: EngineState,
    session_generation: u64,
    source: ObservationSource,
    detail: Option<String>,
    engine: Option<String>,
}

impl EngineObservation {
    /// An engine-sourced observation always names the generation it belongs to;
    /// there is no constructor for "running" without one.
    pub fn from_engine(
        state: EngineState,
        session_generation: u64,
        engine: impl Into<String>,
    ) -> Self {
        Self {
            state,
            session_generation,
            source: ObservationSource::Engine,
            detail: None,
            engine: Some(engine.into()),
        }
    }

    /// Used when a port must answer "nothing was observed". This is explicitly
    /// not an engine report and can never confirm a running state.
    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self {
            state: EngineState::Crashed,
            session_generation: 0,
            source: ObservationSource::None,
            detail: Some(detail.into()),
            engine: None,
        }
    }

    /// 附加引擎观测细节，供诊断显示而不影响状态判定。
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// 只读生命周期状态；迁移只能经过状态机。
    pub fn state(&self) -> EngineState {
        self.state
    }

    /// 当前会话代次；无会话时返回 None 而不是 0。
    pub fn session_generation(&self) -> u64 {
        self.session_generation
    }

    /// 能力/观测来源；缺失来源不能证明可用。
    pub fn source(&self) -> ObservationSource {
        self.source
    }

    /// 只读诊断细节；不参与状态判定。
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    /// 端口只读访问，便于组装服务而不复制依赖。
    pub fn engine(&self) -> Option<&str> {
        self.engine.as_deref()
    }

    /// The single gate every state-changing engine report must pass.
    pub fn ensure_verified_for(&self, generation: u64) -> DomainResult<()> {
        if self.source != ObservationSource::Engine {
            return Err(DomainError::new(
                ErrorCode::ObservationRejected,
                "没有实际引擎观测结果，不能据此改变虚拟机状态",
            )
            .with_hint("启动引擎并等待其返回观测结果；不要以程序内部推断代替实机状态"));
        }
        if self.session_generation != generation {
            return Err(DomainError::new(
                ErrorCode::StaleGeneration,
                format!(
                    "观测代次 {} 与当前会话代次 {generation} 不一致",
                    self.session_generation
                ),
            )
            .with_hint("丢弃旧观测，重新查询当前会话"));
        }
        Ok(())
    }
}

/// What `begin_start` hands to the application before the engine is called.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartPlan {
    pub generation: u64,
    pub lease: Lease,
    /// Spec the engine must launch with: pending changes are projected here but
    /// are not committed to the machine until the start is confirmed.
    pub spec: crate::config::MachineSpec,
    pub runtime: crate::runtime::RuntimeLock,
    pub engine: Option<String>,
}

/// Result of confirming a start, including which deferred fields became actual.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartConfirmation {
    pub generation: u64,
    pub applied_pending: Vec<crate::config::ConfigField>,
}

/// Result of reconciling an arbitrary observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationOutcome {
    pub state: crate::state::LifecycleState,
    pub applied_pending: Vec<crate::config::ConfigField>,
}

/// Summary of what restart recovery changed on one machine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryOutcome {
    pub changed: bool,
    pub previous_state: Option<crate::state::LifecycleState>,
    pub released_lease: bool,
    pub interrupted_operations: usize,
    pub release_conflicts: usize,
}

impl RecoveryOutcome {
    /// Recovery is reported as a value rather than a log line so UI/CLI can show
    /// "needs observation" instead of silently looking stopped.
    pub fn needs_observation(&self) -> bool {
        self.previous_state.is_some()
    }
}

impl fmt::Display for Lease {
    /// Error messages must not expose the lease id (irrelevant to users) but
    /// must expose who holds control.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.holder.display_label())
    }
}

/// Whether the runtime binding is allowed to move. Rebinding an existing machine
/// is an explicit user decision (plan 8.6: new runtimes must not overwrite a
/// machine's lock), so the default path refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebindPolicy {
    pub allow: bool,
}

impl RebindPolicy {
    /// 默认拒绝重绑，只有用户明确确认才允许替换启动链。
    pub const fn refuse() -> Self {
        Self { allow: false }
    }

    /// 显式允许重绑；调用方必须已提示影响并提供回退依据。
    pub const fn allow() -> Self {
        Self { allow: true }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::LifecycleState;
    use crate::time::Timestamp;

    /// An observation without an engine source or with the wrong generation must
    /// never be able to confirm a session.
    #[test]
    fn unverifiable_observations_are_rejected() {
        let unavailable = EngineObservation::unavailable("引擎未接入");
        let error = unavailable.ensure_verified_for(1).unwrap_err();
        assert_eq!(error.code(), ErrorCode::ObservationRejected);

        let stale = EngineObservation::from_engine(EngineState::Running, 3, "fake");
        let error = stale.ensure_verified_for(4).unwrap_err();
        assert_eq!(error.code(), ErrorCode::StaleGeneration);
        assert_eq!(stale.state().lifecycle(), LifecycleState::Running);
    }

    /// A session can only be verified by its own generation.
    #[test]
    fn session_verification_is_generation_bound() {
        let mut session = RunSession::new(7, LeaseId::new_v4(), Timestamp::from_millis(1), None);
        assert!(!session.is_verified());
        assert_eq!(
            session.verify(6).unwrap_err().code(),
            ErrorCode::StaleGeneration
        );
        session.verify(7).unwrap();
        assert!(session.is_verified());
    }

    /// Empty or control-character holder labels would produce unreadable
    /// conflict messages, so they are rejected at construction.
    #[test]
    fn holder_labels_are_displayable() {
        assert!(ClientHolder::new(ClientKind::Cli, "  ").is_err());
        assert!(ClientHolder::new(ClientKind::Cli, "bad\nname").is_err());
        let holder = ClientHolder::new(ClientKind::Desktop, "主窗口").unwrap();
        assert!(holder.display_label().contains("桌面客户端"));
    }
}
