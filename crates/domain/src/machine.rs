// @author kongweiguang

//! The machine aggregate.
//!
//! `Machine` separates five things the plan requires to stay distinct:
//! desired spec, pending changes, observed lifecycle, run session/lease, and the
//! pinned runtime. Every mutating method validates the lifecycle rules and bumps
//! `revision`; persistence uses that revision for compare-and-swap so two
//! clients cannot overwrite each other. Engine-reported facts are the only input
//! allowed to move a session to `Running`.

use crate::{
    capability::{CapabilityId, CapabilityReport},
    config::{
        ChangeEffect, ChangeOutcome, ConfigChange, ConfigField, MachineName, MachineSpec,
        PendingChanges,
    },
    error::{DomainError, DomainResult, ErrorCode},
    guest::HostPlatform,
    ids::{MachineId, OperationId},
    operation::{AdvanceOutcome, CancelDisposition, Operation, OperationKind, OperationStage},
    runtime::{FirmwareDigests, FirmwareSelection, RuntimeDescriptor, RuntimeLock},
    session::{
        ClientHolder, EngineObservation, EngineState, Lease, ObservationOutcome, RebindPolicy,
        RecoveryOutcome, RunSession, StartConfirmation, StartPlan,
    },
    state::{LifecycleState, ObservedState},
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Result of binding a runtime, distinguishing "first bind" from a no-op.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeBindOutcome {
    pub changed: bool,
    pub rebound: bool,
}

/// The aggregate root for one virtual machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Machine {
    id: MachineId,
    host: HostPlatform,
    spec: MachineSpec,
    pending: PendingChanges,
    observed: ObservedState,
    session: Option<RunSession>,
    lease: Option<Lease>,
    generation: u64,
    prior_state: Option<LifecycleState>,
    runtime: Option<RuntimeLock>,
    previous_runtimes: Vec<RuntimeLock>,
    capabilities: CapabilityReport,
    operations: BTreeMap<OperationId, Operation>,
    revision: u64,
    created_at: Timestamp,
    updated_at: Timestamp,
    /// 无损从列表移除的时间。放在聚合里而不是偏好文件里，是因为它必须跨
    /// 重启保留、参与修订 CAS，并在永久删除前作为“目标已移除”的持久事实；
    /// 旧记录缺少该字段时按未移除读取，投影字节也保持兼容。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    removed_at: Option<Timestamp>,
}

impl Machine {
    /// Create a machine that has never run. `Stopped` is factual (there is no
    /// engine session), not an assumption about a backend.
    pub fn create(
        id: MachineId,
        spec: MachineSpec,
        host: HostPlatform,
        now: Timestamp,
    ) -> DomainResult<Self> {
        spec.validate(host)?;
        Ok(Self {
            id,
            host,
            spec,
            pending: PendingChanges::default(),
            observed: ObservedState::new(LifecycleState::Stopped, now),
            session: None,
            lease: None,
            generation: 0,
            prior_state: None,
            runtime: None,
            previous_runtimes: Vec::new(),
            capabilities: CapabilityReport::unverified(),
            operations: BTreeMap::new(),
            revision: 1,
            created_at: now,
            updated_at: now,
            removed_at: None,
        })
    }

    /// 只读标识；调用方无法借此替换聚合身份。
    pub fn id(&self) -> MachineId {
        self.id
    }

    /// 创建时绑定的宿主平台；配置校验依赖它。
    pub fn host(&self) -> HostPlatform {
        self.host
    }

    /// 只读期望配置；修改必须经过变更规则。
    pub fn spec(&self) -> &MachineSpec {
        &self.spec
    }

    /// 只读名称；重命名是立即生效的配置变更。
    pub fn name(&self) -> &MachineName {
        &self.spec.name
    }

    /// 只读待生效项；清空与记录由状态机控制。
    pub fn pending(&self) -> &PendingChanges {
        &self.pending
    }

    /// 只读观测状态；不能据此推断未经引擎确认的事实。
    pub fn observed(&self) -> &ObservedState {
        &self.observed
    }

    /// 只读生命周期状态；迁移只能经过状态机。
    pub fn state(&self) -> LifecycleState {
        self.observed.state()
    }

    /// 只读会话；没有会话时返回 None。
    pub fn session(&self) -> Option<&RunSession> {
        self.session.as_ref()
    }

    /// 只读控制租约；没有租约表示无人控制。
    pub fn lease(&self) -> Option<&Lease> {
        self.lease.as_ref()
    }

    /// 最近一次启动代次；旧代次请求必须被拒绝。
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// 当前会话代次；无会话时返回 None 而不是 0。
    pub fn session_generation(&self) -> Option<u64> {
        self.session.as_ref().map(RunSession::generation)
    }

    /// 只读运行时锁；切换必须显式重绑。
    pub fn runtime(&self) -> Option<&RuntimeLock> {
        self.runtime.as_ref()
    }

    /// 只读历史锁，用于审计与回退说明。
    pub fn previous_runtimes(&self) -> &[RuntimeLock] {
        &self.previous_runtimes
    }

    /// 只读能力报告；替换时必须带实际引擎来源。
    pub fn capabilities(&self) -> &CapabilityReport {
        &self.capabilities
    }

    /// 只读任务集合；推进必须经过任务方法。
    pub fn operations(&self) -> impl Iterator<Item = &Operation> {
        self.operations.values()
    }

    /// 按标识查询任务；缺失返回 None 而不是空任务。
    pub fn operation(&self, id: OperationId) -> Option<&Operation> {
        self.operations.get(&id)
    }

    /// 配置修订号；写入必须携带该值做 CAS。
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// 创建时间只读，便于审计与诊断。
    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    /// 更新时间只读，便于判断记录新鲜度。
    pub fn updated_at(&self) -> Timestamp {
        self.updated_at
    }

    /// 是否已从工作台列表无损移除。移除只写这个标记，磁盘、目录与投影保持
    /// 原样；永久删除是另一个需要单独本地确认的流程。
    pub fn is_removed(&self) -> bool {
        self.removed_at.is_some()
    }

    /// 最近一次从列表移除的时间；恢复后清除。
    pub fn removed_at(&self) -> Option<Timestamp> {
        self.removed_at
    }

    /// 无损标记“从列表移除”。
    ///
    /// 只允许已结算停机、没有会话/租约且没有未结束任务的记录：隐藏一台仍在
    /// 运行或正在写盘的机器会让用户失去可见入口，也会让永久删除的前提无法
    /// 证明。此方法不触碰磁盘，因此取消或失败不会丢失任何文件。
    pub fn remove_from_list(&mut self, now: Timestamp) -> DomainResult<()> {
        if self.removed_at.is_some() {
            return Err(
                DomainError::new(ErrorCode::InvalidTransition, "虚拟机已经在已移除列表中")
                    .with_hint("在侧栏的“已移除”分组中恢复或永久删除"),
            );
        }
        self.ensure_settled_and_quiet()?;
        self.removed_at = Some(now);
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// 从已移除列表恢复。恢复只清除标记并推进修订，不改配置、磁盘或投影；
    /// 只有确实处于已移除状态的记录才允许调用，避免把误点的恢复当成成功。
    pub fn restore_from_list(&mut self, now: Timestamp) -> DomainResult<()> {
        if self.removed_at.is_none() {
            return Err(
                DomainError::new(ErrorCode::InvalidTransition, "虚拟机不在已移除列表中")
                    .with_hint("刷新列表后再操作"),
            );
        }
        self.removed_at = None;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// 移除/永久删除共用的停机静默前提：状态已结算，没有会话、租约或未结束
    /// 任务。把这些规则留在领域层，避免 Manager/UI 各自拼出不一致的判断。
    fn ensure_settled_and_quiet(&self) -> DomainResult<()> {
        if !self.state().is_settled() {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                format!("虚拟机{}时不能从列表移除或永久删除", self.state().label()),
            )
            .with_hint("先正常关机；状态待确认时先观测或恢复状态"));
        }
        if self.session.is_some() || self.lease.is_some() {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                "虚拟机仍有活动会话或控制租约",
            )
            .with_hint("等待会话结束并确认已关机后再操作"));
        }
        if let Some(operation) = self
            .operations
            .values()
            .find(|operation| !operation.status().is_terminal())
        {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                format!(
                    "虚拟机还有未结束的任务（{} · {}）",
                    operation.kind().label(),
                    operation.status().label()
                ),
            )
            .with_hint("在顶部任务面板等待任务结束，或先处理中断任务后再操作"));
        }
        Ok(())
    }

    /// 已移除记录不能被直接修改或启动：必须先恢复回列表，避免后台入口
    /// 绕过界面继续写一台用户已经隐藏的机器。
    fn ensure_not_removed(&self) -> DomainResult<()> {
        if self.removed_at.is_some() {
            return Err(
                DomainError::new(ErrorCode::InvalidTransition, "虚拟机已从列表移除")
                    .with_hint("先在侧栏的“已移除”分组中恢复，再继续操作"),
            );
        }
        Ok(())
    }

    /// Apply a batch atomically: either every change is accepted or the machine
    /// is untouched. A partial edit would leave pending changes that disagree
    /// with the spec shown to the user.
    pub fn apply_changes(
        &mut self,
        changes: Vec<ConfigChange>,
        now: Timestamp,
    ) -> DomainResult<Vec<ChangeOutcome>> {
        if changes.is_empty() {
            return Ok(Vec::new());
        }
        self.ensure_not_removed()?;
        let mut working = self.clone();
        let mut outcomes = Vec::with_capacity(changes.len());
        for change in changes {
            outcomes.push(working.apply_change(change, now)?);
        }
        *self = working;
        Ok(outcomes)
    }

    /// Apply one change according to its declared effect and current lifecycle.
    fn apply_change(
        &mut self,
        change: ConfigChange,
        now: Timestamp,
    ) -> DomainResult<ChangeOutcome> {
        let effect = change.field.effect();
        if effect == ChangeEffect::Immutable {
            return Err(DomainError::new(
                ErrorCode::ImmutableField,
                format!("「{}」创建后不可修改", change.field.label()),
            )
            .with_hint("新建一台虚拟机，而不是修改系统架构"));
        }

        // Firmware is pinned by the runtime lock together with its digests. A spec
        // edit alone would leave machine.json and runtime.lock contradicting each
        // other, so the only accepted path is an explicit rebind.
        if change.field == crate::config::ConfigField::Firmware {
            return Err(DomainError::new(
                ErrorCode::RequiresStopped,
                "固件选择必须通过重新绑定运行时应用",
            )
            .with_hint("在运行环境设置中选择运行时与固件；TaoVM 会同时更新锁与固件摘要"));
        }

        let active = self.state().is_active();
        if effect == ChangeEffect::RequiresStopped && active {
            return Err(DomainError::new(
                ErrorCode::RequiresStopped,
                format!(
                    "虚拟机{}时不能修改「{}」",
                    self.state().label(),
                    change.field.label()
                ),
            )
            .with_hint("关机后再修改；运行中的变更只能进入待生效列表"));
        }

        let prospective = change.apply_to(&self.spec)?;
        prospective.validate(self.host)?;
        let field = change.field;

        let outcome = if effect == ChangeEffect::NextStart && active {
            let mut next_pending = self.pending.clone();
            next_pending.record(change);
            // Validate the deferred projection now, not at start time, so the UI
            // can show a real error while the user is editing.
            let projected = next_pending.apply_to(&self.spec)?;
            projected
                .validate(self.host)
                .map_err(|error| DomainError::new(ErrorCode::PendingInvalid, error.to_string()))?;
            self.pending = next_pending;
            ChangeOutcome {
                field,
                effect,
                applied: false,
            }
        } else {
            // An edit applied now supersedes a deferred value for the same field;
            // otherwise a later start would silently overwrite the newer choice.
            self.pending.remove(field);
            self.spec = prospective;
            ChangeOutcome {
                field,
                effect,
                applied: true,
            }
        };

        self.revision += 1;
        self.touch(now);
        Ok(outcome)
    }

    /// Discard deferred edits, returning the fields whose pending value was
    /// actually removed.
    ///
    /// This is the only real undo for a pending change. Submitting the committed
    /// value through [`Self::apply_changes`] would record it *again* as a deferred
    /// edit while the machine is active, so a user could never drop a deferred
    /// value that way. The committed spec is untouched: pending changes are a
    /// next-start projection, not a second configuration. Entries are removed
    /// under the same clone-then-commit discipline as [`Self::apply_changes`], and
    /// the remaining projection is re-validated because a damaged record must be
    /// reported instead of silently kept. Nothing is written when no listed field
    /// was pending, so a stale UI button cannot bump the revision.
    pub fn discard_pending(
        &mut self,
        fields: &[ConfigField],
        now: Timestamp,
    ) -> DomainResult<Vec<ConfigField>> {
        if self.pending.is_empty() || fields.is_empty() {
            return Ok(Vec::new());
        }
        let mut working = self.clone();
        let mut removed = Vec::new();
        for field in fields {
            if working.pending.remove(*field) {
                removed.push(*field);
            }
        }
        if removed.is_empty() {
            return Ok(Vec::new());
        }
        let projected = working.pending.apply_to(&working.spec)?;
        projected.validate(working.host)?;
        working.revision += 1;
        working.touch(now);
        *self = working;
        Ok(removed)
    }

    /// Acquire exclusive lifecycle control without starting. Needed after a
    /// client restart, when the persisted session no longer carries a lease.
    pub fn acquire_control(&mut self, holder: ClientHolder, now: Timestamp) -> DomainResult<Lease> {
        if let Some(existing) = &self.lease {
            return Err(DomainError::new(
                ErrorCode::LeaseConflict,
                format!("虚拟机正由 {} 控制", existing.holder().display_label()),
            )
            .with_hint("在该入口完成操作，或先释放控制租约"));
        }
        let lease = Lease::new(holder, now);
        self.lease = Some(lease.clone());
        if let Some(session) = self.session.as_mut() {
            // A recovered, unverified session still belongs to this machine; the
            // new control lease must be recorded in it for later stop/pause saves.
            session.bind_lease(lease.id());
        }
        self.revision += 1;
        self.touch(now);
        Ok(lease)
    }

    /// Release control. Releasing an unknown or already-released lease is a
    /// no-op so a retried UI action cannot drop a newer holder's lease.
    pub fn release_control(&mut self, lease_id: crate::ids::LeaseId, now: Timestamp) -> bool {
        let matches = self
            .lease
            .as_ref()
            .is_some_and(|lease| lease.matches(lease_id));
        if matches {
            self.lease = None;
            self.revision += 1;
            self.touch(now);
        }
        matches
    }

    /// Persist the intent to start and reserve a session generation. Pending
    /// changes are projected into the launch spec but are not committed yet.
    pub fn begin_start(
        &mut self,
        holder: ClientHolder,
        expected_revision: u64,
        now: Timestamp,
    ) -> DomainResult<StartPlan> {
        self.begin_start_inner(holder, expected_revision, now, true)
    }

    /// 为自带预检的执行适配器预留启动代次与会话。
    ///
    /// 为什么需要单独入口：Ubuntu x64 的 Continue 由独立 QEMU 引擎执行，
    /// 它的媒体/运行时/磁盘证据不经过 macOS `EngineGateway` 的能力报告，
    /// 但一旦进入运行仍必须写入同一份领域 `RunSession`，供配对用例验证。
    /// 这里只跳过 `MachineStart` 能力项；状态、租约、固件与配置校验保持与
    /// `begin_start` 完全相同，不提供绕过生命周期不变量的路径。
    pub fn begin_external_start(
        &mut self,
        holder: ClientHolder,
        expected_revision: u64,
        now: Timestamp,
    ) -> DomainResult<StartPlan> {
        self.begin_start_inner(holder, expected_revision, now, false)
    }

    /// `begin_start` 与外部适配器入口共用的状态机实现。
    fn begin_start_inner(
        &mut self,
        holder: ClientHolder,
        expected_revision: u64,
        now: Timestamp,
        require_capability: bool,
    ) -> DomainResult<StartPlan> {
        self.ensure_revision(expected_revision)?;
        self.ensure_not_removed()?;
        if !self.state().is_settled() {
            let hint = if self.state().needs_observation() {
                "先用引擎观测确认虚拟机当前状态"
            } else {
                "等待当前操作完成后再启动"
            };
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                format!("虚拟机{}时不能启动", self.state().label()),
            )
            .with_hint(hint));
        }
        let runtime = self.runtime.clone().ok_or_else(|| {
            DomainError::new(ErrorCode::RuntimeMissing, "虚拟机尚未绑定运行时，不能启动")
                .with_hint("在配置中选择已校验的运行时与固件")
        })?;
        // A capability report may identify the runtime it was probed from. If it
        // disagrees with the machine lock, the evidence does not apply to this
        // boot chain and must not unlock the start.
        if let Some(source) = self.capabilities.source()
            && let Some(reported) = source.runtime
            && reported != runtime.runtime
        {
            return Err(DomainError::new(
                ErrorCode::RuntimeApiMismatch,
                format!(
                    "能力报告来自运行时 {reported}，与虚拟机锁定的 {} 不一致",
                    runtime.runtime
                ),
            )
            .with_hint("按锁定的运行时重新探测能力，或显式切换运行时绑定"));
        }
        // The spec's firmware intent and the lock's pinned firmware must agree.
        // Editing firmware without rebinding is allowed as an intent, but start
        // must fail until the boot chain is explicitly re-pinned.
        if self.spec.firmware != runtime.firmware {
            return Err(DomainError::new(
                ErrorCode::RuntimeLocked,
                "固件选择与运行时锁不一致，不能启动",
            )
            .with_hint("重新绑定运行时与固件，使锁记录与实际启动链一致"));
        }
        if require_capability {
            self.capabilities.require(CapabilityId::MachineStart)?;
        }
        if let Some(existing) = &self.lease {
            return Err(DomainError::new(
                ErrorCode::LeaseConflict,
                format!("虚拟机正由 {} 控制", existing.holder().display_label()),
            )
            .with_hint("结束该入口的操作后重试"));
        }

        let launch_spec = self.pending.apply_to(&self.spec)?;
        launch_spec.validate(self.host)?;

        let lease = Lease::new(holder, now);
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| DomainError::new(ErrorCode::InvalidSpec, "启动代次溢出"))?;
        let session = RunSession::new(self.generation, lease.id(), now, self.engine_label());
        self.lease = Some(lease.clone());
        self.session = Some(session);
        self.prior_state = None;
        self.observed.set(LifecycleState::Starting, now, None)?;
        self.revision += 1;
        self.touch(now);

        Ok(StartPlan {
            generation: self.generation,
            lease,
            spec: launch_spec,
            runtime,
            engine: self.engine_label(),
        })
    }

    /// Confirm a start with an engine observation for the reserved generation.
    /// This is the only path that commits pending changes and flips the session
    /// to verified.
    pub fn confirm_running(
        &mut self,
        observation: &EngineObservation,
        now: Timestamp,
    ) -> DomainResult<StartConfirmation> {
        let snapshot = self.pending.changes().to_vec();
        self.confirm_running_with_pending_snapshot(observation, now, &snapshot)
    }

    /// 确认启动时只提交本次启动实际携带的 pending 快照。
    ///
    /// 为什么需要快照：启动进入 `Starting` 后仍有其它入口可能修改待生效列表；
    /// 如果确认时提交“最新 pending”，就会出现实际按旧值启动、记录却写成新值。
    /// 这里逐个应用启动时快照，只移除仍与快照相同的待生效项；之后新增或改写的
    /// 待生效项保留到下一次启动，不覆盖启动期间并发的立即生效变更。
    pub fn confirm_running_with_pending_snapshot(
        &mut self,
        observation: &EngineObservation,
        now: Timestamp,
        launch_pending: &[ConfigChange],
    ) -> DomainResult<StartConfirmation> {
        let session = self.session.as_ref().ok_or_else(|| {
            DomainError::new(ErrorCode::InvalidTransition, "没有运行会话可确认")
                .with_hint("先申请启动并在引擎中确认")
        })?;
        observation.ensure_verified_for(session.generation())?;
        if observation.state() != EngineState::Running {
            return Err(DomainError::new(
                ErrorCode::ObservationRejected,
                format!(
                    "引擎报告「{}」，不能确认启动成功",
                    observation.state().lifecycle().label()
                ),
            )
            .with_hint("等待引擎真正进入运行状态"));
        }
        if !matches!(
            self.state(),
            LifecycleState::Starting | LifecycleState::Resuming | LifecycleState::Unknown
        ) {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                format!("虚拟机{}时不能确认启动", self.state().label()),
            ));
        }

        let generation = session.generation();
        let was_starting = self.state() == LifecycleState::Starting;
        if let Some(session) = self.session.as_mut() {
            session.verify(generation)?;
            if let Some(engine) = observation.engine() {
                session.bind_engine(engine);
            }
        }
        self.observed.set(
            LifecycleState::Running,
            now,
            observation.detail().map(str::to_owned),
        )?;
        self.prior_state = None;

        // Pending changes are committed only for a fresh start. Reconnecting to
        // a live machine (Unknown) must not apply edits that were never part of
        // its launch; only the launch snapshot is committed.
        let applied_pending = if was_starting {
            self.apply_pending_launch_snapshot(launch_pending)?
        } else {
            Vec::new()
        };

        self.revision += 1;
        self.touch(now);
        Ok(StartConfirmation {
            generation,
            applied_pending,
        })
    }

    /// 提交一次实际启动携带的 pending 快照（供不创建领域 RunSession 的
    /// Ubuntu 试用/安装/断网 Continue 成功后写回已提交配置）。
    ///
    /// 只提交启动快照，且只移除仍与快照相同的 pending 项；并发期间新写入的
    /// 待生效值保留到下一次启动；提交后必须通过领域校验。
    pub fn commit_pending_launch_snapshot(
        &mut self,
        launch_pending: &[ConfigChange],
        now: Timestamp,
    ) -> DomainResult<Vec<ConfigField>> {
        let applied = self.apply_pending_launch_snapshot(launch_pending)?;
        if !applied.is_empty() {
            self.revision += 1;
            self.touch(now);
        }
        Ok(applied)
    }

    /// 把启动时快照应用到当前已提交 spec，并仅移除与快照完全相同的 pending。
    fn apply_pending_launch_snapshot(
        &mut self,
        launch_pending: &[ConfigChange],
    ) -> DomainResult<Vec<ConfigField>> {
        let mut next_spec = self.spec.clone();
        let mut applied = Vec::with_capacity(launch_pending.len());
        let mut spec_changed = false;
        for change in launch_pending {
            // 只提交仍与启动快照完全相同的 pending 项：启动期间若已被放弃、
            // 被立即生效修改覆盖或改成了新的待生效值，旧快照不得写回 spec 覆盖
            // 新配置，也不能复活已放弃的更改。
            let still_pending = self
                .pending
                .changes()
                .iter()
                .any(|current| current == change);
            if !still_pending {
                continue;
            }
            let candidate = change.apply_to(&next_spec)?;
            let field_changed = candidate != next_spec;
            if field_changed {
                next_spec = candidate;
                spec_changed = true;
            }
            let removed = self.pending.remove(change.field);
            // 重复提交同一启动快照时 spec 已一致且 pending 已清除，不产生空修订。
            if field_changed || removed {
                applied.push(change.field);
            }
        }
        if spec_changed {
            next_spec.validate(self.host)?;
            self.spec = next_spec;
        }
        Ok(applied)
    }

    /// Engine start failed or its observation was rejected. The machine returns
    /// to `Stopped`, keeps pending changes for a retry, and releases control.
    pub fn abort_start(&mut self, reason: &str, now: Timestamp) -> DomainResult<()> {
        if self.state() != LifecycleState::Starting {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                format!("虚拟机{}时不能撤销启动", self.state().label()),
            ));
        }
        self.observed
            .set(LifecycleState::Stopped, now, Some(reason.to_owned()))?;
        self.session = None;
        self.lease = None;
        self.prior_state = None;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// Request a pause for the running session held by `lease_id`.
    pub fn begin_pause(
        &mut self,
        lease_id: crate::ids::LeaseId,
        now: Timestamp,
    ) -> DomainResult<()> {
        if self.state() != LifecycleState::Running {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                format!("虚拟机{}时不能暂停", self.state().label()),
            ));
        }
        self.ensure_verified_session()?;
        self.ensure_lease(lease_id)?;
        self.prior_state = Some(self.state());
        self.observed.set(LifecycleState::Pausing, now, None)?;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// Confirm a pause with an engine observation for the current generation.
    pub fn confirm_paused(
        &mut self,
        observation: &EngineObservation,
        now: Timestamp,
    ) -> DomainResult<()> {
        let generation = self.ensure_verified_session()?;
        observation.ensure_verified_for(generation)?;
        if observation.state() != EngineState::Paused {
            return Err(DomainError::new(
                ErrorCode::ObservationRejected,
                format!(
                    "引擎报告「{}」，不能确认暂停",
                    observation.state().lifecycle().label()
                ),
            ));
        }
        if !matches!(
            self.state(),
            LifecycleState::Pausing | LifecycleState::Running | LifecycleState::Paused
        ) {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                format!("虚拟机{}时不能确认暂停", self.state().label()),
            ));
        }
        self.observed.set(
            LifecycleState::Paused,
            now,
            observation.detail().map(str::to_owned),
        )?;
        self.prior_state = None;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// Request resume from a paused session.
    pub fn begin_resume(
        &mut self,
        lease_id: crate::ids::LeaseId,
        now: Timestamp,
    ) -> DomainResult<()> {
        if self.state() != LifecycleState::Paused {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                format!("虚拟机{}时不能继续", self.state().label()),
            ));
        }
        self.ensure_verified_session()?;
        self.ensure_lease(lease_id)?;
        self.prior_state = Some(self.state());
        self.observed.set(LifecycleState::Resuming, now, None)?;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// Validate that an in-place guest reboot is allowed and return the current
    /// generation.
    ///
    /// Why this is not an intent state: `system_reset` keeps the same QEMU process
    /// and the same generation. A reset that fails leaves the machine running, so
    /// the aggregate must not record "restarting" and force a later observation to
    /// guess whether the reboot happened. The rules (running, verified session,
    /// lease holder) are centralized here so every entry point applies them once.
    pub fn ensure_restart_ready(&mut self, lease_id: crate::ids::LeaseId) -> DomainResult<u64> {
        if self.state() != LifecycleState::Running {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                format!("虚拟机{}时不能重启", self.state().label()),
            )
            .with_hint("只有已确认运行中的虚拟机能重启；状态待确认时先刷新状态"));
        }
        let generation = self.ensure_verified_session()?;
        self.ensure_lease(lease_id)?;
        Ok(generation)
    }

    /// Request shutdown for a running or paused session. The generation guard
    /// prevents a stop intended for a previous boot from hitting a new one.
    pub fn begin_stop(
        &mut self,
        lease_id: crate::ids::LeaseId,
        expected_generation: u64,
        now: Timestamp,
    ) -> DomainResult<()> {
        if !matches!(
            self.state(),
            LifecycleState::Running | LifecycleState::Paused
        ) {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                format!("虚拟机{}时不能关机", self.state().label()),
            ));
        }
        let generation = self.ensure_verified_session()?;
        if generation != expected_generation {
            return Err(DomainError::new(
                ErrorCode::StaleGeneration,
                format!("会话代次为 {generation}，请求关闭的是 {expected_generation}"),
            )
            .with_hint("重新获取当前会话代次后再操作"));
        }
        self.ensure_lease(lease_id)?;
        self.prior_state = Some(self.state());
        self.observed.set(LifecycleState::Stopping, now, None)?;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// Confirm shutdown. Ends the session and releases control; pending changes
    /// are kept for the next successful start. A session that was never verified
    /// may still stop, so this uses the reserved generation instead of requiring
    /// a running confirmation first.
    pub fn confirm_stopped(
        &mut self,
        observation: &EngineObservation,
        now: Timestamp,
    ) -> DomainResult<()> {
        let generation = self.session_generation().ok_or_else(|| {
            DomainError::new(ErrorCode::InvalidTransition, "没有运行会话").with_hint("先启动虚拟机")
        })?;
        observation.ensure_verified_for(generation)?;
        if observation.state() != EngineState::Stopped {
            return Err(DomainError::new(
                ErrorCode::ObservationRejected,
                format!(
                    "引擎报告「{}」，不能确认关机",
                    observation.state().lifecycle().label()
                ),
            ));
        }
        if !matches!(
            self.state(),
            LifecycleState::Starting
                | LifecycleState::Running
                | LifecycleState::Pausing
                | LifecycleState::Paused
                | LifecycleState::Resuming
                | LifecycleState::Stopping
                | LifecycleState::Unknown
        ) {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                format!("虚拟机{}时不能确认关机", self.state().label()),
            ));
        }
        self.observed.set(
            LifecycleState::Stopped,
            now,
            observation.detail().map(str::to_owned),
        )?;
        self.session = None;
        self.lease = None;
        self.prior_state = None;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// Confirm a crash that the engine reported while a stop/pause was in flight.
    ///
    /// 为什么需要单独的确认入口：停止用例已把机器置为 `Stopping`，来宾可能在
    /// 宽限内崩溃。引擎给出的 `Crashed` 是同样可靠的会话终态；若只接受 `Stopped`，
    /// `Stopping` 会永久保留并拒绝后续观测/控制。这里与关机一样清除会话、租约、
    /// 待撤销意图，区别只在终态是 `Crashed`，不把崩溃写成正常关机。
    pub fn confirm_crashed(
        &mut self,
        observation: &EngineObservation,
        now: Timestamp,
    ) -> DomainResult<()> {
        let generation = self.session_generation().ok_or_else(|| {
            DomainError::new(ErrorCode::InvalidTransition, "没有运行会话").with_hint("先启动虚拟机")
        })?;
        observation.ensure_verified_for(generation)?;
        if observation.state() != EngineState::Crashed {
            return Err(DomainError::new(
                ErrorCode::ObservationRejected,
                format!(
                    "引擎报告「{}」，不能确认异常退出",
                    observation.state().lifecycle().label()
                ),
            ));
        }
        if !matches!(
            self.state(),
            LifecycleState::Starting
                | LifecycleState::Running
                | LifecycleState::Pausing
                | LifecycleState::Paused
                | LifecycleState::Resuming
                | LifecycleState::Stopping
                | LifecycleState::Unknown
        ) {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                format!("虚拟机{}时不能确认异常退出", self.state().label()),
            ));
        }
        self.observed.set(
            LifecycleState::Crashed,
            now,
            observation.detail().map(str::to_owned),
        )?;
        self.session = None;
        self.lease = None;
        self.prior_state = None;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// Revert an interrupted intent (pause/resume/stop) when the engine call
    /// failed without reporting a new state. The machine returns to the state it
    /// was actually in before the request.
    pub fn abort_intent(&mut self, reason: &str, now: Timestamp) -> DomainResult<()> {
        let prior = self.prior_state.ok_or_else(|| {
            DomainError::new(ErrorCode::InvalidTransition, "没有可撤销的状态转换")
        })?;
        if !matches!(
            self.state(),
            LifecycleState::Pausing | LifecycleState::Resuming | LifecycleState::Stopping
        ) {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                format!("虚拟机{}时没有待撤销的转换", self.state().label()),
            ));
        }
        self.observed.set(prior, now, Some(reason.to_owned()))?;
        self.prior_state = None;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// Reconcile an arbitrary engine observation (status polling, reconnect).
    /// Observations without a session are allowed only for settled states; a
    /// running/paused claim for a machine with no session is rejected as fake.
    pub fn observe(
        &mut self,
        observation: &EngineObservation,
        now: Timestamp,
    ) -> DomainResult<ObservationOutcome> {
        // Intent states are owned by the use case that issued them. Letting an
        // independent status poll confirm or cancel a start/stop/pause would either
        // discard a fresher save or turn a start into a false stop.
        if matches!(
            self.state(),
            LifecycleState::Starting
                | LifecycleState::Pausing
                | LifecycleState::Resuming
                | LifecycleState::Stopping
        ) {
            return Err(DomainError::new(
                ErrorCode::ObservationRejected,
                format!("虚拟机{}，不能由独立观测改写", self.state().label()),
            )
            .with_hint("由发起该操作的用例等待引擎确认；观测只用于待确认或已结算状态"));
        }
        observation.ensure_verified_for(self.session_generation().unwrap_or(0))?;

        if self.session.is_none() {
            return match observation.state() {
                EngineState::Stopped => {
                    self.observed.set(
                        LifecycleState::Stopped,
                        now,
                        observation.detail().map(str::to_owned),
                    )?;
                    self.revision += 1;
                    self.touch(now);
                    Ok(ObservationOutcome {
                        state: LifecycleState::Stopped,
                        applied_pending: Vec::new(),
                    })
                }
                EngineState::Crashed => {
                    self.observed.set(
                        LifecycleState::Crashed,
                        now,
                        observation.detail().map(str::to_owned),
                    )?;
                    self.revision += 1;
                    self.touch(now);
                    Ok(ObservationOutcome {
                        state: LifecycleState::Crashed,
                        applied_pending: Vec::new(),
                    })
                }
                _ => Err(DomainError::new(
                    ErrorCode::ObservationRejected,
                    format!(
                        "没有运行会话，引擎却报告「{}」",
                        observation.state().lifecycle().label()
                    ),
                )
                .with_hint("丢弃该观测并检查引擎进程与会话归属")),
            };
        }

        let generation = self.session_generation().unwrap_or_default();
        let mut applied_pending = Vec::new();
        match observation.state() {
            EngineState::Running => {
                if self.state() == LifecycleState::Starting {
                    let confirmation = self.confirm_running(observation, now)?;
                    applied_pending = confirmation.applied_pending;
                } else {
                    if let Some(session) = self.session.as_mut() {
                        session.verify(generation)?;
                    }
                    self.observed.set(
                        LifecycleState::Running,
                        now,
                        observation.detail().map(str::to_owned),
                    )?;
                    self.prior_state = None;
                    self.revision += 1;
                    self.touch(now);
                }
            }
            EngineState::Paused => {
                if let Some(session) = self.session.as_mut() {
                    session.verify(generation)?;
                }
                self.observed.set(
                    LifecycleState::Paused,
                    now,
                    observation.detail().map(str::to_owned),
                )?;
                self.prior_state = None;
                self.revision += 1;
                self.touch(now);
            }
            EngineState::Stopped => {
                self.confirm_stopped(observation, now)?;
            }
            EngineState::Crashed => {
                self.observed.set(
                    LifecycleState::Crashed,
                    now,
                    observation.detail().map(str::to_owned),
                )?;
                self.session = None;
                self.lease = None;
                self.prior_state = None;
                self.revision += 1;
                self.touch(now);
            }
        }

        Ok(ObservationOutcome {
            state: self.state(),
            applied_pending,
        })
    }

    /// Bind a runtime and firmware. Refuses to move an existing binding unless
    /// the caller explicitly allows a rebind; the previous lock is retained in
    /// history so an operator can see what the machine used to boot.
    pub fn bind_runtime(
        &mut self,
        descriptor: &RuntimeDescriptor,
        firmware: FirmwareSelection,
        digests: FirmwareDigests,
        policy: RebindPolicy,
        now: Timestamp,
    ) -> DomainResult<RuntimeBindOutcome> {
        self.ensure_not_removed()?;
        if self.session.is_some() || !self.state().is_settled() {
            return Err(
                DomainError::new(ErrorCode::RequiresStopped, "只能在确认关机后切换运行时")
                    .with_hint("先关闭虚拟机并等待引擎确认已停止"),
            );
        }
        let lock = RuntimeLock::pin(descriptor, firmware, digests, now)?;
        if let Some(current) = &self.runtime {
            if current.same_boot_chain(&lock) {
                // A previous firmware edit may have changed the spec without a
                // rebind. Binding the same boot chain restores spec/lock agreement;
                // otherwise the machine would carry contradictory firmware intent.
                let synced = self.spec.firmware != lock.firmware;
                if synced {
                    self.spec.firmware = lock.firmware.clone();
                    self.revision += 1;
                    self.touch(now);
                }
                return Ok(RuntimeBindOutcome {
                    changed: synced,
                    rebound: false,
                });
            }
            if !policy.allow {
                return Err(DomainError::new(
                    ErrorCode::RuntimeLocked,
                    format!(
                        "虚拟机已绑定 {}，不能自动切换到 {}",
                        current.display_identity(),
                        lock.display_identity()
                    ),
                )
                .with_hint("这是显式的运行时切换操作；确认影响后再允许替换绑定"));
            }
            self.previous_runtimes.push(current.clone());
        }
        let rebound = self.runtime.is_some();
        // The spec mirrors the pinned firmware so UI and lock cannot disagree.
        self.spec.firmware = lock.firmware.clone();
        self.runtime = Some(lock);
        self.revision += 1;
        self.touch(now);
        Ok(RuntimeBindOutcome {
            changed: true,
            rebound,
        })
    }

    /// Replace the capability report. A report claiming availability without an
    /// engine source is rejected by `CapabilityReport::validate`.
    pub fn set_capabilities(
        &mut self,
        report: CapabilityReport,
        now: Timestamp,
    ) -> DomainResult<()> {
        report.validate()?;
        self.capabilities = report;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// Persist the intent to run a long task. Execution happens in later phases;
    /// the persisted record is what lets a restart resume or abort it.
    pub fn begin_operation(
        &mut self,
        kind: OperationKind,
        now: Timestamp,
    ) -> DomainResult<OperationId> {
        self.ensure_not_removed()?;
        let operation = Operation::new(kind, now);
        let id = operation.id();
        self.operations.insert(id, operation);
        self.revision += 1;
        self.touch(now);
        Ok(id)
    }

    /// 任务阶段推进入口；检查点取消与修订递增统一处理。
    pub fn advance_operation(
        &mut self,
        id: OperationId,
        stage: OperationStage,
        cancellable: bool,
        progress: Option<u8>,
        now: Timestamp,
    ) -> DomainResult<AdvanceOutcome> {
        let operation = self.operation_mut(id)?;
        let outcome = operation.advance(stage, cancellable, progress, now)?;
        self.revision += 1;
        self.touch(now);
        Ok(outcome)
    }

    /// 任务开始入口；排队到执行的转换只走这里。
    pub fn start_operation(
        &mut self,
        id: OperationId,
        stage: OperationStage,
        cancellable: bool,
        now: Timestamp,
    ) -> DomainResult<()> {
        let operation = self.operation_mut(id)?;
        operation.start(stage, cancellable, now)?;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// 记录取消意图；不可取消阶段不会立即停止。
    pub fn request_cancel_operation(
        &mut self,
        id: OperationId,
        now: Timestamp,
    ) -> DomainResult<CancelDisposition> {
        let operation = self.operation_mut(id)?;
        let disposition = operation.request_cancel(now)?;
        self.revision += 1;
        self.touch(now);
        Ok(disposition)
    }

    /// 执行器停止后确认取消，避免提前显示已取消。
    pub fn confirm_operation_cancelled(
        &mut self,
        id: OperationId,
        now: Timestamp,
    ) -> DomainResult<()> {
        let operation = self.operation_mut(id)?;
        operation.confirm_cancelled(now)?;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// 真实完成优先于取消竞争，记录成功。
    pub fn complete_operation(&mut self, id: OperationId, now: Timestamp) -> DomainResult<()> {
        let operation = self.operation_mut(id)?;
        operation.complete(now)?;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// 失败记录原因并结束任务。
    pub fn fail_operation(
        &mut self,
        id: OperationId,
        message: impl Into<String>,
        now: Timestamp,
    ) -> DomainResult<()> {
        let operation = self.operation_mut(id)?;
        operation.fail(message, now)?;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// 从中断处继续；取消意图与可续作约束仍生效。
    pub fn resume_operation(
        &mut self,
        id: OperationId,
        stage: OperationStage,
        cancellable: bool,
        now: Timestamp,
    ) -> DomainResult<()> {
        let operation = self.operation_mut(id)?;
        operation.resume(stage, cancellable, now)?;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// 显式放弃中断任务，转为取消终态。
    pub fn abandon_operation(&mut self, id: OperationId, now: Timestamp) -> DomainResult<()> {
        let operation = self.operation_mut(id)?;
        operation.abandon(now)?;
        self.revision += 1;
        self.touch(now);
        Ok(())
    }

    /// Restart recovery for one machine. A persisted session is not declared
    /// stopped or running: it becomes `Unknown`, loses verification and its
    /// lease, and must be reconciled by an engine observation.
    pub fn recover(&mut self, now: Timestamp) -> DomainResult<RecoveryOutcome> {
        let mut outcome = RecoveryOutcome::default();
        if self.session.is_some() {
            outcome.previous_state = Some(self.state());
            if self.state() != LifecycleState::Unknown {
                self.observed
                    .mark_unknown(now, "客户端重启，等待引擎确认当前状态".to_owned())?;
                outcome.changed = true;
            }
            if let Some(session) = self.session.as_mut() {
                session.invalidate();
            }
            if self.lease.take().is_some() {
                outcome.released_lease = true;
                outcome.changed = true;
            }
            if self.prior_state.take().is_some() {
                outcome.changed = true;
            }
        } else if let Some(lease) = self.lease.take() {
            // A control lease without a session is also stale after a restart.
            let _ = lease;
            outcome.released_lease = true;
            outcome.changed = true;
        }

        for operation in self.operations.values_mut() {
            if operation.interrupt(now) {
                outcome.interrupted_operations += 1;
                outcome.changed = true;
            }
        }

        if outcome.changed {
            self.revision += 1;
            self.touch(now);
        }
        Ok(outcome)
    }

    /// Structural invariants checked after deserialization. Corrupt or
    /// hand-edited records are rejected instead of being "repaired" into a
    /// different machine.
    pub fn validate_structure(&self) -> DomainResult<()> {
        if self.revision == 0 {
            return Err(DomainError::new(
                ErrorCode::CorruptRecord,
                "虚拟机记录缺少修订号",
            ));
        }
        self.spec.validate(self.host)?;
        let prospective = self.pending.apply_to(&self.spec)?;
        prospective
            .validate(self.host)
            .map_err(|error| DomainError::new(ErrorCode::CorruptRecord, error.to_string()))?;
        self.capabilities
            .validate()
            .map_err(|error| DomainError::new(ErrorCode::CorruptRecord, error.to_string()))?;
        if self.removed_at.is_some()
            && (!self.state().is_settled() || self.session.is_some() || self.lease.is_some())
        {
            return Err(DomainError::new(
                ErrorCode::CorruptRecord,
                "已移除记录仍带有活动状态、会话或租约",
            )
            .with_hint("保留数据目录并导出诊断；不要手工删除机器目录"));
        }

        if let Some(lease) = &self.lease {
            lease.holder().validate()?;
        }
        if let Some(runtime) = &self.runtime {
            runtime.validate()?;
            if self.spec.firmware != runtime.firmware {
                return Err(DomainError::new(
                    ErrorCode::CorruptRecord,
                    "配置固件与运行时锁固件不一致",
                )
                .with_hint("固件只能通过重新绑定运行时修改；请保留现场并导出诊断"));
            }
        }
        for runtime in &self.previous_runtimes {
            runtime.validate()?;
        }

        if let Some(session) = &self.session {
            if session.generation() > self.generation {
                return Err(DomainError::new(
                    ErrorCode::CorruptRecord,
                    "会话代次大于机器代次",
                ));
            }
            if let Some(lease) = &self.lease
                && !lease.matches(session.lease_id())
            {
                return Err(DomainError::new(
                    ErrorCode::CorruptRecord,
                    "会话与控制租约不一致",
                ));
            }
        }

        match self.state() {
            LifecycleState::Running => {
                let session = self.session.as_ref().ok_or_else(|| {
                    DomainError::new(ErrorCode::CorruptRecord, "运行中却没有运行会话")
                })?;
                if !session.is_verified() {
                    return Err(DomainError::new(
                        ErrorCode::CorruptRecord,
                        "运行中的会话未经验证",
                    ));
                }
            }
            LifecycleState::Unknown => {
                if self.session.is_none() {
                    return Err(DomainError::new(
                        ErrorCode::CorruptRecord,
                        "待确认状态缺少运行会话",
                    ));
                }
            }
            LifecycleState::Stopped | LifecycleState::Crashed => {
                if self.session.is_some() {
                    return Err(DomainError::new(
                        ErrorCode::CorruptRecord,
                        "已结束状态却保留运行会话",
                    ));
                }
            }
            _ => {
                if self.session.is_none() {
                    return Err(DomainError::new(
                        ErrorCode::CorruptRecord,
                        "活动状态缺少运行会话",
                    ));
                }
            }
        }

        for operation in self.operations.values() {
            if operation.status() == crate::operation::OperationStatus::Queued
                && operation.stage() != OperationStage::Queued
            {
                return Err(DomainError::new(
                    ErrorCode::CorruptRecord,
                    "排队任务带有执行阶段",
                ));
            }
            if operation.status() == crate::operation::OperationStatus::CancelRequested
                && !operation.is_cancel_requested()
            {
                return Err(DomainError::new(
                    ErrorCode::CorruptRecord,
                    "取消状态缺少取消请求标记",
                ));
            }
        }

        if self.updated_at < self.created_at {
            return Err(DomainError::new(
                ErrorCode::CorruptRecord,
                "更新时间早于创建时间",
            ));
        }
        Ok(())
    }

    /// Keep `updated_at` monotonic when the wall clock rolls back. A clock
    /// adjustment is not record corruption and must not make every later save
    /// fail validation.
    fn touch(&mut self, now: Timestamp) {
        self.updated_at = self.updated_at.max(now);
    }

    /// 缺失任务统一返回结构化错误，避免 panic。
    fn operation_mut(&mut self, id: OperationId) -> DomainResult<&mut Operation> {
        self.operations.get_mut(&id).ok_or_else(|| {
            DomainError::new(ErrorCode::OperationMissing, format!("任务 {id} 不存在"))
                .with_hint("刷新任务列表后再操作")
        })
    }

    /// 修订号检查前置，防止旧请求覆盖新配置。
    fn ensure_revision(&self, expected: u64) -> DomainResult<()> {
        if self.revision != expected {
            return Err(DomainError::new(
                ErrorCode::StaleRevision,
                format!(
                    "配置修订已变化：当前 {}，请求基于 {expected}",
                    self.revision
                ),
            )
            .with_hint("重新读取虚拟机后再提交修改"));
        }
        Ok(())
    }

    /// 租约检查区分“没有租约”和“租约已被替换”。
    fn ensure_lease(&self, lease_id: crate::ids::LeaseId) -> DomainResult<()> {
        let lease = self.lease.as_ref().ok_or_else(|| {
            DomainError::new(ErrorCode::LeaseMissing, "当前没有操作租约")
                .with_hint("先申请人或客户端控制，再执行操作")
        })?;
        if !lease.matches(lease_id) {
            return Err(DomainError::new(
                ErrorCode::LeaseConflict,
                format!(
                    "操作租约已失效，当前持有者为 {}",
                    lease.holder().display_label()
                ),
            )
            .with_hint("重新读取控制租约后再操作"));
        }
        Ok(())
    }

    /// 只有引擎确认过的会话才能执行控制操作。
    fn ensure_verified_session(&self) -> DomainResult<u64> {
        let session = self.session.as_ref().ok_or_else(|| {
            DomainError::new(ErrorCode::InvalidTransition, "没有运行会话").with_hint("先启动虚拟机")
        })?;
        if !session.is_verified() {
            return Err(
                DomainError::new(ErrorCode::ObservationRejected, "运行会话尚未经引擎确认")
                    .with_hint("先观测确认当前状态"),
            );
        }
        Ok(session.generation())
    }

    /// 能力来源作为启动引擎标识；没有来源时不伪造。
    fn engine_label(&self) -> Option<String> {
        self.capabilities
            .source()
            .map(|source| format!("{} {}", source.engine, source.version))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{CapabilityEntry, CapabilitySource, CapabilityStatus};
    use crate::guest::{GuestArch, GuestFamily, GuestProfile};
    use crate::ids::{LeaseId, RuntimeId};
    use crate::runtime::{RuntimeApiVersion, RuntimeChannel, RuntimeVersion, Sha256Hex};

    const HOST: HostPlatform = HostPlatform::WindowsX64;

    /// 统一时间来源；领域层不直接读系统时钟。
    fn now(value: i64) -> Timestamp {
        Timestamp::from_millis(value)
    }

    /// 测试用确定摘要，避免依赖真实固件或凭据。
    fn digest(seed: &str) -> Sha256Hex {
        let byte = seed.bytes().fold(0u8, |acc, value| acc.wrapping_add(value));
        Sha256Hex::parse(&format!("{byte:02x}").repeat(32)).unwrap()
    }

    /// 只读期望配置；修改必须经过变更规则。
    fn spec() -> MachineSpec {
        MachineSpec::new(
            MachineName::parse("macOS 开发").unwrap(),
            GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
        )
        .with_cpu_count(8)
        .with_memory_mib(16_384)
        .with_disk_gib(100)
    }

    /// 测试用已验证运行时描述，覆盖并存与锁定场景。
    fn runtime_descriptor() -> RuntimeDescriptor {
        RuntimeDescriptor {
            id: RuntimeId::new_v4(),
            kind: crate::runtime::RuntimeKind::Stambha,
            version: RuntimeVersion::parse("preview.3").unwrap(),
            build: "c3f40085".to_owned(),
            api: RuntimeApiVersion::parse("0.1.0").unwrap(),
            channel: RuntimeChannel::Alpha,
            manifest_sha256: digest("manifest"),
            install_rel: "stambha/preview.3".to_owned(),
            verified: true,
            registered_at: now(1),
        }
    }

    /// 测试用固件摘要，明确是合成值而非真实固件。
    fn digests() -> FirmwareDigests {
        FirmwareDigests {
            edk2_code: digest("edk2"),
            edk2_vars: Some(digest("vars")),
            boot_efi: Some(digest("efi")),
        }
    }

    /// 带引擎来源的可用能力报告，代表已验证后端。
    fn capable() -> CapabilityReport {
        let source = CapabilitySource::new("stambha", "preview.3").unwrap();
        CapabilityReport::from_engine(
            source,
            vec![CapabilityEntry {
                id: CapabilityId::MachineStart,
                status: CapabilityStatus::available("引擎自检通过，已启动 3 次").unwrap(),
            }],
        )
        .unwrap()
    }

    /// 创建带已验证运行时与能力的机器，供生命周期用例复用。
    fn ready_machine() -> Machine {
        let mut machine = Machine::create(MachineId::new_v4(), spec(), HOST, now(10)).unwrap();
        machine
            .bind_runtime(
                &runtime_descriptor(),
                FirmwareSelection::RuntimeDefault,
                digests(),
                RebindPolicy::refuse(),
                now(11),
            )
            .unwrap();
        machine.set_capabilities(capable(), now(12)).unwrap();
        machine
    }

    /// 构造带入口类型的租约持有者，用于冲突与复用用例。
    fn holder() -> ClientHolder {
        ClientHolder::new(crate::session::ClientKind::Desktop, "主窗口").unwrap()
    }

    /// 构造匹配代次的引擎观测，用于确认路径。
    fn running_observation(generation: u64) -> EngineObservation {
        EngineObservation::from_engine(EngineState::Running, generation, "stambha preview.3")
    }

    /// Rename and clipboard are immediate while running; memory is deferred;
    /// firmware is refused; the guest identity can never change.
    #[test]
    fn running_edits_follow_the_effect_table() {
        let mut machine = ready_machine();
        let revision = machine.revision();
        machine.begin_start(holder(), revision, now(20)).unwrap();
        let generation = machine.session_generation().unwrap();
        machine
            .confirm_running(&running_observation(generation), now(21))
            .unwrap();

        let outcomes = machine
            .apply_changes(
                vec![
                    ConfigChange::name(MachineName::parse("重命名").unwrap()),
                    ConfigChange::memory_mib(32_768),
                    ConfigChange::clipboard(crate::config::ClipboardPolicy::Disabled),
                ],
                now(22),
            )
            .unwrap();
        assert_eq!(outcomes.len(), 3);
        assert_eq!(machine.name().as_str(), "重命名");
        assert_eq!(machine.spec().memory_mib, 16_384);
        assert_eq!(machine.pending().len(), 1);

        let error = machine
            .apply_changes(
                vec![ConfigChange::firmware(FirmwareSelection::RuntimeDefault)],
                now(23),
            )
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::RequiresStopped);

        // A running machine cannot change or clear its install image either.
        let image = crate::image::ImageBinding {
            reference_id: 9,
            content_sha256: "c".repeat(64),
            path: "D:\\images\\mac.ipsw".to_owned(),
            display_name: "mac.ipsw".to_owned(),
            family: GuestFamily::Macos,
            platform: "macOS".to_owned(),
            product_version: "27.2.1".to_owned(),
            product_build: "26B131".to_owned(),
            architectures: vec![crate::image::ImageArch::Arm64],
            size_bytes: 1_024,
            trust: crate::image::ImageTrust::Unverified,
        };
        let error = machine
            .apply_changes(vec![ConfigChange::image(Some(image))], now(25))
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::RequiresStopped);
        assert!(machine.spec().image.is_none());

        let error = machine
            .apply_changes(
                vec![ConfigChange::new(
                    ConfigField::Guest,
                    crate::config::ConfigValue::Guest(GuestProfile::new(
                        GuestFamily::Linux,
                        GuestArch::X86_64,
                    )),
                )],
                now(24),
            )
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::ImmutableField);
    }

    /// A failed start keeps deferred edits for the next attempt while the spec
    /// itself stays untouched.
    #[test]
    fn failed_start_keeps_pending_changes() {
        let mut machine = ready_machine();
        let revision = machine.revision();
        machine.begin_start(holder(), revision, now(20)).unwrap();
        let generation = machine.session_generation().unwrap();
        machine
            .confirm_running(&running_observation(generation), now(21))
            .unwrap();
        machine
            .apply_changes(vec![ConfigChange::memory_mib(32_768)], now(22))
            .unwrap();
        let lease = machine.lease().unwrap().id();
        machine.begin_stop(lease, generation, now(23)).unwrap();
        machine
            .confirm_stopped(
                &EngineObservation::from_engine(EngineState::Stopped, generation, "stambha"),
                now(24),
            )
            .unwrap();
        assert_eq!(machine.spec().memory_mib, 16_384);
        assert_eq!(machine.pending().len(), 1);

        let plan = machine
            .begin_start(holder(), machine.revision(), now(25))
            .unwrap();
        assert_eq!(plan.spec.memory_mib, 32_768);
        machine.abort_start("引擎启动失败", now(26)).unwrap();
        assert_eq!(machine.spec().memory_mib, 16_384);
        assert_eq!(machine.pending().len(), 1);
        assert_eq!(machine.state(), LifecycleState::Stopped);
    }

    /// A deferred edit must be removable without touching the committed spec, and
    /// a stale request must not bump the revision. This is the regression guard
    /// for "撤销待应用更改": re-submitting the current value cannot undo it.
    #[test]
    fn pending_changes_can_be_discarded_without_touching_the_spec() {
        let mut machine = ready_machine();
        let revision = machine.revision();
        machine.begin_start(holder(), revision, now(20)).unwrap();
        let generation = machine.session_generation().unwrap();
        machine
            .confirm_running(&running_observation(generation), now(21))
            .unwrap();
        machine
            .apply_changes(
                vec![ConfigChange::memory_mib(32_768), ConfigChange::cpu_count(6)],
                now(22),
            )
            .unwrap();
        assert_eq!(machine.pending().len(), 2);
        let pending_revision = machine.revision();

        // Only listed fields are removed; the rest of the projection survives.
        let removed = machine
            .discard_pending(&[ConfigField::MemoryMib], now(23))
            .unwrap();
        assert_eq!(removed, vec![ConfigField::MemoryMib]);
        assert_eq!(machine.pending().fields(), vec![ConfigField::CpuCount]);
        assert_eq!(machine.spec().memory_mib, 16_384);
        assert!(machine.revision() > pending_revision);
        assert_eq!(machine.state(), LifecycleState::Running);

        // A second request for the same field writes nothing at all.
        let after_first = machine.revision();
        let removed = machine
            .discard_pending(&[ConfigField::MemoryMib], now(24))
            .unwrap();
        assert!(removed.is_empty());
        assert_eq!(machine.revision(), after_first);

        let remaining = machine.pending().fields();
        let removed = machine.discard_pending(&remaining, now(25)).unwrap();
        assert_eq!(removed, vec![ConfigField::CpuCount]);
        assert!(machine.pending().is_empty());
        assert_eq!(machine.spec().cpu_count, 8);
    }

    /// The deferred memory edit must reach the launch plan and then the spec.
    #[test]
    fn deferred_edit_reaches_launch_plan_and_spec() {
        let mut machine = ready_machine();
        let revision = machine.revision();
        machine.begin_start(holder(), revision, now(20)).unwrap();
        let generation = machine.session_generation().unwrap();
        machine
            .confirm_running(&running_observation(generation), now(21))
            .unwrap();
        machine
            .apply_changes(vec![ConfigChange::memory_mib(32_768)], now(22))
            .unwrap();
        assert_eq!(machine.pending().len(), 1);

        let lease = machine.lease().unwrap().id();
        machine.begin_stop(lease, generation, now(23)).unwrap();
        machine
            .confirm_stopped(
                &EngineObservation::from_engine(EngineState::Stopped, generation, "stambha"),
                now(24),
            )
            .unwrap();
        assert_eq!(machine.spec().memory_mib, 16_384);
        assert_eq!(machine.pending().len(), 1);

        let revision = machine.revision();
        let plan = machine.begin_start(holder(), revision, now(25)).unwrap();
        assert_eq!(plan.spec.memory_mib, 32_768);
        machine
            .confirm_running(&running_observation(plan.generation), now(26))
            .unwrap();
        assert_eq!(machine.spec().memory_mib, 32_768);
        assert!(machine.pending().is_empty());
    }

    /// No runtime, no verified capability, no start. The domain refuses before
    /// any engine is touched.
    #[test]
    fn start_requires_runtime_and_verified_capability() {
        let mut machine = Machine::create(MachineId::new_v4(), spec(), HOST, now(10)).unwrap();
        let revision = machine.revision();
        let error = machine
            .begin_start(holder(), revision, now(20))
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::RuntimeMissing);

        let descriptor = runtime_descriptor();
        machine
            .bind_runtime(
                &descriptor,
                FirmwareSelection::RuntimeDefault,
                digests(),
                RebindPolicy::refuse(),
                now(11),
            )
            .unwrap();
        let revision = machine.revision();
        let error = machine
            .begin_start(holder(), revision, now(21))
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::CapabilityUnverified);
    }

    /// A second client cannot take control while the lease is held, and a stale
    /// revision is rejected before any mutation.
    #[test]
    fn lease_and_revision_guard_start() {
        let mut machine = ready_machine();
        let revision = machine.revision();
        machine.begin_start(holder(), revision, now(20)).unwrap();
        let error = machine
            .begin_start(
                ClientHolder::new(crate::session::ClientKind::Cli, "taovm-cli").unwrap(),
                machine.revision(),
                now(21),
            )
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidTransition);

        let error = machine.recover(now(22)).unwrap();
        assert!(error.changed);
        let error = machine
            .begin_start(holder(), machine.revision(), now(23))
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidTransition);
        assert_eq!(machine.state(), LifecycleState::Unknown);
    }

    /// Fake observations (no source, wrong generation, or Running with no
    /// session) must leave the machine untouched.
    #[test]
    fn fake_observations_are_rejected() {
        let mut machine = ready_machine();
        let generated = machine.generation();
        let error = machine
            .observe(
                &EngineObservation::from_engine(EngineState::Running, generated, "fake"),
                now(20),
            )
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::ObservationRejected);
        assert_eq!(machine.state(), LifecycleState::Stopped);

        let revision = machine.revision();
        machine.begin_start(holder(), revision, now(21)).unwrap();
        let generation = machine.session_generation().unwrap();
        let error = machine
            .confirm_running(&running_observation(generation + 1), now(22))
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::StaleGeneration);
        assert_eq!(machine.state(), LifecycleState::Starting);

        let error = machine
            .confirm_running(&EngineObservation::unavailable("no engine"), now(23))
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::ObservationRejected);
        machine.abort_start("观测被拒", now(24)).unwrap();
        assert_eq!(machine.state(), LifecycleState::Stopped);
    }

    /// A stop request for an old generation must be rejected, not applied to the
    /// current session.
    #[test]
    fn stop_requires_current_generation() {
        let mut machine = ready_machine();
        let revision = machine.revision();
        machine.begin_start(holder(), revision, now(20)).unwrap();
        let generation = machine.session_generation().unwrap();
        machine
            .confirm_running(&running_observation(generation), now(21))
            .unwrap();
        let lease = machine.lease().unwrap().id();
        let error = machine
            .begin_stop(lease, generation - 1, now(22))
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::StaleGeneration);
        assert_eq!(machine.state(), LifecycleState::Running);
    }

    /// Recovery rewinds to Unknown, drops the stale lease, keeps pending edits
    /// and is resolved only by an engine observation.
    #[test]
    fn recovery_preserves_pending_and_requires_observation() {
        let mut machine = ready_machine();
        let revision = machine.revision();
        machine.begin_start(holder(), revision, now(20)).unwrap();
        let generation = machine.session_generation().unwrap();
        machine
            .confirm_running(&running_observation(generation), now(21))
            .unwrap();
        machine
            .apply_changes(vec![ConfigChange::memory_mib(32_768)], now(22))
            .unwrap();

        let outcome = machine.recover(now(23)).unwrap();
        assert!(outcome.released_lease);
        assert!(outcome.needs_observation());
        assert_eq!(machine.state(), LifecycleState::Unknown);
        assert!(machine.lease().is_none());
        assert_eq!(machine.pending().len(), 1);
        assert!(!machine.session().unwrap().is_verified());

        let outcome = machine
            .observe(
                &EngineObservation::from_engine(EngineState::Running, generation, "stambha"),
                now(24),
            )
            .unwrap();
        assert_eq!(outcome.state, LifecycleState::Running);
        assert!(outcome.applied_pending.is_empty());
        assert!(machine.pending().len() == 1);

        let outcome = machine
            .observe(
                &EngineObservation::from_engine(EngineState::Stopped, generation, "stambha"),
                now(25),
            )
            .unwrap();
        assert_eq!(outcome.state, LifecycleState::Stopped);
        machine
            .begin_start(holder(), machine.revision(), now(26))
            .unwrap();
    }

    /// Recovering a paused or running machine must not erase the pending edit or
    /// claim the machine stopped.
    #[test]
    fn crash_ends_session_and_keeps_pending() {
        let mut machine = ready_machine();
        let revision = machine.revision();
        machine.begin_start(holder(), revision, now(20)).unwrap();
        let generation = machine.session_generation().unwrap();
        machine
            .confirm_running(&running_observation(generation), now(21))
            .unwrap();
        machine
            .apply_changes(vec![ConfigChange::memory_mib(32_768)], now(22))
            .unwrap();
        machine
            .observe(
                &EngineObservation::from_engine(EngineState::Crashed, generation, "stambha")
                    .with_detail("进程退出码 1"),
                now(23),
            )
            .unwrap();
        assert_eq!(machine.state(), LifecycleState::Crashed);
        assert!(machine.session().is_none());
        assert!(machine.lease().is_none());
        assert_eq!(machine.pending().len(), 1);
    }

    /// An installed newer runtime must not touch the machine lock; an explicit
    /// rebind records the old lock and requires a settled state.
    #[test]
    fn runtime_lock_is_stable_until_explicit_rebind() {
        let mut machine = ready_machine();
        let original = machine.runtime().unwrap().clone();
        let newer = RuntimeDescriptor {
            id: RuntimeId::new_v4(),
            version: RuntimeVersion::parse("preview.4").unwrap(),
            build: "aaaa1111".to_owned(),
            ..runtime_descriptor()
        };
        let error = machine
            .bind_runtime(
                &newer,
                FirmwareSelection::RuntimeDefault,
                digests(),
                RebindPolicy::refuse(),
                now(20),
            )
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::RuntimeLocked);
        assert_eq!(machine.runtime().unwrap(), &original);

        let outcome = machine
            .bind_runtime(
                &newer,
                FirmwareSelection::RuntimeDefault,
                digests(),
                RebindPolicy::allow(),
                now(21),
            )
            .unwrap();
        assert!(outcome.changed && outcome.rebound);
        assert_eq!(machine.previous_runtimes().len(), 1);
        assert_eq!(machine.previous_runtimes()[0], original);
        assert_eq!(machine.runtime().unwrap().version.as_str(), "preview.4");
    }

    /// Rebinding is refused while a session exists, even in a paused state.
    #[test]
    fn runtime_cannot_change_while_active() {
        let mut machine = ready_machine();
        let revision = machine.revision();
        machine.begin_start(holder(), revision, now(20)).unwrap();
        let generation = machine.session_generation().unwrap();
        machine
            .confirm_running(&running_observation(generation), now(21))
            .unwrap();
        let error = machine
            .bind_runtime(
                &runtime_descriptor(),
                FirmwareSelection::RuntimeDefault,
                digests(),
                RebindPolicy::allow(),
                now(22),
            )
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::RequiresStopped);
    }

    /// Capability reports without an engine source are rejected instead of being
    /// stored as if the machine had been probed.
    #[test]
    fn fabricated_capability_report_is_rejected() {
        let mut machine = ready_machine();
        let hand_edited = CapabilityReport {
            source: None,
            entries: vec![CapabilityEntry {
                id: CapabilityId::MachineStart,
                status: CapabilityStatus::available("伪造").unwrap(),
            }],
        };
        assert_eq!(
            machine
                .set_capabilities(hand_edited, now(20))
                .unwrap_err()
                .code(),
            ErrorCode::CapabilityUnverified
        );
        assert!(
            machine
                .capabilities()
                .is_available(CapabilityId::MachineStart)
        );

        // A legitimate report that merely says "unverified" is accepted, but it
        // still blocks start.
        let unverified = CapabilityReport::from_engine(
            CapabilitySource::new("stambha", "preview.3").unwrap(),
            vec![CapabilityEntry {
                id: CapabilityId::MachineStart,
                status: CapabilityStatus::Unverified,
            }],
        )
        .unwrap();
        machine.set_capabilities(unverified, now(21)).unwrap();
        assert_eq!(
            machine
                .begin_start(holder(), machine.revision(), now(22))
                .unwrap_err()
                .code(),
            ErrorCode::CapabilityUnverified
        );
    }

    /// A capability report from another runtime cannot unlock this machine; the
    /// evidence is only valid for the boot chain it was probed against.
    #[test]
    fn capability_source_must_match_the_locked_runtime() {
        let mut machine = ready_machine();
        let source = CapabilitySource::new("stambha", "preview.3")
            .unwrap()
            .with_runtime(RuntimeId::new_v4());
        let report = CapabilityReport::from_engine(
            source,
            vec![CapabilityEntry {
                id: CapabilityId::MachineStart,
                status: CapabilityStatus::available("另一运行时的自检").unwrap(),
            }],
        )
        .unwrap();
        machine.set_capabilities(report, now(20)).unwrap();
        let error = machine
            .begin_start(holder(), machine.revision(), now(21))
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::RuntimeApiMismatch);
    }

    /// Operations are persisted with the machine and advance under the same
    /// revision guard; an unknown task id is a structured error.
    #[test]
    fn operations_are_persisted_with_the_machine() {
        let mut machine = ready_machine();
        let id = machine
            .begin_operation(OperationKind::Install, now(20))
            .unwrap();
        assert_eq!(machine.recover(now(21)).unwrap().interrupted_operations, 0);
        machine
            .start_operation(id, OperationStage::Preparing, true, now(22))
            .unwrap();
        assert_eq!(
            machine
                .advance_operation(id, OperationStage::Verifying, true, None, now(23))
                .unwrap_err()
                .code(),
            ErrorCode::OperationNotCancellable
        );
        assert_eq!(
            machine
                .request_cancel_operation(OperationId::new_v4(), now(24))
                .unwrap_err()
                .code(),
            ErrorCode::OperationMissing
        );
        assert_eq!(
            machine.request_cancel_operation(id, now(25)).unwrap(),
            CancelDisposition::Immediate
        );
        let outcome = machine.recover(now(26)).unwrap();
        assert_eq!(outcome.interrupted_operations, 1);
        assert_eq!(
            machine.operation(id).unwrap().status(),
            crate::operation::OperationStatus::Interrupted
        );
    }

    /// Import only inside tests keeps the non-test build free of unused imports.
    use crate::config::ConfigField;

    /// Structural validation catches records that could never have been produced
    /// by the state machine.
    #[test]
    fn structurally_invalid_records_are_rejected() {
        let machine = ready_machine();
        let mut corrupt = machine.clone();
        corrupt.revision = 0;
        assert_eq!(
            corrupt.validate_structure().unwrap_err().code(),
            ErrorCode::CorruptRecord
        );

        let mut corrupt = machine;
        corrupt.session = Some(RunSession::new(1, LeaseId::new_v4(), now(1), None));
        assert_eq!(
            corrupt.validate_structure().unwrap_err().code(),
            ErrorCode::CorruptRecord
        );
    }

    /// A newer edit made while stopped must supersede the deferred value, not be
    /// overwritten by it at the next start.
    #[test]
    fn editing_a_pending_field_while_stopped_replaces_the_deferred_value() {
        let mut machine = ready_machine();
        let revision = machine.revision();
        machine.begin_start(holder(), revision, now(20)).unwrap();
        let generation = machine.session_generation().unwrap();
        machine
            .confirm_running(&running_observation(generation), now(21))
            .unwrap();
        machine
            .apply_changes(vec![ConfigChange::memory_mib(32_768)], now(22))
            .unwrap();
        let lease = machine.lease().unwrap().id();
        machine.begin_stop(lease, generation, now(23)).unwrap();
        machine
            .confirm_stopped(
                &EngineObservation::from_engine(EngineState::Stopped, generation, "stambha"),
                now(24),
            )
            .unwrap();
        assert_eq!(machine.pending().len(), 1);

        machine
            .apply_changes(vec![ConfigChange::memory_mib(16_384)], now(25))
            .unwrap();
        assert!(machine.pending().is_empty());
        assert_eq!(machine.spec().memory_mib, 16_384);
        let plan = machine
            .begin_start(holder(), machine.revision(), now(26))
            .unwrap();
        assert_eq!(plan.spec.memory_mib, 16_384);
    }

    /// Firmware is not a free-standing spec edit: the lock owns the actual boot
    /// chain, so the only accepted change is an explicit rebind that syncs both.
    #[test]
    fn firmware_changes_require_a_rebind() {
        let mut machine = ready_machine();
        let selection =
            FirmwareSelection::user_override(digest("user-efi"), "stambha-amd-wire3.efi").unwrap();
        let error = machine
            .apply_changes(vec![ConfigChange::firmware(selection.clone())], now(20))
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::RequiresStopped);
        assert_eq!(machine.spec().firmware, FirmwareSelection::RuntimeDefault);
        assert!(machine.pending().is_empty());

        let locked = machine.runtime().unwrap().clone();
        let descriptor = RuntimeDescriptor {
            id: locked.runtime,
            kind: locked.kind,
            version: locked.version.clone(),
            build: locked.build.clone(),
            api: locked.api.clone(),
            channel: RuntimeChannel::Custom,
            manifest_sha256: locked.manifest_sha256.clone(),
            install_rel: "stambha/preview.3".to_owned(),
            verified: true,
            registered_at: now(1),
        };
        machine
            .bind_runtime(
                &descriptor,
                selection.clone(),
                digests(),
                RebindPolicy::allow(),
                now(22),
            )
            .unwrap();
        assert_eq!(machine.spec().firmware, selection);
        machine.validate_structure().unwrap();
        assert!(
            machine
                .begin_start(holder(), machine.revision(), now(23))
                .is_ok()
        );
    }

    /// After recovery the machine is Unknown and may still hold resources; memory
    /// edits must be deferred, not written straight into the spec.
    #[test]
    fn unknown_state_treats_edits_as_active() {
        let mut machine = ready_machine();
        let revision = machine.revision();
        machine.begin_start(holder(), revision, now(20)).unwrap();
        let generation = machine.session_generation().unwrap();
        machine
            .confirm_running(&running_observation(generation), now(21))
            .unwrap();
        machine.recover(now(22)).unwrap();
        assert_eq!(machine.state(), LifecycleState::Unknown);

        let outcomes = machine
            .apply_changes(vec![ConfigChange::memory_mib(32_768)], now(23))
            .unwrap();
        assert!(!outcomes[0].applied);
        assert_eq!(machine.spec().memory_mib, 16_384);
        assert_eq!(machine.pending().len(), 1);
    }

    /// An independent status poll must not confirm or cancel an in-flight start;
    /// that is the use case's job and preserves the newer engine fact.
    #[test]
    fn independent_observation_cannot_rewrite_an_intent() {
        let mut machine = ready_machine();
        let revision = machine.revision();
        machine.begin_start(holder(), revision, now(20)).unwrap();
        let generation = machine.session_generation().unwrap();
        let stopped = EngineObservation::from_engine(EngineState::Stopped, generation, "stambha");
        let error = machine.observe(&stopped, now(21)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::ObservationRejected);
        assert_eq!(machine.state(), LifecycleState::Starting);
        assert!(machine.session().is_some());
        machine
            .confirm_running(&running_observation(generation), now(22))
            .unwrap();
        assert_eq!(machine.state(), LifecycleState::Running);
    }

    /// Reacquiring control after recovery must rebind the session's lease id;
    /// otherwise every later save would be rejected as inconsistent.
    #[test]
    fn recovery_then_control_rebinds_the_session_lease() {
        let mut machine = ready_machine();
        let revision = machine.revision();
        machine.begin_start(holder(), revision, now(20)).unwrap();
        let generation = machine.session_generation().unwrap();
        machine
            .confirm_running(&running_observation(generation), now(21))
            .unwrap();
        machine.recover(now(22)).unwrap();
        let lease = machine.acquire_control(holder(), now(23)).unwrap();
        assert_eq!(machine.session().unwrap().lease_id(), lease.id());
        machine.validate_structure().unwrap();
    }

    /// A wall-clock rollback must not make updated_at earlier than created_at or
    /// move it backwards; such a record would fail structural validation.
    #[test]
    fn clock_rollback_is_clamped_not_corrupt() {
        let mut machine = ready_machine();
        let updated = machine.updated_at();
        machine
            .apply_changes(vec![ConfigChange::description("clock")], now(0))
            .unwrap();
        assert_eq!(machine.updated_at(), updated);
        assert!(machine.updated_at() >= machine.created_at());
        machine.validate_structure().unwrap();
    }

    /// 无损移除只允许停机且没有未结束任务的机器；移除后禁止直接编辑/启动，
    /// 恢复只清标记并推进修订，不改配置内容。
    #[test]
    fn removed_machine_is_quiet_then_restorable() {
        let mut machine = ready_machine();
        let operation = machine
            .begin_operation(crate::operation::OperationKind::Install, now(20))
            .unwrap();
        let error = machine.remove_from_list(now(21)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidTransition);
        machine
            .fail_operation(operation, "测试结束", now(22))
            .unwrap();
        let before = machine.spec().clone();
        machine.remove_from_list(now(23)).unwrap();
        assert!(machine.is_removed());
        let error = machine
            .apply_changes(vec![ConfigChange::description("不可写")], now(24))
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidTransition);
        let error = machine
            .begin_start(holder(), machine.revision(), now(25))
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidTransition);
        let error = machine.remove_from_list(now(26)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidTransition);
        machine.restore_from_list(now(27)).unwrap();
        assert!(!machine.is_removed());
        assert_eq!(machine.spec(), &before);
        let error = machine.restore_from_list(now(28)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidTransition);
        machine.validate_structure().unwrap();
    }
}
