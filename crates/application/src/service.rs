// @author kongweiguang

//! Shared application use cases for desktop, CLI and MCP.
//!
//! The service owns orchestration only: load, validate via the domain, persist
//! with compare-and-swap, call the engine port, and reconcile the observation.
//! Rules enforced here that the domain cannot see:
//!
//! * A start is persisted as `Starting` before the engine is called, so a crash
//!   during startup is recoverable and never looks like a clean stop.
//! * Lifecycle calls hold a per-machine OS session lock. A second connection
//!   cannot recover, observe or start a machine whose owner is still alive; a
//!   crash releases the lock and only then may recovery treat it as abandoned.
//! * An uncertain engine fact is never rolled back to `Stopped`; the intent stays
//!   persisted and a later observation/recovery decides the truth.

use crate::{
    cancel::CancelToken,
    error::{ServiceError, ServiceErrorCode},
    ports::{
        Clock, ControlRequest, EngineError, EngineErrorCode, EngineGateway, LoadIssue,
        MachineOperationLock, MachineRepository, ObserveRequest, OperationGuard, ProbeRequest,
        RuntimeRegistry, StartRequest, StoreErrorCode,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, Condvar, Mutex},
};
use taovm_domain::{
    CapabilityId, CapabilityReport, ChangeEffect, ChangeOutcome, ClientHolder, ClientKind,
    ConfigChange, ConfigField, ConfigValue, DomainError, EngineObservation, FirmwareDigests,
    FirmwareSelection, GuestProfile, HostPlatform, Machine, MachineId, MachineName, MachineSpec,
    NetworkMode, Operation, OperationId, OperationKind, OperationStage, RebindPolicy,
    RecoveryOutcome, RuntimeCatalog, RuntimeDescriptor, RuntimeId, RuntimeKind, Timestamp,
};

/// 活跃/已移除/内部全量列表共用同一排序口径，避免重开后行顺序变化。
/// 名称 key 只计算一次：排序比较器里反复构造名称 key 会在每次列表刷新时
/// 产生 O(n log n) 次 Unicode 折叠与分配。
fn sort_machine_list(machines: &mut Vec<Machine>) {
    let mut keyed: Vec<(String, Machine)> = machines
        .drain(..)
        .map(|machine| (machine.name().key(), machine))
        .collect();
    keyed.sort_by(|(left_key, left), (right_key, right)| {
        left_key
            .as_str()
            .cmp(right_key.as_str())
            .then_with(|| left.id().cmp(&right.id()))
    });
    machines.extend(keyed.into_iter().map(|(_, machine)| machine));
}

/// Create a machine from a fully specified desired configuration. The service
/// validates it against the host matrix and enforces name uniqueness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateMachineRequest {
    pub spec: MachineSpec,
}

impl CreateMachineRequest {
    /// 构造时完成必要校验或显式默认值，避免非法或未决状态进入后续流程。
    pub fn new(spec: MachineSpec) -> Self {
        Self { spec }
    }
}

/// Ubuntu 下一次启动的只读投影：有效配置与实际携带的 pending 快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UbuntuLaunchPreview {
    pub spec: MachineSpec,
    pub pending_snapshot: Vec<ConfigChange>,
}

/// Ubuntu Continue+Tools 预留启动的结果：领域代次、启动配置与 pending 快照。
///
/// 引擎必须按 `launch_spec` 启动，领域确认只能提交 `pending_snapshot` 中的值；
/// 启动期间并发新增的 pending 留给下一次启动，避免“按旧值启动、记录写新值”。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UbuntuSessionStart {
    pub generation: u64,
    pub launch_spec: MachineSpec,
    pub pending_snapshot: Vec<ConfigChange>,
}

/// Result of an accepted or deferred configuration edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateResult {
    pub machine: Machine,
    pub outcomes: Vec<ChangeOutcome>,
}

/// Result of a confirmed start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartResult {
    pub machine: Machine,
    pub generation: u64,
    pub applied_pending: Vec<ConfigField>,
}

/// Result of reconciling a status observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationResult {
    pub machine: Machine,
    pub state: taovm_domain::LifecycleState,
    pub applied_pending: Vec<ConfigField>,
}

/// Machines plus any records that could not be decoded. The healthy list stays
/// usable; the issues remain visible to the caller.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineList {
    pub machines: Vec<Machine>,
    pub issues: Vec<LoadIssue>,
}

/// Recovery outcome for all healthy machines, with damaged records reported
/// separately instead of aborting the whole startup.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySummary {
    pub entries: Vec<RecoveryEntry>,
    pub issues: Vec<LoadIssue>,
}

/// Result of pause/resume/stop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlResult {
    pub machine: Machine,
}

/// One machine's recovery outcome, reported rather than logged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryEntry {
    pub machine_id: MachineId,
    pub name: String,
    pub outcome: RecoveryOutcome,
}

/// Request to advance an operation stage. Grouped because stage, cancellability,
/// progress and the task id are one logical step; a positional signature of
/// eight parameters invites transposed arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvanceOperationRequest {
    pub operation: OperationId,
    pub stage: OperationStage,
    pub cancellable: bool,
    pub progress: Option<u8>,
}

/// Request to bind a runtime lock to a machine. The caller must supply the
/// firmware digests it actually observed; the service never fabricates them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindRuntimeRequest {
    pub runtime_id: RuntimeId,
    pub firmware: FirmwareSelection,
    pub digests: FirmwareDigests,
    pub allow_rebind: bool,
}

/// Result of an operation step, including the updated persisted task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationResult {
    pub machine: Machine,
    pub operation: Operation,
}

/// 每台机器的修订门状态：配置/任务写入是共享读者，快照恢复/删除需要独占写者。
///
/// 为什么不能只靠修订号 CAS：确认绑定要求“读取的修订”与“实际提交期间”之间
/// 不能有其它写入落地。CAS 只能拒绝过时写入，不能阻止确认后的新修订。这里让
/// 恢复/删除先置 `exclusive`（立刻拒绝新的配置/能力写入），再等已经进入的短写
/// 事务结束，随后才读取并核对修订；因此核对到提交之间不会再有修订变化。
#[derive(Default)]
struct RevisionGateState {
    exclusive: bool,
    shared: usize,
}

/// 每台机器独立的修订门；锁与条件变量都在同一对象里，避免全局串行。
struct RevisionGate {
    state: Mutex<RevisionGateState>,
    signal: Condvar,
}

impl RevisionGate {
    /// 新建一个无持有者的门；构造不访问存储或磁盘。
    fn new() -> Self {
        Self {
            state: Mutex::new(RevisionGateState::default()),
            signal: Condvar::new(),
        }
    }
}

/// 普通修订写入持有的共享守卫；Drop 时释放并唤醒等待的维护独占者。
struct SharedRevisionGuard {
    gate: Arc<RevisionGate>,
}

impl Drop for SharedRevisionGuard {
    /// 任何返回路径（成功、校验失败、取消、panic 展开）都释放共享计数。
    fn drop(&mut self) {
        let mut state = self
            .gate
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.shared = state.shared.saturating_sub(1);
        if state.shared == 0 {
            self.gate.signal.notify_all();
        }
    }
}

/// 快照恢复/删除持有的独占修订守卫；与一次破坏性用例同寿命。
///
/// 守卫存在期间配置改名、改配置、运行时重绑与能力刷新都 fail closed（返回
/// `OperationInProgress`），不会推进机器修订；释放后写入重新可用。
pub struct MaintenanceGuard {
    gate: Arc<RevisionGate>,
}

impl std::fmt::Debug for MaintenanceGuard {
    /// 只报告守卫存在，不暴露内部同步对象。
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MaintenanceGuard")
    }
}

impl Drop for MaintenanceGuard {
    /// 退出维护（成功/失败/取消/panic）必须清除独占标记并唤醒被拒的写入。
    fn drop(&mut self) {
        let mut state = self
            .gate
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.exclusive = false;
        self.gate.signal.notify_all();
    }
}

/// Facade that every entry point shares.
pub struct MachineService {
    machines: Arc<dyn MachineRepository>,
    runtimes: Arc<dyn RuntimeRegistry>,
    engine: Arc<dyn EngineGateway>,
    clock: Arc<dyn Clock>,
    host: HostPlatform,
    /// Cross-process lifecycle ownership. A running session's guard stays in
    /// `held_sessions` until stop/crash/recovery; the OS releases it on crash.
    operation_lock: Arc<dyn MachineOperationLock>,
    held_sessions: Mutex<BTreeMap<MachineId, Box<dyn OperationGuard>>>,
    /// 每台机器的修订门映射；标量只分配一次，之后共享同一 `Arc`。
    revision_gates: Mutex<BTreeMap<MachineId, Arc<RevisionGate>>>,
}

impl MachineService {
    /// Construct with explicit ports. The host platform is supplied by the host
    /// probe (P06) so P04 can validate the support matrix without I/O.
    pub fn new(
        machines: Arc<dyn MachineRepository>,
        runtimes: Arc<dyn RuntimeRegistry>,
        engine: Arc<dyn EngineGateway>,
        clock: Arc<dyn Clock>,
        operation_lock: Arc<dyn MachineOperationLock>,
        host: HostPlatform,
    ) -> Self {
        Self {
            machines,
            runtimes,
            engine,
            clock,
            host,
            operation_lock,
            held_sessions: Mutex::new(BTreeMap::new()),
            revision_gates: Mutex::new(BTreeMap::new()),
        }
    }

    /// 取得机器对应的修订门；映射锁只保护插入，不参与等待。
    fn revision_gate(&self, id: MachineId) -> Arc<RevisionGate> {
        let mut gates = self
            .revision_gates
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        gates
            .entry(id)
            .or_insert_with(|| Arc::new(RevisionGate::new()))
            .clone()
    }

    /// 进入一次修订写入。若机器正处于快照恢复/删除维护中，立即拒绝而不是等待
    /// 长时间复制结束；这样配置页不会卡住，旧修订也不会在确认后悄悄变化。
    fn begin_revision_write(&self, id: MachineId) -> Result<SharedRevisionGuard, ServiceError> {
        let gate = self.revision_gate(id);
        let mut state = gate
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.exclusive {
            return Err(ServiceError::new(
                ServiceErrorCode::OperationInProgress,
                "这台虚拟机正在执行快照恢复、快照删除或整机永久删除，不能修改配置或重新绑定运行时",
            )
            .retryable(true)
            .with_hint("等待恢复/删除事务结束后重试；确认时看到的机器修订在维护期间保持不变"));
        }
        state.shared += 1;
        drop(state);
        Ok(SharedRevisionGuard { gate })
    }

    /// 进入快照恢复/删除的独占修订维护。
    ///
    /// 先置独占以拒绝新的写入，再等待已进入的短写入完成；随后调用方必须重新读取
    /// 机器修订并核对绑定。已在维护中时返回 `OperationInProgress`，不排队避免
    /// 两个破坏性事务互相叠加。
    pub fn begin_maintenance(&self, id: MachineId) -> Result<MaintenanceGuard, ServiceError> {
        let gate = self.revision_gate(id);
        let mut state = gate
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.exclusive {
            return Err(ServiceError::new(
                ServiceErrorCode::OperationInProgress,
                "这台虚拟机已有快照恢复、快照删除或整机永久删除事务在进行",
            )
            .retryable(true)
            .with_hint("等待当前恢复/删除结束后重试；不会并发提交两个破坏性操作"));
        }
        state.exclusive = true;
        while state.shared > 0 {
            state = gate
                .signal
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        drop(state);
        Ok(MaintenanceGuard { gate })
    }

    /// 创建时绑定的宿主平台；配置校验依赖它。
    pub fn host(&self) -> HostPlatform {
        self.host
    }

    /// 端口只读访问，便于组装服务而不复制依赖。
    pub fn machines(&self) -> &Arc<dyn MachineRepository> {
        &self.machines
    }

    /// 只读运行时列表或端口访问；新增版本走注册方法。
    pub fn runtimes(&self) -> &Arc<dyn RuntimeRegistry> {
        &self.runtimes
    }

    /// 端口只读访问，便于组装服务而不复制依赖。
    pub fn engine(&self) -> &Arc<dyn EngineGateway> {
        &self.engine
    }

    /// Create a machine. Uniqueness is checked before insert and enforced again
    /// by the store, because two clients can pass the pre-check concurrently.
    pub fn create_machine(
        &self,
        request: CreateMachineRequest,
        cancel: &CancelToken,
    ) -> Result<Machine, ServiceError> {
        cancel.check()?;
        // 网络范围按引擎能力校验：不能先存下来、等启动时才说“不支持”。
        self.ensure_network_supported(request.spec.guest, &request.spec.network)?;
        let existing = self.machines.load_all()?.machines;
        self.ensure_name_available(&existing, &request.spec.name, None)?;
        let now = self.clock.now();
        let machine = Machine::create(MachineId::new_v4(), request.spec, self.host, now)?;
        self.machines.insert(&machine, cancel)?;
        Ok(machine)
    }

    /// List healthy machines sorted by the same key used for uniqueness. Damaged
    /// records are omitted here but remain visible through the report variant.
    pub fn list_machines(&self) -> Result<Vec<Machine>, ServiceError> {
        Ok(self.list_machines_report()?.machines)
    }

    /// List active machines together with per-record load issues. Removed machines
    /// stay in the same authority but are hidden from the ordinary list until
    /// restored; corruption on either side remains visible as issues.
    pub fn list_machines_report(&self) -> Result<MachineList, ServiceError> {
        let loaded = self.machines.load_all()?;
        let mut machines: Vec<Machine> = loaded
            .machines
            .into_iter()
            .filter(|machine| !machine.is_removed())
            .collect();
        sort_machine_list(&mut machines);
        Ok(MachineList {
            machines,
            issues: loaded.issues,
        })
    }

    /// 已从列表移除、但配置与磁盘仍完整保留的机器。
    ///
    /// 用于侧栏“已移除”分组与恢复入口；损坏记录仍只进入独立的 issue，
    /// 不会因为列表过滤而被静默丢弃。
    pub fn list_removed_machines(&self) -> Result<Vec<Machine>, ServiceError> {
        let loaded = self.machines.load_all()?;
        let mut machines: Vec<Machine> = loaded
            .machines
            .into_iter()
            .filter(|machine| machine.is_removed())
            .collect();
        sort_machine_list(&mut machines);
        Ok(machines)
    }

    /// 一次读取同时返回活跃列表、已移除列表与损坏记录。
    ///
    /// 工作台侧栏刷新若分两次调用 `list_machines_report`/`list_removed_machines`，
    /// 会对同一 SQLite 全表做两次读取与 JSON 解码（100 台即 2×O(n)），且两次
    /// 快照之间发生写入时活跃/已移除分组可能来自不同修订。
    /// 所有列表仍来自同一权威 `load_all` 快照并按统一名称顺序排列，不缓存事实。
    pub fn list_machines_and_removed_report(
        &self,
    ) -> Result<(MachineList, Vec<Machine>), ServiceError> {
        let loaded = self.machines.load_all()?;
        let mut active = Vec::new();
        let mut removed = Vec::new();
        for machine in loaded.machines {
            if machine.is_removed() {
                removed.push(machine);
            } else {
                active.push(machine);
            }
        }
        sort_machine_list(&mut active);
        sort_machine_list(&mut removed);
        Ok((
            MachineList {
                machines: active,
                issues: loaded.issues,
            },
            removed,
        ))
    }

    /// 内部使用：同时返回活动与已移除机器及损坏记录，供镜像占用与跨机器
    /// 路径归属检查。控制面与普通列表不调用它，避免把已移除机器重新暴露给
    /// AI 客户端；调用方看到 issues 时必须按“无法证明归属”阻断破坏性动作。
    pub fn list_all_machines_report(&self) -> Result<MachineList, ServiceError> {
        let loaded = self.machines.load_all()?;
        let mut machines = loaded.machines;
        sort_machine_list(&mut machines);
        Ok(MachineList {
            machines,
            issues: loaded.issues,
        })
    }

    /// 内部使用：同时返回活动与已移除机器，忽略损坏记录（仅供不需要严格
    /// 归属证明的旧调用兼容；删除/镜像占用检查必须使用带 issues 的版本）。
    pub fn list_all_machines(&self) -> Result<Vec<Machine>, ServiceError> {
        Ok(self.list_all_machines_report()?.machines)
    }

    /// 按标识读取完整聚合；缺失时返回结构化 NotFound。
    pub fn get_machine(&self, id: MachineId) -> Result<Machine, ServiceError> {
        self.load_required(id)
    }

    /// 无损从列表移除：只标记隐藏，不删除配置、磁盘、投影或镜像引用。
    ///
    /// 真正的活动会话/进程/写入检查由 Manager 在取得机器锁后完成；领域层
    /// 只允许已结算停机且没有未结束任务的记录进入这个状态，并推进修订号让
    /// 并发的删除预检、改名或旧页面失效。
    pub fn remove_machine_from_list(
        &self,
        id: MachineId,
        expected_revision: u64,
        cancel: &CancelToken,
    ) -> Result<Machine, ServiceError> {
        let (machine, _) = self.mutate(id, expected_revision, cancel, |machine, now| {
            machine.remove_from_list(now)?;
            Ok(())
        })?;
        Ok(machine)
    }

    /// 从已移除列表恢复：只清标记并推进修订，不改任何磁盘内容。
    pub fn restore_machine_to_list(
        &self,
        id: MachineId,
        expected_revision: u64,
        cancel: &CancelToken,
    ) -> Result<Machine, ServiceError> {
        let (machine, _) = self.mutate(id, expected_revision, cancel, |machine, now| {
            machine.restore_from_list(now)?;
            Ok(())
        })?;
        Ok(machine)
    }

    /// Rename is an immediate edit: it is allowed while running.
    pub fn rename_machine(
        &self,
        id: MachineId,
        expected_revision: u64,
        name: MachineName,
        cancel: &CancelToken,
    ) -> Result<UpdateResult, ServiceError> {
        self.update_config(
            id,
            expected_revision,
            vec![ConfigChange::name(name)],
            cancel,
        )
    }

    /// Apply a batch atomically. Deferred fields are recorded for the next
    /// successful start; dangerous fields are refused while active.
    pub fn update_config(
        &self,
        id: MachineId,
        expected_revision: u64,
        changes: Vec<ConfigChange>,
        cancel: &CancelToken,
    ) -> Result<UpdateResult, ServiceError> {
        // 只阻断“新引入的不支持模式”：已有机器若保存过桥接/仅主机，必须保留
        // 编辑其它字段与改回 NAT 的路径，不能因为旧配置把配置页完全锁死。
        if let Some(change) = changes
            .iter()
            .rev()
            .find(|change| change.field == ConfigField::Network)
            && let ConfigValue::Network(mode) = &change.value
        {
            let current = self.load_required(id)?;
            let effective = current
                .pending()
                .apply_to(current.spec())
                .unwrap_or_else(|_| current.spec().clone());
            if mode != &effective.network {
                self.ensure_network_supported(current.spec().guest, mode)?;
            }
        }
        if let Some(change) = changes
            .iter()
            .find(|change| change.field == ConfigField::Name)
        {
            let current = self.load_required(id)?;
            let prospective = change.apply_to(current.spec())?;
            let existing = self.machines.load_all()?.machines;
            self.ensure_name_available(&existing, &prospective.name, Some(id))?;
        }
        let (machine, outcomes) = self.mutate(id, expected_revision, cancel, |machine, now| {
            // 启动/关机意图期间不改写下次启动配置：启动参数已按意图前投影生成，
            // 此时新写入的 pending 会落在确认范围之外；等意图结算后再保存，避免
            // 引擎成功确认时把未参与本次启动的字段一起提交。立即生效字段仍可按
            // 既有合并语义保存（例如启动期间改名）。
            // Ubuntu x64 的 Continue/Tools 启动走独立待生效快照确认路径，且装配层
            // 另有启动标记门禁；保留其服务级“启动中可写入下次启动项由快照隔离”
            // 语义，避免破坏既有 Ubuntu 权限测试，同时不在确认时提交新值。
            let ubuntu_start_snapshot = machine.state() == taovm_domain::LifecycleState::Starting
                && machine.spec().guest.family == taovm_domain::GuestFamily::Linux
                && machine.spec().guest.arch == taovm_domain::GuestArch::X86_64;
            if !ubuntu_start_snapshot
                && matches!(
                    machine.state(),
                    taovm_domain::LifecycleState::Starting | taovm_domain::LifecycleState::Stopping
                )
                && let Some(change) = changes
                    .iter()
                    .find(|change| change.field.effect() == ChangeEffect::NextStart)
            {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    format!(
                        "虚拟机{}，暂不能保存下次启动配置「{}」",
                        machine.state().label(),
                        change.field.label()
                    ),
                )
                .with_hint("等待启动或关机结算后再保存；当前实例与已确认的启动参数保持不变"));
            }
            // 运行中只允许把该家族引擎真实消费的下次启动字段写入 pending。
            // 未消费字段先在运行中接受为“下次启动生效”、之后启动又拒绝，会把
            // 机器卡在不能启动的状态；因此在保存阶段就拒绝并提示关机后再改。
            // 例外：把旧的未支持 pending 改回当前已提交值（空操作）用于修复旧记录。
            if machine.state().is_active() {
                let supported = self
                    .engine
                    .supported_pending_fields_for(machine.spec().guest);
                if let Some(change) = changes.iter().find(|change| {
                    change.field.effect() == ChangeEffect::NextStart
                        && !supported.contains(&change.field)
                        && !matches!(
                            change.apply_to(machine.spec()),
                            Ok(prospective) if prospective == *machine.spec()
                        )
                }) {
                    return Err(ServiceError::new(
                        ServiceErrorCode::CapabilityUnverified,
                        format!(
                            "当前运行引擎不会在下次启动应用「{}」；运行中不能保存这项更改",
                            change.field.label()
                        ),
                    )
                    .with_hint(concat!(
                        "请先正常关机后再修改；不会把未消费字段记入待生效，",
                        "也不会因此阻塞以后启动"
                    )));
                }
            }
            Ok(machine.apply_changes(changes, now)?)
        })?;
        Ok(UpdateResult { machine, outcomes })
    }

    /// 撤销全部待生效更改，返回被移除的字段作为结果。
    ///
    /// 运行中的延迟字段无法通过“再次提交当前值”撤销：那会重新记录一条待生效项，
    /// 用户也就永远清不掉它。因此提供一个原子用例，只删待生效列表、不改已提交的
    /// spec。没有待生效项时直接返回当前记录，不写库也不推进修订，避免界面上的过时
    /// 按钮制造一次空写入。
    pub fn discard_pending(
        &self,
        id: MachineId,
        expected_revision: u64,
        cancel: &CancelToken,
    ) -> Result<UpdateResult, ServiceError> {
        cancel.check()?;
        let machine = self.load_required(id)?;
        if machine.revision() != expected_revision {
            return Err(ServiceError::stale_revision(machine.revision()));
        }
        // 启动/关机意图期间清空待生效值会让已生成的启动参数、落库配置与
        // applied_pending 三者不一致：启动请求已经按意图前投影发出，确认时却
        // 找不到对应 pending 可提交。必须在读取待生效列表之前就拒绝，且不写库。
        if matches!(
            machine.state(),
            taovm_domain::LifecycleState::Starting | taovm_domain::LifecycleState::Stopping
        ) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                format!("虚拟机{}，暂不能放弃待应用配置", machine.state().label()),
            )
            .with_hint("等待启动或关机结算后再放弃；当前启动参数、运行状态与待生效记录保持不变"));
        }
        let fields = machine.pending().fields();
        if fields.is_empty() {
            return Ok(UpdateResult {
                machine,
                outcomes: Vec::new(),
            });
        }
        let (machine, removed) = self.mutate(id, expected_revision, cancel, |machine, now| {
            // 在 CAS 写入闭包内按最新记录复检一次，防止读取与提交之间进入意图态。
            if matches!(
                machine.state(),
                taovm_domain::LifecycleState::Starting | taovm_domain::LifecycleState::Stopping
            ) {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    format!("虚拟机{}，暂不能放弃待应用配置", machine.state().label()),
                )
                .with_hint(
                    "等待启动或关机结算后再放弃；当前启动参数、运行状态与待生效记录保持不变",
                ));
            }
            let fields = machine.pending().fields();
            Ok(machine.discard_pending(&fields, now)?)
        })?;
        let outcomes = removed
            .into_iter()
            .map(|field| ChangeOutcome {
                field,
                effect: field.effect(),
                applied: false,
            })
            .collect();
        Ok(UpdateResult { machine, outcomes })
    }

    /// 本引擎实际支持在下次启动应用的待生效字段。
    ///
    /// 供工作台在展示“重启并应用”前判断同步范围，避免把引擎不消费的字段显示成
    /// 可应用；真实调用在保存/启动/重启阶段仍按同一份契约处理。
    pub fn supported_pending_fields(&self) -> &'static [ConfigField] {
        self.engine.supported_pending_fields()
    }

    /// 按来宾家族解释的下次启动消费字段（macOS 与 Ubuntu 引擎能力不同）。
    pub fn supported_pending_fields_for(&self, guest: GuestProfile) -> &'static [ConfigField] {
        self.engine.supported_pending_fields_for(guest)
    }

    /// 构造当前机器只应用“该家族引擎消费字段”的启动投影。
    ///
    /// 旧版本可能已把磁盘/显示/共享/Tools/网络/端口转发写入 pending；这些字段
    /// 不进入本次启动参数，也不能在成功确认后冒用为已生效。启动投影只叠加支持
    /// 字段，其余字段保留为待生效（不删除用户记录），从而旧配置不会卡死启动。
    fn supported_launch_spec(
        &self,
        machine: &Machine,
    ) -> Result<(MachineSpec, Vec<ConfigField>, Vec<ConfigChange>), ServiceError> {
        let supported = self
            .engine
            .supported_pending_fields_for(machine.spec().guest);
        let split = split_pending_fields(machine, supported);
        let spec = projected_with_supported_pending(machine, &split)?;
        Ok((spec, split.supported_fields, split.supported_changes))
    }

    /// 关机前的完整预检，用于 UI 在弹出风险确认框前验证重启能否启动。
    ///
    /// 不做任何状态写入、不关机、不写启动意图；只把与应用用例相同的修订、代次、
    /// 有效差异、字段支持与引擎深度启动预检跑一遍，失败时机器与待应用配置保持不变。
    pub fn preflight_restart_and_apply_pending(
        &self,
        id: MachineId,
        expected_revision: u64,
        expected_generation: u64,
        cancel: &CancelToken,
    ) -> Result<(), ServiceError> {
        let _ = self.prepare_pending_restart(id, expected_revision, expected_generation, cancel)?;
        Ok(())
    }

    /// 重启前统一校验与预检；返回待应用的机械投影与有效字段。
    ///
    /// 为什么不复用仅检查持久化能力报告的 `probe_machine`：运行中会话的控制能力
    /// 报告只说明本进程持有 QMP 句柄，不能证明下次启动的 WHPX 临时分区、可提交内存
    /// 与待生效投影能真正启动。这里调用引擎的完整启动预检，失败就停在关机之前。
    fn prepare_pending_restart(
        &self,
        id: MachineId,
        expected_revision: u64,
        expected_generation: u64,
        cancel: &CancelToken,
    ) -> Result<(Machine, MachineSpec, Vec<ConfigField>), ServiceError> {
        cancel.check()?;
        let machine = self.load_required(id)?;
        if machine.revision() != expected_revision {
            return Err(ServiceError::stale_revision(machine.revision()));
        }
        if !matches!(
            machine.state(),
            taovm_domain::LifecycleState::Running | taovm_domain::LifecycleState::Paused
        ) {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                format!("虚拟机{}，不能重启并应用配置", machine.state().label()),
            )
            .with_hint(if machine.state().is_settled() {
                "虚拟机已关机，直接启动即可应用待应用配置；无需重启"
            } else {
                "先刷新或恢复状态，等待当前操作结算后再重启并应用"
            }));
        }
        if machine.session_generation() != Some(expected_generation) {
            let current = machine
                .session_generation()
                .map(|generation| generation.to_string())
                .unwrap_or_else(|| "无".to_owned());
            return Err(ServiceError::new(
                ServiceErrorCode::StaleGeneration,
                format!("运行会话代次已变化（当前 {current}）"),
            )
            .with_hint("重新读取虚拟机后再操作；旧动作不会停止或重启新的会话")
            .retryable(true));
        }
        let supported_fields = self
            .engine
            .supported_pending_fields_for(machine.spec().guest);
        let split = split_pending_fields(&machine, supported_fields);
        if split.supported_fields.is_empty() {
            if !split.unsupported_changes.is_empty() {
                let unsupported_fields: Vec<ConfigField> = split
                    .unsupported_changes
                    .iter()
                    .map(|change| change.field)
                    .collect();
                let supported_names = if supported_fields.is_empty() {
                    "无".to_owned()
                } else {
                    field_labels(supported_fields)
                };
                return Err(ServiceError::new(
                    ServiceErrorCode::CapabilityUnverified,
                    format!(
                        "当前运行引擎不会在下次启动应用这些配置：{}；没有可应用的更改",
                        field_labels(&unsupported_fields)
                    ),
                )
                .with_hint(format!(
                    "不会执行关机，也不会把未消费字段写成已生效；请先关机后修改或放弃这些待应用更改（当前引擎支持：{supported_names}）"
                )));
            }
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "没有需要应用的有效更改",
            )
            .with_hint("当前值与待应用值一致，无需重启；可放弃待应用记录"));
        }
        let projected = projected_with_supported_pending(&machine, &split)?;
        let effective = split.supported_fields;
        let runtime = machine.runtime().cloned().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::RuntimeUnavailable,
                "虚拟机尚未绑定运行时，不能重启并应用配置",
            )
            .with_hint("先绑定运行环境，或放弃待应用更改；不会执行关机")
        })?;
        let request = ProbeRequest {
            machine_id: machine.id(),
            spec: projected.clone(),
            runtime,
        };
        let report = self
            .engine
            .preflight_start(&request, cancel)
            .map_err(|error| {
                error.with_hint("重启前启动预检未通过；虚拟机状态与待应用配置保持不变，未执行关机")
            })?;
        cancel.check()?;
        let start_status = report.status(CapabilityId::MachineStart);
        if !start_status.is_available() {
            let reason = start_status
                .blocking_text()
                .unwrap_or_else(|| "尚未由实际引擎验证".to_owned());
            return Err(ServiceError::new(
                ServiceErrorCode::CapabilityUnverified,
                format!("当前引擎不能重启并应用配置：{reason}"),
            )
            .with_hint("启动预检未通过；虚拟机状态与待应用配置保持不变，未执行关机"));
        }
        Ok((machine, projected, effective))
    }

    /// 重启并应用运行中的待生效配置：先正常关机，再以同一持有人启动一个新会话。
    ///
    /// 为什么不能复用 `restart_machine`：后者是同一 QEMU 进程、同一代次的来宾内复位，
    /// CPU/内存等下次启动配置不会因此重建；真正应用待生效值必须完成一次停止和一次成功
    /// 启动。为什么先做完整预检再关机：引擎只支持已声明的待生效字段，不支持字段必须
    /// 在关机前明确拒绝；WHPX 临时分区自检、可提交内存与启动计划预检也必须通过。
    /// 修订在停止写入意图前再次核对，关机确认后还要核对投影没有被并发修改；取消只在
    /// 关机意图写入前或关机确认后、下次启动前生效。失败或取消都不清空待生效列表。
    pub fn restart_and_apply_pending(
        &self,
        id: MachineId,
        expected_revision: u64,
        expected_generation: u64,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<StartResult, ServiceError> {
        let (_machine, projected, _effective) =
            self.prepare_pending_restart(id, expected_revision, expected_generation, cancel)?;
        let stopped = self
            .stop_machine_checked(
                id,
                Some(expected_revision),
                expected_generation,
                holder.clone(),
                cancel,
            )
            .map_err(|error| {
                let hint = match error.hint() {
                    Some(existing) => format!("{existing}；待应用配置仍会保留"),
                    None => "待应用配置仍会保留；处理阻断原因后可重新操作".to_owned(),
                };
                error.with_hint(hint)
            })?;
        if cancel.is_cancelled() {
            return Err(ServiceError::new(
                ServiceErrorCode::Cancelled,
                "已取消重启；虚拟机已停止，待应用配置仍保留",
            )
            .with_hint("待应用值没有丢失；可重新执行重启并应用，或稍后启动虚拟机以应用配置"));
        }
        // 关机宽限期间其他入口仍可更新配置；只有与用户确认时完全一致的支持字段
        // 投影才能进入下一次启动（旧版未消费 pending 不参与投影且保持保留）。
        let supported_fields = self
            .engine
            .supported_pending_fields_for(stopped.machine.spec().guest);
        let stopped_split = split_pending_fields(&stopped.machine, supported_fields);
        let stopped_projection =
            projected_with_supported_pending(&stopped.machine, &stopped_split)?;
        if stopped_projection != projected {
            return Err(ServiceError::new(
                ServiceErrorCode::StaleRevision,
                "关机期间配置已更新，未启动新会话；虚拟机已停止，待应用配置仍保留",
            )
            .with_hint(
                "新的配置变更不在确认范围内，未自动应用；请重新读取配置后再决定是否启动或重试",
            )
            .retryable(true));
        }
        let stopped_revision = stopped.machine.revision();
        match self.start_machine(id, stopped_revision, holder, cancel) {
            Ok(started) => Ok(started),
            Err(error) => {
                if error.code() == ServiceErrorCode::Cancelled {
                    Err(ServiceError::new(
                        ServiceErrorCode::Cancelled,
                        "已取消重启；虚拟机已停止，待应用配置仍保留",
                    )
                    .with_hint(
                        "待应用值没有丢失；可重新执行重启并应用，或稍后启动虚拟机以应用配置",
                    ))
                } else {
                    let hint = match error.hint() {
                        Some(existing) => format!("{existing}；待应用配置仍会保留"),
                        None => "待应用配置仍会保留，重新读取状态后再处理".to_owned(),
                    };
                    Err(error.with_hint(hint))
                }
            }
        }
    }

    /// Start one machine.
    /// The intent is persisted first. An engine error that proves nothing started
    /// (no backend / explicit rejection) rolls back to `Stopped`; an uncertain
    /// failure or an inconsistent observation leaves the intent in place for a
    /// later observation/recovery, so a live process is never recorded as stopped.
    ///
    /// Capabilities are re-probed for this machine immediately before the intent
    /// is written. Without that step an install that reached `Ready` could never
    /// start: the stored report would still be "unverified" from creation, and the
    /// domain would refuse for a reason that no longer applies. The probe is
    /// read-only; if it cannot prove the boot chain, the domain's own refusal is
    /// what the caller sees.
    pub fn start_machine(
        &self,
        id: MachineId,
        expected_revision: u64,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<StartResult, ServiceError> {
        self.start_machine_inner(id, expected_revision, holder, cancel, None)
    }

    /// Local explicit request: the normal lifecycle, lock, capability and
    /// revision gates still apply, and the input is not saved for later boots.
    pub fn start_machine_with_macos_tools(
        &self,
        id: MachineId,
        expected_revision: u64,
        holder: ClientHolder,
        cancel: &CancelToken,
        input: crate::MacosToolsInput,
    ) -> Result<StartResult, ServiceError> {
        self.start_machine_inner(id, expected_revision, holder, cancel, Some(input))
    }

    /// Keep ordinary and media launches on the same lifecycle transaction.
    fn start_machine_inner(
        &self,
        id: MachineId,
        expected_revision: u64,
        holder: ClientHolder,
        cancel: &CancelToken,
        macos_tools: Option<crate::MacosToolsInput>,
    ) -> Result<StartResult, ServiceError> {
        let access = self.acquire_operation(id)?;
        cancel.check()?;
        let mut machine = self.load_required(id)?;
        if macos_tools.is_some()
            && (machine.spec().guest.family != taovm_domain::GuestFamily::Macos
                || machine.spec().guest.arch != taovm_domain::GuestArch::Aarch64)
        {
            return Err(ServiceError::new(
                ServiceErrorCode::CapabilityUnverified,
                "Tools 介质只适用于已安装的 macOS ARM64",
            ));
        }
        if machine.revision() != expected_revision {
            return Err(ServiceError::stale_revision(machine.revision()));
        }
        if machine.state().is_settled() {
            machine = self.refresh_capabilities_at(machine, expected_revision, cancel)?;
        }
        // 启动只把该家族引擎真实消费的待生效字段叠加进本次启动投影；旧版本
        // 留下的未消费 pending 不参与启动参数，也不会在成功后冒用为已生效。
        let supported_fields = self
            .engine
            .supported_pending_fields_for(machine.spec().guest);
        let (launch_spec, launch_effective_fields, _launch_supported_changes) =
            self.supported_launch_spec(&machine)?;
        // 启动实际携带的 pending 快照必须按 begin_start 之前的列表固定下来；
        // 确认与 CAS 冲突重读都只提交这份快照里仍存在的项，不能读取重读时的新值。
        let launch_pending_snapshot: Vec<ConfigChange> = machine
            .pending()
            .changes()
            .iter()
            .filter(|change| supported_fields.contains(&change.field))
            .cloned()
            .collect();
        let start_revision = machine.revision();
        let mut plan = machine.begin_start(holder, start_revision, self.clock.now())?;
        plan.spec = launch_spec;
        let intent_revision = machine.revision();
        self.machines.save(&machine, start_revision, cancel)?;

        let request = StartRequest {
            machine_id: id,
            generation: plan.generation,
            spec: plan.spec,
            runtime: plan.runtime,
            macos_tools,
        };
        let observation = match self.engine.start(&request) {
            Ok(observation) => observation,
            Err(error) => {
                let definite = definite_not_executed(&error);
                let cause = ServiceError::from(error);
                if definite {
                    let result = self.rollback_start(machine, intent_revision, cause);
                    self.finish_operation(id, access, false);
                    return Err(result);
                }
                self.finish_operation(id, access, true);
                return Err(cause.with_hint(
                    "引擎能否继续启动未知；状态保持启动中，先调用 recover_machine，再观测权威结果，不会自动改成已停止",
                ));
            }
        };
        let generation = observation.session_generation();
        let applied_pending = match confirm_start_preserving_unsupported(
            &mut machine,
            &observation,
            self.clock.now(),
            &launch_pending_snapshot,
        ) {
            Ok(applied) => applied
                .into_iter()
                .filter(|field| launch_effective_fields.contains(field))
                .collect::<Vec<_>>(),
            Err(error) => {
                // The engine answered, but not with a usable observation. Rolling
                // back to Stopped here could enable a duplicate start.
                self.finish_operation(id, access, true);
                return Err(error.with_hint(
                    "引擎响应与预留代次不一致；状态保持启动中，先调用 recover_machine 再观测",
                ));
            }
        };
        let machine = match self.persist_start_result(
            machine,
            intent_revision,
            &observation,
            &launch_pending_snapshot,
        ) {
            Ok(machine) => machine,
            Err(error) => {
                // The engine reported Running; keep ownership so another client
                // cannot recover/start while the process may be alive.
                self.finish_operation(id, access, true);
                return Err(error);
            }
        };
        // 只报告真实进入本次启动投影的字段；旧版未消费 pending 仍保留在列表中，
        // 不计入已应用。
        self.finish_operation(id, access, true);
        Ok(StartResult {
            machine,
            generation,
            applied_pending,
        })
    }

    /// Stop a running or paused machine. The engine observation must report
    /// `Stopped` for the current generation. If the engine cannot confirm, the
    /// intent stays `Stopping` instead of pretending the machine stopped.
    pub fn stop_machine(
        &self,
        id: MachineId,
        expected_generation: u64,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError> {
        self.stop_machine_checked(id, None, expected_generation, holder, cancel)
    }

    /// 关机用例的内部入口；重启并应用会带上用户确认时的修订号，确保在写
    /// Stopping 意图和触达引擎之前拒绝已过期的动作。确认关机后发生的并发更新
    /// 由重启用例比较投影处理，不会静默进入下一次启动。
    fn stop_machine_checked(
        &self,
        id: MachineId,
        expected_revision: Option<u64>,
        expected_generation: u64,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError> {
        let access = self.acquire_operation(id)?;
        cancel.check()?;
        let mut machine = self.load_required(id)?;
        if let Some(expected_revision) = expected_revision
            && machine.revision() != expected_revision
        {
            return Err(ServiceError::stale_revision(machine.revision())
                .with_hint("配置已变化；旧的重启并应用动作未执行，虚拟机保持原状态"));
        }
        let now = self.clock.now();
        // Capture the database revision before acquiring a control lease: the
        // acquisition mutates the in-memory aggregate and must be saved together
        // with the stop intent, not treated as an already-committed revision.
        let revision_before = machine.revision();
        let lease_id = self.ensure_control(&mut machine, holder, now)?;
        machine.begin_stop(lease_id, expected_generation, now)?;
        let intent_revision = machine.revision();
        self.machines.save(&machine, revision_before, cancel)?;

        let request = ControlRequest {
            machine_id: id,
            generation: expected_generation,
        };
        match self.engine.stop(&request) {
            Ok(observation) => {
                // 来宾可能在停止宽限内崩溃：`Crashed` 与 `Stopped` 一样是可靠的
                // 会话终态，必须清会话/租约；只接受 Stopped 会把机器永久留在
                // Stopping，后续观测又因意图态被拒绝。
                let confirmed = if observation.state() == taovm_domain::EngineState::Crashed {
                    machine.confirm_crashed(&observation, self.clock.now())
                } else {
                    machine.confirm_stopped(&observation, self.clock.now())
                };
                match confirmed {
                    Ok(()) => match self.persist_engine_result(
                        machine,
                        intent_revision,
                        EngineAction::Stop,
                        &observation,
                    ) {
                        Ok(machine) => {
                            self.finish_operation(id, access, false);
                            Ok(ControlResult { machine })
                        }
                        Err(error) => {
                            self.finish_operation(id, access, true);
                            Err(error)
                        }
                    },
                    Err(error) => {
                        let cause = ServiceError::from(error);
                        // The engine explicitly reports the machine still running or
                        // paused: stop did not take effect, so reverting the intent is
                        // safe. Other observations are unknown and stay protected.
                        if matches!(
                            observation.state(),
                            taovm_domain::EngineState::Running | taovm_domain::EngineState::Paused
                        ) {
                            let result = self.abort_control(machine, intent_revision, cause);
                            self.finish_operation(id, access, true);
                            Err(result)
                        } else {
                            self.finish_operation(id, access, true);
                            Err(cause.with_hint(
                                "关机结果未知；状态保持关闭中，先调用 recover_machine 再观测权威结果",
                            ))
                        }
                    }
                }
            }
            Err(error) => {
                let definite = definite_not_executed(&error);
                let cause = ServiceError::from(error);
                if definite {
                    let result = self.abort_control(machine, intent_revision, cause);
                    self.finish_operation(id, access, true);
                    Err(result)
                } else {
                    self.finish_operation(id, access, true);
                    Err(cause.with_hint(
                        "引擎关机结果未知；状态保持关闭中，先调用 recover_machine 再观测权威结果",
                    ))
                }
            }
        }
    }

    /// Pause a running machine. No state is reported as paused until the engine
    /// confirms it; an uncertain engine failure leaves the intent in place.
    pub fn pause_machine(
        &self,
        id: MachineId,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError> {
        let access = self.acquire_operation(id)?;
        cancel.check()?;
        let mut machine = self.load_required(id)?;
        let now = self.clock.now();
        let revision_before = machine.revision();
        let lease_id = self.ensure_control(&mut machine, holder, now)?;
        let generation = machine.session_generation().ok_or_else(|| {
            ServiceError::new(ServiceErrorCode::InvalidState, "没有运行会话可暂停")
        })?;
        machine.begin_pause(lease_id, now)?;
        let intent_revision = machine.revision();
        self.machines.save(&machine, revision_before, cancel)?;

        let request = ControlRequest {
            machine_id: id,
            generation,
        };
        match self.engine.pause(&request) {
            Ok(observation) => match machine.confirm_paused(&observation, self.clock.now()) {
                Ok(()) => match self.persist_engine_result(
                    machine,
                    intent_revision,
                    EngineAction::Pause,
                    &observation,
                ) {
                    Ok(machine) => {
                        self.finish_operation(id, access, true);
                        Ok(ControlResult { machine })
                    }
                    Err(error) => {
                        self.finish_operation(id, access, true);
                        Err(error)
                    }
                },
                Err(error) => {
                    let cause = ServiceError::from(error);
                    if observation.state() == taovm_domain::EngineState::Running {
                        let result = self.abort_control(machine, intent_revision, cause);
                        self.finish_operation(id, access, true);
                        Err(result)
                    } else {
                        self.finish_operation(id, access, true);
                        Err(cause.with_hint(
                            "暂停结果未知；状态保持暂停中，先调用 recover_machine 再观测权威结果",
                        ))
                    }
                }
            },
            Err(error) => {
                let definite = definite_not_executed(&error);
                let cause = ServiceError::from(error);
                if definite {
                    let result = self.abort_control(machine, intent_revision, cause);
                    self.finish_operation(id, access, true);
                    Err(result)
                } else {
                    self.finish_operation(id, access, true);
                    Err(cause.with_hint(
                        "引擎暂停结果未知；状态保持暂停中，先调用 recover_machine 再观测权威结果",
                    ))
                }
            }
        }
    }

    /// Resume a paused machine. The engine must confirm the current generation.
    pub fn resume_machine(
        &self,
        id: MachineId,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError> {
        let access = self.acquire_operation(id)?;
        cancel.check()?;
        let mut machine = self.load_required(id)?;
        let now = self.clock.now();
        let revision_before = machine.revision();
        let lease_id = self.ensure_control(&mut machine, holder, now)?;
        let generation = machine.session_generation().ok_or_else(|| {
            ServiceError::new(ServiceErrorCode::InvalidState, "没有运行会话可继续")
        })?;
        machine.begin_resume(lease_id, now)?;
        let intent_revision = machine.revision();
        self.machines.save(&machine, revision_before, cancel)?;

        let request = ControlRequest {
            machine_id: id,
            generation,
        };
        match self.engine.resume(&request) {
            Ok(observation) => match machine.confirm_running(&observation, self.clock.now()) {
                Ok(_) => match self.persist_engine_result(
                    machine,
                    intent_revision,
                    EngineAction::Resume,
                    &observation,
                ) {
                    Ok(machine) => {
                        self.finish_operation(id, access, true);
                        Ok(ControlResult { machine })
                    }
                    Err(error) => {
                        self.finish_operation(id, access, true);
                        Err(error)
                    }
                },
                Err(error) => {
                    let cause = ServiceError::from(error);
                    if observation.state() == taovm_domain::EngineState::Paused {
                        let result = self.abort_control(machine, intent_revision, cause);
                        self.finish_operation(id, access, true);
                        Err(result)
                    } else {
                        self.finish_operation(id, access, true);
                        Err(cause.with_hint(
                            "继续结果未知；状态保持继续中，先调用 recover_machine 再观测权威结果",
                        ))
                    }
                }
            },
            Err(error) => {
                let definite = definite_not_executed(&error);
                let cause = ServiceError::from(error);
                if definite {
                    let result = self.abort_control(machine, intent_revision, cause);
                    self.finish_operation(id, access, true);
                    Err(result)
                } else {
                    self.finish_operation(id, access, true);
                    Err(cause.with_hint(
                        "引擎继续结果未知；状态保持继续中，先调用 recover_machine 再观测权威结果",
                    ))
                }
            }
        }
    }

    /// Reboot a running machine in place.
    ///
    /// Restart deliberately keeps the running session and generation: the engine
    /// resets the guest inside the process it already owns. Minting a new
    /// generation would mean "stop then start", which is two user-visible
    /// transitions that can fail independently and leave the machine stopped after
    /// the first half. Nothing is persisted as an intent because a failed reset
    /// leaves the machine running — the truth — instead of an unverifiable
    /// "restarting" state that no later observation could reconcile.
    pub fn restart_machine(
        &self,
        id: MachineId,
        holder: ClientHolder,
        cancel: &CancelToken,
    ) -> Result<ControlResult, ServiceError> {
        let access = self.acquire_operation(id)?;
        cancel.check()?;
        let mut machine = self.load_required(id)?;
        let now = self.clock.now();
        let revision_before = machine.revision();
        let lease_id = self.ensure_control(&mut machine, holder, now)?;
        let generation = machine.ensure_restart_ready(lease_id)?;
        // A lease acquired solely for this request is a real mutation; persist it
        // before the engine is involved so the record and the live session agree.
        if machine.revision() != revision_before {
            self.machines.save(&machine, revision_before, cancel)?;
        }
        let observation = self
            .engine
            .restart(&ControlRequest {
                machine_id: id,
                generation,
            })
            .map_err(ServiceError::from)?;
        // The engine answered. Anything other than "still running, same
        // generation" is an inconsistent fact, not a successful reboot.
        observation.ensure_verified_for(generation)?;
        if observation.state() != taovm_domain::EngineState::Running {
            return Err(ServiceError::new(
                ServiceErrorCode::ObservationRejected,
                format!(
                    "引擎在重启后报告「{}」，未证明来宾已重新运行",
                    observation.state().lifecycle().label()
                ),
            )
            .with_hint("先刷新状态确认；若来宾已退出，按关机处理而不是继续当作运行中"));
        }
        self.finish_operation(id, access, true);
        Ok(ControlResult { machine })
    }

    /// Reconcile with the engine, including after a client restart. Observation
    /// needs no lease because it does not control the machine. A CAS conflict is
    /// retried from the fresh record so a concurrent config edit does not discard
    /// the engine fact.
    pub fn observe_machine(
        &self,
        id: MachineId,
        cancel: &CancelToken,
    ) -> Result<ObservationResult, ServiceError> {
        let access = self.acquire_operation(id)?;
        cancel.check()?;
        let mut machine = self.load_required(id)?;
        let generation = machine.session_generation();
        let observation = self.engine.observe(&ObserveRequest {
            machine_id: id,
            generation,
        })?;
        for _ in 0..3 {
            let revision = machine.revision();
            let outcome = match machine.observe(&observation, self.clock.now()) {
                Ok(outcome) => outcome,
                Err(error) => {
                    drop(access);
                    return Err(error.into());
                }
            };
            // 运行/暂停的观测必须同时刷新控制能力：重开后一个仍被证明存活的
            // 进程没有控制句柄，旧报告不能继续说“可暂停/可关机”。探测本身在
            // 该分支是廉价的（只读运行许可 + 进程身份），失败时保留旧报告：
            // 状态事实已经拥有权威地位，不能因为一个展示字段把恢复堵死。
            if matches!(
                outcome.state,
                taovm_domain::LifecycleState::Running | taovm_domain::LifecycleState::Paused
            ) && let Ok(report) = self.probe_machine(&machine)
            {
                let _ = machine.set_capabilities(report, self.clock.now());
            }
            match self.machines.save(&machine, revision, cancel) {
                Ok(_) => {
                    let hold = matches!(
                        outcome.state,
                        taovm_domain::LifecycleState::Running
                            | taovm_domain::LifecycleState::Paused
                    );
                    self.finish_operation(id, access, hold);
                    return Ok(ObservationResult {
                        machine,
                        state: outcome.state,
                        applied_pending: outcome.applied_pending,
                    });
                }
                Err(error) if error.code() == StoreErrorCode::Conflict => {
                    machine = self.load_required(id)?;
                }
                Err(error) => {
                    drop(access);
                    return Err(error.into());
                }
            }
        }
        drop(access);
        Err(ServiceError::new(
            ServiceErrorCode::StorageBusy,
            "并发更新频繁，未能写入引擎观测",
        )
        .retryable(true)
        .with_hint("重新查询状态；引擎事实会在下一次观测中收敛"))
    }

    /// 只读预览 Ubuntu 下一次启动的有效配置（当前提交 + `pending` 投影）。
    ///
    /// 启动参数与实际启动都必须取这份投影，不能在引擎用旧值启动后再由
    /// `confirm_running` 提交新值。不写仓储、不预留代次。
    pub fn preview_ubuntu_launch_spec(
        &self,
        id: MachineId,
        expected_revision: u64,
    ) -> Result<MachineSpec, ServiceError> {
        Ok(self.preview_ubuntu_launch(id, expected_revision)?.spec)
    }

    /// 原子读取有效启动配置与该次启动携带的 pending 快照。
    pub fn preview_ubuntu_launch(
        &self,
        id: MachineId,
        expected_revision: u64,
    ) -> Result<UbuntuLaunchPreview, ServiceError> {
        let machine = self.load_required(id)?;
        if machine.revision() != expected_revision {
            return Err(ServiceError::stale_revision(machine.revision()));
        }
        let guest = machine.spec().guest;
        if guest.family != taovm_domain::GuestFamily::Linux
            || guest.arch != taovm_domain::GuestArch::X86_64
        {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "只有 Ubuntu x64 来宾接入领域运行会话",
            ));
        }
        let pending_snapshot = machine.pending().changes().to_vec();
        let spec = machine.pending().apply_to(machine.spec())?;
        spec.validate(self.host)?;
        Ok(UbuntuLaunchPreview {
            spec,
            pending_snapshot,
        })
    }

    /// 为 Ubuntu Continue+Tools 预留领域运行会话代次（`Starting` + 未验证会话）。
    ///
    /// 为什么由应用层做：领域聚合必须与引擎会话编号完全相同，后续配对凭据
    /// 的一致性门槛才成立。只允许有效投影同时启用 Linux x86_64、Tools 与受限
    /// 通道的机器，并返回与投影一致的 `launch_spec` 供引擎实际使用；领域校验
    /// 仍复用 `begin_external_start` 的状态/租约/固件约束。
    pub fn begin_ubuntu_session(
        &self,
        id: MachineId,
        expected_revision: u64,
        holder: ClientHolder,
    ) -> Result<(u64, MachineSpec), ServiceError> {
        let started = self.begin_ubuntu_session_with_snapshot(id, expected_revision, holder)?;
        Ok((started.generation, started.launch_spec))
    }

    /// 预留 Ubuntu Continue+Tools 启动代次，并返回启动配置与 pending 快照。
    pub fn begin_ubuntu_session_with_snapshot(
        &self,
        id: MachineId,
        expected_revision: u64,
        holder: ClientHolder,
    ) -> Result<UbuntuSessionStart, ServiceError> {
        let mut machine = self.load_required(id)?;
        let guest = machine.spec().guest;
        if guest.family != taovm_domain::GuestFamily::Linux
            || guest.arch != taovm_domain::GuestArch::X86_64
        {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "只有 Ubuntu x64 来宾接入领域运行会话",
            ));
        }
        let pending_snapshot = machine.pending().changes().to_vec();
        let effective = machine.pending().apply_to(machine.spec())?;
        if !effective.ubuntu_continue_tools_enabled() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "这次启动的有效配置未启用 Ubuntu 受限 Tools 通道",
            )
            .with_hint("确认待生效配置中的 Tools 与受限通道开关；旧机器默认保持断网"));
        }
        let now = self.clock.now();
        let plan = machine.begin_external_start(holder, expected_revision, now)?;
        if !plan.spec.ubuntu_continue_tools_enabled() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidState,
                "这次启动的有效配置未启用 Ubuntu 受限 Tools 通道",
            )
            .with_hint("确认待生效配置中的 Tools 与受限通道开关；旧机器默认保持断网"));
        }
        self.machines
            .save(&machine, expected_revision, &CancelToken::new())?;
        Ok(UbuntuSessionStart {
            generation: plan.generation,
            launch_spec: plan.spec,
            pending_snapshot,
        })
    }

    /// 记录 Ubuntu 会话的权威观测（运行/暂停/停止/崩溃）。
    ///
    /// 约束：只接受与当前领域会话代次一致的观测；迟到的旧代次直接忽略，
    /// 不挤掉新会话。遇到 CAS 冲突重新读取并重放同一引擎事实，最多三次。
    pub fn record_ubuntu_session(
        &self,
        id: MachineId,
        generation: u64,
        state: taovm_domain::EngineState,
        detail: Option<String>,
    ) -> Result<Option<Machine>, ServiceError> {
        self.record_ubuntu_session_with_pending(id, generation, state, detail, None)
    }

    /// 记录 Ubuntu 启动确认，并只提交启动时捕获的 pending 快照。
    ///
    /// 与 `record_ubuntu_session` 分开是为了让启动确认路径显式携带快照，避免
    /// 并发新增的待生效项被 `confirm_running` 误当作本次已启动的值提交。
    pub fn confirm_ubuntu_session_running(
        &self,
        id: MachineId,
        generation: u64,
        pending_snapshot: &[ConfigChange],
        detail: Option<String>,
    ) -> Result<Option<Machine>, ServiceError> {
        self.record_ubuntu_session_with_pending(
            id,
            generation,
            taovm_domain::EngineState::Running,
            detail,
            Some(pending_snapshot),
        )
    }

    /// 不创建领域 RunSession 的 Ubuntu 启动成功后提交本次启动的 pending 快照。
    ///
    /// 仅按快照应用已提交 spec，保留启动期间并发新增/改写的 pending 供下次启动，
    /// 解决断网 Continue/试用/安装一直保留旧 pending、界面与实际配置不一致。
    pub fn commit_ubuntu_launch_snapshot(
        &self,
        id: MachineId,
        pending_snapshot: &[ConfigChange],
    ) -> Result<Option<Machine>, ServiceError> {
        for _ in 0..3 {
            let mut machine = self.load_required(id)?;
            let guest = machine.spec().guest;
            if guest.family != taovm_domain::GuestFamily::Linux
                || guest.arch != taovm_domain::GuestArch::X86_64
            {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidRequest,
                    "只有 Ubuntu x64 来宾按启动快照提交配置",
                ));
            }
            let revision = machine.revision();
            let applied =
                machine.commit_pending_launch_snapshot(pending_snapshot, self.clock.now())?;
            if applied.is_empty() {
                return Ok(Some(machine));
            }
            match self.machines.save(&machine, revision, &CancelToken::new()) {
                Ok(_) => return Ok(Some(machine)),
                Err(error) if error.code() == StoreErrorCode::Conflict => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(ServiceError::new(
            ServiceErrorCode::StorageBusy,
            "并发更新频繁，未能写入 Ubuntu 启动配置",
        )
        .retryable(true))
    }

    /// `record_ubuntu_session` / `confirm_ubuntu_session_running` 的共同实现。
    fn record_ubuntu_session_with_pending(
        &self,
        id: MachineId,
        generation: u64,
        state: taovm_domain::EngineState,
        detail: Option<String>,
        pending_snapshot: Option<&[ConfigChange]>,
    ) -> Result<Option<Machine>, ServiceError> {
        let mut observation =
            EngineObservation::from_engine(state, generation, "TaoVM Ubuntu QEMU");
        if let Some(detail) = detail {
            observation = observation.with_detail(detail);
        }
        for _ in 0..3 {
            let mut machine = self.load_required(id)?;
            if machine.session_generation() != Some(generation) {
                return Ok(None);
            }
            let revision = machine.revision();
            let now = self.clock.now();
            let domain_state = machine.state();
            let already = match state {
                taovm_domain::EngineState::Running => {
                    domain_state == taovm_domain::LifecycleState::Running
                }
                taovm_domain::EngineState::Paused => {
                    domain_state == taovm_domain::LifecycleState::Paused
                }
                taovm_domain::EngineState::Stopped => {
                    domain_state == taovm_domain::LifecycleState::Stopped
                        && machine.session().is_none()
                }
                taovm_domain::EngineState::Crashed => {
                    domain_state == taovm_domain::LifecycleState::Crashed
                        && machine.session().is_none()
                }
            };
            if already {
                return Ok(Some(machine));
            }
            let applied = match (state, domain_state) {
                (taovm_domain::EngineState::Stopped, taovm_domain::LifecycleState::Starting) => {
                    machine.confirm_stopped(&observation, now)
                }
                (taovm_domain::EngineState::Crashed, taovm_domain::LifecycleState::Starting) => {
                    machine.confirm_crashed(&observation, now)
                }
                (taovm_domain::EngineState::Running, taovm_domain::LifecycleState::Starting) => {
                    match pending_snapshot {
                        Some(snapshot) => machine
                            .confirm_running_with_pending_snapshot(&observation, now, snapshot)
                            .map(|_| ()),
                        None => machine.confirm_running(&observation, now).map(|_| ()),
                    }
                }
                _ => machine.observe(&observation, now).map(|_| ()),
            };
            match applied {
                Ok(()) => {
                    if machine.revision() == revision {
                        return Ok(Some(machine));
                    }
                    match self.machines.save(&machine, revision, &CancelToken::new()) {
                        Ok(_) => return Ok(Some(machine)),
                        Err(error) if error.code() == StoreErrorCode::Conflict => continue,
                        Err(error) => return Err(error.into()),
                    }
                }
                Err(error) => return Err(ServiceError::from(error)),
            }
        }
        Err(ServiceError::new(
            ServiceErrorCode::StorageBusy,
            "并发更新频繁，未能写入 Ubuntu 会话观测",
        )
        .retryable(true))
    }

    /// 启动明确失败且尚未产生终态回调时，把 `Starting` 回滚为 `Stopped`。
    pub fn abort_ubuntu_session(
        &self,
        id: MachineId,
        generation: u64,
        reason: &str,
    ) -> Result<Option<Machine>, ServiceError> {
        let mut machine = self.load_required(id)?;
        if machine.session_generation() != Some(generation) {
            return Ok(None);
        }
        if machine.state() != taovm_domain::LifecycleState::Starting {
            return Ok(Some(machine));
        }
        let revision = machine.revision();
        machine.abort_start(reason, self.clock.now())?;
        self.machines
            .save(&machine, revision, &CancelToken::new())?;
        Ok(Some(machine))
    }

    /// 引擎无法确认退出时把领域会话收敛为 `Unknown`，不伪造已关机。
    pub fn mark_ubuntu_session_unknown(
        &self,
        id: MachineId,
        generation: u64,
    ) -> Result<Option<Machine>, ServiceError> {
        let mut machine = self.load_required(id)?;
        if machine.session_generation() != Some(generation) {
            return Ok(None);
        }
        let revision = machine.revision();
        let outcome = machine.recover(self.clock.now())?;
        if outcome.changed {
            self.machines
                .save(&machine, revision, &CancelToken::new())?;
        }
        Ok(Some(machine))
    }

    /// Recover every healthy persisted machine after a client restart. Active
    /// sessions become `Unknown` with the lease released; queued tasks stay queued
    /// and running tasks become `Interrupted`. Damaged records are reported in
    /// `issues` and do not prevent recovery of the rest.
    pub fn recover(&self, cancel: &CancelToken) -> Result<RecoverySummary, ServiceError> {
        let loaded = self.machines.load_all()?;
        let mut entries = Vec::with_capacity(loaded.machines.len());
        let mut issues = loaded.issues;
        for candidate in loaded.machines {
            cancel.check()?;
            match self.recover_one(candidate.id(), cancel) {
                Ok(entry) => entries.push(entry),
                Err(error) if error.code() == ServiceErrorCode::OperationInProgress => {
                    issues.push(LoadIssue {
                        machine_id: Some(candidate.id()),
                        message: error.message().to_owned(),
                    });
                }
                Err(error) => return Err(error),
            }
        }
        Ok(RecoverySummary { entries, issues })
    }

    /// Recover one machine in this session after an uncertain start/stop/pause.
    /// This is the explicit in-session exit from an intent state; it releases the
    /// held session lock so the next observation can decide the authoritative
    /// state. It refuses to touch a machine held by another live connection.
    pub fn recover_machine(
        &self,
        id: MachineId,
        cancel: &CancelToken,
    ) -> Result<RecoveryEntry, ServiceError> {
        self.recover_one(id, cancel)
    }

    /// Shared single-machine recovery: acquire ownership, reload the latest
    /// record, convert the session to Unknown, release session ownership, and
    /// report what changed.
    fn recover_one(
        &self,
        id: MachineId,
        cancel: &CancelToken,
    ) -> Result<RecoveryEntry, ServiceError> {
        let access = self.acquire_operation(id)?;
        cancel.check()?;
        let mut machine = self.load_required(id)?;
        let revision = machine.revision();
        let outcome = match machine.recover(self.clock.now()) {
            Ok(outcome) => outcome,
            Err(error) => {
                drop(access);
                return Err(error.into());
            }
        };
        if outcome.changed
            && let Err(error) = self.machines.save(&machine, revision, cancel)
        {
            drop(access);
            return Err(error.into());
        }
        self.finish_operation(id, access, false);
        Ok(RecoveryEntry {
            machine_id: machine.id(),
            name: machine.name().as_str().to_owned(),
            outcome,
        })
    }

    /// Probe the engine for this machine and replace the capability report. If the
    /// probe fails, the machine keeps its previous report instead of being marked
    /// "everything works" or "everything missing".
    ///
    /// A CAS conflict is retried from the fresh record because a concurrent rename
    /// is unrelated to the boot chain; re-probing is cheap compared with forcing
    /// the user to repeat the action.
    pub fn refresh_capabilities(&self, id: MachineId) -> Result<Machine, ServiceError> {
        // 能力报告也会推进修订；与配置写入共享修订门，不能绕过恢复/删除的确认绑定。
        let _revision = self.begin_revision_write(id)?;
        let mut machine = self.load_required(id)?;
        for _ in 0..3 {
            let revision = machine.revision();
            let report = self.probe_machine(&machine)?;
            machine.set_capabilities(report, self.clock.now())?;
            match self.machines.save(&machine, revision, &CancelToken::new()) {
                Ok(_) => return Ok(machine),
                Err(error) if error.code() == StoreErrorCode::Conflict => {
                    machine = self.load_required(id)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(ServiceError::new(
            ServiceErrorCode::StorageBusy,
            "并发更新频繁，未能写入能力报告",
        )
        .retryable(true)
        .with_hint("重新读取虚拟机后再刷新能力"))
    }

    /// 登记新版本；不触碰既有机器锁。
    pub fn register_runtime(
        &self,
        descriptor: RuntimeDescriptor,
        cancel: &CancelToken,
    ) -> Result<RuntimeCatalog, ServiceError> {
        cancel.check()?;
        Ok(self.runtimes.register(descriptor, cancel)?)
    }

    /// 列出全部版本与活跃选择，供设置页展示。
    pub fn list_runtimes(&self) -> Result<RuntimeCatalog, ServiceError> {
        Ok(self.runtimes.catalog()?)
    }

    /// Activate the preferred runtime for *new* binds. Existing machine locks are
    /// untouched by design.
    pub fn activate_runtime(
        &self,
        kind: RuntimeKind,
        id: RuntimeId,
        cancel: &CancelToken,
    ) -> Result<RuntimeCatalog, ServiceError> {
        cancel.check()?;
        Ok(self.runtimes.activate(kind, id, cancel)?)
    }

    /// Bind (or explicitly rebind) the runtime lock for a stopped machine.
    pub fn bind_runtime(
        &self,
        id: MachineId,
        expected_revision: u64,
        request: BindRuntimeRequest,
        cancel: &CancelToken,
    ) -> Result<Machine, ServiceError> {
        let catalog = self.runtimes.catalog()?;
        let descriptor = catalog.get(request.runtime_id).ok_or_else(|| {
            ServiceError::from(DomainError::new(
                taovm_domain::ErrorCode::RuntimeUnknown,
                format!("运行时 {} 不存在", request.runtime_id),
            ))
        })?;
        let policy = if request.allow_rebind {
            RebindPolicy::allow()
        } else {
            RebindPolicy::refuse()
        };
        let firmware = request.firmware;
        let digests = request.digests;
        let descriptor = descriptor.clone();
        let (machine, _) = self.mutate(id, expected_revision, cancel, move |machine, now| {
            Ok(machine.bind_runtime(&descriptor, firmware, digests, policy, now)?)
        })?;
        Ok(machine)
    }

    // ---- Long-running operations -------------------------------------------------

    /// 创建持久化任务意图；执行由后续阶段负责。
    pub fn begin_operation(
        &self,
        id: MachineId,
        expected_revision: u64,
        kind: OperationKind,
        cancel: &CancelToken,
    ) -> Result<OperationResult, ServiceError> {
        self.operation_step(id, expected_revision, cancel, move |machine, now| {
            Ok(machine.begin_operation(kind, now)?)
        })
    }

    /// 任务开始入口；排队到执行的转换只走这里。
    pub fn start_operation(
        &self,
        id: MachineId,
        expected_revision: u64,
        operation: OperationId,
        stage: OperationStage,
        cancellable: bool,
        cancel: &CancelToken,
    ) -> Result<OperationResult, ServiceError> {
        self.operation_step(id, expected_revision, cancel, move |machine, now| {
            machine.start_operation(operation, stage, cancellable, now)?;
            Ok(operation)
        })
    }

    /// 任务阶段推进入口；检查点取消与修订递增统一处理。
    pub fn advance_operation(
        &self,
        id: MachineId,
        expected_revision: u64,
        request: AdvanceOperationRequest,
        cancel: &CancelToken,
    ) -> Result<OperationResult, ServiceError> {
        self.operation_step(id, expected_revision, cancel, move |machine, now| {
            machine.advance_operation(
                request.operation,
                request.stage,
                request.cancellable,
                request.progress,
                now,
            )?;
            Ok(request.operation)
        })
    }

    /// 记录取消意图；不可取消阶段不会立即停止。
    pub fn request_cancel_operation(
        &self,
        id: MachineId,
        expected_revision: u64,
        operation: OperationId,
        cancel: &CancelToken,
    ) -> Result<OperationResult, ServiceError> {
        self.operation_step(id, expected_revision, cancel, move |machine, now| {
            machine.request_cancel_operation(operation, now)?;
            Ok(operation)
        })
    }

    /// 服务层确认取消；仅在执行器已停止后调用。
    pub fn confirm_cancel_operation(
        &self,
        id: MachineId,
        expected_revision: u64,
        operation: OperationId,
        cancel: &CancelToken,
    ) -> Result<OperationResult, ServiceError> {
        self.operation_step(id, expected_revision, cancel, move |machine, now| {
            machine.confirm_operation_cancelled(operation, now)?;
            Ok(operation)
        })
    }

    /// 真实完成优先于取消竞争，记录成功。
    pub fn complete_operation(
        &self,
        id: MachineId,
        expected_revision: u64,
        operation: OperationId,
        cancel: &CancelToken,
    ) -> Result<OperationResult, ServiceError> {
        self.operation_step(id, expected_revision, cancel, move |machine, now| {
            machine.complete_operation(operation, now)?;
            Ok(operation)
        })
    }

    /// 失败记录原因并结束任务。
    pub fn fail_operation(
        &self,
        id: MachineId,
        expected_revision: u64,
        operation: OperationId,
        message: String,
        cancel: &CancelToken,
    ) -> Result<OperationResult, ServiceError> {
        self.operation_step(id, expected_revision, cancel, move |machine, now| {
            machine.fail_operation(operation, message.clone(), now)?;
            Ok(operation)
        })
    }

    /// 从中断处继续；取消意图与可续作约束仍生效。
    pub fn resume_operation(
        &self,
        id: MachineId,
        expected_revision: u64,
        operation: OperationId,
        stage: OperationStage,
        cancellable: bool,
        cancel: &CancelToken,
    ) -> Result<OperationResult, ServiceError> {
        self.operation_step(id, expected_revision, cancel, move |machine, now| {
            machine.resume_operation(operation, stage, cancellable, now)?;
            Ok(operation)
        })
    }

    /// 显式放弃中断任务，转为取消终态。
    pub fn abandon_operation(
        &self,
        id: MachineId,
        expected_revision: u64,
        operation: OperationId,
        cancel: &CancelToken,
    ) -> Result<OperationResult, ServiceError> {
        self.operation_step(id, expected_revision, cancel, move |machine, now| {
            machine.abandon_operation(operation, now)?;
            Ok(operation)
        })
    }

    // ---- Internal helpers --------------------------------------------------------

    /// 任务步骤统一执行修订校验、变更与保存，避免各方法重复遗漏。
    fn operation_step(
        &self,
        id: MachineId,
        expected_revision: u64,
        cancel: &CancelToken,
        apply: impl FnOnce(&mut Machine, Timestamp) -> Result<OperationId, ServiceError>,
    ) -> Result<OperationResult, ServiceError> {
        let (machine, operation_id) = self.mutate(id, expected_revision, cancel, apply)?;
        let operation = machine
            .operation(operation_id)
            .cloned()
            .ok_or_else(|| ServiceError::new(ServiceErrorCode::Internal, "任务写入后未能读回"))?;
        Ok(OperationResult { machine, operation })
    }

    /// Machine-scoped probe used both by the public refresh and by `start_machine`.
    ///
    /// A machine without a runtime lock has no boot chain to probe; returning an
    /// empty (unverified) report keeps `begin_start` responsible for the precise
    /// `RuntimeMissing` error instead of replacing it with a generic "no engine".
    fn probe_machine(&self, machine: &Machine) -> Result<CapabilityReport, ServiceError> {
        let Some(runtime) = machine.runtime().cloned() else {
            return Ok(CapabilityReport::unverified());
        };
        // 能力证据必须描述实际会启动的那条配置：只叠加该家族引擎声明消费的
        // 待生效字段，旧版未消费 pending 不参与启动投影；投影非法时退回当前配置。
        let supported = self
            .engine
            .supported_pending_fields_for(machine.spec().guest);
        let split = split_pending_fields(machine, supported);
        let spec = projected_with_supported_pending(machine, &split)
            .unwrap_or_else(|_| machine.spec().clone());
        let request = ProbeRequest {
            machine_id: machine.id(),
            spec,
            runtime,
        };
        Ok(self.engine.probe(&request)?)
    }

    /// Probe and persist at an exact revision. Used by the start path so a record
    /// that changed under the caller is reported as a stale revision rather than
    /// silently starting from a view the caller never saw.
    fn refresh_capabilities_at(
        &self,
        mut machine: Machine,
        expected_revision: u64,
        cancel: &CancelToken,
    ) -> Result<Machine, ServiceError> {
        let report = self.probe_machine(&machine)?;
        machine.set_capabilities(report, self.clock.now())?;
        cancel.check()?;
        self.machines.save(&machine, expected_revision, cancel)?;
        Ok(machine)
    }

    /// 统一 CAS 写入流程；校验失败或取消时不提交。
    fn mutate<T>(
        &self,
        id: MachineId,
        expected_revision: u64,
        cancel: &CancelToken,
        apply: impl FnOnce(&mut Machine, Timestamp) -> Result<T, ServiceError>,
    ) -> Result<(Machine, T), ServiceError> {
        // 先过修订门再读记录：与恢复/删除的独占维护互斥，保证修订绑定不会在
        // 核对后又被改名/改配置/重绑偷偷推进；过时修订仍由下方 CAS 拒绝。
        let _revision = self.begin_revision_write(id)?;
        cancel.check()?;
        let mut machine = self.load_required(id)?;
        if machine.revision() != expected_revision {
            return Err(ServiceError::stale_revision(machine.revision()));
        }
        let output = apply(&mut machine, self.clock.now())?;
        // The token is checked again after validation but before the commit: a
        // cancellation that arrives during validation must not write anything.
        cancel.check()?;
        self.machines.save(&machine, expected_revision, cancel)?;
        Ok((machine, output))
    }

    /// 缺失机器统一映射为 NotFound，不产生空聚合。
    fn load_required(&self, id: MachineId) -> Result<Machine, ServiceError> {
        self.machines
            .load(id)?
            .ok_or_else(|| ServiceError::not_found(id))
    }

    /// Reuse an existing lease held by the same client kind, or acquire one.
    /// A different client kind is a conflict instead of a silent takeover.
    fn ensure_control(
        &self,
        machine: &mut Machine,
        holder: ClientHolder,
        now: Timestamp,
    ) -> Result<taovm_domain::LeaseId, ServiceError> {
        if let Some(lease) = machine.lease() {
            if lease.holder().kind == holder.kind {
                return Ok(lease.id());
            }
            let error = DomainError::new(
                taovm_domain::ErrorCode::LeaseConflict,
                format!("虚拟机正由 {} 控制", lease.holder().display_label()),
            )
            .with_hint("结束该入口的控制后再操作");
            return Err(error.into());
        }
        Ok(machine.acquire_control(holder, now)?.id())
    }

    /// 当前引擎对指定来宾家族的网络范围。建机、编辑与界面向导都从这里取，
    /// 而不是全局 `network_scope`。
    pub fn network_scope_for(&self, guest: GuestProfile) -> crate::NetworkScope {
        self.engine.network_scope_for(guest)
    }

    /// 网络模式必须在**该来宾家族**的引擎支持范围内。提示必须给出可执行的修复
    /// 路径，而不是让用户重装或重建磁盘。
    fn ensure_network_supported(
        &self,
        guest: GuestProfile,
        mode: &NetworkMode,
    ) -> Result<(), ServiceError> {
        let scope = self.engine.network_scope_for(guest);
        if scope.supports(mode) {
            return Ok(());
        }
        let preferred = scope.preferred_mode();
        Err(ServiceError::new(
            ServiceErrorCode::NetworkUnsupported,
            format!(
                "{} 不支持「{}」网络",
                guest.family.label(),
                network_label(mode)
            ),
        )
        .with_hint(format!(
            "把网络改为「{}」后保存；已保存的其它模式可以在配置页直接改回「{}」，不需要重新安装或重建磁盘",
            network_label(&preferred),
            network_label(&preferred)
        )))
    }

    /// 名称唯一性在应用层先检查，数据库仍做最终约束。
    fn ensure_name_available(
        &self,
        machines: &[Machine],
        name: &MachineName,
        except: Option<MachineId>,
    ) -> Result<(), ServiceError> {
        let key = name.key();
        if machines
            .iter()
            .any(|machine| machine.name().key() == key && Some(machine.id()) != except)
        {
            return Err(ServiceError::new(
                ServiceErrorCode::NameConflict,
                format!("名称「{}」已被其他虚拟机使用", name.as_str()),
            )
            .with_hint("名称不区分大小写和多余空格；换一个名称"));
        }
        Ok(())
    }

    /// Acquire cross-process ownership for this machine. If this service already
    /// owns a running session, no second lock is needed. Otherwise a live owner in
    /// another process yields `OperationInProgress`; a crashed owner has already
    /// had its OS lock released, so recovery can proceed.
    fn acquire_operation(&self, id: MachineId) -> Result<OperationAccess, ServiceError> {
        let held = self
            .held_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if held.contains_key(&id) {
            return Ok(OperationAccess { guard: None });
        }
        drop(held);
        match self.operation_lock.try_acquire(id)? {
            Some(guard) => Ok(OperationAccess { guard: Some(guard) }),
            None => Err(ServiceError::new(
                ServiceErrorCode::OperationInProgress,
                "该虚拟机有其他操作进行中",
            )
            .retryable(true)
            .with_hint("等待当前操作结束；未确认时不会改写它的状态或释放会话")),
        }
    }

    /// Keep ownership after a successful or uncertain operation. For a running or
    /// paused session this guard stays until stop/crash/recovery, which is what a
    /// second connection's `recover()` cannot steal.
    fn hold_operation(&self, id: MachineId, access: OperationAccess) {
        if let Some(guard) = access.guard {
            let mut held = self
                .held_sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            held.insert(id, guard);
        }
    }

    /// Drop temporary ownership or, for a stopped/crashed machine, release the
    /// session guard as well.
    fn finish_operation(&self, id: MachineId, access: OperationAccess, hold: bool) {
        if hold {
            self.hold_operation(id, access);
            return;
        }
        self.held_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&id);
        drop(access);
    }

    /// 持久化启动确认结果；CAS 冲突时重新加载并按同一支持字段集合确认，
    /// 同时保留旧版未消费 pending。
    ///
    /// 为什么不直接走 `persist_engine_result` 的 Start 分支：重新加载的记录仍可能
    /// 带有旧版未消费 pending；这里用启动确认快照只提交实际携带的支持字段，
    /// 未消费字段与启动期间新增的 pending 继续保留到下一次启动。
    fn persist_start_result(
        &self,
        mut machine: Machine,
        mut expected_revision: u64,
        observation: &EngineObservation,
        launch_pending_snapshot: &[ConfigChange],
    ) -> Result<Machine, ServiceError> {
        for _ in 0..3 {
            match self
                .machines
                .save(&machine, expected_revision, &CancelToken::new())
            {
                Ok(_) => return Ok(machine),
                Err(error) if error.code() == StoreErrorCode::Conflict => {
                    let mut fresh = self.load_required(machine.id())?;
                    let fresh_revision = fresh.revision();
                    let generation = observation.session_generation();
                    if fresh.state() == taovm_domain::LifecycleState::Running
                        && fresh.session_generation() == Some(generation)
                    {
                        machine = fresh;
                        expected_revision = fresh_revision;
                        continue;
                    }
                    if fresh.state() == taovm_domain::LifecycleState::Unknown {
                        fresh.observe(observation, self.clock.now())?;
                    } else {
                        confirm_start_preserving_unsupported(
                            &mut fresh,
                            observation,
                            self.clock.now(),
                            launch_pending_snapshot,
                        )?;
                    }
                    machine = fresh;
                    expected_revision = fresh_revision;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(ServiceError::new(
            ServiceErrorCode::StorageBusy,
            "并发更新频繁，未能写入引擎确认结果",
        )
        .retryable(true)
        .with_hint("重新查询状态；引擎事实会在下一次观测中收敛"))
    }

    /// Persist a state that already happened in the engine. A CAS conflict means
    /// another writer bumped the revision (for example a rename); re-read the
    /// record and apply the same engine fact instead of discarding it and
    /// reporting a successful start/stop as failed. This phase is not cancellable:
    /// dropping the record would orphan a live process.
    fn persist_engine_result(
        &self,
        mut machine: Machine,
        mut expected_revision: u64,
        action: EngineAction,
        observation: &EngineObservation,
    ) -> Result<Machine, ServiceError> {
        for _ in 0..3 {
            match self
                .machines
                .save(&machine, expected_revision, &CancelToken::new())
            {
                Ok(_) => return Ok(machine),
                Err(error) if error.code() == StoreErrorCode::Conflict => {
                    let mut fresh = self.load_required(machine.id())?;
                    let fresh_revision = fresh.revision();
                    self.reconcile_engine(&mut fresh, action, observation)?;
                    machine = fresh;
                    expected_revision = fresh_revision;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(ServiceError::new(
            ServiceErrorCode::StorageBusy,
            "并发更新频繁，未能写入引擎确认结果",
        )
        .retryable(true)
        .with_hint("重新查询状态；引擎事实会在下一次观测中收敛"))
    }

    /// Apply one engine fact to a freshly loaded aggregate. Target states are
    /// idempotent; `Unknown` is reconciled through the normal observation path.
    fn reconcile_engine(
        &self,
        machine: &mut Machine,
        action: EngineAction,
        observation: &EngineObservation,
    ) -> Result<(), ServiceError> {
        let now = self.clock.now();
        let generation = observation.session_generation();
        match action {
            EngineAction::Resume => {
                if machine.state() == taovm_domain::LifecycleState::Running
                    && machine.session_generation() == Some(generation)
                {
                    return Ok(());
                }
                if machine.state() == taovm_domain::LifecycleState::Unknown {
                    machine.observe(observation, now)?;
                } else {
                    machine.confirm_running(observation, now)?;
                }
            }
            EngineAction::Stop => {
                if observation.state() == taovm_domain::EngineState::Crashed {
                    if machine.state() == taovm_domain::LifecycleState::Crashed
                        && machine.session().is_none()
                    {
                        return Ok(());
                    }
                    if machine.state() == taovm_domain::LifecycleState::Unknown {
                        machine.observe(observation, now)?;
                    } else {
                        machine.confirm_crashed(observation, now)?;
                    }
                    return Ok(());
                }
                if machine.state() == taovm_domain::LifecycleState::Stopped
                    && machine.session().is_none()
                {
                    return Ok(());
                }
                if machine.state() == taovm_domain::LifecycleState::Unknown {
                    machine.observe(observation, now)?;
                } else {
                    machine.confirm_stopped(observation, now)?;
                }
            }
            EngineAction::Pause => {
                if machine.state() == taovm_domain::LifecycleState::Paused
                    && machine.session_generation() == Some(generation)
                {
                    return Ok(());
                }
                if machine.state() == taovm_domain::LifecycleState::Unknown {
                    machine.observe(observation, now)?;
                } else {
                    machine.confirm_paused(observation, now)?;
                }
            }
        }
        Ok(())
    }

    /// Roll back a persisted `Starting` intent only when the engine definitively
    /// did not start. If the rollback write itself fails, the original cause is
    /// returned with a hint that recovery will reconcile the state.
    fn rollback_start(
        &self,
        mut machine: Machine,
        intent_revision: u64,
        cause: ServiceError,
    ) -> ServiceError {
        let now = self.clock.now();
        if let Err(error) = machine.abort_start(cause.message(), now) {
            return ServiceError::from(error)
                .with_hint("启动状态无法回滚；重新打开客户端后由恢复流程确认实机状态");
        }
        match self
            .machines
            .save(&machine, intent_revision, &CancelToken::new())
        {
            Ok(_) => cause,
            Err(error) => ServiceError::from(error)
                .with_hint("启动失败且状态未能写回；重新打开客户端后由恢复流程确认"),
        }
    }

    /// Roll back an intent only when the engine definitively did not execute it.
    /// Unknown results must never take this path.
    fn abort_control(
        &self,
        mut machine: Machine,
        intent_revision: u64,
        cause: ServiceError,
    ) -> ServiceError {
        let now = self.clock.now();
        if let Err(error) = machine.abort_intent(cause.message(), now) {
            return ServiceError::from(error)
                .with_hint("状态无法回退；先调用 recover_machine 再观测权威结果");
        }
        match self
            .machines
            .save(&machine, intent_revision, &CancelToken::new())
        {
            Ok(_) => {
                // 只有可重试的原因才建议重试；没有控制句柄、代次不符等明确
                // 非执行错误再点一次也不会变，不应把用户送进重复失败。
                let hint = if cause.is_retryable() {
                    "引擎明确未执行该操作；已回退到之前状态，可重试"
                } else {
                    "引擎明确未执行该操作；已回退到之前状态，先按提示处理阻断原因"
                };
                cause.with_hint(hint)
            }
            Err(error) => ServiceError::from(error)
                .with_hint("状态未能写回；先调用 recover_machine 再观测权威结果"),
        }
    }

    /// Leases are held by one client kind at a time; this helper exists for
    /// tests and UI that need to show who controls a machine.
    pub fn lease_holder_kind(&self, id: MachineId) -> Result<Option<ClientKind>, ServiceError> {
        Ok(self
            .load_required(id)?
            .lease()
            .map(|lease| lease.holder().kind))
    }
}

/// Which engine action produced the observation being merged after a CAS conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EngineAction {
    Stop,
    Pause,
    Resume,
}

/// Ownership acquired for one operation. `Some` is temporary and released on
/// drop; `None` means this service already holds the running-session guard.
struct OperationAccess {
    guard: Option<Box<dyn OperationGuard>>,
}

/// 按引擎消费契约拆分确有差异的待生效记录。
///
/// 空操作记录不参与拆分；支持字段进入本次启动投影，未消费字段保留在记录中，
/// 既不参与启动参数，也不会在成功后冒用为已生效。
struct PendingSplit {
    supported_fields: Vec<ConfigField>,
    supported_changes: Vec<ConfigChange>,
    unsupported_changes: Vec<ConfigChange>,
}

/// 逐字段比较当前提交值与待生效值，按引擎声明拆分差异记录。
///
/// 为什么逐字段比较：领域只保证同字段去重，运行中再次提交当前值仍会形成一条
/// 与当前配置相同的 pending；它不应被当成需要引擎消费的更改，也不应导致重启。
fn split_pending_fields(machine: &Machine, supported: &[ConfigField]) -> PendingSplit {
    let mut split = PendingSplit {
        supported_fields: Vec::new(),
        supported_changes: Vec::new(),
        unsupported_changes: Vec::new(),
    };
    for change in machine.pending().changes() {
        if matches!(
            change.apply_to(machine.spec()),
            Ok(projected) if projected == *machine.spec()
        ) {
            continue;
        }
        if supported.contains(&change.field) {
            split.supported_fields.push(change.field);
            split.supported_changes.push(change.clone());
        } else {
            split.unsupported_changes.push(change.clone());
        }
    }
    split
}

/// 只把支持字段叠加到当前配置并重新校验，作为真正启动时的投影。
///
/// 未消费字段不参与投影，避免旧版 pending 影响启动参数；若拆分后的投影意外非法，
/// 返回错误而不是默默退回并继续启动。
fn projected_with_supported_pending(
    machine: &Machine,
    split: &PendingSplit,
) -> Result<MachineSpec, ServiceError> {
    let mut spec = machine.spec().clone();
    for change in &split.supported_changes {
        spec = change.apply_to(&spec)?;
    }
    spec.validate(machine.host())?;
    Ok(spec)
}

/// 引擎确认启动成功时只提交实际启动快照中的支持字段，并把旧版未消费 pending
/// 与启动期间新增的 pending 保留在运行态。
///
/// 候选领域聚合提供 `confirm_running_with_pending_snapshot`：只应用仍与启动快照
/// 一致的待生效项，不会把未参与启动的新待生效值误提交；因此这里不再需要丢弃再
/// 重记的中间动作，失败/取消路径也不会改变待应用列表。
fn confirm_start_preserving_unsupported(
    machine: &mut Machine,
    observation: &EngineObservation,
    now: Timestamp,
    launch_pending_snapshot: &[ConfigChange],
) -> Result<Vec<ConfigField>, ServiceError> {
    let confirmation =
        machine.confirm_running_with_pending_snapshot(observation, now, launch_pending_snapshot)?;
    Ok(confirmation.applied_pending)
}

/// 把字段列表格式化成中文界面/错误提示，保持顺序与领域标签一致。
fn field_labels(fields: &[ConfigField]) -> String {
    fields
        .iter()
        .map(|field| field.label())
        .collect::<Vec<_>>()
        .join("、")
}

/// Definite non-execution: the engine was unavailable or explicitly rejected the
/// command before doing work. `Failed`/`Protocol` remain unknown.
fn definite_not_executed(error: &EngineError) -> bool {
    matches!(
        error.code(),
        EngineErrorCode::Unavailable | EngineErrorCode::Rejected
    )
}

/// 网络模式的稳定中文标签；错误提示与界面共用同一文本。
fn network_label(mode: &NetworkMode) -> &'static str {
    match mode {
        NetworkMode::Nat => "NAT",
        NetworkMode::Bridged { .. } => "桥接",
        NetworkMode::HostOnly => "仅主机",
        NetworkMode::Disconnected => "断开",
    }
}
