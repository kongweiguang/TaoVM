// @author kongweiguang

//! Application tests use in-memory ports so the service contract can be tested
//! without a database or a real engine. Storage recovery and SQLite behaviour are
//! covered by `taovm-infrastructure`; the fakes here are deliberately strict so
//! a service bug cannot be hidden by a permissive stub.

use crate::{
    cancel::CancelToken,
    error::ServiceErrorCode,
    ports::{
        Clock, ControlRequest, EngineError, EngineErrorCode, EngineGateway, LoadIssue,
        LoadedMachines, MachineOperationLock, MachineRepository, NetworkScope, ObserveRequest,
        OperationGuard, ProbeRequest, RuntimeRegistry, StartRequest, StoreError, StoreErrorCode,
    },
    service::{AdvanceOperationRequest, BindRuntimeRequest, CreateMachineRequest, MachineService},
};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicI64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use taovm_domain::{
    CapabilityEntry, CapabilityId, CapabilityReport, CapabilitySource, CapabilityStatus,
    ClientHolder, ClientKind, ClipboardPolicy, ConfigChange, ConfigField, EngineObservation,
    EngineState, FirmwareDigests, FirmwareSelection, GuestArch, GuestFamily, GuestProfile,
    HostPlatform, LifecycleState, Machine, MachineId, MachineName, MachineSpec, NetworkMode,
    OperationKind, OperationStage, OperationStatus, RuntimeApiVersion, RuntimeCatalog,
    RuntimeChannel, RuntimeDescriptor, RuntimeId, RuntimeKind, RuntimeVersion, Sha256Hex,
    Timestamp,
};

/// Strictly increasing timestamps keep persisted `since`/`updated_at` values
/// ordered even when phases run back-to-back in one millisecond.
#[derive(Default)]
struct StepClock {
    next: AtomicI64,
}

impl Clock for StepClock {
    /// 统一时间来源；领域层不直接读系统时钟。
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.next.fetch_add(1, Ordering::SeqCst))
    }
}

/// In-memory CAS store. `save` mirrors the real repository contract: a mismatch
/// is a conflict, never an overwrite.
#[derive(Default)]
struct MemoryStore {
    machines: Mutex<BTreeMap<MachineId, Machine>>,
    runtimes: Mutex<CatalogRows>,
    issues: Mutex<Vec<LoadIssue>>,
}

impl MemoryStore {
    /// Simulate one damaged record so list/recover tolerance can be tested
    /// without a database or a real user file.
    fn inject_issue(&self, issue: LoadIssue) {
        self.issues.lock().unwrap().push(issue);
    }
}

#[derive(Default)]
struct CatalogRows {
    runtimes: Vec<RuntimeDescriptor>,
    active: BTreeMap<RuntimeKind, RuntimeId>,
}

/// 测试内存仓储的结构化错误构造。
fn store_error(code: StoreErrorCode, message: impl Into<String>) -> StoreError {
    StoreError::new(code, message)
}

/// 把领域错误映射为存储错误，模拟真实仓储的分类。
fn map_domain(error: taovm_domain::DomainError) -> StoreError {
    let code = match error.code() {
        taovm_domain::ErrorCode::RuntimeDuplicate => StoreErrorCode::Conflict,
        taovm_domain::ErrorCode::RuntimeUnknown => StoreErrorCode::NotFound,
        _ => StoreErrorCode::Internal,
    };
    store_error(code, error.to_string())
}

impl MachineRepository for MemoryStore {
    /// 仓储端口实现：逐条解码；损坏项进入 issues，不遮蔽其他记录。
    fn load_all(&self) -> Result<LoadedMachines, StoreError> {
        Ok(LoadedMachines {
            machines: self.machines.lock().unwrap().values().cloned().collect(),
            issues: self.issues.lock().unwrap().clone(),
        })
    }

    /// 仓储端口实现：按标识读取，缺失返回 None。
    fn load(&self, id: MachineId) -> Result<Option<Machine>, StoreError> {
        Ok(self.machines.lock().unwrap().get(&id).cloned())
    }

    /// 仓储端口实现：新记录插入，名称唯一性由数据库再次保证。
    fn insert(&self, machine: &Machine, cancel: &CancelToken) -> Result<(), StoreError> {
        if cancel.is_cancelled() {
            return Err(store_error(StoreErrorCode::Cancelled, "已取消"));
        }
        let mut machines = self.machines.lock().unwrap();
        if machines
            .values()
            .any(|existing| existing.name().key() == machine.name().key())
        {
            return Err(store_error(StoreErrorCode::DuplicateName, "名称重复"));
        }
        if machines.contains_key(&machine.id()) {
            return Err(store_error(StoreErrorCode::Conflict, "标识重复"));
        }
        machines.insert(machine.id(), machine.clone());
        Ok(())
    }

    /// 仓储端口实现：修订 CAS 保存，冲突不覆盖。
    fn save(
        &self,
        machine: &Machine,
        expected_revision: u64,
        cancel: &CancelToken,
    ) -> Result<u64, StoreError> {
        if cancel.is_cancelled() {
            return Err(store_error(StoreErrorCode::Cancelled, "已取消"));
        }
        let mut machines = self.machines.lock().unwrap();
        let current = machines
            .get(&machine.id())
            .ok_or_else(|| store_error(StoreErrorCode::NotFound, "记录不存在"))?;
        if current.revision() != expected_revision {
            return Err(store_error(StoreErrorCode::Conflict, "修订冲突"));
        }
        if machines.values().any(|existing| {
            existing.id() != machine.id() && existing.name().key() == machine.name().key()
        }) {
            return Err(store_error(StoreErrorCode::DuplicateName, "名称重复"));
        }
        machines.insert(machine.id(), machine.clone());
        Ok(machine.revision())
    }
}

impl RuntimeRegistry for MemoryStore {
    /// 运行时注册表实现：从持久化行重建目录。
    fn catalog(&self) -> Result<RuntimeCatalog, StoreError> {
        let rows = self.runtimes.lock().unwrap();
        RuntimeCatalog::from_parts(rows.runtimes.clone(), rows.active.clone()).map_err(map_domain)
    }

    /// 运行时注册表实现：版本并存，重复身份被拒绝。
    fn register(
        &self,
        descriptor: RuntimeDescriptor,
        cancel: &CancelToken,
    ) -> Result<RuntimeCatalog, StoreError> {
        if cancel.is_cancelled() {
            return Err(store_error(StoreErrorCode::Cancelled, "已取消"));
        }
        let mut rows = self.runtimes.lock().unwrap();
        let mut catalog = RuntimeCatalog::from_parts(rows.runtimes.clone(), rows.active.clone())
            .map_err(map_domain)?;
        catalog.register(descriptor).map_err(map_domain)?;
        rows.runtimes = catalog.runtimes().to_vec();
        rows.active = catalog.active_map().clone();
        Ok(catalog)
    }

    /// 运行时注册表实现：只改默认选择，不触碰机器锁。
    fn activate(
        &self,
        kind: RuntimeKind,
        id: RuntimeId,
        cancel: &CancelToken,
    ) -> Result<RuntimeCatalog, StoreError> {
        if cancel.is_cancelled() {
            return Err(store_error(StoreErrorCode::Cancelled, "已取消"));
        }
        let mut rows = self.runtimes.lock().unwrap();
        let mut catalog = RuntimeCatalog::from_parts(rows.runtimes.clone(), rows.active.clone())
            .map_err(map_domain)?;
        catalog.activate(kind, id).map_err(map_domain)?;
        rows.runtimes = catalog.runtimes().to_vec();
        rows.active = catalog.active_map().clone();
        Ok(catalog)
    }
}

/// What `start` should answer. Every variant except `Running` must be rejected by
/// the service; `WrongGeneration` models a stale or dishonest backend.
#[derive(Clone)]
enum StartBehavior {
    Running,
    WrongGeneration,
    Unavailable,
    Failed,
    Gate(Arc<Barrier>),
}

struct FakeEngine {
    behavior: Mutex<StartBehavior>,
    report: Mutex<CapabilityReport>,
    observations: Mutex<VecDeque<EngineObservation>>,
    starts: AtomicUsize,
    stop_error: Mutex<Option<EngineError>>,
    stop_observation: Mutex<Option<EngineObservation>>,
    pause_error: Mutex<Option<EngineError>>,
    resume_error: Mutex<Option<EngineError>>,
    restart_error: Mutex<Option<EngineError>>,
    restart_observation: Mutex<Option<EngineObservation>>,
    restart_calls: AtomicUsize,
    network_scope: Mutex<NetworkScope>,
}

impl FakeEngine {
    /// 带引擎来源的可用能力报告，代表已验证后端。
    fn capable() -> Self {
        Self::with_report(capable_report())
    }

    /// 默认未验证报告，代表尚未接入引擎。
    fn unverified() -> Self {
        Self::with_report(CapabilityReport::unverified())
    }

    /// 以指定报告构造测试引擎，覆盖能力门禁。
    fn with_report(report: CapabilityReport) -> Self {
        Self {
            behavior: Mutex::new(StartBehavior::Running),
            report: Mutex::new(report),
            observations: Mutex::new(VecDeque::new()),
            starts: AtomicUsize::new(0),
            stop_error: Mutex::new(None),
            stop_observation: Mutex::new(None),
            pause_error: Mutex::new(None),
            resume_error: Mutex::new(None),
            restart_error: Mutex::new(None),
            restart_observation: Mutex::new(None),
            restart_calls: AtomicUsize::new(0),
            network_scope: Mutex::new(NetworkScope::unrestricted()),
        }
    }

    /// 声明引擎支持的网络范围；用于验证“保存阶段阻断不支持模式”。
    fn with_network_scope(self, scope: NetworkScope) -> Self {
        *self.network_scope.lock().unwrap() = scope;
        self
    }

    /// 测试切换引擎启动行为，覆盖正常与伪观测分支。
    fn set_behavior(&self, behavior: StartBehavior) {
        *self.behavior.lock().unwrap() = behavior;
    }

    /// Make the next stop return an uncertain failure; the service must keep the
    /// intent instead of pretending the machine stopped.
    fn fail_next_stop(&self) {
        *self.stop_error.lock().unwrap() = Some(EngineError::new(
            EngineErrorCode::Failed,
            "引擎关闭过程未确认",
        ));
    }

    /// Make the next stop fail with a caller-chosen category, so tests can
    /// distinguish definite non-execution from an unknown result.
    fn fail_next_stop_with(&self, error: EngineError) {
        *self.stop_error.lock().unwrap() = Some(error);
    }

    /// Make the next stop return a specific observation, including a conflicting
    /// state, so confirmation-failure paths can be exercised.
    fn set_next_stop_observation(&self, observation: EngineObservation) {
        *self.stop_observation.lock().unwrap() = Some(observation);
    }

    /// Make the next pause fail with a caller-chosen category.
    fn fail_next_pause_with(&self, error: EngineError) {
        *self.pause_error.lock().unwrap() = Some(error);
    }

    /// Make the next resume fail with a caller-chosen category.
    fn fail_next_resume_with(&self, error: EngineError) {
        *self.resume_error.lock().unwrap() = Some(error);
    }

    /// Make the next restart fail with a caller-chosen category (or an uncertain
    /// one), so the service must keep the machine running and report the reason.
    fn fail_next_restart_with(&self, error: EngineError) {
        *self.restart_error.lock().unwrap() = Some(error);
    }

    /// 替换探测报告；用于验证“观测到运行中同步刷新控制能力”。
    fn set_report(&self, report: CapabilityReport) {
        *self.report.lock().unwrap() = report;
    }

    /// Make the next restart return a specific observation, including a state
    /// that cannot prove the guest came back.
    fn set_next_restart_observation(&self, observation: EngineObservation) {
        *self.restart_observation.lock().unwrap() = Some(observation);
    }

    /// Count restart requests; a refused call must not reach the backend.
    fn restart_calls(&self) -> usize {
        self.restart_calls.load(Ordering::SeqCst)
    }

    /// 测试预置状态观测，验证恢复后的对账路径。
    fn push_observation(&self, observation: EngineObservation) {
        self.observations.lock().unwrap().push_back(observation);
    }

    /// 统计引擎启动次数，证明无效请求没有触达后端。
    fn start_calls(&self) -> usize {
        self.starts.load(Ordering::SeqCst)
    }
}

impl EngineGateway for FakeEngine {
    /// 网络范围由用例显式设置（默认不限制，避免影响既有用例）。
    fn network_scope(&self) -> NetworkScope {
        *self.network_scope.lock().unwrap()
    }

    /// 测试引擎按报告返回探测结果；未验证报告模拟未接引擎。
    ///
    /// 机器级探测与旧全局探测共用同一报告：这些用例关心的是“报告是否可用”，
    /// 具体绑定校验由适配器测试覆盖。
    fn probe(&self, _request: &ProbeRequest) -> Result<CapabilityReport, EngineError> {
        let report = self.report.lock().unwrap().clone();
        if report.source().is_none() {
            return Err(EngineError::unavailable("未注册运行引擎"));
        }
        Ok(report)
    }

    /// 测试启动路径：由用例驱动请求并返回可验证结果，不直接推断成功。
    fn start(&self, request: &StartRequest) -> Result<EngineObservation, EngineError> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        match self.behavior.lock().unwrap().clone() {
            StartBehavior::Running => Ok(EngineObservation::from_engine(
                EngineState::Running,
                request.generation,
                "fake-engine 0.0.0",
            )),
            StartBehavior::WrongGeneration => Ok(EngineObservation::from_engine(
                EngineState::Running,
                request.generation + 1,
                "fake-engine 0.0.0",
            )),
            StartBehavior::Unavailable => Err(EngineError::unavailable("未接入引擎")),
            StartBehavior::Failed => Err(EngineError::new(
                EngineErrorCode::Failed,
                "引擎进程启动后退出",
            )),
            StartBehavior::Gate(barrier) => {
                barrier.wait();
                Ok(EngineObservation::from_engine(
                    EngineState::Running,
                    request.generation,
                    "fake-engine 0.0.0",
                ))
            }
        }
    }

    /// 测试引擎按请求返回停止观测，供服务验证确认与回滚。
    fn stop(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        if let Some(error) = self.stop_error.lock().unwrap().take() {
            return Err(error);
        }
        if let Some(observation) = self.stop_observation.lock().unwrap().take() {
            return Ok(observation);
        }
        Ok(EngineObservation::from_engine(
            EngineState::Stopped,
            request.generation,
            "fake-engine 0.0.0",
        ))
    }

    /// 测试引擎按请求返回暂停观测，供确认路径使用。
    fn pause(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        if let Some(error) = self.pause_error.lock().unwrap().take() {
            return Err(error);
        }
        Ok(EngineObservation::from_engine(
            EngineState::Paused,
            request.generation,
            "fake-engine 0.0.0",
        ))
    }

    /// 测试引擎按请求返回继续观测，供确认路径使用。
    fn resume(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        if let Some(error) = self.resume_error.lock().unwrap().take() {
            return Err(error);
        }
        Ok(EngineObservation::from_engine(
            EngineState::Running,
            request.generation,
            "fake-engine 0.0.0",
        ))
    }

    /// 重启在同一进程/代次内完成：默认报告同代次 Running，可按用例注入
    /// 错误或不可证明的观测（如 Paused/其他代次）。
    fn restart(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        self.restart_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(error) = self.restart_error.lock().unwrap().take() {
            return Err(error);
        }
        if let Some(observation) = self.restart_observation.lock().unwrap().take() {
            return Ok(observation);
        }
        Ok(EngineObservation::from_engine(
            EngineState::Running,
            request.generation,
            "fake-engine 0.0.0",
        ))
    }

    /// 测试引擎按预置或默认观测回答状态查询，供恢复对账使用。
    fn observe(&self, request: &ObserveRequest) -> Result<EngineObservation, EngineError> {
        if let Some(observation) = self.observations.lock().unwrap().pop_front() {
            return Ok(observation);
        }
        Ok(EngineObservation::from_engine(
            EngineState::Stopped,
            request.generation.unwrap_or(0),
            "fake-engine 0.0.0",
        ))
    }
}

/// Test lock that always succeeds. Real cross-process exclusion is covered by
/// the infrastructure file-lock and SQLite integration tests.
struct AlwaysLock;

struct AlwaysGuard;

impl OperationGuard for AlwaysGuard {}

impl MachineOperationLock for AlwaysLock {
    /// Return a unique guard so service-level lifecycle tests exercise the happy
    /// path without pretending to test OS locking.
    fn try_acquire(&self, _id: MachineId) -> Result<Option<Box<dyn OperationGuard>>, StoreError> {
        Ok(Some(Box::new(AlwaysGuard)))
    }
}

struct Harness {
    store: Arc<MemoryStore>,
    engine: Arc<FakeEngine>,
    service: Arc<MachineService>,
}

/// 测试装配内存仓储与脚本化引擎，隔离真实数据目录。
fn harness(engine: FakeEngine) -> Harness {
    let store = Arc::new(MemoryStore::default());
    let engine = Arc::new(engine);
    let service = Arc::new(MachineService::new(
        store.clone(),
        store.clone(),
        engine.clone(),
        Arc::new(StepClock::default()),
        Arc::new(AlwaysLock),
        HostPlatform::WindowsX64,
    ));
    Harness {
        store,
        engine,
        service,
    }
}

/// 测试用确定摘要，避免依赖真实固件或凭据。
fn digest(seed: &str) -> Sha256Hex {
    let byte = seed.bytes().fold(0u8, |acc, value| acc.wrapping_add(value));
    Sha256Hex::parse(&format!("{byte:02x}").repeat(32)).unwrap()
}

/// 测试用运行时描述，覆盖并存、激活与锁定规则。
fn descriptor(version: &str, build: &str) -> RuntimeDescriptor {
    RuntimeDescriptor {
        id: RuntimeId::new_v4(),
        kind: RuntimeKind::Stambha,
        version: RuntimeVersion::parse(version).unwrap(),
        build: build.to_owned(),
        api: RuntimeApiVersion::parse("0.1.0").unwrap(),
        channel: RuntimeChannel::Alpha,
        manifest_sha256: digest(version),
        install_rel: format!("stambha/{version}"),
        verified: true,
        registered_at: Timestamp::from_millis(1),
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

/// 构造带来源与依据的能力报告，代表已验证引擎。
fn capable_report() -> CapabilityReport {
    CapabilityReport::from_engine(
        CapabilitySource::new("fake-engine", "0.0.0").unwrap(),
        vec![CapabilityEntry {
            id: CapabilityId::MachineStart,
            status: CapabilityStatus::available("fake engine start verified in test").unwrap(),
        }],
    )
    .unwrap()
}

/// 用指定名称构造合法 macOS 配置，名称冲突用例复用。
fn spec_with(name: &str) -> MachineSpec {
    MachineSpec::new(
        MachineName::parse(name).unwrap(),
        GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
    )
    .with_cpu_count(8)
    .with_memory_mib(16_384)
    .with_disk_gib(100)
}

/// 测试默认配置；单个用例按需覆盖名称或资源。
fn spec() -> MachineSpec {
    spec_with("macOS 开发")
}

/// 构造带入口类型的租约持有者，用于冲突与复用用例。
fn holder(kind: ClientKind, label: &str) -> ClientHolder {
    ClientHolder::new(kind, label).unwrap()
}

/// 桌面入口的固定持有者，便于断言租约归属。
fn desktop() -> ClientHolder {
    holder(ClientKind::Desktop, "主窗口")
}

/// Create a machine with a verified runtime and compatible capability report.
fn ready_machine(harness: &Harness, machine_spec: MachineSpec) -> Machine {
    let runtime = descriptor("preview.3", "c3f40085");
    harness
        .service
        .register_runtime(runtime.clone(), &CancelToken::new())
        .unwrap();
    let machine = harness
        .service
        .create_machine(CreateMachineRequest::new(machine_spec), &CancelToken::new())
        .unwrap();
    harness
        .service
        .bind_runtime(
            machine.id(),
            machine.revision(),
            BindRuntimeRequest {
                runtime_id: runtime.id,
                firmware: FirmwareSelection::RuntimeDefault,
                digests: digests(),
                allow_rebind: false,
            },
            &CancelToken::new(),
        )
        .unwrap();
    harness.service.refresh_capabilities(machine.id()).unwrap()
}

/// 测试启动路径：由用例驱动请求并返回可验证结果，不直接推断成功。
fn start(harness: &Harness, machine: &Machine) -> crate::service::StartResult {
    harness
        .service
        .start_machine(
            machine.id(),
            machine.revision(),
            desktop(),
            &CancelToken::new(),
        )
        .unwrap()
}

/// Names collide case-insensitively and stale revisions are rejected before any
/// write, which is what makes the compare-and-swap meaningful.
#[test]
fn create_list_rename_and_revision_guard() {
    let h = harness(FakeEngine::capable());
    let machine = h
        .service
        .create_machine(CreateMachineRequest::new(spec()), &CancelToken::new())
        .unwrap();
    assert_eq!(h.service.list_machines().unwrap().len(), 1);

    let duplicate = h
        .service
        .create_machine(
            CreateMachineRequest::new(spec_with("  MACOS   开发 ")),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(duplicate.code(), ServiceErrorCode::NameConflict);

    let renamed = h
        .service
        .rename_machine(
            machine.id(),
            machine.revision(),
            MachineName::parse("新名字").unwrap(),
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(renamed.machine.name().as_str(), "新名字");

    let stale = h
        .service
        .rename_machine(
            machine.id(),
            machine.revision(),
            MachineName::parse("再改一次").unwrap(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(stale.code(), ServiceErrorCode::StaleRevision);
    assert!(stale.is_retryable());
}

/// Full lifecycle: start, deferred edit while running, stop, start again and
/// verify the pending edit became actual only after the second successful start.
#[test]
fn lifecycle_applies_pending_only_after_a_successful_start() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    assert_eq!(started.machine.state(), LifecycleState::Running);
    assert_eq!(started.generation, 1);
    assert_eq!(
        h.service.get_machine(machine.id()).unwrap().state(),
        LifecycleState::Running
    );
    assert_eq!(h.engine.start_calls(), 1);

    let updated = h
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![ConfigChange::memory_mib(32_768)],
            &CancelToken::new(),
        )
        .unwrap();
    assert!(!updated.outcomes[0].applied);
    assert_eq!(updated.machine.pending().len(), 1);

    let stopped = h
        .service
        .stop_machine(
            machine.id(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(stopped.machine.state(), LifecycleState::Stopped);
    assert_eq!(stopped.machine.spec().memory_mib, 16_384);
    assert_eq!(stopped.machine.pending().len(), 1);
    assert!(stopped.machine.lease().is_none());

    let restarted = start(&h, &stopped.machine);
    assert_eq!(restarted.machine.state(), LifecycleState::Running);
    assert_eq!(restarted.generation, 2);
    assert_eq!(restarted.machine.spec().memory_mib, 32_768);
    assert!(restarted.machine.pending().is_empty());
    assert_eq!(
        restarted.applied_pending,
        vec![taovm_domain::ConfigField::MemoryMib]
    );
}

/// 撤销待生效更改只影响待生效投影：spec 不变，旧修订仍被拒绝，空撤销不写入。
///
/// 这是工作台“放弃待应用更改”的回归保护：在运行中重复提交当前值只会再记一条
/// 待生效项，所以必须有一条专门的用例路径。
#[test]
fn discard_pending_changes_undoes_only_the_deferred_projection() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    let updated = h
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![ConfigChange::memory_mib(32_768), ConfigChange::cpu_count(6)],
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(updated.machine.pending().len(), 2);

    // 旧修订被拒绝，避免界面上过时的按钮覆盖已生效的记录。
    let stale = h
        .service
        .discard_pending(
            machine.id(),
            started.machine.revision(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(stale.code(), ServiceErrorCode::StaleRevision);

    let discarded = h
        .service
        .discard_pending(
            machine.id(),
            updated.machine.revision(),
            &CancelToken::new(),
        )
        .unwrap();
    assert!(discarded.machine.pending().is_empty());
    assert_eq!(discarded.machine.spec().memory_mib, 16_384);
    assert_eq!(discarded.machine.spec().cpu_count, 8);
    assert_eq!(discarded.machine.state(), LifecycleState::Running);
    assert_eq!(discarded.outcomes.len(), 2);
    assert!(discarded.outcomes.iter().all(|outcome| !outcome.applied));

    // 再次撤销是无操作：不推进修订，也不产生新的结果。
    let revision = discarded.machine.revision();
    let again = h
        .service
        .discard_pending(machine.id(), revision, &CancelToken::new())
        .unwrap();
    assert!(again.outcomes.is_empty());
    assert_eq!(again.machine.revision(), revision);
}

/// An inconsistent engine answer must not be turned into "stopped"; the intent
/// stays persisted and recovery reconciles it from a later observation.
#[test]
fn inconsistent_start_observation_leaves_intent_for_recovery() {
    let h = harness(FakeEngine::capable());
    h.engine.set_behavior(StartBehavior::WrongGeneration);
    let machine = ready_machine(&h, spec());
    let error = h
        .service
        .start_machine(
            machine.id(),
            machine.revision(),
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::StaleGeneration);
    let reloaded = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(reloaded.state(), LifecycleState::Starting);
    let generation = reloaded.session_generation().unwrap();
    assert!(reloaded.lease().is_some());

    let recovery = h
        .service
        .recover_machine(machine.id(), &CancelToken::new())
        .unwrap();
    assert!(recovery.outcome.needs_observation());
    assert_eq!(
        h.service.get_machine(machine.id()).unwrap().state(),
        LifecycleState::Unknown
    );
    h.engine.push_observation(EngineObservation::from_engine(
        EngineState::Stopped,
        generation,
        "fake-engine 0.0.0",
    ));
    let observed = h
        .service
        .observe_machine(machine.id(), &CancelToken::new())
        .unwrap();
    assert_eq!(observed.state, LifecycleState::Stopped);
}

/// An uncertain engine failure must also leave the start intent, never assume the
/// process stopped.
#[test]
fn uncertain_start_failure_leaves_intent() {
    let h = harness(FakeEngine::capable());
    h.engine.set_behavior(StartBehavior::Failed);
    let machine = ready_machine(&h, spec());
    let error = h
        .service
        .start_machine(
            machine.id(),
            machine.revision(),
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::EngineFailed);
    assert_eq!(
        h.service.get_machine(machine.id()).unwrap().state(),
        LifecycleState::Starting
    );
}

/// An uncertain stop failure keeps `Stopping`; recovery releases the stale lease
/// and a later observation decides whether the guest actually stopped.
#[test]
fn uncertain_stop_failure_keeps_intent() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    h.engine.fail_next_stop();
    let error = h
        .service
        .stop_machine(
            machine.id(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::EngineFailed);
    let reloaded = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(reloaded.state(), LifecycleState::Stopping);
    assert!(reloaded.session().is_some());

    let recovery = h
        .service
        .recover_machine(machine.id(), &CancelToken::new())
        .unwrap();
    assert!(recovery.outcome.needs_observation());
    h.engine.push_observation(EngineObservation::from_engine(
        EngineState::Stopped,
        started.generation,
        "fake-engine 0.0.0",
    ));
    let observed = h
        .service
        .observe_machine(machine.id(), &CancelToken::new())
        .unwrap();
    assert_eq!(observed.state, LifecycleState::Stopped);
}

/// A definite non-execution (engine unavailable) rolls the stop intent back to
/// Running in the same session, so the user can retry without a restart.
#[test]
fn definite_stop_failure_rolls_back() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    h.engine
        .fail_next_stop_with(EngineError::unavailable("引擎未接入"));
    let error = h
        .service
        .stop_machine(
            machine.id(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::EngineUnavailable);
    let reloaded = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(reloaded.state(), LifecycleState::Running);
    assert!(reloaded.session().is_some());
    let stopped = h
        .service
        .stop_machine(
            machine.id(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(stopped.machine.state(), LifecycleState::Stopped);
}

/// A definite pause failure rolls back to Running; an unknown resume failure
/// keeps its intent until `recover_machine` + observation.
#[test]
fn pause_definite_and_resume_unknown_results() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    h.engine
        .fail_next_pause_with(EngineError::unavailable("引擎未接入"));
    let error = h
        .service
        .pause_machine(machine.id(), desktop(), &CancelToken::new())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::EngineUnavailable);
    let reloaded = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(reloaded.state(), LifecycleState::Running);

    let paused = h
        .service
        .pause_machine(machine.id(), desktop(), &CancelToken::new())
        .unwrap();
    assert_eq!(paused.machine.state(), LifecycleState::Paused);
    h.engine
        .fail_next_resume_with(EngineError::new(EngineErrorCode::Failed, "继续过程未确认"));
    let error = h
        .service
        .resume_machine(machine.id(), desktop(), &CancelToken::new())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::EngineFailed);
    assert_eq!(
        h.service.get_machine(machine.id()).unwrap().state(),
        LifecycleState::Resuming
    );
    let recovery = h
        .service
        .recover_machine(machine.id(), &CancelToken::new())
        .unwrap();
    assert!(recovery.outcome.needs_observation());
    h.engine.push_observation(EngineObservation::from_engine(
        EngineState::Paused,
        started.generation,
        "fake-engine 0.0.0",
    ));
    let observed = h
        .service
        .observe_machine(machine.id(), &CancelToken::new())
        .unwrap();
    assert_eq!(observed.state, LifecycleState::Paused);
}

/// In-place restart keeps the running session and generation, sends one engine
/// request, and leaves the machine running on success.
#[test]
fn restart_keeps_the_generation_and_never_reboots_via_stop_start() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    let restarted = h
        .service
        .restart_machine(machine.id(), desktop(), &CancelToken::new())
        .unwrap();
    assert_eq!(restarted.machine.state(), LifecycleState::Running);
    assert_eq!(
        restarted.machine.session_generation(),
        Some(started.generation)
    );
    assert_eq!(h.engine.restart_calls(), 1);
    // The engine must not be asked to stop/start again: that would mint a new
    // generation and turn one action into two transitions.
    assert_eq!(h.engine.start_calls(), 1);
}

/// A restart failure leaves the machine running. It must not be rolled back to
/// Stopped and must not consume the session.
#[test]
fn uncertain_restart_failure_keeps_the_machine_running() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    h.engine
        .fail_next_restart_with(EngineError::new(EngineErrorCode::Failed, "复位未确认"));
    let error = h
        .service
        .restart_machine(machine.id(), desktop(), &CancelToken::new())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::EngineFailed);
    let reloaded = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(reloaded.state(), LifecycleState::Running);
    assert_eq!(reloaded.session_generation(), Some(started.generation));
}

/// An observation that does not prove the guest came back is rejected. A
/// "paused" answer after reset means the machine is not running and the service
/// must not tell the user the reboot succeeded.
#[test]
fn restart_requires_proof_that_the_guest_is_running() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    h.engine
        .set_next_restart_observation(EngineObservation::from_engine(
            EngineState::Paused,
            started.generation,
            "fake-engine 0.0.0",
        ));
    let error = h
        .service
        .restart_machine(machine.id(), desktop(), &CancelToken::new())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::ObservationRejected);
    assert_eq!(
        h.service.get_machine(machine.id()).unwrap().state(),
        LifecycleState::Running
    );
}

/// Restart is refused before touching the engine when the machine is not a
/// verified running session (for example after a client restart).
#[test]
fn restart_refuses_an_unverified_session_without_engine_call() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    h.service
        .recover_machine(machine.id(), &CancelToken::new())
        .unwrap();
    let error = h
        .service
        .restart_machine(machine.id(), desktop(), &CancelToken::new())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::InvalidState);
    assert_eq!(h.engine.restart_calls(), 0);
    assert_eq!(
        h.service.get_machine(machine.id()).unwrap().state(),
        LifecycleState::Unknown
    );
    assert_eq!(started.generation, 1);
}

/// 观测到运行中必须同步刷新控制能力：重开后只能观察的会话不能被旧报告继续
/// 宣称“可暂停/可关机”。
#[test]
fn observing_a_running_session_refreshes_control_capabilities() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    assert!(
        h.service
            .get_machine(machine.id())
            .unwrap()
            .capabilities()
            .is_available(CapabilityId::MachineStart)
    );
    assert!(
        !h.service
            .get_machine(machine.id())
            .unwrap()
            .capabilities()
            .status(CapabilityId::MachineStop)
            .blocking_text()
            .unwrap_or_default()
            .contains("控制句柄"),
        "the pre-observation report must not already claim the handle is gone"
    );

    // 新一次探测代表“进程仍活着，但本进程没有控制句柄”。
    let source = CapabilitySource::new("fake-engine", "0.0.0").unwrap();
    let refreshed = CapabilityReport::from_engine(
        source,
        vec![
            CapabilityEntry {
                id: CapabilityId::MachineStart,
                status: CapabilityStatus::available("引擎可用").unwrap(),
            },
            CapabilityEntry {
                id: CapabilityId::MachinePause,
                status: CapabilityStatus::unavailable(
                    "重开后没有控制句柄",
                    Some("在系统中关闭该 QEMU 后刷新".to_owned()),
                ),
            },
            CapabilityEntry {
                id: CapabilityId::MachineStop,
                status: CapabilityStatus::unavailable(
                    "重开后没有控制句柄",
                    Some("在系统中关闭该 QEMU 后刷新".to_owned()),
                ),
            },
        ],
    )
    .unwrap();
    h.engine.set_report(refreshed);
    h.engine.push_observation(EngineObservation::from_engine(
        EngineState::Running,
        started.generation,
        "fake-engine 0.0.0",
    ));
    let observed = h
        .service
        .observe_machine(machine.id(), &CancelToken::new())
        .unwrap();
    assert_eq!(observed.state, LifecycleState::Running);
    let stored = h.service.get_machine(machine.id()).unwrap();
    assert!(
        !stored
            .capabilities()
            .is_available(CapabilityId::MachineStop)
    );
    assert!(
        stored
            .capabilities()
            .status(CapabilityId::MachineStop)
            .blocking_text()
            .is_some_and(|text| text.contains("控制句柄"))
    );
    // 能力刷新不能改变运行会话本身。
    assert_eq!(stored.session_generation(), Some(started.generation));
}

/// 引擎不支持的网络模式必须在保存阶段阻断，而不是存完后再到启动时失败。
#[test]
fn unsupported_network_modes_are_rejected_at_save() {
    let h = harness(FakeEngine::capable().with_network_scope(NetworkScope::nat_only()));
    let machine = h
        .service
        .create_machine(CreateMachineRequest::new(spec()), &CancelToken::new())
        .unwrap();

    let error = h
        .service
        .update_config(
            machine.id(),
            machine.revision(),
            vec![ConfigChange::network(NetworkMode::HostOnly)],
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::NetworkUnsupported);
    assert!(
        error.hint().unwrap_or_default().contains("NAT"),
        "hint must point at the supported mode: {:?}",
        error.hint()
    );
    assert_eq!(
        h.service.get_machine(machine.id()).unwrap().spec().network,
        NetworkMode::Nat,
        "a rejected save must not change the stored network"
    );

    let mut bridged = spec_with("桥接机器");
    bridged.network = NetworkMode::bridged("以太网").unwrap();
    let error = h
        .service
        .create_machine(CreateMachineRequest::new(bridged), &CancelToken::new())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::NetworkUnsupported);
    assert!(h.service.list_machines().unwrap().len() == 1);
}

/// 历史配置里的不支持网络不能被静默保存成新状态，但必须保留“改回 NAT”与
/// 编辑其它字段的路径，不能要求重装或新建磁盘。
#[test]
fn legacy_unsupported_network_can_be_edited_back_to_nat() {
    let h = harness(FakeEngine::capable().with_network_scope(NetworkScope::nat_only()));
    let mut legacy_spec = spec_with("历史桥接");
    legacy_spec.network = NetworkMode::bridged("以太网").unwrap();
    let legacy = Machine::create(
        MachineId::new_v4(),
        legacy_spec,
        HostPlatform::WindowsX64,
        Timestamp::from_millis(1),
    )
    .unwrap();
    h.store.insert(&legacy, &CancelToken::new()).unwrap();

    // 其它字段仍可保存：不因为旧配置而锁死配置页。
    let updated = h
        .service
        .update_config(
            legacy.id(),
            legacy.revision(),
            vec![ConfigChange::memory_mib(20_480)],
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(updated.machine.spec().network, legacy.spec().network);

    // 重新保存同一个旧模式不是“新引入”，允许（避免批量编辑时无故失败）。
    let same = h
        .service
        .update_config(
            legacy.id(),
            updated.machine.revision(),
            vec![ConfigChange::network(legacy.spec().network.clone())],
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(same.machine.spec().network, legacy.spec().network);

    // 改回 NAT 始终可用。
    let fixed = h
        .service
        .update_config(
            legacy.id(),
            same.machine.revision(),
            vec![ConfigChange::network(NetworkMode::Nat)],
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(fixed.machine.spec().network, NetworkMode::Nat);
}

/// Ubuntu x64 的家族网络范围只允许断开：真实验收的建机配置（2 核 4 GiB 20 GiB、
/// 断开、无共享、Tools 关闭、剪贴板关闭）必须全部被接受；NAT 在建机阶段被拒；
/// 旧 NAT 记录保留原值并允许改为断开。
#[test]
fn ubuntu_family_scope_accepts_disconnected_and_migrates_legacy_nat() {
    let h = harness(FakeEngine::capable().with_network_scope(NetworkScope::disconnected_only()));
    let guest = GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64);
    assert_eq!(
        h.service.network_scope_for(guest),
        NetworkScope::disconnected_only()
    );

    let acceptance = MachineSpec::new(MachineName::parse("Ubuntu 验收").unwrap(), guest)
        .with_cpu_count(2)
        .with_memory_mib(4_096)
        .with_disk_gib(20)
        .with_network(NetworkMode::Disconnected)
        .with_shares(Vec::new())
        .with_guest_tools(false)
        .with_clipboard(ClipboardPolicy::Disabled);
    let machine = h
        .service
        .create_machine(CreateMachineRequest::new(acceptance), &CancelToken::new())
        .unwrap();
    assert_eq!(machine.spec().network, NetworkMode::Disconnected);
    assert!(machine.spec().shares.is_empty());
    assert!(!machine.spec().guest_tools);
    assert_eq!(machine.spec().clipboard, ClipboardPolicy::Disabled);

    let nat = MachineSpec::new(MachineName::parse("Ubuntu NAT").unwrap(), guest)
        .with_memory_mib(4_096)
        .with_network(NetworkMode::Nat);
    let error = h
        .service
        .create_machine(CreateMachineRequest::new(nat.clone()), &CancelToken::new())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::NetworkUnsupported);
    assert!(
        error.hint().unwrap_or_default().contains("断开"),
        "hint must point at disconnected: {:?}",
        error.hint()
    );

    // 旧记录：绕过保存门禁写入仓库；其它字段仍可编辑，改成断开后通过。
    let legacy = Machine::create(
        MachineId::new_v4(),
        nat,
        HostPlatform::WindowsX64,
        Timestamp::from_millis(1),
    )
    .unwrap();
    h.store.insert(&legacy, &CancelToken::new()).unwrap();
    let updated = h
        .service
        .update_config(
            legacy.id(),
            legacy.revision(),
            vec![ConfigChange::memory_mib(6_144)],
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(updated.machine.spec().network, NetworkMode::Nat);
    let fixed = h
        .service
        .update_config(
            legacy.id(),
            updated.machine.revision(),
            vec![ConfigChange::network(NetworkMode::Disconnected)],
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(fixed.machine.spec().network, NetworkMode::Disconnected);
}

/// 旧版本可能已把一个不支持的桥接网络写进“下次启动生效”的待生效值。
///
/// 为什么必须测待生效值：网络是 `NextStart` 字段，运行中的修改先进入 pending。
/// 只检查“当前 spec”会把历史 pending 当成已解决，下次启动才发现不支持；只检查
/// “新值”又会把改回 NAT 一并挡住。正确规则是：把待生效投影当作当前有效配置，
/// 只阻断“新引入的不支持模式”，改回支持模式始终允许。
#[test]
fn a_pending_unsupported_network_can_be_reverted_to_nat() {
    let free = harness(FakeEngine::capable());
    let machine = ready_machine(&free, spec());
    let started = start(&free, &machine);
    // 在不限制网络的引擎上写入待生效的桥接（模拟旧版本或旧数据）。
    let pending = free
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![ConfigChange::network(
                NetworkMode::bridged("以太网").unwrap(),
            )],
            &CancelToken::new(),
        )
        .unwrap();
    assert!(
        pending
            .machine
            .pending()
            .fields()
            .contains(&ConfigField::Network),
        "the bridged network must be pending, not silently dropped"
    );

    // 换成只支持 NAT 的引擎后，同一份数据仍必须能改回 NAT。
    let restricted_engine =
        Arc::new(FakeEngine::capable().with_network_scope(NetworkScope::nat_only()));
    let restricted = Arc::new(MachineService::new(
        free.store.clone(),
        free.store.clone(),
        restricted_engine,
        Arc::new(StepClock::default()),
        Arc::new(AlwaysLock),
        HostPlatform::WindowsX64,
    ));
    let current = restricted.get_machine(machine.id()).unwrap();
    let fixed = restricted
        .update_config(
            machine.id(),
            current.revision(),
            vec![ConfigChange::network(NetworkMode::Nat)],
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(fixed.machine.spec().network, NetworkMode::Nat);
    let projected = fixed
        .machine
        .pending()
        .apply_to(fixed.machine.spec())
        .unwrap();
    assert_eq!(projected.network, NetworkMode::Nat);
    // 再尝试换成不支持模式仍然被阻断。
    let error = restricted
        .update_config(
            machine.id(),
            fixed.machine.revision(),
            vec![ConfigChange::network(NetworkMode::HostOnly)],
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::NetworkUnsupported);
}

/// A conflicting stop observation (engine says still running) rolls back the
/// intent; it is a definite non-execution, not an unknown result.
#[test]
fn stop_confirmation_mismatch_rolls_back() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    h.engine
        .set_next_stop_observation(EngineObservation::from_engine(
            EngineState::Running,
            started.generation,
            "fake-engine 0.0.0",
        ));
    let error = h
        .service
        .stop_machine(
            machine.id(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::ObservationRejected);
    assert_eq!(
        h.service.get_machine(machine.id()).unwrap().state(),
        LifecycleState::Running
    );
}

/// Damaged records are reported alongside healthy machines; they do not block
/// listing or recovery of the rest.
#[test]
fn damaged_record_does_not_block_list_or_recovery() {
    let h = harness(FakeEngine::capable());
    let machine = h
        .service
        .create_machine(CreateMachineRequest::new(spec()), &CancelToken::new())
        .unwrap();
    h.store.inject_issue(LoadIssue {
        machine_id: Some(MachineId::new_v4()),
        message: "损坏载荷".to_owned(),
    });
    let list = h.service.list_machines_report().unwrap();
    assert_eq!(list.machines.len(), 1);
    assert_eq!(list.issues.len(), 1);
    assert_eq!(h.service.list_machines().unwrap().len(), 1);
    let recovery = h.service.recover(&CancelToken::new()).unwrap();
    assert_eq!(recovery.entries.len(), 1);
    assert_eq!(recovery.issues.len(), 1);
    assert!(h.service.get_machine(machine.id()).is_ok());
}

/// A config edit during an in-flight start bumps the revision; the start
/// confirmation must merge the engine fact instead of failing the successful
/// start.
#[test]
fn start_confirmation_merges_a_concurrent_config_edit() {
    let gate = Arc::new(Barrier::new(2));
    let h = harness(FakeEngine::capable());
    h.engine.set_behavior(StartBehavior::Gate(gate.clone()));
    let machine = ready_machine(&h, spec());
    let id = machine.id();
    let expected = machine.revision();
    let service = h.service.clone();
    let handle =
        thread::spawn(move || service.start_machine(id, expected, desktop(), &CancelToken::new()));

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let current = h.store.load(id).unwrap().unwrap();
        if current.state() == LifecycleState::Starting {
            break;
        }
        assert!(Instant::now() < deadline, "start intent was not persisted");
        thread::sleep(Duration::from_millis(5));
    }
    let intent = h.store.load(id).unwrap().unwrap();
    h.service
        .update_config(
            id,
            intent.revision(),
            vec![ConfigChange::description("并发编辑")],
            &CancelToken::new(),
        )
        .unwrap();
    gate.wait();
    let started = handle.join().unwrap().unwrap();
    assert_eq!(started.machine.state(), LifecycleState::Running);
    assert_eq!(started.machine.spec().description, "并发编辑");
    assert_eq!(
        h.service.get_machine(id).unwrap().state(),
        LifecycleState::Running
    );
}

/// An engine that is not registered fails the start, releases control and leaves
/// the machine stopped instead of pretending it is running.
#[test]
fn unavailable_engine_rolls_back_start() {
    let h = harness(FakeEngine::capable());
    h.engine.set_behavior(StartBehavior::Unavailable);
    let machine = ready_machine(&h, spec());
    let error = h
        .service
        .start_machine(
            machine.id(),
            machine.revision(),
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::EngineUnavailable);
    let reloaded = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(reloaded.state(), LifecycleState::Stopped);
    assert!(reloaded.lease().is_none());
}

/// Without a verified engine capability the service must reject the start before
/// touching the backend; the unit is not allowed to invent availability.
#[test]
fn unverified_capabilities_block_start_without_engine_call() {
    let h = harness(FakeEngine::unverified());
    let runtime = descriptor("preview.3", "c3f40085");
    h.service
        .register_runtime(runtime.clone(), &CancelToken::new())
        .unwrap();
    let machine = h
        .service
        .create_machine(CreateMachineRequest::new(spec()), &CancelToken::new())
        .unwrap();
    let machine = h
        .service
        .bind_runtime(
            machine.id(),
            machine.revision(),
            BindRuntimeRequest {
                runtime_id: runtime.id,
                firmware: FirmwareSelection::RuntimeDefault,
                digests: digests(),
                allow_rebind: false,
            },
            &CancelToken::new(),
        )
        .unwrap();
    assert!(
        !machine
            .capabilities()
            .is_available(CapabilityId::MachineStart)
    );

    let probe = h.service.refresh_capabilities(machine.id()).unwrap_err();
    assert_eq!(probe.code(), ServiceErrorCode::EngineUnavailable);
    assert!(
        !h.service
            .get_machine(machine.id())
            .unwrap()
            .capabilities()
            .is_available(CapabilityId::MachineStart)
    );

    let error = h
        .service
        .start_machine(
            machine.id(),
            machine.revision(),
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    // Start now asks the machine-scoped probe before reserving a generation. An
    // engine that cannot even answer is reported as unavailable, which is more
    // precise than the generic "capability unverified" the domain would produce
    // from an empty report; both prevent any start call.
    assert_eq!(error.code(), ServiceErrorCode::EngineUnavailable);
    assert_eq!(h.engine.start_calls(), 0);
}

/// Two concurrent edits based on the same revision: exactly one wins, the other
/// is a retryable conflict, and the stored revision advances once.
#[test]
fn concurrent_updates_have_exactly_one_winner() {
    let h = harness(FakeEngine::capable());
    let machine = h
        .service
        .create_machine(CreateMachineRequest::new(spec()), &CancelToken::new())
        .unwrap();
    let revision = machine.revision();
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for index in 0..2 {
        let service = h.service.clone();
        let barrier = barrier.clone();
        let id = machine.id();
        handles.push(thread::spawn(move || {
            barrier.wait();
            service.update_config(
                id,
                revision,
                vec![ConfigChange::description(format!("writer {index}"))],
                &CancelToken::new(),
            )
        }));
    }
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    let wins = results.iter().filter(|result| result.is_ok()).count();
    let conflicts = results
        .iter()
        .filter(|result| {
            result
                .as_ref()
                .is_err_and(|error| error.code() == ServiceErrorCode::StaleRevision)
        })
        .count();
    assert_eq!((wins, conflicts), (1, 1), "{results:#?}");
    let reloaded = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(reloaded.revision(), revision + 1);
}

/// A cancelled token must prevent the write entirely; the stored revision stays
/// where it was.
#[test]
fn cancelled_update_writes_nothing() {
    let h = harness(FakeEngine::capable());
    let machine = h
        .service
        .create_machine(CreateMachineRequest::new(spec()), &CancelToken::new())
        .unwrap();
    let token = CancelToken::new();
    token.cancel();
    let error = h
        .service
        .update_config(
            machine.id(),
            machine.revision(),
            vec![ConfigChange::description("不应写入")],
            &token,
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::Cancelled);
    let reloaded = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(reloaded.revision(), machine.revision());
    assert_eq!(reloaded.spec().description, "");
}

/// Recovery must rewind a live session to Unknown, release its lease, interrupt
/// running operations and require an engine observation before the next start.
#[test]
fn recovery_requires_observation_and_interrupts_operations() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    let operation = h
        .service
        .begin_operation(
            machine.id(),
            started.machine.revision(),
            OperationKind::Install,
            &CancelToken::new(),
        )
        .unwrap();
    let operation = h
        .service
        .start_operation(
            machine.id(),
            operation.machine.revision(),
            operation.operation.id(),
            OperationStage::Preparing,
            true,
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(operation.operation.status(), OperationStatus::Running);

    let entries = h.service.recover(&CancelToken::new()).unwrap();
    assert_eq!(entries.entries.len(), 1);
    assert!(entries.issues.is_empty());
    assert!(entries.entries[0].outcome.needs_observation());
    assert_eq!(entries.entries[0].outcome.interrupted_operations, 1);

    let reloaded = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(reloaded.state(), LifecycleState::Unknown);
    assert!(reloaded.lease().is_none());
    assert_eq!(
        reloaded
            .operation(operation.operation.id())
            .unwrap()
            .status(),
        OperationStatus::Interrupted
    );
    let error = h
        .service
        .start_machine(
            machine.id(),
            reloaded.revision(),
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::InvalidState);

    h.engine.push_observation(EngineObservation::from_engine(
        EngineState::Stopped,
        started.generation,
        "fake-engine 0.0.0",
    ));
    let observed = h
        .service
        .observe_machine(machine.id(), &CancelToken::new())
        .unwrap();
    assert_eq!(observed.state, LifecycleState::Stopped);
    start(&h, &observed.machine);

    // An interrupted, resumable task can be continued through the shared API;
    // a later real failure is recorded as a terminal failure, not as cancel.
    let resumed = h
        .service
        .resume_operation(
            machine.id(),
            h.service.get_machine(machine.id()).unwrap().revision(),
            operation.operation.id(),
            OperationStage::Preparing,
            true,
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(resumed.operation.status(), OperationStatus::Running);
    let failed = h
        .service
        .fail_operation(
            machine.id(),
            resumed.machine.revision(),
            operation.operation.id(),
            "安装介质缺失".to_owned(),
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(failed.operation.status(), OperationStatus::Failed);
}

/// Pause and resume must also be confirmed by the engine, and lease ownership is
/// enforced across client kinds.
#[test]
fn pause_resume_and_lease_conflict() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);

    let paused = h
        .service
        .pause_machine(machine.id(), desktop(), &CancelToken::new())
        .unwrap();
    assert_eq!(paused.machine.state(), LifecycleState::Paused);
    let resumed = h
        .service
        .resume_machine(machine.id(), desktop(), &CancelToken::new())
        .unwrap();
    assert_eq!(resumed.machine.state(), LifecycleState::Running);

    let conflict = h
        .service
        .stop_machine(
            machine.id(),
            started.generation,
            holder(ClientKind::Cli, "taovm-cli"),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(conflict.code(), ServiceErrorCode::LeaseConflict);

    let stopped = h
        .service
        .stop_machine(
            machine.id(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(stopped.machine.state(), LifecycleState::Stopped);
}

/// A newer runtime can be installed and activated without changing a machine's
/// lock; moving the lock requires an explicit rebind.
#[test]
fn runtime_versions_coexist_and_locks_do_not_drift() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let locked = machine.runtime().unwrap().clone();

    let newer = descriptor("preview.4", "aaaa1111");
    h.service
        .register_runtime(newer.clone(), &CancelToken::new())
        .unwrap();
    h.service
        .activate_runtime(RuntimeKind::Stambha, newer.id, &CancelToken::new())
        .unwrap();
    let unchanged = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(unchanged.runtime().unwrap(), &locked);
    assert_eq!(
        h.service
            .list_runtimes()
            .unwrap()
            .for_kind(RuntimeKind::Stambha)
            .len(),
        2
    );

    let refused = h
        .service
        .bind_runtime(
            machine.id(),
            unchanged.revision(),
            BindRuntimeRequest {
                runtime_id: newer.id,
                firmware: FirmwareSelection::RuntimeDefault,
                digests: digests(),
                allow_rebind: false,
            },
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(refused.code(), ServiceErrorCode::RuntimeUnavailable);

    let rebound = h
        .service
        .bind_runtime(
            machine.id(),
            unchanged.revision(),
            BindRuntimeRequest {
                runtime_id: newer.id,
                firmware: FirmwareSelection::RuntimeDefault,
                digests: digests(),
                allow_rebind: true,
            },
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(rebound.runtime().unwrap().version.as_str(), "preview.4");
    assert_eq!(rebound.previous_runtimes().len(), 1);
    assert_eq!(rebound.previous_runtimes()[0], locked);
}

/// A stop request based on a stale generation must be refused and must leave the
/// machine running.
#[test]
fn stale_generation_stop_is_rejected() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    let error = h
        .service
        .stop_machine(
            machine.id(),
            started.generation - 1,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::StaleGeneration);
    assert_eq!(
        h.service.get_machine(machine.id()).unwrap().state(),
        LifecycleState::Running
    );
}

/// Deferred edits are validated when recorded; an invalid deferred value must be
/// rejected while the machine is running, not at the next start.
#[test]
fn invalid_deferred_edit_is_rejected_immediately() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    let error = h
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![ConfigChange::memory_mib(100)],
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
    let reloaded = h.service.get_machine(machine.id()).unwrap();
    assert!(reloaded.pending().is_empty());
}

/// A cancel request during a non-cancellable install step is persisted and then
/// honoured at the next cancellable checkpoint through the shared service API.
#[test]
fn operation_cancel_is_deferred_until_a_checkpoint() {
    let h = harness(FakeEngine::capable());
    let machine = h
        .service
        .create_machine(CreateMachineRequest::new(spec()), &CancelToken::new())
        .unwrap();
    let operation = h
        .service
        .begin_operation(
            machine.id(),
            machine.revision(),
            OperationKind::Install,
            &CancelToken::new(),
        )
        .unwrap();
    let operation = h
        .service
        .start_operation(
            machine.id(),
            operation.machine.revision(),
            operation.operation.id(),
            OperationStage::Installing,
            false,
            &CancelToken::new(),
        )
        .unwrap();
    let requested = h
        .service
        .request_cancel_operation(
            machine.id(),
            operation.machine.revision(),
            operation.operation.id(),
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(
        requested.operation.status(),
        OperationStatus::CancelRequested
    );
    assert!(
        !h.service
            .get_machine(machine.id())
            .unwrap()
            .operation(operation.operation.id())
            .unwrap()
            .should_abort()
    );
    let cancelled = h
        .service
        .advance_operation(
            machine.id(),
            requested.machine.revision(),
            AdvanceOperationRequest {
                operation: operation.operation.id(),
                stage: OperationStage::Transferring,
                cancellable: true,
                progress: Some(50),
            },
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(cancelled.operation.status(), OperationStatus::Cancelled);
}

/// 来宾在关机宽限内崩溃：引擎给出真实 `Crashed`，服务必须把会话结算为异常
/// 退出并清除会话/租约，不能把 `Stopping` 留成永久意图。
#[test]
fn stop_accepts_a_crashed_engine_result_as_terminal() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    h.engine
        .set_next_stop_observation(EngineObservation::from_engine(
            EngineState::Crashed,
            started.generation,
            "fake-engine 0.0.0",
        ));
    let stopped = h
        .service
        .stop_machine(
            machine.id(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(stopped.machine.state(), LifecycleState::Crashed);
    assert!(stopped.machine.session().is_none());
    assert!(
        stopped.machine.lease().is_none(),
        "a terminal crash must release the control lease"
    );

    // 结算后的机器不再被意图态拒绝；后续权威观测可以继续修正为 Stopped。
    h.engine.push_observation(EngineObservation::from_engine(
        EngineState::Stopped,
        0,
        "fake-engine 0.0.0",
    ));
    let observed = h
        .service
        .observe_machine(machine.id(), &CancelToken::new())
        .unwrap();
    assert_eq!(observed.state, LifecycleState::Stopped);
}

/// 启动在 spawn 后失败（如 QMP 握手失败）：服务保持 Starting；应用层恢复必须
/// 释放意图与租约，并在可靠退出证据下结算到 Stopped，不能永久卡在意图态。
#[test]
fn recover_from_an_uncertain_start_settles_to_stopped() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    h.engine.set_behavior(StartBehavior::Failed);
    let error = h
        .service
        .start_machine(
            machine.id(),
            machine.revision(),
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::EngineFailed);
    let stuck = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(stuck.state(), LifecycleState::Starting);
    assert!(stuck.session().is_some());
    assert!(stuck.lease().is_some());

    let recovered = h
        .service
        .recover_machine(machine.id(), &CancelToken::new())
        .unwrap();
    assert!(recovered.outcome.needs_observation());
    let released = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(released.state(), LifecycleState::Unknown);
    assert!(
        released.session().is_some() && !released.session().unwrap().is_verified(),
        "recovery keeps the reserved generation as unverified so the next observation can match it"
    );
    assert!(
        released.lease().is_none(),
        "recovery must release the old control lease"
    );
    let generation = released.session_generation().expect("reserved generation");

    // 许可已写回 Exited(LaunchFailed) 的引擎会按保留代次报告正常退出。
    h.engine.push_observation(EngineObservation::from_engine(
        EngineState::Stopped,
        generation,
        "fake-engine 0.0.0",
    ));
    let settled = h
        .service
        .observe_machine(machine.id(), &CancelToken::new())
        .unwrap();
    assert_eq!(settled.state, LifecycleState::Stopped);
    assert!(settled.machine.session().is_none());
}

/// 暂停与来宾关机竞争导致控制超时：服务保持 Pausing；恢复释放意图后，权威
/// 观测可以把真实崩溃结算为 Crashed，而不是永久卡在“正在暂停”。
#[test]
fn recover_from_an_uncertain_pause_settles_to_crashed() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    h.engine
        .fail_next_pause_with(EngineError::new(EngineErrorCode::Failed, "control timeout"));
    let error = h
        .service
        .pause_machine(machine.id(), desktop(), &CancelToken::new())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::EngineFailed);
    let stuck = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(stuck.state(), LifecycleState::Pausing);
    assert!(stuck.lease().is_some());

    h.service
        .recover_machine(machine.id(), &CancelToken::new())
        .unwrap();
    let released = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(released.state(), LifecycleState::Unknown);
    assert!(released.lease().is_none());
    assert_eq!(started.generation, 1);

    h.engine.push_observation(EngineObservation::from_engine(
        EngineState::Crashed,
        started.generation,
        "fake-engine 0.0.0",
    ));
    let settled = h
        .service
        .observe_machine(machine.id(), &CancelToken::new())
        .unwrap();
    assert_eq!(settled.state, LifecycleState::Crashed);
    assert!(settled.machine.session().is_none());
}
