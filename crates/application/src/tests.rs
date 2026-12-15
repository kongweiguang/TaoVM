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
    loads: AtomicUsize,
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
        self.loads.fetch_add(1, Ordering::SeqCst);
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

/// 测试引擎默认声明真实运行引擎会消费的 CPU 与内存两项；其余“下次启动”字段
/// 仍需由服务拒绝，不能用测试替身放宽。
const FAKE_SUPPORTED_PENDING: &[ConfigField] = &[ConfigField::CpuCount, ConfigField::MemoryMib];

struct FakeEngine {
    behavior: Mutex<StartBehavior>,
    report: Mutex<CapabilityReport>,
    pending_fields: &'static [ConfigField],
    last_start_spec: Mutex<Option<MachineSpec>>,
    observations: Mutex<VecDeque<EngineObservation>>,
    starts: AtomicUsize,
    stops: AtomicUsize,
    preflights: AtomicUsize,
    preflight_error: Mutex<Option<EngineError>>,
    preflight_gate: Mutex<Option<(Arc<Barrier>, Arc<Barrier>)>>,
    stop_gate: Mutex<Option<(Arc<Barrier>, Arc<Barrier>)>>,
    stop_error: Mutex<Option<EngineError>>,
    stop_observation: Mutex<Option<EngineObservation>>,
    cancel_on_stop: Mutex<Option<CancelToken>>,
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
            pending_fields: FAKE_SUPPORTED_PENDING,
            last_start_spec: Mutex::new(None),
            observations: Mutex::new(VecDeque::new()),
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
            preflights: AtomicUsize::new(0),
            preflight_error: Mutex::new(None),
            preflight_gate: Mutex::new(None),
            stop_gate: Mutex::new(None),
            stop_error: Mutex::new(None),
            stop_observation: Mutex::new(None),
            cancel_on_stop: Mutex::new(None),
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

    /// 在下一次 stop 返回前触发取消，模拟关机确认与下一次启动之间到达的取消请求。
    fn cancel_on_next_stop(&self, token: CancelToken) {
        *self.cancel_on_stop.lock().unwrap() = Some(token);
    }

    /// 统计停止调用，证明过期、无差异或不支持的请求不会先关机。
    fn stop_calls(&self) -> usize {
        self.stops.load(Ordering::SeqCst)
    }

    /// 自定义本替身声明消费的待生效字段，验证服务按引擎契约拒绝未消费字段。
    fn with_supported_pending_fields(mut self, fields: &'static [ConfigField]) -> Self {
        self.pending_fields = fields;
        self
    }

    /// 让下一次关机前完整预检失败，模拟宿主资源或 WHPX 临时分区阻断。
    fn fail_next_preflight_with(&self, error: EngineError) {
        *self.preflight_error.lock().unwrap() = Some(error);
    }

    /// 统计深度预检次数，证明动作在确认前确实做了关机前预检。
    fn preflight_calls(&self) -> usize {
        self.preflights.load(Ordering::SeqCst)
    }

    /// 最近一次启动请求实际携带的投影配置，用于验证未消费字段未进入启动参数。
    fn last_start_spec(&self) -> Option<MachineSpec> {
        self.last_start_spec.lock().unwrap().clone()
    }

    /// 在下一次预检中阻塞，用于验证预检期间配置变更会让旧动作失效。
    fn gate_next_preflight(&self, entered: Arc<Barrier>, release: Arc<Barrier>) {
        *self.preflight_gate.lock().unwrap() = Some((entered, release));
    }

    /// 在下一次关机确认前阻塞，用于验证关机宽限期间并发修改配置不会随本次
    /// 重启静默应用。
    fn gate_next_stop(&self, entered: Arc<Barrier>, release: Arc<Barrier>) {
        *self.stop_gate.lock().unwrap() = Some((entered, release));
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

    /// 待生效字段按测试替身声明的范围解释；默认只含真实引擎消费的 CPU/内存。
    fn supported_pending_fields(&self) -> &'static [ConfigField] {
        self.pending_fields
    }

    /// 测试替身沿用显式声明范围（用例可自行声明包含的字段）。
    fn supported_pending_fields_for(&self, _guest: GuestProfile) -> &'static [ConfigField] {
        self.pending_fields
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
        *self.last_start_spec.lock().unwrap() = Some(request.spec.clone());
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
        self.stops.fetch_add(1, Ordering::SeqCst);
        if let Some((entered, release)) = self.stop_gate.lock().unwrap().take() {
            entered.wait();
            release.wait();
        }
        if let Some(token) = self.cancel_on_stop.lock().unwrap().take() {
            token.cancel();
        }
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

    /// 深度启动预检替身：按配置阻塞/报错/复用 `probe` 报告，不触达真实宿主。
    fn preflight_start(
        &self,
        request: &ProbeRequest,
        _cancel: &CancelToken,
    ) -> Result<CapabilityReport, EngineError> {
        self.preflights.fetch_add(1, Ordering::SeqCst);
        if let Some((entered, release)) = self.preflight_gate.lock().unwrap().take() {
            entered.wait();
            release.wait();
        }
        if let Some(error) = self.preflight_error.lock().unwrap().take() {
            return Err(error);
        }
        self.probe(request)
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

/// 启动/关机意图期间不能放弃待应用配置，也不能借并发保存改写本次启动参数；
/// 即使其它入口把记录推进到 Starting，待应用项必须原样保留到确认或失败结算。
#[test]
fn discard_pending_rejects_starting_and_stopping_intents() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    h.service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![ConfigChange::memory_mib(32_768)],
            &CancelToken::new(),
        )
        .unwrap();
    let stopped = h
        .service
        .stop_machine(
            machine.id(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(stopped.machine.pending().len(), 1);

    let gate = Arc::new(Barrier::new(2));
    h.engine.set_behavior(StartBehavior::Gate(gate.clone()));
    let service = h.service.clone();
    let id = machine.id();
    let revision = stopped.machine.revision();
    let handle =
        thread::spawn(move || service.start_machine(id, revision, desktop(), &CancelToken::new()));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let current = h.store.load(id).unwrap().unwrap();
        if current.state() == LifecycleState::Starting {
            break;
        }
        assert!(Instant::now() < deadline, "start intent was not persisted");
        thread::sleep(Duration::from_millis(5));
    }
    let starting = h.service.get_machine(id).unwrap();
    assert_eq!(starting.state(), LifecycleState::Starting);
    let discard_starting = h
        .service
        .discard_pending(id, starting.revision(), &CancelToken::new())
        .unwrap_err();
    assert_eq!(discard_starting.code(), ServiceErrorCode::InvalidState);
    assert_eq!(
        h.service.get_machine(id).unwrap().pending().len(),
        1,
        "Starting 期间不能清空启动快照对应的待生效记录"
    );
    gate.wait();
    let started = handle.join().unwrap().unwrap();
    assert_eq!(started.machine.state(), LifecycleState::Running);
    assert_eq!(started.machine.spec().memory_mib, 32_768);
    assert_eq!(started.applied_pending, vec![ConfigField::MemoryMib]);
    assert!(started.machine.pending().is_empty());

    let pending_again = h
        .service
        .update_config(
            id,
            started.machine.revision(),
            vec![ConfigChange::cpu_count(6)],
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(pending_again.machine.pending().len(), 1);
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    h.engine.gate_next_stop(entered.clone(), release.clone());
    let generation = started.generation;
    let service = h.service.clone();
    let handle =
        thread::spawn(move || service.stop_machine(id, generation, desktop(), &CancelToken::new()));
    entered.wait();
    let stopping = h.service.get_machine(id).unwrap();
    assert_eq!(stopping.state(), LifecycleState::Stopping);
    let discard_stopping = h
        .service
        .discard_pending(id, stopping.revision(), &CancelToken::new())
        .unwrap_err();
    assert_eq!(discard_stopping.code(), ServiceErrorCode::InvalidState);
    assert_eq!(h.service.get_machine(id).unwrap().pending().len(), 1);
    release.wait();
    let stopped = handle.join().unwrap().unwrap();
    assert_eq!(stopped.machine.state(), LifecycleState::Stopped);
    assert_eq!(stopped.machine.pending().len(), 1);
}

/// 运行中保存的待生效值只在成功完成一次完整关机再启动后写入当前配置；
/// “重启并应用”不得用同一代次的来宾内复位冒充，也不得丢掉待生效项。
#[test]
fn restart_and_apply_pending_uses_stop_then_start_and_matches_values() {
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

    let applied = h
        .service
        .restart_and_apply_pending(
            machine.id(),
            updated.machine.revision(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(applied.machine.state(), LifecycleState::Running);
    assert_eq!(applied.generation, started.generation + 1);
    assert_eq!(applied.machine.spec().memory_mib, 32_768);
    assert_eq!(applied.machine.spec().cpu_count, 6);
    assert!(applied.machine.pending().is_empty());
    assert_eq!(
        applied.applied_pending,
        vec![ConfigField::MemoryMib, ConfigField::CpuCount]
    );
    assert_eq!(h.engine.stop_calls(), 1);
    assert_eq!(h.engine.start_calls(), 2);
    assert_eq!(h.engine.restart_calls(), 0);
}

/// 过期修订/代次、没有有效差异或引擎不支持时，必须在任何关机动作之前拒绝；
/// 否则旧窗口的动作会停掉新会话，或把一次不支持变成无故停机。
#[test]
fn restart_and_apply_pending_rejects_stale_noop_and_unsupported_before_stop() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);

    let no_pending = h
        .service
        .restart_and_apply_pending(
            machine.id(),
            started.machine.revision(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(no_pending.code(), ServiceErrorCode::InvalidState);
    assert_eq!(h.engine.stop_calls(), 0);

    // 运行中再次提交当前值会形成一条与当前配置相同的待生效记录；它不能触发重启。
    let same_value = h
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![ConfigChange::memory_mib(16_384)],
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(same_value.machine.pending().len(), 1);
    let noop = h
        .service
        .restart_and_apply_pending(
            machine.id(),
            same_value.machine.revision(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(noop.code(), ServiceErrorCode::InvalidState);
    assert_eq!(h.engine.stop_calls(), 0);
    assert_eq!(same_value.machine.state(), LifecycleState::Running);

    let updated = h
        .service
        .discard_pending(
            machine.id(),
            same_value.machine.revision(),
            &CancelToken::new(),
        )
        .unwrap();
    let changed = h
        .service
        .update_config(
            machine.id(),
            updated.machine.revision(),
            vec![ConfigChange::memory_mib(32_768)],
            &CancelToken::new(),
        )
        .unwrap();
    let stale_revision = h
        .service
        .restart_and_apply_pending(
            machine.id(),
            started.machine.revision(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(stale_revision.code(), ServiceErrorCode::StaleRevision);
    let stale_generation = h
        .service
        .restart_and_apply_pending(
            machine.id(),
            changed.machine.revision(),
            started.generation + 7,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(stale_generation.code(), ServiceErrorCode::StaleGeneration);
    assert_eq!(h.engine.stop_calls(), 0);

    let source = CapabilitySource::new("fake-engine", "0.0.0").unwrap();
    let unavailable = CapabilityReport::from_engine(
        source,
        vec![CapabilityEntry {
            id: CapabilityId::MachineStart,
            status: CapabilityStatus::unavailable(
                "当前运行引擎只支持 macOS ARM64",
                Some("先完成安装或更换运行时".to_owned()),
            ),
        }],
    )
    .unwrap();
    h.engine.set_report(unavailable);
    let unsupported = h
        .service
        .restart_and_apply_pending(
            machine.id(),
            changed.machine.revision(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(unsupported.code(), ServiceErrorCode::CapabilityUnverified);
    assert_eq!(h.engine.stop_calls(), 0);

    h.engine.set_report(CapabilityReport::unverified());
    let unverified = h
        .service
        .restart_and_apply_pending(
            machine.id(),
            changed.machine.revision(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(unverified.code(), ServiceErrorCode::EngineUnavailable);
    assert_eq!(h.engine.stop_calls(), 0);
    assert_eq!(h.engine.start_calls(), 1);
    let reloaded = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(reloaded.state(), LifecycleState::Running);
    assert_eq!(reloaded.spec().memory_mib, 16_384);
    assert_eq!(reloaded.pending().len(), 1);
}

/// 关机失败或重新启动失败时，待生效配置必须完整保留，机器只能停在权威观测
/// 能证明的状态；随后一次正常启动仍应应用这份配置。
#[test]
fn restart_and_apply_pending_keeps_pending_after_stop_or_start_failure() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    let updated = h
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![ConfigChange::memory_mib(32_768)],
            &CancelToken::new(),
        )
        .unwrap();

    h.engine
        .fail_next_stop_with(EngineError::unavailable("引擎未接入"));
    let stop_failed = h
        .service
        .restart_and_apply_pending(
            machine.id(),
            updated.machine.revision(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(stop_failed.code(), ServiceErrorCode::EngineUnavailable);
    let after_stop_failure = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(after_stop_failure.state(), LifecycleState::Running);
    assert_eq!(after_stop_failure.spec().memory_mib, 16_384);
    assert_eq!(after_stop_failure.pending().len(), 1);
    assert_eq!(h.engine.start_calls(), 1);

    h.engine.set_behavior(StartBehavior::Unavailable);
    let start_failed = h
        .service
        .restart_and_apply_pending(
            machine.id(),
            after_stop_failure.revision(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(start_failed.code(), ServiceErrorCode::EngineUnavailable);
    let after_start_failure = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(after_start_failure.state(), LifecycleState::Stopped);
    assert_eq!(after_start_failure.spec().memory_mib, 16_384);
    assert_eq!(after_start_failure.pending().len(), 1);
    assert_eq!(h.engine.stop_calls(), 2);
    assert_eq!(h.engine.start_calls(), 2);

    h.engine.set_behavior(StartBehavior::Running);
    let restarted = start(&h, &after_start_failure);
    assert_eq!(restarted.machine.state(), LifecycleState::Running);
    assert_eq!(restarted.machine.spec().memory_mib, 32_768);
    assert!(restarted.machine.pending().is_empty());
}

/// 取消请求在关机前拒绝时不会触碰任何引擎命令；在关机确认后到达时只跳过
/// 下一次启动，机器停在已关机且待应用配置保留，不把取消伪装成已应用。
#[test]
fn restart_and_apply_pending_cancel_is_safe_before_start() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    let updated = h
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![ConfigChange::memory_mib(32_768)],
            &CancelToken::new(),
        )
        .unwrap();

    let cancelled_early = CancelToken::new();
    cancelled_early.cancel();
    let early = h
        .service
        .restart_and_apply_pending(
            machine.id(),
            updated.machine.revision(),
            started.generation,
            desktop(),
            &cancelled_early,
        )
        .unwrap_err();
    assert_eq!(early.code(), ServiceErrorCode::Cancelled);
    assert_eq!(h.engine.stop_calls(), 0);
    assert_eq!(h.engine.start_calls(), 1);

    let token = CancelToken::new();
    h.engine.cancel_on_next_stop(token.clone());
    let between = h
        .service
        .restart_and_apply_pending(
            machine.id(),
            updated.machine.revision(),
            started.generation,
            desktop(),
            &token,
        )
        .unwrap_err();
    assert_eq!(between.code(), ServiceErrorCode::Cancelled);
    let stopped = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(stopped.state(), LifecycleState::Stopped);
    assert_eq!(stopped.spec().memory_mib, 16_384);
    assert_eq!(stopped.pending().len(), 1);
    assert_eq!(h.engine.stop_calls(), 1);
    assert_eq!(h.engine.start_calls(), 1);

    let retried = h
        .service
        .start_machine(
            machine.id(),
            stopped.revision(),
            desktop(),
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(retried.machine.spec().memory_mib, 32_768);
    assert!(retried.machine.pending().is_empty());
}

/// 运行中不能保存引擎不会消费的下次启动字段：必须在保存阶段就拒绝并说明关机后
/// 再修改，避免先提示“下次启动生效”再让以后启动/重启失败。
#[test]
fn running_save_rejects_unconsumed_pending_fields_before_recording() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    let forward = taovm_domain::PortForward::new(2_200, 22).unwrap();
    let error = h
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![
                ConfigChange::memory_mib(32_768),
                ConfigChange::disk_gib(128),
                ConfigChange::port_forwards(vec![forward]),
            ],
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::CapabilityUnverified);
    assert!(error.message().contains("磁盘"), "{error:?}");
    assert!(
        error.hint().unwrap_or_default().contains("关机"),
        "{error:?}"
    );
    let reloaded = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(reloaded.revision(), started.machine.revision());
    assert_eq!(reloaded.state(), LifecycleState::Running);
    assert_eq!(reloaded.spec().memory_mib, 16_384);
    assert_eq!(reloaded.spec().disk_gib, 100);
    assert!(reloaded.spec().port_forwards.is_empty());
    assert!(reloaded.pending().is_empty());
    assert_eq!(h.engine.stop_calls(), 0);
    assert_eq!(h.engine.start_calls(), 1);

    // 关机后这些字段可以直接编辑到当前配置，不需要经过 pending。
    let stopped = h
        .service
        .stop_machine(
            machine.id(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap();
    let edited = h
        .service
        .update_config(
            machine.id(),
            stopped.machine.revision(),
            vec![ConfigChange::disk_gib(128)],
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(edited.machine.spec().disk_gib, 128);
    assert!(edited.machine.pending().is_empty());
    assert!(edited.outcomes.iter().all(|outcome| outcome.applied));
}

/// 服务层必须遵循引擎声明的消费字段契约；当引擎声明空集时，运行中保存资源字段
/// 也被拒绝，不能硬编码 CPU/内存永远支持。
#[test]
fn service_enforces_engine_declared_pending_support_contract() {
    const NONE: &[ConfigField] = &[];
    let h = harness(FakeEngine::capable().with_supported_pending_fields(NONE));
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    let error = h
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![ConfigChange::memory_mib(32_768)],
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::CapabilityUnverified);
    assert!(error.message().contains("内存"), "{error:?}");
    assert_eq!(h.engine.stop_calls(), 0);
    assert_eq!(h.engine.preflight_calls(), 0);
    assert_eq!(
        h.service.get_machine(machine.id()).unwrap().state(),
        LifecycleState::Running
    );
    assert!(
        h.service
            .get_machine(machine.id())
            .unwrap()
            .pending()
            .is_empty()
    );
}

/// 旧版遗留的混合 pending（支持字段 + 未消费字段）不能卡死普通启动：只把支持
/// 字段写入当前配置和启动投影，未消费字段保留待应用且不冒用为已生效。
#[test]
fn legacy_mixed_pending_start_applies_only_consumed_fields() {
    const BROAD: &[ConfigField] = &[
        ConfigField::CpuCount,
        ConfigField::MemoryMib,
        ConfigField::DiskGib,
        ConfigField::PortForwards,
    ];
    let broad = harness(FakeEngine::capable().with_supported_pending_fields(BROAD));
    let machine = ready_machine(&broad, spec());
    let started = start(&broad, &machine);
    let forward = taovm_domain::PortForward::new(2_200, 22).unwrap();
    let updated = broad
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![
                ConfigChange::memory_mib(32_768),
                ConfigChange::disk_gib(128),
                ConfigChange::port_forwards(vec![forward]),
            ],
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(updated.machine.pending().len(), 3);

    // 换成只消费 CPU/内存的引擎并正常关机后启动。
    let restricted_engine = Arc::new(FakeEngine::capable());
    let restricted = Arc::new(MachineService::new(
        broad.store.clone(),
        broad.store.clone(),
        restricted_engine.clone(),
        Arc::new(StepClock::default()),
        Arc::new(AlwaysLock),
        HostPlatform::WindowsX64,
    ));
    let stopped = restricted
        .stop_machine(
            machine.id(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap();
    let restarted = restricted
        .start_machine(
            machine.id(),
            stopped.machine.revision(),
            desktop(),
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(restarted.machine.state(), LifecycleState::Running);
    assert_eq!(restarted.machine.spec().memory_mib, 32_768);
    assert_eq!(restarted.machine.spec().disk_gib, 100);
    assert!(restarted.machine.spec().port_forwards.is_empty());
    assert_eq!(restarted.applied_pending, vec![ConfigField::MemoryMib]);
    assert_eq!(
        restarted.machine.pending().fields(),
        vec![ConfigField::DiskGib, ConfigField::PortForwards]
    );
    let launch = restricted_engine.last_start_spec().unwrap();
    assert_eq!(launch.memory_mib, 32_768);
    assert_eq!(launch.disk_gib, 100);
    assert!(launch.port_forwards.is_empty());
}

/// 旧版混合 pending 的重启只应用确认范围内的支持字段；未消费字段不参与启动
/// 投影、不被报告已应用，并在成功后继续保留为待应用。
#[test]
fn legacy_mixed_pending_restart_applies_only_supported_fields() {
    const BROAD: &[ConfigField] = &[
        ConfigField::CpuCount,
        ConfigField::MemoryMib,
        ConfigField::DiskGib,
        ConfigField::PortForwards,
    ];
    let broad = harness(FakeEngine::capable().with_supported_pending_fields(BROAD));
    let machine = ready_machine(&broad, spec());
    let started = start(&broad, &machine);
    let forward = taovm_domain::PortForward::new(2_200, 22).unwrap();
    let updated = broad
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![
                ConfigChange::memory_mib(32_768),
                ConfigChange::disk_gib(128),
                ConfigChange::port_forwards(vec![forward]),
            ],
            &CancelToken::new(),
        )
        .unwrap();

    let restricted_engine = Arc::new(FakeEngine::capable());
    let restricted = Arc::new(MachineService::new(
        broad.store.clone(),
        broad.store.clone(),
        restricted_engine.clone(),
        Arc::new(StepClock::default()),
        Arc::new(AlwaysLock),
        HostPlatform::WindowsX64,
    ));
    let applied = restricted
        .restart_and_apply_pending(
            machine.id(),
            updated.machine.revision(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(applied.machine.state(), LifecycleState::Running);
    assert_eq!(applied.machine.spec().memory_mib, 32_768);
    assert_eq!(applied.machine.spec().disk_gib, 100);
    assert!(applied.machine.spec().port_forwards.is_empty());
    assert_eq!(applied.applied_pending, vec![ConfigField::MemoryMib]);
    assert_eq!(
        applied.machine.pending().fields(),
        vec![ConfigField::DiskGib, ConfigField::PortForwards]
    );
    let launch = restricted_engine.last_start_spec().unwrap();
    assert_eq!(launch.memory_mib, 32_768);
    assert_eq!(launch.disk_gib, 100);
    assert!(launch.port_forwards.is_empty());
    assert_eq!(restricted_engine.stop_calls(), 1);
    assert_eq!(restricted_engine.start_calls(), 1);
}

/// 若旧版 pending 只剩未消费字段，重启没有可应用项：必须在关机前明确拒绝；
/// 但普通启动仍可在只应用空集的情况下成功并保留这些记录。
#[test]
fn unsupported_only_legacy_pending_blocks_restart_but_not_start() {
    const BROAD: &[ConfigField] = &[ConfigField::DiskGib];
    let broad = harness(FakeEngine::capable().with_supported_pending_fields(BROAD));
    let machine = ready_machine(&broad, spec());
    let started = start(&broad, &machine);
    let updated = broad
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![ConfigChange::disk_gib(128)],
            &CancelToken::new(),
        )
        .unwrap();

    let restricted_engine = Arc::new(FakeEngine::capable());
    let restricted = Arc::new(MachineService::new(
        broad.store.clone(),
        broad.store.clone(),
        restricted_engine.clone(),
        Arc::new(StepClock::default()),
        Arc::new(AlwaysLock),
        HostPlatform::WindowsX64,
    ));
    let error = restricted
        .restart_and_apply_pending(
            machine.id(),
            updated.machine.revision(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::CapabilityUnverified);
    assert!(error.message().contains("磁盘"), "{error:?}");
    assert_eq!(restricted_engine.preflight_calls(), 0);
    assert_eq!(restricted_engine.stop_calls(), 0);
    assert_eq!(restricted_engine.start_calls(), 0);

    let stopped = restricted
        .stop_machine(
            machine.id(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap();
    let started_again = restricted
        .start_machine(
            machine.id(),
            stopped.machine.revision(),
            desktop(),
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(started_again.machine.state(), LifecycleState::Running);
    assert_eq!(started_again.machine.spec().disk_gib, 100);
    assert!(started_again.applied_pending.is_empty());
    assert_eq!(
        started_again.machine.pending().fields(),
        vec![ConfigField::DiskGib]
    );
    let launch = restricted_engine.last_start_spec().unwrap();
    assert_eq!(launch.disk_gib, 100);
}

/// 关机前完整启动预检失败时必须停在运行中，不得先执行关机；UI 预检入口与真正
/// 重启走同一准入检查。
#[test]
fn restart_and_apply_pending_preflight_failure_keeps_machine_running() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    let updated = h
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![ConfigChange::memory_mib(32_768)],
            &CancelToken::new(),
        )
        .unwrap();

    h.engine.fail_next_preflight_with(EngineError::new(
        EngineErrorCode::Rejected,
        "宿主可提交内存不足：来宾需要 32768 MiB",
    ));
    let preflight_error = h
        .service
        .preflight_restart_and_apply_pending(
            machine.id(),
            updated.machine.revision(),
            started.generation,
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(
        preflight_error.code(),
        ServiceErrorCode::ObservationRejected
    );
    assert!(
        preflight_error
            .hint()
            .unwrap_or_default()
            .contains("未执行关机")
    );
    assert_eq!(h.engine.preflight_calls(), 1);
    assert_eq!(h.engine.stop_calls(), 0);
    assert_eq!(h.engine.start_calls(), 1);

    h.engine.fail_next_preflight_with(EngineError::new(
        EngineErrorCode::Rejected,
        "WHPX 临时分区自检未通过",
    ));
    let restart_error = h
        .service
        .restart_and_apply_pending(
            machine.id(),
            updated.machine.revision(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(restart_error.code(), ServiceErrorCode::ObservationRejected);
    assert_eq!(h.engine.preflight_calls(), 2);
    assert_eq!(h.engine.stop_calls(), 0);
    assert_eq!(h.engine.start_calls(), 1);
    let reloaded = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(reloaded.state(), LifecycleState::Running);
    assert_eq!(reloaded.spec().memory_mib, 16_384);
    assert_eq!(reloaded.pending().len(), 1);
    assert_eq!(reloaded.session_generation(), Some(started.generation));
}

/// 预检期间配置被并发更新时，停止写入意图前必须按修订号拒绝旧重启动作，
/// 不触达关机或启动引擎调用。
#[test]
fn restart_and_apply_pending_rejects_revision_change_before_stop() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    let updated = h
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![ConfigChange::memory_mib(32_768)],
            &CancelToken::new(),
        )
        .unwrap();
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    h.engine
        .gate_next_preflight(entered.clone(), release.clone());

    let service = h.service.clone();
    let id = machine.id();
    let revision = updated.machine.revision();
    let generation = started.generation;
    let handle = thread::spawn(move || {
        service.restart_and_apply_pending(id, revision, generation, desktop(), &CancelToken::new())
    });
    entered.wait();
    let current = h.service.get_machine(id).unwrap();
    h.service
        .update_config(
            id,
            current.revision(),
            vec![ConfigChange::cpu_count(6)],
            &CancelToken::new(),
        )
        .unwrap();
    release.wait();
    let error = handle.join().unwrap().unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::StaleRevision);
    assert_eq!(h.engine.preflight_calls(), 1);
    assert_eq!(h.engine.stop_calls(), 0);
    assert_eq!(h.engine.start_calls(), 1);
    let reloaded = h.service.get_machine(id).unwrap();
    assert_eq!(reloaded.state(), LifecycleState::Running);
    assert_eq!(reloaded.spec().memory_mib, 16_384);
    assert_eq!(reloaded.spec().cpu_count, 8);
    assert_eq!(
        reloaded.pending().fields(),
        vec![ConfigField::MemoryMib, ConfigField::CpuCount]
    );
}

/// 关机宽限期间并发加入的新待生效字段不在确认范围内：关机确认后必须拒绝
/// 启动新会话，不能把新 revision 的 pending 一起应用；机器保持已关机且配置保留。
#[test]
fn restart_and_apply_pending_rejects_config_change_during_stop() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    let updated = h
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![ConfigChange::memory_mib(32_768)],
            &CancelToken::new(),
        )
        .unwrap();
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    h.engine.gate_next_stop(entered.clone(), release.clone());

    let service = h.service.clone();
    let id = machine.id();
    let revision = updated.machine.revision();
    let generation = started.generation;
    let handle = thread::spawn(move || {
        service.restart_and_apply_pending(id, revision, generation, desktop(), &CancelToken::new())
    });
    entered.wait();
    let stopping = h.service.get_machine(id).unwrap();
    assert_eq!(stopping.state(), LifecycleState::Stopping);
    // Stopping 期间新的下次启动字段不能写入 pending，避免落入未经确认的启动参数。
    let rejected = h
        .service
        .update_config(
            id,
            stopping.revision(),
            vec![ConfigChange::cpu_count(6)],
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(rejected.code(), ServiceErrorCode::InvalidState);
    // 立即生效字段仍可被并发保存；它改变了投影，关机确认后必须拒绝启动。
    let changed = h
        .service
        .update_config(
            id,
            stopping.revision(),
            vec![ConfigChange::description("关机期间改名")],
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(changed.machine.spec().description, "关机期间改名");
    release.wait();
    let error = handle.join().unwrap().unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::StaleRevision);
    assert!(
        error.message().contains("关机期间配置已更新"),
        "unexpected error: {error:?}"
    );
    assert_eq!(h.engine.stop_calls(), 1);
    assert_eq!(h.engine.start_calls(), 1);
    let stopped = h.service.get_machine(id).unwrap();
    assert_eq!(stopped.state(), LifecycleState::Stopped);
    assert_eq!(stopped.spec().memory_mib, 16_384);
    assert_eq!(stopped.spec().cpu_count, 8);
    assert_eq!(stopped.spec().description, "关机期间改名");
    assert_eq!(stopped.pending().fields(), vec![ConfigField::MemoryMib]);
}

/// 不确定失败不是成功：关机结果未确认时保持 Stopping 且不再启动；关机后启动
/// 结果未确认时保持 Starting 且待应用配置保留，恢复后再由权威观测结算。
#[test]
fn restart_and_apply_pending_uncertain_failures_keep_pending_for_recovery() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    let updated = h
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![ConfigChange::memory_mib(32_768)],
            &CancelToken::new(),
        )
        .unwrap();

    h.engine
        .fail_next_stop_with(EngineError::new(EngineErrorCode::Failed, "关机结果未确认"));
    let stop_error = h
        .service
        .restart_and_apply_pending(
            machine.id(),
            updated.machine.revision(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(stop_error.code(), ServiceErrorCode::EngineFailed);
    assert_eq!(h.engine.start_calls(), 1);
    let stopping = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(stopping.state(), LifecycleState::Stopping);
    assert_eq!(stopping.spec().memory_mib, 16_384);
    assert_eq!(stopping.pending().len(), 1);

    h.service
        .recover_machine(machine.id(), &CancelToken::new())
        .unwrap();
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
    assert_eq!(observed.machine.pending().len(), 1);

    h.engine.set_behavior(StartBehavior::Failed);
    let start_error = h
        .service
        .start_machine(
            machine.id(),
            observed.machine.revision(),
            desktop(),
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(start_error.code(), ServiceErrorCode::EngineFailed);
    assert_eq!(h.engine.start_calls(), 2);
    let starting = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(starting.state(), LifecycleState::Starting);
    assert_eq!(starting.spec().memory_mib, 16_384);
    assert_eq!(starting.pending().len(), 1);
    h.service
        .recover_machine(machine.id(), &CancelToken::new())
        .unwrap();
    let unknown = h.service.get_machine(machine.id()).unwrap();
    assert_eq!(unknown.state(), LifecycleState::Unknown);
    assert_eq!(unknown.pending().len(), 1);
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
    const WITH_NETWORK: &[ConfigField] = &[
        ConfigField::CpuCount,
        ConfigField::MemoryMib,
        ConfigField::Network,
    ];
    let free = harness(FakeEngine::capable().with_supported_pending_fields(WITH_NETWORK));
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

/// 侧栏刷新同时需要活跃与已移除列表：必须只做一次权威全表读取，且保持
/// 两组的名称排序与损坏记录归属，不能因两次快照产生不一致分组。
#[test]
fn active_and_removed_list_share_one_store_read() {
    let h = harness(FakeEngine::capable());
    let kept = h
        .service
        .create_machine(CreateMachineRequest::new(spec()), &CancelToken::new())
        .unwrap();
    let removed = h
        .service
        .create_machine(
            CreateMachineRequest::new(spec_with("已移除测试")),
            &CancelToken::new(),
        )
        .unwrap();
    let removed = h
        .service
        .remove_machine_from_list(removed.id(), removed.revision(), &CancelToken::new())
        .unwrap();
    h.store.inject_issue(LoadIssue {
        machine_id: None,
        message: "损坏行".to_owned(),
    });
    h.store.loads.store(0, Ordering::SeqCst);
    let (active, removed_list) = h.service.list_machines_and_removed_report().unwrap();
    assert_eq!(h.store.loads.load(Ordering::SeqCst), 1);
    assert_eq!(active.machines.len(), 1);
    assert_eq!(active.machines[0].id(), kept.id());
    assert_eq!(active.issues.len(), 1);
    assert_eq!(removed_list.len(), 1);
    assert_eq!(removed_list[0].id(), removed.id());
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
    let edited = h
        .service
        .update_config(
            id,
            intent.revision(),
            vec![ConfigChange::description("并发编辑")],
            &CancelToken::new(),
        )
        .unwrap();
    // Starting 期间的待生效字段同样不能进入本次启动确认，防止启动成功时把
    // 未参与启动参数的字段写入当前配置。
    let pending_rejected = h
        .service
        .update_config(
            id,
            edited.machine.revision(),
            vec![ConfigChange::cpu_count(6)],
            &CancelToken::new(),
        )
        .unwrap_err();
    assert_eq!(pending_rejected.code(), ServiceErrorCode::InvalidState);
    gate.wait();
    let started = handle.join().unwrap().unwrap();
    assert_eq!(started.machine.state(), LifecycleState::Running);
    assert_eq!(started.machine.spec().description, "并发编辑");
    assert_eq!(started.machine.spec().cpu_count, 8);
    assert!(started.machine.pending().is_empty());
    assert_eq!(
        h.service.get_machine(id).unwrap().state(),
        LifecycleState::Running
    );
}

/// 启动意图前固定的待生效快照必须跨越 CAS 冲突保留：Starting 期间只允许的
/// 立即生效编辑推进修订号后，启动确认仍应把快照里的 CPU/内存写入当前配置，
/// 而不是因为重读记录就丢失已应用字段或报告错误结果。
#[test]
fn start_confirmation_applies_pending_snapshot_across_concurrent_edit() {
    let h = harness(FakeEngine::capable());
    let machine = ready_machine(&h, spec());
    let started = start(&h, &machine);
    let pending = h
        .service
        .update_config(
            machine.id(),
            started.machine.revision(),
            vec![ConfigChange::memory_mib(32_768)],
            &CancelToken::new(),
        )
        .unwrap();
    let stopped = h
        .service
        .stop_machine(
            machine.id(),
            started.generation,
            desktop(),
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(pending.machine.pending().len(), 1);
    let gate = Arc::new(Barrier::new(2));
    h.engine.set_behavior(StartBehavior::Gate(gate.clone()));
    let id = machine.id();
    let revision = stopped.machine.revision();
    let service = h.service.clone();
    let handle =
        thread::spawn(move || service.start_machine(id, revision, desktop(), &CancelToken::new()));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let current = h.store.load(id).unwrap().unwrap();
        if current.state() == LifecycleState::Starting {
            break;
        }
        assert!(Instant::now() < deadline, "start intent was not persisted");
        thread::sleep(Duration::from_millis(5));
    }
    let starting = h.service.get_machine(id).unwrap();
    let edited = h
        .service
        .update_config(
            id,
            starting.revision(),
            vec![ConfigChange::description("启动期间改名")],
            &CancelToken::new(),
        )
        .unwrap();
    assert_eq!(edited.machine.spec().description, "启动期间改名");
    gate.wait();
    let result = handle.join().unwrap().unwrap();
    assert_eq!(result.machine.state(), LifecycleState::Running);
    assert_eq!(result.machine.spec().memory_mib, 32_768);
    assert_eq!(result.machine.spec().description, "启动期间改名");
    assert!(result.machine.pending().is_empty());
    assert_eq!(result.applied_pending, vec![ConfigField::MemoryMib]);
    assert_eq!(
        h.engine.last_start_spec().unwrap().memory_mib,
        32_768,
        "引擎实际启动参数和落库配置必须一致"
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
