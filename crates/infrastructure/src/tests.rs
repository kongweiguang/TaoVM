// @author kongweiguang

//! Store integration tests.
//!
//! Every test creates its own temporary data root and removes only that root.
//! No test touches an existing TaoVM data directory, a user machine or a real
//! runtime package.

use crate::{
    FileOperationLock, SystemClock,
    paths::{DataRoot, MACHINE_FILE, RUNTIME_LOCK_FILE},
    projection::{
        ProjectionFile, ProjectionRepairReason, machine_projection_bytes, runtime_lock_bytes,
    },
    store::{SCHEMA_VERSION, SqliteStore},
};
use rusqlite::{Connection, params};
use std::{
    collections::VecDeque,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use taovm_application::{
    BindRuntimeRequest, CancelToken, ControlRequest, CreateMachineRequest, EngineError,
    EngineErrorCode, EngineGateway, MachineRepository, MachineService, NetworkScope,
    ObserveRequest, ProbeRequest, RuntimeRegistry, ServiceErrorCode, StartRequest, StoreErrorCode,
};
use taovm_domain::{
    CapabilityEntry, CapabilityId, CapabilityReport, CapabilitySource, CapabilityStatus,
    ClientHolder, ClientKind, ConfigChange, EngineObservation, EngineState, FirmwareDigests,
    FirmwareSelection, GuestArch, GuestFamily, GuestProfile, HostPlatform, LifecycleState, Machine,
    MachineId, MachineName, MachineSpec, RebindPolicy, RuntimeApiVersion, RuntimeChannel,
    RuntimeDescriptor, RuntimeId, RuntimeKind, RuntimeVersion, Sha256Hex, Timestamp,
};

/// Unique temp root; only this path is removed on drop.
struct TempRoot(PathBuf);

impl TempRoot {
    /// 构造时完成必要校验或显式默认值，避免非法或未决状态进入后续流程。
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("taovm-store-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    /// 测试临时根路径访问。
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    /// 只清理本实例创建的临时资源，不触碰用户数据或其他目录。
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// 测试用确定摘要，避免依赖真实固件或凭据。
fn digest(seed: &str) -> Sha256Hex {
    let byte = seed.bytes().fold(0u8, |acc, value| acc.wrapping_add(value));
    Sha256Hex::parse(&format!("{byte:02x}").repeat(32)).unwrap()
}

/// 测试默认配置；单个用例按需覆盖名称或资源。
fn spec(name: &str) -> MachineSpec {
    MachineSpec::new(
        MachineName::parse(name).unwrap(),
        GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
    )
    .with_cpu_count(8)
    .with_memory_mib(16_384)
    .with_disk_gib(100)
}

/// 构造未启动的合法机器，插入用例复用。
fn new_machine(name: &str) -> Machine {
    Machine::create(
        MachineId::new_v4(),
        spec(name),
        HostPlatform::WindowsX64,
        Timestamp::from_millis(1),
    )
    .unwrap()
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

/// 测试绑定已验证运行时，避免重复拼装摘要。
fn bind(mut machine: Machine, runtime: &RuntimeDescriptor) -> Machine {
    machine
        .bind_runtime(
            runtime,
            FirmwareSelection::RuntimeDefault,
            digests(),
            RebindPolicy::refuse(),
            Timestamp::from_millis(2),
        )
        .unwrap();
    machine
}

/// 测试直接检查数据库，绕过仓储以验证落盘事实。
fn raw(root: &Path) -> Connection {
    Connection::open(root.join("state.db")).unwrap()
}

/// 测试定位 machine.json 投影。
fn machine_file(root: &Path, id: MachineId) -> PathBuf {
    DataRoot::open(root)
        .unwrap()
        .machine_dir(id)
        .unwrap()
        .join(MACHINE_FILE)
}

/// 测试定位 runtime.lock 投影。
fn lock_file(root: &Path, id: MachineId) -> PathBuf {
    DataRoot::open(root)
        .unwrap()
        .machine_dir(id)
        .unwrap()
        .join(RUNTIME_LOCK_FILE)
}

/// Real close/reopen must return exactly the committed aggregate, and the
/// derived files must be canonical copies of it.
#[test]
fn close_and_reopen_reads_committed_state() {
    let temp = TempRoot::new();
    let store = SqliteStore::open(temp.path()).unwrap();
    let machine = new_machine("macOS 开发");
    let id = machine.id();
    store.insert(&machine, &CancelToken::new()).unwrap();

    let revision = machine.revision();
    let mut updated = machine.clone();
    updated
        .apply_changes(
            vec![ConfigChange::description("关闭重开后应读回")],
            Timestamp::from_millis(10),
        )
        .unwrap();
    store.save(&updated, revision, &CancelToken::new()).unwrap();
    drop(store);

    let store = SqliteStore::open(temp.path()).unwrap();
    let loaded = store.load(id).unwrap().unwrap();
    assert_eq!(loaded.spec().description, "关闭重开后应读回");
    assert_eq!(loaded.revision(), updated.revision());
    assert_eq!(
        fs::read(machine_file(temp.path(), id)).unwrap(),
        machine_projection_bytes(&loaded).unwrap()
    );
    assert!(lock_file(temp.path(), id).is_file());
}

/// WAL is required by the plan and is verified from the live connection rather
/// than assumed from configuration.
#[test]
fn database_uses_wal_and_reports_clean_integrity() {
    let temp = TempRoot::new();
    let store = SqliteStore::open(temp.path()).unwrap();
    let machine = new_machine("WAL");
    store.insert(&machine, &CancelToken::new()).unwrap();
    let diagnostics = store.diagnostics().unwrap();
    assert_eq!(diagnostics.journal_mode.to_ascii_lowercase(), "wal");
    assert_eq!(diagnostics.schema_version, SCHEMA_VERSION);
    assert_eq!(diagnostics.machine_count, 1);
    assert_eq!(diagnostics.quick_check, "ok");
}

/// Two independent connections based on the same revision: one commits, the
/// other gets a conflict, and the winner's revision is the stored revision.
#[test]
fn concurrent_connections_cannot_overwrite_each_other() {
    let temp = TempRoot::new();
    let store = SqliteStore::open(temp.path()).unwrap();
    let machine = new_machine("并发");
    let id = machine.id();
    store.insert(&machine, &CancelToken::new()).unwrap();
    let revision = machine.revision();
    drop(store);

    let root = Arc::new(temp.path().to_path_buf());
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for index in 0..2 {
        let root = root.clone();
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            let store = SqliteStore::open(&*root).unwrap();
            let mut machine = store.load(id).unwrap().unwrap();
            assert_eq!(machine.revision(), revision);
            // Both connections must hold the same revision before racing; without
            // this the second thread could read the already-updated row.
            barrier.wait();
            machine
                .apply_changes(
                    vec![ConfigChange::description(format!("writer {index}"))],
                    Timestamp::from_millis(20 + index),
                )
                .unwrap();
            store
                .save(&machine, revision, &CancelToken::new())
                .map(|_| index)
        }));
    }
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    let winners = results.iter().filter(|result| result.is_ok()).count();
    let conflicts = results
        .iter()
        .filter(|result| {
            result
                .as_ref()
                .is_err_and(|error| error.code() == StoreErrorCode::Conflict)
        })
        .count();
    assert_eq!((winners, conflicts), (1, 1), "{results:#?}");

    let store = SqliteStore::open(temp.path()).unwrap();
    let loaded = store.load(id).unwrap().unwrap();
    assert_eq!(loaded.revision(), revision + 1);
    assert_eq!(
        fs::read(machine_file(temp.path(), id)).unwrap(),
        machine_projection_bytes(&loaded).unwrap()
    );
    assert_eq!(
        fs::read(lock_file(temp.path(), id)).unwrap(),
        runtime_lock_bytes(&loaded).unwrap()
    );
}

/// A cancelled token leaves both the row and the projections untouched.
#[test]
fn cancelled_save_writes_nothing() {
    let temp = TempRoot::new();
    let store = SqliteStore::open(temp.path()).unwrap();
    let machine = new_machine("取消");
    let id = machine.id();
    store.insert(&machine, &CancelToken::new()).unwrap();
    let before_projection = fs::read(machine_file(temp.path(), id)).unwrap();
    let revision = machine.revision();

    let mut updated = machine.clone();
    updated
        .apply_changes(
            vec![ConfigChange::description("不应写入")],
            Timestamp::from_millis(30),
        )
        .unwrap();
    let token = CancelToken::new();
    token.cancel();
    let error = store.save(&updated, revision, &token).unwrap_err();
    assert_eq!(error.code(), StoreErrorCode::Cancelled);
    let loaded = store.load(id).unwrap().unwrap();
    assert_eq!(loaded.revision(), revision);
    assert_eq!(loaded.spec().description, "");
    assert_eq!(
        fs::read(machine_file(temp.path(), id)).unwrap(),
        before_projection
    );
}

/// A committed row whose projection write failed is repaired on reopen from the
/// database; the database wins and the file becomes canonical again.
#[test]
fn injected_projection_failure_is_repaired_on_reopen() {
    let temp = TempRoot::new();
    let store = SqliteStore::open(temp.path()).unwrap();
    let machine = new_machine("投影失败");
    let id = machine.id();
    store.insert(&machine, &CancelToken::new()).unwrap();
    let stale = fs::read(machine_file(temp.path(), id)).unwrap();

    let revision = machine.revision();
    let mut updated = machine.clone();
    updated
        .apply_changes(
            vec![ConfigChange::description("数据库已提交")],
            Timestamp::from_millis(40),
        )
        .unwrap();
    store.fail_next_projection();
    store.save(&updated, revision, &CancelToken::new()).unwrap();
    assert_eq!(fs::read(machine_file(temp.path(), id)).unwrap(), stale);
    drop(store);

    let (store, report) = SqliteStore::open_with_recovery(temp.path()).unwrap();
    assert!(
        report
            .repairs
            .iter()
            .any(|repair| repair.file == ProjectionFile::MachineJson
                && repair.reason == ProjectionRepairReason::Drift)
    );
    assert!(report.issues.is_empty(), "{report:#?}");
    let loaded = store.load(id).unwrap().unwrap();
    assert_eq!(loaded.spec().description, "数据库已提交");
    assert_eq!(
        fs::read(machine_file(temp.path(), id)).unwrap(),
        machine_projection_bytes(&loaded).unwrap()
    );
}

/// Garbage in a derived file is repaired as corruption, not treated as input.
#[test]
fn corrupt_projection_is_repaired() {
    let temp = TempRoot::new();
    let store = SqliteStore::open(temp.path()).unwrap();
    let machine = new_machine("损坏投影");
    let id = machine.id();
    store.insert(&machine, &CancelToken::new()).unwrap();
    fs::write(machine_file(temp.path(), id), b"{ not json").unwrap();
    let report = store.recover().unwrap();
    assert!(
        report
            .repairs
            .iter()
            .any(|repair| repair.file == ProjectionFile::MachineJson
                && repair.reason == ProjectionRepairReason::Corrupt)
    );
    let loaded = store.load(id).unwrap().unwrap();
    assert_eq!(
        fs::read(machine_file(temp.path(), id)).unwrap(),
        machine_projection_bytes(&loaded).unwrap()
    );
}

/// A corrupt authoritative payload is reported, never deleted or guessed at; the
/// row must still be present afterwards.
#[test]
fn corrupt_authoritative_payload_is_reported_and_preserved() {
    let temp = TempRoot::new();
    let store = SqliteStore::open(temp.path()).unwrap();
    let machine = new_machine("损坏记录");
    let id = machine.id();
    store.insert(&machine, &CancelToken::new()).unwrap();
    drop(store);

    raw(temp.path())
        .execute(
            "UPDATE machines SET payload = 'not json' WHERE id = ?1",
            params![id.canonical()],
        )
        .unwrap();

    let store = SqliteStore::open(temp.path()).unwrap();
    let error = store.load(id).unwrap_err();
    assert_eq!(error.code(), StoreErrorCode::Corrupt);
    // Recovery reports the damaged record per machine and continues; it does not
    // fail the whole data directory.
    let report = store.recover().unwrap();
    assert_eq!(report.checked_machines, 1);
    assert_eq!(report.issues.len(), 1, "{report:#?}");
    assert_eq!(report.issues[0].machine_id, Some(id));
    assert!(report.issues[0].message.contains("无法解析"));
    let rows: i64 = raw(temp.path())
        .query_row("SELECT count(*) FROM machines", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 1);
}

/// A SQLite file created by another program is foreign: opening must fail before
/// WAL or schema changes, and the table must survive.
#[test]
fn foreign_database_is_not_modified() {
    let temp = TempRoot::new();
    let db_path = temp.path().join("state.db");
    {
        let connection = Connection::open(&db_path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE stranger (value TEXT);
                 INSERT INTO stranger (value) VALUES ('keep me');",
            )
            .unwrap();
        let mode: String = connection
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "delete");
    }

    match SqliteStore::open(temp.path()) {
        Ok(_) => panic!("foreign database must be rejected"),
        Err(error) => assert_eq!(error.code(), StoreErrorCode::ForeignData),
    }
    assert!(!temp.path().join("state.db-wal").exists());

    let connection = Connection::open(&db_path).unwrap();
    let value: String = connection
        .query_row("SELECT value FROM stranger", [], |row| row.get(0))
        .unwrap();
    assert_eq!(value, "keep me");
    let mode: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
}

/// Asking for a future schema is refused; the stored version is not rewritten.
#[test]
fn incompatible_schema_version_is_refused() {
    let temp = TempRoot::new();
    drop(SqliteStore::open(temp.path()).unwrap());
    raw(temp.path())
        .execute(
            "UPDATE taovm_meta SET value = '999' WHERE key = 'format_version'",
            [],
        )
        .unwrap();
    match SqliteStore::open(temp.path()) {
        Ok(_) => panic!("future schema must be refused"),
        Err(error) => assert_eq!(error.code(), StoreErrorCode::IncompatibleFormat),
    }
    let version: String = raw(temp.path())
        .query_row(
            "SELECT value FROM taovm_meta WHERE key = 'format_version'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(version, "999");
}

/// New runtime versions coexist; activating one and later installing another
/// never changes an existing machine lock or its runtime.lock projection.
#[test]
fn runtime_versions_coexist_without_moving_machine_locks() {
    let temp = TempRoot::new();
    let store = SqliteStore::open(temp.path()).unwrap();
    let first = descriptor("preview.3", "c3f40085");
    let second = descriptor("preview.4", "aaaa1111");
    store.register(first.clone(), &CancelToken::new()).unwrap();
    store.register(second.clone(), &CancelToken::new()).unwrap();
    store
        .activate(RuntimeKind::Stambha, second.id, &CancelToken::new())
        .unwrap();

    let machine = bind(new_machine("运行时锁定"), &first);
    let id = machine.id();
    store.insert(&machine, &CancelToken::new()).unwrap();

    let third = descriptor("preview.5", "bbbb2222");
    store.register(third.clone(), &CancelToken::new()).unwrap();
    store
        .activate(RuntimeKind::Stambha, third.id, &CancelToken::new())
        .unwrap();

    let loaded = store.load(id).unwrap().unwrap();
    assert_eq!(loaded.runtime().unwrap().runtime, first.id);
    let catalog = store.catalog().unwrap();
    assert_eq!(catalog.for_kind(RuntimeKind::Stambha).len(), 3);
    assert_eq!(
        catalog.active_for(RuntimeKind::Stambha).unwrap().id,
        third.id
    );

    let lock_document: serde_json::Value =
        serde_json::from_slice(&fs::read(lock_file(temp.path(), id)).unwrap()).unwrap();
    assert_eq!(
        lock_document["runtime"]["runtime"],
        serde_json::Value::String(first.id.canonical())
    );

    drop(store);
    let store = SqliteStore::open(temp.path()).unwrap();
    assert_eq!(
        store.load(id).unwrap().unwrap().runtime().unwrap().runtime,
        first.id
    );
}

/// Duplicate runtime identity is rejected by the domain rule, exposed as a
/// structured store error.
#[test]
fn duplicate_runtime_registration_is_refused() {
    let temp = TempRoot::new();
    let store = SqliteStore::open(temp.path()).unwrap();
    let runtime = descriptor("preview.3", "c3f40085");
    store
        .register(runtime.clone(), &CancelToken::new())
        .unwrap();
    let error = store.register(runtime, &CancelToken::new()).unwrap_err();
    assert_eq!(error.code(), StoreErrorCode::DuplicateEntry);
}

/// Machine names collide case-insensitively through the persisted key.
#[test]
fn duplicate_machine_name_is_refused_by_the_database() {
    let temp = TempRoot::new();
    let store = SqliteStore::open(temp.path()).unwrap();
    store
        .insert(&new_machine("macOS 开发"), &CancelToken::new())
        .unwrap();
    let error = store
        .insert(&new_machine("  MACOS   开发 "), &CancelToken::new())
        .unwrap_err();
    assert_eq!(error.code(), StoreErrorCode::DuplicateName);
}

/// A directory that is not marked as ours is reported, not populated; the DB row
/// remains readable and its file is untouched.
#[test]
fn foreign_machine_directory_is_reported_not_written() {
    let temp = TempRoot::new();
    let store = SqliteStore::open(temp.path()).unwrap();
    let machine = new_machine("陌生目录");
    let id = machine.id();
    store.insert(&machine, &CancelToken::new()).unwrap();
    let directory = store.data_root().machine_dir(id).unwrap();
    drop(store);
    fs::remove_dir_all(&directory).unwrap();
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("user.txt"), b"keep").unwrap();

    let store = SqliteStore::open(temp.path()).unwrap();
    let report = store.recover().unwrap();
    assert_eq!(report.issues.len(), 1, "{report:#?}");
    assert!(report.issues[0].message.contains("标记"));
    assert_eq!(fs::read(directory.join("user.txt")).unwrap(), b"keep");
    assert!(!directory.join(MACHINE_FILE).exists());
    assert!(store.load(id).unwrap().is_some());
}

/// A path reserved for the database must be a regular file; a directory or link
/// is rejected before SQLite opens it.
#[test]
fn non_file_state_db_is_rejected() {
    let temp = TempRoot::new();
    fs::create_dir_all(temp.path().join("state.db")).unwrap();
    match SqliteStore::open(temp.path()) {
        Ok(_) => panic!("directory state.db must be rejected"),
        Err(error) => assert_eq!(error.code(), StoreErrorCode::UnsafePath),
    }
}

/// A file that is not SQLite must be treated as foreign data and left byte-for-
/// byte intact, including no WAL sidecar creation.
#[test]
fn non_sqlite_state_db_is_not_modified() {
    let temp = TempRoot::new();
    let db_path = temp.path().join("state.db");
    fs::write(&db_path, b"user notes, not a database").unwrap();
    match SqliteStore::open(temp.path()) {
        Ok(_) => panic!("non-SQLite state.db must be rejected"),
        Err(error) => assert_eq!(error.code(), StoreErrorCode::ForeignData),
    }
    assert_eq!(fs::read(&db_path).unwrap(), b"user notes, not a database");
    assert!(!temp.path().join("state.db-wal").exists());
}

/// Unix symlinks to another database must not be followed.
#[cfg(unix)]
#[test]
fn symlinked_state_db_is_rejected() {
    let temp = TempRoot::new();
    let target = temp.path().join("elsewhere.db");
    fs::write(&target, b"not ours").unwrap();
    std::os::unix::fs::symlink(&target, temp.path().join("state.db")).unwrap();
    match SqliteStore::open(temp.path()) {
        Ok(_) => panic!("symlinked state.db must be rejected"),
        Err(error) => assert_eq!(error.code(), StoreErrorCode::UnsafePath),
    }
    assert_eq!(fs::read(target).unwrap(), b"not ours");
}

/// A missing machine directory is recreated with marker and projections, and the
/// repair is reported as such.
#[test]
fn missing_machine_directory_is_recreated() {
    let temp = TempRoot::new();
    let store = SqliteStore::open(temp.path()).unwrap();
    let machine = new_machine("缺失目录");
    let id = machine.id();
    store.insert(&machine, &CancelToken::new()).unwrap();
    let directory = store.data_root().machine_dir(id).unwrap();
    drop(store);
    fs::remove_dir_all(&directory).unwrap();

    let store = SqliteStore::open(temp.path()).unwrap();
    let report = store.recover().unwrap();
    assert!(report.issues.is_empty());
    assert_eq!(report.repairs.len(), 2);
    assert!(
        report
            .repairs
            .iter()
            .all(|repair| repair.reason == ProjectionRepairReason::DirectoryRecreated)
    );
    assert!(directory.join(MACHINE_FILE).is_file());
    assert!(directory.join(RUNTIME_LOCK_FILE).is_file());
}

/// Controlled engine for SQLite integration tests. It only answers what each
/// test explicitly allows: starts can be gated or failed, and observations are
/// consumed from a queue so a restart test can script the engine's next answer.
struct ControlledEngine {
    report: CapabilityReport,
    observations: Mutex<VecDeque<EngineObservation>>,
    start_error: Mutex<Option<EngineError>>,
    gate: Mutex<Option<Arc<Barrier>>>,
    starts: AtomicUsize,
}

impl ControlledEngine {
    /// A verified capability report is required before the service will start.
    fn capable() -> Self {
        let report = CapabilityReport::from_engine(
            CapabilitySource::new("test-engine", "0.0.0").unwrap(),
            vec![CapabilityEntry {
                id: CapabilityId::MachineStart,
                status: CapabilityStatus::available("test engine verified").unwrap(),
            }],
        )
        .unwrap();
        Self {
            report,
            observations: Mutex::new(VecDeque::new()),
            start_error: Mutex::new(None),
            gate: Mutex::new(None),
            starts: AtomicUsize::new(0),
        }
    }

    /// Make the next start wait until the test reaches the same barrier.
    fn set_start_gate(&self, gate: Arc<Barrier>) {
        *self.gate.lock().unwrap() = Some(gate);
    }

    /// Fail the next start with a specific engine error category.
    fn fail_next_start(&self, error: EngineError) {
        *self.start_error.lock().unwrap() = Some(error);
    }

    /// Queue the next observation answer.
    fn push_observation(&self, observation: EngineObservation) {
        self.observations.lock().unwrap().push_back(observation);
    }

    /// Count actual engine launch attempts.
    fn start_calls(&self) -> usize {
        self.starts.load(Ordering::SeqCst)
    }
}

impl EngineGateway for ControlledEngine {
    /// This test engine does not implement networking; it must not narrow the
    /// configuration surface of the tests that are about lifecycle/storage.
    fn network_scope(&self) -> NetworkScope {
        NetworkScope::unrestricted()
    }

    /// Return the verified report supplied at construction.
    ///
    /// The request is intentionally ignored: this adapter represents a machine
    /// that already passed the real gate, and the service tests are about
    /// lifecycle orchestration rather than preflight evidence.
    fn probe(&self, _request: &ProbeRequest) -> Result<CapabilityReport, EngineError> {
        Ok(self.report.clone())
    }

    /// Optionally wait on the test gate, then report Running for the requested
    /// generation. A configured error is consumed once.
    fn start(&self, request: &StartRequest) -> Result<EngineObservation, EngineError> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        if let Some(gate) = self.gate.lock().unwrap().take() {
            gate.wait();
        }
        if let Some(error) = self.start_error.lock().unwrap().take() {
            return Err(error);
        }
        Ok(EngineObservation::from_engine(
            EngineState::Running,
            request.generation,
            "test-engine 0.0.0",
        ))
    }

    /// Report a confirmed stop for the requested generation.
    fn stop(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        Ok(EngineObservation::from_engine(
            EngineState::Stopped,
            request.generation,
            "test-engine 0.0.0",
        ))
    }

    /// Report a confirmed pause.
    fn pause(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        Ok(EngineObservation::from_engine(
            EngineState::Paused,
            request.generation,
            "test-engine 0.0.0",
        ))
    }

    /// Report a confirmed resume.
    fn resume(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        Ok(EngineObservation::from_engine(
            EngineState::Running,
            request.generation,
            "test-engine 0.0.0",
        ))
    }

    /// In-place reboot stays on the same generation and reports Running.
    fn restart(&self, request: &ControlRequest) -> Result<EngineObservation, EngineError> {
        Ok(EngineObservation::from_engine(
            EngineState::Running,
            request.generation,
            "test-engine 0.0.0",
        ))
    }

    /// Answer from the queued observations; default to Stopped.
    fn observe(&self, request: &ObserveRequest) -> Result<EngineObservation, EngineError> {
        if let Some(observation) = self.observations.lock().unwrap().pop_front() {
            return Ok(observation);
        }
        Ok(EngineObservation::from_engine(
            EngineState::Stopped,
            request.generation.unwrap_or(0),
            "test-engine 0.0.0",
        ))
    }
}

/// Build the shared service over one SQLite store and a controlled engine.
fn service_for(store: Arc<SqliteStore>, engine: Arc<ControlledEngine>) -> Arc<MachineService> {
    let lock = Arc::new(FileOperationLock::new(store.data_root().clone()));
    Arc::new(MachineService::new(
        store.clone(),
        store,
        engine,
        Arc::new(SystemClock),
        lock,
        HostPlatform::WindowsX64,
    ))
}

/// Create a machine with a verified runtime and capabilities ready for start.
fn prepare(service: &MachineService, name: &str) -> Machine {
    let runtime = descriptor("preview.3", "c3f40085");
    service
        .register_runtime(runtime.clone(), &CancelToken::new())
        .unwrap();
    let machine = service
        .create_machine(CreateMachineRequest::new(spec(name)), &CancelToken::new())
        .unwrap();
    service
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
    service.refresh_capabilities(machine.id()).unwrap()
}

/// The fixed desktop holder used by lifecycle tests.
fn desktop_holder() -> ClientHolder {
    ClientHolder::new(ClientKind::Desktop, "测试窗口").unwrap()
}

/// Wait until the persisted state reaches `expected`, with a bounded timeout.
fn wait_for_state(store: &SqliteStore, id: MachineId, expected: LifecycleState) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let state = store.load(id).unwrap().unwrap().state();
        if state == expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "state did not become {expected:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

/// A real SQLite reopen must allow takeover: observe, pause, resume and stop
/// after recovery, including the lease rebind that the in-memory fake missed.
#[test]
fn sqlite_restart_takeover_pause_resume_stop() {
    let temp = TempRoot::new();
    let engine = Arc::new(ControlledEngine::capable());
    let id;
    let generation;
    {
        let store = Arc::new(SqliteStore::open(temp.path()).unwrap());
        let service = service_for(store, engine.clone());
        let machine = prepare(&service, "重启接管");
        id = machine.id();
        let started = service
            .start_machine(
                id,
                machine.revision(),
                desktop_holder(),
                &CancelToken::new(),
            )
            .unwrap();
        generation = started.generation;
        assert_eq!(started.machine.state(), LifecycleState::Running);
    }

    let store = Arc::new(SqliteStore::open(temp.path()).unwrap());
    let service = service_for(store.clone(), engine.clone());
    let recovered = service.recover(&CancelToken::new()).unwrap();
    assert_eq!(recovered.entries.len(), 1);
    assert_eq!(
        service.get_machine(id).unwrap().state(),
        LifecycleState::Unknown
    );

    engine.push_observation(EngineObservation::from_engine(
        EngineState::Running,
        generation,
        "test-engine 0.0.0",
    ));
    let observed = service.observe_machine(id, &CancelToken::new()).unwrap();
    assert_eq!(observed.state, LifecycleState::Running);
    let paused = service
        .pause_machine(id, desktop_holder(), &CancelToken::new())
        .unwrap();
    assert_eq!(paused.machine.state(), LifecycleState::Paused);
    let resumed = service
        .resume_machine(id, desktop_holder(), &CancelToken::new())
        .unwrap();
    assert_eq!(resumed.machine.state(), LifecycleState::Running);
    let stopped = service
        .stop_machine(id, generation, desktop_holder(), &CancelToken::new())
        .unwrap();
    assert_eq!(stopped.machine.state(), LifecycleState::Stopped);
    drop(service);
    drop(store);

    let store = SqliteStore::open(temp.path()).unwrap();
    let loaded = store.load(id).unwrap().unwrap();
    assert_eq!(loaded.state(), LifecycleState::Stopped);
    assert_eq!(
        fs::read(machine_file(temp.path(), id)).unwrap(),
        machine_projection_bytes(&loaded).unwrap()
    );
    assert_eq!(
        fs::read(lock_file(temp.path(), id)).unwrap(),
        runtime_lock_bytes(&loaded).unwrap()
    );
}

/// Two independent SQLite connections may race a start; only one engine launch
/// is allowed and the loser observes the winner's committed state.
#[test]
fn two_connections_start_only_one_engine() {
    let temp = TempRoot::new();
    let store_a = Arc::new(SqliteStore::open(temp.path()).unwrap());
    let store_b = Arc::new(SqliteStore::open(temp.path()).unwrap());
    let engine_a = Arc::new(ControlledEngine::capable());
    let engine_b = Arc::new(ControlledEngine::capable());
    let service_a = service_for(store_a.clone(), engine_a.clone());
    let service_b = service_for(store_b.clone(), engine_b.clone());
    let machine = prepare(&service_a, "双连接启动");
    let id = machine.id();
    let expected = machine.revision();
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for service in [service_a.clone(), service_b.clone()] {
        let barrier = barrier.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            service.start_machine(id, expected, desktop_holder(), &CancelToken::new())
        }));
    }
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    assert_eq!(
        results.iter().filter(|result| result.is_ok()).count(),
        1,
        "{results:#?}"
    );
    assert_eq!(results.iter().filter(|result| result.is_err()).count(), 1);
    assert_eq!(engine_a.start_calls() + engine_b.start_calls(), 1);
    assert_eq!(
        store_b.load(id).unwrap().unwrap().state(),
        LifecycleState::Running
    );
}

/// A second connection observing during a start must not be able to turn the
/// start into a stop; the engine fact stays with the starting use case.
#[test]
fn second_connection_observation_cannot_cancel_start() {
    let temp = TempRoot::new();
    let store_a = Arc::new(SqliteStore::open(temp.path()).unwrap());
    let store_b = Arc::new(SqliteStore::open(temp.path()).unwrap());
    let engine_a = Arc::new(ControlledEngine::capable());
    let engine_b = Arc::new(ControlledEngine::capable());
    let service_a = service_for(store_a.clone(), engine_a.clone());
    let service_b = service_for(store_b.clone(), engine_b.clone());
    let machine = prepare(&service_a, "启动期观测");
    let id = machine.id();
    let expected = machine.revision();
    let gate = Arc::new(Barrier::new(2));
    engine_a.set_start_gate(gate.clone());

    let starter = service_a.clone();
    let handle = thread::spawn(move || {
        starter.start_machine(id, expected, desktop_holder(), &CancelToken::new())
    });
    wait_for_state(&store_b, id, LifecycleState::Starting);
    let intent_revision = store_b.load(id).unwrap().unwrap().revision();
    let error = service_b
        .observe_machine(id, &CancelToken::new())
        .unwrap_err();
    assert_eq!(error.code(), ServiceErrorCode::OperationInProgress);
    assert_eq!(
        service_b
            .start_machine(id, intent_revision, desktop_holder(), &CancelToken::new())
            .unwrap_err()
            .code(),
        ServiceErrorCode::OperationInProgress
    );
    // recover from another connection must skip the actively starting machine, not
    // turn its session into Unknown/release its lease.
    let recovery = service_b.recover(&CancelToken::new()).unwrap();
    assert!(recovery.entries.is_empty());
    assert_eq!(recovery.issues.len(), 1);
    assert!(recovery.issues[0].message.contains("操作进行中"));
    assert_eq!(
        store_b.load(id).unwrap().unwrap().state(),
        LifecycleState::Starting
    );
    gate.wait();
    let started = handle.join().unwrap().unwrap();
    assert_eq!(started.machine.state(), LifecycleState::Running);
    assert_eq!(
        store_b.load(id).unwrap().unwrap().state(),
        LifecycleState::Running
    );
    // The starter keeps the session-level OS lock after start; a second connection
    // still cannot recover, observe or start the live session.
    let recovery = service_b.recover(&CancelToken::new()).unwrap();
    assert!(recovery.entries.is_empty());
    assert_eq!(recovery.issues.len(), 1);
    assert_eq!(
        service_b
            .observe_machine(id, &CancelToken::new())
            .unwrap_err()
            .code(),
        ServiceErrorCode::OperationInProgress
    );
    assert_eq!(
        service_b
            .start_machine(
                id,
                store_b.load(id).unwrap().unwrap().revision(),
                desktop_holder(),
                &CancelToken::new()
            )
            .unwrap_err()
            .code(),
        ServiceErrorCode::OperationInProgress
    );
    assert_eq!(
        store_b.load(id).unwrap().unwrap().state(),
        LifecycleState::Running
    );
    assert_eq!(engine_a.start_calls(), 1);
    assert_eq!(engine_b.start_calls(), 0);

    // Simulate the owner crashing: dropping the service releases the OS session
    // lock. The second connection can now recover, but must observe the real
    // Running state before any start is considered.
    drop(service_a);
    drop(store_a);
    let recovery = service_b.recover(&CancelToken::new()).unwrap();
    assert_eq!(recovery.entries.len(), 1);
    assert_eq!(
        store_b.load(id).unwrap().unwrap().state(),
        LifecycleState::Unknown
    );
    engine_b.push_observation(EngineObservation::from_engine(
        EngineState::Running,
        started.generation,
        "test-engine 0.0.0",
    ));
    let observed = service_b.observe_machine(id, &CancelToken::new()).unwrap();
    assert_eq!(observed.state, LifecycleState::Running);
    assert_eq!(
        service_b
            .start_machine(
                id,
                observed.machine.revision(),
                desktop_holder(),
                &CancelToken::new()
            )
            .unwrap_err()
            .code(),
        ServiceErrorCode::InvalidState
    );
    assert_eq!(engine_b.start_calls(), 0);
}

/// An uncertain start failure must survive a close/reopen as Starting -> Unknown
/// and require a real observation before the machine can be treated as stopped.
#[test]
fn uncertain_start_failure_survives_reopen() {
    let temp = TempRoot::new();
    let engine = Arc::new(ControlledEngine::capable());
    let id;
    let generation;
    {
        let store = Arc::new(SqliteStore::open(temp.path()).unwrap());
        let service = service_for(store, engine.clone());
        let machine = prepare(&service, "失败重开");
        id = machine.id();
        engine.fail_next_start(EngineError::new(
            EngineErrorCode::Failed,
            "引擎进程启动后退出",
        ));
        let error = service
            .start_machine(
                id,
                machine.revision(),
                desktop_holder(),
                &CancelToken::new(),
            )
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::EngineFailed);
        let current = service.get_machine(id).unwrap();
        assert_eq!(current.state(), LifecycleState::Starting);
        generation = current.session_generation().unwrap();
    }

    let store = Arc::new(SqliteStore::open(temp.path()).unwrap());
    let service = service_for(store.clone(), engine.clone());
    service.recover(&CancelToken::new()).unwrap();
    assert_eq!(
        service.get_machine(id).unwrap().state(),
        LifecycleState::Unknown
    );
    engine.push_observation(EngineObservation::from_engine(
        EngineState::Stopped,
        generation,
        "test-engine 0.0.0",
    ));
    let observed = service.observe_machine(id, &CancelToken::new()).unwrap();
    assert_eq!(observed.state, LifecycleState::Stopped);
    assert_eq!(
        store.load(id).unwrap().unwrap().state(),
        LifecycleState::Stopped
    );
}

/// A corrupt record is reported while the healthy machine remains listable and
/// recoverable; the corrupt row is preserved.
#[test]
fn corrupt_record_does_not_hide_healthy_machine() {
    let temp = TempRoot::new();
    let store = SqliteStore::open(temp.path()).unwrap();
    let healthy = new_machine("健康记录");
    let broken = new_machine("损坏记录");
    let healthy_id = healthy.id();
    let broken_id = broken.id();
    store.insert(&healthy, &CancelToken::new()).unwrap();
    store.insert(&broken, &CancelToken::new()).unwrap();
    raw(temp.path())
        .execute(
            "UPDATE machines SET payload = 'not json' WHERE id = ?1",
            params![broken_id.canonical()],
        )
        .unwrap();

    let loaded = store.load_all().unwrap();
    assert_eq!(loaded.machines.len(), 1);
    assert_eq!(loaded.issues.len(), 1);
    assert_eq!(loaded.issues[0].machine_id, Some(broken_id));
    assert!(store.load(healthy_id).unwrap().is_some());
    assert_eq!(
        store.load(broken_id).unwrap_err().code(),
        StoreErrorCode::Corrupt
    );

    let report = store.recover().unwrap();
    assert_eq!(report.checked_machines, 2);
    assert_eq!(report.issues.len(), 1);
    assert!(store.load(healthy_id).unwrap().is_some());
    let rows: i64 = raw(temp.path())
        .query_row("SELECT count(*) FROM machines", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 2);
}

/// Projection files must track the latest committed revision, not whichever
/// writer happened to finish last.
#[test]
fn projection_tracks_the_latest_revision() {
    let temp = TempRoot::new();
    let first_store = SqliteStore::open(temp.path()).unwrap();
    let second_store = SqliteStore::open(temp.path()).unwrap();
    let machine = new_machine("投影修订");
    let id = machine.id();
    first_store.insert(&machine, &CancelToken::new()).unwrap();

    let mut first = first_store.load(id).unwrap().unwrap();
    first
        .apply_changes(
            vec![ConfigChange::description("first")],
            Timestamp::from_millis(10),
        )
        .unwrap();
    first_store
        .save(&first, machine.revision(), &CancelToken::new())
        .unwrap();

    let mut second = second_store.load(id).unwrap().unwrap();
    second
        .apply_changes(
            vec![ConfigChange::description("second")],
            Timestamp::from_millis(11),
        )
        .unwrap();
    second_store
        .save(&second, first.revision(), &CancelToken::new())
        .unwrap();

    let latest = second_store.load(id).unwrap().unwrap();
    assert_eq!(latest.revision(), second.revision());
    let machine_doc: serde_json::Value =
        serde_json::from_slice(&fs::read(machine_file(temp.path(), id)).unwrap()).unwrap();
    assert_eq!(
        machine_doc["machine"]["revision"].as_u64(),
        Some(latest.revision())
    );
    assert_eq!(
        machine_doc["machine"]["spec"]["description"].as_str(),
        Some("second")
    );
    let lock_doc: serde_json::Value =
        serde_json::from_slice(&fs::read(lock_file(temp.path(), id)).unwrap()).unwrap();
    assert_eq!(lock_doc["revision"].as_u64(), Some(latest.revision()));
}
