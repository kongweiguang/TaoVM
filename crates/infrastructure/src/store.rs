// @author kongweiguang

//! SQLite authority for machines, runtimes and audit events.
//!
//! Design choices, and why they are not interchangeable:
//!
//! * **One authority.** `state.db` owns desired spec, pending changes, observed
//!   state, sessions, locks and tasks. `machine.json`/`runtime.lock` are derived
//!   and only ever rewritten from a committed row; they are never parsed back as
//!   configuration input.
//! * **WAL + IMMEDIATE transactions.** Readers do not block a writer, and every
//!   compare-and-swap runs in an immediate transaction so two processes cannot
//!   both pass the revision check.
//! * **Refuse the unknown.** A non-TaoVM SQLite file, a newer schema version, a
//!   corrupt payload or a foreign machine directory is reported, never guessed
//!   at or deleted.
//! * **No destructive API.** This module offers no delete or migrate operation.
//!   Removing machines belongs to a later phase with explicit confirmation.

use crate::{
    paths::{DataRoot, io_error},
    projection::{RecoveryIssue, RecoveryReport, repair_machine, write_machine_projections},
};
use rusqlite::{
    Connection, ErrorCode as SqliteCode, OptionalExtension, TransactionBehavior, params,
    types::ValueRef,
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::Duration,
};
use taovm_application::{
    ActivityEvent, ActivityKind, ActivityLog, ActivityRecord, CancelToken, LoadIssue,
    LoadedMachines, MAX_ACTIVITY_EVENTS_PER_MACHINE, MAX_ACTIVITY_EVENTS_TOTAL, MachineRepository,
    RuntimeRegistry, StoreError, StoreErrorCode, bounded_activity_limit, ensure_activity_bounds,
    sanitize_activity_detail_code,
};
use taovm_domain::{
    Machine, MachineId, RuntimeApiVersion, RuntimeCatalog, RuntimeChannel, RuntimeDescriptor,
    RuntimeId, RuntimeKind, RuntimeVersion, Sha256Hex, Timestamp,
};

/// Version of the on-disk schema. A stored value greater than this is refused;
/// there is no in-place migration in P04, so older values are refused too.
pub const SCHEMA_VERSION: i64 = 1;

const REQUIRED_TABLES: [&str; 5] = [
    "taovm_meta",
    "machines",
    "runtimes",
    "runtime_selection",
    "events",
];

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS taovm_meta (
    key   TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS machines (
    id         TEXT PRIMARY KEY NOT NULL,
    name       TEXT NOT NULL,
    name_key   TEXT NOT NULL UNIQUE,
    revision   INTEGER NOT NULL,
    state      TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    payload    TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS runtimes (
    id              TEXT PRIMARY KEY NOT NULL,
    kind            TEXT NOT NULL,
    version         TEXT NOT NULL,
    build           TEXT NOT NULL,
    api             TEXT NOT NULL,
    channel         TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    install_rel     TEXT NOT NULL,
    verified        INTEGER NOT NULL,
    registered_at   INTEGER NOT NULL,
    UNIQUE (kind, version, build)
) STRICT;

CREATE TABLE IF NOT EXISTS runtime_selection (
    kind       TEXT PRIMARY KEY NOT NULL,
    runtime_id TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at         INTEGER NOT NULL,
    machine_id TEXT,
    kind       TEXT NOT NULL,
    detail     TEXT NOT NULL
) STRICT;
"#;

/// Read-only storage facts for diagnostics. Counts and the journal mode are safe
/// to show; no absolute data path or credential is included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreDiagnostics {
    pub schema_version: i64,
    pub journal_mode: String,
    pub machine_count: usize,
    pub runtime_count: usize,
    pub quick_check: String,
}

/// SQLite-backed store. `Mutex<Connection>` lets desktop, CLI and MCP share one
/// instance behind `Arc`; WAL still permits separate processes on the same file.
pub struct SqliteStore {
    data: DataRoot,
    connection: Mutex<Connection>,
    #[cfg(test)]
    fail_projection: std::sync::atomic::AtomicBool,
}

impl SqliteStore {
    /// Open or create `state.db` under `root`.
    ///
    /// Construction validates the data root, switches the database to WAL,
    /// checks integrity and refuses a foreign or future-format database instead
    /// of modifying it.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let data = DataRoot::open(root)?;
        let db_path = data.state_db_path();
        reject_linked_database(&db_path)?;
        let mut connection = Connection::open(&db_path)
            .map_err(|error| map_sqlite("打开状态数据库", &db_path, error))?;
        // Inspect before enabling WAL: a foreign SQLite file must not be modified
        // even by a journal-mode pragma. Only an empty or TaoVM database is
        // configured and initialised.
        set_busy_timeout(&connection, &db_path)?;
        inspect_or_initialize(&mut connection, &db_path)?;
        configure_connection(&connection, &db_path)?;
        quick_check(&connection, &db_path)?;
        Ok(Self {
            data,
            connection: Mutex::new(connection),
            #[cfg(test)]
            fail_projection: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// 只读数据根，供诊断与后续阶段定位投影。
    pub fn data_root(&self) -> &DataRoot {
        &self.data
    }

    /// Open and immediately reconcile derived projections, returning both the
    /// store and the repair report. Callers that need a fully consistent view on
    /// startup should use this instead of `open` followed by a forgotten repair.
    pub fn open_with_recovery(
        root: impl Into<PathBuf>,
    ) -> Result<(Self, RecoveryReport), StoreError> {
        let store = Self::open(root)?;
        let report = store.recover()?;
        Ok((store, report))
    }

    /// Verify projections for every persisted machine and repair them from the
    /// database. A corrupt machine record is reported as an issue without
    /// blocking repairs for the remaining machines; unknown directories are left
    /// alone and nothing is deleted.
    pub fn recover(&self) -> Result<RecoveryReport, StoreError> {
        let loaded = self.load_all()?;
        let mut report = RecoveryReport {
            checked_machines: loaded.machines.len() + loaded.issues.len(),
            ..RecoveryReport::default()
        };
        report
            .issues
            .extend(loaded.issues.into_iter().map(|issue| RecoveryIssue {
                machine_id: issue.machine_id,
                message: issue.message,
            }));
        for machine in loaded.machines {
            let id = machine.id();
            let mut connection = self.lock()?;
            // Hold the write lock during projection repair so a concurrent writer
            // cannot land an older projection after this repair (or vice versa).
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| map_sqlite("开始恢复事务", &self.data.state_db_path(), error))?;
            let row = transaction
                .query_row(
                    "SELECT id, revision, name_key, state, payload FROM machines WHERE id = ?1",
                    params![id.canonical()],
                    row_to_machine,
                )
                .optional()
                .map_err(|error| map_sqlite("读取恢复记录", &self.data.state_db_path(), error))?;
            if let Some(row) = row {
                match self.decode_machine(row) {
                    Ok(current) => match repair_machine(&self.data, &current) {
                        Ok((repairs, issues)) => {
                            report.repairs.extend(repairs);
                            report.issues.extend(issues);
                        }
                        Err(error) => report.issues.push(RecoveryIssue {
                            machine_id: Some(id),
                            message: error.to_string(),
                        }),
                    },
                    Err(error) => report.issues.push(RecoveryIssue {
                        machine_id: Some(id),
                        message: error.to_string(),
                    }),
                }
            }
            transaction
                .commit()
                .map_err(|error| map_sqlite("提交恢复事务", &self.data.state_db_path(), error))?;
        }
        Ok(report)
    }

    /// 追加一条安全活动，并在同一事务内裁剪到单机与全局上限。
    ///
    /// 为什么写在这里：只复用现有 `events` 表、不新增 schema 版本或表结构，旧库
    /// 无需迁移即可继续打开。调用方仍需把失败视为非关键（管理器忽略写入错误），
    /// 避免审计写入失败反向阻断启停、安装或快照本身。
    pub fn record_activity(&self, event: &ActivityEvent) -> Result<(), StoreError> {
        ensure_activity_bounds()?;
        let detail = event
            .detail_code()
            .and_then(sanitize_activity_detail_code)
            .unwrap_or_default();
        let mut connection = self.lock()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| map_activity_sqlite("开始活动记录事务", error))?;
        let machine_key = event.machine_id().canonical();
        // 只给已存在的机器记录活动：无效 UUID / 已不存在机器的请求是 no-op，
        // 不占用单机或全局配额，避免刷请求把真实事件裁掉。旧库中已存在的历史
        // 事件仍保留可读，不在这里删除。
        let exists = transaction
            .query_row(
                "SELECT 1 FROM machines WHERE id = ?1",
                params![machine_key],
                |_| Ok(true),
            )
            .optional()
            .map_err(|error| map_activity_sqlite("检查活动机器", error))?;
        if exists.is_none() {
            return Ok(());
        }
        insert_event(
            &transaction,
            Timestamp::from_millis(now_millis()),
            Some(event.machine_id()),
            event.kind().as_str(),
            &detail,
        )
        .map_err(|error| map_activity_sqlite("写入活动记录", error))?;
        transaction
            .commit()
            .map_err(|error| map_activity_sqlite("提交活动记录", error))?;
        Ok(())
    }

    /// 读取一台机器的活动时间线（新到旧），返回条数按上限裁剪。
    ///
    /// 旧版事件只映射为固定类型，原始 `detail` 永不外泄：历史行里可能含有旧
    /// 实现写入的路径或错误原文。无法解析的 machine_id 或未知事件类型都不会让
    /// 整页读取失败。
    pub fn machine_activity(&self, id: MachineId) -> Result<Vec<ActivityRecord>, StoreError> {
        let connection = self.lock()?;
        let mut statement = connection
            .prepare(
                "SELECT id, at, machine_id, kind, detail FROM events
                 WHERE machine_id = ?1
                 ORDER BY at DESC, id DESC LIMIT ?2",
            )
            .map_err(|error| map_activity_sqlite("读取活动记录", error))?;
        let rows = statement
            .query_map(
                params![id.canonical(), bounded_activity_limit() as i64],
                |row| {
                    // 逐行容错：单条列值损坏（例如非 UTF-8 的 TEXT）不能被 `?`
                    // 放大成整台机器读取失败；无法解码的 id/at 跳过该行，坏 kind
                    // 退化为 Unknown，坏 detail 视为无结果码。
                    let Ok(ValueRef::Integer(entry_id)) = row.get_ref(0) else {
                        return Ok(None);
                    };
                    let Ok(ValueRef::Integer(at)) = row.get_ref(1) else {
                        return Ok(None);
                    };
                    let machine_id = match row.get_ref(2) {
                        Ok(ValueRef::Text(bytes)) => std::str::from_utf8(bytes)
                            .ok()
                            .and_then(|value| MachineId::parse(value).ok()),
                        _ => None,
                    };
                    let (kind, detail) = match row.get_ref(3) {
                        Ok(ValueRef::Text(bytes)) => match std::str::from_utf8(bytes) {
                            Ok(kind_text) => {
                                let kind = ActivityKind::from_stored(kind_text);
                                let detail = match row.get_ref(4) {
                                    Ok(ValueRef::Text(bytes)) => {
                                        std::str::from_utf8(bytes).ok().map(str::to_owned)
                                    }
                                    _ => None,
                                };
                                (kind, detail)
                            }
                            Err(_) => (ActivityKind::Unknown, None),
                        },
                        _ => (ActivityKind::Unknown, None),
                    };
                    Ok(Some((entry_id, at, machine_id, kind, detail)))
                },
            )
            .map_err(|error| map_activity_sqlite("读取活动记录", error))?;
        let mut records = Vec::new();
        for row in rows {
            let Some((entry_id, at, machine_id, kind, detail)) =
                row.map_err(|error| map_activity_sqlite("读取活动记录", error))?
            else {
                continue;
            };
            let detail_code = if matches!(
                kind,
                ActivityKind::MachineCreated
                    | ActivityKind::ConfigUpdated
                    | ActivityKind::RuntimeRegistered
                    | ActivityKind::ProjectionPending
                    | ActivityKind::Unknown
            ) {
                None
            } else {
                detail.as_deref().and_then(sanitize_activity_detail_code)
            };
            records.push(ActivityRecord {
                id: entry_id,
                at: Timestamp::from_millis(at),
                machine_id,
                kind,
                detail_code,
            });
        }
        Ok(records)
    }

    /// 诊断只暴露模式、计数与完整性，不含路径或凭据。
    pub fn diagnostics(&self) -> Result<StoreDiagnostics, StoreError> {
        let guard = self.lock()?;
        let journal_mode: String = guard
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .map_err(|error| map_sqlite("读取日志模式", &self.data.state_db_path(), error))?;
        let machine_count = count(&guard, "machines")?;
        let runtime_count = count(&guard, "runtimes")?;
        let quick: String = guard
            .query_row("PRAGMA quick_check", [], |row| row.get(0))
            .map_err(|error| map_sqlite("检查数据库", &self.data.state_db_path(), error))?;
        Ok(StoreDiagnostics {
            schema_version: SCHEMA_VERSION,
            journal_mode,
            machine_count,
            runtime_count,
            quick_check: quick,
        })
    }

    /// 永久删除流程提交阶段：在调用方已经原子移走目录、写好评删除日志后，
    /// 以修订 CAS 删除唯一的机器行。
    ///
    /// 为什么单独提供这个底层原语而不是在仓储 trait 上开放删除：删除必须与
    /// Manager 的机器锁、路径归属证明、外部引用检查、本机确认和可恢复日志
    /// 一起使用；把它放进通用 `MachineRepository` 会让其它入口绕过这些门禁。
    /// 这里只校验修订号与取消令牌，任何失败都保留原行；调用方负责回滚目录。
    pub fn delete_machine_row(
        &self,
        id: MachineId,
        expected_revision: u64,
        cancel: &CancelToken,
    ) -> Result<(), StoreError> {
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        let mut connection = self.lock()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| map_sqlite("开始永久删除事务", &self.data.state_db_path(), error))?;
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        let deleted = transaction
            .execute(
                "DELETE FROM machines WHERE id = ?1 AND revision = ?2",
                params![id.canonical(), expected_revision as i64],
            )
            .map_err(|error| map_sqlite("删除虚拟机记录", &self.data.state_db_path(), error))?;
        if deleted == 0 {
            let exists: bool = transaction
                .query_row(
                    "SELECT 1 FROM machines WHERE id = ?1",
                    params![id.canonical()],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|error| map_sqlite("检查虚拟机记录", &self.data.state_db_path(), error))?
                .unwrap_or(false);
            return if exists {
                Err(StoreError::new(
                    StoreErrorCode::Conflict,
                    format!("虚拟机 {} 的修订已变化（期望 {expected_revision}）", id),
                )
                .with_hint("重新预检删除目标后再确认"))
            } else {
                Err(StoreError::new(
                    StoreErrorCode::NotFound,
                    format!("虚拟机 {} 不存在", id),
                ))
            };
        }
        insert_event(
            &transaction,
            Timestamp::from_millis(now_millis()),
            Some(id),
            "machine_deleted_permanently",
            &format!("revision {expected_revision}"),
        )
        .map_err(|error| map_sqlite("写入永久删除事件", &self.data.state_db_path(), error))?;
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        transaction
            .commit()
            .map_err(|error| map_sqlite("提交永久删除事务", &self.data.state_db_path(), error))?;
        Ok(())
    }

    /// Test-only fault injection for the "commit succeeds, projection write
    /// fails, reopen repairs" scenario. Not part of the production surface.
    #[cfg(test)]
    pub(crate) fn fail_next_projection(&self) {
        self.fail_projection
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// 连接互斥保护；锁中毒说明进程状态不可信，直接失败。
    fn lock(&self) -> Result<MutexGuard<'_, Connection>, StoreError> {
        self.connection.lock().map_err(|_| {
            StoreError::new(
                StoreErrorCode::Internal,
                "存储连接锁已损坏；请重新打开数据目录",
            )
        })
    }

    /// 行数据与载荷交叉校验，手工改库按损坏处理而不猜测。
    fn decode_machine(&self, row: MachineRow) -> Result<Machine, StoreError> {
        let machine: Machine = serde_json::from_str(&row.payload).map_err(|error| {
            StoreError::new(
                StoreErrorCode::Corrupt,
                format!("虚拟机 {} 的记录无法解析：{error}", row.id),
            )
            .with_hint("保留数据目录并导出诊断；TaoVM 不会覆盖无法解析的记录")
        })?;
        machine.validate_structure().map_err(|error| {
            StoreError::new(
                StoreErrorCode::Corrupt,
                format!("虚拟机 {} 的记录不满足领域约束：{error}", row.id),
            )
        })?;
        let id = MachineId::parse(&row.id).map_err(|error| {
            StoreError::new(
                StoreErrorCode::Corrupt,
                format!("虚拟机记录标识无效：{error}"),
            )
        })?;
        let consistent = id == machine.id()
            && row.revision == machine.revision() as i64
            && row.name_key == machine.name().key()
            && row.state == machine.state().as_str();
        if !consistent {
            return Err(StoreError::new(
                StoreErrorCode::Corrupt,
                format!("虚拟机 {} 的行数据与记录内容不一致", row.id),
            )
            .with_hint("记录可能被手工修改；请不要删除源文件，先导出诊断"));
        }
        Ok(machine)
    }

    /// Write projections while the caller still holds the database write lock.
    /// The lock serializes projection writers across connections, so an older
    /// revision cannot land after a newer one. A projection failure is recorded in
    /// the same transaction; the database commit remains authoritative.
    fn write_projections(&self, connection: &Connection, machine: &Machine) {
        #[cfg(test)]
        if self
            .fail_projection
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            let _ = insert_event(
                connection,
                Timestamp::from_millis(now_millis()),
                Some(machine.id()),
                "projection_pending",
                "INJECTED",
            );
            return;
        }
        if let Err(error) = write_machine_projections(&self.data, machine) {
            // 旧实现把 error.to_string() 写进审计表，其中可能带绝对路径；新写入
            // 只保留稳定错误码，界面读取旧行时也绝不回显原始 detail。
            let _ = insert_event(
                connection,
                Timestamp::from_millis(now_millis()),
                Some(machine.id()),
                "projection_pending",
                &format!("{:?}", error.code()),
            );
        }
    }

    /// Read every machine row without decoding the payload. Recovery needs the
    /// raw rows so one damaged record can be reported without hiding the others.
    fn read_rows(&self) -> Result<Vec<MachineRow>, StoreError> {
        let connection = self.lock()?;
        let mut statement = connection
            .prepare(
                "SELECT id, revision, name_key, state, payload FROM machines ORDER BY name_key",
            )
            .map_err(|error| map_sqlite("读取虚拟机列表", &self.data.state_db_path(), error))?;
        let rows = statement
            .query_map([], row_to_machine)
            .map_err(|error| map_sqlite("读取虚拟机列表", &self.data.state_db_path(), error))?;
        let mut machines = Vec::new();
        for row in rows {
            machines.push(row.map_err(|error| {
                map_sqlite("读取虚拟机列表", &self.data.state_db_path(), error)
            })?);
        }
        Ok(machines)
    }
}

impl ActivityLog for SqliteStore {
    /// 活动仓储端口实现：写入失败交给调用方决定是否忽略，不在这里重试。
    fn record_activity(&self, event: &ActivityEvent) -> Result<(), StoreError> {
        SqliteStore::record_activity(self, event)
    }

    /// 活动仓储端口实现：只返回经白名单映射后的安全事件。
    fn machine_activity(&self, id: MachineId) -> Result<Vec<ActivityRecord>, StoreError> {
        SqliteStore::machine_activity(self, id)
    }
}

impl MachineRepository for SqliteStore {
    /// 仓储端口实现：逐条解码；损坏项进入 issues，不遮蔽其他记录。
    fn load_all(&self) -> Result<LoadedMachines, StoreError> {
        let rows = self.read_rows()?;
        let mut machines = Vec::with_capacity(rows.len());
        let mut issues = Vec::new();
        for row in rows {
            let id = MachineId::parse(&row.id).ok();
            match self.decode_machine(row) {
                Ok(machine) => machines.push(machine),
                Err(error) => issues.push(LoadIssue {
                    machine_id: id,
                    message: error.to_string(),
                }),
            }
        }
        Ok(LoadedMachines { machines, issues })
    }

    /// 仓储端口实现：按标识读取，缺失返回 None。
    fn load(&self, id: MachineId) -> Result<Option<Machine>, StoreError> {
        let connection = self.lock()?;
        let row = connection
            .query_row(
                "SELECT id, revision, name_key, state, payload FROM machines WHERE id = ?1",
                params![id.canonical()],
                row_to_machine,
            )
            .optional()
            .map_err(|error| map_sqlite("读取虚拟机", &self.data.state_db_path(), error))?;
        drop(connection);
        row.map(|row| self.decode_machine(row)).transpose()
    }

    /// 仓储端口实现：新记录插入，名称唯一性由数据库再次保证。
    fn insert(&self, machine: &Machine, cancel: &CancelToken) -> Result<(), StoreError> {
        machine.validate_structure().map_err(|error| {
            StoreError::new(
                StoreErrorCode::Internal,
                format!("拒绝写入不满足领域约束的记录：{error}"),
            )
        })?;
        let payload = serde_json::to_string(machine)
            .map_err(|error| StoreError::new(StoreErrorCode::Internal, error.to_string()))?;
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        {
            let mut connection = self.lock()?;
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| map_sqlite("开始写入事务", &self.data.state_db_path(), error))?;
            if cancel.is_cancelled() {
                return Err(cancelled());
            }
            let result = transaction.execute(
                "INSERT INTO machines (id, name, name_key, revision, state, updated_at, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    machine.id().canonical(),
                    machine.name().as_str(),
                    machine.name().key(),
                    machine.revision() as i64,
                    machine.state().as_str(),
                    machine.updated_at().millis(),
                    payload,
                ],
            );
            match result {
                Ok(_) => {}
                Err(error) if is_constraint(&error) => {
                    let id_exists: bool = transaction
                        .query_row(
                            "SELECT 1 FROM machines WHERE id = ?1",
                            params![machine.id().canonical()],
                            |_| Ok(true),
                        )
                        .optional()
                        .map_err(|probe| {
                            map_sqlite("检查虚拟机标识", &self.data.state_db_path(), probe)
                        })?
                        .unwrap_or(false);
                    if id_exists {
                        return Err(StoreError::new(
                            StoreErrorCode::Conflict,
                            format!("虚拟机 {} 已存在", machine.id()),
                        ));
                    }
                    return Err(StoreError::new(
                        StoreErrorCode::DuplicateName,
                        format!("名称「{}」已被其他虚拟机使用", machine.name().as_str()),
                    )
                    .with_hint("名称不区分大小写和多余空格"));
                }
                Err(error) => {
                    return Err(map_sqlite("写入虚拟机", &self.data.state_db_path(), error));
                }
            }
            insert_event(
                &transaction,
                machine.updated_at(),
                Some(machine.id()),
                "machine_created",
                &format!("revision {}", machine.revision()),
            )
            .map_err(|error| map_sqlite("写入事件", &self.data.state_db_path(), error))?;
            if cancel.is_cancelled() {
                return Err(cancelled());
            }
            // Projection write happens before commit, still holding BEGIN IMMEDIATE.
            // Cancellation after this point is ignored so a rolled-back row cannot
            // leave a newer projection behind.
            self.write_projections(&transaction, machine);
            transaction
                .commit()
                .map_err(|error| map_sqlite("提交写入事务", &self.data.state_db_path(), error))?;
        }
        Ok(())
    }

    /// 仓储端口实现：修订 CAS 保存，冲突不覆盖。
    fn save(
        &self,
        machine: &Machine,
        expected_revision: u64,
        cancel: &CancelToken,
    ) -> Result<u64, StoreError> {
        machine.validate_structure().map_err(|error| {
            StoreError::new(
                StoreErrorCode::Internal,
                format!("拒绝写入不满足领域约束的记录：{error}"),
            )
        })?;
        let payload = serde_json::to_string(machine)
            .map_err(|error| StoreError::new(StoreErrorCode::Internal, error.to_string()))?;
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        {
            let mut connection = self.lock()?;
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|error| map_sqlite("开始更新事务", &self.data.state_db_path(), error))?;
            if cancel.is_cancelled() {
                return Err(cancelled());
            }
            // 只有期望配置/待生效/名称确实变化时才写配置事件；启停、观测和
            // 任务进度同样会 save，把它们都记成“配置已保存”会淹没按机器时间线。
            // 旧实现写入的 machine_updated 行仍保留并可按旧事件兼容读取。
            let previous_payload: Option<String> = transaction
                .query_row(
                    "SELECT payload FROM machines WHERE id = ?1",
                    params![machine.id().canonical()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|error| map_sqlite("读取旧记录", &self.data.state_db_path(), error))?;
            let config_changed = previous_payload
                .as_deref()
                .and_then(|payload| serde_json::from_str::<Machine>(payload).ok())
                .is_none_or(|previous| {
                    previous.name() != machine.name()
                        || previous.spec() != machine.spec()
                        || previous.pending() != machine.pending()
                });
            let updated = transaction
                .execute(
                    "UPDATE machines
                     SET name = ?1, name_key = ?2, revision = ?3, state = ?4,
                         updated_at = ?5, payload = ?6
                     WHERE id = ?7 AND revision = ?8",
                    params![
                        machine.name().as_str(),
                        machine.name().key(),
                        machine.revision() as i64,
                        machine.state().as_str(),
                        machine.updated_at().millis(),
                        payload,
                        machine.id().canonical(),
                        expected_revision as i64,
                    ],
                )
                .map_err(|error| {
                    if is_constraint(&error) {
                        StoreError::new(
                            StoreErrorCode::DuplicateName,
                            format!("名称「{}」已被其他虚拟机使用", machine.name().as_str()),
                        )
                    } else {
                        map_sqlite("更新虚拟机", &self.data.state_db_path(), error)
                    }
                })?;
            if updated == 0 {
                let exists: bool = transaction
                    .query_row(
                        "SELECT 1 FROM machines WHERE id = ?1",
                        params![machine.id().canonical()],
                        |_| Ok(true),
                    )
                    .optional()
                    .map_err(|probe| map_sqlite("检查虚拟机", &self.data.state_db_path(), probe))?
                    .unwrap_or(false);
                return if exists {
                    Err(StoreError::new(
                        StoreErrorCode::Conflict,
                        format!(
                            "虚拟机 {} 的修订已变化（期望 {expected_revision}）",
                            machine.id()
                        ),
                    )
                    .with_hint("重新读取后再提交"))
                } else {
                    Err(StoreError::new(
                        StoreErrorCode::NotFound,
                        format!("虚拟机 {} 不存在", machine.id()),
                    ))
                };
            }
            if config_changed {
                insert_event(
                    &transaction,
                    machine.updated_at(),
                    Some(machine.id()),
                    "machine_updated",
                    &format!("revision {} → {}", expected_revision, machine.revision()),
                )
                .map_err(|error| map_sqlite("写入事件", &self.data.state_db_path(), error))?;
            }
            if cancel.is_cancelled() {
                return Err(cancelled());
            }
            self.write_projections(&transaction, machine);
            transaction
                .commit()
                .map_err(|error| map_sqlite("提交更新事务", &self.data.state_db_path(), error))?;
        }
        Ok(machine.revision())
    }
}

impl RuntimeRegistry for SqliteStore {
    /// 运行时注册表实现：从持久化行重建目录。
    fn catalog(&self) -> Result<RuntimeCatalog, StoreError> {
        let connection = self.lock()?;
        load_catalog(&connection)
    }

    /// 运行时注册表实现：版本并存，重复身份被拒绝。
    fn register(
        &self,
        descriptor: RuntimeDescriptor,
        cancel: &CancelToken,
    ) -> Result<RuntimeCatalog, StoreError> {
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        let mut connection = self.lock()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| map_sqlite("开始运行时事务", &self.data.state_db_path(), error))?;
        let mut catalog = load_catalog(&transaction)?;
        catalog.register(descriptor.clone()).map_err(|error| {
            let code = match error.code() {
                taovm_domain::ErrorCode::RuntimeDuplicate => StoreErrorCode::DuplicateEntry,
                taovm_domain::ErrorCode::RuntimeUnknown => StoreErrorCode::NotFound,
                _ => StoreErrorCode::Internal,
            };
            StoreError::new(code, error.to_string())
        })?;
        transaction
            .execute(
                "INSERT INTO runtimes
                    (id, kind, version, build, api, channel, manifest_sha256,
                     install_rel, verified, registered_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    descriptor.id.canonical(),
                    kind_string(descriptor.kind),
                    descriptor.version.as_str(),
                    descriptor.build,
                    descriptor.api.as_str(),
                    channel_string(descriptor.channel),
                    descriptor.manifest_sha256.as_str(),
                    descriptor.install_rel,
                    i64::from(descriptor.verified),
                    descriptor.registered_at.millis(),
                ],
            )
            .map_err(|error| {
                if is_constraint(&error) {
                    StoreError::new(
                        StoreErrorCode::DuplicateEntry,
                        format!("运行时 {} 已登记", descriptor.id),
                    )
                } else {
                    map_sqlite("登记运行时", &self.data.state_db_path(), error)
                }
            })?;
        insert_event(
            &transaction,
            descriptor.registered_at,
            None,
            "runtime_registered",
            &descriptor.display_identity(),
        )
        .map_err(|error| map_sqlite("写入事件", &self.data.state_db_path(), error))?;
        transaction
            .commit()
            .map_err(|error| map_sqlite("提交运行时事务", &self.data.state_db_path(), error))?;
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
            return Err(cancelled());
        }
        let mut connection = self.lock()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| map_sqlite("开始运行时事务", &self.data.state_db_path(), error))?;
        let mut catalog = load_catalog(&transaction)?;
        catalog.activate(kind, id).map_err(|error| {
            let code = match error.code() {
                taovm_domain::ErrorCode::RuntimeUnknown => StoreErrorCode::NotFound,
                taovm_domain::ErrorCode::RuntimeNotVerified
                | taovm_domain::ErrorCode::RuntimeApiMismatch => StoreErrorCode::InvalidValue,
                _ => StoreErrorCode::Internal,
            };
            StoreError::new(code, error.to_string())
        })?;
        transaction
            .execute(
                "INSERT OR REPLACE INTO runtime_selection (kind, runtime_id) VALUES (?1, ?2)",
                params![kind_string(kind), id.canonical()],
            )
            .map_err(|error| map_sqlite("更新运行时选择", &self.data.state_db_path(), error))?;
        transaction
            .commit()
            .map_err(|error| map_sqlite("提交运行时事务", &self.data.state_db_path(), error))?;
        Ok(catalog)
    }
}

struct MachineRow {
    id: String,
    revision: i64,
    name_key: String,
    state: String,
    payload: String,
}

/// 物理列到内存行的唯一映射，缺列按损坏处理。
fn row_to_machine(row: &rusqlite::Row<'_>) -> rusqlite::Result<MachineRow> {
    Ok(MachineRow {
        id: row.get(0)?,
        revision: row.get(1)?,
        name_key: row.get(2)?,
        state: row.get(3)?,
        payload: row.get(4)?,
    })
}

/// 计数只用于诊断，不参与业务判断。
fn count(connection: &Connection, table: &str) -> Result<usize, StoreError> {
    let sql = format!("SELECT count(*) FROM {table}");
    connection
        .query_row(&sql, [], |row| row.get::<_, i64>(0))
        .map(|value| value as usize)
        .map_err(|error| StoreError::new(StoreErrorCode::Internal, error.to_string()))
}

/// 从行重建目录并校验，未知枚举按损坏处理。
fn load_catalog(connection: &Connection) -> Result<RuntimeCatalog, StoreError> {
    let mut statement = connection
        .prepare(
            "SELECT id, kind, version, build, api, channel, manifest_sha256,
                    install_rel, verified, registered_at
             FROM runtimes ORDER BY kind, version, build",
        )
        .map_err(|error| StoreError::new(StoreErrorCode::Corrupt, error.to_string()))?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, i64>(9)?,
            ))
        })
        .map_err(|error| StoreError::new(StoreErrorCode::Corrupt, error.to_string()))?;
    let mut runtimes = Vec::new();
    for row in rows {
        let row =
            row.map_err(|error| StoreError::new(StoreErrorCode::Corrupt, error.to_string()))?;
        runtimes.push(RuntimeDescriptor {
            id: RuntimeId::parse(&row.0).map_err(corrupt_runtime)?,
            kind: parse_kind(&row.1).ok_or_else(|| corrupt_runtime("未知运行时类型"))?,
            version: RuntimeVersion::parse(&row.2).map_err(corrupt_runtime)?,
            build: row.3,
            api: RuntimeApiVersion::parse(&row.4).map_err(corrupt_runtime)?,
            channel: parse_channel(&row.5).ok_or_else(|| corrupt_runtime("未知运行时渠道"))?,
            manifest_sha256: Sha256Hex::parse(&row.6).map_err(corrupt_runtime)?,
            install_rel: row.7,
            verified: row.8 != 0,
            registered_at: Timestamp::from_millis(row.9),
        });
    }
    let mut selection_statement = connection
        .prepare("SELECT kind, runtime_id FROM runtime_selection")
        .map_err(|error| StoreError::new(StoreErrorCode::Corrupt, error.to_string()))?;
    let selection = selection_statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|error| StoreError::new(StoreErrorCode::Corrupt, error.to_string()))?;
    let mut active = BTreeMap::new();
    for entry in selection {
        let (kind, id) =
            entry.map_err(|error| StoreError::new(StoreErrorCode::Corrupt, error.to_string()))?;
        active.insert(
            parse_kind(&kind).ok_or_else(|| corrupt_runtime("未知运行时选择类型"))?,
            RuntimeId::parse(&id).map_err(corrupt_runtime)?,
        );
    }
    RuntimeCatalog::from_parts(runtimes, active).map_err(corrupt_runtime)
}

/// 损坏运行时记录统一带上下文报告，不提供默认值。
fn corrupt_runtime(error: impl std::fmt::Display) -> StoreError {
    StoreError::new(StoreErrorCode::Corrupt, format!("运行时记录损坏：{error}"))
}

/// 运行时类型到持久化字符串的唯一映射。
fn kind_string(kind: RuntimeKind) -> &'static str {
    match kind {
        RuntimeKind::Stambha => "stambha",
        RuntimeKind::Qemu => "qemu",
        RuntimeKind::AppleVirtualization => "apple_virtualization",
    }
}

/// 未知运行时类型拒绝加载，避免静默降级。
fn parse_kind(value: &str) -> Option<RuntimeKind> {
    match value {
        "stambha" => Some(RuntimeKind::Stambha),
        "qemu" => Some(RuntimeKind::Qemu),
        "apple_virtualization" => Some(RuntimeKind::AppleVirtualization),
        _ => None,
    }
}

/// 发布渠道到持久化字符串的唯一映射。
fn channel_string(channel: RuntimeChannel) -> &'static str {
    match channel {
        RuntimeChannel::Alpha => "alpha",
        RuntimeChannel::Beta => "beta",
        RuntimeChannel::Stable => "stable",
        RuntimeChannel::Custom => "custom",
    }
}

/// 未知渠道拒绝加载，避免误标稳定版。
fn parse_channel(value: &str) -> Option<RuntimeChannel> {
    match value {
        "alpha" => Some(RuntimeChannel::Alpha),
        "beta" => Some(RuntimeChannel::Beta),
        "stable" => Some(RuntimeChannel::Stable),
        "custom" => Some(RuntimeChannel::Custom),
        _ => None,
    }
}

/// 事件与状态同事务写入，并立即按单机/全局上限裁剪最旧记录。
///
/// 所有事件来源（创建、配置保存、运行时登记、投影告警与活动记录）都必须走这里，
/// 不能各自执行裸 INSERT，否则任一入口都会绕过“存储有界”的承诺。调用方已在
/// `BEGIN IMMEDIATE` 写事务中，因此裁剪与插入原子提交。
fn insert_event(
    connection: &Connection,
    at: Timestamp,
    machine_id: Option<MachineId>,
    kind: &str,
    detail: &str,
) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO events (at, machine_id, kind, detail) VALUES (?1, ?2, ?3, ?4)",
        params![
            at.millis(),
            machine_id.map(MachineId::canonical),
            kind,
            detail
        ],
    )?;
    if let Some(machine_id) = machine_id {
        connection.execute(
            "DELETE FROM events
             WHERE machine_id = ?1
               AND id NOT IN (
                   SELECT id FROM events WHERE machine_id = ?1
                   ORDER BY at DESC, id DESC LIMIT ?2
               )",
            params![
                machine_id.canonical(),
                MAX_ACTIVITY_EVENTS_PER_MACHINE as i64
            ],
        )?;
    }
    connection.execute(
        "DELETE FROM events
         WHERE id NOT IN (
             SELECT id FROM events ORDER BY at DESC, id DESC LIMIT ?1
         )",
        params![MAX_ACTIVITY_EVENTS_TOTAL as i64],
    )?;
    Ok(())
}

/// Event time comes from the system clock, not the domain: audit rows are not
/// part of the deterministic state machine and do not need an injected clock.
fn now_millis() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

/// Configure per-connection pragmas. WAL is a database property, so the returned
/// mode is checked instead of assuming the request succeeded.
fn configure_connection(connection: &Connection, path: &Path) -> Result<(), StoreError> {
    set_busy_timeout(connection, path)?;
    let mode: String = connection
        .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
        .map_err(|error| map_sqlite("启用 WAL", path, error))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(StoreError::new(
            StoreErrorCode::Io,
            format!("状态数据库未能启用 WAL（当前 {mode}）"),
        )
        .with_hint("确认数据目录位于本地文件系统，且没有被其他程序占用"));
    }
    connection
        .execute_batch(
            "PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA trusted_schema = OFF;",
        )
        .map_err(|error| map_sqlite("配置数据库", path, error))?;
    Ok(())
}

/// A connection-level wait setting; safe to apply before knowing whether the file
/// belongs to TaoVM because it does not write to the database.
fn set_busy_timeout(connection: &Connection, path: &Path) -> Result<(), StoreError> {
    connection
        .busy_timeout(Duration::from_millis(5_000))
        .map_err(|error| map_sqlite("设置等待超时", path, error))?;
    Ok(())
}

/// Create the schema for a new database, or validate an existing one.
fn inspect_or_initialize(connection: &mut Connection, path: &Path) -> Result<(), StoreError> {
    let tables: i64 = connection
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
            [],
            |row| row.get(0),
        )
        .map_err(|error| map_sqlite("检查状态数据库", path, error))?;
    if tables == 0 {
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| map_sqlite("初始化状态数据库", path, error))?;
        transaction
            .execute_batch(SCHEMA)
            .map_err(|error| map_sqlite("创建状态数据库结构", path, error))?;
        transaction
            .execute(
                "INSERT OR IGNORE INTO taovm_meta (key, value) VALUES ('format_version', ?1)",
                params![SCHEMA_VERSION.to_string()],
            )
            .map_err(|error| map_sqlite("写入格式版本", path, error))?;
        transaction
            .execute(
                "INSERT OR IGNORE INTO taovm_meta (key, value) VALUES ('created_by', 'taovm')",
                [],
            )
            .map_err(|error| map_sqlite("写入创建标记", path, error))?;
        transaction
            .commit()
            .map_err(|error| map_sqlite("提交初始化", path, error))?;
        return Ok(());
    }

    let has_meta: bool = connection
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='taovm_meta'",
            [],
            |_| Ok(true),
        )
        .optional()
        .map_err(|error| map_sqlite("检查状态数据库", path, error))?
        .unwrap_or(false);
    if !has_meta {
        return Err(StoreError::new(
            StoreErrorCode::ForeignData,
            "state.db 已存在但不是 TaoVM 数据库",
        )
        .with_hint("选择新的数据目录；TaoVM 不会写入或删除其他程序的数据库"));
    }

    let version_text: Option<String> = connection
        .query_row(
            "SELECT value FROM taovm_meta WHERE key = 'format_version'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| map_sqlite("读取格式版本", path, error))?;
    let version: i64 = version_text
        .as_deref()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| StoreError::new(StoreErrorCode::Corrupt, "state.db 缺少可解析的格式版本"))?;
    if version != SCHEMA_VERSION {
        return Err(StoreError::new(
            StoreErrorCode::IncompatibleFormat,
            format!("state.db 格式版本为 {version}，当前支持 {SCHEMA_VERSION}"),
        )
        .with_hint("P04 不做真实配置迁移；请使用与当前程序匹配的数据目录"));
    }

    for table in REQUIRED_TABLES {
        let exists: bool = connection
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
                params![table],
                |_| Ok(true),
            )
            .optional()
            .map_err(|error| map_sqlite("检查数据表", path, error))?
            .unwrap_or(false);
        if !exists {
            return Err(StoreError::new(
                StoreErrorCode::Corrupt,
                format!("state.db 缺少数据表 `{table}`"),
            )
            .with_hint("保留文件并导出诊断；不要在未知状态下继续写入"));
        }
    }
    Ok(())
}

/// 打开时做快速完整性检查，损坏库不进入写入路径。
fn quick_check(connection: &Connection, path: &Path) -> Result<(), StoreError> {
    let result: String = connection
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .map_err(|error| map_sqlite("检查数据库完整性", path, error))?;
    if result != "ok" {
        return Err(StoreError::new(
            StoreErrorCode::Corrupt,
            format!("状态数据库完整性检查失败：{result}"),
        )
        .with_hint("从备份恢复数据目录；TaoVM 不会自动覆盖损坏文件"));
    }
    Ok(())
}

/// 取消错误统一构造，避免各层拼出不同分类。
fn cancelled() -> StoreError {
    StoreError::new(StoreErrorCode::Cancelled, "操作已取消，未写入任何更改")
}

/// `state.db` must be a regular file owned by TaoVM. Following a link here would
/// write the authority outside the chosen data root and bypass the directory
/// guards used for machine files.
fn reject_linked_database(path: &Path) -> Result<(), StoreError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if crate::atomic::is_link_like(&metadata) {
                return Err(StoreError::new(
                    StoreErrorCode::UnsafePath,
                    format!("`{}` 是链接或重解析点，拒绝作为状态数据库", path.display()),
                )
                .with_hint("数据目录不能通过链接指向其他位置"));
            }
            if !metadata.is_file() {
                return Err(StoreError::new(
                    StoreErrorCode::UnsafePath,
                    format!("`{}` 已存在但不是普通文件", path.display()),
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error("读取状态数据库", path, error)),
    }
}

/// 唯一/约束冲突与 I/O 错误分开处理，便于给出准确提示。
fn is_constraint(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(code, _) if code.code == SqliteCode::ConstraintViolation
    )
}

/// 活动读写失败不携带路径或 SQLite 原文；活动页错误横幅可能直接展示它。
///
/// 分类仍保留 Busy/Corrupt/IO，供界面显示稳定错误码与是否可重试；只有自由文本
/// 被替换为固定中文提示，避免数据库 I/O、权限或表损坏时泄露数据根路径。
fn map_activity_sqlite(context: &str, error: rusqlite::Error) -> StoreError {
    if let rusqlite::Error::SqliteFailure(code, _) = &error {
        match code.code {
            SqliteCode::DatabaseBusy | SqliteCode::DatabaseLocked => {
                return StoreError::new(
                    StoreErrorCode::Busy,
                    format!("{context}失败：状态数据库被占用"),
                )
                .transient()
                .with_hint("稍后重试；若持续出现，关闭其他 TaoVM 进程");
            }
            SqliteCode::NotADatabase | SqliteCode::DatabaseCorrupt => {
                return StoreError::new(
                    StoreErrorCode::Corrupt,
                    format!("{context}失败：状态数据库无法读取"),
                )
                .with_hint("保留数据目录并导出诊断；TaoVM 不会覆盖损坏文件");
            }
            _ => {}
        }
    }
    StoreError::new(StoreErrorCode::Io, format!("{context}失败"))
        .with_hint("重试；若持续失败，保留数据目录并导出诊断")
}

/// Map SQLite failures onto stable categories. Busy/locked are transient; a file
/// that is not a SQLite database is foreign, not a generic I/O failure.
fn map_sqlite(context: &str, path: &Path, error: rusqlite::Error) -> StoreError {
    if let rusqlite::Error::SqliteFailure(code, message) = &error {
        let detail = message.clone().unwrap_or_default();
        match code.code {
            SqliteCode::DatabaseBusy | SqliteCode::DatabaseLocked => {
                return StoreError::new(
                    StoreErrorCode::Busy,
                    format!("{context}：状态数据库被占用（{detail}）"),
                )
                .transient()
                .with_hint("稍后重试；若持续出现，关闭其他 TaoVM 进程");
            }
            SqliteCode::NotADatabase => {
                return StoreError::new(
                    StoreErrorCode::ForeignData,
                    format!("`{}` 不是可用的 SQLite 数据库", path.display()),
                );
            }
            _ => {}
        }
    }
    io_error(context, path, std::io::Error::other(error.to_string()))
}
