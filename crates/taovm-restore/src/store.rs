// @author kongweiguang
//!
//! P09 recovery 目录的创建、状态提交与 P08 兼容锁。
//!
//! P04 拥有 `machines/<uuid>/` 及 `.taovm-machine`、`machine.json`、`runtime.lock`；
//! 本模块只在 `machines/<uuid>/recovery/` 下写最终恢复文件，并在 prepare 期间
//! 使用机器目录下的 `recovery.prepare.lock` 与唯一暂存目录；暂存构建完成后再
//! 在按机器 OS 锁下发布。状态更新前先取得 `restore.lock` OS 锁，写入时先落状态
//! 再更新 P08 锁；锁文件失败不会让 P09 状态回退，下次打开会从状态修复锁。
//! P04 投影永远只读。

use crate::command::LaunchPhase;
use crate::error::{Error, ErrorCode, Result};
use crate::fsx::{
    ensure_regular_file, read_json, sha256_eq, sha256_file, write_json_atomic, write_json_new,
};
use crate::layout::{PREPARE_LOCK_FILE, RecoveryLayout};
use crate::p04::P04BindingRecord;
use crate::preflight::{PreflightReport, PreflightRequest};
use crate::runtime::{FIRMWARE_EFI, FIRMWARE_VARS, RuntimeIdentity};
use crate::state::{AcceleratorPolicy, InstallRecord, MediaReceipt, Stage};
use crate::time::Timestamp;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use uuid::Uuid;

/// P08 `RuntimeLock` 兼容 schema。
pub const RESTORE_LOCK_SCHEMA: u32 = 1;
/// P09 状态 schema。
pub const P09_STATE_SCHEMA: u32 = crate::state::RECORD_SCHEMA_VERSION;

/// 正常运行期间持有的 recovery OS 锁。
///
/// 为什么不复用 [`StateStore::open`]：那个入口会读取并修复 P08 锁投影，属于安装
/// 拥有的写入。正常运行只能“占用同一个 `restore.lock`”，让安装、恢复、对账与
/// 正常运行在进程间互斥，同时不修改任何安装状态文件。
///
/// 锁文件本身已由 P09 在准备阶段以 `create_empty_file_new` 建立；它缺失说明
/// recovery 不完整，不能新建一个来“看起来可用”。
pub struct RecoveryRunLock {
    _file: File,
}

impl RecoveryRunLock {
    /// 取得 recovery 的排它锁，不读写任何状态。
    pub fn acquire(machine_dir: &Path) -> Result<Self> {
        let layout = RecoveryLayout::open(machine_dir)?;
        layout.require_existing()?;
        let path = layout.os_lock_path();
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            Error::new(
                ErrorCode::StateMissing,
                format!("restore OS lock missing: {} ({error})", path.display()),
            )
            .with_remediation("prepare the recovery again; do not create a lock by hand")
        })?;
        if crate::fsx::is_link_like(&metadata) || !metadata.is_file() {
            return Err(Error::new(
                ErrorCode::P04LinkRejected,
                format!("restore OS lock is a link or non-file: {}", path.display()),
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|error| Error::io(format!("open {}", path.display()), &error))?;
        file.try_lock_exclusive().map_err(|error| {
            Error::new(
                ErrorCode::MachineBusy,
                format!(
                    "machine recovery is locked by another session: {} ({error})",
                    path.display()
                ),
            )
            .with_remediation(
                "wait for the install/restore session to finish, or stop the running machine; do not delete restore.lock",
            )
        })?;
        Ok(Self { _file: file })
    }
}

/// P08 可读取的锁文档。字段名对齐 `taovm-stambha/src/lock.rs`：
/// `schema/runtime/firmware/boot/install`，不允许 P09 自定义另一套键名。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreLockDocument {
    pub schema: u32,
    pub runtime: RestoreLockRuntime,
    pub firmware: RestoreLockFirmware,
    pub boot: RestoreLockBoot,
    pub install: Option<RestoreLockInstall>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreLockRuntime {
    pub kind: String,
    pub commit: String,
    pub full_commit: String,
    pub api: String,
    pub manifest_sha256: String,
    pub qemu_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreLockFirmware {
    pub edk2_code: String,
    pub edk2_vars: String,
    pub stambha_efi: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreLockBoot {
    pub efi_sha256: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreLockInstall {
    pub media_id: String,
    pub stage: String,
}

impl RestoreLockDocument {
    /// 从状态生成 P08 锁。没有介质时 `install=null`；P08 因此知道尚未进入安装。
    pub fn from_record(record: &InstallRecord) -> Result<Self> {
        let firmware = |relative: &str| -> Result<String> {
            record
                .runtime
                .file(relative)
                .map(|file| file.sha256.clone())
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::RuntimeFileMissing,
                        format!("runtime identity is missing {relative}"),
                    )
                })
        };
        let boot = firmware(FIRMWARE_EFI)?;
        let install = record.media.as_ref().map(|_| RestoreLockInstall {
            media_id: record.machine_id.hyphenated().to_string(),
            stage: record.stage.as_str().to_string(),
        });
        Ok(Self {
            schema: RESTORE_LOCK_SCHEMA,
            runtime: RestoreLockRuntime {
                kind: record.runtime.kind.clone(),
                commit: record.runtime.commit.clone(),
                full_commit: record.runtime.full_commit.clone().unwrap_or_default(),
                api: record.runtime.api.clone(),
                manifest_sha256: record.runtime.manifest_sha256.clone(),
                qemu_version: record.runtime.qemu_version.clone().unwrap_or_default(),
            },
            firmware: RestoreLockFirmware {
                edk2_code: firmware("firmware/edk2-code.fd")?,
                edk2_vars: firmware(FIRMWARE_VARS)?,
                stambha_efi: boot.clone(),
            },
            boot: RestoreLockBoot {
                efi_sha256: boot,
                source: "runtime".to_string(),
            },
            install,
        })
    }
}

/// 已准备机器。持有 recovery OS 锁。
#[derive(Debug)]
pub struct PreparedMachine {
    pub store: StateStore,
    pub record: InstallRecord,
}

/// Per-machine prepare mutex. The file is created once with O_EXCL and then
/// reused; it is never deleted, so deleting a recovery tree cannot destroy the
/// lock identity. The OS releases the lock on process exit.
struct PrepareLock {
    _file: File,
}

impl PrepareLock {
    /// Acquire the stable per-machine lock before any directory check, marker or
    /// deletion. A stale file is opened, not recreated; a live owner fails with
    /// `MachineBusy`.
    fn acquire(path: &Path) -> Result<Self> {
        let parent = path
            .parent()
            .ok_or_else(|| Error::new(ErrorCode::InvalidPath, "prepare lock has no parent"))?;
        let parent_meta = std::fs::symlink_metadata(parent)
            .map_err(|error| Error::io(format!("stat {}", parent.display()), &error))?;
        if crate::fsx::is_link_like(&parent_meta) || !parent_meta.is_dir() {
            return Err(Error::new(
                ErrorCode::P04LinkRejected,
                format!(
                    "machine directory is a link or non-directory: {}",
                    parent.display()
                ),
            ));
        }
        let file = match std::fs::symlink_metadata(path) {
            Ok(metadata) => {
                if crate::fsx::is_link_like(&metadata) || !metadata.is_file() {
                    return Err(Error::new(
                        ErrorCode::P04LinkRejected,
                        format!("prepare lock is a link or non-file: {}", path.display()),
                    ));
                }
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                    .map_err(|error| Error::io(format!("open {}", path.display()), &error))?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(path)
                {
                    Ok(file) => file,
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open(path)
                            .map_err(|error| {
                                Error::io(format!("open {}", path.display()), &error)
                            })?
                    }
                    Err(error) => {
                        return Err(Error::io(format!("create {}", path.display()), &error));
                    }
                }
            }
            Err(error) => return Err(Error::io(format!("stat {}", path.display()), &error)),
        };
        file.try_lock_exclusive().map_err(|error| {
            Error::new(
                ErrorCode::MachineBusy,
                format!("another recovery prepare holds {}: {error}", path.display()),
            )
            .with_remediation(
                "wait for the other prepare to finish; do not delete its lock or recovery",
            )
        })?;
        Ok(Self { _file: file })
    }
}

/// P09 恢复状态存储。打开时取得 `recovery/restore.lock` 排它锁。
#[derive(Debug)]
pub struct StateStore {
    layout: RecoveryLayout,
    lock_file: File,
    access: StoreAccess,
}

/// 安装执行始终核对准备快照。对账在 Ready 后使用持久化的机器身份。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoreAccess {
    Install,
    Reconcile,
}

impl StateStore {
    /// 首次接入 P04 机器：P04 标记/投影必须匹配，机器必须无任务且 recovery 不存在。
    /// 只创建 recovery/ 与其中 P09 文件；绝不写 P04 根投影。
    pub fn prepare(
        report: &PreflightReport,
        request: &PreflightRequest,
    ) -> Result<PreparedMachine> {
        Self::prepare_with_accelerator_policy(report, request, AcceleratorPolicy::Whpx)
    }

    /// 与 `prepare` 相同，但把显式加速器兼容策略写入新状态；现有 WHPX 调用方
    /// 继续走 `prepare`，不会因增加 TCG 验收路径改变默认行为。
    pub fn prepare_with_accelerator_policy(
        report: &PreflightReport,
        request: &PreflightRequest,
        accelerator_policy: AcceleratorPolicy,
    ) -> Result<PreparedMachine> {
        let request = request.normalized()?;
        // A cheap marker check before creating the coordination file prevents the
        // lock from being written into an arbitrary directory. The full P04
        // marker/projection verification happens after the lock is held.
        let marker = request.machine_dir.join(crate::p04::P04_MARKER_FILE);
        let marker_meta = std::fs::symlink_metadata(&marker).map_err(|error| {
            Error::new(
                ErrorCode::P04MarkerMissing,
                format!("P04 marker is missing: {} ({error})", marker.display()),
            )
        })?;
        if crate::fsx::is_link_like(&marker_meta) || !marker_meta.is_file() {
            return Err(Error::new(
                ErrorCode::P04MarkerMissing,
                format!("P04 marker is a link or non-file: {}", marker.display()),
            ));
        }
        // Acquire the stable per-machine lock before the first directory check,
        // any deletion or any staging write. The file is never deleted.
        let _prepare_lock = PrepareLock::acquire(&request.machine_dir.join(PREPARE_LOCK_FILE))?;
        let layout = RecoveryLayout::open(&request.machine_dir)?;
        if report.machine_id != layout.machine_id() || report.p04.machine_id != layout.machine_id()
        {
            return Err(Error::new(
                ErrorCode::P04MachineMismatch,
                "preflight report machine id does not match P04 directory",
            ));
        }
        layout.p04().verify_unchanged(&report.p04)?;
        if !report.gates.prepare_allowed {
            return Err(Error::new(
                ErrorCode::InvalidInput,
                "preflight gates do not allow preparation",
            )
            .with_remediation("resolve every PF-* failure and rerun preflight"));
        }
        if report.gates.digest_recheck_required {
            return Err(Error::new(
                ErrorCode::IpswHashMismatch,
                "preflight did not verify the actual IPSW content digest",
            )
            .with_remediation(
                "stream the IPSW again, compare the actual SHA-256 with the catalog binding, and rerun preflight with that value before creating recovery",
            ));
        }
        if report
            .image
            .as_ref()
            .and_then(|image| image.verified_content_sha256.as_ref())
            .is_none()
        {
            return Err(Error::new(
                ErrorCode::IpswHashMismatch,
                "preflight image has no caller-verified content digest",
            )
            .with_remediation("recompute and supply the actual IPSW SHA-256 before prepare"));
        }
        // No partial cleanup: an arbitrary or crashed directory is never
        // deleted or guessed to be ours. A fresh attempt uses its own staging
        // directory and never removes the published `recovery/`.
        layout.require_fresh()?;
        let runtime = report.runtime.clone().ok_or_else(|| {
            Error::new(
                ErrorCode::RuntimeManifestMissing,
                "preflight report has no verified runtime",
            )
        })?;
        let image = report.image.clone().ok_or_else(|| {
            Error::new(
                ErrorCode::IpswMissing,
                "preflight report has no verified IPSW",
            )
        })?;

        let staging = RecoveryLayout::staging(layout.p04())?;
        let staging_root = staging.recovery_dir().to_path_buf();
        let staging_state = staging.state_path();
        let staging_root_for_publish = staging_root.clone();
        staging.create_staging_root()?;
        let published = Rc::new(Cell::new(false));
        let published_flag = published.clone();
        let result = (move || -> Result<PreparedMachine> {
            staging.create_children()?;
            copy_firmware_vars(&staging, &request.runtime_dir, &runtime)?;
            create_empty_logs(&staging)?;
            // The lock file is created in staging but only opened for locking
            // after the directory is published, so rename has no open handle.
            create_empty_file_new(&staging.os_lock_path())?;

            let now = Timestamp::now();
            let mut record = InstallRecord::new(
                layout.machine_id(),
                report.p04.display_name.clone(),
                now,
                report.source_paths(&request),
                runtime,
                image,
                report.resource_plan(&request),
                report.p04.clone(),
            );
            record.accelerator_policy = accelerator_policy;
            let lock = RestoreLockDocument::from_record(&record)?;
            write_json_new(&staging.state_path(), &record)?;
            write_json_new(&staging.restore_lock_path(), &lock)?;
            if layout.recovery_dir().exists() {
                return Err(Error::new(
                    ErrorCode::P04RecoveryExists,
                    format!(
                        "recovery directory appeared before publish: {}",
                        layout.recovery_dir().display()
                    ),
                )
                .with_remediation(
                    "do not delete or replace it; inspect the existing recovery and retry without overwriting",
                ));
            }
            std::fs::rename(&staging_root_for_publish, layout.recovery_dir()).map_err(|error| {
                Error::io(
                    format!(
                        "publish {} -> {}",
                        staging_root_for_publish.display(),
                        layout.recovery_dir().display()
                    ),
                    &error,
                )
                .with_remediation(
                    "keep the existing recovery and staging directories; do not delete unknown paths",
                )
            })?;
            published_flag.set(true);
            let lock_file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(layout.os_lock_path())
                .map_err(|error| {
                    Error::io(format!("open {}", layout.os_lock_path().display()), &error)
                })?;
            lock_file.try_lock_exclusive().map_err(|error| {
                Error::new(
                    ErrorCode::MachineBusy,
                    format!("cannot lock {}: {error}", layout.os_lock_path().display()),
                )
                .with_remediation(
                    "recovery was published; inspect it instead of deleting or replacing the lock",
                )
            })?;
            Ok(PreparedMachine {
                store: Self {
                    layout,
                    lock_file,
                    access: StoreAccess::Install,
                },
                record,
            })
        })();
        match result {
            Ok(prepared) => Ok(prepared),
            Err(mut error) => {
                if !published.get() {
                    // Delete only this attempt's unique staging directory, and
                    // only while we still hold the prepare lock and no state was
                    // written. Unknown directories and anything replaced by a
                    // link are left untouched.
                    if !staging_state.is_file() {
                        let safe_to_delete = std::fs::symlink_metadata(&staging_root)
                            .ok()
                            .is_some_and(|metadata| {
                                !crate::fsx::is_link_like(&metadata) && metadata.is_dir()
                            });
                        if safe_to_delete {
                            match std::fs::remove_dir_all(&staging_root) {
                                Ok(()) => {}
                                Err(cleanup) => {
                                    error.diagnostic.remediation = Some(format!(
                                        "准备失败且清理本次暂存目录未完成：{cleanup}。请人工确认 {}",
                                        staging_root.display()
                                    ));
                                }
                            }
                        } else {
                            error.diagnostic.remediation = Some(format!(
                                "暂存目录已被替换为链接/未知条目；保留现场，不递归删除 {}",
                                staging_root.display()
                            ));
                        }
                    }
                } else {
                    error.diagnostic.remediation = Some(
                        "recovery 已发布但后续步骤失败；不要删除或替换它，先检查 restore.lock 与恢复状态"
                            .to_owned(),
                    );
                }
                Err(error)
            }
        }
    }

    /// 打开已有 recovery。先核对 P04 目录/标记/投影，再取得 OS 锁、读状态、修复
    /// P08 锁投影；任一身份不符或链接都拒绝，不自动重建。
    pub fn open(machine_dir: &Path) -> Result<Self> {
        Self::open_with_access(machine_dir, StoreAccess::Install)
    }

    /// 对账使用同一把排它锁。在 Ready 之后，合法配置修订不影响退出事实的回读与结算。
    pub(crate) fn open_for_reconciliation(machine_dir: &Path) -> Result<Self> {
        Self::open_with_access(machine_dir, StoreAccess::Reconcile)
    }

    /// 核对路径、锁和状态后读取或修复已存在的 P08 锁投影。
    fn open_with_access(machine_dir: &Path, access: StoreAccess) -> Result<Self> {
        let layout = RecoveryLayout::open(machine_dir)?;
        layout.require_existing()?;
        let lock_path = layout.os_lock_path();
        match std::fs::symlink_metadata(&lock_path) {
            Ok(metadata) => {
                if crate::fsx::is_link_like(&metadata) || !metadata.is_file() {
                    return Err(Error::new(
                        ErrorCode::P04LinkRejected,
                        format!(
                            "restore OS lock is a link or non-file: {}",
                            lock_path.display()
                        ),
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::new(
                    ErrorCode::StateMissing,
                    format!("restore OS lock missing: {}", lock_path.display()),
                ));
            }
            Err(error) => return Err(Error::io(format!("stat {}", lock_path.display()), &error)),
        }
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|e| Error::io(format!("open {}", lock_path.display()), &e))?;
        lock_file.try_lock_exclusive().map_err(|e| {
            Error::new(
                ErrorCode::MachineBusy,
                format!("machine recovery is locked by another process: {e}"),
            )
        })?;
        let store = Self {
            layout,
            lock_file,
            access,
        };
        let record = store.load()?;
        store.ensure_restore_lock(&record)?;
        Ok(store)
    }

    /// 按打开时的用途核对状态与 P04 身份。读取本身不写盘。
    pub fn load(&self) -> Result<InstallRecord> {
        let record: InstallRecord = read_json(&self.layout.state_path(), 8 * 1024 * 1024)?;
        self.verify_identity(&record)?;
        record.validate()?;
        Ok(record)
    }

    /// 提交前复核状态修订与机器绑定。Ready 对账留在终态。
    /// 先原子写状态，再更新 P08 兼容锁，后续打开可从权威状态修复锁文件。
    pub fn commit(
        &mut self,
        next: &InstallRecord,
        expected_revision: u64,
        now: Timestamp,
    ) -> Result<InstallRecord> {
        let current = self.load()?;
        if current.revision != expected_revision {
            return Err(Error::new(
                ErrorCode::StateConflict,
                format!(
                    "state revision {} does not match expected {}",
                    current.revision, expected_revision
                ),
            )
            .with_remediation("reopen the machine and re-evaluate the next action"));
        }
        if next.machine_id != current.machine_id {
            return Err(Error::new(
                ErrorCode::StateIdentityMismatch,
                "refusing to commit state for another machine",
            ));
        }
        if next.p04 != current.p04 {
            return Err(Error::new(
                ErrorCode::StateConflict,
                "P04 identity snapshot must not change during P09 commit",
            ));
        }
        if self.access == StoreAccess::Reconcile
            && current.stage == Stage::Ready
            && next.stage != Stage::Ready
        {
            return Err(Error::new(
                ErrorCode::StageTransitionInvalid,
                "process reconciliation cannot leave the Ready stage",
            ));
        }
        let mut published = next.clone();
        published.revision = current.revision + 1;
        published.updated_at = now;
        published.validate()?;
        write_json_atomic(&self.layout.state_path(), &published)?;
        let lock = RestoreLockDocument::from_record(&published)?;
        write_json_atomic(&self.layout.restore_lock_path(), &lock)?;
        Ok(published)
    }

    /// 追加结构化事件；失败不改变已提交状态。
    pub fn append_event(&mut self, event: &OrchestratorEvent) -> Result<()> {
        let path = self.layout.orchestrator_log();
        let mut file = OpenOptions::new()
            .append(true)
            .create(false)
            .open(&path)
            .map_err(|e| Error::io(format!("open {}", path.display()), &e))?;
        serde_json::to_writer(&mut file, event)
            .map_err(|e| Error::new(ErrorCode::Json, format!("serialize event: {e}")))?;
        file.write_all(b"\n")
            .map_err(|e| Error::io(format!("append {}", path.display()), &e))?;
        Ok(())
    }

    /// 布局。
    pub fn layout(&self) -> &RecoveryLayout {
        &self.layout
    }

    /// 安装执行核对完整快照。对账回读 Ready 时需保留状态所属的机器和目录身份。
    fn verify_identity(&self, record: &InstallRecord) -> Result<()> {
        if self.access == StoreAccess::Reconcile && record.stage == Stage::Ready {
            return verify_ready_identity(&self.layout, record);
        }
        if record.machine_id != self.layout.machine_id() {
            return Err(Error::new(
                ErrorCode::StateIdentityMismatch,
                format!(
                    "state machine id {} does not match P04 directory {}",
                    record.machine_id,
                    self.layout.machine_id()
                ),
            ));
        }
        self.layout.p04().verify_unchanged(&record.p04)
    }

    /// 修复 P08 锁投影；只允许普通文件，链接/目录拒绝覆盖。
    fn ensure_restore_lock(&self, record: &InstallRecord) -> Result<()> {
        let expected = RestoreLockDocument::from_record(record)?;
        let path = self.layout.restore_lock_path();
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if crate::fsx::is_link_like(&metadata) || !metadata.is_file() {
                    return Err(Error::new(
                        ErrorCode::P04LinkRejected,
                        format!("restore lock is a link or non-file: {}", path.display()),
                    ));
                }
                let existing: RestoreLockDocument = read_json(&path, 64 * 1024)?;
                if existing != expected {
                    write_json_atomic(&path, &expected)?;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                write_json_new(&path, &expected)?;
            }
            Err(error) => return Err(Error::io(format!("stat {}", path.display()), &error)),
        }
        Ok(())
    }
}

impl Drop for StateStore {
    /// 显式解锁，便于同进程重开；崩溃时操作系统自动释放。
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.lock_file);
    }
}

/// 结构化阶段事件；不写串口原文。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrchestratorEvent {
    pub at: Timestamp,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<Stage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<Stage>,
    pub detail: String,
}

impl OrchestratorEvent {
    /// 构造事件；detail 必须是简短诊断，不含凭据/整段串口。
    pub fn new(
        at: Timestamp,
        action: impl Into<String>,
        from: Option<Stage>,
        to: Option<Stage>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            at,
            action: action.into(),
            from,
            to,
            detail: detail.into(),
        }
    }
}

/// 复制运行时 `edk2-vars.fd` 到 recovery/firmware，绝不写回运行时。
fn copy_firmware_vars(
    layout: &RecoveryLayout,
    runtime_dir: &Path,
    runtime: &RuntimeIdentity,
) -> Result<()> {
    let source = runtime_dir.join(FIRMWARE_VARS);
    let expected = runtime.file(FIRMWARE_VARS).ok_or_else(|| {
        Error::new(
            ErrorCode::RuntimeFileMissing,
            "runtime identity is missing firmware/edk2-vars.fd",
        )
    })?;
    ensure_regular_file(&source, "runtime edk2-vars.fd")?;
    let source_digest = sha256_file(&source, None)?;
    if !sha256_eq(&source_digest.sha256, &expected.sha256) {
        return Err(Error::new(
            ErrorCode::RuntimeHashMismatch,
            "runtime edk2-vars.fd changed after preflight",
        ));
    }
    let destination = layout.firmware_vars();
    let mut src =
        File::open(&source).map_err(|e| Error::io(format!("open {}", source.display()), &e))?;
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&destination)
        .map_err(|e| Error::io(format!("create {}", destination.display()), &e))?;
    std::io::copy(&mut src, &mut dst)
        .map_err(|e| Error::io(format!("copy {}", destination.display()), &e))?;
    dst.sync_all()
        .map_err(|e| Error::io(format!("sync {}", destination.display()), &e))?;
    let copied = sha256_file(&destination, None)?;
    if !sha256_eq(&copied.sha256, &expected.sha256) {
        return Err(Error::new(
            ErrorCode::RuntimeHashMismatch,
            "copied edk2-vars.fd does not match runtime manifest",
        ));
    }
    Ok(())
}

/// 创建固定日志文件；全部 create_new，任何已存在文件都拒绝。
fn create_empty_logs(layout: &RecoveryLayout) -> Result<()> {
    let mut paths = vec![
        layout.serial_log(),
        layout.qemu_log(),
        layout.media_stdout_log(),
        layout.media_stderr_log(),
        layout.orchestrator_log(),
    ];
    for phase in [
        LaunchPhase::Restore,
        LaunchPhase::FirstBoot,
        LaunchPhase::SetupAssistant,
    ] {
        paths.push(
            layout
                .recovery_dir()
                .join(format!("boot-plan.{}.stderr.log", phase.as_str())),
        );
    }
    for path in paths {
        create_empty_file_new(&path)?;
    }
    Ok(())
}

/// 新建空文件，不截断。
fn create_empty_file_new(path: &Path) -> Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map(|_| ())
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                Error::new(
                    ErrorCode::PathConflict,
                    format!("refusing to truncate existing file {}", path.display()),
                )
            } else {
                Error::io(format!("create {}", path.display()), &e)
            }
        })
}

/// 只读读取 P08 锁。
pub fn read_restore_lock(machine_dir: &Path) -> Result<RestoreLockDocument> {
    let layout = RecoveryLayout::open(machine_dir)?;
    read_json(&layout.restore_lock_path(), 64 * 1024)
}

/// 严格读取状态与准备时的 P04 投影，用于需要核对历史快照的调用方。
pub fn read_record(machine_dir: &Path) -> Result<InstallRecord> {
    let layout = RecoveryLayout::open(machine_dir)?;
    layout.require_existing()?;
    let record: InstallRecord = read_json(&layout.state_path(), 8 * 1024 * 1024)?;
    if record.machine_id != layout.machine_id() {
        return Err(Error::new(
            ErrorCode::StateIdentityMismatch,
            format!(
                "state machine id {} does not match P04 directory {}",
                record.machine_id,
                layout.machine_id()
            ),
        ));
    }
    layout.p04().verify_unchanged(&record.p04)?;
    record.validate()?;
    Ok(record)
}

/// 读取安装回执；供只读 verify-media。
pub fn read_media_receipt(
    machine_dir: &Path,
    expected_build: &str,
    dev: bool,
) -> Result<MediaReceipt> {
    let layout = RecoveryLayout::open(machine_dir)?;
    MediaReceipt::load_and_validate(&layout.install_dir(), expected_build, dev, Timestamp::now())
}

/// 只读读取已准备的恢复状态；`recovery/` 尚不存在时返回 `None`。
///
/// 重新打开工作台时需要显示“已有恢复准备”的模式与阶段，而不是只报“已存在”。
/// 本函数不取得 OS 锁、不写回任何文件，也不修复不完整的目录：链接或非目录仍是
/// 拒绝，状态损坏仍是错误，由上层提示用户人工检查。
///
/// 返回的 [`InstallRecord`] 已经过 P04 身份与投影一致性核对，可直接把
/// `resources.development_restore` 与 `stage` 用于只读展示。
///
/// This is the *strict* read used by execution paths: any revision, marker or
/// projection change is an error. The overview uses [`read_prepared_state`] for
/// display-only status and must not use that classification to authorize a
/// launch.
pub fn read_prepared_record(machine_dir: &Path) -> Result<Option<InstallRecord>> {
    let layout = RecoveryLayout::open(machine_dir)?;
    match std::fs::symlink_metadata(layout.recovery_dir()) {
        Ok(metadata) => {
            if crate::fsx::is_link_like(&metadata) || !metadata.is_dir() {
                return Err(Error::new(
                    ErrorCode::P04LinkRejected,
                    format!(
                        "P09 recovery path is a link or non-directory: {}",
                        layout.recovery_dir().display()
                    ),
                ));
            }
            layout.require_existing()?;
            read_record(machine_dir).map(Some)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::io(
            format!("stat {}", layout.recovery_dir().display()),
            &error,
        )),
    }
}

/// One launch-relevant difference between an unfinished installation snapshot
/// and the current P04 projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreparedChange {
    MachineId,
    Marker,
    Resources,
    Guest,
    Image,
    Operations,
    /// Revision or projection bytes changed without a matching name change. The
    /// change may be a runtime/config edit rather than a rename, so it is treated
    /// as launch-relevant and execution stays prohibited.
    Projection,
}

impl PreparedChange {
    /// Stable key for the manager's user-facing mapping; not a display string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MachineId => "machine_id",
            Self::Marker => "marker",
            Self::Resources => "resources",
            Self::Guest => "guest",
            Self::Image => "image",
            Self::Operations => "operations",
            Self::Projection => "projection",
        }
    }
}

/// Display-only classification of a persisted preparation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreparedProjection {
    /// The unfinished snapshot still matches, or the installed record passed
    /// the Ready identity check and no longer depends on preparation revisions.
    Current,
    /// Only the display name/revision/projection bytes changed. The launch
    /// fields are equal, so the old preparation can still be shown, but the
    /// strict execution path refuses it until the change is reviewed.
    DisplayOnly {
        display_name_changed: bool,
        revision_changed: bool,
        projection_changed: bool,
    },
    /// A launch-relevant field differs. Display is still allowed so the user can
    /// see the persisted mode/stage, but execution must stay blocked.
    Blocked(Vec<PreparedChange>),
}

/// Result of the display-only P09 state read.
#[derive(Debug, Clone)]
pub struct PreparedStateRead {
    pub record: InstallRecord,
    pub projection: PreparedProjection,
}

/// Ready 状态归属由目录、当前 P04 绑定和历史标记确认。后续保存的端口等配置
/// 可以推进当前投影，历史安装证据仍绑定同一台机器。
fn verify_ready_identity(layout: &RecoveryLayout, record: &InstallRecord) -> Result<()> {
    let current = &layout.p04().record;
    if record.machine_id != current.machine_id || record.p04.machine_id != current.machine_id {
        return Err(Error::new(
            ErrorCode::P04MachineMismatch,
            "Ready state or its P04 snapshot belongs to another machine",
        ));
    }
    if !sha256_eq(&record.p04.marker_sha256, &current.marker_sha256) {
        return Err(Error::new(
            ErrorCode::P04MarkerInvalid,
            "P04 machine marker no longer matches the installed state",
        ));
    }
    Ok(())
}

/// Read an existing recovery for *display only*, classifying projection changes
/// instead of rejecting the whole card.
///
/// Why this is separate from [`read_prepared_record`]: a machine rename advances
/// the P04 revision and rewrites `machine.json`, so the strict reader necessarily
/// rejects the old preparation. The overview still needs to show the persisted
/// mode and stage. This function therefore validates the state identity and
/// record schema, then compares the stored P04 snapshot with the current one:
///
/// * name/revision/projection-only changes are reported as [`PreparedProjection::DisplayOnly`];
/// * resource, guest, image, marker, machine-id or task changes are reported as
///   [`PreparedProjection::Blocked`] with every affected item.
///
/// Ready records retain their completed status when the current P04 configuration
/// changes. The recovery path and machine identity still have to match. This reader
/// is read-only. Installation execution opens the store with strict validation.
pub fn read_prepared_state(machine_dir: &Path) -> Result<Option<PreparedStateRead>> {
    let layout = RecoveryLayout::open(machine_dir)?;
    match std::fs::symlink_metadata(layout.recovery_dir()) {
        Ok(metadata) => {
            if crate::fsx::is_link_like(&metadata) || !metadata.is_dir() {
                return Err(Error::new(
                    ErrorCode::P04LinkRejected,
                    format!(
                        "P09 recovery path is a link or non-directory: {}",
                        layout.recovery_dir().display()
                    ),
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(Error::io(
                format!("stat {}", layout.recovery_dir().display()),
                &error,
            ));
        }
    }
    layout.require_existing()?;
    let record: InstallRecord = read_json(&layout.state_path(), 8 * 1024 * 1024)?;
    if record.stage == Stage::Ready {
        verify_ready_identity(&layout, &record)?;
        record.validate()?;
        return Ok(Some(PreparedStateRead {
            record,
            projection: PreparedProjection::Current,
        }));
    }
    if record.machine_id != layout.machine_id() {
        return Err(Error::new(
            ErrorCode::StateIdentityMismatch,
            format!(
                "state machine id {} does not match P04 directory {}",
                record.machine_id,
                layout.machine_id()
            ),
        ));
    }
    record.validate()?;
    let projection = classify_prepared_projection(&record.p04, &layout.p04().record);
    Ok(Some(PreparedStateRead { record, projection }))
}

/// Compare only the facts that determine whether the old preparation still
/// describes the current machine.
///
/// The comparison is deliberately asymmetric: unknown/newly added P04 config
/// fields can only change `projection_sha256`, which is classified as a display
/// change and never authorizes execution. Launch-relevant fields are compared
/// explicitly so the card can name them.
fn classify_prepared_projection(
    stored: &P04BindingRecord,
    current: &P04BindingRecord,
) -> PreparedProjection {
    let mut blocked = Vec::new();
    if stored.machine_id != current.machine_id {
        blocked.push(PreparedChange::MachineId);
    }
    if stored.marker_sha256 != current.marker_sha256 {
        blocked.push(PreparedChange::Marker);
    }
    if stored.cpus != current.cpus
        || stored.memory_mib != current.memory_mib
        || stored.disk_gib != current.disk_gib
    {
        blocked.push(PreparedChange::Resources);
    }
    if stored.guest_family != current.guest_family || stored.guest_arch != current.guest_arch {
        blocked.push(PreparedChange::Guest);
    }
    if stored.image != current.image {
        blocked.push(PreparedChange::Image);
    }
    if stored.operations_empty != current.operations_empty || !current.operations_empty {
        blocked.push(PreparedChange::Operations);
    }
    if !blocked.is_empty() {
        return PreparedProjection::Blocked(blocked);
    }
    let display_name_changed = stored.display_name != current.display_name;
    let revision_changed = stored.revision != current.revision;
    let projection_changed = stored.projection_sha256 != current.projection_sha256;
    if display_name_changed {
        // A rename also advances the revision and rewrites the projection. It is
        // the only change we can show as non-blocking; execution is still refused
        // by the strict reader.
        PreparedProjection::DisplayOnly {
            display_name_changed,
            revision_changed,
            projection_changed,
        }
    } else if revision_changed || projection_changed {
        // Without a name change, a revision/projection difference may be a
        // runtime or config edit. It affects launch eligibility, so prohibit
        // execution rather than treating it as a harmless rename.
        PreparedProjection::Blocked(vec![PreparedChange::Projection])
    } else {
        PreparedProjection::Current
    }
}

/// 状态路径，避免调用方拼字符串。
pub fn state_path(machine_dir: &Path) -> PathBuf {
    machine_dir.join("recovery").join("restore-state.json")
}

/// 锁路径，避免调用方拼字符串。
pub fn restore_lock_path(machine_dir: &Path) -> PathBuf {
    machine_dir.join("recovery").join("restore-lock.json")
}

/// 机器 UUID 字符串，仅用于测试/诊断。
pub fn machine_id_text(machine_dir: &Path) -> Option<String> {
    machine_dir
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| Uuid::parse_str(name).ok())
        .map(|id| id.hyphenated().to_string())
}
