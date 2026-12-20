// @author kongweiguang

//! P21h 停机快照就地恢复：确认绑定、停机/锁/任务排他、空间预检、全量校验、
//! 可回退事务与旧盘保留。
//!
//! 为什么恢复单独落在装配层的一层事务实现里：它同时需要读取快照清单、P04 机器
//! 修订、P09 安装记录/介质回执、两把 OS 锁与真实文件系统，并且必须在覆盖任何
//! 现存盘之前完成全量校验与空间预检。应用层只保留请求/报告/状态与同进程单飞，
//! 沿用快照创建/克隆已经确定的边界。
//!
//! 安全约束：
//! - 只有本机用户在工作台确认（`confirmed=true`）且机/盘/快照/修订绑定逐项吻合
//!   才继续；控制通道不暴露恢复入口。
//! - 系统盘必须停机、安装 Ready、无未确认进程、持有机器 OS 锁与 recovery 锁；
//!   恢复通过管理器运行登记表与快照/克隆/安装/启动互斥。
//! - 写任何现存文件前先做只读全量校验（盘、引导卷、固件模板、NVRAM、显式校验
//!   记录与整份清单摘要）并按最坏逻辑尺寸做空间预检；被拒绝时不创建事务目录。
//! - 所有新内容先复制到不可预测的独立暂存文件并完整复核，再以“旧文件移入备份
//!   目录 → 新文件改名到位 → 重建硬链接身份”的持久事务提交。提交中失败/断电
//!   重开时按日志回退到旧系统盘/旧启动链；旧盘备份保留在备份目录，可由用户找回。
//! - 不跟随链接/重解析点，拒绝快照文件与现存盘/固件/NVRAM/引导文件是同一文件
//!   对象；不删除用户文件，日志/报告不含宿主绝对路径。

use super::copy::{self, CopyLimits};
use super::manifest::{self, SnapshotLayout, SnapshotManifest};
use super::{
    HeldLocks, SnapshotStore, ensure_path_chain_no_links, ensure_real_dir, latest_verification,
    read_manifest, sync_directory, truncate_issue_text,
};
use crate::{ServiceError, ServiceErrorCode};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::path::{Path, PathBuf};
use taovm_application::{
    CancelToken, MachineOperationLock, SNAPSHOT_SCHEMA_VERSION, SnapshotObserver, SnapshotPhase,
    SnapshotProgress, SnapshotRestoreReport, SnapshotRestoreRequest, SnapshotRestoreState,
    SnapshotRestoreStatus, SnapshotState,
};
use taovm_domain::{MachineId, SnapshotId, Timestamp};
use taovm_restore::layout::RecoveryLayout;

/// 恢复事务根目录（相对机器目录的 `recovery/`）。
const RESTORE_ROOT: &str = "snapshot-restore";
/// 活动/最近一次事务日志文件名。
const JOURNAL_FILE: &str = "journal.json";
/// 暂存根目录。
const STAGING_DIR: &str = "staging";
/// 旧盘/旧启动链备份根目录。
const BACKUPS_DIR: &str = "backups";
/// 已完成/已回退日志归档目录；保留旧备份的可追溯映射。
const HISTORY_DIR: &str = "history";
/// 提交前旧目标元数据快照目录；用于备份缺失时拒绝把新盘当旧盘。
const PRECOMMIT_DIR: &str = "precommit";
/// 事务日志 schema。
const RESTORE_SCHEMA: u32 = 1;
/// 固定系统盘名（P09 介质回执只接受这个名字）。
const SYSTEM_DISK: &str = "system.raw";
/// 固定系统盘身份硬链接名。
const SYSTEM_DISK_ID: &str = "system.raw.taovm-id";
/// 固定引导卷目录名（P09 介质回执只接受这个名字）。
const BOOT_VOLUME: &str = "installed-boot";
/// 每机固件变量模板名。
const FIRMWARE_NAME: &str = "edk2-vars.fd";
/// 真实 NVRAM 名与身份硬链接名。
const NVRAM_NAME: &str = "uefi-vars.fd";
const NVRAM_ID: &str = "uefi-vars.fd.taovm-id";
/// 引导卷必须存在的启动配置（用于确认恢复后的启动链完整）。
const STELA_CFG: &str = "EFI/stela/stela.cfg";

/// 恢复事务阶段；持久化在 `journal.json`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum RestoreJournalPhase {
    /// 正在复制/校验暂存内容；现存盘未改动。
    Staging,
    /// 暂存内容已全部复核；等待提交。
    Staged,
    /// 已开始替换现存文件；失败/断电后必须回退。
    Committing,
    /// 已提交并复核；旧盘备份保留。
    Committed,
    /// 正在回退。
    RollingBack,
    /// 已安全回退到原系统盘。
    RolledBack,
    /// 写盘前失败/取消；现存盘未改动。
    Failed,
}

impl RestoreJournalPhase {
    /// 对应到应用层状态（界面/控制只读）。
    fn state(self) -> SnapshotRestoreState {
        match self {
            Self::Staging => SnapshotRestoreState::Staging,
            Self::Staged => SnapshotRestoreState::Staged,
            Self::Committing => SnapshotRestoreState::Committing,
            Self::Committed => SnapshotRestoreState::Committed,
            Self::RollingBack => SnapshotRestoreState::RollingBack,
            Self::RolledBack => SnapshotRestoreState::RolledBack,
            Self::Failed => SnapshotRestoreState::Failed,
        }
    }

    /// 终态才允许归档后开始新事务/放行启动。
    fn is_terminal(self) -> bool {
        matches!(self, Self::Committed | Self::RolledBack | Self::Failed)
    }
}

/// 持久恢复事务日志。
///
/// 所有路径都是机器目录内的相对路径（`/` 分隔），不含宿主绝对路径。布尔字段记录
/// 提交前现存文件是否存在，使回退在“旧文件本来缺失/旧 NVRAM 无身份链接”的现场
/// 也能精确恢复，而不是猜测。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct RestoreJournal {
    pub(super) schema: u32,
    pub(super) txid: String,
    pub(super) machine_id: MachineId,
    pub(super) snapshot_id: SnapshotId,
    pub(super) snapshot_label: String,
    pub(super) machine_revision: u64,
    pub(super) manifest_sha256: String,
    pub(super) disk_sha256: String,
    pub(super) disk_bytes: u64,
    pub(super) boot_bytes: u64,
    pub(super) firmware_bytes: u64,
    pub(super) nvram_bytes: u64,
    pub(super) target_disk_relative: String,
    pub(super) target_disk_identity_relative: String,
    pub(super) target_boot_relative: String,
    pub(super) target_firmware_relative: String,
    pub(super) target_nvram_relative: String,
    pub(super) target_nvram_identity_relative: String,
    pub(super) target_disk_existed: bool,
    pub(super) target_disk_identity_existed: bool,
    pub(super) target_boot_existed: bool,
    pub(super) target_firmware_existed: bool,
    pub(super) target_nvram_existed: bool,
    pub(super) target_nvram_identity_existed: bool,
    pub(super) staging_relative: String,
    pub(super) backup_relative: String,
    pub(super) phase: RestoreJournalPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) hint: Option<String>,
    pub(super) started_at: Timestamp,
    pub(super) updated_at: Timestamp,
}

impl RestoreJournal {
    /// 严格校验身份与路径，避免手改日志把回退/删除指到机器目录之外。
    fn validate(&self, machine_id: MachineId) -> Result<(), String> {
        if self.schema != RESTORE_SCHEMA {
            return Err(format!(
                "恢复事务日志 schema 为 {}，当前只支持 {RESTORE_SCHEMA}",
                self.schema
            ));
        }
        if self.machine_id != machine_id {
            return Err("恢复事务日志属于另一台虚拟机".to_owned());
        }
        if SnapshotId::parse(&self.txid).is_err() {
            return Err("恢复事务日志的事务标识不是规范 UUID".to_owned());
        }
        if self.disk_bytes == 0
            || self.disk_sha256.len() != 64
            || !self.disk_sha256.bytes().all(|b| b.is_ascii_hexdigit())
            || self.manifest_sha256.len() != 64
            || !self.manifest_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("恢复事务日志的摘要/大小字段无效".to_owned());
        }
        let expected_staging = format!("recovery/{RESTORE_ROOT}/{STAGING_DIR}/{}", self.txid);
        let expected_backup = format!("recovery/{RESTORE_ROOT}/{BACKUPS_DIR}/{}", self.txid);
        if self.staging_relative != expected_staging || self.backup_relative != expected_backup {
            return Err("恢复事务日志的暂存/备份目录不在本事务目录下".to_owned());
        }
        for (value, label) in [
            (&self.target_disk_relative, "目标系统盘"),
            (&self.target_disk_identity_relative, "系统盘身份"),
            (&self.target_boot_relative, "引导卷"),
            (&self.target_firmware_relative, "固件变量"),
            (&self.target_nvram_relative, "NVRAM"),
            (&self.target_nvram_identity_relative, "NVRAM 身份"),
        ] {
            let _safe = taovm_restore::fsx::safe_relative_path(value, label)
                .map_err(|_| format!("恢复事务日志里的{label}路径不安全"))?;
            if !value.starts_with("recovery/") {
                return Err(format!("恢复事务日志里的{label}不在 recovery 目录"));
            }
        }
        if self.target_disk_identity_relative != format!("{}.taovm-id", self.target_disk_relative) {
            return Err("恢复事务日志的系统盘身份链接名不匹配".to_owned());
        }
        if !self
            .target_boot_relative
            .ends_with(&format!("/{BOOT_VOLUME}"))
        {
            return Err("恢复事务日志的引导卷目录名不是 installed-boot".to_owned());
        }
        if self.target_firmware_relative != format!("recovery/firmware/{FIRMWARE_NAME}")
            || self.target_nvram_relative != format!("recovery/{NVRAM_NAME}")
            || self.target_nvram_identity_relative != format!("recovery/{NVRAM_ID}")
        {
            return Err("恢复事务日志的固件/NVRAM 目标位置不是约定位置".to_owned());
        }
        Ok(())
    }

    /// 对外状态；不含绝对路径。
    fn status(&self) -> SnapshotRestoreStatus {
        let backup =
            (self.phase == RestoreJournalPhase::Committed).then(|| self.backup_relative.clone());
        SnapshotRestoreStatus {
            txid: self.txid.clone(),
            machine_id: self.machine_id,
            snapshot_id: self.snapshot_id,
            snapshot_label: self.snapshot_label.clone(),
            state: self.phase.state(),
            backup_relative: backup,
            message: self.message.clone(),
            hint: self.hint.clone(),
            updated_at: self.updated_at,
        }
    }
}

/// 启动/恢复前置检查捕获的现存目标事实，用于提交前复核“准备期间未被外部改动”。
struct TargetArtifacts {
    disk: PathBuf,
    disk_id: PathBuf,
    boot: PathBuf,
    firmware: PathBuf,
    nvram: PathBuf,
    nvram_id: PathBuf,
    disk_existed: bool,
    disk_identity_existed: bool,
    boot_existed: bool,
    firmware_existed: bool,
    nvram_existed: bool,
    nvram_identity_existed: bool,
    disk_len: u64,
    disk_modified: Option<std::time::SystemTime>,
    disk_created: Option<std::time::SystemTime>,
    boot_modified: Option<std::time::SystemTime>,
    firmware_len: u64,
    firmware_modified: Option<std::time::SystemTime>,
    nvram_len: u64,
    nvram_modified: Option<std::time::SystemTime>,
}

/// 机器目录内的相对路径转成 `/` 文本；失败只给稳定错误，不暴露绝对路径。
fn relative_text(machine_dir: &Path, path: &Path) -> Result<String, ServiceError> {
    let relative = path.strip_prefix(machine_dir).map_err(|_| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "恢复目标不在机器目录内，拒绝写入",
        )
        .with_hint("保留现场并检查机器目录；不要手工编辑恢复事务日志")
    })?;
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            std::path::Component::Normal(value) => {
                let text = value.to_str().ok_or_else(|| {
                    ServiceError::new(
                        ServiceErrorCode::SnapshotBlocked,
                        "恢复目标路径不是有效 UTF-8",
                    )
                    .with_hint("保留现场并检查机器目录")
                })?;
                parts.push(text);
            }
            _ => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "恢复目标路径包含越界片段",
                )
                .with_hint("保留现场并检查机器目录"));
            }
        }
    }
    if parts.is_empty() {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "恢复目标路径为空",
        ));
    }
    Ok(parts.join("/"))
}

/// 把日志里的相对路径解析回机器目录内的路径，并再做一次包含/安全字符校验。
fn resolve_relative(
    machine_dir: &Path,
    relative: &str,
    label: &str,
) -> Result<PathBuf, ServiceError> {
    let safe = taovm_restore::fsx::safe_relative_path(relative, label).map_err(|_| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("恢复事务里的{label}路径不安全"),
        )
        .with_hint("保留现场并检查恢复事务日志；不要手工编辑")
    })?;
    let path = machine_dir.join(safe);
    if !taovm_restore::fsx::is_within(machine_dir, &path) {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("恢复事务里的{label}越过机器目录"),
        )
        .with_hint("保留现场并检查恢复事务日志；不要手工编辑"));
    }
    Ok(path)
}

/// 恢复事务根目录（`recovery/snapshot-restore`）。
fn restore_root(machine_dir: &Path) -> PathBuf {
    machine_dir.join("recovery").join(RESTORE_ROOT)
}

/// 活动/最近一次恢复事务日志路径。
pub(super) fn journal_path(machine_dir: &Path) -> PathBuf {
    restore_root(machine_dir).join(JOURNAL_FILE)
}

/// 确保事务子目录是真实目录并同步新目录项所在的父目录。
///
/// 仅创建目录不等于目录项已落盘；首次创建时同步父目录，使后续写入的日志/暂存/备份
/// 在该目录下断电重开后仍可定位。
pub(super) fn ensure_durable_dir(
    machine_dir: &Path,
    path: &Path,
    label: &str,
) -> Result<(), ServiceError> {
    ensure_path_chain_no_links(machine_dir, path, label)?;
    let existed = path_exists_no_follow(path)?;
    ensure_real_dir(path)?;
    if !existed && let Some(parent) = path.parent() {
        ensure_path_chain_no_links(machine_dir, parent, label)?;
        sync_directory(parent)?;
    }
    Ok(())
}

/// 递归同步一棵真实目录树内的所有目录条目；遇到链接/非目录失败关闭。
///
/// 暂存引导卷包含多层目录，只同步文件内容不同步新子目录项，掉电后可能丢失
/// 内部目录/文件条目；提交前必须把整棵暂存目录树的目录项都落盘。
fn sync_tree_directories(root: &Path, depth: usize) -> Result<(), ServiceError> {
    if depth > 32 {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "事务目录层级过深，拒绝落盘",
        )
        .with_hint("保留现场并检查恢复事务目录"));
    }
    let metadata = std::fs::symlink_metadata(root).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法读取待同步事务目录信息：{error}"),
        )
        .retryable(true)
        .with_hint("检查数据目录权限与占用后重试")
    })?;
    if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "事务目录包含链接/重解析点或非目录，拒绝落盘提交",
        )
        .with_hint("保留现场并检查恢复事务目录"));
    }
    let entries = std::fs::read_dir(root).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法读取待同步事务目录：{error}"),
        )
        .retryable(true)
        .with_hint("检查数据目录权限与占用后重试")
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取待同步事务目录项：{error}"),
            )
            .retryable(true)
            .with_hint("检查数据目录权限与占用后重试")
        })?;
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取待同步事务目录项信息：{error}"),
            )
            .retryable(true)
            .with_hint("检查数据目录权限与占用后重试")
        })?;
        if taovm_restore::fsx::is_link_like(&metadata) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "待同步事务目录中出现链接/重解析点，拒绝落盘提交",
            )
            .with_hint("保留现场并检查恢复事务目录"));
        }
        if metadata.is_dir() {
            sync_tree_directories(&path, depth + 1)?;
        }
    }
    sync_directory(root)
}

/// 同步一次提交/回退涉及的父目录与备份/暂存目录条目，使移动顺序在掉电后保持。
fn sync_transaction_dirs(machine_dir: &Path, journal: &RestoreJournal) -> Result<(), ServiceError> {
    let staging = resolve_relative(machine_dir, &journal.staging_relative, "暂存目录")?;
    let backup = resolve_relative(machine_dir, &journal.backup_relative, "备份目录")?;
    let backup_firmware = backup.join("firmware");
    let directories = vec![
        machine_dir.join("recovery"),
        machine_dir.join("recovery").join("install"),
        machine_dir.join("recovery").join("firmware"),
        backup,
        backup_firmware,
        staging,
    ];
    for directory in directories {
        match std::fs::symlink_metadata(&directory) {
            Ok(metadata) if !taovm_restore::fsx::is_link_like(&metadata) && metadata.is_dir() => {
                sync_directory(&directory)?;
            }
            Ok(_) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "事务父目录是链接/重解析点或不是目录，拒绝落盘",
                )
                .with_hint("保留现场并检查恢复事务目录"));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法读取事务父目录信息：{error}"),
                )
                .retryable(true)
                .with_hint("检查数据目录权限与占用后重试"));
            }
        }
    }
    Ok(())
}

/// 提交前旧目标的元数据指印；缺失备份时用它判断目标是否仍是提交前的旧对象。
///
/// 仅存长度与时间戳（不存内容），不是内容证明，而是“未被提交替换”的额外证据：
/// 无备份且指印不符或缺失时 fail closed，绝不由“目标存在”推断已回退成功。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PreCommitStamps {
    schema: u32,
    txid: String,
    machine_id: MachineId,
    disk_len: u64,
    disk_modified_ms: Option<i64>,
    disk_created_ms: Option<i64>,
    /// 旧系统盘内容完整 SHA-256；缺失或无法重算指印时一律不能推断旧盘原位。
    #[serde(default)]
    disk_sha256: Option<String>,
    boot_modified_ms: Option<i64>,
    /// 旧引导卷目录摘要（路径/大小/逐文件 SHA-256）。
    #[serde(default)]
    boot_sha256: Option<String>,
    firmware_len: u64,
    firmware_modified_ms: Option<i64>,
    #[serde(default)]
    firmware_sha256: Option<String>,
    nvram_len: u64,
    nvram_modified_ms: Option<i64>,
    #[serde(default)]
    nvram_sha256: Option<String>,
}

impl PreCommitStamps {
    /// 从已捕获目标构造指印：内容摘要 + 长度/时间戳共同证明旧目标物理状态，
    /// 不能仅凭长度/时间或路径存在推断旧盘/旧启动链仍原位。
    fn capture(
        machine_id: MachineId,
        txid: String,
        targets: &TargetArtifacts,
        limits: CopyLimits,
        cancel: &CancelToken,
    ) -> Result<Self, ServiceError> {
        let disk_sha256 = copy::plan_source(&targets.disk, cancel, limits, &mut |_, _, _| {})
            .map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法计算旧系统盘提交前摘要：{}", error.message()),
                )
                .with_hint("保留现场；无法证明旧盘内容时不会继续提交恢复")
            })?
            .sha256;
        let boot_sha256 = if targets.boot_existed {
            Some(
                super::boot::plan_directory(
                    &targets.boot,
                    cancel,
                    CopyLimits {
                        reserve_bytes: 0,
                        ..limits
                    },
                    |_, _| {},
                )
                .map_err(|error| {
                    ServiceError::new(
                        ServiceErrorCode::SnapshotFailed,
                        format!("无法计算旧引导卷提交前摘要：{}", error.message()),
                    )
                    .with_hint("保留现场；无法证明旧启动链时不会继续提交恢复")
                })?
                .sha256,
            )
        } else {
            None
        };
        let firmware_sha256 = if targets.firmware_existed {
            Some(
                taovm_restore::fsx::sha256_file(&targets.firmware, None)
                    .map_err(|_| {
                        ServiceError::new(
                            ServiceErrorCode::SnapshotFailed,
                            "无法计算旧固件模板提交前摘要",
                        )
                        .with_hint("保留现场；无法证明旧启动链时不会继续提交恢复")
                    })?
                    .sha256,
            )
        } else {
            None
        };
        let nvram_sha256 = if targets.nvram_existed {
            Some(
                taovm_restore::fsx::sha256_file(&targets.nvram, None)
                    .map_err(|_| {
                        ServiceError::new(
                            ServiceErrorCode::SnapshotFailed,
                            "无法计算旧 NVRAM 提交前摘要",
                        )
                        .with_hint("保留现场；无法证明旧启动链时不会继续提交恢复")
                    })?
                    .sha256,
            )
        } else {
            None
        };
        Ok(Self {
            schema: 1,
            txid,
            machine_id,
            disk_len: targets.disk_len,
            disk_modified_ms: system_time_millis(targets.disk_modified),
            disk_created_ms: system_time_millis(targets.disk_created),
            disk_sha256: Some(disk_sha256),
            boot_modified_ms: system_time_millis(targets.boot_modified),
            boot_sha256,
            firmware_len: targets.firmware_len,
            firmware_modified_ms: system_time_millis(targets.firmware_modified),
            firmware_sha256,
            nvram_len: targets.nvram_len,
            nvram_modified_ms: system_time_millis(targets.nvram_modified),
            nvram_sha256,
        })
    }
}

/// 把 `SystemTime` 转成 Unix 毫秒；早于纪元或溢出时返回 `None`（fail closed）。
fn system_time_millis(value: Option<std::time::SystemTime>) -> Option<i64> {
    let duration = value?.duration_since(std::time::UNIX_EPOCH).ok()?;
    i64::try_from(duration.as_millis()).ok()
}

/// 提交前指印文件路径。
fn precommit_path(machine_dir: &Path, txid: &str) -> PathBuf {
    restore_root(machine_dir)
        .join(PRECOMMIT_DIR)
        .join(format!("{txid}.json"))
}

/// 写入并同步旧目标指印（在 `committing` 日志落盘与任何文件移动之前）。
fn write_precommit_stamps(
    machine_dir: &Path,
    journal: &RestoreJournal,
    targets: &TargetArtifacts,
    limits: CopyLimits,
    cancel: &CancelToken,
) -> Result<(), ServiceError> {
    ensure_durable_dir(machine_dir, &restore_root(machine_dir), "恢复事务目录")?;
    let dir = restore_root(machine_dir).join(PRECOMMIT_DIR);
    ensure_durable_dir(machine_dir, &dir, "提交前指印目录")?;
    let path = precommit_path(machine_dir, &journal.txid);
    ensure_path_chain_no_links(machine_dir, &path, "提交前指印")?;
    let stamps = PreCommitStamps::capture(
        journal.machine_id,
        journal.txid.clone(),
        targets,
        limits,
        cancel,
    )?;
    taovm_restore::fsx::write_json_new(&path, &stamps).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法写入提交前旧盘指印（{:?}）", error.code()),
        )
        .retryable(true)
        .with_hint("检查数据目录权限；现存系统盘未改动")
    })?;
    sync_directory(&dir)
}

/// 测试专用：按日志目标路径从当前现存旧目标实际捕获并写入指印，复用生产
/// `PreCommitStamps::capture` 的完整摘要计算，避免测试手写摘要与实现漂移。
#[cfg(test)]
pub(super) fn write_precommit_for_test(
    machine_dir: &Path,
    journal: &RestoreJournal,
    limits: CopyLimits,
) -> Result<(), ServiceError> {
    let disk = resolve_checked(machine_dir, &journal.target_disk_relative, "目标系统盘")?;
    let disk_id = resolve_checked(
        machine_dir,
        &journal.target_disk_identity_relative,
        "系统盘身份",
    )?;
    let boot = resolve_checked(machine_dir, &journal.target_boot_relative, "引导卷")?;
    let firmware = resolve_checked(machine_dir, &journal.target_firmware_relative, "固件变量")?;
    let nvram = resolve_checked(machine_dir, &journal.target_nvram_relative, "NVRAM")?;
    let nvram_id = resolve_checked(
        machine_dir,
        &journal.target_nvram_identity_relative,
        "NVRAM 身份",
    )?;
    let disk_meta = require_regular_no_link(&disk, "目标系统盘")?.ok_or_else(|| {
        ServiceError::new(ServiceErrorCode::SnapshotFailed, "测试前指印缺少旧系统盘")
    })?;
    let boot_meta = require_real_dir_existing(&boot, "目标引导卷")?;
    let firmware_meta = require_regular_no_link(&firmware, "目标固件模板")?;
    let nvram_meta = require_regular_no_link(&nvram, "目标 NVRAM")?;
    let targets = TargetArtifacts {
        disk,
        disk_id,
        boot,
        firmware,
        nvram,
        nvram_id,
        disk_existed: journal.target_disk_existed,
        disk_identity_existed: journal.target_disk_identity_existed,
        boot_existed: journal.target_boot_existed,
        firmware_existed: journal.target_firmware_existed,
        nvram_existed: journal.target_nvram_existed,
        nvram_identity_existed: journal.target_nvram_identity_existed,
        disk_len: disk_meta.len(),
        disk_modified: disk_meta.modified().ok(),
        disk_created: disk_meta.created().ok(),
        boot_modified: boot_meta.and_then(|metadata| metadata.modified().ok()),
        firmware_len: firmware_meta.as_ref().map_or(0, |metadata| metadata.len()),
        firmware_modified: firmware_meta.and_then(|metadata| metadata.modified().ok()),
        nvram_len: nvram_meta.as_ref().map_or(0, |metadata| metadata.len()),
        nvram_modified: nvram_meta.and_then(|metadata| metadata.modified().ok()),
    };
    write_precommit_stamps(machine_dir, journal, &targets, limits, &CancelToken::new())
}

/// 读取提交前指印；文件不存在视为旧版日志（返回 `None`），存在但不可读/链接/
/// 校验失败必须反错（fail closed），绝不在无法证明时推断旧盘仍原位。
fn read_precommit_stamps(
    machine_dir: &Path,
    journal: &RestoreJournal,
) -> Result<Option<PreCommitStamps>, ServiceError> {
    let path = precommit_path(machine_dir, &journal.txid);
    ensure_path_chain_no_links(machine_dir, &path, "提交前指印")?;
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取提交前指印信息：{error}"),
            )
            .with_hint("保留现场；无法证明旧盘归属时不会推断已回退"));
        }
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "提交前指印不是普通文件，拒绝用于推断旧盘",
            )
            .with_hint("保留现场并人工检查恢复事务目录"));
        }
        Ok(_) => {}
    }
    let stamps: PreCommitStamps =
        taovm_restore::fsx::read_json(&path, 256 * 1024).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "提交前指印无法解析，拒绝推断已回退",
            )
            .with_hint("保留现场并人工检查恢复事务目录")
        })?;
    if stamps.schema != 1 || stamps.txid != journal.txid || stamps.machine_id != journal.machine_id
    {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "提交前指印与当前事务不匹配，拒绝推断已回退",
        )
        .with_hint("保留现场并人工检查恢复事务目录"));
    }
    Ok(Some(stamps))
}

/// 当前目标盘是否与提交前旧盘指印一致（完整内容摘要 + 长度/时间戳）。
/// 只有元数据无内容摘要（旧指印）或任一摘要不符一律返回 false（fail closed）。
fn target_disk_matches_stamp(path: &Path, stamps: &PreCommitStamps) -> bool {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    if metadata.len() != stamps.disk_len {
        return false;
    }
    let modified = system_time_millis(metadata.modified().ok());
    let created = system_time_millis(metadata.created().ok());
    let modified_ok = match (stamps.disk_modified_ms, modified) {
        (Some(expected), Some(actual)) => expected == actual,
        _ => false,
    };
    let created_ok = match (stamps.disk_created_ms, created) {
        (Some(expected), Some(actual)) => expected == actual,
        _ => false,
    };
    if !modified_ok || !created_ok {
        return false;
    }
    let Some(expected_sha) = stamps.disk_sha256.as_deref() else {
        return false;
    };
    match taovm_restore::fsx::sha256_file(path, None) {
        Ok(digest) => {
            digest.bytes == stamps.disk_len
                && taovm_restore::fsx::sha256_eq(&digest.sha256, expected_sha)
        }
        Err(_) => false,
    }
}

/// 核对当前全部目标是否仍与提交前旧目标指印一致（备份缺失时证明“原盘未动”）。
/// 任一原存在对象缺失/元数据不符，或原本不存在的对象被创建，都返回 `false`。
fn live_targets_match_precommit(
    machine_dir: &Path,
    journal: &RestoreJournal,
    stamps: &PreCommitStamps,
) -> Result<bool, ServiceError> {
    let target_disk = resolve_checked(machine_dir, &journal.target_disk_relative, "目标系统盘")?;
    let target_disk_id = resolve_checked(
        machine_dir,
        &journal.target_disk_identity_relative,
        "系统盘身份",
    )?;
    if journal.target_disk_existed {
        if !target_disk_matches_stamp(&target_disk, stamps)
            || !path_exists_no_follow(&target_disk_id)?
            || same_object(&target_disk, &target_disk_id)?.is_none_or(|same| !same)
        {
            return Ok(false);
        }
    } else if path_exists_no_follow(&target_disk)? {
        return Ok(false);
    }
    let target_boot = resolve_checked(machine_dir, &journal.target_boot_relative, "引导卷")?;
    if journal.target_boot_existed {
        if !artifact_matches_stamp(
            &target_boot,
            0,
            stamps.boot_modified_ms,
            true,
            stamps.boot_sha256.as_deref(),
        ) {
            return Ok(false);
        }
    } else if path_exists_no_follow(&target_boot)? {
        return Ok(false);
    }
    let target_firmware =
        resolve_checked(machine_dir, &journal.target_firmware_relative, "固件变量")?;
    if journal.target_firmware_existed {
        if !artifact_matches_stamp(
            &target_firmware,
            stamps.firmware_len,
            stamps.firmware_modified_ms,
            false,
            stamps.firmware_sha256.as_deref(),
        ) {
            return Ok(false);
        }
    } else if path_exists_no_follow(&target_firmware)? {
        return Ok(false);
    }
    let target_nvram = resolve_checked(machine_dir, &journal.target_nvram_relative, "NVRAM")?;
    let target_nvram_id = resolve_checked(
        machine_dir,
        &journal.target_nvram_identity_relative,
        "NVRAM 身份",
    )?;
    if journal.target_nvram_existed {
        if !artifact_matches_stamp(
            &target_nvram,
            stamps.nvram_len,
            stamps.nvram_modified_ms,
            false,
            stamps.nvram_sha256.as_deref(),
        ) {
            return Ok(false);
        }
        if journal.target_nvram_identity_existed
            && (!path_exists_no_follow(&target_nvram_id)?
                || same_object(&target_nvram, &target_nvram_id)?.is_none_or(|same| !same))
        {
            return Ok(false);
        }
    } else if path_exists_no_follow(&target_nvram)? {
        return Ok(false);
    }
    Ok(true)
}

/// 当前引导卷/固件/NVRAM 是否与提交前旧对象指印一致（完整摘要 + 长度/时间戳）。
/// 用于备份缺失时证明旧启动链确实未被替换；任一项缺失或不符均 fail closed。
fn artifact_matches_stamp(
    path: &Path,
    len: u64,
    expected_modified_ms: Option<i64>,
    is_dir: bool,
    expected_sha256: Option<&str>,
) -> bool {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    if taovm_restore::fsx::is_link_like(&metadata) || metadata.is_dir() != is_dir {
        return false;
    }
    if !is_dir && metadata.len() != len {
        return false;
    }
    let modified = system_time_millis(metadata.modified().ok());
    let modified_ok = match (expected_modified_ms, modified) {
        (Some(expected), Some(actual)) => expected == actual,
        _ => false,
    };
    if !modified_ok {
        return false;
    }
    let Some(expected_sha) = expected_sha256 else {
        return false;
    };
    if is_dir {
        match super::boot::plan_directory(
            path,
            &CancelToken::new(),
            CopyLimits {
                reserve_bytes: 0,
                ..CopyLimits::default()
            },
            |_, _| {},
        ) {
            Ok(plan) => taovm_restore::fsx::sha256_eq(&plan.sha256, expected_sha),
            Err(_) => false,
        }
    } else {
        match taovm_restore::fsx::sha256_file(path, None) {
            Ok(digest) => {
                digest.bytes == len && taovm_restore::fsx::sha256_eq(&digest.sha256, expected_sha)
            }
            Err(_) => false,
        }
    }
}

/// 备份普通文件是否仍与提交前指印的长度/完整摘要一致（拒绝链接与非普通文件）。
///
/// 备份存在不能被当作“旧内容完好”：崩溃后的存储损坏或外部改写必须在这里失败关闭，
/// 不得把损坏的旧启动链或旧盘移回目标后写出 `rolled_back`。
fn backup_file_matches_stamp(
    path: &Path,
    expected_len: u64,
    expected_sha256: Option<&str>,
) -> bool {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() {
        return false;
    }
    if metadata.len() != expected_len {
        return false;
    }
    let Some(expected_sha) = expected_sha256 else {
        return false;
    };
    match taovm_restore::fsx::sha256_file(path, None) {
        Ok(digest) => {
            digest.bytes == expected_len
                && taovm_restore::fsx::sha256_eq(&digest.sha256, expected_sha)
        }
        Err(_) => false,
    }
}

/// 备份引导卷目录是否仍与提交前指印的目录摘要一致（逐文件路径/大小/SHA-256，
/// 不跟随链接）；空目录名称变化不计入摘要，与创建快照时口径一致。
fn backup_boot_matches_stamp(path: &Path, expected_sha256: Option<&str>) -> bool {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() {
        return false;
    }
    let Some(expected_sha) = expected_sha256 else {
        return false;
    };
    match super::boot::plan_directory(
        path,
        &CancelToken::new(),
        CopyLimits {
            reserve_bytes: 0,
            ..CopyLimits::default()
        },
        |_, _| {},
    ) {
        Ok(plan) => taovm_restore::fsx::sha256_eq(&plan.sha256, expected_sha),
        Err(_) => false,
    }
}

/// 核对备份身份链接：优先要求备份目录内的身份硬链接与备份文件同一对象；
/// 若提交只搬走旧文件尚未搬走身份链接，则允许原目标位置的身份链接仍指向它。
fn backup_identity_matches(backup: &Path, backup_id: &Path, target_id: &Path) -> bool {
    let backup_ok = match std::fs::symlink_metadata(backup_id) {
        Ok(metadata) if !taovm_restore::fsx::is_link_like(&metadata) && metadata.is_file() => {
            same_object(backup, backup_id).ok().flatten() == Some(true)
        }
        _ => false,
    };
    if backup_ok {
        return true;
    }
    matches!(
        std::fs::symlink_metadata(target_id),
        Ok(metadata)
            if !taovm_restore::fsx::is_link_like(&metadata) && metadata.is_file()
                && same_object(backup, target_id).ok().flatten() == Some(true)
    )
}

/// 取回回退所需的提交前指印；缺失时禁止用备份存在或目标存在代替内容证明。
fn require_precommit<'a>(
    precommit: Option<&'a PreCommitStamps>,
    label: &str,
) -> Result<&'a PreCommitStamps, ServiceError> {
    precommit.ok_or_else(|| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("{label}缺少提交前指印，无法校验旧备份或旧目标，拒绝推断已回退"),
        )
        .with_hint("保留现场；旧版本无指印现场不会自动回退，需人工核对")
    })
}

/// 解析相对路径并逐段拒绝链接/重解析点；回退/提交移动文件前统一使用。
fn resolve_checked(
    machine_dir: &Path,
    relative: &str,
    label: &str,
) -> Result<PathBuf, ServiceError> {
    let path = resolve_relative(machine_dir, relative, label)?;
    ensure_path_chain_no_links(machine_dir, &path, label)?;
    Ok(path)
}

/// 原子写入并同步恢复事务日志；目录必须是真实目录且路径无链接。
///
/// 在文件重命名后同步父目录，建立“日志条目持久化”先于后续目录改名/文件移位的
/// 写入顺序，避免只同步临时文件而在真实断电时丢失目标目录项。
pub(super) fn write_journal(
    machine_dir: &Path,
    journal: &RestoreJournal,
) -> Result<(), ServiceError> {
    write_journal_inner(machine_dir, journal, true)
}

/// 写入恢复日志并按调用点决定是否同步父目录。
///
/// 关键提交点（`committing`/`committed`/`rolled_back`）必须同步目录项；纯复制
/// 阶段或失败标记不修改现存盘，未同步造成的重复收敛不会破坏旧盘，可省掉昂贵
/// 的目录刷盘以降低对其它任务的 IO 干扰。
fn write_journal_inner(
    machine_dir: &Path,
    journal: &RestoreJournal,
    durable: bool,
) -> Result<(), ServiceError> {
    let root = restore_root(machine_dir);
    ensure_durable_dir(machine_dir, &root, "恢复事务目录")?;
    let path = root.join(JOURNAL_FILE);
    taovm_restore::fsx::write_json_atomic(&path, journal).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法写回恢复事务日志（{:?}）", error.code()),
        )
        .retryable(true)
        .with_hint("检查数据目录权限；恢复事务日志是重开后安全回退的唯一依据")
    })?;
    if durable {
        sync_directory(&root)?;
    }
    Ok(())
}

/// 读取并校验恢复事务日志；缺失返回 `None`，链接/损坏一律阻断而不是猜测。
pub(super) fn read_journal(
    machine_dir: &Path,
    machine_id: MachineId,
) -> Result<Option<RestoreJournal>, ServiceError> {
    let path = journal_path(machine_dir);
    ensure_path_chain_no_links(machine_dir, &path, "恢复事务日志")?;
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取恢复事务日志信息：{error}"),
            )
            .with_hint("保留现场并检查机器 recovery 目录"));
        }
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "恢复事务日志不是普通文件；拒绝读取",
            )
            .with_hint("保留现场并检查机器 recovery 目录；不要穿过链接读取"));
        }
        Ok(_) => {}
    }
    let journal: RestoreJournal =
        taovm_restore::fsx::read_json(&path, 512 * 1024).map_err(|_| {
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "恢复事务日志无法解析")
                .with_hint("保留现场并检查恢复事务；不要手工编辑 journal.json")
        })?;
    journal.validate(machine_id).map_err(|reason| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("恢复事务日志不可信：{reason}"),
        )
        .with_hint("保留现场并检查恢复事务；不要手工编辑 journal.json")
    })?;
    Ok(Some(journal))
}

/// 把已终结的事务日志移入 `history/<txid>.json`。
///
/// 为什么要归档而不是覆盖：旧盘备份目录按 txid 保留；日志归档保留“哪次恢复产生
/// 了哪个备份”的可追溯映射，下一次事务才能安全写自己的日志。
fn archive_journal(machine_dir: &Path, journal: &RestoreJournal) -> Result<(), ServiceError> {
    let root = restore_root(machine_dir);
    ensure_durable_dir(machine_dir, &root, "恢复事务目录")?;
    let history = root.join(HISTORY_DIR);
    ensure_durable_dir(machine_dir, &history, "恢复事务历史目录")?;
    let source = root.join(JOURNAL_FILE);
    let target = history.join(format!("{}.json", journal.txid));
    match std::fs::symlink_metadata(&target) {
        Ok(_) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "恢复事务历史归档已存在，拒绝覆盖",
            )
            .with_hint("保留现场并检查恢复事务历史；不要手工编辑"));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取恢复事务历史路径：{error}"),
            )
            .with_hint("检查数据目录权限"));
        }
    }
    std::fs::rename(&source, &target).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法归档恢复事务日志：{error}"),
        )
        .retryable(true)
        .with_hint("检查是否有程序占用恢复事务日志后重试")
    })?;
    sync_directory(&history)?;
    sync_directory(&root)
}

/// 读取并核对一个现存普通文件，拒绝链接/重解析点/非普通文件。
fn require_regular_no_link(
    path: &Path,
    label: &str,
) -> Result<Option<std::fs::Metadata>, ServiceError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() => {
            Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("{label}是链接/重解析点或不是普通文件"),
            )
            .with_hint("保留现场并检查目标机器目录；TaoVM 不会穿过链接恢复"))
        }
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("无法读取{label}信息：{error}"),
        )
        .with_hint("检查数据目录权限")),
    }
}

/// 读取并核对一个现存真实目录（不跟随链接）。
fn require_real_dir_existing(
    path: &Path,
    label: &str,
) -> Result<Option<std::fs::Metadata>, ServiceError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() => {
            Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("{label}是链接/重解析点或不是目录"),
            )
            .with_hint("保留现场并检查目标机器目录；TaoVM 不会穿过链接恢复"))
        }
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("无法读取{label}信息：{error}"),
        )
        .with_hint("检查数据目录权限")),
    }
}

/// 两个路径是否指向同一个文件对象；任一路径缺失返回 `Ok(None)`，打不开或无法读取
/// 身份则失败关闭（返回 `Err`），绝不把“不知道”当成“相互独立”。
fn same_object(left: &Path, right: &Path) -> Result<Option<bool>, ServiceError> {
    let left_meta = match std::fs::symlink_metadata(left) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取待核对文件信息：{error}"),
            )
            .with_hint("保留现场并检查目录权限"));
        }
    };
    let right_meta = match std::fs::symlink_metadata(right) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取待核对文件信息：{error}"),
            )
            .with_hint("保留现场并检查目录权限"));
        }
    };
    if taovm_restore::fsx::is_link_like(&left_meta)
        || taovm_restore::fsx::is_link_like(&right_meta)
        || !left_meta.is_file()
        || !right_meta.is_file()
    {
        return Ok(Some(false));
    }
    // 同一文件对象必然长度相同；先比长度避免对大矩阵逐对打开文件。
    if left_meta.len() != right_meta.len() {
        return Ok(Some(false));
    }
    let left_file = File::open(left).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("无法只读打开待核对文件：{error}"),
        )
        .with_hint("检查文件是否被占用或权限不足后重试")
    })?;
    let right_file = File::open(right).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("无法只读打开待核对文件：{error}"),
        )
        .with_hint("检查文件是否被占用或权限不足后重试")
    })?;
    taovm_restore::fsx::same_file_handles(&left_file, &right_file)
        .map(Some)
        .map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取文件对象身份：{error}"),
            )
            .with_hint("保留现场并检查文件系统；无法证明独立时不会继续恢复")
        })
}

/// 扫描快照目录，拒绝任何链接/重解析点与非普通文件/目录。
///
/// 恢复只读快照，但一个被替换成 junction 的快照子目录会让“读取快照”变成读别处；
/// 因此在全量校验前先做一次不跟随链接的树扫描。
fn scan_snapshot_tree_no_links(root: &Path) -> Result<(), ServiceError> {
    fn walk(directory: &Path, depth: usize) -> Result<(), ServiceError> {
        if depth > 32 {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照目录层级过深，拒绝继续读取",
            )
            .with_hint("保留现场并检查快照目录"));
        }
        let entries = std::fs::read_dir(directory).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取快照目录：{error}"),
            )
            .with_hint("检查数据目录权限；保留现场")
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("无法读取快照目录项：{error}"),
                )
                .with_hint("保留现场并检查快照目录")
            })?;
            let path = entry.path();
            let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("无法读取快照目录项信息：{error}"),
                )
                .with_hint("保留现场并检查快照目录")
            })?;
            if taovm_restore::fsx::is_link_like(&metadata) {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "快照目录包含链接/重解析点，拒绝用它恢复",
                )
                .with_hint("保留现场并创建一个新快照；TaoVM 不会跟随链接读取或恢复"));
            }
            if metadata.is_dir() {
                walk(&path, depth + 1)?;
            } else if !metadata.is_file() {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "快照目录包含非普通文件，拒绝用它恢复",
                )
                .with_hint("保留现场并创建一个新快照"));
            }
        }
        Ok(())
    }
    let metadata = std::fs::symlink_metadata(root).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("无法读取快照目录信息：{error}"),
        )
        .with_hint("保留现场并检查快照目录")
    })?;
    if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "快照目录是链接/重解析点或不是真实目录",
        )
        .with_hint("保留现场并检查快照目录；TaoVM 不会穿过链接恢复"));
    }
    walk(root, 0)
}

/// 收集现存引导卷目录里的全部普通文件；任何链接、非普通文件、超深或超量都
/// fail closed，不能因为保护集不完整而漏掉硬链接核对。
fn collect_live_boot_files(
    directory: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), ServiceError> {
    const MAX_LIVE_BOOT_FILES: usize = 16384;
    const MAX_DEPTH: usize = 32;
    if depth > MAX_DEPTH {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前引导卷目录层级过深，无法完整核对硬链接，拒绝恢复",
        )
        .with_hint("保留现场并检查当前引导卷目录"));
    }
    let entries = std::fs::read_dir(directory).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("无法读取当前引导卷目录：{error}"),
        )
        .with_hint("检查目录权限；无法完整核对硬链接时拒绝恢复")
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取当前引导卷目录项：{error}"),
            )
            .with_hint("保留现场并检查当前引导卷目录")
        })?;
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取当前引导卷目录项信息：{error}"),
            )
            .with_hint("保留现场并检查当前引导卷目录")
        })?;
        if taovm_restore::fsx::is_link_like(&metadata) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "当前引导卷目录包含链接/重解析点，拒绝恢复",
            )
            .with_hint("保留现场并检查当前引导卷；TaoVM 不会在链接目录上做恢复备份"));
        }
        if metadata.is_dir() {
            collect_live_boot_files(&path, depth + 1, out)?;
        } else if metadata.is_file() {
            out.push(path);
            if out.len() > MAX_LIVE_BOOT_FILES {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "当前引导卷文件数超过核对上限，无法证明硬链接独立，拒绝恢复",
                )
                .with_hint("保留现场并检查当前引导卷目录"));
            }
        } else {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "当前引导卷包含非普通文件，拒绝恢复",
            )
            .with_hint("保留现场并检查当前引导卷目录"));
        }
    }
    Ok(())
}

/// 验证快照里的盘/引导卷/固件/NVRAM 的完整内容、独立性、无链接，以及显式校验
/// 记录与当前清单摘要的绑定；任何一项不成立都在写任何现存文件前失败。
fn verify_snapshot_artifacts(
    layout: &SnapshotLayout,
    manifest: &SnapshotManifest,
    manifest_digest: &str,
    targets: &TargetArtifacts,
    cancel: &CancelToken,
    observer: &dyn SnapshotObserver,
) -> Result<(), ServiceError> {
    let id = manifest.snapshot_id;
    let target_disk = &targets.disk;
    let target_boot = &targets.boot;
    let target_firmware = &targets.firmware;
    let target_nvram = &targets.nvram;
    let verification = latest_verification(layout, id).ok_or_else(|| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "快照尚未通过显式校验，拒绝恢复",
        )
        .with_hint("先在快照列表中执行“校验”；通过后才能恢复")
    })?;
    if !verification.ok
        || verification.schema != SNAPSHOT_SCHEMA_VERSION
        || verification.checksum_sha256.as_deref() != Some(manifest.disk.sha256.as_str())
        || verification.checked_bytes != manifest.disk.bytes
        || verification.manifest_sha256.as_deref() != Some(manifest_digest)
    {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "快照的显式校验记录与当前清单不一致，请重新校验",
        )
        .with_hint("在快照列表中执行“校验”；校验后清单若变化必须重新确认"));
    }
    let boot = manifest.boot_volume.as_ref().ok_or_else(|| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "快照没有引导卷副本，无法安全就地恢复",
        )
        .with_hint("回到安装页确认引导卷存在后重新创建快照")
    })?;
    if !boot.files.iter().any(|file| file.name == STELA_CFG) {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "快照引导卷清单缺少 EFI/stela/stela.cfg，无法重建可启动系统",
        )
        .with_hint("回到安装页确认引导卷完整后重新创建快照"));
    }
    let firmware = manifest.firmware_vars.as_ref().ok_or_else(|| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "快照没有每机固件变量副本，无法安全就地恢复",
        )
        .with_hint("回到安装页确认固件变量存在后重新创建快照")
    })?;
    let nvram = manifest.nvram.as_ref().ok_or_else(|| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "快照没有真实 NVRAM，无法证明恢复后能按原固件变量启动",
        )
        .with_hint("在机器完成首次启动后再创建快照")
    })?;

    scan_snapshot_tree_no_links(&layout.snapshot_dir(id))?;
    let disk_path = layout.disk_path(id, &manifest.disk.name);
    let boot_root = layout.boot_root(id);
    let firmware_path = layout.firmware_path(id, &firmware.name);
    let nvram_path = layout.nvram_path(id);

    observer.observe(SnapshotProgress {
        phase: SnapshotPhase::Verifying,
        bytes_done: 0,
        bytes_total: manifest.disk.bytes,
        written_bytes: 0,
    });
    // 快照盘与当前目标盘必须相互独立：verify_existing 的 source 参数会直接比较
    // 打开句柄身份，硬链接（无重解析属性）也会被抓到。
    let (disk_ok, _checked, disk_issues) = copy::verify_existing(
        &disk_path,
        manifest.disk.bytes,
        &manifest.disk.sha256,
        Some(target_disk),
        cancel,
        |done, total| {
            observer.observe(SnapshotProgress {
                phase: SnapshotPhase::Verifying,
                bytes_done: done,
                bytes_total: total,
                written_bytes: done,
            });
        },
    )?;
    if !disk_ok || !disk_issues.is_empty() {
        return Err(damaged_error("快照系统盘", &disk_issues));
    }
    let (firmware_ok, _checked, firmware_issues) = copy::verify_existing(
        &firmware_path,
        firmware.bytes,
        &firmware.sha256,
        None,
        cancel,
        |_, _| {},
    )?;
    if !firmware_ok || !firmware_issues.is_empty() {
        return Err(damaged_error("快照固件变量", &firmware_issues));
    }
    let (nvram_ok, _checked, nvram_issues) = copy::verify_existing(
        &nvram_path,
        nvram.bytes,
        &nvram.sha256,
        None,
        cancel,
        |_, _| {},
    )?;
    if !nvram_ok || !nvram_issues.is_empty() {
        return Err(damaged_error("快照 NVRAM", &nvram_issues));
    }
    let (boot_ok, _checked, boot_issues) = super::boot::verify_directory(&boot_root, boot, cancel)?;
    if !boot_ok || !boot_issues.is_empty() {
        return Err(damaged_error("快照引导卷", &boot_issues));
    }
    // 完整硬链接矩阵：快照盘/固件/NVRAM 与每个快照引导文件，逐一对比现存系统盘、
    // 系统盘身份链接、固件、NVRAM、NVRAM 身份链接与现存引导卷全部文件。
    // 任一共享文件对象都拒绝；长度不同的文件先被 same_object 快速排除。
    let mut live_core = vec![
        target_disk.clone(),
        targets.disk_id.clone(),
        target_firmware.clone(),
        target_nvram.clone(),
    ];
    if path_exists_no_follow(&targets.nvram_id)? {
        live_core.push(targets.nvram_id.clone());
    }
    let mut live_boot_files = Vec::new();
    collect_live_boot_files(target_boot, 0, &mut live_boot_files)?;
    let mut snapshot_files = vec![disk_path, firmware_path, nvram_path];
    for file in &boot.files {
        let relative =
            taovm_restore::fsx::safe_relative_path(&file.name, "boot file").map_err(|_| {
                ServiceError::new(ServiceErrorCode::SnapshotBlocked, "快照引导卷文件名不可用")
                    .with_hint("保留现场并创建一个新快照")
            })?;
        snapshot_files.push(boot_root.join(&relative));
    }
    for snapshot_file in &snapshot_files {
        for live_file in live_core.iter().chain(live_boot_files.iter()) {
            if same_object(snapshot_file, live_file)?.unwrap_or(false) {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "快照文件与现存机器文件是同一文件对象（硬链接），拒绝恢复",
                )
                .with_hint(
                    "保留现场并重新创建独立副本快照；不要用硬链接替换快照、盘或启动链文件",
                ));
            }
        }
    }
    Ok(())
}

/// 把全量校验失败的问题列表转成稳定错误，不带宿主绝对路径。
fn damaged_error(label: &str, issues: &[String]) -> ServiceError {
    let detail = if issues.is_empty() {
        "内容不一致".to_owned()
    } else {
        issues.join("；")
    };
    ServiceError::new(
        ServiceErrorCode::SnapshotVerifyFailed,
        format!("{label}全量校验未通过：{detail}"),
    )
    .with_hint("保留现场并重新校验或创建一个新快照；恢复未改动现存系统盘")
}

/// 检查目标卷空间是否容纳新盘、新引导卷、新固件变量、新 NVRAM 与安全余量。
///
/// 旧盘在事务中移入备份而不是删除，因此空间需求不因“旧盘会挪走”而减少；按最坏
/// 逻辑尺寸计算，不在洞被零填充分配时才在半途失败。
fn ensure_restore_space(
    machine_dir: &Path,
    manifest: &SnapshotManifest,
    limits: CopyLimits,
) -> Result<(), ServiceError> {
    let disk = manifest.disk.bytes;
    let boot = manifest.boot_volume.as_ref().map_or(0, |boot| boot.bytes);
    let firmware = manifest.firmware_vars.as_ref().map_or(0, |file| file.bytes);
    let nvram = manifest.nvram.as_ref().map_or(0, |file| file.bytes);
    let required = disk
        .saturating_add(boot)
        .saturating_add(firmware)
        .saturating_add(nvram)
        .saturating_add(limits.reserve_bytes);
    let free = copy::available_space(machine_dir, limits)?;
    if free < required {
        let gib = |value: u64| value as f64 / (1024.0 * 1024.0 * 1024.0);
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!(
                "恢复快照所需空间不足：需要约 {:.1} GiB（含安全余量），当前可用 {:.1} GiB",
                gib(required),
                gib(free)
            ),
        )
        .retryable(true)
        .with_hint(
            "腾出空间后重试；旧系统盘会保留在备份目录而不是删除，因此不会腾出空间。\
             可先在快照页删除不再需要的快照",
        ));
    }
    Ok(())
}

/// 捕获现存目标盘/启动链的轻量事实与存在性，用于提交前复核和回退。
fn capture_targets(
    machine_dir: &Path,
    source: &super::source::SnapshotSource,
    manifest: &SnapshotManifest,
) -> Result<TargetArtifacts, ServiceError> {
    let disk = source.disk_path.clone();
    let disk_id = disk.with_file_name(format!(
        "{}.taovm-id",
        disk.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(SYSTEM_DISK)
    ));
    // 回执要求系统盘名/引导卷名固定；这里再核对一次，避免把回退目标指到别处。
    let disk_name = disk
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "当前系统盘文件名不可用")
        })?;
    if disk_name != manifest.disk.name || disk_name != SYSTEM_DISK {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前系统盘文件名与快照清单不一致，拒绝恢复",
        )
        .with_hint("保留现场并核对安装记录；不要手工替换系统盘文件名"));
    }
    let boot = source.boot_volume_path.clone();
    if boot.file_name().and_then(|name| name.to_str()) != Some(BOOT_VOLUME) {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前引导卷目录名不是 installed-boot，拒绝恢复",
        )
        .with_hint("保留现场并核对安装记录"));
    }
    let firmware = machine_dir
        .join("recovery")
        .join("firmware")
        .join(FIRMWARE_NAME);
    let nvram = machine_dir.join("recovery").join(NVRAM_NAME);
    let nvram_id = machine_dir.join("recovery").join(NVRAM_ID);
    // 中间目录（尤其 recovery/install、recovery/firmware）不能是 junction/
    // symlink：只查叶子会把对另一台机器安装目录的覆盖误当成机器内操作。
    for (path, label) in [
        (&disk, "当前系统盘路径"),
        (&disk_id, "当前系统盘身份路径"),
        (&boot, "当前引导卷路径"),
        (&firmware, "当前固件变量路径"),
        (&nvram, "当前 NVRAM 路径"),
        (&nvram_id, "当前 NVRAM 身份路径"),
    ] {
        ensure_path_chain_no_links(machine_dir, path, label)?;
    }

    let disk_meta = require_regular_no_link(&disk, "当前系统盘")?.ok_or_else(|| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前系统盘缺失，无法执行可回退的就地恢复",
        )
        .with_hint("保留现场并先核对安装记录；TaoVM 不会在目标不明时覆盖")
    })?;
    require_regular_no_link(&disk_id, "当前系统盘身份链接")?.ok_or_else(|| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前系统盘缺少可写磁盘身份硬链接，拒绝恢复",
        )
        .with_hint("保留现场并核对安装回执；不要用大小/时间戳代替身份链接")
    })?;
    if same_object(&disk, &disk_id)?.is_none_or(|same| !same) {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前系统盘与身份链接不是同一文件对象，拒绝恢复",
        )
        .with_hint("保留现场并核对安装回执与介质；不要替换磁盘身份链接"));
    }
    let boot_meta = require_real_dir_existing(&boot, "当前引导卷目录")?;
    let firmware_meta = require_regular_no_link(&firmware, "当前固件变量模板")?;
    let nvram_meta = require_regular_no_link(&nvram, "当前 NVRAM")?;
    let nvram_id_meta = require_regular_no_link(&nvram_id, "当前 NVRAM 身份链接")?;
    if nvram_id_meta.is_some() && nvram_meta.is_some() {
        if same_object(&nvram, &nvram_id)?.is_none_or(|same| !same) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "当前 NVRAM 与身份链接不是同一文件对象，拒绝恢复",
            )
            .with_hint("保留现场并核对恢复目录；不要替换 NVRAM 身份链接"));
        }
    } else if nvram_id_meta.is_some() && nvram_meta.is_none() {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前 NVRAM 身份链接存在但 NVRAM 文件缺失，拒绝恢复",
        )
        .with_hint("保留现场并核对恢复目录"));
    }
    Ok(TargetArtifacts {
        disk,
        disk_id,
        boot,
        firmware,
        nvram,
        nvram_id,
        disk_existed: true,
        disk_identity_existed: true,
        boot_existed: boot_meta.is_some(),
        firmware_existed: firmware_meta.is_some(),
        nvram_existed: nvram_meta.is_some(),
        nvram_identity_existed: nvram_id_meta.is_some(),
        disk_len: disk_meta.len(),
        disk_modified: disk_meta.modified().ok(),
        disk_created: disk_meta.created().ok(),
        boot_modified: boot_meta.and_then(|meta| meta.modified().ok()),
        firmware_len: firmware_meta.as_ref().map_or(0, |meta| meta.len()),
        firmware_modified: firmware_meta.and_then(|meta| meta.modified().ok()),
        nvram_len: nvram_meta.as_ref().map_or(0, |meta| meta.len()),
        nvram_modified: nvram_meta.and_then(|meta| meta.modified().ok()),
    })
}

/// 提交前复核目标盘/启动链没有被外部改动；任何变化都让已读的绑定失效。
fn recheck_targets(targets: &TargetArtifacts) -> Result<(), ServiceError> {
    let disk_meta = require_regular_no_link(&targets.disk, "当前系统盘")?.ok_or_else(|| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前系统盘在准备期间消失",
        )
    })?;
    if disk_meta.len() != targets.disk_len || disk_meta.modified().ok() != targets.disk_modified {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前系统盘在恢复准备期间发生变化，已取消提交",
        )
        .with_hint("确认没有其它程序在写盘后重新确认恢复"));
    }
    if same_object(&targets.disk, &targets.disk_id)?.is_none_or(|same| !same) {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前系统盘身份链接在准备期间发生变化，已取消提交",
        )
        .with_hint("保留现场并核对安装回执"));
    }
    let boot_meta = require_real_dir_existing(&targets.boot, "当前引导卷目录")?;
    if boot_meta.is_some() != targets.boot_existed
        || boot_meta.and_then(|meta| meta.modified().ok()) != targets.boot_modified
    {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前引导卷在恢复准备期间发生变化，已取消提交",
        )
        .with_hint("确认没有其它程序在写盘后重新确认恢复"));
    }
    let firmware_meta = require_regular_no_link(&targets.firmware, "当前固件变量模板")?;
    if firmware_meta.is_some() != targets.firmware_existed
        || firmware_meta.as_ref().map_or(0, |meta| meta.len()) != targets.firmware_len
        || firmware_meta.and_then(|meta| meta.modified().ok()) != targets.firmware_modified
    {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前固件变量模板在恢复准备期间发生变化，已取消提交",
        )
        .with_hint("确认没有其它程序在修改机器目录后重新确认恢复"));
    }
    let nvram_meta = require_regular_no_link(&targets.nvram, "当前 NVRAM")?;
    if nvram_meta.is_some() != targets.nvram_existed
        || nvram_meta.as_ref().map_or(0, |meta| meta.len()) != targets.nvram_len
        || nvram_meta.and_then(|meta| meta.modified().ok()) != targets.nvram_modified
    {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前 NVRAM 在恢复准备期间发生变化，已取消提交",
        )
        .with_hint("确认没有其它程序在修改机器目录后重新确认恢复"));
    }
    let nvram_id_meta = require_regular_no_link(&targets.nvram_id, "当前 NVRAM 身份链接")?;
    if nvram_id_meta.is_some() != targets.nvram_identity_existed
        || (targets.nvram_identity_existed
            && same_object(&targets.nvram, &targets.nvram_id)?.is_none_or(|same| !same))
    {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "当前 NVRAM 身份链接在恢复准备期间发生变化，已取消提交",
        )
        .with_hint("确认没有其它程序在修改机器目录后重新确认恢复"));
    }
    Ok(())
}

/// 移动一个路径到尚不存在的目标：拒绝链接/重解析点与覆盖。
fn move_no_replace(source: &Path, destination: &Path, label: &str) -> Result<(), ServiceError> {
    let metadata = std::fs::symlink_metadata(source).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法读取{label}：{error}"),
        )
        .with_hint("保留现场；恢复事务会在重开后按日志回退")
    })?;
    if taovm_restore::fsx::is_link_like(&metadata) || !(metadata.is_file() || metadata.is_dir()) {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("{label}是链接/重解析点或非普通文件/目录，拒绝移动"),
        )
        .with_hint("保留现场并检查机器目录；TaoVM 不会穿过链接提交或回退"));
    }
    match std::fs::symlink_metadata(destination) {
        Ok(_) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("{label}的目标位置已存在，拒绝覆盖"),
            )
            .with_hint("保留现场并检查恢复事务目录；不要手工删除或覆盖"));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取{label}的目标位置：{error}"),
            )
            .with_hint("保留现场并检查恢复事务目录"));
        }
    }
    if let Some(parent) = destination.parent() {
        ensure_real_dir(parent)?;
    }
    std::fs::rename(source, destination).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法移动{label}：{error}"),
        )
        .retryable(true)
        .with_hint("确认没有其他程序占用文件后重试；恢复事务会在重开后按日志回退")
    })
}

/// 路径存在时移动到暂存 displaced 目录；同样拒绝链接/覆盖。
fn move_if_exists_to_displaced(
    source: &Path,
    displaced_dir: &Path,
    name: &str,
    label: &str,
) -> Result<(), ServiceError> {
    match std::fs::symlink_metadata(source) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取{label}：{error}"),
            )
            .with_hint("保留现场；恢复事务会在重开后按日志回退"));
        }
        Ok(_) => {}
    }
    ensure_real_dir(displaced_dir)?;
    let mut destination = displaced_dir.join(name);
    if std::fs::symlink_metadata(&destination).is_ok() {
        let token = manifest::new_token();
        destination = displaced_dir.join(format!("{name}.{token}"));
    }
    move_no_replace(source, &destination, label)
}

/// 创建硬链接身份（目标必须不存在）；失败时保留现场。
fn create_identity_link(target: &Path, identity: &Path, label: &str) -> Result<(), ServiceError> {
    match std::fs::symlink_metadata(identity) {
        Ok(_) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("{label}身份链接位置已存在，拒绝覆盖"),
            )
            .with_hint("保留现场并检查恢复事务目录"));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取{label}身份链接位置：{error}"),
            )
            .with_hint("保留现场并检查恢复事务目录"));
        }
    }
    std::fs::hard_link(target, identity).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法建立{label}身份硬链接：{error}"),
        )
        .with_hint("确认文件系统支持硬链接；不要用复制或时间戳代替身份")
    })
}

/// 备份目录里保存的旧盘映射；方便用户重开后找回旧系统盘。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupManifest {
    schema: u32,
    txid: String,
    machine_id: MachineId,
    snapshot_id: SnapshotId,
    snapshot_label: String,
    manifest_sha256: String,
    disk_sha256: String,
    target_disk: String,
    backup_disk: String,
    target_boot: String,
    backup_boot: String,
    target_firmware: String,
    backup_firmware: String,
    target_nvram: String,
    backup_nvram: String,
}

impl SnapshotStore {
    /// 就地恢复实现。调用方已在 `SnapshotService` 做确认与单飞租约；这里再做
    /// 全部持久安全门禁与事务。
    pub(super) fn restore_inner(
        &self,
        request: &SnapshotRestoreRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotRestoreReport, ServiceError> {
        observer.observe(SnapshotProgress::starting(SnapshotPhase::Preparing));
        if !request.confirmed {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "恢复快照需要本机用户明确确认目标机器、系统盘与快照",
            )
            .with_hint(
                "在快照页确认对话框中确认；确认只对当时看到的那台机器/那块盘/那份快照有效",
            ));
        }
        let machine_id = request.machine_id;
        let layout = self.layout(machine_id)?;
        let machine_dir = layout.machine_dir().to_path_buf();
        let snapshot_dir = layout.snapshot_dir(request.snapshot_id);

        // 顺序是安全契约：独占修订维护（拒绝配置/重绑写入）→ 机器 OS 锁
        // （阻止生命周期操作提交）→ recovery 路径链与锁 → 最后读取并核对修订。
        // 这样不会在“读修订”与“取锁”之间被 start/stop/observe/recover 推进。
        let _maintenance = self.service.begin_maintenance(machine_id)?;
        let _machine_lock = match self.lock.try_acquire(machine_id) {
            Ok(Some(lock)) => lock,
            Ok(None) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "这台机器正被另一个操作占用，无法恢复快照",
                )
                .retryable(true)
                .with_hint("等启动/停止/安装/快照等操作结束后，确认机器关机再重试"));
            }
            Err(_) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "无法取得这台机器的操作锁",
                )
                .retryable(true)
                .with_hint("检查数据目录权限；若另一个 TaoVM 正在操作这台机器，等它结束后重试"));
            }
        };
        ensure_path_chain_no_links(&machine_dir, &machine_dir.join("recovery"), "恢复目录")?;
        let _recovery_lock = RecoveryLayout::open(&machine_dir)
            .and_then(|_| taovm_restore::store::RecoveryRunLock::acquire(&machine_dir))
            .map_err(|_| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "无法取得恢复目录排它锁，无法证明机器已停机",
                )
                .retryable(true)
                .with_hint("先正常关机并等待安装任务结束；恢复目录被占用时不会覆盖系统盘")
            })?;
        let machine = self.ensure_machine_active(machine_id)?;
        if machine.revision() != request.expected_machine_revision {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!(
                    "机器修订已从 {} 变为 {}，恢复确认已失效",
                    request.expected_machine_revision,
                    machine.revision()
                ),
            )
            .with_hint("刷新快照页后重新确认；不会把旧确认套到已变化的机器上"));
        }
        if let Some(reason) = super::delete::delete_start_blocker(&self.data_root, machine_id)? {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("快照删除事务尚未结算，拒绝恢复：{reason}"),
            )
            .with_hint("保留现场；重开管理器会先收敛快照删除事务，结算前不会覆盖系统盘"));
        }
        if let Some(blocker) = self.ubuntu_quiescence_blocker(&machine)? {
            return Err(
                ServiceError::new(ServiceErrorCode::SnapshotBlocked, blocker.message)
                    .with_hint(blocker.hint)
                    .retryable(true),
            );
        }
        if machine.spec().guest.family != taovm_domain::GuestFamily::Macos {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "停机快照就地恢复目前只支持 macOS",
            )
            .with_hint("Ubuntu 机器暂不支持就地恢复"));
        }
        let held = HeldLocks {
            machine: true,
            recovery: taovm_application::RecoveryLockFact::Held,
        };
        cancel.check()?;
        // 先做目标/快照/事务路径的祖先链检查，再结算旧日志：回退也会移动文件，
        // 不能先沿 recovery/install 或备份目录的 junction 去移机器外内容。
        for (relative, label) in [
            ("recovery", "恢复目录"),
            ("recovery/install", "安装目录"),
            ("recovery/install/system.raw", "系统盘路径"),
            ("recovery/install/system.raw.taovm-id", "系统盘身份路径"),
            ("recovery/install/installed-boot", "引导卷路径"),
            ("recovery/firmware", "固件目录"),
            ("recovery/firmware/edk2-vars.fd", "固件模板路径"),
            ("recovery/uefi-vars.fd", "NVRAM 路径"),
            ("recovery/uefi-vars.fd.taovm-id", "NVRAM 身份路径"),
            ("recovery/snapshot-restore", "恢复事务目录"),
        ] {
            ensure_path_chain_no_links(&machine_dir, &machine_dir.join(relative), label)?;
        }
        ensure_path_chain_no_links(layout.machine_dir(), &snapshot_dir, "快照目录")?;
        // 在任何来源探测/目标捕获之前先结算上一份恢复日志，且结算内部回退会
        // 再次逐段拒绝链接并核对备份缺失时的旧盘归属。
        let now = self.clock.now();
        settle_prior_restore_journal(&machine_dir, machine_id, now)?;
        let snapshot_meta = std::fs::symlink_metadata(&snapshot_dir).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照目录不存在，无法恢复",
            )
            .with_hint("刷新快照列表；TaoVM 不会恢复不存在的快照")
        })?;
        if taovm_restore::fsx::is_link_like(&snapshot_meta) || !snapshot_meta.is_dir() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照目录是链接/重解析点或不是真实目录，拒绝恢复",
            )
            .with_hint("保留现场并检查快照目录；TaoVM 不会穿过链接恢复"));
        }
        let (facts, source_probe) = self.facts_for_restore(machine_id, &held)?;
        let readiness = taovm_application::evaluate_quiescence(&facts);
        if !readiness.ready {
            return Err(super::blocked_error(&readiness));
        }
        let source = source_probe.ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "一致性检查通过但取不到当前安装来源，拒绝恢复",
            )
            .with_hint("重新准备这台机器后再试")
        })?;

        let manifest =
            read_manifest(&layout.manifest_path(request.snapshot_id)).map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("快照清单不可读：{}", error.as_str()),
                )
                .with_hint("保留快照目录并创建一个新快照；不要手工编辑清单")
            })?;
        manifest
            .validate(request.snapshot_id, machine_id)
            .map_err(|reason| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("快照清单不可信：{reason}"),
                )
                .with_hint("保留快照目录并创造一个独立新快照；不要手工编辑清单")
            })?;
        if manifest.schema < taovm_application::SNAPSHOT_MIN_CLONE_SCHEMA {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "旧版本快照缺少引导卷/运行时身份，不能安全就地恢复",
            )
            .with_hint("重新创建一份 v2 快照；旧快照仍可查看/校验/保留"));
        }
        if manifest.state != SnapshotState::Complete {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照尚未发布完成，不能恢复",
            )
            .with_hint("等创建结束或重试快照；半成品不会覆盖现行系统盘"));
        }
        let manifest_digest = manifest.digest().map_err(|reason| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法计算快照清单摘要：{reason}"),
            )
            .with_hint("保留快照目录并重新创建；不要手工编辑清单")
        })?;
        // 请求绑定核对：确认的是当时列表里的状态/尝试/盘名/大小/摘要。
        if request.expected_snapshot_state != manifest.state
            || request.expected_snapshot_attempt != manifest.attempt
            || request.expected_disk_name != manifest.disk.name
            || request.expected_disk_bytes != manifest.disk.bytes
            || !request
                .expected_disk_sha256
                .eq_ignore_ascii_case(&manifest.disk.sha256)
        {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照在用户确认后发生了变化，恢复确认已失效",
            )
            .with_hint("刷新快照列表后重新确认；不会把旧确认套到已变化的快照上"));
        }
        // 当前安装链必须仍绑定同一运行时/固件引导链；否则恢复旧盘会带回不一致的
        // 启动记录。清单 validate 已核对固件模板与快照运行时摘要一致。
        let current_lock = machine.runtime().cloned().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "当前机器没有运行时绑定，无法证明恢复后的启动链",
            )
            .with_hint("先在运行环境设置中绑定运行时；不会自动切换到未核对的版本")
        })?;
        let manifest_lock = manifest.runtime_lock.as_ref().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照没有运行时绑定，无法保留启动链",
            )
            .with_hint("重新创建一份 v2 快照")
        })?;
        if !current_lock.same_boot_chain(manifest_lock) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "当前机器的运行时/固件绑定与快照记录的启动链不一致",
            )
            .with_hint("恢复只允许在仍使用同一引导链的机器上进行；不会自动换绑运行时"));
        }
        let snapshot_runtime = manifest.runtime.as_ref().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照没有完整运行时身份，无法证明恢复后的启动链",
            )
            .with_hint("重新创建一份 v2 快照")
        })?;
        if snapshot_runtime.api != source.runtime.api
            || !snapshot_runtime
                .manifest_sha256
                .eq_ignore_ascii_case(&source.runtime.manifest_sha256)
        {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照记录的运行时身份与当前安装记录不一致",
            )
            .with_hint("保留现场并重新创建快照；不会把不同运行时链的盘恢复到当前机器"));
        }
        if manifest.spec.is_none() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照没有记录机器配置，拒绝恢复",
            )
            .with_hint("重新创建快照；不要手工编辑清单"));
        }
        let target_disk_relative = relative_text(&machine_dir, &source.disk_path)?;
        if manifest.source.system_disk_relative != target_disk_relative {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照记录的来源系统盘位置与当前机器的系统盘不一致",
            )
            .with_hint("保留现场；TaoVM 只恢复同一台机器/同一块盘对应的快照"));
        }
        if let Some(expected_boot) = manifest.source.boot_volume_relative.as_deref() {
            let current_boot = relative_text(&machine_dir, &source.boot_volume_path)?;
            if expected_boot != current_boot {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "快照记录的引导卷位置与当前机器不一致，拒绝恢复",
                )
                .with_hint("保留现场并核对安装记录"));
            }
        }
        let targets = capture_targets(&machine_dir, &source, &manifest)?;
        if targets.disk_len != request.expected_disk_bytes {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!(
                    "当前系统盘大小 {} 与确认时的 {} 不一致，恢复确认已失效",
                    targets.disk_len, request.expected_disk_bytes
                ),
            )
            .with_hint("刷新快照页并重新确认；不会覆盖已变化的系统盘"));
        }

        // 只读全量校验：在创建事务目录/暂存文件之前完成，拒绝时机器目录不留下
        // 恢复事务痕迹。
        verify_snapshot_artifacts(
            &layout,
            &manifest,
            &manifest_digest,
            &targets,
            cancel,
            observer,
        )?;
        ensure_restore_space(&machine_dir, &manifest, self.limits)?;
        cancel.check()?;
        let now = self.clock.now();

        let txid = manifest::new_token();
        let staging_relative = format!("recovery/{RESTORE_ROOT}/{STAGING_DIR}/{txid}");
        let backup_relative = format!("recovery/{RESTORE_ROOT}/{BACKUPS_DIR}/{txid}");
        let mut journal = RestoreJournal {
            schema: RESTORE_SCHEMA,
            txid: txid.clone(),
            machine_id,
            snapshot_id: request.snapshot_id,
            snapshot_label: super::bounded_label(&manifest.label, "未命名快照"),
            machine_revision: request.expected_machine_revision,
            manifest_sha256: manifest_digest.clone(),
            disk_sha256: manifest.disk.sha256.clone(),
            disk_bytes: manifest.disk.bytes,
            boot_bytes: manifest.boot_volume.as_ref().map_or(0, |boot| boot.bytes),
            firmware_bytes: manifest.firmware_vars.as_ref().map_or(0, |file| file.bytes),
            nvram_bytes: manifest.nvram.as_ref().map_or(0, |file| file.bytes),
            target_disk_relative: target_disk_relative.clone(),
            target_disk_identity_relative: format!("{target_disk_relative}.taovm-id"),
            target_boot_relative: relative_text(&machine_dir, &targets.boot)?,
            target_firmware_relative: relative_text(&machine_dir, &targets.firmware)?,
            target_nvram_relative: relative_text(&machine_dir, &targets.nvram)?,
            target_nvram_identity_relative: relative_text(&machine_dir, &targets.nvram_id)?,
            target_disk_existed: targets.disk_existed,
            target_disk_identity_existed: targets.disk_identity_existed,
            target_boot_existed: targets.boot_existed,
            target_firmware_existed: targets.firmware_existed,
            target_nvram_existed: targets.nvram_existed,
            target_nvram_identity_existed: targets.nvram_identity_existed,
            staging_relative,
            backup_relative,
            phase: RestoreJournalPhase::Staging,
            message: None,
            hint: None,
            started_at: now,
            updated_at: now,
        };
        // 纯复制阶段尚未触碰现存盘；初始日志不强制目录刷盘，关键顺序由
        // `committing` 写入并同步后再移动文件来建立。
        write_journal_inner(&machine_dir, &journal, false)?;
        let staging_dir = resolve_relative(&machine_dir, &journal.staging_relative, "暂存目录")?;
        let staging_parent = restore_root(&machine_dir).join(STAGING_DIR);
        ensure_durable_dir(&machine_dir, &staging_parent, "恢复暂存根目录")?;
        match std::fs::create_dir(&staging_dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "恢复暂存目录已存在，拒绝复用",
                )
                .with_hint("保留现场并检查恢复事务目录"));
            }
            Err(error) => {
                let _ = mark_failed(
                    &machine_dir,
                    &mut journal,
                    format!("无法创建恢复暂存目录：{error}"),
                    self.clock.now(),
                );
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法创建恢复暂存目录：{error}"),
                )
                .retryable(true)
                .with_hint("检查数据目录权限"));
            }
        }
        ensure_real_dir(&staging_dir)?;
        // 暂存目录项本身必须先落入父目录，后续 `committing` 的持久顺序才能把
        // staging/<txid> 认作本次事务的可恢复暂存现场。
        sync_directory(&staging_parent)?;

        let outcome =
            self.stage_restore_artifacts(&layout, &manifest, &staging_dir, cancel, observer);
        if let Err(error) = outcome {
            let mut journal_for_fail = journal.clone();
            let (message, hint) = if error.code() == ServiceErrorCode::Cancelled {
                (
                    "恢复已取消；原系统盘未被修改".to_owned(),
                    Some("已复制到暂存的内容保留；需要时重新确认恢复".to_owned()),
                )
            } else {
                (
                    truncate_issue_text(error.message()),
                    Some("原系统盘未被修改；确认原因后可重新确认恢复".to_owned()),
                )
            };
            let _ = mark_failed(
                &machine_dir,
                &mut journal_for_fail,
                message,
                self.clock.now(),
            );
            if let Some(hint) = hint {
                journal_for_fail.hint = Some(hint);
                let _ = write_journal(&machine_dir, &journal_for_fail);
            }
            return Err(error);
        }
        // 在任何现存文件变动之前做最后一次取消、修订、目标事实复核。
        if let Err(error) = cancel.check() {
            let _ = mark_failed(
                &machine_dir,
                &mut journal,
                "恢复已取消；原系统盘未被修改".to_owned(),
                self.clock.now(),
            );
            return Err(error);
        }
        let latest_machine = self.service.get_machine(machine_id)?;
        if latest_machine.revision() != request.expected_machine_revision {
            let _ = mark_failed(
                &machine_dir,
                &mut journal,
                "机器修订在恢复准备期间发生变化，已取消提交".to_owned(),
                self.clock.now(),
            );
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "机器修订在恢复准备期间发生变化，已取消提交",
            )
            .with_hint("刷新快照页后重新确认；不会把旧确认套到已变化的机器上"));
        }
        if let Err(error) = recheck_targets(&targets) {
            let _ = mark_failed(
                &machine_dir,
                &mut journal,
                truncate_issue_text(error.message()),
                self.clock.now(),
            );
            return Err(error);
        }
        // 暂存文件和目录项全部落盘后再写 `staged`；失败仍在现存盘未改动阶段。
        if let Err(error) = sync_tree_directories(&staging_dir, 0) {
            let _ = mark_failed(
                &machine_dir,
                &mut journal,
                truncate_issue_text(error.message()),
                self.clock.now(),
            );
            return Err(error);
        }
        // 在 `staged` 之前先落盘旧目标指印：之后即使日志停在 staged 且备份
        // 目录项在断电中丢失，也能凭指印证明现存目标是否仍是旧盘。
        if let Err(error) =
            write_precommit_stamps(&machine_dir, &journal, &targets, self.limits, cancel)
        {
            let _ = mark_failed(
                &machine_dir,
                &mut journal,
                truncate_issue_text(error.message()),
                self.clock.now(),
            );
            return Err(error);
        }
        journal.phase = RestoreJournalPhase::Staged;
        journal.updated_at = self.clock.now();
        write_journal_inner(&machine_dir, &journal, false)?;

        // 备份目录先建立并写入可读映射，再进入提交阶段。
        let backup_dir = resolve_relative(&machine_dir, &journal.backup_relative, "备份目录")?;
        let backup_parent = restore_root(&machine_dir).join(BACKUPS_DIR);
        ensure_durable_dir(&machine_dir, &backup_parent, "恢复备份根目录")?;
        match std::fs::create_dir(&backup_dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = mark_failed(
                    &machine_dir,
                    &mut journal,
                    "恢复备份目录已存在，拒绝复用".to_owned(),
                    self.clock.now(),
                );
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "恢复备份目录已存在，拒绝复用",
                )
                .with_hint("保留现场并检查恢复事务目录"));
            }
            Err(error) => {
                let _ = mark_failed(
                    &machine_dir,
                    &mut journal,
                    format!("无法创建恢复备份目录：{error}"),
                    self.clock.now(),
                );
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法创建恢复备份目录：{error}"),
                )
                .retryable(true)
                .with_hint("检查数据目录权限"));
            }
        }
        ensure_real_dir(&backup_dir)?;
        // 备份目录项（承载旧盘/旧启动链的目录）在提交前先同步到 backups 父目录。
        sync_directory(&backup_parent)?;
        let backup_manifest = BackupManifest {
            schema: 1,
            txid: txid.clone(),
            machine_id,
            snapshot_id: request.snapshot_id,
            snapshot_label: journal.snapshot_label.clone(),
            manifest_sha256: manifest_digest.clone(),
            disk_sha256: manifest.disk.sha256.clone(),
            target_disk: journal.target_disk_relative.clone(),
            backup_disk: format!("{}/{}", journal.backup_relative, SYSTEM_DISK),
            target_boot: journal.target_boot_relative.clone(),
            backup_boot: format!("{}/{}", journal.backup_relative, BOOT_VOLUME),
            target_firmware: journal.target_firmware_relative.clone(),
            backup_firmware: format!("{}/firmware/{}", journal.backup_relative, FIRMWARE_NAME),
            target_nvram: journal.target_nvram_relative.clone(),
            backup_nvram: format!("{}/{}", journal.backup_relative, NVRAM_NAME),
        };
        if let Err(error) =
            taovm_restore::fsx::write_json_new(&backup_dir.join("backup.json"), &backup_manifest)
        {
            let _ = mark_failed(
                &machine_dir,
                &mut journal,
                "无法写入旧盘备份映射".to_owned(),
                self.clock.now(),
            );
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法写入旧盘备份映射（{:?}）", error.code()),
            )
            .with_hint("检查数据目录权限；现存系统盘未改动"));
        }
        journal.phase = RestoreJournalPhase::Committing;
        journal.updated_at = self.clock.now();
        write_journal_inner(&machine_dir, &journal, true)?;

        let commit_result = commit_artifacts(
            &machine_dir,
            &manifest,
            &staging_dir,
            &backup_dir,
            &journal,
            cancel,
        );
        if let Err(error) = commit_result {
            let rollback_result =
                rollback_transaction(&machine_dir, &mut journal, self.clock.now());
            return match rollback_result {
                Ok(()) => {
                    let mut failure = ServiceError::new(
                        error.code(),
                        format!("{}；已自动回退到原系统盘，旧盘与旧启动链保持可用", error.message()),
                    );
                    if let Some(hint) = error.hint() {
                        failure = failure.with_hint(format!(
                            "{hint}；原系统盘已回退，恢复事务留下的新副本保留在暂存目录"
                        ));
                    } else {
                        failure = failure.with_hint(
                            "已自动回退到原系统盘；恢复事务留下的新副本保留在暂存目录",
                        );
                    }
                    Err(failure)
                }
                Err(rollback_error) => Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!(
                        "恢复提交失败（{}），且自动回退未完成：{}",
                        error.message(),
                        rollback_error.message()
                    ),
                )
                .with_hint(
                    "保留现场；恢复事务日志处于回退中，机器不会被视为可启动；重开管理器会继续尝试回退，旧盘备份仍在备份目录",
                )),
            };
        }

        journal.phase = RestoreJournalPhase::Committed;
        journal.updated_at = self.clock.now();
        journal.message = None;
        journal.hint = None;
        if let Err(error) = write_journal_inner(&machine_dir, &journal, true) {
            let _ = rollback_transaction(&machine_dir, &mut journal, self.clock.now());
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("恢复内容已替换但完成日志未能写回：{}", error.message()),
            )
            .with_hint("已尝试回退到原系统盘；重开管理器会按持久日志继续结算"));
        }
        let completed_at = self.clock.now();
        Ok(SnapshotRestoreReport {
            machine_id,
            snapshot_id: request.snapshot_id,
            snapshot_label: journal.snapshot_label.clone(),
            restored_bytes: manifest.disk.bytes,
            disk_sha256: manifest.disk.sha256.clone(),
            boot_volume_bytes: manifest.boot_volume.as_ref().map_or(0, |boot| boot.bytes),
            backup_relative: journal.backup_relative.clone(),
            completed_at,
            warnings: vec![
                format!(
                    "旧系统盘、旧引导卷、旧固件变量与旧 NVRAM 已保留在备份目录 {}；TaoVM 不自动删除旧盘",
                    journal.backup_relative
                ),
                "恢复只替换本机系统盘与启动链；来宾账户、密钥与应用数据回到快照时刻，请在来宾内核对敏感身份"
                    .to_owned(),
            ],
        })
    }

    /// 只读查询最近一次恢复事务状态；没有事务返回 `None`。
    pub(super) fn restore_status_inner(
        &self,
        machine_id: MachineId,
    ) -> Result<Option<SnapshotRestoreStatus>, ServiceError> {
        self.ensure_machine_active(machine_id)?;
        let layout = self.layout(machine_id)?;
        match read_journal(layout.machine_dir(), machine_id)? {
            Some(journal) => Ok(Some(journal.status())),
            None => Ok(None),
        }
    }

    /// 复制并全量复核暂存内容；失败/取消时日志标记为 `Failed`，现存盘未改动。
    fn stage_restore_artifacts(
        &self,
        layout: &SnapshotLayout,
        manifest: &SnapshotManifest,
        staging_dir: &Path,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<(), ServiceError> {
        let id = manifest.snapshot_id;
        let no_reserve = CopyLimits {
            reserve_bytes: 0,
            ..self.limits
        };
        let total = manifest
            .disk
            .bytes
            .saturating_add(manifest.boot_volume.as_ref().map_or(0, |boot| boot.bytes))
            .saturating_add(manifest.firmware_vars.as_ref().map_or(0, |file| file.bytes))
            .saturating_add(manifest.nvram.as_ref().map_or(0, |file| file.bytes));
        let mut done = 0_u64;
        let mut written = 0_u64;
        let report_progress =
            |observer: &dyn SnapshotObserver, phase: SnapshotPhase, done: u64, written: u64| {
                observer.observe(SnapshotProgress {
                    phase,
                    bytes_done: done.min(total),
                    bytes_total: total,
                    written_bytes: written,
                });
            };

        // 系统盘：复制到独立暂存文件，复制过程计算并比对完整 SHA-256；随后再
        // 只读重读暂存文件做一次完整复核。
        observer.observe(SnapshotProgress::starting(SnapshotPhase::Copying));
        let disk_source = layout.disk_path(id, &manifest.disk.name);
        let plan = copy::CopyPlan {
            logical_bytes: manifest.disk.bytes,
            payload_bytes: manifest.disk.stored_bytes,
            sha256: manifest.disk.sha256.clone(),
        };
        let staging_disk = staging_dir.join(SYSTEM_DISK);
        let disk_staged = copy::copy_planned_manifest(
            &disk_source,
            &staging_disk,
            &plan,
            cancel,
            no_reserve,
            &mut |file_done, _, file_written| {
                let current_done = done.saturating_add(file_done);
                let current_written = written.saturating_add(file_written);
                report_progress(
                    observer,
                    SnapshotPhase::Copying,
                    current_done,
                    current_written,
                );
            },
        )?;
        let disk_report = disk_staged.report().clone();
        done = done.saturating_add(manifest.disk.bytes);
        written = written.saturating_add(disk_report.stored_bytes);
        observer.observe(SnapshotProgress {
            phase: SnapshotPhase::Verifying,
            bytes_done: done,
            bytes_total: total,
            written_bytes: written,
        });
        let (disk_ok, _checked, disk_issues) = copy::verify_existing(
            &staging_disk,
            manifest.disk.bytes,
            &manifest.disk.sha256,
            None,
            cancel,
            |_, _| {},
        )?;
        if !disk_ok || !disk_issues.is_empty() {
            return Err(damaged_error("暂存系统盘", &disk_issues));
        }

        // 引导卷目录。
        let boot = manifest.boot_volume.as_ref().ok_or_else(|| {
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "快照没有引导卷副本")
        })?;
        let boot_plan = super::boot::BootPlan::from_manifest(boot)?;
        let staging_boot = staging_dir.join(BOOT_VOLUME);
        super::boot::copy_directory(
            &layout.boot_root(id),
            &staging_boot,
            &boot_plan,
            cancel,
            no_reserve,
            |file_done, _, file_written| {
                report_progress(
                    observer,
                    SnapshotPhase::Copying,
                    done.saturating_add(file_done),
                    written.saturating_add(file_written),
                );
            },
        )?;
        done = done.saturating_add(boot.bytes);
        let (boot_ok, _checked, boot_issues) =
            super::boot::verify_directory(&staging_boot, boot, cancel)?;
        if !boot_ok || !boot_issues.is_empty() {
            return Err(damaged_error("暂存引导卷", &boot_issues));
        }

        // 固件变量模板。
        let firmware = manifest.firmware_vars.as_ref().ok_or_else(|| {
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "快照没有固件变量副本")
        })?;
        let staging_firmware_dir = staging_dir.join("firmware");
        ensure_real_dir(&staging_firmware_dir)?;
        let staging_firmware = staging_firmware_dir.join(FIRMWARE_NAME);
        let firmware_plan = copy::CopyPlan {
            logical_bytes: firmware.bytes,
            payload_bytes: firmware.stored_bytes,
            sha256: firmware.sha256.clone(),
        };
        copy::copy_planned_manifest(
            &layout.firmware_path(id, &firmware.name),
            &staging_firmware,
            &firmware_plan,
            cancel,
            no_reserve,
            &mut |_, _, _| {},
        )?;
        let (firmware_ok, _, firmware_issues) = copy::verify_existing(
            &staging_firmware,
            firmware.bytes,
            &firmware.sha256,
            None,
            cancel,
            |_, _| {},
        )?;
        if !firmware_ok || !firmware_issues.is_empty() {
            return Err(damaged_error("暂存固件变量", &firmware_issues));
        }
        done = done.saturating_add(firmware.bytes);

        // 真实 NVRAM。
        let nvram = manifest.nvram.as_ref().ok_or_else(|| {
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "快照没有真实 NVRAM")
        })?;
        let staging_nvram = staging_dir.join(NVRAM_NAME);
        let nvram_plan = copy::CopyPlan {
            logical_bytes: nvram.bytes,
            payload_bytes: nvram.stored_bytes,
            sha256: nvram.sha256.clone(),
        };
        copy::copy_planned_manifest(
            &layout.nvram_path(id),
            &staging_nvram,
            &nvram_plan,
            cancel,
            no_reserve,
            &mut |_, _, _| {},
        )?;
        let (nvram_ok, _, nvram_issues) = copy::verify_existing(
            &staging_nvram,
            nvram.bytes,
            &nvram.sha256,
            None,
            cancel,
            |_, _| {},
        )?;
        if !nvram_ok || !nvram_issues.is_empty() {
            return Err(damaged_error("暂存 NVRAM", &nvram_issues));
        }
        done = done.saturating_add(nvram.bytes);
        written = written.saturating_add(0);
        observer.observe(SnapshotProgress {
            phase: SnapshotPhase::Verifying,
            bytes_done: done,
            bytes_total: total,
            written_bytes: written,
        });
        Ok(())
    }
}

/// 把未到提交阶段的日志标成 `Failed` 并写回。
fn mark_failed(
    machine_dir: &Path,
    journal: &mut RestoreJournal,
    message: String,
    now: Timestamp,
) -> Result<(), ServiceError> {
    journal.phase = RestoreJournalPhase::Failed;
    journal.updated_at = now;
    journal.message = Some(truncate_issue_text(&message));
    journal.hint = None;
    write_journal_inner(machine_dir, journal, false)
}

/// 同步一组提交屏障目录；每段都先拒绝链接/非目录，再同步父目录项。
fn sync_durable_dirs(machine_dir: &Path, dirs: &[PathBuf]) -> Result<(), ServiceError> {
    for dir in dirs {
        ensure_path_chain_no_links(machine_dir, dir, "提交屏障目录")?;
        let metadata = std::fs::symlink_metadata(dir).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取提交屏障目录信息：{error}"),
            )
            .retryable(true)
            .with_hint("检查数据目录权限与占用后重试")
        })?;
        if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "提交屏障目录是链接/重解析点或不是目录，拒绝提交",
            )
            .with_hint("保留现场并检查恢复事务目录"));
        }
        sync_directory(dir)?;
    }
    Ok(())
}

/// 执行提交阶段的文件替换；任何一步失败由调用方触发回退。
///
/// 先移完全部旧工件并同步备份/目标父目录，再放入全部新工件并同步目标父目录，
/// 建立“旧盘可找回”与“新盘到位”之间的持久屏障，避免断电重排把半提交当完成。
/// 最终回执路径先检查原始链、再按 canonical 恒等比较，兼容 Windows 8.3 短路径。
fn commit_artifacts(
    machine_dir: &Path,
    manifest: &SnapshotManifest,
    _staging_dir: &Path,
    _backup_dir: &Path,
    journal: &RestoreJournal,
    cancel: &CancelToken,
) -> Result<(), ServiceError> {
    let target_disk = resolve_checked(machine_dir, &journal.target_disk_relative, "目标系统盘")?;
    let target_disk_id = resolve_checked(
        machine_dir,
        &journal.target_disk_identity_relative,
        "系统盘身份",
    )?;
    let target_boot = resolve_checked(machine_dir, &journal.target_boot_relative, "引导卷")?;
    let target_firmware =
        resolve_checked(machine_dir, &journal.target_firmware_relative, "固件变量")?;
    let target_nvram = resolve_checked(machine_dir, &journal.target_nvram_relative, "NVRAM")?;
    let target_nvram_id = resolve_checked(
        machine_dir,
        &journal.target_nvram_identity_relative,
        "NVRAM 身份",
    )?;
    let staging_dir = resolve_checked(machine_dir, &journal.staging_relative, "暂存目录")?;
    let backup_dir = resolve_checked(machine_dir, &journal.backup_relative, "备份目录")?;
    let backup_disk = backup_dir.join(SYSTEM_DISK);
    let backup_disk_id = backup_dir.join(SYSTEM_DISK_ID);
    let backup_boot = backup_dir.join(BOOT_VOLUME);
    let backup_firmware_dir = backup_dir.join("firmware");
    let backup_firmware = backup_firmware_dir.join(FIRMWARE_NAME);
    let backup_nvram = backup_dir.join(NVRAM_NAME);
    let backup_nvram_id = backup_dir.join(NVRAM_ID);
    let staging_disk = staging_dir.join(SYSTEM_DISK);
    let staging_boot = staging_dir.join(BOOT_VOLUME);
    let staging_firmware = staging_dir.join("firmware").join(FIRMWARE_NAME);
    let staging_nvram = staging_dir.join(NVRAM_NAME);
    let install_parent = machine_dir.join("recovery").join("install");
    let firmware_parent = machine_dir.join("recovery").join("firmware");
    let recovery_parent = machine_dir.join("recovery");

    // 1) 先把全部旧工件移入备份（尚未放入任何新工件）。
    move_no_replace(&target_disk, &backup_disk, "旧系统盘")?;
    move_no_replace(&target_disk_id, &backup_disk_id, "旧系统盘身份链接")?;
    if journal.target_boot_existed {
        move_no_replace(&target_boot, &backup_boot, "旧引导卷目录")?;
    }
    ensure_durable_dir(machine_dir, &backup_firmware_dir, "备份固件目录")?;
    if journal.target_firmware_existed {
        move_no_replace(&target_firmware, &backup_firmware, "旧固件变量模板")?;
    }
    if journal.target_nvram_existed {
        move_no_replace(&target_nvram, &backup_nvram, "旧 NVRAM")?;
    }
    if journal.target_nvram_identity_existed {
        move_no_replace(&target_nvram_id, &backup_nvram_id, "旧 NVRAM 身份链接")?;
    }
    cancel.check()?;
    // 屏障 A：旧盘/旧启动链已落入备份目录且备份目录项落盘后，才允许放入新盘。
    // 目标父目录的改名结果在屏障 B 同步；旧盘可找回性只依赖备份先持久。
    sync_durable_dirs(
        machine_dir,
        &[backup_dir.clone(), backup_firmware_dir.clone()],
    )?;

    // 2) 再放入新盘/新引导卷/新固件/新 NVRAM 并重建身份硬链接。
    move_no_replace(&staging_disk, &target_disk, "暂存系统盘")?;
    create_identity_link(&target_disk, &target_disk_id, "系统盘")?;
    move_no_replace(&staging_boot, &target_boot, "暂存引导卷目录")?;
    move_no_replace(&staging_firmware, &target_firmware, "暂存固件变量模板")?;
    move_no_replace(&staging_nvram, &target_nvram, "暂存 NVRAM")?;
    create_identity_link(&target_nvram, &target_nvram_id, "NVRAM")?;
    cancel.check()?;
    // 屏障 B：新工件目标父目录项落盘后再做最终全量复核与写 `committed` 日志。
    sync_durable_dirs(
        machine_dir,
        &[install_parent, firmware_parent, recovery_parent],
    )?;

    // 提交后的最终全量复核：盘/引导卷/固件/NVRAM 与身份链接必须重新通过校验；
    // 任何一项不符都返回错误，由调用方回退旧盘。
    let snapshot_layout = SnapshotLayout::new(machine_dir.to_path_buf());
    let snapshot_disk = snapshot_layout.disk_path(manifest.snapshot_id, &manifest.disk.name);
    let (disk_ok, _checked, disk_issues) = copy::verify_existing(
        &target_disk,
        manifest.disk.bytes,
        &manifest.disk.sha256,
        Some(&snapshot_disk),
        &CancelToken::new(),
        |_, _| {},
    )?;
    if !disk_ok || !disk_issues.is_empty() {
        return Err(damaged_error("恢复后的系统盘", &disk_issues));
    }
    if same_object(&target_disk, &target_disk_id)?.is_none_or(|same| !same) {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "恢复后的系统盘与身份链接不是同一文件对象",
        )
        .with_hint("保留现场；恢复事务将回退到旧盘"));
    }
    let boot = manifest.boot_volume.as_ref().ok_or_else(|| {
        ServiceError::new(ServiceErrorCode::SnapshotBlocked, "快照没有引导卷副本")
    })?;
    let (boot_ok, _, boot_issues) =
        super::boot::verify_directory(&target_boot, boot, &CancelToken::new())?;
    if !boot_ok || !boot_issues.is_empty() {
        return Err(damaged_error("恢复后的引导卷", &boot_issues));
    }
    let firmware = manifest.firmware_vars.as_ref().ok_or_else(|| {
        ServiceError::new(ServiceErrorCode::SnapshotBlocked, "快照没有固件变量副本")
    })?;
    let (firmware_ok, _, firmware_issues) = copy::verify_existing(
        &target_firmware,
        firmware.bytes,
        &firmware.sha256,
        None,
        &CancelToken::new(),
        |_, _| {},
    )?;
    if !firmware_ok || !firmware_issues.is_empty() {
        return Err(damaged_error("恢复后的固件变量", &firmware_issues));
    }
    let nvram = manifest.nvram.as_ref().ok_or_else(|| {
        ServiceError::new(ServiceErrorCode::SnapshotBlocked, "快照没有真实 NVRAM")
    })?;
    let (nvram_ok, _, nvram_issues) = copy::verify_existing(
        &target_nvram,
        nvram.bytes,
        &nvram.sha256,
        None,
        &CancelToken::new(),
        |_, _| {},
    )?;
    if !nvram_ok || !nvram_issues.is_empty() {
        return Err(damaged_error("恢复后的 NVRAM", &nvram_issues));
    }
    if same_object(&target_nvram, &target_nvram_id)?.is_none_or(|same| !same) {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "恢复后的 NVRAM 与身份链接不是同一文件对象",
        )
        .with_hint("保留现场；恢复事务将回退到旧盘"));
    }
    // 安装回执的轻量身份核对：盘身份链接/引导卷/大小必须保持可启动。
    let layout = RecoveryLayout::open(machine_dir).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("恢复后恢复目录绑定不可核对（{:?}）", error.code()),
        )
        .with_hint("保留现场；恢复事务将回退到旧盘")
    })?;
    let record = taovm_restore::store::read_record(machine_dir).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("恢复后安装记录不可核对（{:?}）", error.code()),
        )
        .with_hint("保留现场；恢复事务将回退到旧盘")
    })?;
    let receipt = record.media.as_ref().ok_or_else(|| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "恢复后安装记录缺少介质回执",
        )
        .with_hint("保留现场；恢复事务将回退到旧盘")
    })?;
    let path_mismatch = || {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "恢复后安装回执路径与目标位置不一致",
        )
        .with_hint("保留现场；恢复事务将回退到旧盘")
    };
    let expected_system = layout.install_dir().join(SYSTEM_DISK);
    let expected_boot = layout.install_dir().join(BOOT_VOLUME);
    // canonical 恒等比较会解析链接，因此必须先分别证明原始路径链没有重解析点；
    // 短路径和长路径指向同一文件才通过，缺失、越界或不同位置仍按原错误回退。
    for (path, label) in [
        (&receipt.system_path, "恢复后回执系统盘路径"),
        (&receipt.boot_volume_path, "恢复后回执引导卷路径"),
        (&expected_system, "恢复后预期系统盘路径"),
        (&expected_boot, "恢复后预期引导卷路径"),
    ] {
        ensure_path_chain_no_links(machine_dir, path, label).map_err(|_| path_mismatch())?;
    }
    let system_matches = taovm_restore::fsx::same_canonical_path(
        &receipt.system_path,
        &expected_system,
        "restored system disk",
    )
    .map_err(|_| path_mismatch())?;
    let boot_matches = taovm_restore::fsx::same_canonical_path(
        &receipt.boot_volume_path,
        &expected_boot,
        "restored boot volume",
    )
    .map_err(|_| path_mismatch())?;
    if !system_matches || !boot_matches {
        return Err(path_mismatch());
    }
    receipt.verify_installed_identity().map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("恢复后安装介质身份核对失败（{:?}）", error.code()),
        )
        .with_hint("保留现场；恢复事务将回退到旧盘")
    })?;
    Ok(())
}

/// 回退事务：把备份移回原位置，新内容保留到暂存 displaced 目录；幂等、拒绝链接。
pub(super) fn rollback_transaction(
    machine_dir: &Path,
    journal: &mut RestoreJournal,
    now: Timestamp,
) -> Result<(), ServiceError> {
    // 路径链必须在任何移动/补建目录之前逐段核对：recovery/install、backups/<txid>
    // 或 staging/<txid> 若是 junction/symlink，回退会把机器外文件当旧盘移走。
    let staging_dir = resolve_checked(machine_dir, &journal.staging_relative, "暂存目录")?;
    let backup_dir = resolve_checked(machine_dir, &journal.backup_relative, "备份目录")?;
    let target_disk = resolve_checked(machine_dir, &journal.target_disk_relative, "目标系统盘")?;
    let target_disk_id = resolve_checked(
        machine_dir,
        &journal.target_disk_identity_relative,
        "系统盘身份",
    )?;
    let target_boot = resolve_checked(machine_dir, &journal.target_boot_relative, "引导卷")?;
    let target_firmware =
        resolve_checked(machine_dir, &journal.target_firmware_relative, "固件变量")?;
    let target_nvram = resolve_checked(machine_dir, &journal.target_nvram_relative, "NVRAM")?;
    let target_nvram_id = resolve_checked(
        machine_dir,
        &journal.target_nvram_identity_relative,
        "NVRAM 身份",
    )?;
    let backup_disk = backup_dir.join(SYSTEM_DISK);
    let backup_disk_id = backup_dir.join(SYSTEM_DISK_ID);
    let backup_boot = backup_dir.join(BOOT_VOLUME);
    let backup_firmware_dir = backup_dir.join("firmware");
    let backup_firmware = backup_firmware_dir.join(FIRMWARE_NAME);
    let backup_nvram = backup_dir.join(NVRAM_NAME);
    let backup_nvram_id = backup_dir.join(NVRAM_ID);
    for (path, label) in [
        (&backup_disk, "备份系统盘路径"),
        (&backup_disk_id, "备份系统盘身份路径"),
        (&backup_boot, "备份引导卷路径"),
        (&backup_firmware_dir, "备份固件目录路径"),
        (&backup_firmware, "备份固件模板路径"),
        (&backup_nvram, "备份 NVRAM 路径"),
        (&backup_nvram_id, "备份 NVRAM 身份路径"),
        (&staging_dir.join("displaced"), "暂存 displaced 目录路径"),
    ] {
        ensure_path_chain_no_links(machine_dir, path, label)?;
    }
    // 先读提交前旧目标指印；存在但不可读/不匹配即失败关闭，绝不默认“未移过”。
    let precommit = read_precommit_stamps(machine_dir, journal)?;
    // 在任何改名之前一次性核对所有原始存在的工件。备份存在也必须通过提交前
    // 指印验证备份内容完整（防崩溃后存储损坏/外部改写）；备份缺失则必须由
    // 指印摘要+元数据证明现存目标仍是旧对象。缺指印时盘与启动链一律拒绝。
    if journal.target_disk_existed {
        let stamps = require_precommit(precommit.as_ref(), "系统盘")?;
        if path_exists_no_follow(&backup_disk)? {
            if !backup_file_matches_stamp(
                &backup_disk,
                stamps.disk_len,
                stamps.disk_sha256.as_deref(),
            ) {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    "备份系统盘内容与提交前指印不一致，拒绝回退",
                )
                .with_hint("保留现场；备份可能已损坏或被改写，不会把损坏旧盘写回目标"));
            }
            if !backup_identity_matches(&backup_disk, &backup_disk_id, &target_disk_id) {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    "备份系统盘身份链接缺失或不是同一文件对象，拒绝回退",
                )
                .with_hint("保留现场；不会把身份不一致的旧盘写回目标"));
            }
        } else {
            let proven = target_disk_matches_stamp(&target_disk, stamps)
                && path_exists_no_follow(&target_disk_id)?
                && same_object(&target_disk, &target_disk_id)?.is_some_and(|same| same);
            if !proven {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    "备份系统盘缺失，且无法由提交前指印证明现存盘仍是旧盘；拒绝推断已回退",
                )
                .with_hint("保留现场；旧盘可能已丢失，TaoVM 不会把可能的新盘当作旧盘继续"));
            }
        }
    }
    if journal.target_boot_existed {
        let stamps = require_precommit(precommit.as_ref(), "引导卷")?;
        if path_exists_no_follow(&backup_boot)? {
            if !backup_boot_matches_stamp(&backup_boot, stamps.boot_sha256.as_deref()) {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    "备份引导卷内容与提交前指印不一致，拒绝回退",
                )
                .with_hint("保留现场；备份可能已损坏或被改写，不会把损坏旧启动链写回目标"));
            }
        } else if !artifact_matches_stamp(
            &target_boot,
            0,
            stamps.boot_modified_ms,
            true,
            stamps.boot_sha256.as_deref(),
        ) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                "备份引导卷缺失，且无法由提交前指印证明现存引导卷仍是旧目录；拒绝推断已回退",
            )
            .with_hint("保留现场；不会把可能的新引导卷当作旧启动链继续"));
        }
    }
    if journal.target_firmware_existed {
        let stamps = require_precommit(precommit.as_ref(), "固件模板")?;
        if path_exists_no_follow(&backup_firmware)? {
            if !backup_file_matches_stamp(
                &backup_firmware,
                stamps.firmware_len,
                stamps.firmware_sha256.as_deref(),
            ) {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    "备份固件模板内容与提交前指印不一致，拒绝回退",
                )
                .with_hint("保留现场；备份可能已损坏或被改写，不会把损坏旧固件写回目标"));
            }
        } else if !artifact_matches_stamp(
            &target_firmware,
            stamps.firmware_len,
            stamps.firmware_modified_ms,
            false,
            stamps.firmware_sha256.as_deref(),
        ) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                "备份固件模板缺失，且无法由提交前指印证明现存固件仍是旧文件；拒绝推断已回退",
            )
            .with_hint("保留现场；不会把可能的新固件模板当作旧启动链继续"));
        }
    }
    if journal.target_nvram_existed {
        let stamps = require_precommit(precommit.as_ref(), "NVRAM")?;
        if path_exists_no_follow(&backup_nvram)? {
            if !backup_file_matches_stamp(
                &backup_nvram,
                stamps.nvram_len,
                stamps.nvram_sha256.as_deref(),
            ) {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    "备份 NVRAM 内容与提交前指印不一致，拒绝回退",
                )
                .with_hint("保留现场；备份可能已损坏或被改写，不会把损坏旧 NVRAM 写回目标"));
            }
            if journal.target_nvram_identity_existed
                && !backup_identity_matches(&backup_nvram, &backup_nvram_id, &target_nvram_id)
            {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    "备份 NVRAM 身份链接缺失或不是同一文件对象，拒绝回退",
                )
                .with_hint("保留现场；不会把身份不一致的旧 NVRAM 写回目标"));
            }
        } else {
            let proven = artifact_matches_stamp(
                &target_nvram,
                stamps.nvram_len,
                stamps.nvram_modified_ms,
                false,
                stamps.nvram_sha256.as_deref(),
            ) && (!journal.target_nvram_identity_existed
                || (path_exists_no_follow(&target_nvram_id)?
                    && same_object(&target_nvram, &target_nvram_id)?.is_some_and(|same| same)));
            if !proven {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    "备份 NVRAM 缺失，且无法由提交前指印证明现存 NVRAM 仍是旧文件；拒绝推断已回退",
                )
                .with_hint("保留现场；不会把可能的新 NVRAM 当作旧启动链继续"));
            }
        }
    }
    journal.phase = RestoreJournalPhase::RollingBack;
    journal.updated_at = now;
    write_journal_inner(machine_dir, journal, false)?;
    // 回退可能发生在断电重排后：暂存目录未必已建出或被目录项丢失；按日志里的
    // 事务路径补建真实目录（无链接）以保留被移出的新副本，再继续回退。
    if let Some(staging_parent) = staging_dir.parent() {
        ensure_durable_dir(machine_dir, staging_parent, "恢复暂存根目录")?;
    }
    ensure_durable_dir(machine_dir, &staging_dir, "暂存目录")?;
    let displaced_dir = staging_dir.join("displaced");
    ensure_real_dir(&displaced_dir)?;
    sync_directory(&staging_dir)?;

    // 系统盘 + 必需的磁盘身份链接。旧盘被移走时 backup_disk 存在；若新盘已放入
    // 目标位置，则先把它移到 displaced 保留，再把旧盘移回并把旧身份链接放回。
    if path_exists_no_follow(&backup_disk)? {
        move_if_exists_to_displaced(&target_disk, &displaced_dir, SYSTEM_DISK, "新系统盘")?;
        move_no_replace(&backup_disk, &target_disk, "旧系统盘回退")?;
    } else if journal.target_disk_existed {
        // 备份缺失时不能仅凭“目标盘存在”推断旧盘仍原位：必须由提交前指印证明
        // 目标仍是旧对象（长度 + 修改/创建时间一致），且旧身份链接仍指向它。
        // 否则可能是断电丢失了备份目录项而目标已是新盘，必须 fail closed。
        let proven_old = precommit
            .as_ref()
            .is_some_and(|stamps| target_disk_matches_stamp(&target_disk, stamps))
            && path_exists_no_follow(&target_disk_id)?
            && same_object(&target_disk, &target_disk_id)?.is_some_and(|same| same);
        if !proven_old {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                "备份系统盘缺失，且无法证明现存系统盘仍是提交前旧盘；拒绝推断已回退",
            )
            .with_hint("保留现场；旧盘可能已丢失，TaoVM 不会把可能的新盘当作旧盘继续"));
        }
    } else if path_exists_no_follow(&target_disk)? {
        move_if_exists_to_displaced(&target_disk, &displaced_dir, SYSTEM_DISK, "新系统盘")?;
    } else {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            "回退时找不到旧系统盘或现存系统盘，旧盘状态不明",
        )
        .with_hint("保留现场；不会在旧盘状态不明时继续；旧盘应在备份目录中"));
    }
    if path_exists_no_follow(&backup_disk_id)? {
        move_if_exists_to_displaced(
            &target_disk_id,
            &displaced_dir,
            SYSTEM_DISK_ID,
            "新系统盘身份链接",
        )?;
        move_no_replace(&backup_disk_id, &target_disk_id, "旧系统盘身份链接回退")?;
    } else if !journal.target_disk_identity_existed && path_exists_no_follow(&target_disk_id)? {
        move_if_exists_to_displaced(
            &target_disk_id,
            &displaced_dir,
            SYSTEM_DISK_ID,
            "新系统盘身份链接",
        )?;
    }
    // 若旧身份链接一直留在原位（提交只搬走了旧盘就中断），恢复后它与旧盘仍是
    // 同一对象；若此时根本没有身份链接且旧盘本来存在，则回退不完整。
    if journal.target_disk_identity_existed && !path_exists_no_follow(&target_disk_id)? {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            "回退后系统盘身份链接缺失，旧盘状态不明",
        )
        .with_hint("保留现场；不要手工重建身份链接，检查备份目录"));
    }

    // 引导卷目录。
    if path_exists_no_follow(&backup_boot)? {
        move_if_exists_to_displaced(&target_boot, &displaced_dir, BOOT_VOLUME, "新引导卷")?;
        move_no_replace(&backup_boot, &target_boot, "旧引导卷回退")?;
    } else if journal.target_boot_existed {
        // 已在上方任何移动前由提交前指印证明旧引导卷仍原位；此处保留原目标不动。
    } else if path_exists_no_follow(&target_boot)? {
        move_if_exists_to_displaced(&target_boot, &displaced_dir, BOOT_VOLUME, "新引导卷")?;
    }

    // 固件变量模板。
    if path_exists_no_follow(&backup_firmware)? {
        move_if_exists_to_displaced(
            &target_firmware,
            &displaced_dir,
            FIRMWARE_NAME,
            "新固件变量",
        )?;
        move_no_replace(&backup_firmware, &target_firmware, "旧固件变量回退")?;
    } else if journal.target_firmware_existed {
        // 已在上方任何移动前由提交前指印证明旧固件模板仍原位；此处保留原目标不动。
    } else if path_exists_no_follow(&target_firmware)? {
        move_if_exists_to_displaced(
            &target_firmware,
            &displaced_dir,
            FIRMWARE_NAME,
            "新固件变量",
        )?;
    }

    // NVRAM 与可选身份链接。
    if path_exists_no_follow(&backup_nvram)? {
        move_if_exists_to_displaced(&target_nvram, &displaced_dir, NVRAM_NAME, "新 NVRAM")?;
        move_no_replace(&backup_nvram, &target_nvram, "旧 NVRAM 回退")?;
    } else if journal.target_nvram_existed {
        // 已在上方任何移动前由提交前指印证明旧 NVRAM 仍原位；此处保留原目标不动。
    } else if path_exists_no_follow(&target_nvram)? {
        move_if_exists_to_displaced(&target_nvram, &displaced_dir, NVRAM_NAME, "新 NVRAM")?;
    }
    if path_exists_no_follow(&backup_nvram_id)? {
        move_if_exists_to_displaced(
            &target_nvram_id,
            &displaced_dir,
            NVRAM_ID,
            "新 NVRAM 身份链接",
        )?;
        move_no_replace(&backup_nvram_id, &target_nvram_id, "旧 NVRAM 身份链接回退")?;
    } else if !journal.target_nvram_identity_existed && path_exists_no_follow(&target_nvram_id)? {
        move_if_exists_to_displaced(
            &target_nvram_id,
            &displaced_dir,
            NVRAM_ID,
            "新 NVRAM 身份链接",
        )?;
    }

    // 回退后的最小事实核对：旧盘与身份链接一致、原引导/固件/NVRAM 存在性恢复，
    // 且安装回执的轻量身份检查重新通过。失败时保留 RollingBack，阻止启动。
    if journal.target_disk_existed
        && same_object(&target_disk, &target_disk_id)?.is_none_or(|same| !same)
    {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            "回退后系统盘与身份链接不是同一文件对象",
        )
        .with_hint("保留现场；不要启动机器，检查备份目录"));
    }
    if journal.target_boot_existed && !path_exists_no_follow(&target_boot)? {
        return Err(
            ServiceError::new(ServiceErrorCode::SnapshotFailed, "回退后旧引导卷目录缺失")
                .with_hint("保留现场；检查备份目录"),
        );
    }
    if journal.target_firmware_existed && !path_exists_no_follow(&target_firmware)? {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            "回退后旧固件变量模板缺失",
        )
        .with_hint("保留现场；检查备份目录"));
    }
    if journal.target_nvram_existed {
        if !path_exists_no_follow(&target_nvram)? {
            return Err(
                ServiceError::new(ServiceErrorCode::SnapshotFailed, "回退后旧 NVRAM 缺失")
                    .with_hint("保留现场；检查备份目录"),
            );
        }
        if journal.target_nvram_identity_existed
            && same_object(&target_nvram, &target_nvram_id)?.is_none_or(|same| !same)
        {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                "回退后旧 NVRAM 与身份链接不一致",
            )
            .with_hint("保留现场；检查备份目录"));
        }
    }
    if let Ok(record) = taovm_restore::store::read_record(machine_dir)
        && let Some(receipt) = record.media.as_ref()
    {
        receipt.verify_installed_identity().map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("回退后安装介质身份核对失败（{:?}）", error.code()),
            )
            .with_hint("保留现场；不要启动机器，检查旧盘备份")
        })?;
    } else {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            "回退后安装记录无法核对；旧盘状态不明",
        )
        .with_hint("保留现场；不要启动机器，检查备份目录"));
    }
    // 回退移动与恢复后的目录项先落盘，再写 `rolled_back`，使重开看到的终态
    // 不会领先于实际文件位置。
    sync_transaction_dirs(machine_dir, journal)?;
    journal.phase = RestoreJournalPhase::RolledBack;
    journal.updated_at = now;
    write_journal_inner(machine_dir, journal, true)?;
    Ok(())
}
/// 不跟随链接判断路径是否存在（链接本身也算存在，用于发现异常现场）。
fn path_exists_no_follow(path: &Path) -> Result<bool, ServiceError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法读取恢复路径信息：{error}"),
        )
        .with_hint("检查数据目录权限与占用")),
    }
}

/// 判断一份日志的备份目录是否已出现；备份目录只在 `staged` 之后、`committing`
/// 之前创建，因此它的存在意味着提交文件移动可能已经发生或至少必须按提交现场
/// 安全回退，而不能仅按日志旧阶段标成“原盘未动”。
fn backup_dir_present(machine_dir: &Path, journal: &RestoreJournal) -> Result<bool, ServiceError> {
    let backup = resolve_relative(machine_dir, &journal.backup_relative, "备份目录")?;
    path_exists_no_follow(&backup)
}

/// 在某份未终结日志上执行回退归档并写入终态说明。
fn rollback_and_finish_journal(
    machine_dir: &Path,
    journal: &mut RestoreJournal,
    now: Timestamp,
    message: &str,
    hint: &str,
) -> Result<SnapshotRestoreStatus, ServiceError> {
    rollback_transaction(machine_dir, journal, now)?;
    if journal.phase != RestoreJournalPhase::RolledBack {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "上一份恢复事务未能安全回退，拒绝继续",
        )
        .with_hint("保留现场并检查恢复事务日志；不会在旧盘状态不明时继续"));
    }
    journal.message = Some(message.to_owned());
    journal.hint = Some(hint.to_owned());
    journal.updated_at = now;
    write_journal(machine_dir, journal)?;
    Ok(journal.status())
}

/// 复制阶段日志且备份目录不存在时，是否能证明现存盘仍未被提交改动。
///
/// - `staging`：尚未写 `staged`，提交不可能开始；旧格式无指印也可安全标失败；
/// - `staged`：必须先有提交前指印且当前所有目标仍匹配旧盘指印；否则不能推断
///   “原盘未动”，交给回退路径严格失败关闭。
fn stage_crash_can_mark_failed(
    machine_dir: &Path,
    journal: &RestoreJournal,
) -> Result<bool, ServiceError> {
    match read_precommit_stamps(machine_dir, journal)? {
        Some(stamps) => live_targets_match_precommit(machine_dir, journal, &stamps),
        None => Ok(journal.phase == RestoreJournalPhase::Staging),
    }
}

/// 在开始新恢复之前结算机器目录里的旧恢复日志。
///
/// - `committing` / `rolling_back`：执行安全回退并归档；
/// - `staging` / `staged` 且备份目录已出现（断电可能重排日志与目录改名）：按回退
///   处理并验证旧盘仍可用；若旧盘/备份不全则回退失败并阻断；
/// - `staging` / `staged` 且备份目录不存在：原盘确实未动，标 `failed` 后归档；
/// - 终态：直接归档，允许新事务创建自己的日志。
fn settle_prior_restore_journal(
    machine_dir: &Path,
    machine_id: MachineId,
    now: Timestamp,
) -> Result<(), ServiceError> {
    let Some(mut journal) = read_journal(machine_dir, machine_id)? else {
        return Ok(());
    };
    match journal.phase {
        RestoreJournalPhase::Committing | RestoreJournalPhase::RollingBack => {
            rollback_transaction(machine_dir, &mut journal, now)?;
            if journal.phase != RestoreJournalPhase::RolledBack {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "上一份恢复事务未能安全回退，拒绝开始新的恢复",
                )
                .with_hint("保留现场并检查恢复事务日志；不会在旧盘状态不明时继续"));
            }
            archive_journal(machine_dir, &journal)?;
        }
        RestoreJournalPhase::Staging | RestoreJournalPhase::Staged => {
            let backup_present = backup_dir_present(machine_dir, &journal)?;
            let can_mark_failed =
                !backup_present && stage_crash_can_mark_failed(machine_dir, &journal)?;
            if can_mark_failed {
                journal.phase = RestoreJournalPhase::Failed;
                journal.updated_at = now;
                journal.message = Some("上次恢复在复制阶段中断；原系统盘未被修改".to_owned());
                journal.hint = Some("确认机器状态后可重新确认恢复；上次暂存内容保留".to_owned());
                write_journal(machine_dir, &journal)?;
                archive_journal(machine_dir, &journal)?;
            } else {
                rollback_transaction(machine_dir, &mut journal, now)?;
                if journal.phase != RestoreJournalPhase::RolledBack {
                    return Err(ServiceError::new(
                        ServiceErrorCode::SnapshotBlocked,
                        "上一份恢复事务可能已开始替换但无法安全回退，拒绝开始新的恢复",
                    )
                    .with_hint("保留现场并检查备份目录与恢复事务日志"));
                }
                archive_journal(machine_dir, &journal)?;
            }
        }
        RestoreJournalPhase::Committed
        | RestoreJournalPhase::RolledBack
        | RestoreJournalPhase::Failed => archive_journal(machine_dir, &journal)?,
    }
    Ok(())
}

/// 重开管理器时收敛恢复事务：复制阶段且无备份现场时标 Failed（原盘未动）；
/// 提交/回退中断或备份目录已出现时自动执行安全回退。返回可展示给用户的结果摘要。
pub(crate) fn reconcile_restore_at_start(
    data_root: &taovm_infrastructure::DataRoot,
    machine_id: MachineId,
    now: Timestamp,
) -> Result<Option<SnapshotRestoreStatus>, ServiceError> {
    let machine_dir = data_root
        .machine_dir(machine_id)
        .map_err(ServiceError::from)?;
    let Some(mut journal) = read_journal(&machine_dir, machine_id)? else {
        return Ok(None);
    };
    match journal.phase {
        RestoreJournalPhase::Staging | RestoreJournalPhase::Staged => {
            let backup_present = backup_dir_present(&machine_dir, &journal)?;
            let can_mark_failed =
                !backup_present && stage_crash_can_mark_failed(&machine_dir, &journal)?;
            if can_mark_failed {
                journal.phase = RestoreJournalPhase::Failed;
                journal.updated_at = now;
                journal.message = Some("上次恢复在复制/校验阶段中断；原系统盘未被修改".to_owned());
                journal.hint =
                    Some("确认机器状态后可重新确认恢复；上次暂存内容保留在恢复事务目录".to_owned());
                write_journal(&machine_dir, &journal)?;
                return Ok(Some(journal.status()));
            }
            let status = rollback_and_finish_journal(
                &machine_dir,
                &mut journal,
                now,
                "上次恢复在提交边界中断，已按持久现场安全回退到原系统盘与旧启动链",
                "原系统盘保持可用；本次新复制的暂存内容保留在暂存目录，TaoVM 不会自动删除",
            )?;
            Ok(Some(status))
        }
        RestoreJournalPhase::Committing | RestoreJournalPhase::RollingBack => {
            let status = rollback_and_finish_journal(
                &machine_dir,
                &mut journal,
                now,
                "上次恢复在提交阶段中断，已自动回退到原系统盘与旧启动链",
                "原系统盘保持可用；本次新复制的暂存内容保留在暂存目录，TaoVM 不会自动删除",
            )?;
            Ok(Some(status))
        }
        RestoreJournalPhase::Committed
        | RestoreJournalPhase::RolledBack
        | RestoreJournalPhase::Failed => Ok(None),
    }
}

/// 永久删除续清前判断目录内恢复日志是否仍未结算（供管理装配层调用）。
///
/// 为什么不能只凭 `journal.json` 存在就阻断：成功恢复后终态日志按设计留在原处
/// 直到下一次恢复归档；若永久删除收尾中断后重开，这份终态日志不应让整个管理器
/// 永远打不开。但也不能仅见文件/阶段文本就放行：必须先沿无链接路径读出并通过
/// schema、机器标识与相对路径校验；损坏、链接、错误归属或任何非终态仍返回阻断，
/// 让调用方失败关闭并保留现场。
pub(crate) fn restore_journal_blocks_cleanup(
    machine_dir: &Path,
    machine_id: MachineId,
) -> Result<bool, ServiceError> {
    match read_journal(machine_dir, machine_id)? {
        Some(journal) => Ok(!journal.phase.is_terminal()),
        None => Ok(false),
    }
}

/// 启动/安装/恢复前的门禁：存在未结算的恢复事务时阻止启动，避免 QEMU 读到
/// 半替换的盘。读取/解析失败也 fail closed。
pub(crate) fn restore_start_blocker(
    data_root: &taovm_infrastructure::DataRoot,
    machine_id: MachineId,
) -> Result<Option<String>, ServiceError> {
    let machine_dir = data_root
        .machine_dir(machine_id)
        .map_err(ServiceError::from)?;
    let path = journal_path(&machine_dir);
    if ensure_path_chain_no_links(&machine_dir, &path, "恢复事务日志").is_err() {
        return Ok(Some(
            "恢复事务路径包含链接/重解析点，无法证明安全；TaoVM 不会在恢复状态不明时继续"
                .to_owned(),
        ));
    }
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Ok(Some(
                "恢复事务日志无法读取；保留现场，TaoVM 不会在恢复状态不明时启动".to_owned(),
            ));
        }
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() => {
            return Ok(Some(
                "恢复事务日志不是普通文件；保留现场，TaoVM 不会在恢复状态不明时启动".to_owned(),
            ));
        }
        Ok(_) => {}
    }
    let Ok(journal) = read_journal(&machine_dir, machine_id) else {
        return Ok(Some(
            "恢复事务现场无法核对；保留现场，TaoVM 不会在恢复状态不明时启动".to_owned(),
        ));
    };
    match journal {
        Some(journal) if !journal.phase.is_terminal() => Ok(Some(format!(
            "快照恢复事务尚未结算（{}）；重开管理器会先执行安全回退，完成前不能启动",
            journal.phase.state().label()
        ))),
        _ => Ok(None),
    }
}
