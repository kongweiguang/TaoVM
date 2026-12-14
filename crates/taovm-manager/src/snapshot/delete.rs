// @author kongweiguang

//! P21h 快照删除：本机确认绑定、停机/任务排他、链接/重解析点/硬链接拒绝、
//! 以“原子改名为墓碑目录 → 可重开继续回收”的事务方式删除。
//!
//! 为什么删除也走事务：快照目录里可能有只读副本与引导卷目录树。直接逐个删除
//! 时断电会留下一个半截目录，列表只能把它当损坏现场（且用户确认的绑定已变化）。
//! 先把完整目录改名为不可见的 `.deleting-<txid>` 墓碑（同一父目录内的原子改名），
//! 提交点之前断电快照原样保留；提交点之后断电由持久日志在重开时继续安全回收。
//!
//! 安全边界：只删除 `snapshots/<规范快照标识>/` 这一棵由快照组件管理、且已按
//! 已知布局核对的树；拒绝任何链接/重解析点、拒绝快照关键文件与现存机器文件
//! 是同一文件对象（硬链接）、拒绝未知顶层条目；不触碰恢复事务的旧盘备份、安装
//! 记录、当前系统盘或其它机器目录。日志/报告不含宿主绝对路径。

use super::manifest;
use super::{HeldLocks, SnapshotStore, ensure_path_chain_no_links, read_manifest, sync_directory};
use crate::{ServiceError, ServiceErrorCode};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use taovm_application::{
    CancelToken, MachineOperationLock, SnapshotDeleteReport, SnapshotDeleteRequest, SnapshotEntry,
    SnapshotObserver, SnapshotPhase, SnapshotProgress,
};
use taovm_domain::{MachineId, SnapshotId, Timestamp};

/// 墓碑目录前缀；不是规范 SnapshotId，重开前列表会把它列为待处理条目而不是有效快照。
const TOMBSTONE_PREFIX: &str = ".deleting-";
/// 删除日志 schema。
const DELETE_SCHEMA: u32 = 1;
/// 固定快照文件名/目录名。
const MANIFEST_FILE: &str = "manifest.json";
const ATTEMPTS_DIR: &str = "attempts";
const VERIFICATIONS_DIR: &str = "verifications";
const FIRMWARE_DIR: &str = "firmware";
const BOOT_DIR: &str = "boot";
const FIRMWARE_NAME: &str = "edk2-vars.fd";
const NVRAM_NAME: &str = "nvram.fd";
const SYSTEM_DISK: &str = "system.raw";
/// 单次删除允许扫描的最大条目数（防构造的超大目录拖垮操作）。
const MAX_DELETE_ENTRIES: usize = 16384;
const MAX_TREE_DEPTH: usize = 32;

/// 删除事务阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum DeleteJournalPhase {
    /// 日志已写、尚未改名；中断时快照原样保留。
    Renaming,
    /// 已改名到墓碑；中断时继续回收墓碑。
    Deleting,
}

/// 持久删除日志；只含机器内相对名，不含绝对路径。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct DeleteJournal {
    pub(super) schema: u32,
    pub(super) txid: String,
    pub(super) machine_id: MachineId,
    pub(super) snapshot_id: SnapshotId,
    pub(super) snapshot_label: String,
    pub(super) original_name: String,
    pub(super) tombstone_name: String,
    /// 待删除快照的磁盘文件名；新日志必须记录，供断电半删除后按已确认归属继续回收。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) disk_name: Option<String>,
    pub(super) phase: DeleteJournalPhase,
    pub(super) started_at: Timestamp,
    pub(super) updated_at: Timestamp,
}

impl DeleteJournal {
    /// 校验身份与目录名，防止手改日志让改名/删除越过快照根目录。
    fn validate(&self, machine_id: MachineId) -> Result<(), String> {
        if self.schema != DELETE_SCHEMA {
            return Err(format!(
                "删除日志 schema 为 {}，当前只支持 {DELETE_SCHEMA}",
                self.schema
            ));
        }
        if self.machine_id != machine_id {
            return Err("删除日志属于另一台虚拟机".to_owned());
        }
        if SnapshotId::parse(&self.txid).is_err() {
            return Err("删除日志的事务标识不是规范 UUID".to_owned());
        }
        if self.original_name != self.snapshot_id.canonical() {
            return Err("删除日志的原始目录名与快照标识不一致".to_owned());
        }
        if self.tombstone_name
            != format!(
                "{TOMBSTONE_PREFIX}{}-{}",
                self.snapshot_id.canonical(),
                self.txid
            )
        {
            return Err("删除日志的墓碑目录名与快照/事务标识不一致".to_owned());
        }
        if let Some(name) = &self.disk_name {
            manifest::safe_disk_name(Path::new(name))
                .map_err(|_| "删除日志里的磁盘文件名不安全".to_owned())?;
        }
        Ok(())
    }
}

/// 扫描得到的快照树大小与文件清单。
struct ScannedTree {
    total_bytes: u64,
}

/// 删除日志路径。
pub(super) fn delete_journal_path(machine_dir: &Path) -> PathBuf {
    machine_dir.join("recovery").join("snapshot-delete.json")
}

/// 解析墓碑目录名：新格式 `.deleting-<snapshot_id>-<txid>`，同时兼容早期
/// `.deleting-<txid>`（旧格式无快照标识，回收时从墓碑内清单核对归属）。
///
/// 墓碑名自带事务标识，使删除日志在真实断电中丢失时仍能认出本组件的墓碑并核对
/// 目录树后安全回收，而不是把陌生目录误删或永久遗留。
fn parse_tombstone_name(name: &str) -> Option<(Option<SnapshotId>, String)> {
    let rest = name.strip_prefix(TOMBSTONE_PREFIX)?;
    if let Some(dash) = rest.len().checked_sub(37)
        && rest.as_bytes().get(dash) == Some(&b'-')
    {
        let snapshot_text = &rest[..dash];
        let txid = &rest[dash + 1..];
        if txid.len() == 36
            && SnapshotId::parse(txid).is_ok()
            && let Ok(snapshot) = SnapshotId::parse(snapshot_text)
        {
            return Some((Some(snapshot), txid.to_owned()));
        }
    }
    // 兼容旧格式：rest 本身就是规范 UUID 事务标识。
    SnapshotId::parse(rest).ok()?;
    Some((None, rest.to_owned()))
}

/// 读取并校验删除日志；缺失返回 `None`，链接/损坏 fail closed。
fn read_delete_journal(
    machine_dir: &Path,
    machine_id: MachineId,
) -> Result<Option<DeleteJournal>, ServiceError> {
    let path = delete_journal_path(machine_dir);
    ensure_path_chain_no_links(machine_dir, &path, "删除日志")?;
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取删除日志信息：{error}"),
            )
            .with_hint("保留现场并检查机器 recovery 目录"));
        }
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "删除日志不是普通文件；拒绝读取",
            )
            .with_hint("保留现场并检查机器 recovery 目录；不要穿过链接读取"));
        }
        Ok(_) => {}
    }
    let journal: DeleteJournal =
        taovm_restore::fsx::read_json(&path, 512 * 1024).map_err(|_| {
            ServiceError::new(ServiceErrorCode::SnapshotBlocked, "删除日志无法解析")
                .with_hint("保留现场并检查删除事务；不要手工编辑 snapshot-delete.json")
        })?;
    journal.validate(machine_id).map_err(|reason| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("删除日志不可信：{reason}"),
        )
        .with_hint("保留现场并检查删除事务；不要手工编辑 snapshot-delete.json")
    })?;
    Ok(Some(journal))
}

/// 原子写入并同步删除日志；目录必须是真实目录且祖先无链接。
fn write_delete_journal(machine_dir: &Path, journal: &DeleteJournal) -> Result<(), ServiceError> {
    write_delete_journal_inner(machine_dir, journal, true)
}

/// 写入删除日志；改名提交点之前必须同步，已提交后的阶段标记可省刷盘（日志旧
/// 阶段 + 墓碑存在分支同样能安全收敛）。
fn write_delete_journal_inner(
    machine_dir: &Path,
    journal: &DeleteJournal,
    durable: bool,
) -> Result<(), ServiceError> {
    let recovery = machine_dir.join("recovery");
    super::restore::ensure_durable_dir(machine_dir, &recovery, "删除事务目录")?;
    let path = delete_journal_path(machine_dir);
    ensure_path_chain_no_links(machine_dir, &path, "删除日志")?;
    taovm_restore::fsx::write_json_atomic(&path, journal).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法写回删除日志（{:?}）", error.code()),
        )
        .retryable(true)
        .with_hint("检查数据目录权限；删除日志是重开后继续安全回收的唯一依据")
    })?;
    if durable {
        sync_directory(&recovery)?;
    }
    Ok(())
}

/// 判断路径是否存在（不跟随链接；链接本身算存在）。
fn path_exists(path: &Path) -> Result<bool, ServiceError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法读取删除路径信息：{error}"),
        )
        .with_hint("检查数据目录权限与占用")),
    }
}

/// 两个文件路径是否指向同一文件对象；任一缺失返回 `None`，打开/身份失败 fail closed。
fn same_file_object(left: &Path, right: &Path) -> Result<Option<bool>, ServiceError> {
    let left_meta = match std::fs::symlink_metadata(left) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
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
                ServiceErrorCode::SnapshotFailed,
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
    if left_meta.len() != right_meta.len() {
        return Ok(Some(false));
    }
    let left_file = std::fs::File::open(left).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法只读打开待核对文件：{error}"),
        )
        .with_hint("检查文件是否被占用或权限不足后重试")
    })?;
    let right_file = std::fs::File::open(right).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法只读打开待核对文件：{error}"),
        )
        .with_hint("检查文件是否被占用或权限不足后重试")
    })?;
    taovm_restore::fsx::same_file_handles(&left_file, &right_file)
        .map(Some)
        .map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取文件对象身份：{error}"),
            )
            .with_hint("保留现场；无法证明文件独立时不会删除")
        })
}

/// Unix 上链接数不为 1 说明文件被硬链接共享；Windows 无稳定 API 时返回 `None`。
fn hardlink_shared(metadata: &std::fs::Metadata) -> bool {
    super::copy::link_count(metadata).is_some_and(|count| count != 1)
}

/// 检查名字是否为本组件创建的暂存文件名（`.staging-<token>.part`）。
fn is_staging_name(name: &str) -> bool {
    let Some(token) = name
        .strip_prefix(super::manifest::STAGING_PREFIX)
        .and_then(|rest| rest.strip_suffix(".part"))
    else {
        return false;
    };
    SnapshotId::parse(token).is_ok()
}

/// 检查清单原子发布的同目录临时名 `.manifest.json.<32 hex>.tmp`。
///
/// 发布崩溃或 Windows 清理失败会合法留下该临时文件（仍与 manifest 同内容）；
/// 删除必须把它视为已知条目，否则有效快照会永远被“未知条目”拒绝删除。
fn is_manifest_publish_temp(name: &str) -> bool {
    let Some(token) = name
        .strip_prefix(".manifest.json.")
        .and_then(|rest| rest.strip_suffix(".tmp"))
    else {
        return false;
    };
    token.len() == 32 && token.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// 预扫描并核对快照树：只接受已知布局、全部为真实目录/普通文件、无链接、Unix
/// 上无硬链接共享；未知条目一律拒绝而不是“先删了再说”。
fn scan_snapshot_tree(snapshot_dir: &Path, disk_name: &str) -> Result<ScannedTree, ServiceError> {
    let root_meta = std::fs::symlink_metadata(snapshot_dir).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("无法读取快照目录信息：{error}"),
        )
        .with_hint("保留现场并检查快照目录")
    })?;
    if taovm_restore::fsx::is_link_like(&root_meta) || !root_meta.is_dir() {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "快照目录是链接/重解析点或不是真实目录，拒绝删除",
        )
        .with_hint("保留现场并检查快照目录；TaoVM 不会穿过链接删除"));
    }
    let mut count = 0usize;
    let mut total = 0u64;
    let top = std::fs::read_dir(snapshot_dir).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("无法读取快照目录：{error}"),
        )
        .with_hint("保留现场并检查快照目录权限")
    })?;
    for entry in top {
        let entry = entry.map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取快照目录项：{error}"),
            )
            .with_hint("保留现场并检查快照目录")
        })?;
        let name = entry.file_name().to_string_lossy().to_string();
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
                "快照目录包含链接/重解析点，拒绝删除",
            )
            .with_hint("保留现场并检查该条目；TaoVM 不会跟随链接删除"));
        }
        let is_known = match name.as_str() {
            MANIFEST_FILE => {
                // 清单可能仍与原子发布的临时名共享文件对象（发布后崩溃/清理失败）；
                // 删除清单链接不会销毁其它链接内容，临时名严格白名单且随墓碑一起回收。
                if !metadata.is_file() {
                    return Err(delete_target_invalid("快照清单不是普通文件"));
                }
                count += 1;
                total = total.saturating_add(metadata.len());
                true
            }
            ATTEMPTS_DIR | VERIFICATIONS_DIR => {
                if !metadata.is_dir() {
                    return Err(delete_target_invalid("快照进度/校验目录不是真实目录"));
                }
                let (entries, bytes) = scan_json_dir(&path, &mut count)?;
                total = total.saturating_add(bytes);
                let _ = entries;
                true
            }
            FIRMWARE_DIR => {
                if !metadata.is_dir() {
                    return Err(delete_target_invalid("固件变量目录不是真实目录"));
                }
                total = total.saturating_add(scan_firmware_dir(&path, &mut count)?);
                true
            }
            BOOT_DIR => {
                if !metadata.is_dir() {
                    return Err(delete_target_invalid("引导卷目录不是真实目录"));
                }
                total = total.saturating_add(scan_boot_dir(&path, &mut count, 0)?);
                true
            }
            NVRAM_NAME => {
                if !metadata.is_file() || hardlink_shared(&metadata) {
                    return Err(delete_target_invalid("NVRAM 副本不是独立普通文件"));
                }
                count += 1;
                total = total.saturating_add(metadata.len());
                true
            }
            other if other == disk_name => {
                if !metadata.is_file() || hardlink_shared(&metadata) {
                    return Err(delete_target_invalid("系统盘副本不是独立普通文件"));
                }
                count += 1;
                total = total.saturating_add(metadata.len());
                true
            }
            other if is_staging_name(other) || is_manifest_publish_temp(other) => {
                if !metadata.is_file() {
                    return Err(delete_target_invalid("快照发布临时文件不是普通文件"));
                }
                count += 1;
                total = total.saturating_add(metadata.len());
                true
            }
            _ => false,
        };
        if !is_known {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("快照目录包含未知条目 `{name}`，拒绝删除以保留现场"),
            )
            .with_hint("保留现场并人工确认该条目；TaoVM 不会删除未知文件"));
        }
        if count > MAX_DELETE_ENTRIES {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照目录条目超过安全上限，拒绝删除",
            )
            .with_hint("保留现场并检查快照目录是否被异常填充"));
        }
    }
    Ok(ScannedTree { total_bytes: total })
}

/// 删除目标结构不合法时的统一错误。
fn delete_target_invalid(detail: &str) -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::SnapshotBlocked,
        format!("{detail}，拒绝删除"),
    )
    .with_hint("保留现场并检查快照目录；TaoVM 不会删除不完整或可疑的快照树")
}

/// 扫描 `attempts/` 与 `verifications/`：只接受 `.json` 独立普通文件。
fn scan_json_dir(dir: &Path, count: &mut usize) -> Result<(usize, u64), ServiceError> {
    let mut files = 0usize;
    let mut bytes = 0u64;
    for entry in std::fs::read_dir(dir).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("无法读取快照记录目录：{error}"),
        )
        .with_hint("保留现场并检查快照目录")
    })? {
        let entry = entry.map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取快照记录目录项：{error}"),
            )
            .with_hint("保留现场并检查快照目录")
        })?;
        let name = entry.file_name().to_string_lossy().to_string();
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取快照记录目录项信息：{error}"),
            )
            .with_hint("保留现场并检查快照目录")
        })?;
        if taovm_restore::fsx::is_link_like(&metadata) {
            return Err(delete_target_invalid("快照记录目录包含链接/重解析点"));
        }
        if !metadata.is_file() || !name.ends_with(".json") || hardlink_shared(&metadata) {
            return Err(delete_target_invalid("快照记录目录包含非预期条目"));
        }
        *count += 1;
        files += 1;
        bytes = bytes.saturating_add(metadata.len());
        if *count > MAX_DELETE_ENTRIES {
            return Err(delete_target_invalid("快照目录条目超过安全上限"));
        }
    }
    Ok((files, bytes))
}

/// 扫描 `firmware/`：只接受固件模板与失败的暂存文件。
fn scan_firmware_dir(dir: &Path, count: &mut usize) -> Result<u64, ServiceError> {
    let mut bytes = 0u64;
    for entry in std::fs::read_dir(dir).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("无法读取快照固件目录：{error}"),
        )
        .with_hint("保留现场并检查快照目录")
    })? {
        let entry = entry.map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取快照固件目录项：{error}"),
            )
            .with_hint("保留现场并检查快照目录")
        })?;
        let name = entry.file_name().to_string_lossy().to_string();
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取快照固件目录项信息：{error}"),
            )
            .with_hint("保留现场并检查快照目录")
        })?;
        if taovm_restore::fsx::is_link_like(&metadata) {
            return Err(delete_target_invalid("快照固件目录包含链接/重解析点"));
        }
        if !metadata.is_file()
            || hardlink_shared(&metadata)
            || (name != FIRMWARE_NAME && !is_staging_name(&name))
        {
            return Err(delete_target_invalid("快照固件目录包含非预期条目"));
        }
        *count += 1;
        bytes = bytes.saturating_add(metadata.len());
        if *count > MAX_DELETE_ENTRIES {
            return Err(delete_target_invalid("快照目录条目超过安全上限"));
        }
    }
    Ok(bytes)
}

/// 扫描引导卷目录树：全部真实目录/独立普通文件，拒绝链接与超深/超量。
fn scan_boot_dir(dir: &Path, count: &mut usize, depth: usize) -> Result<u64, ServiceError> {
    if depth > MAX_TREE_DEPTH {
        return Err(delete_target_invalid("快照引导卷目录层级过深"));
    }
    let mut bytes = 0u64;
    for entry in std::fs::read_dir(dir).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("无法读取快照引导卷目录：{error}"),
        )
        .with_hint("保留现场并检查快照目录")
    })? {
        let entry = entry.map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取快照引导卷目录项：{error}"),
            )
            .with_hint("保留现场并检查快照目录")
        })?;
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取快照引导卷目录项信息：{error}"),
            )
            .with_hint("保留现场并检查快照目录")
        })?;
        if taovm_restore::fsx::is_link_like(&metadata) {
            return Err(delete_target_invalid("快照引导卷包含链接/重解析点"));
        }
        *count += 1;
        if *count > MAX_DELETE_ENTRIES {
            return Err(delete_target_invalid("快照目录条目超过安全上限"));
        }
        if metadata.is_dir() {
            bytes = bytes.saturating_add(scan_boot_dir(&path, count, depth + 1)?);
        } else if metadata.is_file() && !hardlink_shared(&metadata) {
            bytes = bytes.saturating_add(metadata.len());
        } else {
            return Err(delete_target_invalid(
                "快照引导卷包含非普通文件或硬链接共享文件",
            ));
        }
    }
    Ok(bytes)
}

/// 递归收集机器目录内、当前待删除快照目录之外的现存普通文件；用于在删除前
/// 核对快照关键文件是否与现存机器文件共享同一文件对象（Windows 无链接数 API 的兜底）。
///
/// 与旧实现不同：任何读取/元数据错误、链接/重解析点、超深或超过 `max_entries`
/// 都返回阻断错误而不是静默截断/跳过——保护集不完整时无法证明安全，必须拒绝删除。
pub(super) fn collect_protected_files(
    root: &Path,
    excluded: &Path,
    out: &mut Vec<PathBuf>,
    depth: usize,
    max_entries: usize,
) -> Result<(), ServiceError> {
    if depth > MAX_TREE_DEPTH {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "机器目录层级过深，无法完整核对硬链接，拒绝删除",
        )
        .with_hint("保留现场并检查机器目录；不会在保护集不完整时删除快照"));
    }
    if out.len() > max_entries {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "机器目录文件数超过硬链接核对上限，无法证明安全，拒绝删除",
        )
        .with_hint("保留现场并检查机器目录；不会在保护集被截断时删除快照"));
    }
    let root_metadata = std::fs::symlink_metadata(root).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("无法读取机器目录信息以核对硬链接：{error}"),
        )
        .with_hint("检查目录权限；无法完整核对时拒绝删除")
    })?;
    if taovm_restore::fsx::is_link_like(&root_metadata) || !root_metadata.is_dir() {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "机器目录是链接/重解析点或不是目录，无法核对硬链接，拒绝删除",
        )
        .with_hint("保留现场并检查机器目录"));
    }
    let entries = std::fs::read_dir(root).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("无法枚举机器目录以核对硬链接：{error}"),
        )
        .with_hint("检查目录权限；无法完整核对时拒绝删除")
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取机器目录项：{error}"),
            )
            .with_hint("保留现场并检查机器目录")
        })?;
        let path = entry.path();
        if path == excluded || path.starts_with(excluded) {
            continue;
        }
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法读取机器目录项信息：{error}"),
            )
            .with_hint("保留现场并检查机器目录")
        })?;
        if taovm_restore::fsx::is_link_like(&metadata) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "机器目录包含链接/重解析点，无法完整核对硬链接，拒绝删除",
            )
            .with_hint("保留现场并检查机器目录；不会跳过可能隐藏活文件的链接"));
        }
        if metadata.is_dir() {
            collect_protected_files(&path, excluded, out, depth + 1, max_entries)?;
        } else if metadata.is_file() {
            out.push(path);
            if out.len() > max_entries {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "机器目录文件数超过硬链接核对上限，无法证明安全，拒绝删除",
                )
                .with_hint("保留现场并检查机器目录；不会在保护集被截断时删除快照"));
            }
        } else {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "机器目录包含非普通文件，无法核对硬链接，拒绝删除",
            )
            .with_hint("保留现场并检查机器目录"));
        }
    }
    Ok(())
}

/// 核对快照关键文件没有与现存机器文件硬链接共享。
fn reject_hardlinks_to_live(
    machine_dir: &Path,
    snapshot_dir: &Path,
    disk_name: &str,
) -> Result<(), ServiceError> {
    let critical = [
        snapshot_dir.join(disk_name),
        snapshot_dir.join(FIRMWARE_DIR).join(FIRMWARE_NAME),
        snapshot_dir.join(NVRAM_NAME),
    ];
    let mut protected = Vec::new();
    collect_protected_files(
        machine_dir,
        snapshot_dir,
        &mut protected,
        0,
        MAX_DELETE_ENTRIES,
    )?;
    for file in &critical {
        if !path_exists(file)? {
            continue;
        }
        for live in &protected {
            if same_file_object(file, live)?.unwrap_or(false) {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "快照文件与机器现存文件是同一文件对象（硬链接），拒绝删除；保留现场",
                )
                .with_hint(
                    "快照副本必须与现存数据独立；请保留现场并人工核对后再处理，TaoVM 不会删除可能共享的数据",
                ));
            }
        }
    }
    Ok(())
}

/// 删除前只恢复所有者写位，避免对 Unix 文件使用 `set_readonly(false)` 把权限
/// 放宽成 world-writable；Windows 仍走只读属性。
#[allow(clippy::permissions_set_readonly_false)]
fn writable_permissions_for_delete(mut permissions: std::fs::Permissions) -> std::fs::Permissions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        permissions.set_mode(permissions.mode() | 0o200);
    }
    #[cfg(not(unix))]
    {
        permissions.set_readonly(false);
    }
    permissions
}

/// 安全递归删除墓碑目录：每一步都重新确认不是链接/重解析点，只删普通文件与真实
/// 目录；Windows 只读文件先清只读属性再 unlink。绝不跟随链接。
fn remove_tree_no_links(root: &Path) -> Result<(), ServiceError> {
    fn walk(path: &Path, depth: usize) -> Result<(), ServiceError> {
        if depth > MAX_TREE_DEPTH {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                "删除目录层级过深，拒绝继续",
            )
            .with_hint("保留现场并人工检查删除事务目录"));
        }
        let metadata = std::fs::symlink_metadata(path).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取待删除路径信息：{error}"),
            )
            .with_hint("保留现场；重开管理器会继续安全回收")
        })?;
        if taovm_restore::fsx::is_link_like(&metadata) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "待删除目录中出现链接/重解析点，拒绝继续删除",
            )
            .with_hint("保留现场并人工检查；TaoVM 不会跟随链接删除"));
        }
        if metadata.is_dir() {
            let entries = std::fs::read_dir(path).map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法读取待删除目录：{error}"),
                )
                .with_hint("保留现场；重开管理器会继续安全回收")
            })?;
            for entry in entries {
                let entry = entry.map_err(|error| {
                    ServiceError::new(
                        ServiceErrorCode::SnapshotFailed,
                        format!("无法读取待删除目录项：{error}"),
                    )
                    .with_hint("保留现场；重开管理器会继续安全回收")
                })?;
                walk(&entry.path(), depth + 1)?;
            }
            std::fs::remove_dir(path).map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法删除空目录：{error}"),
                )
                .retryable(true)
                .with_hint("确认没有程序占用后重试；重开管理器会继续安全回收")
            })?;
        } else if metadata.is_file() {
            if metadata.permissions().readonly() {
                let permissions = writable_permissions_for_delete(metadata.permissions());
                std::fs::set_permissions(path, permissions).map_err(|error| {
                    ServiceError::new(
                        ServiceErrorCode::SnapshotFailed,
                        format!("无法解除待删除文件只读属性：{error}"),
                    )
                    .retryable(true)
                    .with_hint("确认文件未被占用后重试；重开管理器会继续安全回收")
                })?;
            }
            std::fs::remove_file(path).map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法删除快照文件：{error}"),
                )
                .retryable(true)
                .with_hint("确认没有程序占用后重试；重开管理器会继续安全回收")
            })?;
        } else {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "待删除目录中出现非普通文件/目录，拒绝继续删除",
            )
            .with_hint("保留现场并人工检查"));
        }
        Ok(())
    }
    walk(root, 0)
}

impl SnapshotStore {
    /// 删除实现。`SnapshotService` 已核对 `confirmed` 并取得单飞租约；这里核对
    /// 机器修订、停机/锁、快照绑定、树结构与硬链接，然后执行可重开删除事务。
    pub(super) fn delete_inner(
        &self,
        request: &SnapshotDeleteRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotObserver,
    ) -> Result<SnapshotDeleteReport, ServiceError> {
        observer.observe(SnapshotProgress::starting(SnapshotPhase::Preparing));
        if !request.confirmed {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "删除快照需要本机用户明确确认机器、修订与要删除的快照",
            )
            .with_hint("在快照页确认对话框中确认；确认只对当时看到的那条快照有效"));
        }
        let machine_id = request.machine_id;
        let layout = self.layout(machine_id)?;
        let machine_dir = layout.machine_dir().to_path_buf();
        let snapshots_root = layout.root();
        let snapshot_dir = layout.snapshot_dir(request.snapshot_id);

        // 顺序是安全契约：先取得独占修订维护（拒绝配置/重绑写入），再取得机器 OS
        // 锁（阻止生命周期操作提交），最后才读取并校验机器修订。若先读修订再取
        // 锁，已持有/即将取得锁的 start/stop/observe/recover 可在两步之间提交
        // 新修订并释放锁；删除随后拿到锁也不会发现确认已过期。
        let _maintenance = self.service.begin_maintenance(machine_id)?;
        let _machine_lock = match self.lock.try_acquire(machine_id) {
            Ok(Some(lock)) => lock,
            Ok(None) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "这台机器正被另一个操作占用，无法删除快照",
                )
                .retryable(true)
                .with_hint("等启动/停止/安装/快照等操作结束后再试"));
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
        let _recovery_lock =
            taovm_restore::store::RecoveryRunLock::acquire(&machine_dir).map_err(|_| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "无法取得恢复目录排它锁；不能证明机器已停机",
                )
                .retryable(true)
                .with_hint("先正常关机并等待安装任务结束；运行/安装期间不会删除快照")
            })?;
        let machine = self.ensure_machine_active(machine_id)?;
        if machine.revision() != request.expected_machine_revision {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!(
                    "机器修订已从 {} 变为 {}，删除确认已失效",
                    request.expected_machine_revision,
                    machine.revision()
                ),
            )
            .with_hint("刷新快照页后重新确认；不会把旧确认套到已变化的机器上"));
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
                "快照删除目前只支持 macOS 快照",
            )
            .with_hint("Ubuntu 机器当前不提供快照删除"));
        }
        if let Some(reason) = super::restore::restore_start_blocker(&self.data_root, machine_id)? {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("恢复事务尚未结算，拒绝删除快照：{reason}"),
            )
            .with_hint("保留现场；重开管理器会先执行安全回退，结算前不会删除任何快照"));
        }
        let held = HeldLocks {
            machine: true,
            recovery: taovm_application::RecoveryLockFact::Held,
        };
        let (facts, _source) = self.facts(machine_id, &held)?;
        let readiness = taovm_application::evaluate_quiescence(&facts);
        if !readiness.ready {
            return Err(super::blocked_error(&readiness));
        }
        cancel.check()?;

        // 同名删除日志未结算：先按安全规则收敛；失败则拒绝继续。
        if read_delete_journal(&machine_dir, machine_id)?.is_some() {
            reconcile_delete_in_machine(&machine_dir, machine_id, self.clock.now())?;
            if read_delete_journal(&machine_dir, machine_id)?.is_some() {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "上一份快照删除事务尚未结算，拒绝开始新的删除",
                )
                .with_hint("保留现场；重开管理器会继续安全回收，不要手工删除日志"));
            }
        }

        // 条目绑定核对：损坏目录/未知条目不是可确认的 SnapshotEntry，拒绝删除。
        let entry: SnapshotEntry = self
            .read_entry(&layout, request.snapshot_id, machine_id)
            .map_err(|issue| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!(
                        "这个快照目录不是可确认的快照条目（{}：{}），拒绝删除；保留现场",
                        issue.code,
                        super::truncate_issue_text(&issue.message)
                    ),
                )
                .with_hint("损坏/未知目录需要人工核对；TaoVM 不会删除无法确认归属的内容")
            })?;
        if request.expected_state != entry.state
            || request.expected_attempt != entry.attempt
            || request.expected_disk_bytes != entry.disk_bytes
            || request.expected_checksum_sha256 != entry.checksum_sha256
        {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照在用户确认后发生了变化，删除确认已失效",
            )
            .with_hint("刷新快照列表后重新确认；不会把旧确认套到已变化的快照上"));
        }
        // snapshots 根或快照目录本身/父级是 junction/symlink 时，改名与递归会落在
        // 机器外部目录；在读取条目与扫描之前按祖先链失败关闭。
        ensure_path_chain_no_links(&machine_dir, &snapshots_root, "快照根目录")?;
        match std::fs::symlink_metadata(&snapshots_root) {
            Ok(metadata) if !taovm_restore::fsx::is_link_like(&metadata) && metadata.is_dir() => {}
            Ok(_) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "快照根目录是链接/重解析点或不是真实目录，拒绝删除",
                )
                .with_hint("保留现场并移除链接/重解析点；TaoVM 不会跟随链接删除"));
            }
            Err(error) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("无法读取快照根目录信息：{error}"),
                )
                .with_hint("检查数据目录权限"));
            }
        }
        ensure_path_chain_no_links(&machine_dir, &snapshot_dir, "快照目录")?;
        let disk_name = match entry.disk_name.clone() {
            Some(name) => manifest::safe_disk_name(Path::new(&name)).map_err(|_| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "快照条目里的系统盘文件名不可用，拒绝删除",
                )
                .with_hint("保留现场并检查快照目录")
            })?,
            None => SYSTEM_DISK.to_owned(),
        };
        let scanned = scan_snapshot_tree(&snapshot_dir, &disk_name)?;
        cancel.check()?;
        reject_hardlinks_to_live(&machine_dir, &snapshot_dir, &disk_name)?;
        // 如果清单存在，完整解析一次以确认它不是被改成指向别处；read_entry 已
        // 读入并校验，但这里再次确保清单本身不是链接且在扫描范围内。
        if manifest::safe_disk_name(Path::new(&disk_name)).is_err() {
            return Err(delete_target_invalid("快照磁盘文件名不安全"));
        }
        cancel.check()?;

        // 写删除日志/改名前的最终修订复核：即使前面任何步骤耗时较长，确认绑定
        // 一旦被推进（理论上已被维护门+OS 锁挡住）也必须在此拒绝，不删除任何内容。
        let current = self.service.get_machine(machine_id)?;
        if current.revision() != request.expected_machine_revision {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!(
                    "机器修订已从 {} 变为 {}，删除确认已失效",
                    request.expected_machine_revision,
                    current.revision()
                ),
            )
            .with_hint("刷新快照页后重新确认；不会把旧确认套到已变化的机器上"));
        }
        let now = self.clock.now();
        let txid = manifest::new_token();
        let journal = DeleteJournal {
            schema: DELETE_SCHEMA,
            txid: txid.clone(),
            machine_id,
            snapshot_id: request.snapshot_id,
            snapshot_label: entry.label.clone(),
            original_name: request.snapshot_id.canonical(),
            tombstone_name: format!(
                "{TOMBSTONE_PREFIX}{}-{txid}",
                request.snapshot_id.canonical()
            ),
            disk_name: Some(disk_name.clone()),
            phase: DeleteJournalPhase::Renaming,
            started_at: now,
            updated_at: now,
        };
        write_delete_journal(&machine_dir, &journal)?;
        let tombstone = snapshots_root.join(&journal.tombstone_name);
        if path_exists(&tombstone)? {
            let _ = std::fs::remove_file(delete_journal_path(&machine_dir));
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "删除墓碑目录已存在，拒绝复用",
            )
            .with_hint("保留现场并检查快照目录"));
        }
        if let Err(error) = std::fs::rename(&snapshot_dir, &tombstone) {
            let _ = std::fs::remove_file(delete_journal_path(&machine_dir));
            let _ = sync_directory(&machine_dir.join("recovery"));
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法把快照目录移入删除墓碑：{error}"),
            )
            .retryable(true)
            .with_hint("确认快照目录未被占用后重试；原快照保持原样"));
        }
        // 改名是提交点；先把 snapshots 根目录改名条目同步落盘，再开始回收墓碑，
        // 避免断电后改名丢失却已删掉原快照目录内容。
        if let Err(error) = sync_directory(&snapshots_root) {
            let _ = write_delete_journal(&machine_dir, &journal);
            return Err(ServiceError::new(
                error.code(),
                format!("快照已改名到墓碑但改名条目未能落盘：{}", error.message()),
            )
            .with_hint("保留现场与删除日志；重开管理器会按日志继续安全收敛"));
        }
        // 改名是提交点；之后即使取消也不再回滚已提交的删除，只继续安全回收墓碑。
        let mut journal = journal;
        journal.phase = DeleteJournalPhase::Deleting;
        journal.updated_at = self.clock.now();
        // 日志更新失败不阻止继续删除，但保留 Renaming 日志也能在重开时由
        // “墓碑存在”分支继续；删除完成后统一移除日志。
        let _ = write_delete_journal_inner(&machine_dir, &journal, false);
        remove_tree_no_links(&tombstone).map_err(|error| {
            ServiceError::new(
                error.code(),
                format!(
                    "快照已移入删除墓碑，但回收未完成：{}；现场与日志保留，重开会继续安全回收",
                    error.message()
                ),
            )
            .retryable(true)
            .with_hint("确认没有程序占用墓碑目录后重试；也可重开管理器自动继续")
        })?;
        sync_directory(&snapshots_root)?;
        match std::fs::remove_file(delete_journal_path(&machine_dir)) {
            Ok(()) => {
                sync_directory(&machine_dir.join("recovery"))?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("快照内容已删除，但删除日志未能清理：{error}"),
                )
                .with_hint("重开管理器会清理已完成删除的日志；不要手工编辑"));
            }
        }
        Ok(SnapshotDeleteReport {
            machine_id,
            snapshot_id: request.snapshot_id,
            label: entry.label,
            freed_bytes: scanned.total_bytes,
            deleted_at: self.clock.now(),
        })
    }
}

/// 从墓碑内清单或进度记录严格证明归属并取得磁盘名。
///
/// 没有任何默认回退：清单存在但损坏/属于另一机器/另一快照、或清单与进度都
/// 缺失时一律返回错误。只有清单通过身份与状态校验，或至少一条合法进度记录
/// 匹配机器（及已知时的快照标识）才允许返回证明结果；调用方据此决定是否删除。
fn prove_tombstone_identity(
    tombstone: &Path,
    expected_snapshot: Option<SnapshotId>,
    machine_id: MachineId,
) -> Result<(SnapshotId, String), ServiceError> {
    let manifest_path = tombstone.join(MANIFEST_FILE);
    match std::fs::symlink_metadata(&manifest_path) {
        Ok(metadata) => {
            if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() {
                return Err(delete_target_invalid(
                    "墓碑清单是链接/重解析点或不是普通文件，拒绝推断归属",
                ));
            }
            let manifest = read_manifest(&manifest_path)
                .map_err(|_| delete_target_invalid("墓碑清单无法解析，无法证明归属"))?;
            let expected = expected_snapshot.unwrap_or(manifest.snapshot_id);
            if let Some(expected_id) = expected_snapshot
                && manifest.snapshot_id != expected_id
            {
                return Err(delete_target_invalid("墓碑清单与墓碑名快照标识不一致"));
            }
            manifest.validate(expected, machine_id).map_err(|reason| {
                delete_target_invalid(&format!("墓碑清单归属校验未通过：{reason}"))
            })?;
            let disk_name = manifest::safe_disk_name(Path::new(&manifest.disk.name))
                .map_err(|_| delete_target_invalid("墓碑清单里的磁盘文件名不安全"))?;
            return Ok((expected, disk_name));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取墓碑清单信息：{error}"),
            )
            .with_hint("保留现场；无法证明归属时不会删除"));
        }
    }

    // 清单缺失（未完成快照被删除）：只接受 identity/schema/文件名都合法的进度
    // 记录；同一墓碑里出现多个不同快照标识或没有任何合法记录都拒绝。
    let attempts = tombstone.join(ATTEMPTS_DIR);
    let metadata = std::fs::symlink_metadata(&attempts)
        .map_err(|_| delete_target_invalid("墓碑缺少可核对的清单与进度记录，无法证明归属"))?;
    if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() {
        return Err(delete_target_invalid("墓碑进度目录不是真实目录"));
    }
    let mut proven: Option<(SnapshotId, String)> = None;
    for entry in
        std::fs::read_dir(&attempts).map_err(|_| delete_target_invalid("墓碑进度目录无法读取"))?
    {
        let entry = entry.map_err(|_| delete_target_invalid("墓碑进度目录项无法读取"))?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|_| delete_target_invalid("墓碑进度记录信息无法读取"))?;
        if taovm_restore::fsx::is_link_like(&meta) || !meta.is_file() {
            return Err(delete_target_invalid("墓碑进度目录包含链接或非普通文件"));
        }
        let Ok(attempt) =
            taovm_restore::fsx::read_json::<manifest::SnapshotAttempt>(&path, 8 * 1024 * 1024)
        else {
            continue;
        };
        let candidate = match expected_snapshot {
            Some(expected) => expected,
            None => attempt.snapshot_id,
        };
        if attempt.machine_id != machine_id {
            continue;
        }
        if attempt.validate(candidate, machine_id).is_err() {
            continue;
        }
        let Ok(disk_name) = manifest::safe_disk_name(Path::new(&attempt.disk_name)) else {
            continue;
        };
        if let Some((existing_id, _)) = &proven
            && *existing_id != candidate
        {
            return Err(delete_target_invalid(
                "墓碑进度记录属于多个快照，无法证明归属",
            ));
        }
        proven = Some((candidate, disk_name));
    }
    proven.ok_or_else(|| {
        delete_target_invalid("墓碑缺少可核对归属的合法清单或进度记录，无法证明布局")
    })
}

/// 核对并安全回收一个墓碑目录：必须路径无链接、归属可严格证明、目录树布局安全
/// 且不与现存机器文件硬链接共享，否则保留现场拒绝删除并返回错误。
///
/// `journal_disk_name` 只来自经过 schema/身份校验的删除日志：它允许在“改名后
/// 已删除部分内容（清单可能已被删掉）”的现场继续完成已确认删除；孤儿墓碑没有
/// 日志时必须是 `None`，必须完全依靠墓碑内证据证明归属。
fn reclaim_tombstone(
    machine_dir: &Path,
    snapshots_root: &Path,
    tombstone: &Path,
    snapshot_id: Option<SnapshotId>,
    machine_id: MachineId,
    journal_disk_name: Option<&str>,
) -> Result<(), ServiceError> {
    ensure_path_chain_no_links(machine_dir, snapshots_root, "快照根目录")?;
    ensure_path_chain_no_links(machine_dir, tombstone, "删除墓碑目录")?;
    let metadata = std::fs::symlink_metadata(tombstone).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法读取删除墓碑信息：{error}"),
        )
        .with_hint("保留现场；重开管理器会继续收敛")
    })?;
    if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "删除墓碑不是真实目录，拒绝继续删除",
        )
        .with_hint("保留现场并人工检查快照目录"));
    }
    let manifest_present = match std::fs::symlink_metadata(tombstone.join(MANIFEST_FILE)) {
        Ok(metadata) if !taovm_restore::fsx::is_link_like(&metadata) && metadata.is_file() => true,
        Ok(_) => {
            return Err(delete_target_invalid(
                "墓碑清单是链接/重解析点或不是普通文件，拒绝推断归属",
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取墓碑清单信息：{error}"),
            )
            .with_hint("保留现场；无法证明归属时不会删除"));
        }
    };
    let proven = match (journal_disk_name, manifest_present) {
        (Some(disk_name), false) => {
            let expected = snapshot_id
                .ok_or_else(|| delete_target_invalid("删除日志缺少快照标识，无法证明墓碑归属"))?;
            let safe = manifest::safe_disk_name(Path::new(disk_name))
                .map_err(|_| delete_target_invalid("删除日志里的磁盘文件名不安全"))?;
            (expected, safe)
        }
        _ => prove_tombstone_identity(tombstone, snapshot_id, machine_id)?,
    };
    if let Some(expected) = snapshot_id
        && proven.0 != expected
    {
        return Err(delete_target_invalid("墓碑证明出的快照标识与墓碑名不一致"));
    }
    scan_snapshot_tree(tombstone, &proven.1)?;
    reject_hardlinks_to_live(machine_dir, tombstone, &proven.1)?;
    remove_tree_no_links(tombstone)?;
    sync_directory(snapshots_root)?;
    Ok(())
}

/// 在机器目录内收敛删除日志：提交前中断保持快照原样；提交后中断继续回收墓碑；
/// 即使删除日志在真实断电中丢失，也按严格命名 `.deleting-<id>-<txid>` 核对并
/// 回收孤立墓碑；无法证明布局/硬链接安全的墓碑保留为 issue，不自动删除。
pub(super) fn reconcile_delete_in_machine(
    machine_dir: &Path,
    machine_id: MachineId,
    _now: Timestamp,
) -> Result<Option<String>, ServiceError> {
    let snapshots_root = machine_dir.join(manifest::SNAPSHOTS_DIR);
    ensure_path_chain_no_links(machine_dir, &snapshots_root, "快照根目录")?;
    if let Some(journal) = read_delete_journal(machine_dir, machine_id)? {
        let original = snapshots_root.join(&journal.original_name);
        let tombstone = snapshots_root.join(&journal.tombstone_name);
        let tombstone_exists = path_exists(&tombstone)?;
        let original_exists = path_exists(&original)?;
        if tombstone_exists {
            reclaim_tombstone(
                machine_dir,
                &snapshots_root,
                &tombstone,
                Some(journal.snapshot_id),
                machine_id,
                journal.disk_name.as_deref(),
            )?;
            remove_delete_journal(machine_dir)?;
            return Ok(Some(format!(
                "已继续完成上次中断的快照删除（{}）",
                journal.snapshot_label
            )));
        }
        // 提交点（改名）之前中断：原快照仍在则保持原样；两者都不在说明删除已完成，
        // 只剩日志待清理。两种都安全移除日志，不猜测或删除其它内容。
        let _ = original_exists;
        remove_delete_journal(machine_dir)?;
        return Ok(Some(format!(
            "上次中断的快照删除在提交前停止，快照「{}」保持原样",
            journal.snapshot_label
        )));
    }
    // 没有删除日志：检查是否有严格命名的孤儿墓碑（日志在断电中丢失）。
    match std::fs::symlink_metadata(&snapshots_root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取快照根目录：{error}"),
            )
            .with_hint("保留现场并检查数据目录权限"));
        }
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照根目录是链接/重解析点或不是真实目录，拒绝收敛删除",
            )
            .with_hint("保留现场并移除链接/重解析点"));
        }
        Ok(_) => {}
    }
    let mut names = Vec::new();
    for entry in std::fs::read_dir(&snapshots_root).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法读取快照根目录：{error}"),
        )
        .with_hint("保留现场并检查数据目录权限")
    })? {
        let entry = entry.map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取快照根目录项：{error}"),
            )
            .with_hint("保留现场并检查数据目录权限")
        })?;
        let name = entry.file_name().to_string_lossy().to_string();
        if parse_tombstone_name(&name).is_some() {
            names.push(name);
        }
    }
    names.sort();
    let mut reclaimed = 0usize;
    for name in names {
        let Some((snapshot_id, _txid)) = parse_tombstone_name(&name) else {
            continue;
        };
        let tombstone = snapshots_root.join(&name);
        // 孤儿墓碑必须仍能证明是安全布局；任何异常都保留现场而不是猜测删除。
        // 失败不把整个工作台启动堵死，但墓碑会继续留在 issues 供人工处理。
        if reclaim_tombstone(
            machine_dir,
            &snapshots_root,
            &tombstone,
            snapshot_id,
            machine_id,
            None,
        )
        .is_ok()
        {
            reclaimed += 1;
        }
    }
    if reclaimed == 0 {
        Ok(None)
    } else {
        Ok(Some(format!(
            "已核对并回收 {reclaimed} 个日志丢失的删除墓碑目录"
        )))
    }
}

/// 只删除本组件自己的删除日志；先拒绝链接/非普通文件，避免误删用户条目。
fn remove_delete_journal(machine_dir: &Path) -> Result<(), ServiceError> {
    let path = delete_journal_path(machine_dir);
    ensure_path_chain_no_links(machine_dir, &path, "删除日志")?;
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取删除日志信息：{error}"),
            )
            .with_hint("保留现场并检查恢复目录"));
        }
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() => {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "删除日志不是普通文件，拒绝清理",
            )
            .with_hint("保留现场并人工检查"));
        }
        Ok(_) => {}
    }
    std::fs::remove_file(&path).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法清理删除日志：{error}"),
        )
        .retryable(true)
        .with_hint("重开管理器会再次尝试；不要手工删除未知文件")
    })?;
    sync_directory(&machine_dir.join("recovery"))
}

/// 永久删除续清前判断目录内快照删除日志是否仍未结算（供管理装配层调用）。
///
/// 删除日志没有终态：只要存在就必须先由快照删除事务自身安全收敛。读取沿无链接
/// 路径并校验机器归属/目录名，损坏、链接或错误归属同样返回错误，调用方据此失败
/// 关闭而不是把含无法解释现场的目录交给整机删除清理。
pub(crate) fn delete_journal_blocks_cleanup(
    machine_dir: &Path,
    machine_id: MachineId,
) -> Result<bool, ServiceError> {
    Ok(read_delete_journal(machine_dir, machine_id)?.is_some())
}

/// 快照删除事务未结算门禁：删除日志存在/损坏/链接时阻断整机删除、启动与其它
/// 快照操作；读取失败也 fail closed。
pub(crate) fn delete_start_blocker(
    data_root: &taovm_infrastructure::DataRoot,
    machine_id: MachineId,
) -> Result<Option<String>, ServiceError> {
    let machine_dir = data_root
        .machine_dir(machine_id)
        .map_err(ServiceError::from)?;
    let path = delete_journal_path(&machine_dir);
    if ensure_path_chain_no_links(&machine_dir, &path, "删除日志").is_err() {
        return Ok(Some(
            "快照删除事务路径包含链接/重解析点，无法证明安全；TaoVM 不会在状态不明时继续"
                .to_owned(),
        ));
    }
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Ok(Some(
                "快照删除日志无法读取；保留现场，TaoVM 不会在状态不明时继续".to_owned(),
            ));
        }
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() => {
            return Ok(Some(
                "快照删除日志不是普通文件；保留现场，TaoVM 不会在状态不明时继续".to_owned(),
            ));
        }
        Ok(_) => {}
    }
    match read_delete_journal(&machine_dir, machine_id) {
        Ok(Some(_)) => Ok(Some(
            "快照删除事务尚未结算；重开管理器会按持久日志安全续清或回滚".to_owned(),
        )),
        Ok(None) => Ok(None),
        Err(_) => Ok(Some(
            "快照删除现场无法核对；保留现场，TaoVM 不会在状态不明时继续".to_owned(),
        )),
    }
}

/// 重开管理器时收敛删除日志；返回可展示的说明（没有删除事务时返回 `None`）。
pub(crate) fn reconcile_delete_at_start(
    data_root: &taovm_infrastructure::DataRoot,
    machine_id: MachineId,
    now: Timestamp,
) -> Result<Option<String>, ServiceError> {
    let machine_dir = data_root
        .machine_dir(machine_id)
        .map_err(ServiceError::from)?;
    reconcile_delete_in_machine(&machine_dir, machine_id, now)
}
