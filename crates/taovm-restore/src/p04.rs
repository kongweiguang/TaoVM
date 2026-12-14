// @author kongweiguang
//!
//! P04 机器目录的只读归属/身份核对。
//!
//! P09 不创建机器目录，也不写 `.taovm-machine`、`machine.json` 或 `runtime.lock`。
//! 这些由 P04 拥有；P09 只在 `machines/<uuid>/recovery/` 下工作。接入前必须确认：
//! 目录是真实目录、标记 UUID 匹配、P04 投影存在且属于同一 UUID、guest 是 macOS
//! ARM64，并且目录里没有链接/重解析点。SQLite 仍是 P04 的唯一权威；这里读取投影
//! 只作身份与资源快照，不把投影当配置输入，也不修复投影。

use crate::error::{Error, ErrorCode, Result};
use crate::fsx::{
    canonicalize_existing, ensure_regular_file, is_link_like, is_within, read_json, sha256_file,
};
use crate::network::{Attachment, LoopbackForward, NetworkPlan};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// P04 的机器目录归属标记。
pub const P04_MARKER_FILE: &str = ".taovm-machine";
/// P04 的机器配置投影；只读，不是权威。
pub const P04_MACHINE_PROJECTION: &str = "machine.json";
/// P04 的运行时锁投影；只读，不是 P09 的 restore-lock。
pub const P04_RUNTIME_PROJECTION: &str = "runtime.lock";
/// P04 的投影/标记格式版本。
pub const P04_FORMAT_VERSION: u32 = 1;
/// P09 自己的恢复目录名。
pub const RECOVERY_DIR: &str = "recovery";

/// 标记文件内容。字段名与 P04 `paths.rs` 的 `MachineMarker` 保持一致。
#[derive(Debug, Deserialize)]
struct MarkerDocument {
    format_version: u32,
    machine_id: String,
}

/// P04 `runtime.lock` 投影的最小身份字段；不读取/解释 runtime 内容。
#[derive(Debug, Deserialize)]
struct RuntimeProjectionIdentity {
    format_version: u32,
    machine_id: String,
}

/// P04 `machine.json` 投影的最小结构。`operations` 用于判断是否已有任务。
#[derive(Debug, Deserialize)]
struct MachineProjection {
    format_version: u32,
    authority: String,
    machine: P04Machine,
}

#[derive(Debug, Deserialize)]
struct P04Machine {
    id: String,
    revision: u64,
    spec: P04Spec,
    #[serde(default)]
    operations: BTreeMap<String, Value>,
}

#[derive(Debug, Deserialize)]
struct P04Spec {
    name: String,
    guest: P04Guest,
    cpu_count: u16,
    memory_mib: u64,
    disk_gib: u64,
    /// 网络附着方式。必填且形状固定：缺失时不能默默当成 NAT，那会把“没配置”
    /// 说成“已选 NAT”，也是桥接被误标的入口。
    network: Attachment,
    /// 用户显式配置的环回转发；旧投影没有这个字段，按“没有配置转发”读入。
    #[serde(default)]
    port_forwards: Vec<LoopbackForward>,
    #[serde(default)]
    image: Option<P04ImageBinding>,
}

#[derive(Debug, Deserialize)]
struct P04ImageBinding {
    reference_id: i64,
    content_sha256: String,
    path: String,
    display_name: String,
    family: String,
    platform: String,
    product_version: String,
    product_build: String,
    architectures: Vec<String>,
    size_bytes: u64,
    trust: String,
}

#[derive(Debug, Deserialize)]
struct P04Guest {
    family: String,
    arch: String,
}

/// 可持久化的 P04 身份快照。路径不写进状态，重定位后仍按机器目录重新核对。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P04BindingRecord {
    pub machine_id: Uuid,
    pub revision: u64,
    pub display_name: String,
    pub cpus: u32,
    pub memory_mib: u64,
    pub disk_gib: u64,
    pub guest_family: String,
    pub guest_arch: String,
    pub marker_sha256: String,
    pub projection_sha256: String,
    pub operations_empty: bool,
    pub image: Option<P04ImageBindingRecord>,
}

/// P04 `MachineSpec.image` 的只读快照。P09 用它核对 BuildManifest 内部身份与
/// 内容摘要；不把路径当权威，也不读取 P04 catalog。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P04ImageBindingRecord {
    pub reference_id: i64,
    pub content_sha256: String,
    pub path: String,
    pub display_name: String,
    pub family: String,
    pub platform: String,
    pub product_version: String,
    pub product_build: String,
    pub architectures: Vec<String>,
    pub size_bytes: u64,
    pub trust: String,
}

/// 当前 P04 机器目录的只读绑定。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P04Binding {
    pub machine_id: Uuid,
    pub machine_dir: PathBuf,
    pub data_root: PathBuf,
    pub record: P04BindingRecord,
    /// 从同一份投影解析出的网络计划。它不是独立事实：投影字节已被
    /// `projection_sha256` 覆盖，任何改动都会在 `verify_unchanged` 里被发现。
    network: NetworkPlan,
}

impl P04Binding {
    /// 读取并核对一个 P04 机器目录。任何缺失、链接、UUID 不符、guest 不符都拒绝。
    /// 不创建目录、不写标记/投影、不修改 SQLite。
    pub fn read(machine_dir: &Path) -> Result<Self> {
        // 先检查原始路径，避免 canonicalize 跟随链接后丢失“这是链接”的事实。
        let raw_metadata = fs::symlink_metadata(machine_dir)
            .map_err(|e| Error::io(format!("stat {}", machine_dir.display()), &e))?;
        if is_link_like(&raw_metadata) {
            return Err(Error::new(
                ErrorCode::P04LinkRejected,
                format!(
                    "machine directory is a link/reparse point: {}",
                    machine_dir.display()
                ),
            ));
        }
        // 检查原始父路径，防止 canonicalize 把 junction/符号链接解析成真实目录后
        // 丢失“路径经过链接”的事实。
        if let Some(parent) = machine_dir.parent() {
            let parent_meta = fs::symlink_metadata(parent)
                .map_err(|e| Error::io(format!("stat {}", parent.display()), &e))?;
            if is_link_like(&parent_meta) {
                return Err(Error::new(
                    ErrorCode::P04LinkRejected,
                    format!(
                        "machines parent is a link/reparse point: {}",
                        parent.display()
                    ),
                ));
            }
            if let Some(root) = parent.parent() {
                let root_meta = fs::symlink_metadata(root)
                    .map_err(|e| Error::io(format!("stat {}", root.display()), &e))?;
                if is_link_like(&root_meta) {
                    return Err(Error::new(
                        ErrorCode::P04LinkRejected,
                        format!("data root is a link/reparse point: {}", root.display()),
                    ));
                }
            }
        }
        let machine_dir = canonicalize_existing(machine_dir, "P04 machine directory")?;
        let metadata = fs::symlink_metadata(&machine_dir)
            .map_err(|e| Error::io(format!("stat {}", machine_dir.display()), &e))?;
        if is_link_like(&metadata) {
            return Err(Error::new(
                ErrorCode::P04LinkRejected,
                format!(
                    "machine directory is a link/reparse point: {}",
                    machine_dir.display()
                ),
            ));
        }
        if !metadata.is_dir() {
            return Err(Error::new(
                ErrorCode::P04MarkerMissing,
                format!(
                    "machine directory is not a directory: {}",
                    machine_dir.display()
                ),
            ));
        }
        let machines_dir = machine_dir.parent().ok_or_else(|| {
            Error::new(
                ErrorCode::P04MarkerMissing,
                "machine directory has no parent",
            )
        })?;
        let data_root = machines_dir.parent().ok_or_else(|| {
            Error::new(
                ErrorCode::P04MarkerMissing,
                "machine directory has no data root",
            )
        })?;
        if machines_dir.file_name().and_then(|name| name.to_str()) != Some("machines") {
            return Err(Error::new(
                ErrorCode::P04MarkerMissing,
                format!(
                    "expected a machines/ parent, got {}",
                    machines_dir.display()
                ),
            ));
        }
        let name = machine_dir
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| Error::new(ErrorCode::P04MarkerMissing, "machine name is not UTF-8"))?;
        let machine_id = Uuid::parse_str(name).map_err(|_| {
            Error::new(
                ErrorCode::P04MarkerMissing,
                format!("machine directory is not a UUID: {name}"),
            )
        })?;
        if name != machine_id.hyphenated().to_string() {
            return Err(Error::new(
                ErrorCode::P04MachineMismatch,
                "machine directory UUID is not canonical lowercase hyphenated form",
            ));
        }
        let data_meta = fs::symlink_metadata(data_root)
            .map_err(|e| Error::io(format!("stat {}", data_root.display()), &e))?;
        if is_link_like(&data_meta) || !data_meta.is_dir() {
            return Err(Error::new(
                ErrorCode::P04LinkRejected,
                format!("data root is not a real directory: {}", data_root.display()),
            ));
        }

        let data_root = data_root.to_path_buf();

        let marker_path = machine_dir.join(P04_MARKER_FILE);
        ensure_regular_file(&marker_path, "P04 marker")?;
        let marker: MarkerDocument = read_json(&marker_path, 64 * 1024).map_err(|error| {
            Error::new(
                ErrorCode::P04MarkerInvalid,
                format!(
                    "parse {}: {}",
                    marker_path.display(),
                    error.diagnostic.message
                ),
            )
        })?;
        if marker.format_version != P04_FORMAT_VERSION {
            return Err(Error::new(
                ErrorCode::P04MarkerInvalid,
                format!("unsupported P04 marker format {}", marker.format_version),
            ));
        }
        if marker.machine_id != name {
            return Err(Error::new(
                ErrorCode::P04MachineMismatch,
                format!(
                    "marker UUID {} does not match directory {}",
                    marker.machine_id, name
                ),
            ));
        }
        let marker_digest = sha256_file(&marker_path, None)?;

        let machine_path = machine_dir.join(P04_MACHINE_PROJECTION);
        ensure_regular_file(&machine_path, "P04 machine projection")?;
        let projection: MachineProjection =
            read_json(&machine_path, 16 * 1024 * 1024).map_err(|error| {
                Error::new(
                    ErrorCode::P04ProjectionInvalid,
                    format!(
                        "parse {}: {}",
                        machine_path.display(),
                        error.diagnostic.message
                    ),
                )
            })?;
        if projection.format_version != P04_FORMAT_VERSION {
            return Err(Error::new(
                ErrorCode::P04ProjectionInvalid,
                format!(
                    "unsupported machine projection format {}",
                    projection.format_version
                ),
            ));
        }
        if projection.authority != "state.db" {
            return Err(Error::new(
                ErrorCode::P04ProjectionInvalid,
                format!(
                    "machine projection authority is {:?}, expected state.db",
                    projection.authority
                ),
            ));
        }
        if projection.machine.id != name {
            return Err(Error::new(
                ErrorCode::P04MachineMismatch,
                format!(
                    "projection machine id {} does not match directory {}",
                    projection.machine.id, name
                ),
            ));
        }
        if projection.machine.spec.guest.family != "macos"
            || projection.machine.spec.guest.arch != "aarch64"
        {
            return Err(Error::new(
                ErrorCode::P04GuestUnsupported,
                format!(
                    "P09 only adopts macOS ARM64 machines, got {} {}",
                    projection.machine.spec.guest.family, projection.machine.spec.guest.arch
                ),
            ));
        }
        if projection.machine.spec.cpu_count == 0 || projection.machine.spec.memory_mib == 0 {
            return Err(Error::new(
                ErrorCode::P04ProjectionInvalid,
                "machine projection has zero CPU or memory",
            ));
        }
        let projection_digest = sha256_file(&machine_path, None)?;

        let runtime_path = machine_dir.join(P04_RUNTIME_PROJECTION);
        ensure_regular_file(&runtime_path, "P04 runtime projection")?;
        let runtime: RuntimeProjectionIdentity =
            read_json(&runtime_path, 1024 * 1024).map_err(|error| {
                Error::new(
                    ErrorCode::P04ProjectionInvalid,
                    format!(
                        "parse {}: {}",
                        runtime_path.display(),
                        error.diagnostic.message
                    ),
                )
            })?;
        if runtime.format_version != P04_FORMAT_VERSION {
            return Err(Error::new(
                ErrorCode::P04ProjectionInvalid,
                format!(
                    "unsupported runtime projection format {}",
                    runtime.format_version
                ),
            ));
        }
        if runtime.machine_id != name {
            return Err(Error::new(
                ErrorCode::P04MachineMismatch,
                format!(
                    "runtime projection machine id {} does not match directory {}",
                    runtime.machine_id, name
                ),
            ));
        }

        let recovery = machine_dir.join(RECOVERY_DIR);
        let _recovery_exists = match fs::symlink_metadata(&recovery) {
            Ok(metadata) => {
                if is_link_like(&metadata) {
                    return Err(Error::new(
                        ErrorCode::P04LinkRejected,
                        format!(
                            "recovery path is a link/reparse point: {}",
                            recovery.display()
                        ),
                    ));
                }
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(Error::io(format!("stat {}", recovery.display()), &error)),
        };

        // 网络计划从同一份投影构造。构建失败（未知模式、桥接带转发、重复端口）时直接拒绝：
        // 一个无法生成 argv 的配置不能进入恢复/启动链，否则只能靠猜参数。
        let network = NetworkPlan::new(
            projection.machine.spec.network.clone(),
            projection.machine.spec.port_forwards.clone(),
        )?;

        let record = P04BindingRecord {
            machine_id,
            revision: projection.machine.revision,
            display_name: projection.machine.spec.name.clone(),
            cpus: u32::from(projection.machine.spec.cpu_count),
            memory_mib: projection.machine.spec.memory_mib,
            disk_gib: projection.machine.spec.disk_gib,
            guest_family: projection.machine.spec.guest.family.clone(),
            guest_arch: projection.machine.spec.guest.arch.clone(),
            marker_sha256: marker_digest.sha256,
            projection_sha256: projection_digest.sha256,
            operations_empty: projection.machine.operations.is_empty(),
            image: projection
                .machine
                .spec
                .image
                .map(|image| P04ImageBindingRecord {
                    reference_id: image.reference_id,
                    content_sha256: image.content_sha256,
                    path: image.path,
                    display_name: image.display_name,
                    family: image.family,
                    platform: image.platform,
                    product_version: image.product_version,
                    product_build: image.product_build,
                    architectures: image.architectures,
                    size_bytes: image.size_bytes,
                    trust: image.trust,
                }),
        };
        Ok(Self {
            machine_id,
            machine_dir,
            data_root,
            record,
            network,
        })
    }

    /// 本次启动的只读网络计划（附着方式 + 用户显式配置的转发）。
    ///
    /// 调用方只能用它在自己的阶段生成/核对 argv；它不代表端口已经在监听。
    pub fn network(&self) -> &NetworkPlan {
        &self.network
    }

    /// 恢复目录必须尚不存在，且 P04 没有未完成的机器任务；用于首次接入。
    pub fn require_fresh(&self) -> Result<()> {
        if !self.record.operations_empty {
            return Err(Error::new(
                ErrorCode::P04OperationsPresent,
                "P04 machine already has operations; P09 only adopts a freshly created, uninstalled machine",
            )
            .with_remediation("finish/clear the existing operation or create a new machine; P09 must not overwrite it"));
        }
        let recovery = self.machine_dir.join(RECOVERY_DIR);
        match fs::symlink_metadata(&recovery) {
            Ok(metadata) => {
                if is_link_like(&metadata) {
                    return Err(Error::new(
                        ErrorCode::P04LinkRejected,
                        format!(
                            "recovery path is a link/reparse point: {}",
                            recovery.display()
                        ),
                    ));
                }
                Err(Error::new(
                    ErrorCode::P04RecoveryExists,
                    format!("recovery directory already exists: {}", recovery.display()),
                )
                .with_remediation(
                    "open the existing recovery or create a new machine; never reuse/overwrite it",
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(Error::io(format!("stat {}", recovery.display()), &error)),
        }
    }

    /// 对比持久化快照；P04 修订或投影/标记字节变化时拒绝继续。
    pub fn verify_unchanged(&self, stored: &P04BindingRecord) -> Result<()> {
        if self.machine_id != stored.machine_id {
            return Err(Error::new(
                ErrorCode::P04MachineMismatch,
                "P04 machine id changed",
            ));
        }
        if self.record.revision != stored.revision
            || self.record.marker_sha256 != stored.marker_sha256
            || self.record.projection_sha256 != stored.projection_sha256
            || self.record.operations_empty != stored.operations_empty
        {
            return Err(Error::new(
                ErrorCode::P04RevisionChanged,
                format!(
                    "P04 machine revision/projection changed since adoption (stored revision {}, current {})",
                    stored.revision, self.record.revision
                ),
            )
            .with_remediation(
                "restore the machine config to the prepared snapshot, or create a new machine; execution stays blocked until reviewed, and recovery must not be deleted or overwritten",
            ));
        }
        if !self.record.operations_empty {
            return Err(Error::new(
                ErrorCode::P04OperationsPresent,
                "P04 machine has operations while P09 owns a recovery",
            )
            .with_remediation("finish/clear P04 operations before resuming the restore"));
        }
        Ok(())
    }

    /// 恢复目录路径；仍必须由 P04 机器目录约束。
    pub fn recovery_dir(&self) -> PathBuf {
        self.machine_dir.join(RECOVERY_DIR)
    }

    /// 检查 recovery 子路径仍在 P04 机器目录内，防止拼接逃逸。
    pub fn ensure_recovery_path(&self, path: &Path) -> Result<()> {
        if !is_within(&self.machine_dir.join(RECOVERY_DIR), path) {
            return Err(Error::new(
                ErrorCode::PathEscape,
                format!(
                    "recovery path escapes {}: {}",
                    self.machine_dir.display(),
                    path.display()
                ),
            ));
        }
        Ok(())
    }
}
