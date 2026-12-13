// @author kongweiguang

//! Per-machine projections: `machine.json` and `runtime.lock`.
//!
//! SQLite is the authority. The two files exist for inspection, export and the
//! plan's per-machine layout; they are always rewritten from the database and
//! never read as configuration input. Recovery compares the exact canonical bytes
//! and repairs missing, corrupt or drifted files. A file that is a link, or a
//! directory without the TaoVM marker, is reported and left untouched.

use crate::{
    atomic::read_regular_file,
    paths::{
        DataRoot, MACHINE_FILE, PROJECTION_FORMAT_VERSION, RUNTIME_LOCK_FILE, read_owned_file,
        write_projection,
    },
};
use serde::{Deserialize, Serialize};
use taovm_application::{StoreError, StoreErrorCode};
use taovm_domain::{Machine, MachineId, RuntimeLock};

/// Which derived file a repair refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectionFile {
    MachineJson,
    RuntimeLock,
}

impl ProjectionFile {
    /// 投影文件名的唯一映射，恢复与写入不能各写一份。
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::MachineJson => MACHINE_FILE,
            Self::RuntimeLock => RUNTIME_LOCK_FILE,
        }
    }
}

/// Why a projection was rewritten.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectionRepairReason {
    Missing,
    Corrupt,
    Drift,
    DirectoryRecreated,
}

/// One repaired file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionRepair {
    pub machine_id: MachineId,
    pub file: ProjectionFile,
    pub reason: ProjectionRepairReason,
}

/// A path or directory that recovery refused to touch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryIssue {
    pub machine_id: Option<MachineId>,
    pub message: String,
}

/// Summary returned by store recovery. Reported as data so the manager can show
/// "需要处理" instead of requiring the user to read logs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub checked_machines: usize,
    pub repairs: Vec<ProjectionRepair>,
    pub issues: Vec<RecoveryIssue>,
}

impl RecoveryReport {
    /// 恢复报告无修复无问题时可直接静默通过。
    pub fn is_clean(&self) -> bool {
        self.repairs.is_empty() && self.issues.is_empty()
    }
}

/// The derived `machine.json` document.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct MachineProjection {
    format_version: u32,
    authority: String,
    machine: Machine,
}

/// The derived `runtime.lock` document.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RuntimeLockProjection {
    format_version: u32,
    machine_id: MachineId,
    revision: u64,
    runtime: Option<RuntimeLock>,
}

/// Canonical bytes for `machine.json`. Pretty JSON is intentional: these files are
/// read by humans, and byte-compare only needs internal consistency.
pub fn machine_projection_bytes(machine: &Machine) -> Result<Vec<u8>, StoreError> {
    let document = MachineProjection {
        format_version: PROJECTION_FORMAT_VERSION,
        authority: "state.db".to_owned(),
        machine: machine.clone(),
    };
    let mut bytes = serde_json::to_vec_pretty(&document)
        .map_err(|error| StoreError::new(StoreErrorCode::Internal, error.to_string()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Canonical bytes for `runtime.lock`, including the "not bound yet" state so the
/// file is a complete answer rather than an absence.
pub fn runtime_lock_bytes(machine: &Machine) -> Result<Vec<u8>, StoreError> {
    let document = RuntimeLockProjection {
        format_version: PROJECTION_FORMAT_VERSION,
        machine_id: machine.id(),
        revision: machine.revision(),
        runtime: machine.runtime().cloned(),
    };
    let mut bytes = serde_json::to_vec_pretty(&document)
        .map_err(|error| StoreError::new(StoreErrorCode::Internal, error.to_string()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Write both projections for a machine. The directory is created with its marker
/// when absent; foreign directories fail before any file is written.
pub fn write_machine_projections(
    data_root: &DataRoot,
    machine: &Machine,
) -> Result<(), StoreError> {
    let directory = data_root.ensure_machine_dir(machine.id())?;
    let machine_bytes = machine_projection_bytes(machine)?;
    let lock_bytes = runtime_lock_bytes(machine)?;
    write_projection(&directory.join(MACHINE_FILE), &machine_bytes)?;
    write_projection(&directory.join(RUNTIME_LOCK_FILE), &lock_bytes)?;
    Ok(())
}

/// Verify and, when necessary, rewrite both projections for one persisted machine.
///
/// A link is reported but never followed or replaced: replacing it would hide a
/// likely tampering or accidental redirection. The database remains the source of
/// truth either way.
pub fn repair_machine(
    data_root: &DataRoot,
    machine: &Machine,
) -> Result<(Vec<ProjectionRepair>, Vec<RecoveryIssue>), StoreError> {
    let mut repairs = Vec::new();
    let mut issues = Vec::new();
    let id = machine.id();

    let existed = match std::fs::symlink_metadata(data_root.machine_dir(id)?) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            issues.push(RecoveryIssue {
                machine_id: Some(id),
                message: format!("无法读取虚拟机目录：{error}"),
            });
            return Ok((repairs, issues));
        }
    };
    let directory = match data_root.ensure_machine_dir(id) {
        Ok(directory) => directory,
        Err(error) => {
            issues.push(RecoveryIssue {
                machine_id: Some(id),
                message: error.to_string(),
            });
            return Ok((repairs, issues));
        }
    };

    let directory_reason = (!existed).then_some(ProjectionRepairReason::DirectoryRecreated);
    for (file, expected) in [
        (
            ProjectionFile::MachineJson,
            machine_projection_bytes(machine)?,
        ),
        (ProjectionFile::RuntimeLock, runtime_lock_bytes(machine)?),
    ] {
        let path = directory.join(file.file_name());
        match read_owned_file(&path) {
            Ok(Some(actual)) if actual == expected => {}
            Ok(Some(_)) => {
                let reason = if is_valid_projection(&path) {
                    ProjectionRepairReason::Drift
                } else {
                    ProjectionRepairReason::Corrupt
                };
                if let Err(error) = write_projection(&path, &expected) {
                    issues.push(RecoveryIssue {
                        machine_id: Some(id),
                        message: error.to_string(),
                    });
                    continue;
                }
                repairs.push(ProjectionRepair {
                    machine_id: id,
                    file,
                    reason,
                });
            }
            Ok(None) => {
                if let Err(error) = write_projection(&path, &expected) {
                    issues.push(RecoveryIssue {
                        machine_id: Some(id),
                        message: error.to_string(),
                    });
                    continue;
                }
                repairs.push(ProjectionRepair {
                    machine_id: id,
                    file,
                    reason: directory_reason.unwrap_or(ProjectionRepairReason::Missing),
                });
            }
            Err(error) => issues.push(RecoveryIssue {
                machine_id: Some(id),
                message: error.to_string(),
            }),
        }
    }
    Ok((repairs, issues))
}

/// Distinguish "valid but stale projection" from "not JSON at all". The exact
/// reason matters for diagnostics; both are repaired from the database.
fn is_valid_projection(path: &std::path::Path) -> bool {
    read_regular_file(path)
        .ok()
        .flatten()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .is_some_and(|value| {
            value
                .get("format_version")
                .and_then(serde_json::Value::as_u64)
                == Some(u64::from(PROJECTION_FORMAT_VERSION))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::{DataRoot, MACHINE_FILE, MACHINE_MARKER};
    use std::fs;
    use taovm_domain::{
        FirmwareDigests, FirmwareSelection, GuestArch, GuestFamily, GuestProfile, HostPlatform,
        MachineName, MachineSpec, RebindPolicy, RuntimeApiVersion, RuntimeChannel,
        RuntimeDescriptor, RuntimeId, RuntimeKind, RuntimeVersion, Sha256Hex, Timestamp,
    };

    struct TempRoot(std::path::PathBuf);

    impl TempRoot {
        /// 构造时完成必要校验或显式默认值，避免非法或未决状态进入后续流程。
        fn new() -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("taovm-projection-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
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

    /// 构造带运行时锁的完整机器，覆盖投影内容。
    fn machine() -> Machine {
        let spec = MachineSpec::new(
            MachineName::parse("macOS 开发").unwrap(),
            GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
        )
        .with_memory_mib(16_384);
        let mut machine = Machine::create(
            MachineId::new_v4(),
            spec,
            HostPlatform::WindowsX64,
            Timestamp::from_millis(1),
        )
        .unwrap();
        let runtime = RuntimeDescriptor {
            id: RuntimeId::new_v4(),
            kind: RuntimeKind::Stambha,
            version: RuntimeVersion::parse("preview.3").unwrap(),
            build: "c3f40085".to_owned(),
            api: RuntimeApiVersion::parse("0.1.0").unwrap(),
            channel: RuntimeChannel::Alpha,
            manifest_sha256: digest("manifest"),
            install_rel: "stambha/preview.3".to_owned(),
            verified: true,
            registered_at: Timestamp::from_millis(1),
        };
        machine
            .bind_runtime(
                &runtime,
                FirmwareSelection::RuntimeDefault,
                FirmwareDigests {
                    edk2_code: digest("edk2"),
                    edk2_vars: None,
                    boot_efi: None,
                },
                RebindPolicy::refuse(),
                Timestamp::from_millis(2),
            )
            .unwrap();
        machine
    }

    /// Writing projections creates the marker and both files with canonical
    /// content.
    #[test]
    fn writes_marker_and_both_files() {
        let temp = TempRoot::new();
        let root = DataRoot::open(&temp.0).unwrap();
        let machine = machine();
        write_machine_projections(&root, &machine).unwrap();
        let directory = root.machine_dir(machine.id()).unwrap();
        assert!(directory.join(MACHINE_MARKER).is_file());
        assert_eq!(
            fs::read(directory.join(MACHINE_FILE)).unwrap(),
            machine_projection_bytes(&machine).unwrap()
        );
        assert_eq!(
            fs::read(directory.join(RUNTIME_LOCK_FILE)).unwrap(),
            runtime_lock_bytes(&machine).unwrap()
        );
    }

    /// Missing, corrupt and drifted files are all repaired from the machine and
    /// reported with the correct reason.
    #[test]
    fn repairs_missing_corrupt_and_drifted_files() {
        let temp = TempRoot::new();
        let root = DataRoot::open(&temp.0).unwrap();
        let machine = machine();
        write_machine_projections(&root, &machine).unwrap();
        let directory = root.machine_dir(machine.id()).unwrap();
        fs::remove_file(directory.join(MACHINE_FILE)).unwrap();
        fs::write(directory.join(RUNTIME_LOCK_FILE), b"{ not json").unwrap();

        let (repairs, issues) = repair_machine(&root, &machine).unwrap();
        assert!(issues.is_empty());
        assert!(
            repairs
                .iter()
                .any(|repair| repair.file == ProjectionFile::MachineJson
                    && repair.reason == ProjectionRepairReason::Missing)
        );
        assert!(
            repairs
                .iter()
                .any(|repair| repair.file == ProjectionFile::RuntimeLock
                    && repair.reason == ProjectionRepairReason::Corrupt)
        );
        assert_eq!(
            fs::read(directory.join(MACHINE_FILE)).unwrap(),
            machine_projection_bytes(&machine).unwrap()
        );

        fs::write(
            directory.join(MACHINE_FILE),
            serde_json::to_vec(&serde_json::json!({
                "format_version": PROJECTION_FORMAT_VERSION,
                "authority": "state.db",
                "machine": serde_json::to_value(&machine).unwrap(),
                "note": "stale copy"
            }))
            .unwrap(),
        )
        .unwrap();
        let (repairs, _) = repair_machine(&root, &machine).unwrap();
        assert!(
            repairs
                .iter()
                .any(|repair| repair.reason == ProjectionRepairReason::Drift)
        );
    }

    /// A foreign directory without a marker must be reported, never populated.
    #[test]
    fn foreign_directory_is_reported_not_written() {
        let temp = TempRoot::new();
        let root = DataRoot::open(&temp.0).unwrap();
        let machine = machine();
        let directory = root.machine_dir(machine.id()).unwrap();
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("user.txt"), b"keep").unwrap();
        let (repairs, issues) = repair_machine(&root, &machine).unwrap();
        assert!(repairs.is_empty());
        assert_eq!(issues.len(), 1);
        assert_eq!(fs::read(directory.join("user.txt")).unwrap(), b"keep");
        assert!(!directory.join(MACHINE_FILE).exists());
    }

    /// A missing machine directory is recreated and both files are reported as
    /// part of that repair.
    #[test]
    fn missing_directory_is_recreated() {
        let temp = TempRoot::new();
        let root = DataRoot::open(&temp.0).unwrap();
        let machine = machine();
        let (repairs, issues) = repair_machine(&root, &machine).unwrap();
        assert!(issues.is_empty());
        assert_eq!(repairs.len(), 2);
        assert!(
            repairs
                .iter()
                .all(|repair| repair.reason == ProjectionRepairReason::DirectoryRecreated)
        );
        assert!(root.machine_dir(machine.id()).unwrap().is_dir());
    }
}
