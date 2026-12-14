// @author kongweiguang
//! 共享目录证据文件适配器。
//!
//! 设计原因与约束：
//! - 每台机器一份 `<数据根>/share-ledgers/<uuid>.json`，与机器投影、SSH 记录
//!   分开；共享授权属于本机安全证据，不能随快照或机器配置复制。
//! - 读取只接受普通文件且有大小上限；损坏、版本不符或机器不匹配都上报，
//!   不静默重置成空台账。
//! - 写入使用同目录临时文件 + 原子替换；目录本身是链接/文件时拒绝，避免把
//!   授权写进用户其它目录。
//! - 文件只保存规范化路径、目录身份、权限与撤销墓碑；不保存会话、文件内容、
//!   源文件或任何凭据。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use taovm_application::{ShareEvidenceStore, StoreError, StoreErrorCode};
use taovm_domain::MachineId;
use taovm_infrastructure::atomic::{is_link_like, read_regular_file, write_atomic};
use taovm_transfer::ShareLedgerSnapshot;

/// 台账大小上限。正常记录只有几 KB；异常文件必须在进入内存前拒绝。
const MAX_RECORD_BYTES: u64 = 256 * 1024;

/// 每台机器一份共享授权台账。
#[derive(Debug, Clone)]
pub struct ShareRecordFile {
    root: PathBuf,
}

impl ShareRecordFile {
    /// 绑定数据根；构造不创建目录，读取不会产生副作用。
    pub fn in_root(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    /// 台账目录；与 `machines/`、`guest/`、`ssh-connections/` 并列。
    fn directory(&self) -> PathBuf {
        self.root.join("share-ledgers")
    }

    /// 单台机器路径；父目录必须就是台账目录，防止 UUID 拼接越界。
    fn path(&self, machine: MachineId) -> Result<PathBuf, StoreError> {
        let directory = self.directory();
        let path = directory.join(format!("{}.json", machine.canonical()));
        if path.parent() != Some(directory.as_path()) {
            return Err(StoreError::new(
                StoreErrorCode::UnsafePath,
                "共享目录台账路径不在数据根内，已拒绝",
            ));
        }
        Ok(path)
    }

    /// 写入前创建目录；已有目录必须是普通目录，不能是链接。
    fn ensure_directory(&self) -> Result<PathBuf, StoreError> {
        let directory = self.directory();
        match fs::symlink_metadata(&directory) {
            Ok(metadata) => {
                if is_link_like(&metadata) || !metadata.is_dir() {
                    return Err(StoreError::new(
                        StoreErrorCode::UnsafePath,
                        "共享目录台账位置是链接或不是目录",
                    )
                    .with_hint("移除该链接或文件后重试；TaoVM 不会跟随或覆盖它"));
                }
                Ok(directory)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(&directory)
                    .map_err(|error| io_error("创建共享目录台账目录", &directory, error))?;
                Ok(directory)
            }
            Err(error) => Err(io_error("读取共享目录台账目录", &directory, error)),
        }
    }
}

impl ShareEvidenceStore for ShareRecordFile {
    /// 读取一台机器的台账。缺失是正常首用；损坏/越权/版本不符都必须上报。
    fn load(&self, machine: MachineId) -> Result<Option<ShareLedgerSnapshot>, StoreError> {
        let path = self.path(machine)?;
        match fs::metadata(&path) {
            Ok(metadata) if metadata.len() > MAX_RECORD_BYTES => {
                return Err(StoreError::new(
                    StoreErrorCode::Corrupt,
                    "共享目录台账超过 256 KiB，拒绝读取",
                )
                .with_hint("删除该文件后重新确认共享目录；不会自动重建授权"));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io_error("读取共享目录台账", &path, error)),
        }
        let bytes =
            read_regular_file(&path).map_err(|error| io_error("读取共享目录台账", &path, error))?;
        let Some(bytes) = bytes else {
            return Ok(None);
        };
        let snapshot: ShareLedgerSnapshot = serde_json::from_slice(&bytes).map_err(|error| {
            StoreError::new(
                StoreErrorCode::Corrupt,
                format!("共享目录台账无法解析：{error}"),
            )
            .with_hint("删除该文件后重新确认；不会自动恢复旧的目录授权")
        })?;
        snapshot.validate(machine.as_uuid()).map_err(|_| {
            StoreError::new(
                StoreErrorCode::IncompatibleFormat,
                "共享目录台账版本或机器标识不匹配，已拒绝读取",
            )
            .with_hint("升级 TaoVM 或删除该台账后重新确认")
        })?;
        Ok(Some(snapshot))
    }

    /// 原子保存；序列化或写入失败时旧文件保持不变。
    fn save(&self, machine: MachineId, snapshot: &ShareLedgerSnapshot) -> Result<(), StoreError> {
        if snapshot.machine != machine.as_uuid() {
            return Err(StoreError::new(
                StoreErrorCode::InvalidValue,
                "共享目录台账属于另一台机器，拒绝写入",
            ));
        }
        if snapshot.schema != taovm_transfer::SHARE_SCHEMA_VERSION {
            return Err(StoreError::new(
                StoreErrorCode::InvalidValue,
                "共享目录台账版本不匹配，拒绝写入",
            ));
        }
        let directory = self.ensure_directory()?;
        let path = self.path(machine)?;
        debug_assert_eq!(path.parent(), Some(directory.as_path()));
        let bytes = serde_json::to_vec_pretty(snapshot).map_err(|error| {
            StoreError::new(
                StoreErrorCode::Internal,
                format!("共享目录台账序列化失败：{error}"),
            )
        })?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(StoreError::new(
                StoreErrorCode::Internal,
                "共享目录台账超过大小上限，拒绝写入",
            ));
        }
        write_atomic(&path, &bytes).map_err(|error| io_error("写入共享目录台账", &path, error))?;
        Ok(())
    }
}

/// 把 I/O 错误压缩成存储错误；路径只用于本地日志上下文，不进入通道。
fn io_error(action: &str, path: &Path, error: io::Error) -> StoreError {
    StoreError::new(
        StoreErrorCode::Io,
        format!("{action}失败：{}（{}）", error.kind(), path.display()),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use taovm_transfer::{ShareId, ShareLedger, ShareRecord, ShareState};

    fn temp_root() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("taovm-share-ledger-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap()
    }

    /// 正常台账可往返，且缺少文件返回 `None` 而不是空授权。
    #[test]
    fn snapshot_roundtrips_and_missing_is_none() {
        let base = temp_root();
        let file = ShareRecordFile::in_root(base.path());
        let machine = MachineId::new_v4();
        assert!(file.load(machine).unwrap().is_none());
        let shared = base.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        let staging = base.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        let mut ledger = ShareLedger::new(machine.as_uuid(), &staging).unwrap();
        let preview = ledger.request(&shared, "docs").unwrap();
        ledger
            .confirm(taovm_transfer::ShareConfirmation::approve(
                preview.request_id(),
                false,
            ))
            .unwrap();
        let snapshot = ledger.snapshot();
        file.save(machine, &snapshot).unwrap();
        let loaded = file.load(machine).unwrap().unwrap();
        assert_eq!(loaded.shares.len(), 1);
        assert_eq!(loaded.shares[0].label, "docs");
        assert!(matches!(loaded.shares[0].state, ShareState::Active));
    }

    /// 台账目录被替换成链接时必须拒绝写入，不跟随到别处。
    #[test]
    fn linked_ledger_directory_is_rejected() {
        let base = temp_root();
        let target = base.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = base.path().join("share-ledgers");
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_dir(&target, &link);
        #[cfg(not(windows))]
        let created = std::os::unix::fs::symlink(&target, &link);
        if created.is_err() {
            eprintln!("symlink fixture unavailable; link assertion skipped");
            return;
        }
        let file = ShareRecordFile::in_root(base.path());
        let machine = MachineId::new_v4();
        let snapshot = ShareLedgerSnapshot::empty(machine.as_uuid());
        let error = file.save(machine, &snapshot);
        assert!(error.is_err());
        assert!(!target.join("share-ledgers").exists());
    }

    /// 手工写入带未知字段/未来版本的台账必须报错，不能被当成空授权。
    #[test]
    fn future_schema_is_rejected() {
        let base = temp_root();
        let file = ShareRecordFile::in_root(base.path());
        let machine = MachineId::new_v4();
        let directory = file.ensure_directory().unwrap();
        let path = directory.join(format!("{}.json", machine.canonical()));
        // 用真实快照改版本，确保失败原因只可能是版本。
        let mut snapshot = ShareLedgerSnapshot::empty(machine.as_uuid());
        snapshot.schema = 99;
        std::fs::write(&path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
        let error = file.load(machine).unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::IncompatibleFormat);
    }

    /// 旧记录的 `ShareId` 类型必须能反序列化；防止 schema 回归。
    #[test]
    fn share_id_serializes_as_uuid_string() {
        let id = ShareId::from_uuid(uuid::Uuid::new_v4()).unwrap();
        let json = serde_json::to_string(&id).unwrap();
        assert!(json.starts_with('"'));
        let record = ShareRecord {
            share_id: id,
            machine: uuid::Uuid::new_v4(),
            label: "docs".to_owned(),
            root: "C:/share".to_owned(),
            identity: taovm_transfer::PathIdentity {
                volume: 1,
                file: 2,
                created: 3,
            },
            access: taovm_transfer::MountAccess::ReadOnly,
            auth_version: 1,
            state: ShareState::Active,
        };
        let text = serde_json::to_string(&record).unwrap();
        assert!(text.contains("share_id"));
    }
}
