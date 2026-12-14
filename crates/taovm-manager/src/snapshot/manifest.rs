// @author kongweiguang

//! 快照目录里的持久化契约：进度记录、清单与校验记录。
//!
//! **本模块的所有输出都是“只新建、不覆盖”的**，因为它们都会被已有文件保护规则
//! 覆盖：
//! - 进度记录按尝试**追加**写入 `attempts/<attempt>-<seq>-<token>.json`，最新的
//!   （最大 attempt/seq）就是当前状态；旧记录保留，从不改写。
//! - 显式校验结果追加写入 `verifications/<ts>-<token>.json`；最新一条生效。
//! - `manifest.json` 用 `create_new` 一次写成，写完永不变；它是“已发布快照”的唯一
//!   权威。
//!
//! 为什么不保留一个可变的 `progress.json`：重写一个已存在文件就是“以可写方式重新
//! 打开既存文件”，一旦目录里被放进硬链接/重解析点，代价就是用户的其它数据。追加式
//! 命名让这一点在结构上不可能发生。
//!
//! 所有文件都不含绝对路径、密钥、来宾配对身份或共享目录。

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use taovm_application::{
    SNAPSHOT_SCHEMA_VERSION, SnapshotPhase, SnapshotState, SnapshotVerifyReport,
};
use taovm_domain::{MachineId, SnapshotId, Timestamp};

/// 快照根目录名，位于 `machines/<uuid>/` 下。
pub const SNAPSHOTS_DIR: &str = "snapshots";
/// 已发布清单。
pub const MANIFEST_FILE: &str = "manifest.json";
/// 追加式进度记录目录。
pub const ATTEMPTS_DIR: &str = "attempts";
/// 追加式校验记录目录。
pub const VERIFICATIONS_DIR: &str = "verifications";
/// 固件变量副本目录。
pub const FIRMWARE_DIR: &str = "firmware";
/// 复制中的暂存文件名前缀（不可预测的 token 跟在后面）。
pub const STAGING_PREFIX: &str = ".staging-";
/// 清单/进度文件大小上限；它们只存事实与摘要，不该增长。
pub const MAX_DOCUMENT_BYTES: u64 = 512 * 1024;
/// 清单类型标识；防止把别的 JSON 当成快照清单。
pub const MANIFEST_KIND: &str = "taovm.snapshot";

/// 生成一个不可预测的文件名 token（UUIDv4 的规范形式，只含安全字符）。
///
/// 为什么必须不可预测：暂存文件的整个安全模型就是“名字不可能被提前占位”。如果
/// 名字可推导，对手就能在写入前放一个指向别处的硬链接。
pub(crate) fn new_token() -> String {
    SnapshotId::new_v4().canonical()
}

/// 一份副本的事实：名字、逻辑大小、实际写入量与内容摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileCopy {
    /// 快照目录内的相对名（`/` 分隔），用于展示与定位；绝不拼接用户输入。
    pub name: String,
    pub bytes: u64,
    pub stored_bytes: u64,
    pub sha256: String,
}

/// 源系统盘的绑定事实。
///
/// 为什么要记 `install_record_revision` 和 `media_receipt_sha256`：后续恢复阶段必须
/// 能证明“这份快照来自那条安装链”，而不是拿一份内容摘要去猜。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SourceFacts {
    /// 源盘在机器目录内的相对路径（`recovery/install/system.raw`）。
    pub system_disk_relative: String,
    pub system_disk_bytes: u64,
    pub install_record_schema: u32,
    pub install_record_revision: u64,
    pub install_stage: String,
    pub media_receipt_sha256: String,
    pub machine_revision: u64,
    pub runtime_manifest_sha256: String,
    pub engine_sha256: String,
    pub edk2_code_sha256: String,
    pub edk2_vars_sha256: Option<String>,
    /// 引导卷事实：不复制目录，只记录身份，恢复阶段必须重新核对。
    pub boot_volume_relative: Option<String>,
    pub boot_volume_stela_cfg_sha256: Option<String>,
}

/// 配置投影。
///
/// 刻意只保留可重建机器所需的最小配置，并且**不含任何宿主路径**：共享目录、
/// 剪贴板策略、镜像文件路径都不进快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ConfigurationFacts {
    pub display_name: String,
    pub guest_family: String,
    pub guest_arch: String,
    pub cpus: u32,
    pub memory_mib: u64,
    pub disk_gib: u64,
    pub display_mode: String,
    pub network_mode: String,
}

/// 已发布的快照清单。字段顺序即审计顺序：身份 → 内容 → 来源 → 配置 → 刻意排除项。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SnapshotManifest {
    pub schema: u32,
    pub kind: String,
    pub state: SnapshotState,
    pub snapshot_id: SnapshotId,
    pub machine_id: MachineId,
    pub label: String,
    pub attempt: u32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub disk: FileCopy,
    pub firmware_vars: Option<FileCopy>,
    pub source: SourceFacts,
    pub configuration: ConfigurationFacts,
    /// 明确没有克隆的内容。写进清单是为了让“为什么没有密钥/共享目录”可核对，
    /// 而不是靠读代码猜。
    pub excluded: Vec<String>,
    pub product_version: String,
}

impl SnapshotManifest {
    /// 严格校验身份与版本。
    ///
    /// 为什么单独校验而不是靠 serde 默认值：一份被手工改写或来自其他版本的清单
    /// 会让后续恢复阶段拿到错误的来源绑定，因此任何不符都按损坏处理。
    pub(crate) fn validate(
        &self,
        expected: SnapshotId,
        machine_id: MachineId,
    ) -> Result<(), String> {
        if self.schema != SNAPSHOT_SCHEMA_VERSION {
            return Err(format!(
                "清单 schema 为 {}，当前版本只支持 {SNAPSHOT_SCHEMA_VERSION}",
                self.schema
            ));
        }
        if self.kind != MANIFEST_KIND {
            return Err(format!("清单类型 `{}` 不是快照清单", self.kind));
        }
        if self.snapshot_id != expected {
            return Err("清单记录的快照标识与目录不一致".to_owned());
        }
        if self.machine_id != machine_id {
            return Err("清单属于另一台虚拟机".to_owned());
        }
        if !self.state.is_complete() {
            return Err(format!(
                "清单状态为 {}，不是完成的快照",
                self.state.as_str()
            ));
        }
        if self.disk.sha256.len() != 64 || !self.disk.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("清单里的磁盘摘要不是 64 位十六进制".to_owned());
        }
        // 文件名来自清单，而清单是磁盘上的文件：再校验一次，避免手工编辑把路径片段
        // 写进来（读取时会用它拼快照目录内的路径）。
        safe_disk_name(Path::new(&self.disk.name))
            .map_err(|reason| format!("清单里的磁盘文件名不可用：{reason}"))?;
        if let Some(firmware) = self.firmware_vars.as_ref() {
            safe_disk_name(Path::new(&firmware.name))
                .map_err(|reason| format!("清单里的固件变量文件名不可用：{reason}"))?;
        }
        Ok(())
    }
}

/// 未完成快照的进度记录。状态从这里读，因此崩溃后不会把半成品当完整快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SnapshotAttempt {
    pub schema: u32,
    pub snapshot_id: SnapshotId,
    pub machine_id: MachineId,
    pub state: SnapshotState,
    pub attempt: u32,
    /// 同一次尝试内的写入序号。追加式命名：`attempts/<attempt>-<seq>-<token>.json`。
    pub seq: u32,
    pub phase: SnapshotPhase,
    pub label: String,
    pub disk_name: String,
    pub started_at: Timestamp,
    pub updated_at: Timestamp,
    /// 源盘逻辑大小；在开始复制前写入，供列表在未完成时也能显示总量。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_bytes: Option<u64>,
    /// 只读规划出的精确写入量（跳过全零块）；空间门禁用的就是它。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_bytes: Option<u64>,
    /// 失败/取消原因；成功发布时为空。只写分类事实，不写绝对路径。
    pub reason: Option<String>,
}

impl SnapshotAttempt {
    /// 校验身份与版本；不符合时按损坏处理，避免把陌生记录当成自己的现场。
    pub(crate) fn validate(
        &self,
        expected: SnapshotId,
        machine_id: MachineId,
    ) -> Result<(), String> {
        if self.schema != SNAPSHOT_SCHEMA_VERSION {
            return Err(format!(
                "进度记录 schema 为 {}，当前版本只支持 {SNAPSHOT_SCHEMA_VERSION}",
                self.schema
            ));
        }
        if self.snapshot_id != expected {
            return Err("进度记录的快照标识与目录不一致".to_owned());
        }
        if self.machine_id != machine_id {
            return Err("进度记录属于另一台虚拟机".to_owned());
        }
        // 进度记录同样来自磁盘：文件名必须能安全拼进快照目录，否则拒绝展示
        // （不猜测、不拼接一个可能越界的名字）。
        safe_disk_name(Path::new(&self.disk_name))
            .map_err(|reason| format!("进度记录里的磁盘文件名不可用：{reason}"))?;
        Ok(())
    }
}

/// 每台机器的快照目录布局。所有路径都由机器目录推导，调用方不拼接。
#[derive(Debug, Clone)]
pub(crate) struct SnapshotLayout {
    machine_dir: PathBuf,
}

impl SnapshotLayout {
    /// 绑定一个已核对的机器目录；标识只用于路径拼接前的调用方校验。
    pub(crate) fn new(machine_dir: PathBuf) -> Self {
        Self { machine_dir }
    }

    /// 快照根目录。列目录前不创建它：没有快照的机器不应该多出一个空目录。
    pub(crate) fn root(&self) -> PathBuf {
        self.machine_dir.join(SNAPSHOTS_DIR)
    }

    /// 单个快照目录。
    pub(crate) fn snapshot_dir(&self, id: SnapshotId) -> PathBuf {
        self.root().join(id.canonical())
    }

    /// 清单路径。
    pub(crate) fn manifest_path(&self, id: SnapshotId) -> PathBuf {
        self.snapshot_dir(id).join(MANIFEST_FILE)
    }

    /// 追加式进度记录目录。
    pub(crate) fn attempts_dir(&self, id: SnapshotId) -> PathBuf {
        self.snapshot_dir(id).join(ATTEMPTS_DIR)
    }

    /// 一条进度记录的路径（新文件，绝不覆盖）。
    pub(crate) fn attempt_path(&self, id: SnapshotId, attempt: u32, seq: u32) -> PathBuf {
        self.attempts_dir(id)
            .join(format!("{attempt:06}-{seq:03}-{}.json", new_token()))
    }

    /// 追加式校验记录目录。
    pub(crate) fn verifications_dir(&self, id: SnapshotId) -> PathBuf {
        self.snapshot_dir(id).join(VERIFICATIONS_DIR)
    }

    /// 一条校验记录的路径（新文件，绝不覆盖）。
    pub(crate) fn verification_path(&self, id: SnapshotId, verified_at: Timestamp) -> PathBuf {
        self.verifications_dir(id).join(format!(
            "{:013}-{}.json",
            verified_at.millis(),
            new_token()
        ))
    }

    /// 暂存文件路径：不可预测的 token，`create_new` 独占建立。
    pub(crate) fn staging_path(&self, id: SnapshotId) -> PathBuf {
        self.snapshot_dir(id)
            .join(format!("{STAGING_PREFIX}{}.part", new_token()))
    }

    /// 磁盘副本路径（正式名；发布前不存在）。
    pub(crate) fn disk_path(&self, id: SnapshotId, name: &str) -> PathBuf {
        self.snapshot_dir(id).join(name)
    }

    /// 固件变量副本路径。
    pub(crate) fn firmware_path(&self, id: SnapshotId, name: &str) -> PathBuf {
        self.snapshot_dir(id).join(FIRMWARE_DIR).join(name)
    }

    /// 机器目录（供相对路径计算）。
    pub(crate) fn machine_dir(&self) -> &Path {
        &self.machine_dir
    }
}

/// 磁盘副本的候选文件名。
///
/// 只接受字母、数字、`-`、`_` 和单个扩展名分隔点；文件名来自安装回执而不是用户
/// 输入，但仍然重新校验：快照目录里出现任意名字会让后续阶段无法判断哪个是磁盘。
///
/// 必须恰好是一段普通组件：`../system.raw` 的 `file_name()` 也是 `system.raw`，
/// 只取最后一段会把路径片段当成文件名放过，所以先按组件数量拒绝。
pub(crate) fn safe_disk_name(source: &Path) -> Result<String, String> {
    let mut components = source.components();
    let name = match (components.next(), components.next()) {
        (Some(std::path::Component::Normal(name)), None) => name
            .to_str()
            .ok_or_else(|| "系统盘文件名不是有效 UTF-8".to_owned())?,
        _ => {
            return Err(format!(
                "`{}` 不是单段文件名，拒绝用作快照文件名",
                source.display()
            ));
        }
    };
    let valid = !name.is_empty()
        && name.len() <= 96
        && !name.starts_with('.')
        // 拒绝任何 `..` 片段：它既可能是父目录语法的残留，也会让后续阶段误读路径。
        && !name.contains("..")
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'));
    if !valid {
        return Err(format!(
            "系统盘文件名 `{name}` 含不安全字符，拒绝用作快照文件名"
        ));
    }
    Ok(name.to_owned())
}

/// 把最近一次校验结果转成落盘的记录。
pub(crate) fn verify_record(report: &SnapshotVerifyReport) -> VerifyRecord {
    VerifyRecord {
        schema: SNAPSHOT_SCHEMA_VERSION,
        snapshot_id: report.id,
        ok: report.ok,
        checked_bytes: report.checked_bytes,
        checksum_sha256: report.checksum_sha256.clone(),
        verified_at: report.verified_at,
        issues: report.issues.clone(),
    }
}

/// 校验记录文件内容。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VerifyRecord {
    pub schema: u32,
    pub snapshot_id: SnapshotId,
    pub ok: bool,
    pub checked_bytes: u64,
    pub checksum_sha256: Option<String>,
    pub verified_at: Timestamp,
    pub issues: Vec<String>,
}
