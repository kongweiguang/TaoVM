// @author kongweiguang

//! 从已核验快照克隆成一台新虚拟机。
//!
//! 这一层同时接触快照清单、P04 机器记录、运行时注册表、P09 恢复目录与文件系统，
//! 因此只能落在装配层。应用层只保留请求、进度、状态与阻断类型。
//!
//! 安全边界：
//! - **只读快照**：源盘、引导卷、固件变量都以只读方式打开；新机器使用新 UUID 与
//!   独立复制的新文件，不建立指向快照/源盘的硬链接。
//! - **不继承授权/凭据/端口**：新机器配置固定为 NAT、清空端口转发与共享目录，
//!   不复制控制通道授权、来宾配对身份、运行秘密或日志；磁盘内的来宾账户与数据
//!   随磁盘复制，克隆完成后必须在来宾内重设敏感身份。
//! - **保留版本绑定**：新机器绑定快照记录的同一运行时、固件与清单摘要；运行时
//!   当前不可用或摘要不一致时在创建任何机器之前阻断。
//! - **路径/链接逃逸**：清单里的磁盘名、引导卷相对路径都重新校验；目标目录必须
//!   是真实目录，既存文件只读核验；任何链接/重解析点、`..`、绝对路径或越界路径
//!   都拒绝写入。
//! - **可恢复**：目标机器记录先建立，克隆现场写入目标机器目录的 `clone/clone.json`；
//!   失败/取消/崩溃后重开仍可读到状态与原因。不会删除或覆盖已写出的内容。
//! - **不提供就地恢复**：本模块没有写回源盘或覆盖既有虚拟机的入口；破坏性恢复
//!   必须由用户另行确认，当前版本直接阻断。

use super::manifest::{DirectoryCopy, FileCopy, SnapshotLayout, SnapshotManifest};
use super::{SnapshotStore, read_manifest};
use crate::{ServiceError, ServiceErrorCode};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use taovm_application::{
    BindRuntimeRequest, CancelToken, CreateMachineRequest, MachineOperationLock,
    SNAPSHOT_MIN_CLONE_SCHEMA, SNAPSHOT_SCHEMA_VERSION, SnapshotBlocker, SnapshotBlockerCode,
    SnapshotCloneObserver, SnapshotCloneProgress, SnapshotCloneReadiness, SnapshotCloneReport,
    SnapshotCloneRequest, SnapshotCloneState, SnapshotCloneStatus, SnapshotPhase, SnapshotState,
    default_clone_name, normalize_snapshot_label,
};
use taovm_domain::{
    Machine, MachineId, MachineName, MachineSpec, NetworkMode, RuntimeDescriptor, SnapshotId,
};
use taovm_restore::layout::RecoveryLayout;
use taovm_restore::runtime::RuntimeIdentity;
use taovm_restore::state::{
    InstallRecord, MediaFile, MediaFileRole, MediaReceipt, SourcePaths, Stage,
};

/// 目标机器上的克隆现场文件。目录与文件名固定，便于重启后只读定位。
const CLONE_DIR: &str = "clone";
const CLONE_FILE: &str = "clone.json";
const CLONE_SCHEMA: u32 = 1;
/// 目标安装目录内的系统盘文件名；与 P09 的 `install.json` 约定一致。
const SYSTEM_DISK: &str = "system.raw";
const SYSTEM_DISK_LINK: &str = "system.raw.taovm-id";
const BOOT_VOLUME: &str = "installed-boot";
const STELA_CFG: &str = "EFI/stela/stela.cfg";

/// 持久化的克隆现场。字段只增不改；`schema` 控制不兼容。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CloneJournal {
    schema: u32,
    status: SnapshotCloneStatus,
}

impl CloneJournal {
    /// 从应用层状态构造；只写已发生的事实。
    fn new(status: SnapshotCloneStatus) -> Self {
        Self {
            schema: CLONE_SCHEMA,
            status,
        }
    }

    /// 读取并校验身份；不属于这台目标机器时按损坏处理。
    fn validate(&self, target: MachineId) -> Result<(), String> {
        if self.schema != CLONE_SCHEMA {
            return Err(format!(
                "克隆现场 schema 为 {}，当前只支持 {CLONE_SCHEMA}",
                self.schema
            ));
        }
        if self.status.target_machine_id != target {
            return Err("克隆现场属于另一台虚拟机".to_owned());
        }
        Ok(())
    }
}

impl SnapshotStore {
    /// 目标机器目录内的克隆现场路径。所有路径都由机器目录推导，调用方不拼接。
    fn clone_dir(&self, target: MachineId) -> Result<PathBuf, ServiceError> {
        let machine = self
            .data_root
            .machine_dir(target)
            .map_err(ServiceError::from)?;
        Ok(machine.join(CLONE_DIR))
    }

    /// 目标机器的克隆现场；目录/文件不存在时返回 `None`。
    pub(super) fn read_journal(
        &self,
        target: MachineId,
    ) -> Result<Option<SnapshotCloneStatus>, ServiceError> {
        let dir = self.clone_dir(target)?;
        let path = dir.join(CLONE_FILE);
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("无法读取克隆现场：{error}"),
                )
                .with_hint("保留现场并检查目标机器目录；TaoVM 不会重建或删除克隆记录"));
            }
            Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "克隆现场不是普通文件；拒绝读取",
                )
                .with_hint("保留现场并检查目标机器目录；TaoVM 不会穿过链接读取"));
            }
            Ok(_) => {}
        }
        let journal: CloneJournal =
            taovm_restore::fsx::read_json(&path, 512 * 1024).map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("克隆现场无法解析（{:?}）", error.code()),
                )
                .with_hint("保留现场；不要手工编辑 clone.json")
            })?;
        journal.validate(target).map_err(|reason| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("克隆现场不可信：{reason}"),
            )
            .with_hint("保留现场；不要手工编辑 clone.json")
        })?;
        Ok(Some(journal.status))
    }

    /// 原子写入克隆现场。只覆盖自己的 `clone.json`，不碰用户或快照文件。
    fn write_journal(
        &self,
        target: MachineId,
        status: &SnapshotCloneStatus,
    ) -> Result<(), ServiceError> {
        let dir = self.clone_dir(target)?;
        ensure_real_dir(&dir)?;
        let path = dir.join(CLONE_FILE);
        if let Ok(metadata) = std::fs::symlink_metadata(&path)
            && (taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file())
        {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "克隆现场不是普通文件；拒绝覆盖",
            )
            .with_hint("保留现场并检查目标机器目录；TaoVM 不会穿过链接写入"));
        }
        taovm_restore::fsx::write_json_atomic(&path, &CloneJournal::new(status.clone())).map_err(
            |error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法写回克隆现场（{:?}）", error.code()),
                )
                .retryable(true)
                .with_hint("检查目标机器目录权限；克隆现场是重开后读取状态的唯一依据")
            },
        )
    }

    /// 只读克隆判定：所有阻断都在创建任何机器之前给出。
    pub(super) fn clone_readiness_inner(
        &self,
        source_machine_id: MachineId,
        id: SnapshotId,
    ) -> Result<SnapshotCloneReadiness, ServiceError> {
        let source = self.service.get_machine(source_machine_id)?;
        let layout = self.layout(source_machine_id)?;
        let mut readiness = SnapshotCloneReadiness {
            source_name: source.name().as_str().to_owned(),
            ..SnapshotCloneReadiness::default()
        };
        if source.is_removed() {
            readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::MachineRemoved,
                "这台虚拟机已从列表移除，快照克隆不可用",
                "先在侧栏“已移除”分组把虚拟机恢复到列表，再克隆快照",
            ));
            return Ok(readiness);
        }
        if let Some(blocker) = self.ubuntu_quiescence_blocker(&source)? {
            readiness.blockers.push(blocker);
            return Ok(readiness);
        }
        if let Some(reason) =
            super::restore::restore_start_blocker(&self.data_root, source_machine_id)?
        {
            readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::RestoreInProgress,
                "快照恢复事务尚未结算，不能克隆",
                format!("{reason}；重开管理器会先执行安全回退"),
            ));
        }
        if let Some(reason) =
            super::delete::delete_start_blocker(&self.data_root, source_machine_id)?
        {
            readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::DeleteInProgress,
                "快照删除事务尚未结算，不能克隆",
                format!("{reason}；重开管理器会先安全收敛"),
            ));
        }
        let manifest = match read_manifest(&layout.manifest_path(id)) {
            Ok(manifest) => manifest,
            Err(error) => {
                readiness.blockers.push(SnapshotBlocker::new(
                    SnapshotBlockerCode::SnapshotDamaged,
                    format!("快照清单不可读：{}", error.as_str()),
                    "保留快照目录并创建一个新快照；不要手工编辑或删除清单",
                ));
                return Ok(readiness);
            }
        };
        readiness.snapshot_label = super::bounded_label(&manifest.label, "未命名快照");
        readiness.disk_bytes = manifest.disk.bytes;
        readiness.boot_volume_bytes = manifest.boot_volume.as_ref().map_or(0, |boot| boot.bytes);
        if let Err(reason) = manifest.validate(id, source_machine_id) {
            readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::SnapshotDamaged,
                format!("快照清单不可信：{reason}"),
                "保留快照目录并创建一个新快照；不要手工编辑或删除清单",
            ));
            return Ok(readiness);
        }
        if manifest.state != SnapshotState::Complete {
            readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::SnapshotDamaged,
                "快照还没有发布完成，不能克隆",
                "等创建结束；失败的快照请先重试或重新创建",
            ));
        }
        if manifest.schema < SNAPSHOT_MIN_CLONE_SCHEMA {
            readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::CloneSchemaUnsupported,
                "快照由旧版本创建，未包含引导卷与运行时身份",
                "重新创建一个快照；旧快照仍可查看、校验与保留",
            ));
        }
        if manifest.boot_volume.is_none() {
            readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::SnapshotDamaged,
                "快照没有引导卷副本，无法安全重建启动链",
                "回到安装页确认引导卷存在后重新创建快照",
            ));
        }
        if manifest.firmware_vars.is_none() {
            readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::SnapshotDamaged,
                "快照没有每机固件变量副本",
                "回到安装页确认固件变量存在后重新创建快照",
            ));
        }
        if manifest.runtime_lock.is_none() || manifest.runtime.is_none() {
            readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::RuntimeUnavailable,
                "快照没有记录运行时绑定，无法保留版本",
                "先在运行环境设置中绑定运行时，再重新创建快照",
            ));
        } else if let (Some(lock), Some(runtime)) =
            (manifest.runtime_lock.as_ref(), manifest.runtime.as_ref())
        {
            // 两份身份必须描述同一条引导链；手改清单让锁与运行时文件身份分叉时
            // 不能继续，否则新机器会拿到一套无法核对的启动记录。
            if runtime.api != lock.api.as_str()
                || !runtime
                    .manifest_sha256
                    .eq_ignore_ascii_case(lock.manifest_sha256.as_str())
            {
                readiness.blockers.push(SnapshotBlocker::new(
                    SnapshotBlockerCode::SnapshotDamaged,
                    "快照里的运行时锁与运行时文件身份不一致",
                    "保留现场并创建一个新快照；不要手工编辑清单",
                ));
            }
        }
        if manifest.spec.is_none() {
            readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::SnapshotDamaged,
                "快照没有记录机器配置，无法创建新机器",
                "重新创建一个快照；不要手工编辑清单",
            ));
        }
        let verification = super::latest_verification(&layout, id);
        let manifest_digest = manifest.digest().ok();
        let verified = verification.as_ref().is_some_and(|record| {
            record.ok
                && record.schema == SNAPSHOT_SCHEMA_VERSION
                && record.checksum_sha256.as_deref() == Some(manifest.disk.sha256.as_str())
                && record.checked_bytes == manifest.disk.bytes
                && manifest_digest.as_deref() == record.manifest_sha256.as_deref()
        });
        if !verified {
            readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::SnapshotNotVerified,
                "快照尚未通过显式校验",
                "先在快照列表中执行“校验”；通过后才能克隆",
            ));
        } else {
            readiness.evidence.push(format!(
                "快照校验通过：SHA-256 {}…",
                manifest
                    .disk
                    .sha256
                    .get(..12)
                    .unwrap_or(&manifest.disk.sha256)
            ));
        }
        // 源盘/引导卷的只读元数据核对：真正的内容摘要仍由克隆复制时重算。
        match std::fs::symlink_metadata(layout.disk_path(id, &manifest.disk.name)) {
            Ok(metadata)
                if !taovm_restore::fsx::is_link_like(&metadata)
                    && metadata.is_file()
                    && metadata.len() == manifest.disk.bytes => {}
            Ok(_) => readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::SnapshotDamaged,
                "快照磁盘副本缺失、被替换成链接或长度不符",
                "保留现场并创建一个新快照；TaoVM 不会用不可信副本克隆",
            )),
            Err(_) => readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::SnapshotDamaged,
                "快照磁盘副本无法读取",
                "检查数据目录权限；保留现场并创建一个新快照",
            )),
        }
        if manifest.boot_volume.is_some()
            && let Err(reason) = check_boot_root(&layout, id)
        {
            readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::SnapshotDamaged,
                reason,
                "保留现场并创建一个新快照；TaoVM 不会从链接目录克隆",
            ));
        }
        if manifest.nvram.is_none() {
            readiness.blockers.push(SnapshotBlocker::new(
                SnapshotBlockerCode::SnapshotDamaged,
                "快照没有真实 NVRAM，无法证明克隆能按原固件变量启动",
                "在机器完成首次启动后再创建快照；TaoVM 不会用模板冒充真实 NVRAM",
            ));
        }
        // 预检必须在创建目标机器之前证明 boot/firmware/NVRAM 都还在。只判
        // `Some` 会让“删掉 stela.cfg / edk2-vars.fd”在克隆中途才失败并留下
        // 一台失败机器；这里用同一套只读核验器提前阻断。
        let preflight_cancel = CancelToken::new();
        if let Some(boot) = manifest.boot_volume.as_ref() {
            if !boot.files.iter().any(|file| file.name == STELA_CFG) {
                readiness.blockers.push(SnapshotBlocker::new(
                    SnapshotBlockerCode::SnapshotDamaged,
                    "快照引导卷清单缺少 EFI/stela/stela.cfg",
                    "回到安装页确认引导卷完整后重新创建快照",
                ));
            }
            match super::boot::verify_directory(&layout.boot_root(id), boot, &preflight_cancel) {
                Ok((true, _, _)) => {}
                Ok((false, _, issues)) => readiness.blockers.push(SnapshotBlocker::new(
                    SnapshotBlockerCode::SnapshotDamaged,
                    format!(
                        "快照引导卷内容不可用：{}",
                        issues
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "文件缺失或摘要不符".to_owned())
                    ),
                    "保留现场并创建一个新快照；TaoVM 不会从缺失文件的快照克隆",
                )),
                Err(error) => readiness.blockers.push(SnapshotBlocker::new(
                    SnapshotBlockerCode::SnapshotDamaged,
                    format!("无法读取快照引导卷：{}", error.message()),
                    "检查数据目录权限；保留现场并创建一个新快照",
                )),
            }
        }
        if let Some(firmware) = manifest.firmware_vars.as_ref() {
            match super::copy::verify_existing(
                &layout.firmware_path(id, &firmware.name),
                firmware.bytes,
                &firmware.sha256,
                None,
                &preflight_cancel,
                |_, _| {},
            ) {
                Ok((true, _, _)) => {}
                Ok((false, _, issues)) => readiness.blockers.push(SnapshotBlocker::new(
                    SnapshotBlockerCode::SnapshotDamaged,
                    format!(
                        "快照固件变量副本不可用：{}",
                        issues
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "文件缺失或摘要不符".to_owned())
                    ),
                    "保留现场并创建一个新快照；TaoVM 不会从缺失文件的快照克隆",
                )),
                Err(error) => readiness.blockers.push(SnapshotBlocker::new(
                    SnapshotBlockerCode::SnapshotDamaged,
                    format!("无法读取快照固件变量：{}", error.message()),
                    "检查数据目录权限；保留现场并创建一个新快照",
                )),
            }
        }
        if let Some(nvram) = manifest.nvram.as_ref() {
            match super::copy::verify_existing(
                &layout.nvram_path(id),
                nvram.bytes,
                &nvram.sha256,
                None,
                &preflight_cancel,
                |_, _| {},
            ) {
                Ok((true, _, _)) => {}
                Ok((false, _, issues)) => readiness.blockers.push(SnapshotBlocker::new(
                    SnapshotBlockerCode::SnapshotDamaged,
                    format!(
                        "快照 NVRAM 副本不可用：{}",
                        issues
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "文件缺失或摘要不符".to_owned())
                    ),
                    "保留现场并创建一个新快照；TaoVM 不会从缺失文件的快照克隆",
                )),
                Err(error) => readiness.blockers.push(SnapshotBlocker::new(
                    SnapshotBlockerCode::SnapshotDamaged,
                    format!("无法读取快照 NVRAM：{}", error.message()),
                    "检查数据目录权限；保留现场并创建一个新快照",
                )),
            }
        }
        if let Some(lock) = manifest.runtime_lock.as_ref() {
            match self.service.runtimes().catalog() {
                Ok(catalog) => match catalog.get(lock.runtime) {
                    Some(descriptor)
                        if descriptor.verified
                            && descriptor.kind == lock.kind
                            && descriptor.version == lock.version
                            && descriptor.build == lock.build
                            && descriptor.api == lock.api
                            && descriptor.manifest_sha256 == lock.manifest_sha256 =>
                    {
                        readiness
                            .evidence
                            .push(format!("运行时绑定：{}", descriptor.display_identity()));
                    }
                    Some(_) => readiness.blockers.push(SnapshotBlocker::new(
                        SnapshotBlockerCode::RuntimeUnavailable,
                        "快照记录的运行时与当前已验证副本不一致",
                        "安装并校验同一版本运行时后再克隆；不会自动换绑到新版本",
                    )),
                    None => readiness.blockers.push(SnapshotBlocker::new(
                        SnapshotBlockerCode::RuntimeUnavailable,
                        "快照记录的运行时版本当前不可用",
                        "先在运行环境设置中安装并校验同一版本，再克隆",
                    )),
                },
                Err(error) => readiness.blockers.push(SnapshotBlocker::new(
                    SnapshotBlockerCode::RuntimeUnavailable,
                    format!("无法读取运行时目录：{}", error.message()),
                    "先在运行环境设置中完成运行时校验，再克隆",
                )),
            }
        }
        readiness.ready = readiness.blockers.is_empty();
        Ok(readiness)
    }

    /// 执行克隆。所有失败都在目标机器上留下可读现场，不删除已写出内容。
    pub(super) fn clone_inner(
        &self,
        request: &SnapshotCloneRequest,
        cancel: &CancelToken,
        observer: &dyn SnapshotCloneObserver,
    ) -> Result<SnapshotCloneReport, ServiceError> {
        if !request.confirmed {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "克隆需要用户确认目标与磁盘影响",
            )
            .with_hint("在工作台确认对话框中确认，或在 CLI/MCP 显式传 confirm=true"));
        }
        self.ensure_machine_active(request.source_machine_id)?;
        if let Some(reason) =
            super::restore::restore_start_blocker(&self.data_root, request.source_machine_id)?
        {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("快照恢复事务尚未结算，拒绝克隆：{reason}"),
            )
            .with_hint("保留现场；重开管理器会先收敛恢复事务"));
        }
        if let Some(reason) =
            super::delete::delete_start_blocker(&self.data_root, request.source_machine_id)?
        {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("快照删除事务尚未结算，拒绝克隆：{reason}"),
            )
            .with_hint("保留现场；重开管理器会先收敛删除事务"));
        }
        let started_at = self.clock.now();
        let readiness =
            self.clone_readiness_inner(request.source_machine_id, request.snapshot_id)?;
        if !readiness.ready {
            return Err(clone_blocked_error(&readiness));
        }
        let source = self.service.get_machine(request.source_machine_id)?;
        let source_layout = self.layout(request.source_machine_id)?;
        let manifest =
            read_manifest(&source_layout.manifest_path(request.snapshot_id)).map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("快照清单不可读：{}", error.as_str()),
                )
                .with_hint("保留快照目录并创建一个新快照")
            })?;
        // readiness 与真正复制之间清单仍可能被手改：重新读取后必须再次校验
        // 身份/文件名/引导卷路径，不能沿用上一次判断。
        manifest
            .validate(request.snapshot_id, request.source_machine_id)
            .map_err(|reason| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!("快照清单不可信：{reason}"),
                )
                .with_hint("保留快照目录并创建一个新快照；不要手工编辑或删除清单")
            })?;
        // readiness 之后清单可能再次变化：完成校验绑定必须在真正创建目标机器
        // 之前重新核对，不能用上一次判断放行。
        let manifest_digest = manifest.digest().map_err(|reason| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("无法计算快照清单摘要：{reason}"),
            )
            .with_hint("保留快照目录并创建一个新快照；不要手工编辑或删除清单")
        })?;
        let verified =
            super::latest_verification(&source_layout, request.snapshot_id).is_some_and(|record| {
                record.ok
                    && record.schema == SNAPSHOT_SCHEMA_VERSION
                    && record.checksum_sha256.as_deref() == Some(manifest.disk.sha256.as_str())
                    && record.checked_bytes == manifest.disk.bytes
                    && record.manifest_sha256.as_deref() == Some(manifest_digest.as_str())
            });
        if !verified {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照在校验后发生了变化，请重新校验",
            )
            .with_hint("在快照列表中执行“校验”；通过后才能克隆"));
        }
        let lock = manifest.runtime_lock.clone().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照没有运行时绑定，拒绝创建无法证明版本的新机器",
            )
            .with_hint("先绑定运行时并重新创建快照")
        })?;
        let catalog = self
            .service
            .runtimes()
            .catalog()
            .map_err(ServiceError::from)?;
        let descriptor = catalog.get(lock.runtime).cloned().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照记录的运行时版本当前不可用",
            )
            .with_hint("先在运行环境设置中安装并校验同一版本，再克隆")
        })?;
        let runtime = manifest.runtime.clone().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照没有完整运行时身份，拒绝创建安装记录",
            )
            .with_hint("先绑定运行时并重新创建快照")
        })?;
        if runtime.api != lock.api.as_str()
            || !runtime
                .manifest_sha256
                .eq_ignore_ascii_case(lock.manifest_sha256.as_str())
        {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照里的运行时锁与运行时文件身份不一致",
            )
            .with_hint("保留快照并创建一个新快照；不要手工编辑清单"));
        }
        let boot_copy = manifest.boot_volume.clone().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照没有引导卷副本，无法重建启动链",
            )
            .with_hint("回到安装页确认引导卷后重新创建快照")
        })?;
        let firmware_copy = manifest.firmware_vars.clone().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照没有固件变量副本，无法重建启动链",
            )
            .with_hint("回到安装页确认固件变量后重新创建快照")
        })?;
        if let Some(expected) = runtime.file(taovm_restore::runtime::FIRMWARE_VARS)
            && !taovm_restore::fsx::sha256_eq(&firmware_copy.sha256, &expected.sha256)
        {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照固件变量模板与运行时批准副本不一致",
            )
            .with_hint("恢复受信运行时并重新创建快照；不要用被替换的 edk2-vars 模板克隆"));
        }
        let nvram_copy = manifest.nvram.clone().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照没有真实 NVRAM，无法证明克隆能按原固件变量启动",
            )
            .with_hint("在机器完成首次启动后再创建快照；不要用模板冒充真实 NVRAM")
        })?;
        let spec = manifest.spec.clone().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照没有机器配置，无法创建新机器",
            )
            .with_hint("重新创建一个快照")
        })?;
        let resources =
            manifest
                .resources
                .clone()
                .unwrap_or_else(|| taovm_restore::state::ResourcePlan {
                    cpus: u32::from(spec.cpu_count),
                    memory_mib: spec.memory_mib,
                    disk_gib: spec.disk_gib,
                    expected_build: manifest
                        .image
                        .as_ref()
                        .map_or_else(String::new, |image| image.product_build.clone()),
                    development_restore: false,
                });
        let name = self.clone_target_name(&spec, request.name.as_deref())?;
        let snapshot_label = super::bounded_label(&manifest.label, "未命名快照");
        let mut cloned_spec = spec;
        cloned_spec.name = name.clone();
        cloned_spec.description = format!(
            "由「{}」的快照「{}」克隆；不继承宿主授权、凭据、端口与共享目录",
            source.name().as_str(),
            snapshot_label
        );
        // 新机器不得继承源机的网络细节、端口转发、共享目录或镜像绑定。
        cloned_spec.network = NetworkMode::Nat;
        cloned_spec.port_forwards.clear();
        cloned_spec.shares.clear();
        cloned_spec.image = None;
        // 来宾工具授权/配对不是磁盘内容的一部分，克隆必须重新配对。
        cloned_spec.guest_tools = false;
        cloned_spec.ubuntu_tools_network = false;
        cloned_spec.clipboard_images = false;
        cloned_spec.firmware = lock.firmware.clone();

        // 空间门禁在创建目标记录之前：拒绝时不在机器列表里留下一个空壳。
        let required = manifest
            .disk
            .bytes
            .saturating_add(boot_copy.bytes)
            .saturating_add(firmware_copy.bytes)
            .saturating_add(nvram_copy.bytes)
            .saturating_add(crate::snapshot::copy::DEFAULT_RESERVE_BYTES);
        let free =
            crate::snapshot::copy::available_space(source_layout.machine_dir(), self.limits)?;
        if free < required {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!(
                    "目标卷空间不足：克隆需要约 {:.1} GiB（含安全余量），当前可用 {:.1} GiB",
                    required as f64 / (1024.0 * 1024.0 * 1024.0),
                    free as f64 / (1024.0 * 1024.0 * 1024.0)
                ),
            )
            .retryable(true)
            .with_hint("腾出空间后重试；TaoVM 不会自动删除旧快照或旧机器"));
        }

        // 先创建目标记录：崩溃/取消后重开机器列表仍能看到这台“克隆未完成”的机器，
        // 它的 `clone/clone.json` 是可读的现场，而不是一个看不见的孤儿目录。
        let target = self
            .service
            .create_machine(CreateMachineRequest::new(cloned_spec), cancel)?;
        let target_id = target.id();
        let mut status = SnapshotCloneStatus {
            source_machine_id: request.source_machine_id,
            snapshot_id: request.snapshot_id,
            snapshot_label: snapshot_label.clone(),
            target_machine_id: target_id,
            target_name: target.name().as_str().to_owned(),
            state: SnapshotCloneState::Running,
            phase: SnapshotPhase::Preparing,
            disk_bytes: manifest.disk.bytes,
            copied_bytes: 0,
            disk_sha256: None,
            boot_volume_bytes: boot_copy.bytes,
            started_at,
            updated_at: self.clock.now(),
            code: None,
            message: None,
            hint: None,
            warnings: Vec::new(),
        };
        self.write_journal(target_id, &status)
            .map_err(|error| error.with_target_machine(target_id))?;

        let target = match self.service.bind_runtime(
            target_id,
            target.revision(),
            BindRuntimeRequest {
                runtime_id: lock.runtime,
                firmware: lock.firmware.clone(),
                digests: lock.firmware_digests.clone(),
                allow_rebind: false,
            },
            cancel,
        ) {
            Ok(bound)
                if bound
                    .runtime()
                    .is_some_and(|bound_lock| bound_lock.same_boot_chain(&lock)) =>
            {
                bound
            }
            Ok(_) => {
                let error = ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "运行时绑定与快照记录不一致，拒绝继续克隆",
                )
                .with_hint("安装同一版本运行时后重试；不会把新机器绑到另一个版本")
                .with_target_machine(target_id);
                mark_clone_error(&mut status, &error, self.clock.now());
                let _ = self.write_journal(target_id, &status);
                return Err(error);
            }
            Err(error) => {
                let error = error.with_target_machine(target_id);
                mark_clone_error(&mut status, &error, self.clock.now());
                let _ = self.write_journal(target_id, &status);
                return Err(error);
            }
        };

        let outcome = self.clone_into_target(
            &target,
            &target_id,
            &manifest,
            &boot_copy,
            &firmware_copy,
            &nvram_copy,
            &runtime,
            &resources,
            &descriptor,
            &mut status,
            cancel,
            observer,
        );
        match outcome {
            Ok(report) => {
                status.state = SnapshotCloneState::Complete;
                status.phase = SnapshotPhase::Publishing;
                status.copied_bytes = report.copied_bytes;
                status.disk_sha256 = Some(report.disk_sha256.clone());
                status.updated_at = report.completed_at;
                status.warnings = report.warnings.clone();
                // 完成标记是启动门禁的唯一依据：写不回去就不能把这次克隆报成成功。
                // 目标机器的安装记录已经发布，但 start gate 会因 failed/running
                // 现场拒绝启动；用户保留现场并重新克隆。
                if let Err(journal_error) = self.write_journal(target_id, &status) {
                    let failure = ServiceError::new(
                        ServiceErrorCode::SnapshotFailed,
                        "克隆内容已复制并发布，但完成标记未写回；目标机器不会被视为可启动",
                    )
                    .with_hint(format!(
                        "保留目标机器现场并重新克隆；完成标记写入失败：{}",
                        journal_error.message()
                    ))
                    .with_target_machine(target_id);
                    let mut failed_status = status.clone();
                    mark_clone_error(&mut failed_status, &failure, self.clock.now());
                    let _ = self.write_journal(target_id, &failed_status);
                    return Err(failure);
                }
                Ok(report)
            }
            Err(error) => {
                let error = error.with_target_machine(target_id);
                status.state = if error.code() == ServiceErrorCode::Cancelled {
                    SnapshotCloneState::Cancelled
                } else {
                    SnapshotCloneState::Failed
                };
                status.updated_at = self.clock.now();
                status.code = Some(error.code().as_str().to_owned());
                status.message = Some(super::truncate_issue_text(error.message()));
                status.hint = error.hint().map(super::truncate_issue_text);
                let _ = self.write_journal(target_id, &status);
                Err(error)
            }
        }
    }

    /// 在已经创建的目标机器目录里复制内容并发布安装记录。
    #[allow(clippy::too_many_arguments)]
    fn clone_into_target(
        &self,
        target: &Machine,
        target_id: &MachineId,
        manifest: &SnapshotManifest,
        boot_copy: &DirectoryCopy,
        firmware_copy: &FileCopy,
        nvram_copy: &FileCopy,
        runtime: &RuntimeIdentity,
        resources: &taovm_restore::state::ResourcePlan,
        descriptor: &RuntimeDescriptor,
        status: &mut SnapshotCloneStatus,
        cancel: &CancelToken,
        observer: &dyn SnapshotCloneObserver,
    ) -> Result<SnapshotCloneReport, ServiceError> {
        let source_layout = self.layout(manifest.machine_id)?;
        let target_layout = RecoveryLayout::open(
            &self
                .data_root
                .machine_dir(*target_id)
                .map_err(ServiceError::from)?,
        )
        .map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取目标恢复目录绑定（{:?}）", error.code()),
            )
            .with_hint("保留现场并检查目标机器目录")
        })?;
        let target_dir = target_layout.machine_dir().to_path_buf();
        let _machine_lock = self.lock.try_acquire(*target_id).map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "无法取得目标机器的操作锁",
            )
            .retryable(true)
            .with_hint("等目标机器上的操作结束后重试；目标机器记录与现场会保留")
        })?;
        if _machine_lock.is_none() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "目标机器正被另一个操作占用",
            )
            .retryable(true)
            .with_hint("等目标机器上的操作结束后重试；目标机器记录与现场会保留"));
        }
        let install = target_layout.install_dir();
        ensure_recovery_layout(&target_layout)?;

        observer.observe(SnapshotCloneProgress::starting(SnapshotPhase::Planning));
        status.phase = SnapshotPhase::Planning;
        status.updated_at = self.clock.now();
        self.write_journal(*target_id, status)?;

        // 系统盘：从快照副本复制到目标 install/system.raw，复制后置为可写。
        let disk_source = source_layout.disk_path(manifest.snapshot_id, &manifest.disk.name);
        ensure_regular_file(&disk_source, "快照磁盘副本")?;
        let plan = crate::snapshot::copy::CopyPlan {
            logical_bytes: manifest.disk.bytes,
            payload_bytes: manifest.disk.stored_bytes,
            sha256: manifest.disk.sha256.clone(),
        };
        let staging = install.join(format!(
            "{}{}.part",
            super::manifest::STAGING_PREFIX,
            super::manifest::new_token()
        ));
        status.phase = SnapshotPhase::Copying;
        status.updated_at = self.clock.now();
        self.write_journal(*target_id, status)?;
        observer.observe(SnapshotCloneProgress::starting(SnapshotPhase::Copying));
        let (disk_report, disk_staged) = {
            let staged = crate::snapshot::copy::copy_planned_manifest(
                &disk_source,
                &staging,
                &plan,
                cancel,
                self.limits,
                &mut |done, total, written| {
                    observer.observe(SnapshotCloneProgress {
                        phase: SnapshotPhase::Copying,
                        bytes_done: done,
                        bytes_total: total,
                        written_bytes: written,
                    });
                },
            )?;
            (staged.report().clone(), staged)
        };
        let target_disk = install.join(SYSTEM_DISK);
        // `copy_planned` publishes a read-only file; the guest must be able to write.
        crate::snapshot::copy::publish_writable(disk_staged, &target_disk)?;
        let disk_link = install.join(SYSTEM_DISK_LINK);
        match std::fs::symlink_metadata(&disk_link) {
            Ok(_) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "目标系统盘身份链接已存在，拒绝覆盖",
                )
                .with_hint("保留现场；TaoVM 不会替换已有磁盘身份"));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法读取目标磁盘身份路径：{error}"),
                )
                .with_hint("保留现场并检查目标机器目录"));
            }
        }
        std::fs::hard_link(&target_disk, &disk_link).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法建立目标系统盘身份链接：{error}"),
            )
            .with_hint("确认文件系统支持硬链接；不要用复制或时间戳代替磁盘身份")
        })?;

        // 引导卷：逐文件独立复制，目标目录必须尚不存在。
        status.phase = SnapshotPhase::Copying;
        status.updated_at = self.clock.now();
        self.write_journal(*target_id, status)?;
        let boot_plan = super::boot::BootPlan::from_manifest(boot_copy)?;
        let boot_source = source_layout.boot_root(manifest.snapshot_id);
        let boot_target = install.join(BOOT_VOLUME);
        super::boot::copy_directory(
            &boot_source,
            &boot_target,
            &boot_plan,
            cancel,
            self.limits,
            |done, total, written| {
                observer.observe(SnapshotCloneProgress {
                    phase: SnapshotPhase::Copying,
                    bytes_done: plan.logical_bytes.saturating_add(done),
                    bytes_total: plan
                        .logical_bytes
                        .saturating_add(total)
                        .saturating_add(firmware_copy.bytes),
                    written_bytes: disk_report.stored_bytes.saturating_add(written),
                });
            },
        )?;

        // 固件变量：复制成可写的新文件；QEMU 启动时会更新它。
        let firmware_source =
            source_layout.firmware_path(manifest.snapshot_id, &firmware_copy.name);
        ensure_regular_file(&firmware_source, "快照固件变量副本")?;
        let firmware_target = target_layout.firmware_dir().join("edk2-vars.fd");
        let firmware_plan = crate::snapshot::copy::CopyPlan {
            logical_bytes: firmware_copy.bytes,
            payload_bytes: firmware_copy.stored_bytes,
            sha256: firmware_copy.sha256.clone(),
        };
        let firmware_staging = firmware_target.with_file_name(format!(
            "{}{}.part",
            super::manifest::STAGING_PREFIX,
            super::manifest::new_token()
        ));
        let firmware_staged = crate::snapshot::copy::copy_planned_manifest(
            &firmware_source,
            &firmware_staging,
            &firmware_plan,
            cancel,
            self.limits,
            &mut |_, _, _| {},
        )?;
        crate::snapshot::copy::publish_writable(firmware_staged, &firmware_target)?;

        // 真实 NVRAM：模板 `edk2-vars.fd` 只是首次初始化来源；已运行机器的启动项
        // 与固件变量在 uefi-vars.fd。复制它并建立同一套硬链接身份，启动时
        // `ensure_uefi_vars_for` 才会接受这份克隆的 NVRAM。
        let nvram_source = source_layout.nvram_path(manifest.snapshot_id);
        ensure_regular_file(&nvram_source, "快照 NVRAM 副本")?;
        let nvram_target = target_layout.recovery_dir().join("uefi-vars.fd");
        let nvram_plan = crate::snapshot::copy::CopyPlan {
            logical_bytes: nvram_copy.bytes,
            payload_bytes: nvram_copy.stored_bytes,
            sha256: nvram_copy.sha256.clone(),
        };
        let nvram_staging = nvram_target.with_file_name(format!(
            "{}{}.part",
            super::manifest::STAGING_PREFIX,
            super::manifest::new_token()
        ));
        let nvram_staged = crate::snapshot::copy::copy_planned_manifest(
            &nvram_source,
            &nvram_staging,
            &nvram_plan,
            cancel,
            self.limits,
            &mut |_, _, _| {},
        )?;
        crate::snapshot::copy::publish_writable(nvram_staged, &nvram_target)?;
        let nvram_identity = nvram_target.with_file_name("uefi-vars.fd.taovm-id");
        match std::fs::symlink_metadata(&nvram_identity) {
            Ok(_) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "目标 NVRAM 身份链接已存在，拒绝覆盖",
                )
                .with_hint("保留现场；TaoVM 不会替换已有 NVRAM 身份"));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法读取目标 NVRAM 身份路径：{error}"),
                )
                .with_hint("保留现场并检查目标机器目录"));
            }
        }
        std::fs::hard_link(&nvram_target, &nvram_identity).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法建立目标 NVRAM 身份链接：{error}"),
            )
            .with_hint("确认文件系统支持硬链接；不要用复制或时间戳代替 NVRAM 身份")
        })?;

        status.phase = SnapshotPhase::Verifying;
        status.updated_at = self.clock.now();
        self.write_journal(*target_id, status)?;
        observer.observe(SnapshotCloneProgress::starting(SnapshotPhase::Verifying));
        // 重新读取目标文件，确认发布后的内容就是规划内容。
        let (disk_ok, disk_checked, disk_issues) = crate::snapshot::copy::verify_existing(
            &target_disk,
            plan.logical_bytes,
            &plan.sha256,
            None,
            cancel,
            |_, _| {},
        )?;
        if !disk_ok || !disk_issues.is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("目标系统盘自检未通过：{}", disk_issues.join("；")),
            )
            .with_hint("保留目标机器与现场；TaoVM 不会删除或覆盖已写出的磁盘"));
        }
        let (boot_ok, boot_checked, boot_issues) =
            super::boot::verify_directory(&boot_target, boot_copy, cancel)?;
        if !boot_ok {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("目标引导卷自检未通过：{}", boot_issues.join("；")),
            )
            .with_hint("保留目标机器与现场；TaoVM 不会删除或覆盖已写出的引导卷"));
        }
        // 目录摘要再核对一次：逐文件摘要一致仍可能是清单里的目录摘要被手改；
        // 目标目录重新规划一遍即可证明“路径/大小/摘要”三者的组合没变。
        let target_boot_plan = super::boot::plan_directory(
            &boot_target,
            cancel,
            crate::snapshot::copy::CopyLimits {
                reserve_bytes: 0,
                ..self.limits
            },
            |_, _| {},
        )?;
        if target_boot_plan.sha256 != boot_copy.sha256
            || target_boot_plan.total_bytes != boot_copy.bytes
        {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                "目标引导卷目录摘要与清单不一致",
            )
            .with_hint("保留目标机器与现场；TaoVM 不会删除或覆盖已写出的引导卷"));
        }
        let (firmware_ok, firmware_checked, firmware_issues) =
            crate::snapshot::copy::verify_existing(
                &firmware_target,
                firmware_plan.logical_bytes,
                &firmware_plan.sha256,
                None,
                cancel,
                |_, _| {},
            )?;
        if !firmware_ok || !firmware_issues.is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("目标固件变量自检未通过：{}", firmware_issues.join("；")),
            )
            .with_hint("保留目标机器与现场；TaoVM 不会删除或覆盖已写出的固件变量"));
        }
        let (nvram_ok, _, nvram_issues) = crate::snapshot::copy::verify_existing(
            &nvram_target,
            nvram_plan.logical_bytes,
            &nvram_plan.sha256,
            None,
            cancel,
            |_, _| {},
        )?;
        if !nvram_ok || !nvram_issues.is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("目标 NVRAM 自检未通过：{}", nvram_issues.join("；")),
            )
            .with_hint("保留目标机器与现场；TaoVM 不会删除或覆盖已写出的 NVRAM"));
        }

        status.phase = SnapshotPhase::Publishing;
        status.copied_bytes = disk_checked
            .saturating_add(boot_checked)
            .saturating_add(firmware_checked);
        status.disk_sha256 = Some(disk_report.sha256.clone());
        status.updated_at = self.clock.now();
        self.write_journal(*target_id, status)?;
        // 发布前的最后一个安全断点：取消后不再写安装状态，目标机器保留为未完成。
        cancel.check()?;

        // 构造一套“已安装/Ready”的恢复记录：内容来自已核验快照，运行时身份来自
        // 快照记录的同一版本，P04 绑定来自新机器目录。与便携导入共用同一发布器，
        // 避免两条入口对 Ready 记录/兼容锁的校验逐步分叉。
        let receipt = build_receipt(
            &install,
            manifest.disk.bytes,
            &manifest.disk.sha256,
            manifest
                .image
                .as_ref()
                .map_or("unknown", |image| image.product_build.as_str()),
            boot_copy,
        )?;
        self.write_prepared_install(
            target,
            &target_layout,
            &descriptor.install_rel,
            runtime,
            image_identity(manifest, &target_dir),
            resources,
            receipt,
            vec![
                "由已核验快照克隆；未复制宿主控制授权、授权凭据、端口转发与共享目录".to_owned(),
                "旧来宾证书/密钥绑定原机器 UUID；来宾工具会要求 guest_identity_reset_required，不能复用旧授权".to_owned(),
                "磁盘内的来宾账户、密钥与应用数据随磁盘复制；请在新来宾中重设敏感身份".to_owned(),
                "原快照与原机器均未修改；就地恢复/覆盖不在本版本提供".to_owned(),
            ],
            "克隆",
            "from-snapshot.ipsw",
        )?;

        status.phase = SnapshotPhase::Publishing;
        status.updated_at = self.clock.now();
        self.write_journal(*target_id, status)?;
        let completed_at = self.clock.now();
        Ok(SnapshotCloneReport {
            source_machine_id: manifest.machine_id,
            snapshot_id: manifest.snapshot_id,
            target_machine_id: *target_id,
            target_name: target.name().as_str().to_owned(),
            target_revision: target.revision(),
            disk_bytes: manifest.disk.bytes,
            copied_bytes: disk_checked
                .saturating_add(boot_checked)
                .saturating_add(firmware_checked),
            disk_sha256: disk_report.sha256,
            boot_volume_bytes: boot_copy.bytes,
            completed_at,
            warnings: vec![
                "新机器未继承宿主控制授权、授权凭据、端口转发与共享目录".to_owned(),
                "旧来宾证书/密钥绑定原机器 UUID；来宾工具会要求 guest_identity_reset_required，不能复用旧授权".to_owned(),
                "磁盘内的来宾账户、密钥与应用数据随磁盘复制；请在新来宾中重设敏感身份".to_owned(),
            ],
        })
    }

    /// 自动名称或显式名称。显式名称冲突交给创建用例报告；自动名称追加序号。
    fn clone_target_name(
        &self,
        spec: &MachineSpec,
        requested: Option<&str>,
    ) -> Result<MachineName, ServiceError> {
        self.unique_machine_name_for(&default_clone_name(spec.name.as_str()), requested)
    }

    /// 按给定默认基名解析一个可用机器名称。
    ///
    /// 克隆与便携导入都需要显式名称规范化与自动唯一名；集中在这里保证两条入口
    /// 都不会覆盖同名机器。上限按快照名称常量截断，保留追加的序号后缀。
    pub(super) fn unique_machine_name_for(
        &self,
        base: &str,
        requested: Option<&str>,
    ) -> Result<MachineName, ServiceError> {
        if let Some(raw) = requested {
            let normalized = normalize_snapshot_label(raw).ok_or_else(|| {
                ServiceError::new(ServiceErrorCode::SnapshotBlocked, "新机器名称不能为空")
                    .with_hint("填写 1 至 64 个字符的名称")
            })?;
            return MachineName::parse(&normalized).map_err(ServiceError::from);
        }
        let candidates = self.service.list_machines()?;
        for index in 0..100u16 {
            let suffix = if index == 0 {
                String::new()
            } else {
                format!(" {}", index + 1)
            };
            let keep =
                taovm_application::SNAPSHOT_LABEL_MAX_CHARS.saturating_sub(suffix.chars().count());
            let truncated: String = base.chars().take(keep).collect::<String>() + &suffix;
            let name = MachineName::parse(&truncated).map_err(ServiceError::from)?;
            if !candidates
                .iter()
                .any(|machine| machine.name().key() == name.key())
            {
                return Ok(name);
            }
        }
        Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "无法为新机器生成唯一名称",
        )
        .with_hint("先重命名或删除不再需要的同名机器；TaoVM 不会自动覆盖名称"))
    }

    /// 发布与克隆/便携导入共用的 Ready 安装记录、运行时锁并回读核对。
    ///
    /// 两条入口内容来源不同（快照目录 vs 单文件包），但目标必须得到同一份可验证
    /// 的 P09 状态：运行时目录来自本机已验证副本，镜像路径只指向目标机器下的
    /// 占位名，不把源机/用户路径带进新记录。完成标记仍由调用方单独写入。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn write_prepared_install(
        &self,
        target: &Machine,
        target_layout: &RecoveryLayout,
        install_rel: &str,
        runtime: &RuntimeIdentity,
        image: taovm_restore::image::IpswIdentity,
        resources: &taovm_restore::state::ResourcePlan,
        receipt: MediaReceipt,
        notices: Vec<String>,
        action: &str,
        ipsw_placeholder: &str,
    ) -> Result<(), ServiceError> {
        let target_dir = target_layout.machine_dir().to_path_buf();
        let binding = taovm_restore::p04::P04Binding::read(&target_dir).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法读取目标机器目录绑定（{:?}）", error.code()),
            )
            .with_hint("保留现场并检查目标机器目录；TaoVM 不会重建 P04 记录")
        })?;
        let now = self.clock.now();
        let mut record = InstallRecord::new(
            target.id().as_uuid(),
            target.name().as_str().to_owned(),
            taovm_restore::time::Timestamp::from_unix_ms(now.millis()),
            SourcePaths {
                runtime_dir: runtime_dir_for(&self.data_root, install_rel)?,
                ipsw_path: target_dir.join("images").join(ipsw_placeholder),
            },
            runtime.clone(),
            image,
            resources.clone(),
            binding.record.clone(),
        );
        record.stage = Stage::Ready;
        record.system_disk_exposed = true;
        record.media = Some(receipt);
        record.notices = notices;
        record.validate().map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("{action}安装记录自检失败（{:?}）", error.code()),
            )
            .with_hint("保留现场；这是内部构造错误，不要手工编辑状态文件")
        })?;
        taovm_restore::fsx::write_json_new(&target_layout.state_path(), &record).map_err(
            |error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法发布{action}安装状态（{:?}）", error.code()),
                )
                .with_hint("保留现场；目标机器仍会在列表中显示为未完成")
            },
        )?;
        let restore_lock = taovm_restore::store::RestoreLockDocument::from_record(&record)
            .map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法构造{action}运行时锁（{:?}）", error.code()),
                )
                .with_hint("保留现场；目标机器仍会在列表中显示为未完成")
            })?;
        taovm_restore::fsx::write_json_new(&target_layout.restore_lock_path(), &restore_lock)
            .map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法发布{action}运行时锁（{:?}）", error.code()),
                )
                .with_hint("保留现场；目标机器仍会在列表中显示为未完成")
            })?;
        let prepared = taovm_restore::store::read_prepared_state(&target_dir).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("{action}安装记录回读失败（{:?}）", error.code()),
            )
            .with_hint(format!("保留现场并重新发起{action}；不要手工编辑状态文件"))
        })?;
        if prepared.is_none() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("{action}安装记录写入后未能读回"),
            )
            .with_hint(format!("保留现场并重新发起{action}；不要手工编辑状态文件")));
        }
        Ok(())
    }
}

/// 只读检查快照引导卷根目录。
fn check_boot_root(layout: &SnapshotLayout, id: SnapshotId) -> Result<(), String> {
    let root = layout.boot_root(id);
    match std::fs::symlink_metadata(&root) {
        Ok(metadata) if !taovm_restore::fsx::is_link_like(&metadata) && metadata.is_dir() => Ok(()),
        Ok(_) => Err("快照引导卷副本不是真实目录".to_owned()),
        Err(_) => Err("快照引导卷副本缺失或无法读取".to_owned()),
    }
}

/// 确保目标恢复目录结构真实存在；不跟随链接。
///
/// 克隆与便携导入共用；只创建目标新机器自己的目录与空文件，不触碰源机/快照。
pub(super) fn ensure_recovery_layout(layout: &RecoveryLayout) -> Result<(), ServiceError> {
    ensure_real_dir(layout.machine_dir().join("recovery").as_path())?;
    ensure_real_dir(&layout.install_dir())?;
    ensure_real_dir(&layout.firmware_dir())?;
    ensure_real_dir(&layout.temp_dir())?;
    // `xdg/config` 等是两层路径；先建立父目录，避免 create_dir 因缺少 xdg 失败。
    ensure_real_dir(&layout.recovery_dir().join("xdg"))?;
    ensure_real_dir(&layout.xdg_config_dir())?;
    ensure_real_dir(&layout.xdg_data_dir())?;
    ensure_real_dir(&layout.xdg_cache_dir())?;
    for (path, name) in [
        (layout.os_lock_path(), "restore.lock"),
        (layout.serial_log(), "serial.log"),
        (layout.qemu_log(), "qemu.log"),
    ] {
        if let Ok(metadata) = std::fs::symlink_metadata(&path)
            && (taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file())
        {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                format!("目标恢复目录的 {name} 不是普通文件；拒绝写入"),
            )
            .with_hint("保留现场并检查目标机器目录；TaoVM 不会穿过链接写入"));
        }
        if !path.exists() {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .map_err(|error| {
                    ServiceError::new(
                        ServiceErrorCode::SnapshotFailed,
                        format!("无法创建目标恢复文件 {name}：{error}"),
                    )
                    .retryable(true)
                })?;
        }
    }
    Ok(())
}

/// 要求路径是真实目录；不存在时创建一层。
///
/// 供克隆、便携导入与 journal 目录共用；任何链接/重解析点都在写入前拒绝。
pub(super) fn ensure_real_dir(path: &Path) -> Result<(), ServiceError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !taovm_restore::fsx::is_link_like(&metadata) && metadata.is_dir() => Ok(()),
        Ok(_) => Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "克隆目标目录是链接/重解析点或不是目录，拒绝写入",
        )
        .with_hint("保留现场并检查目标机器目录；TaoVM 不会通过链接写入")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir(path)
            .map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法创建克隆目标目录：{error}"),
                )
                .retryable(true)
            })
            .and_then(|()| ensure_real_dir(path)),
        Err(error) => Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法读取克隆目标目录：{error}"),
        )
        .retryable(true)),
    }
}

/// 要求路径是普通文件且不是链接；返回元数据。
///
/// 导入/克隆读取源文件前都走这一检查，避免把目录、设备或重解析点当内容复制。
pub(super) fn ensure_regular_file(
    path: &Path,
    label: &str,
) -> Result<std::fs::Metadata, ServiceError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("{label}不可读：{error}"),
        )
        .with_hint("保留现场并创建一个新快照；TaoVM 不会从缺失或不可访问的文件克隆")
    })?;
    if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("{label}不是普通文件；拒绝复制"),
        )
        .with_hint("保留现场并创建一个新快照；TaoVM 不会复制链接或设备"));
    }
    Ok(metadata)
}

/// 构造目标机器的 `install.json` 等价物（这里直接写 `MediaReceipt` 状态字段）。
///
/// 克隆与便携导入都从已验证内容重建同一形状的回执：安装器已退场，只保留系统盘与
/// 引导卷的摘要身份，不复制源机安装器路径或安装介质。
pub(super) fn build_receipt(
    install: &Path,
    disk_bytes: u64,
    disk_sha256: &str,
    build: &str,
    boot: &DirectoryCopy,
) -> Result<MediaReceipt, ServiceError> {
    let stela = boot
        .files
        .iter()
        .find(|file| file.name == STELA_CFG)
        .ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照引导卷缺少 EFI/stela/stela.cfg，无法构造安装回执",
            )
            .with_hint("回到安装页确认引导卷完整后重新创建快照")
        })?;
    let receipt = MediaReceipt {
        build: build.to_owned(),
        installer: "installer.raw".to_owned(),
        boot_volume: BOOT_VOLUME.to_owned(),
        disk: SYSTEM_DISK.to_owned(),
        development_restore: false,
        install_dir: install.to_path_buf(),
        installer_path: install.join("installer.raw"),
        system_path: install.join(SYSTEM_DISK),
        boot_volume_path: install.join(BOOT_VOLUME),
        receipt_sha256: disk_sha256.to_owned(),
        files: vec![
            MediaFile {
                relative: SYSTEM_DISK.to_owned(),
                bytes: disk_bytes,
                sha256: disk_sha256.to_owned(),
                role: MediaFileRole::SystemDisk,
            },
            MediaFile {
                relative: format!("{BOOT_VOLUME}/{STELA_CFG}"),
                bytes: stela.bytes,
                sha256: stela.sha256.clone(),
                role: MediaFileRole::BootVolume,
            },
        ],
        system_disk_link: Some(install.join(SYSTEM_DISK_LINK)),
        installer_disk_link: None,
        installer_verified_allocation: None,
        installer_retired: true,
        validated_at: taovm_restore::time::Timestamp::now(),
    };
    Ok(receipt)
}

/// 由清单里的镜像事实重建 `IpswIdentity`；`path` 只指向新机器目录下的占位名，
/// 绝不把源机/用户镜像的绝对路径带进新机器记录。
fn image_identity(
    manifest: &SnapshotManifest,
    target_dir: &Path,
) -> taovm_restore::image::IpswIdentity {
    image_identity_for(manifest.image.as_ref(), target_dir, "from-snapshot.ipsw")
}

/// 用不依赖来源类型的镜像事实构造新机器的 `IpswIdentity`；克隆与便携导入共用。
///
/// 只保留内容/版本/Build 事实与目标目录下的占位路径，路径永不来自包或源机。
pub(super) fn image_identity_for(
    image: Option<&super::manifest::ImageFacts>,
    target_dir: &Path,
    placeholder: &str,
) -> taovm_restore::image::IpswIdentity {
    let path = target_dir.join("images").join(placeholder);
    match image {
        Some(image) => taovm_restore::image::IpswIdentity {
            path,
            bytes: image.bytes,
            modified_unix_ms: image.modified_unix_ms,
            platform: image.platform.clone(),
            product_version: image.product_version.clone(),
            product_build: image.product_build.clone(),
            display_name: image.display_name.clone(),
            models: image.models.clone(),
            architectures: image.architectures.clone(),
            manifest_entry: image.manifest_entry.clone(),
            manifest_sha256: image.manifest_sha256.clone(),
            manifest_bytes: image.manifest_bytes,
            archive_entries: image.archive_entries,
            warnings: image.warnings.clone(),
            verified_content_sha256: image.verified_content_sha256.clone(),
        },
        None => taovm_restore::image::IpswIdentity {
            path,
            bytes: 0,
            modified_unix_ms: None,
            platform: "macOS".to_owned(),
            product_version: String::new(),
            product_build: String::new(),
            display_name: "由快照克隆".to_owned(),
            models: Vec::new(),
            architectures: vec!["arm64".to_owned()],
            manifest_entry: String::new(),
            manifest_sha256: String::new(),
            manifest_bytes: 0,
            archive_entries: 0,
            warnings: vec!["快照没有记录脚本镜像身份；本机不依赖该字段启动".to_owned()],
            verified_content_sha256: None,
        },
    }
}

/// 运行时目录由数据根 + 运行时注册表的相对安装路径推导；路径必须仍在 runtimes 内。
pub(super) fn runtime_dir_for(
    data_root: &taovm_infrastructure::DataRoot,
    install_rel: &str,
) -> Result<PathBuf, ServiceError> {
    let relative = taovm_restore::fsx::safe_relative_path(install_rel, "runtime install path")
        .map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "运行时安装路径不是安全的相对路径",
            )
            .with_hint("重新导入并校验运行时；不要手工编辑运行时记录")
        })?;
    let path = data_root.runtimes_dir().join(relative);
    if !taovm_restore::fsx::is_within(data_root.runtimes_dir(), &path) {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "运行时安装路径越过 runtimes 目录",
        )
        .with_hint("重新导入并校验运行时；不要手工编辑运行时记录"));
    }
    Ok(path)
}

/// 把失败/取消写进持久现场；不删除目标机器或已写出的文件。
fn mark_clone_error(
    status: &mut SnapshotCloneStatus,
    error: &ServiceError,
    now: taovm_domain::Timestamp,
) {
    status.state = if error.code() == ServiceErrorCode::Cancelled {
        SnapshotCloneState::Cancelled
    } else {
        SnapshotCloneState::Failed
    };
    status.updated_at = now;
    status.code = Some(error.code().as_str().to_owned());
    status.message = Some(super::truncate_issue_text(error.message()));
    status.hint = error.hint().map(super::truncate_issue_text);
}

/// 把只读克隆判定转成带首条原因与稳定码的错误。
fn clone_blocked_error(readiness: &SnapshotCloneReadiness) -> ServiceError {
    let first = readiness
        .summary()
        .map(|blocker| (blocker.message.clone(), blocker.hint.clone()))
        .unwrap_or_else(|| ("克隆前检查未通过".to_owned(), String::new()));
    ServiceError::new(
        ServiceErrorCode::SnapshotBlocked,
        format!(
            "{}（{}）",
            first.0,
            readiness
                .blockers
                .iter()
                .map(|blocker| blocker.code.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    )
    .with_hint(first.1)
}

/// 当前版本明确拒绝所有就地恢复/覆盖请求。
///
/// 为什么保留这个入口：控制通道与未来界面可能收到“恢复”请求；直接返回结构化
/// 阻断比“未知操作”更能说明**为什么不能做**，也防止任何调用方把恢复误当成
/// 已实现。
#[allow(dead_code)]
pub fn refuse_in_place_restore() -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::SnapshotBlocked,
        "本版本不提供就地恢复或覆盖系统盘",
    )
    .with_hint(
        "从已核验快照克隆成一台新机器；原机与原快照保持只读。破坏性恢复需要单独立项与用户确认",
    )
}

/// 兼容旧调用方：克隆结果里的 `target_revision` 是创建时的修订；真正可启动前
/// 还需要运行时绑定推进一次。此处只保留报告字段，不伪造“已开始”。
pub(crate) fn _schema_is_current(manifest: &SnapshotManifest) -> bool {
    manifest.schema == SNAPSHOT_SCHEMA_VERSION
}

/// 供测试与诊断读取的磁盘名校验；与快照清单使用同一规则。
#[cfg(test)]
pub(crate) fn clone_disk_name(name: &str) -> Result<String, String> {
    super::manifest::safe_disk_name(Path::new(name))
}

/// 供测试与诊断读取的引导卷路径校验；与清单使用同一规则。
#[cfg(test)]
pub(crate) fn clone_relative_name(name: &str) -> Result<String, String> {
    super::manifest::safe_relative_name(Path::new(name))
}

/// 管理器启动时收敛“客户端在克隆中退出”的现场。
///
/// 进程内没有后台线程能在崩溃后继续写状态；如果保留 `running`，目标机器会永远
/// 被启动门禁当成“正在克隆”。这里只把**仍然标记为 running** 的现场改成 failed
/// 并写明原因，绝不删除磁盘、目标机器或快照。返回是否改写过。
pub(crate) fn reconcile_interrupted(
    data_root: &taovm_infrastructure::DataRoot,
    target: MachineId,
    now: taovm_domain::Timestamp,
) -> Result<bool, ServiceError> {
    let machine = data_root.machine_dir(target).map_err(ServiceError::from)?;
    let dir = machine.join(CLONE_DIR);
    let path = dir.join(CLONE_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Ok(false),
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() => {
            return Ok(false);
        }
        Ok(_) => {}
    }
    let Ok(journal) = taovm_restore::fsx::read_json::<CloneJournal>(&path, 512 * 1024) else {
        return Ok(false);
    };
    if journal.validate(target).is_err() || journal.status.state != SnapshotCloneState::Running {
        return Ok(false);
    }
    let mut status = journal.status;
    status.state = SnapshotCloneState::Failed;
    status.updated_at = now;
    status.code = Some("TAOVM_SNAPSHOT_CLONE_INTERRUPTED".to_owned());
    status.message = Some("上次克隆在完成前退出；目标机器与已写出的内容保留".to_owned());
    status.hint =
        Some("检查目标机器现场后重新发起克隆；新克隆使用新的 UUID，不会覆盖这次现场".to_owned());
    taovm_restore::fsx::write_json_atomic(&path, &CloneJournal::new(status)).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法写回中断的克隆现场（{:?}）", error.code()),
        )
        .with_hint("保留现场；不要手工编辑 clone.json")
    })?;
    Ok(true)
}

/// 启动门禁：只有“没有克隆现场”或“现场已完成”才允许启动。
///
/// 不能只拦 `running`：发布安装状态后、完成标记写入前崩溃会留下 `failed` 现场；
/// 如果 failed 也放行，目标机器就绕过了“克隆未完整完成”的门禁。损坏/不可读的
/// 现场同样 fail closed。
pub(crate) fn clone_start_blocker(
    data_root: &taovm_infrastructure::DataRoot,
    target: MachineId,
) -> Result<Option<String>, ServiceError> {
    let machine = data_root.machine_dir(target).map_err(ServiceError::from)?;
    let path = machine.join(CLONE_DIR).join(CLONE_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Ok(Some(
                "克隆现场无法读取；保留现场并重新克隆，TaoVM 不会盲目启动".to_owned(),
            ));
        }
        Ok(metadata) if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() => {
            return Ok(Some("克隆现场不是普通文件；保留现场并重新克隆".to_owned()));
        }
        Ok(_) => {}
    }
    let Ok(journal) = taovm_restore::fsx::read_json::<CloneJournal>(&path, 512 * 1024) else {
        return Ok(Some("克隆现场无法解析；保留现场并重新克隆".to_owned()));
    };
    if journal.validate(target).is_err() {
        return Ok(Some(
            "克隆现场属于另一台机器或版本不兼容；保留现场并重新克隆".to_owned(),
        ));
    }
    match journal.status.state {
        SnapshotCloneState::Complete => Ok(None),
        state => Ok(Some(format!(
            "这台机器的克隆尚未完成（{}）；保留现场并重新克隆，TaoVM 不会启动半成品",
            state.label()
        ))),
    }
}
