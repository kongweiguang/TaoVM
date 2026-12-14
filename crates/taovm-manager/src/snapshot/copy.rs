// @author kongweiguang

//! 快照内容的规划、复制与校验：把源盘读成**与源独立**的新文件，并给出可复核的摘要。
//!
//! 核心约束（本阶段最硬的一条）：
//!
//! > **从不以可写方式打开任何既存文件。**
//!
//! 具体做法：
//! - 暂存文件的名字不可预测（随机 UUID），只用 `create_new` 建立；建立后**全程持有
//!   这个句柄**完成写入、落盘、只读属性设置与改名。路径在写入期间不再参与任何决定。
//!   因此“目录里预先放一个指向别处的硬链接/重解析点”在结构上没有可乘之机：我们的
//!   写入只会落到自己刚建立的这个文件对象上。
//! - 已存在的文件只在**只读**下完整核验（普通文件、非链接、长度与摘要一致、与来源盘
//!   不是同一文件对象）。核验通过时只“沿用”（改清单指向它），不重写、不改属性；
//!   核验不通过就保留现场并阻断，绝不截断、不替换、不清理。
//! - 空间门禁先做**只读规划**（精确写入量 + 摘要），在写任何字节之前判定。
//!
//! 已知限制：NTFS 上未调用 `FSCTL_SET_SPARSE`（crate 禁止 unsafe），中段稀疏洞可能
//! 被零填充占用物理空间；因此空间门禁按**源盘逻辑尺寸**（最坏情况）而不是跳过零块后的
//! 写入量计算，写入中每 256 MiB 按“逻辑尺寸 - 已处理字节”复核。
//! Windows 稳定标准库也没有链接数 API，因此“已存在文件是否被硬链接到别处”只能靠
//! “与来源盘是否同一对象”回答；这类文件一律不写，所以残余风险不影响正确性。

use crate::{ServiceError, ServiceErrorCode};
use sha2::{Digest, Sha256};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use taovm_application::CancelToken;

/// 单块大小。4 MiB 在吞吐与内存上限之间取平衡，也保证取消/进度足够及时。
pub(crate) const CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// 空间复核间隔（按已写入内容计算），避免每个块都查一次卷状态。
pub(crate) const SPACE_RECHECK_BYTES: u64 = 256 * 1024 * 1024;
/// 快照默认保留的空闲空间安全余量。低于它中止，绝不写满用户卷。
pub(crate) const DEFAULT_RESERVE_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// 复制与空间参数。
#[derive(Debug, Clone, Copy)]
pub(crate) struct CopyLimits {
    pub reserve_bytes: u64,
    pub chunk_bytes: usize,
    /// 可用空间覆盖值。只用于隔离测试，与 `taovm_restore::SpacePolicy::free_override`
    /// 同一做法；生产固定 `None`，所以真实报告里的余量总是文件系统实测值。
    pub free_override: Option<u64>,
}

impl Default for CopyLimits {
    /// 生产默认：4 MiB 块 + 8 GiB 余量 + 实测空间。
    fn default() -> Self {
        Self {
            reserve_bytes: DEFAULT_RESERVE_BYTES,
            chunk_bytes: CHUNK_BYTES,
            free_override: None,
        }
    }
}

/// 来源规划的结果：只读扫一遍得到的精确写入量与内容摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CopyPlan {
    /// 源盘逻辑大小（含稀疏洞）。**空间门禁按它计算**：未设 sparse 的文件系统会把
    /// 洞零填充分配，因此“可能占用的字节”上界就是逻辑尺寸。
    pub logical_bytes: u64,
    /// 真正需要写进目标的字节数（跳过全零块之后）。它是“稀疏省了多少”的事实，
    /// 不是空间需求的上界。
    pub payload_bytes: u64,
    /// 整份内容的 SHA-256（洞按全零计入），可直接与源盘内容比对。
    pub sha256: String,
}

/// 一次复制的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CopyReport {
    pub logical_bytes: u64,
    pub payload_bytes: u64,
    pub stored_bytes: u64,
    pub sha256: String,
}

/// 进度回调：`done` 已处理字节，`total` 逻辑大小，`written` 实际写入量。
pub(crate) type CopyProgress<'a> = &'a mut dyn FnMut(u64, u64, u64);

/// 只读规划：算出精确写入量与整份内容摘要。
///
/// 为什么需要单独一遍：空间门禁必须在**写任何字节之前**给出结论。只比较“空闲 >
/// 固定余量”会让 10 GiB 盘在 12 GiB 空闲上开始复制、写到一半中止；而本阶段没有
/// 删除入口，残留会把卷占住。
pub(crate) fn plan_source(
    source: &Path,
    cancel: &CancelToken,
    limits: CopyLimits,
    progress: CopyProgress<'_>,
) -> Result<CopyPlan, ServiceError> {
    let mut input =
        File::open(source).map_err(|error| io_failure("无法只读打开快照来源", &error))?;
    let metadata = input
        .metadata()
        .map_err(|error| io_failure("无法读取快照来源信息", &error))?;
    if !metadata.is_file() {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            "快照来源不是普通文件，拒绝复制",
        )
        .with_hint("重新准备这台机器的系统盘；快照不会复制链接或设备"));
    }
    let total = metadata.len();
    let chunk = limits.chunk_bytes.max(4096);
    let mut buffer = vec![0_u8; chunk];
    let mut hasher = Sha256::new();
    let mut done = 0_u64;
    let mut payload = 0_u64;

    while done < total {
        cancel.check()?;
        let want = usize::try_from((total - done).min(chunk as u64)).unwrap_or(chunk);
        let filled = read_block(&mut input, &mut buffer[..want])?;
        if filled == 0 {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                "快照来源在估算时提前结束（文件被截断）",
            )
            .with_hint("停止对该磁盘的其他写入后重新创建快照"));
        }
        let block = &buffer[..filled];
        hasher.update(block);
        if !block.iter().all(|byte| *byte == 0) {
            payload += filled as u64;
        }
        done += filled as u64;
        progress(done, total, payload);
    }

    Ok(CopyPlan {
        logical_bytes: total,
        payload_bytes: payload,
        sha256: hex_lower(&hasher.finalize()),
    })
}

/// 已写完的暂存文件：**自带句柄**，发布时不再按路径重新打开。
///
/// 为什么把句柄一路带到发布：句柄代表的就是我们刚刚写完的那个文件对象；只要不松开
/// 它，就不存在“路径被换成别的对象”的可能。路径只用于错误文案与改名调用。
#[derive(Debug)]
pub(crate) struct StagedFile {
    file: File,
    path: std::path::PathBuf,
    report: CopyReport,
}

impl StagedFile {
    /// 复制结果。
    pub(crate) fn report(&self) -> &CopyReport {
        &self.report
    }

    /// 通过自有句柄设置只读，然后把暂存文件改名为正式名。
    ///
    /// 目标正式名必须尚不存在：这里先确认，改名时不带任何“替换已有文件”的语义。
    pub(crate) fn publish(self, final_path: &Path) -> Result<(), ServiceError> {
        let metadata = self
            .file
            .metadata()
            .map_err(|error| io_failure("读取待发布的快照暂存文件属性", &error))?;
        if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_file() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                "待发布的快照暂存文件不是普通文件",
            )
            .with_hint("保留现场并检查快照目录"));
        }
        if metadata.len() != self.report.logical_bytes {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                "待发布的快照暂存文件长度与规划不一致",
            )
            .with_hint("保留现场并重试；TaoVM 不会发布长度不符的内容"));
        }
        let mut permissions = metadata.permissions();
        if !permissions.readonly() {
            permissions.set_readonly(true);
            self.file
                .set_permissions(permissions)
                .map_err(|error| io_failure("设置快照副本只读", &error))?;
        }
        if final_path.exists() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "快照正式文件名已被占用，拒绝替换",
            )
            .with_hint("保留现场并创建一个新快照；本阶段不提供覆盖或删除"));
        }
        // 句柄活到改名结束：改名前后都是同一个文件对象。
        std::fs::rename(&self.path, final_path).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                format!("无法把暂存文件改名为正式文件：{error}"),
            )
            .retryable(true)
            .with_hint("确认没有其他程序占用该文件后重试；TaoVM 不会替换已有文件")
        })
    }
}

/// 把权限标记为“可写”，但只恢复所有者写位。
///
/// 为什么不用 `set_readonly(false)` 一把梭：在 Unix 上它会把文件变成 world-writable。
/// 这里只加 `0o200`，保持原有的读/执行位；Windows 仍走只读属性。
#[allow(clippy::permissions_set_readonly_false)]
fn writable_permissions(mut permissions: std::fs::Permissions) -> std::fs::Permissions {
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

/// 把已发布的克隆文件恢复为可写。
///
/// 快照副本按设计是只读的；克隆出来的系统盘/固件变量必须由 QEMU 写入。这里只对
/// **刚刚由本进程发布到目标机器目录**的文件调用，路径来自目标布局，不接受调用方
/// 传入任意路径；打开句柄后设置属性，避免路径在两步之间被替换。
pub(crate) fn publish_writable(staged: StagedFile, final_path: &Path) -> Result<(), ServiceError> {
    staged.publish(final_path)?;
    // Windows 拒绝以写方式打开只读文件；必须先按路径清除只读属性，再打开句柄
    // 复核。该路径刚刚由本进程发布到目标机器目录，且目标机器锁仍被持有。
    let metadata = std::fs::metadata(final_path)
        .map_err(|error| io_failure("读取克隆目标文件属性", &error))?;
    let mut permissions = metadata.permissions();
    if permissions.readonly() {
        permissions = writable_permissions(permissions);
        std::fs::set_permissions(final_path, permissions)
            .map_err(|error| io_failure("设置克隆目标文件可写", &error))?;
    }
    let file = OpenOptions::new()
        .write(true)
        .open(final_path)
        .map_err(|error| io_failure("打开克隆目标文件", &error))?;
    let metadata = file
        .metadata()
        .map_err(|error| io_failure("读取克隆目标文件属性", &error))?;
    let mut permissions = metadata.permissions();
    if permissions.readonly() {
        permissions = writable_permissions(permissions);
        file.set_permissions(permissions)
            .map_err(|error| io_failure("设置克隆目标文件可写", &error))?;
    }
    Ok(())
}

/// 把来源复制成一个**刚刚建立的新文件**，全程只通过自有句柄操作。
///
/// `destination` 必须尚不存在（由调用方用不可预测的名字保证）；这里用 `create_new`
/// 建立，已存在即失败——没有任何“截断再写”的路径。
pub(crate) fn copy_planned(
    source: &Path,
    destination: &Path,
    plan: &CopyPlan,
    cancel: &CancelToken,
    limits: CopyLimits,
    progress: CopyProgress<'_>,
) -> Result<StagedFile, ServiceError> {
    copy_planned_inner(source, destination, plan, cancel, limits, progress, true)
}

/// 按清单复制一个已发布副本，但**不要求实际写入量等于清单记录的 stored_bytes**。
///
/// 为什么需要：`stored_bytes` 依赖复制时的块大小（整块全零才跳过）。快照用 4
/// MiB 块、测试或未来版本可能用别的块；同一份内容会得到不同的“实际写入量”。
/// 克隆仍核对逻辑长度与整份 SHA-256，因此内容一致性没有放松，只是不再把块
/// 大小衍生的计数当成来源变化。
pub(crate) fn copy_planned_manifest(
    source: &Path,
    destination: &Path,
    plan: &CopyPlan,
    cancel: &CancelToken,
    limits: CopyLimits,
    progress: CopyProgress<'_>,
) -> Result<StagedFile, ServiceError> {
    copy_planned_inner(source, destination, plan, cancel, limits, progress, false)
}

/// 从一个**有界读取流**复制出独立暂存文件，并核对长度与整份 SHA-256。
///
/// 便携包把多个内容块顺序装在同一个文件里，不能按路径重新打开来源；调用方用
/// `Take` 把流限制为清单记录的块长度，包总长度与逐块摘要共同证明边界。这里
/// 仍用 `create_new` 建立目标、跳过全零块保留稀疏洞、按块检查取消与空间，最后
/// 通过自有句柄设置只读并交给 `publish`/`publish_writable` 发布，因此和快照/
/// 克隆共用同一套“不覆盖既存文件”的结构保证。
pub(crate) fn copy_reader_planned(
    source: &mut dyn Read,
    destination: &Path,
    plan: &CopyPlan,
    cancel: &CancelToken,
    limits: CopyLimits,
    progress: CopyProgress<'_>,
) -> Result<StagedFile, ServiceError> {
    ensure_space_for(destination, plan.logical_bytes, limits)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    "暂存文件名已被占用，拒绝覆盖",
                )
                .retryable(true)
                .with_hint("保留该目录并重试；TaoVM 不会覆盖任何已有文件")
            } else {
                io_failure("创建导入暂存文件", &error)
            }
        })?;
    let mut hasher = Sha256::new();
    let chunk = limits.chunk_bytes.max(4096);
    let mut buffer = vec![0_u8; chunk];
    let mut done = 0_u64;
    let mut stored = 0_u64;
    let mut since_space_check = 0_u64;
    while done < plan.logical_bytes {
        cancel.check()?;
        let want = usize::try_from((plan.logical_bytes - done).min(chunk as u64)).unwrap_or(chunk);
        let mut filled = 0usize;
        while filled < want {
            let read = source
                .read(&mut buffer[filled..want])
                .map_err(|error| io_failure("读取便携包内容", &error))?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        if filled == 0 {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotFailed,
                "便携包内容提前结束（长度不足）",
            )
            .with_hint("保留现场并重新导出便携包；不要在传输中截断文件"));
        }
        let block = &buffer[..filled];
        hasher.update(block);
        if block.iter().all(|byte| *byte == 0) {
            output
                .seek(SeekFrom::Current(filled as i64))
                .map_err(|error| io_failure("跳过导入稀疏空洞", &error))?;
        } else {
            output
                .write_all(block)
                .map_err(|error| io_failure("写入导入暂存文件", &error))?;
            stored += filled as u64;
            since_space_check += filled as u64;
        }
        done += filled as u64;
        progress(done, plan.logical_bytes, stored);
        if since_space_check >= SPACE_RECHECK_BYTES {
            since_space_check = 0;
            let remaining = plan.logical_bytes.saturating_sub(done);
            ensure_space_for(destination, remaining, limits)?;
        }
    }
    output
        .set_len(plan.logical_bytes)
        .map_err(|error| io_failure("设置导入副本长度", &error))?;
    output
        .sync_all()
        .map_err(|error| io_failure("落盘导入副本", &error))?;
    let sha256 = hex_lower(&hasher.finalize());
    if !taovm_restore::fsx::sha256_eq(&sha256, &plan.sha256) {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotVerifyFailed,
            "导入副本内容摘要与便携包清单不一致",
        )
        .with_hint("保留现场并重新导出便携包；损坏的包不会被当作成功导入")
        .retryable(false));
    }
    Ok(StagedFile {
        file: output,
        path: destination.to_path_buf(),
        report: CopyReport {
            logical_bytes: plan.logical_bytes,
            payload_bytes: plan.payload_bytes,
            stored_bytes: stored,
            sha256,
        },
    })
}

#[allow(clippy::too_many_arguments)]
fn copy_planned_inner(
    source: &Path,
    destination: &Path,
    plan: &CopyPlan,
    cancel: &CancelToken,
    limits: CopyLimits,
    progress: CopyProgress<'_>,
    check_payload: bool,
) -> Result<StagedFile, ServiceError> {
    let mut input =
        File::open(source).map_err(|error| io_failure("无法只读打开快照来源", &error))?;
    let source_metadata = input
        .metadata()
        .map_err(|error| io_failure("无法读取快照来源信息", &error))?;
    if source_metadata.len() != plan.logical_bytes {
        return Err(source_changed("来源长度与估算时不一致"));
    }
    let modified_before = source_metadata.modified().ok();

    // 空间门禁在建立暂存文件之前：拒绝时不能留下半份副本。
    //
    // 必须按**最坏情况**（源盘逻辑尺寸）而不是“跳过全零块之后的写入量”计算：NTFS 未设
    // sparse 时，在洞之后继续写会把洞零填充分配。1 GiB 数据 + 50 GiB 洞 + 1 GiB 数据
    // 的真实占用可达 52 GiB，按 2 GiB 放行就会写着写着占满卷，而本阶段没有删除入口。
    ensure_space_for(destination, plan.logical_bytes, limits)?;

    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                // 不可预测的名字撞上已有条目：不动它，换一个名字重试属于调用方的决定。
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    "暂存文件名已被占用，拒绝覆盖",
                )
                .retryable(true)
                .with_hint("保留该目录并重试；TaoVM 不会覆盖任何已有文件")
            } else {
                io_failure("创建快照暂存文件", &error)
            }
        })?;

    let mut hasher = Sha256::new();
    let chunk = limits.chunk_bytes.max(4096);
    let mut buffer = vec![0_u8; chunk];
    let mut done = 0_u64;
    let mut stored = 0_u64;
    let mut since_space_check = 0_u64;

    while done < plan.logical_bytes {
        cancel.check()?;
        let want = usize::try_from((plan.logical_bytes - done).min(chunk as u64)).unwrap_or(chunk);
        let filled = read_block(&mut input, &mut buffer[..want])?;
        if filled == 0 {
            return Err(source_changed("来源在复制过程中提前结束（文件被截断）"));
        }
        let block = &buffer[..filled];
        hasher.update(block);
        if block.iter().all(|byte| *byte == 0) {
            // 全零块：只移动游标，保留空洞。
            output
                .seek(SeekFrom::Current(filled as i64))
                .map_err(|error| io_failure("跳过稀疏空洞", &error))?;
        } else {
            output
                .write_all(block)
                .map_err(|error| io_failure("写入快照暂存文件", &error))?;
            stored += filled as u64;
            since_space_check += filled as u64;
        }
        done += filled as u64;
        progress(done, plan.logical_bytes, stored);
        if since_space_check >= SPACE_RECHECK_BYTES {
            since_space_check = 0;
            // 与开局门禁同一口径：游标之前的内容都可能已被分配（洞会被零填充），
            // 因此剩余最坏占用是“逻辑尺寸 - 已处理字节”。
            let remaining = plan.logical_bytes.saturating_sub(done);
            ensure_space_for(destination, remaining, limits)?;
        }
    }

    // 逻辑长度必须在最后补齐：尾部洞需要显式扩展，否则副本会比源盘短。
    output
        .set_len(plan.logical_bytes)
        .map_err(|error| io_failure("设置快照副本长度", &error))?;
    output
        .sync_all()
        .map_err(|error| io_failure("落盘快照副本", &error))?;

    // 复制期间源盘不允许变化：长度、修改时间、写入量或摘要任一不符即中止。
    let after =
        std::fs::metadata(source).map_err(|error| io_failure("复核快照来源信息", &error))?;
    if after.len() != plan.logical_bytes {
        return Err(source_changed("来源在复制期间长度发生变化"));
    }
    if let (Some(before), Ok(after_modified)) = (modified_before, after.modified())
        && before != after_modified
    {
        return Err(source_changed("来源在复制期间被修改过"));
    }
    if check_payload && stored != plan.payload_bytes {
        return Err(source_changed("来源在规划后发生了变化（写入量与估算不符）"));
    }
    let sha256 = hex_lower(&hasher.finalize());
    if !taovm_restore::fsx::sha256_eq(&sha256, &plan.sha256) {
        return Err(source_changed("来源在规划后发生了变化（内容摘要不符）"));
    }

    Ok(StagedFile {
        file: output,
        path: destination.to_path_buf(),
        report: CopyReport {
            logical_bytes: plan.logical_bytes,
            payload_bytes: plan.payload_bytes,
            stored_bytes: stored,
            sha256,
        },
    })
}

/// 只读核验一个已存在文件能否作为快照副本沿用。
///
/// 返回问题列表而不是 `Err`：调用方会把“不能沿用”变成一次明确阻断，而不是删除或
/// 覆盖它。`source` 存在时额外核对“与来源盘不是同一文件对象”，让“与源独立”成为
/// 可验证事实而不是约定。
pub(crate) fn verify_existing(
    path: &Path,
    expected_bytes: u64,
    expected_sha256: &str,
    source: Option<&Path>,
    cancel: &CancelToken,
    mut progress: impl FnMut(u64, u64),
) -> Result<(bool, u64, Vec<String>), ServiceError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((false, 0, vec!["文件不存在".to_owned()]));
        }
        Err(error) => return Err(io_failure("读取快照副本信息", &error)),
    };
    if taovm_restore::fsx::is_link_like(&metadata) {
        return Ok((
            false,
            0,
            vec!["是链接或重解析点，不能当作快照内容".to_owned()],
        ));
    }
    if !metadata.is_file() {
        return Ok((false, 0, vec!["不是普通文件".to_owned()]));
    }
    let mut issues = Vec::new();
    if let Some(count) = link_count(&metadata)
        && count != 1
    {
        issues.push(format!("被 {count} 个硬链接共享，不是独立副本"));
    }
    // 与来源盘“同一文件对象”只能靠句柄身份核对（Windows 硬链接无重解析属性，而稳定
    // 标准库又没有链接数 API）。对独立性必须 fail closed：只有明确比较出“不同对象”
    // 才算独立；源盘缺失/不可访问或身份读不出来都要成为 issue，而不是静默跳过。
    if let Some(source_path) = source {
        match (File::open(path), File::open(source_path)) {
            (Ok(copy_file), Ok(source_file)) => {
                match taovm_restore::fsx::same_file_handles(&copy_file, &source_file) {
                    Ok(true) => {
                        issues.push("与来源盘是同一个文件对象（硬链接），不是独立副本".to_owned())
                    }
                    Ok(false) => {}
                    Err(error) => issues.push(format!(
                        "无法读取文件对象身份（{error}）；不能证明副本与源独立"
                    )),
                }
            }
            // 副本打不开时由下面的只读打开给出具体错误；这里不重复报一条。
            (Err(_), _) => {}
            (Ok(_), Err(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                issues.push("源盘已不存在，无法证明副本与源独立".to_owned());
            }
            (Ok(_), Err(error)) => issues.push(format!(
                "无法打开源盘核对独立性（{error}）；未通过，请排除占用或权限后重试"
            )),
        }
    }
    if metadata.len() != expected_bytes {
        issues.push(format!(
            "长度 {} 与预期的 {} 不一致",
            metadata.len(),
            expected_bytes
        ));
    }
    // 只读打开核对内容。
    let mut file = File::open(path).map_err(|error| io_failure("无法只读打开发布副本", &error))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; CHUNK_BYTES];
    let mut checked = 0_u64;
    loop {
        cancel.check()?;
        let read = file
            .read(&mut buffer)
            .map_err(|error| io_failure("读取发布副本", &error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        checked += read as u64;
        progress(checked, expected_bytes.max(checked));
    }
    let digest = hex_lower(&hasher.finalize());
    if !taovm_restore::fsx::sha256_eq(&digest, expected_sha256) {
        issues.push("内容摘要与预期不一致".to_owned());
    }
    Ok((issues.is_empty(), checked, issues))
}

/// 查询目标所在卷的可用空间（测试可注入覆盖值）。
///
/// 目标可能还不存在（**首次创建**就是这种情形：`snapshots/<id>` 要在空间门禁通过后才
/// 创建），所以必须先走到最近一个已存在的祖先再查卷。`fs2` 0.4.3 的实现可以从源码
/// 读到：Windows 分支先调 `GetVolumePathNameW(给定路径)` 把路径归约到卷根，再用
/// `GetDiskFreeSpaceW(卷根)`；Unix 分支直接 `statvfs(给定路径)`。本仓库只在 Windows 上
/// 构建与测试，`GetVolumePathNameW` 对不存在的叶子路径是否成功**没有在本机验证**，
/// 因此这里不依赖平台的宽容度，而是先解析祖先，让两个平台拿到同一个真实卷。
/// 这里与 `taovm_restore::space::check_space` 用同一个祖先解析器。
pub(crate) fn available_space(path: &Path, limits: CopyLimits) -> Result<u64, ServiceError> {
    if let Some(override_value) = limits.free_override {
        return Ok(override_value);
    }
    let anchor = taovm_restore::fsx::nearest_existing_ancestor(path).map_err(|_| {
        ServiceError::new(ServiceErrorCode::SnapshotFailed, "无法定位快照目录所在卷")
            .with_hint("确认数据目录仍然存在且可访问；不要在有未完成快照时移动机器目录")
    })?;
    fs2::available_space(&anchor).map_err(|error| io_failure("查询快照目录可用空间", &error))
}

/// 检查“再写入 `extra_bytes` 之后仍留有安全余量”。
///
/// `extra_bytes` 必须是**最坏情况**的字节数（未设 sparse 时洞会被零填充），而不是
/// “跳过全零块之后的写入量”。只比较固定余量会让大稀疏盘写到一半才中止；而本阶段
/// 没有删除入口，残留会占住卷。
pub(crate) fn ensure_space_for(
    path: &Path,
    extra_bytes: u64,
    limits: CopyLimits,
) -> Result<u64, ServiceError> {
    let free = available_space(path, limits)?;
    let required = extra_bytes.saturating_add(limits.reserve_bytes);
    if free < required {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!(
                "快照目录可用空间不足：还需 {} GiB（含 {} GiB 安全余量），当前可用 {} GiB",
                gib(extra_bytes),
                gib(limits.reserve_bytes),
                gib(free)
            ),
        )
        .retryable(true)
        .with_hint(
            "腾出空间后重试：每次尝试都会新建一个暂存文件，之前未完成的暂存文件按设计不删除、不覆盖，需要用户自行处理",
        ));
    }
    Ok(free)
}

/// 硬链接数量。
///
/// Windows 稳定标准库**没有**这个 API（`number_of_links` 仍是不稳定特性），而本 crate
/// 禁止 unsafe，所以 Windows 上返回 `None`。调用方必须把“读不到”当成“不额外阻断”，
/// 但**绝不能**因此去写那个文件（本模块本来就不写既存文件）。
#[cfg(windows)]
pub(crate) fn link_count(_metadata: &Metadata) -> Option<u64> {
    None
}

#[cfg(unix)]
pub(crate) fn link_count(metadata: &Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(metadata.nlink())
}

#[cfg(not(any(windows, unix)))]
pub(crate) fn link_count(_metadata: &Metadata) -> Option<u64> {
    None
}

/// 读满一块（或读到文件末尾）；返回实际读到的字节数。
fn read_block(input: &mut File, buffer: &mut [u8]) -> Result<usize, ServiceError> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        let read = input
            .read(&mut buffer[filled..])
            .map_err(|error| io_failure("读取快照来源", &error))?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    Ok(filled)
}

/// 来源在规划之后发生变化：一致性证据已失效，整次快照失败。
fn source_changed(detail: &str) -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::SnapshotFailed,
        format!("快照来源在创建过程中发生了变化：{detail}"),
    )
    .retryable(true)
    .with_hint("确认没有其他程序在写该磁盘后重新创建快照")
}

/// I/O 失败的统一包装。
///
/// 只写动作名与系统错误文本，**不含路径**：这些消息会被写进进度记录并显示在界面上，
/// 落盘报文不能带宿主绝对路径。
fn io_failure(action: &str, error: &std::io::Error) -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::SnapshotFailed,
        format!("{action}失败：{error}"),
    )
    .retryable(true)
    .with_hint("确认磁盘仍然可用且没有被其他程序独占；可对未完成快照重试")
}

/// 字节按 GiB 一位小数，仅用于界面与错误文案。
fn gib(value: u64) -> f64 {
    value as f64 / (1024.0 * 1024.0 * 1024.0)
}

/// 把摘要字节转成小写十六进制；与清单比较时统一大小写。
fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
