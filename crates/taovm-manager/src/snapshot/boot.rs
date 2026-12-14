// @author kongweiguang

//! 引导卷目录的只读规划、独立复制与核验。
//!
//! 为什么需要单独一层：QEMU 的 `--boot-volume` 是一个真实目录，不是单个文件。
//! 快照如果只复制系统盘，克隆出来的新机器就缺少引导链，启动阶段只能失败。这里把
//! 目录展开成**有界、排序、逐文件摘要**的清单，再用与系统盘相同的
//! `create_new + 复制 + 自检 + 不替换发布` 路径复制每个文件。
//!
//! 安全边界与 `copy.rs` 一致：源目录只读；目标文件只用不可预测名字 `create_new`；
//! 已存在文件只读核验，核验通过才沿用；链接/重解析点、非普通文件、路径逃逸、
//! 超出文件数/字节上限一律阻断，不删除、不覆盖、不递归清理。

use super::copy::{self, CopyLimits, CopyPlan};
use super::manifest::{DirectoryCopy, FileCopy, MAX_BOOT_BYTES, MAX_BOOT_FILES};
use crate::{ServiceError, ServiceErrorCode};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use taovm_application::CancelToken;

/// 目录树深度上限。引导卷是小型 FAT 风格目录，过深的层级只可能是构造错误或攻击。
const MAX_DEPTH: usize = 32;

/// 一次目录规划的结果。
#[derive(Debug, Clone)]
pub(crate) struct BootPlan {
    pub files: Vec<PlannedFile>,
    pub directories: Vec<String>,
    pub total_bytes: u64,
    pub sha256: String,
}

/// 单个文件的规划事实。
#[derive(Debug, Clone)]
pub(crate) struct PlannedFile {
    pub relative: String,
    pub plan: CopyPlan,
}

impl BootPlan {
    /// 转成清单里的目录副本事实。
    pub(crate) fn to_manifest(&self, name: &str) -> DirectoryCopy {
        DirectoryCopy {
            name: name.to_owned(),
            bytes: self.total_bytes,
            sha256: self.sha256.clone(),
            files: self
                .files
                .iter()
                .map(|file| FileCopy {
                    name: file.relative.clone(),
                    bytes: file.plan.logical_bytes,
                    stored_bytes: file.plan.payload_bytes,
                    sha256: file.plan.sha256.clone(),
                })
                .collect(),
            directories: self.directories.clone(),
        }
    }

    /// 由清单恢复规划事实；用于克隆时按清单复制而不重新相信目录内容。
    ///
    /// 这里只构造 `CopyPlan`：复制函数仍会重新读取源文件并比对摘要，因此清单被
    /// 手改不会让错误内容通过。
    pub(crate) fn from_manifest(copy: &DirectoryCopy) -> Result<Self, ServiceError> {
        if copy.name != "installed-boot" {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "清单里的引导卷目录名不是 installed-boot",
            )
            .with_hint("保留快照并创建一个新快照；不要手工编辑清单"));
        }
        if copy.files.len() > MAX_BOOT_FILES || copy.bytes > MAX_BOOT_BYTES {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "清单里的引导卷超出文件数或字节上限",
            )
            .with_hint("保留快照并创建一个新快照；不要手工编辑清单"));
        }
        let mut files = Vec::with_capacity(copy.files.len());
        for file in &copy.files {
            files.push(PlannedFile {
                relative: file.name.clone(),
                plan: CopyPlan {
                    logical_bytes: file.bytes,
                    payload_bytes: file.stored_bytes,
                    sha256: file.sha256.clone(),
                },
            });
        }
        Ok(Self {
            files,
            directories: copy.directories.clone(),
            total_bytes: copy.bytes,
            sha256: copy.sha256.clone(),
        })
    }
}

/// 只读规划一个引导卷目录。
///
/// `progress` 只在逐文件哈希时报告 `(已哈希字节, 总字节)`；总量未知时第二阶段
/// 仍按文件大小累加，不做时间插值。
pub(crate) fn plan_directory(
    root: &Path,
    cancel: &CancelToken,
    limits: CopyLimits,
    mut progress: impl FnMut(u64, u64),
) -> Result<BootPlan, ServiceError> {
    let metadata = std::fs::symlink_metadata(root)
        .map_err(|error| io_failure("读取引导卷目录信息", &error))?;
    if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "引导卷不是真实目录；拒绝从链接或普通文件复制",
        )
        .with_hint("保留现场并回到安装页核对引导卷；TaoVM 不会穿过链接读取"));
    }

    let mut files = Vec::new();
    let mut directories = Vec::new();
    let mut entries = BTreeSet::new();
    walk(
        root,
        root,
        0,
        cancel,
        &mut files,
        &mut directories,
        &mut entries,
    )?;
    files.sort_by(|left, right| left.relative.cmp(&right.relative));
    directories.sort();
    if files.len() > MAX_BOOT_FILES {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!(
                "引导卷包含 {} 个文件，超过本阶段上限 {MAX_BOOT_FILES}",
                files.len()
            ),
        )
        .with_hint("保留现场；不要用整块用户目录冒充引导卷"));
    }

    let total: u64 = files.iter().map(|file| file.plan_source_len()).sum::<u64>();
    if total > MAX_BOOT_BYTES {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("引导卷总字节 {total} 超过上限 {MAX_BOOT_BYTES}"),
        )
        .with_hint("保留现场；不要用整块用户目录冒充引导卷"));
    }

    let mut done = 0_u64;
    let mut planned = Vec::with_capacity(files.len());
    for entry in files {
        cancel.check()?;
        let plan = copy::plan_source(&entry.absolute, cancel, limits, &mut |file_done, _, _| {
            progress(done.saturating_add(file_done), total);
        })?;
        if plan.logical_bytes != entry.bytes {
            return Err(source_changed("引导卷文件在规划期间长度发生变化"));
        }
        done = done.saturating_add(plan.logical_bytes);
        progress(done, total);
        planned.push(PlannedFile {
            relative: entry.relative,
            plan,
        });
    }

    let sha256 = directory_digest(&planned);
    Ok(BootPlan {
        files: planned,
        directories,
        total_bytes: done,
        sha256,
    })
}

/// 已规划文件在规划阶段的大小；`walk` 只做元数据，不哈希内容。
struct WalkedFile {
    relative: String,
    absolute: PathBuf,
    bytes: u64,
}

impl WalkedFile {
    /// 规划前已知的字节数；用于在哈希前做总量上限判定。
    fn plan_source_len(&self) -> u64 {
        self.bytes
    }
}

/// 递归收集目录/文件，**不跟随链接**，并拒绝路径逃逸。
fn walk(
    root: &Path,
    directory: &Path,
    depth: usize,
    cancel: &CancelToken,
    files: &mut Vec<WalkedFile>,
    directories: &mut Vec<String>,
    seen: &mut BTreeSet<String>,
) -> Result<(), ServiceError> {
    cancel.check()?;
    if depth > MAX_DEPTH {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "引导卷目录层级过深；拒绝继续遍历",
        )
        .with_hint("保留现场并核对引导卷；TaoVM 不会递归清理未知目录"));
    }
    let mut entries = Vec::new();
    for entry in
        std::fs::read_dir(directory).map_err(|error| io_failure("读取引导卷目录", &error))?
    {
        let entry = entry.map_err(|error| io_failure("读取引导卷目录项", &error))?;
        entries.push(entry);
    }
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        cancel.check()?;
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|error| io_failure("读取引导卷目录项信息", &error))?;
        if taovm_restore::fsx::is_link_like(&metadata) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "引导卷包含链接或重解析点；拒绝复制",
            )
            .with_hint("保留现场并核对引导卷；TaoVM 不会穿过链接写入或读取"));
        }
        let relative = relative_name(root, &path)?;
        if !seen.insert(relative.clone()) {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "引导卷目录里出现重复的相对路径",
            )
            .with_hint("保留现场；不要手工拼接目录内容"));
        }
        if metadata.is_dir() {
            directories.push(relative);
            walk(root, &path, depth + 1, cancel, files, directories, seen)?;
        } else if metadata.is_file() {
            files.push(WalkedFile {
                relative,
                absolute: path,
                bytes: metadata.len(),
            });
        } else {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "引导卷包含非普通文件；拒绝复制",
            )
            .with_hint("保留现场；TaoVM 只复制普通文件与真实目录"));
        }
    }
    Ok(())
}

/// 把规划好的目录复制成 `destination` 下的独立文件。
///
/// 目标可以不存在（克隆）或已由一次未完成快照建立（重试）。已存在文件必须能
/// 通过只读核验才沿用；否则阻断并保留现场。
pub(crate) fn copy_directory(
    source_root: &Path,
    destination_root: &Path,
    plan: &BootPlan,
    cancel: &CancelToken,
    limits: CopyLimits,
    mut progress: impl FnMut(u64, u64, u64),
) -> Result<(), ServiceError> {
    ensure_directory(destination_root)?;
    for directory in &plan.directories {
        ensure_directory(&destination_root.join(relative_path(directory)?))?;
    }
    let total = plan.total_bytes;
    let mut done = 0_u64;
    let mut written = 0_u64;
    for file in &plan.files {
        cancel.check()?;
        let source = source_root.join(relative_path(&file.relative)?);
        let destination = destination_root.join(relative_path(&file.relative)?);
        let parent = destination.parent().ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::SnapshotBlocked,
                "引导卷目标文件没有父目录",
            )
            .with_hint("保留现场并创建一个新快照；不要手工编辑清单")
        })?;
        ensure_directory(parent)?;
        if destination.exists() {
            let (ok, checked, issues) = copy::verify_existing(
                &destination,
                file.plan.logical_bytes,
                &file.plan.sha256,
                Some(&source),
                cancel,
                |checked, _| progress(done.saturating_add(checked), total, written),
            )?;
            if !ok || !issues.is_empty() {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    format!(
                        "引导卷目标文件已存在但不能证明是同一份副本：{}",
                        issues.join("；")
                    ),
                )
                .with_hint("保留现场；TaoVM 不会覆盖或删除已有文件"));
            }
            done = done.saturating_add(checked);
            written = written.saturating_add(file.plan.payload_bytes);
            progress(done, total, written);
            continue;
        }
        let staging = parent.join(format!(
            "{}{}.part",
            super::manifest::STAGING_PREFIX,
            super::manifest::new_token()
        ));
        let staged = copy::copy_planned_manifest(
            &source,
            &staging,
            &file.plan,
            cancel,
            limits,
            &mut |file_done, _, file_written| {
                progress(
                    done.saturating_add(file_done),
                    total,
                    written.saturating_add(file_written),
                );
            },
        )?;
        let (ok, _checked, issues) = copy::verify_existing(
            &staging,
            file.plan.logical_bytes,
            &file.plan.sha256,
            Some(&source),
            cancel,
            |checked, _| progress(done.saturating_add(checked), total, written),
        )?;
        if !ok || !issues.is_empty() {
            return Err(ServiceError::new(
                ServiceErrorCode::SnapshotVerifyFailed,
                format!("引导卷副本自检未通过：{}", issues.join("；")),
            )
            .with_hint("保留现场并创建一个新快照；若重复失败请检查磁盘"));
        }
        staged.publish(&destination)?;
        done = done.saturating_add(file.plan.logical_bytes);
        written = written.saturating_add(file.plan.payload_bytes);
        progress(done, total, written);
    }
    Ok(())
}

/// 核验一个已存在的引导卷目录。
///
/// 返回问题列表而不是 `Err`：调用方会把“不能克隆”变成一条可操作阻断，而不是
/// 删除或重建目录。
pub(crate) fn verify_directory(
    root: &Path,
    copy: &DirectoryCopy,
    cancel: &CancelToken,
) -> Result<(bool, u64, Vec<String>), ServiceError> {
    let metadata = match std::fs::symlink_metadata(root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((false, 0, vec!["引导卷目录不存在".to_owned()]));
        }
        Err(error) => return Err(io_failure("读取引导卷目录信息", &error)),
    };
    if taovm_restore::fsx::is_link_like(&metadata) || !metadata.is_dir() {
        return Ok((false, 0, vec!["引导卷不是真实目录".to_owned()]));
    }
    let mut issues = Vec::new();
    let mut checked = 0_u64;
    let expected: BTreeSet<&str> = copy.files.iter().map(|file| file.name.as_str()).collect();
    for directory in &copy.directories {
        let path = root.join(relative_path(directory)?);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if !taovm_restore::fsx::is_link_like(&metadata) && metadata.is_dir() => {}
            Ok(_) => issues.push(format!("引导卷目录项 `{directory}` 不是真实目录")),
            Err(_) => issues.push(format!("引导卷缺少目录 `{directory}`")),
        }
    }
    for file in &copy.files {
        let path = root.join(relative_path(&file.name)?);
        let (ok, file_checked, file_issues) =
            copy::verify_existing(&path, file.bytes, &file.sha256, None, cancel, |done, _| {
                checked = checked.saturating_add(done)
            })?;
        if !ok {
            issues.extend(
                file_issues
                    .into_iter()
                    .map(|issue| format!("引导卷文件 `{}`：{issue}", file.name)),
            );
        }
        checked = checked.saturating_add(file_checked);
    }
    // 多出来的条目不是快照内容，也不能被忽略：它可能意味着有人把手改过的文件
    // 放进目录，克隆会把它带进新机器。报告而不删除。
    let mut unexpected = Vec::new();
    collect_unexpected(root, root, 0, &expected, &mut unexpected)?;
    for path in unexpected {
        issues.push(format!("引导卷包含清单之外的文件 `{path}`"));
    }
    Ok((issues.is_empty(), checked, issues))
}

/// 收集清单之外的文件；目录本身不在清单里时也报告。
fn collect_unexpected(
    root: &Path,
    directory: &Path,
    depth: usize,
    expected: &BTreeSet<&str>,
    out: &mut Vec<String>,
) -> Result<(), ServiceError> {
    if depth > MAX_DEPTH {
        out.push("引导卷目录层级过深".to_owned());
        return Ok(());
    }
    let entries =
        std::fs::read_dir(directory).map_err(|error| io_failure("读取引导卷目录", &error))?;
    for entry in entries {
        let entry = entry.map_err(|error| io_failure("读取引导卷目录项", &error))?;
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|error| io_failure("读取引导卷目录项信息", &error))?;
        let relative = relative_name(root, &path)?;
        if taovm_restore::fsx::is_link_like(&metadata) {
            out.push(format!("`{relative}` 是链接"));
            continue;
        }
        if metadata.is_dir() {
            collect_unexpected(root, &path, depth + 1, expected, out)?;
        } else if !expected.contains(relative.as_str()) {
            out.push(relative);
        }
    }
    Ok(())
}

/// 目录摘要：排序后的 `path\0bytes\0sha256` 逐行哈希。
///
/// 为什么把路径与大小也纳入：只哈希文件内容时，两个文件互换名字仍会得到同一
/// 摘要；目录结构本身就是启动链的一部分。
fn directory_digest(files: &[PlannedFile]) -> String {
    let mut hasher = Sha256::new();
    for file in files {
        hasher.update(file.relative.as_bytes());
        hasher.update([0]);
        hasher.update(file.plan.logical_bytes.to_le_bytes());
        hasher.update(file.plan.sha256.as_bytes());
        hasher.update([0]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// 机器目录内的相对路径（`/` 分隔）；拒绝逃逸与反斜杠。
fn relative_name(root: &Path, path: &Path) -> Result<String, ServiceError> {
    let relative = path.strip_prefix(root).map_err(|_| {
        ServiceError::new(ServiceErrorCode::SnapshotBlocked, "引导卷目录项越过源目录")
            .with_hint("保留现场并核对引导卷；TaoVM 不会复制目录之外的路径")
    })?;
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(value) => {
                let text = value.to_str().ok_or_else(|| {
                    ServiceError::new(
                        ServiceErrorCode::SnapshotBlocked,
                        "引导卷路径不是有效 UTF-8",
                    )
                    .with_hint("保留现场；TaoVM 不会用非 UTF-8 路径拼装清单")
                })?;
                parts.push(text);
            }
            _ => {
                return Err(ServiceError::new(
                    ServiceErrorCode::SnapshotBlocked,
                    "引导卷路径包含 `..`、根或前缀组件",
                )
                .with_hint("保留现场并核对引导卷；TaoVM 不会复制越界路径"));
            }
        }
    }
    if parts.is_empty() {
        return Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "引导卷路径为空",
        ));
    }
    Ok(parts.join("/"))
}

/// 把清单里的 `/` 相对路径转成可安全拼接的路径。
fn relative_path(relative: &str) -> Result<PathBuf, ServiceError> {
    super::manifest::safe_relative_name(Path::new(relative)).map_err(|reason| {
        ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            format!("引导卷相对路径不可用：{reason}"),
        )
        .with_hint("保留快照并创建一个新快照；不要手工编辑清单")
    })?;
    Ok(PathBuf::from(relative))
}

/// 确保目录存在且是真实目录（不跟随链接）。
///
/// 快照引导卷复制与便携导入共用；只创建目标自己目录树中的一层。
pub(super) fn ensure_directory(path: &Path) -> Result<(), ServiceError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !taovm_restore::fsx::is_link_like(&metadata) && metadata.is_dir() => Ok(()),
        Ok(_) => Err(ServiceError::new(
            ServiceErrorCode::SnapshotBlocked,
            "引导卷目标目录是链接/重解析点或不是目录",
        )
        .with_hint("保留现场并检查目录；TaoVM 不会通过链接写入")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(path).map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::SnapshotFailed,
                    format!("无法创建引导卷目录：{error}"),
                )
                .retryable(true)
            })?;
            ensure_directory(path)
        }
        Err(error) => Err(ServiceError::new(
            ServiceErrorCode::SnapshotFailed,
            format!("无法读取引导卷目录：{error}"),
        )
        .retryable(true)),
    }
}

/// 源文件在规划期间变化：一致性证据已失效。
fn source_changed(detail: &str) -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::SnapshotFailed,
        format!("引导卷来源在创建过程中发生了变化：{detail}"),
    )
    .retryable(true)
    .with_hint("确认没有其他程序在写引导卷后重新创建快照")
}

/// I/O 失败的统一包装；不把宿主路径写进界面文案。
fn io_failure(action: &str, error: &std::io::Error) -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::SnapshotFailed,
        format!("{action}失败：{error}"),
    )
    .retryable(true)
    .with_hint("确认磁盘仍可用且没有被其他程序独占；可对未完成快照重试")
}
