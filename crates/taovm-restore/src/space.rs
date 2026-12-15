// @author kongweiguang
//!
//! 数据目录空间核算。
//!
//! preview.3 的 IPSW 恢复在数据目录生成安装盘与稀疏系统盘，上游实测最低需要 86 GiB
//! 可用空间；下载场景建议 112 GiB。TaoVM 只使用本地 IPSW，但仍保留 112 GiB 作为
//! “宽裕”提示。空间不足只阻断启动，不自动清理、不搬迁用户数据。
//!
//! 阶段区分：
//! - 制作介质前没有可抵扣的介质，86 GiB 硬线按真实可用空间原样执行；
//! - 介质登记后，只抵扣绑定回执中身份已经验证的固定角色文件。后续恢复、首次启动、
//!   设置助理和重开续作不能再次要求完整的 86 GiB，否则会把同一份介质计算两次。
//!   其他文件即使在安装目录中，也没有足够的证据计入。
//! - 抵扣量只能来自文件系统报告的**实际分配字节**（Windows `AllocationSize` /
//!   Unix blocks），不能用 `metadata.len()` 的逻辑长度：100 GiB 稀疏 `system.raw`
//!   的逻辑长度不能冒充已占用空间。硬链接身份文件只计一次；符号链接/重解析点
//!   不跟随、不抵扣。
//! - 抵扣后仍必须保留真实剩余空间：真实 `free_bytes` 不虚构；扣除已占介质后的
//!   剩余硬线与 `safety_margin_bytes` 中较高者必须由真实可用空间覆盖，避免把
//!   已分配的稀疏盘当成可用于后续阶段的空闲空间。

use crate::error::{Error, ErrorCode, Result};
use crate::fsx::{is_link_like, nearest_existing_ancestor};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::path::{Component, Path, PathBuf};

mod media;

/// 上游 `stambhaMinRestoreFreeGB` 的 86 GiB；低于此值禁止开始恢复。
pub const MIN_RESTORE_FREE_BYTES: u64 = 86 * 1024 * 1024 * 1024;
/// 含本地 IPSW 下载/缓存时的建议余量。
pub const RECOMMENDED_FREE_BYTES: u64 = 112 * 1024 * 1024 * 1024;
/// 最低线之外的额外安全余量；低于它只告警，不改变 86 GiB 硬线。
pub const DEFAULT_SAFETY_MARGIN_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// 空间策略。`free_override` 只用于离线测试/诊断，报告会标明来源，不能伪装成文件系统实测。
#[derive(Debug, Clone)]
pub struct SpacePolicy {
    pub min_free_bytes: u64,
    pub recommended_free_bytes: u64,
    pub safety_margin_bytes: u64,
    pub free_override: Option<u64>,
    pub total_override: Option<u64>,
}

impl Default for SpacePolicy {
    /// 默认沿用 preview.3 的 86 GiB 硬线与 112 GiB 建议线。
    fn default() -> Self {
        Self {
            min_free_bytes: MIN_RESTORE_FREE_BYTES,
            recommended_free_bytes: RECOMMENDED_FREE_BYTES,
            safety_margin_bytes: DEFAULT_SAFETY_MARGIN_BYTES,
            free_override: None,
            total_override: None,
        }
    }
}

/// 空间检查状态；预检报告会把它映射成 pass/warn/fail。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpaceStatus {
    Pass,
    Warn,
    Fail,
}

/// 数值来源。实测与测试覆盖必须可区分，避免把模拟值写进真实证据。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpaceSource {
    Filesystem,
    Override,
}

/// 空间核算结果，包含硬线、建议线、余量和实际检查到的卷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceReport {
    pub requested_path: PathBuf,
    pub checked_path: PathBuf,
    pub free_bytes: u64,
    pub total_bytes: Option<u64>,
    pub min_free_bytes: u64,
    pub recommended_free_bytes: u64,
    pub safety_margin_bytes: u64,
    pub headroom_after_min_bytes: i64,
    pub source: SpaceSource,
    pub status: SpaceStatus,
}

/// 已生成介质后的分阶段空间核算结果。
///
/// 与 [`SpaceReport`] 分开是为了不改变预检的 86 GiB 原始报告形状，也避免把
/// `free_bytes` 改写成“虚拟可用空间”：真实可用空间、已落盘介质实占、按总预算
/// 折算后的有效可用空间与真实剩余要求分别保存，便于界面/日志复核。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceBudgetReport {
    pub requested_path: PathBuf,
    pub checked_path: PathBuf,
    /// 文件系统当前真实可用字节；不会被介质抵扣量放大。
    pub free_bytes: u64,
    /// 固定角色文件由文件系统报告的实际分配字节（硬链接去重）。
    pub verified_media_bytes: u64,
    /// 仅用于与 86 GiB 总预算比较：真实可用 + 已落盘介质实占。
    pub effective_free_bytes: u64,
    /// 当前阶段真实可用空间必须覆盖的最低字节数。
    pub required_free_bytes: u64,
    pub min_free_bytes: u64,
    pub recommended_free_bytes: u64,
    pub safety_margin_bytes: u64,
    pub headroom_after_min_bytes: i64,
    /// 真实可用空间相对当前阶段剩余要求的余量。
    pub real_headroom_bytes: i64,
    pub source: SpaceSource,
    pub status: SpaceStatus,
}

/// 查询目标路径所在卷的可用空间。目标不存在时使用最近祖先，不创建任何目录。
pub fn check_space(path: &Path, policy: &SpacePolicy) -> Result<SpaceReport> {
    let (checked_path, free_bytes, total_bytes, source) = query_space(path, policy)?;
    let headroom_after_min_bytes = (free_bytes as i128 - policy.min_free_bytes as i128)
        .clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    let status = if free_bytes < policy.min_free_bytes {
        SpaceStatus::Fail
    } else if free_bytes < policy.recommended_free_bytes
        || (free_bytes as i128 - policy.min_free_bytes as i128) < policy.safety_margin_bytes as i128
    {
        SpaceStatus::Warn
    } else {
        SpaceStatus::Pass
    };
    Ok(SpaceReport {
        requested_path: path.to_path_buf(),
        checked_path,
        free_bytes,
        total_bytes,
        min_free_bytes: policy.min_free_bytes,
        recommended_free_bytes: policy.recommended_free_bytes,
        safety_margin_bytes: policy.safety_margin_bytes,
        headroom_after_min_bytes,
        source,
        status,
    })
}

/// 统一查询卷事实，保持 `free_override` 测试路径与真实文件系统路径一致。
fn query_space(
    path: &Path,
    policy: &SpacePolicy,
) -> Result<(PathBuf, u64, Option<u64>, SpaceSource)> {
    let checked_path = nearest_existing_ancestor(path)?;
    let (free_bytes, total_bytes, source) = if let Some(free) = policy.free_override {
        (free, policy.total_override, SpaceSource::Override)
    } else {
        let free = fs2::available_space(&checked_path).map_err(|e| {
            Error::io(
                format!("query free space for {}", checked_path.display()),
                &e,
            )
        })?;
        let total = fs2::total_space(&checked_path).ok();
        (free, total, SpaceSource::Filesystem)
    };
    Ok((checked_path, free_bytes, total_bytes, source))
}

/// 保持测量时打开的对象存活，直到回执的内容与硬链接身份校验完成。
pub(crate) struct MediaAllocation {
    pub(crate) bytes: u64,
    _objects: Vec<File>,
}

/// 只测量调用方指定的固定介质文件，不枚举目录，也不触碰无关遗留文件。
/// Windows 逐段拒绝重解析点并钉住目录；Unix 逐段比较设备号，包含 bind mount。
/// 返回的句柄必须存活到调用方完成回执验证，避免 Windows 期间改名替换对象。
pub(crate) fn measure_allocated_bytes(root: &Path, paths: &[PathBuf]) -> Result<MediaAllocation> {
    let root_meta = fs::symlink_metadata(root)
        .map_err(|error| Error::io("stat space accounting root", &error))?;
    if is_link_like(&root_meta) || !root_meta.is_dir() {
        return Err(Error::new(
            ErrorCode::PathConflict,
            "space accounting root is not a real directory",
        ));
    }
    #[cfg(not(any(windows, unix)))]
    return Err(Error::new(
        ErrorCode::InvalidPath,
        "same-volume verification is unavailable",
    ));

    #[allow(unreachable_code)]
    {
        let root_handle = open_accounting_object(root, true)?;
        let opened_root = root_handle
            .metadata()
            .map_err(|error| Error::io("stat opened accounting root", &error))?;
        if is_link_like(&opened_root) || !opened_root.is_dir() {
            return Err(Error::new(
                ErrorCode::PathConflict,
                "accounting root changed type",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if opened_root.dev() != root_meta.dev() || opened_root.ino() != root_meta.ino() {
                return Err(Error::new(
                    ErrorCode::PathConflict,
                    "accounting root changed during opening",
                ));
            }
        }
        let mut objects = vec![root_handle];
        let mut seen = HashSet::new();
        let mut total = 0u64;
        for path in paths {
            let relative = path.strip_prefix(root).map_err(|_| {
                Error::new(ErrorCode::PathEscape, "media file is outside the data root")
            })?;
            let components: Vec<_> = relative.components().collect();
            if components.is_empty()
                || components
                    .iter()
                    .any(|part| !matches!(part, Component::Normal(_)))
            {
                return Err(Error::new(
                    ErrorCode::PathEscape,
                    "invalid media accounting path",
                ));
            }
            let mut current = root.to_path_buf();
            for (index, component) in components.iter().enumerate() {
                current.push(component.as_os_str());
                let directory = index + 1 != components.len();
                let metadata = fs::symlink_metadata(&current)
                    .map_err(|error| Error::io("stat media accounting path", &error))?;
                if is_link_like(&metadata)
                    || (directory && !metadata.is_dir())
                    || (!directory && !metadata.is_file())
                {
                    return Err(Error::new(
                        ErrorCode::PathConflict,
                        "media accounting path is linked or has the wrong type",
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if metadata.dev() != root_meta.dev() {
                        return Err(Error::new(
                            ErrorCode::PathConflict,
                            "media is on a different filesystem",
                        ));
                    }
                }
                let file = open_accounting_object(&current, directory)?;
                let opened = file
                    .metadata()
                    .map_err(|error| Error::io("stat opened media object", &error))?;
                if is_link_like(&opened)
                    || (directory && !opened.is_dir())
                    || (!directory && !opened.is_file())
                {
                    return Err(Error::new(
                        ErrorCode::PathConflict,
                        "opened media object changed type",
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if opened.dev() != root_meta.dev() || opened.ino() != metadata.ino() {
                        return Err(Error::new(
                            ErrorCode::PathConflict,
                            "media object changed during accounting",
                        ));
                    }
                }
                if !directory {
                    let identity = same_file::Handle::from_file(
                        file.try_clone()
                            .map_err(|error| Error::io("duplicate media handle", &error))?,
                    )
                    .map_err(|error| Error::io("identify media file", &error))?;
                    if seen.insert(identity) {
                        let allocated = file
                            .allocated_size()
                            .map_err(|error| Error::io("query media allocation", &error))?;
                        total = total.checked_add(allocated).ok_or_else(|| {
                            Error::new(
                                ErrorCode::InvalidInput,
                                "media allocated byte count overflow",
                            )
                        })?;
                    }
                }
                objects.push(file);
            }
        }
        Ok(MediaAllocation {
            bytes: total,
            _objects: objects,
        })
    }
}

/// Windows 打开路径本身并禁止删除共享；这样内容验证期间目录和文件不能被换入。
/// Unix 也保留打开的句柄，并由调用方核对设备号与 inode。
fn open_accounting_object(path: &Path, directory: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const SHARE_READ_WRITE: u32 = 0x0000_0003;
        if directory {
            options.access_mode(0);
        } else {
            options.read(true);
        }
        options.custom_flags(OPEN_REPARSE_POINT | if directory { BACKUP_SEMANTICS } else { 0 });
        options.share_mode(SHARE_READ_WRITE);
    }
    #[cfg(not(windows))]
    {
        let _ = directory;
        options.read(true);
    }
    options
        .open(path)
        .map_err(|error| Error::io("open media accounting object", &error))
}

/// 制作介质后的空间核算：把已验证介质实占量与真实剩余空间分开检查。
///
/// 计算口径：
/// - `effective = free + verified_media`，等价于“若当前已验证介质尚未占用磁盘，
///   卷上还剩多少”，只用于与 86 GiB 总预算及 112 GiB 建议线比较；
/// - 仍必须由真实 `free` 覆盖 `(min - verified_media)`，并至少保留
///   `min(safety_margin, min)` 的真实余量，供恢复写入与后续阶段使用；
/// - 因此 `verified_media` 超过总预算或文件系统其实并不稀疏时，不能靠抵扣把
///   真实剩余空间不足伪装成通过。
pub fn check_space_with_media(
    path: &Path,
    policy: &SpacePolicy,
    verified_media_bytes: u64,
) -> Result<SpaceBudgetReport> {
    let (checked_path, free_bytes, _total_bytes, source) = query_space(path, policy)?;
    let effective_free_bytes = free_bytes.saturating_add(verified_media_bytes);
    let remaining_min = policy.min_free_bytes.saturating_sub(verified_media_bytes);
    let reserve = policy.safety_margin_bytes.min(policy.min_free_bytes);
    let required_free_bytes = remaining_min.max(reserve);
    let headroom_after_min_bytes = (effective_free_bytes as i128 - policy.min_free_bytes as i128)
        .clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    let real_headroom_bytes = (free_bytes as i128 - required_free_bytes as i128)
        .clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    let status = if free_bytes < required_free_bytes {
        SpaceStatus::Fail
    } else if effective_free_bytes < policy.recommended_free_bytes
        || (effective_free_bytes as i128 - policy.min_free_bytes as i128)
            < policy.safety_margin_bytes as i128
    {
        SpaceStatus::Warn
    } else {
        SpaceStatus::Pass
    };
    Ok(SpaceBudgetReport {
        requested_path: path.to_path_buf(),
        checked_path,
        free_bytes,
        verified_media_bytes,
        effective_free_bytes,
        required_free_bytes,
        min_free_bytes: policy.min_free_bytes,
        recommended_free_bytes: policy.recommended_free_bytes,
        safety_margin_bytes: policy.safety_margin_bytes,
        headroom_after_min_bytes,
        real_headroom_bytes,
        source,
        status,
    })
}

/// 把字节数格式化为 GiB 一位小数，供界面/文档展示；不参与阈值比较。
pub fn gib(value: u64) -> f64 {
    value as f64 / (1024.0 * 1024.0 * 1024.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    const MIB: u64 = 1024 * 1024;

    /// 创建仅属于当前测试的临时根；清理只删除该根。
    fn temp_root(prefix: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("taovm-restore-space-{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).expect("test root");
        root
    }

    /// 验证 86 GiB 硬线、112 GiB 建议线与 8 GiB 余量告警的分界。
    #[test]
    fn classifies_space_thresholds() {
        let policy = SpacePolicy::default();
        let fail = SpacePolicy {
            free_override: Some(85 * 1024 * 1024 * 1024),
            ..policy.clone()
        };
        assert_eq!(
            check_space(Path::new("."), &fail).expect("space").status,
            SpaceStatus::Fail
        );
        let warn = SpacePolicy {
            free_override: Some(90 * 1024 * 1024 * 1024),
            ..policy.clone()
        };
        assert_eq!(
            check_space(Path::new("."), &warn).expect("space").status,
            SpaceStatus::Warn
        );
        let pass = SpacePolicy {
            free_override: Some(200 * 1024 * 1024 * 1024),
            ..policy
        };
        assert_eq!(
            check_space(Path::new("."), &pass).expect("space").status,
            SpaceStatus::Pass
        );
    }

    /// 覆盖值必须明确标成 override，防止真实报告把模拟空间当实测。
    #[test]
    fn override_is_labelled() {
        let policy = SpacePolicy {
            free_override: Some(123),
            ..SpacePolicy::default()
        };
        let report = check_space(Path::new("."), &policy).expect("space");
        assert_eq!(report.source, SpaceSource::Override);
    }

    /// 制作前（无介质）核算必须与旧的 86 GiB 硬线完全一致，不能因为新口径放宽。
    #[test]
    fn pre_media_budget_keeps_the_same_hard_line() {
        let policy = SpacePolicy {
            min_free_bytes: 86 * MIB,
            recommended_free_bytes: 112 * MIB,
            safety_margin_bytes: 8 * MIB,
            free_override: Some(86 * MIB),
            total_override: None,
        };
        let report = check_space_with_media(Path::new("."), &policy, 0).expect("space");
        assert_eq!(report.verified_media_bytes, 0);
        assert_eq!(report.required_free_bytes, 86 * MIB);
        assert_eq!(report.free_bytes, 86 * MIB);
        assert_eq!(
            report.status,
            SpaceStatus::Warn,
            "zero headroom is a warning"
        );
        assert_eq!(report.real_headroom_bytes, 0);

        let failed = SpacePolicy {
            free_override: Some(85 * MIB),
            ..policy
        };
        assert_eq!(
            check_space_with_media(Path::new("."), &failed, 0)
                .expect("space")
                .status,
            SpaceStatus::Fail
        );
    }

    /// 已验证介质只按实际分配抵扣，真实可用空间保持原值并继续保留后续阶段余量；
    /// 已占介质再多也不能把真实剩余空间压到安全余量以下。
    #[test]
    fn media_credit_preserves_real_free_space_and_reserve() {
        let policy = SpacePolicy {
            min_free_bytes: 86 * MIB,
            recommended_free_bytes: 112 * MIB,
            safety_margin_bytes: 8 * MIB,
            free_override: Some(58 * MIB),
            total_override: None,
        };
        let observed = check_space_with_media(Path::new("."), &policy, 28 * MIB).expect("space");
        assert_eq!(observed.free_bytes, 58 * MIB, "real free bytes stay real");
        assert_eq!(observed.verified_media_bytes, 28 * MIB);
        assert_eq!(observed.effective_free_bytes, 86 * MIB);
        assert_eq!(observed.required_free_bytes, 58 * MIB);
        assert_ne!(observed.status, SpaceStatus::Fail);
        assert_eq!(observed.real_headroom_bytes, 0);

        // 逻辑大小即使达到 100 GiB 也不能抵扣；实际只占 28 MiB 时 50 MiB 真实可用
        // 仍不足 58 MiB 剩余硬线。
        let too_low = SpacePolicy {
            free_override: Some(50 * MIB),
            ..policy.clone()
        };
        assert_eq!(
            check_space_with_media(Path::new("."), &too_low, 28 * MIB)
                .expect("space")
                .status,
            SpaceStatus::Fail
        );

        // 即便介质实占已超过总预算，也必须有至少 8 MiB 真实剩余给后续阶段。
        let starved = SpacePolicy {
            free_override: Some(7 * MIB),
            ..policy
        };
        let starved_report =
            check_space_with_media(Path::new("."), &starved, 100 * MIB).expect("space");
        assert_eq!(starved_report.required_free_bytes, 8 * MIB);
        assert_eq!(starved_report.status, SpaceStatus::Fail);
        assert_eq!(starved_report.real_headroom_bytes, -(MIB as i64));
    }

    /// 只测量指定文件的实际分配，硬链接身份去重，文件增长后重新测量。
    #[test]
    fn measures_allocated_bytes_once_and_tracks_live_growth() {
        let root = temp_root("allocate");
        let data = vec![0x5Au8; 4 * MIB as usize];
        let file = root.join("data.fat");
        fs::write(&file, &data).expect("write media payload");
        let alias = root.join("data.fat.taovm-id");
        fs::hard_link(&file, &alias).expect("hard link alias");
        let nested = root.join("installed-boot").join("EFI").join("stela");
        fs::create_dir_all(&nested).expect("nested dir");
        fs::write(nested.join("stela.cfg"), b"cfg").expect("nested file");

        let paths = vec![file.clone(), alias, nested.join("stela.cfg")];
        let measured = measure_allocated_bytes(&root, &paths)
            .expect("measure")
            .bytes;
        let one_file = File::open(&file)
            .expect("open")
            .allocated_size()
            .expect("allocated");
        let nested_file = File::open(nested.join("stela.cfg"))
            .expect("open nested")
            .allocated_size()
            .expect("allocated nested");
        assert_eq!(measured, one_file + nested_file, "hard link counted once");
        assert!(
            measured < (data.len() as u64) * 2,
            "logical length of both hard links must not be summed"
        );
        // 恢复写入使同一对象增长后，下一次测量必须反映新的实际分配而非缓存旧值。
        let mut grown = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&file)
            .expect("open for growth");
        std::io::Write::write_all(&mut grown, &vec![0x11u8; 6 * MIB as usize])
            .expect("grow media file");
        drop(grown);
        let after_growth = measure_allocated_bytes(&root, &paths)
            .expect("measure grown")
            .bytes;
        let current_file = File::open(&file)
            .expect("open grown file")
            .allocated_size()
            .expect("allocated grown file");
        assert_eq!(
            after_growth,
            current_file + nested_file,
            "growth must be re-measured"
        );
        fs::remove_dir_all(&root).expect("cleanup test root");
    }

    /// 未指定的文件不会被读取，目录空列表不会产生虚构占用。
    #[test]
    fn empty_directory_measures_zero() {
        let root = temp_root("empty");
        fs::write(root.join("unrelated"), b"not a media role").expect("unrelated");
        assert_eq!(
            measure_allocated_bytes(&root, &[]).expect("measure").bytes,
            0
        );
        assert!(measure_allocated_bytes(&root, &[root.join("..").join("escape")]).is_err());
        fs::remove_dir_all(&root).expect("cleanup test root");
    }

    /// 指定文件的中间目录即使指回同一测试根，也不能通过符号链接取得抵扣。
    #[cfg(unix)]
    #[test]
    fn rejects_linked_media_path_components() {
        let root = temp_root("linked");
        fs::create_dir(root.join("actual")).expect("real directory");
        fs::write(root.join("actual").join("media"), b"media").expect("media");
        std::os::unix::fs::symlink(root.join("actual"), root.join("alias")).expect("symlink");
        assert!(measure_allocated_bytes(&root, &[root.join("alias").join("media")]).is_err());
        fs::remove_dir_all(&root).expect("cleanup test root");
    }
}
