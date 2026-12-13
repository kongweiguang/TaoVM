// @author kongweiguang
//!
//! 数据目录空间核算。
//!
//! preview.3 的 IPSW 恢复在数据目录生成安装盘与稀疏系统盘，上游实测最低需要 86 GiB
//! 可用空间；下载场景建议 112 GiB。TaoVM 只使用本地 IPSW，但仍保留 112 GiB 作为
//! “宽裕”提示。空间不足只阻断启动，不自动清理、不搬迁用户数据。

use crate::error::{Error, Result};
use crate::fsx::nearest_existing_ancestor;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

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

/// 查询目标路径所在卷的可用空间。目标不存在时使用最近祖先，不创建任何目录。
pub fn check_space(path: &Path, policy: &SpacePolicy) -> Result<SpaceReport> {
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
    let headroom_after_min_bytes = (free_bytes as i128 - policy.min_free_bytes as i128)
        .clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    let status = if free_bytes < policy.min_free_bytes {
        SpaceStatus::Fail
    } else if free_bytes < policy.recommended_free_bytes
        || headroom_after_min_bytes < policy.safety_margin_bytes as i64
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

/// 把字节数格式化为 GiB 一位小数，供界面/文档展示；不参与阈值比较。
pub fn gib(value: u64) -> f64 {
    value as f64 / (1024.0 * 1024.0 * 1024.0)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
