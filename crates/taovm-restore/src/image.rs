// @author kongweiguang
//!
//! IPSW 身份：只复用 P07 `taovm-images` 的 BuildManifest 识别结果。
//!
//! P09 不解析 plist、不从文件名猜版本/Build、不做全量 IPSW 哈希。版本、Build、
//! 架构、支持机型、BuildManifest 摘要都来自 P07 读取的 ZIP 内部
//! `BuildManifest.plist`；全文件 SHA-256 由主控/P04 镜像库提供并与 P04
//! `ImageBinding.content_sha256` 比对。未知、矛盾或缺失一律不通过。

use crate::error::{Error, ErrorCode, Result};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use taovm_images::{
    ImageError, ImageFormat, ImageInspector, InspectOptions, IpswInspector, NoopProgress,
};

/// IPSW 默认最小字节数。只是截断防线，不用于版本判断。
pub const DEFAULT_MIN_IPSW_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// 只读探测策略。全文件摘要不在这里计算。
#[derive(Debug, Clone)]
pub struct IpswPolicy {
    pub min_bytes: u64,
}

impl Default for IpswPolicy {
    /// 生产默认只做最小大小防线；版本/架构由 P07 内部清单决定。
    fn default() -> Self {
        Self {
            min_bytes: DEFAULT_MIN_IPSW_BYTES,
        }
    }
}

/// P07 识别出的 IPSW 身份。`verified_content_sha256` 是调用方（主控/P04 镜像库）
/// 提供的全文件摘要，不是本 crate 计算的。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IpswIdentity {
    pub path: PathBuf,
    pub bytes: u64,
    pub modified_unix_ms: Option<i64>,
    pub platform: String,
    pub product_version: String,
    pub product_build: String,
    pub display_name: String,
    pub models: Vec<String>,
    pub architectures: Vec<String>,
    pub manifest_entry: String,
    pub manifest_sha256: String,
    pub manifest_bytes: u64,
    pub archive_entries: u32,
    pub warnings: Vec<String>,
    pub verified_content_sha256: Option<String>,
}

impl IpswIdentity {
    /// 只有 BuildManifest 至少明确给出 ARM64，且没有 x86_64/unknown 混合时才成立。
    /// 这是“镜像架构与 macOS ARM64 配置一致”的硬条件。
    pub fn is_arm64_only(&self) -> bool {
        self.architectures.len() == 1 && self.architectures[0] == "arm64"
    }
}

/// 调用 P07 识别 IPSW。只读；不写库、不解压到磁盘。
pub fn probe_ipsw(path: &Path, policy: &IpswPolicy) -> Result<IpswIdentity> {
    let path = crate::fsx::absolutize(path)?;
    let mut progress = NoopProgress;
    let metadata = IpswInspector
        .inspect(&path, &InspectOptions::default(), &mut progress)
        .map_err(map_inspect_error)?;
    if metadata.format != ImageFormat::Ipsw {
        return Err(Error::new(
            ErrorCode::IpswArchiveInvalid,
            format!("unsupported image format for {}", path.display()),
        ));
    }
    if metadata.file_size_bytes < policy.min_bytes {
        return Err(Error::new(
            ErrorCode::IpswTooSmall,
            format!(
                "{} is {} bytes, below the {} byte minimum",
                path.display(),
                metadata.file_size_bytes,
                policy.min_bytes
            ),
        )
        .with_remediation(
            "select the complete macOS restore image; partial downloads are not accepted",
        ));
    }
    let modified_unix_ms = std::fs::metadata(&path)
        .ok()
        .and_then(|metadata| metadata.modified().ok())
        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_millis().min(i64::MAX as u128) as i64);
    Ok(IpswIdentity {
        path,
        bytes: metadata.file_size_bytes,
        modified_unix_ms,
        platform: metadata.platform,
        product_version: metadata.product_version,
        product_build: metadata.product_build,
        display_name: metadata.display_name,
        models: metadata.models,
        architectures: metadata
            .architectures
            .iter()
            .map(|arch| arch.as_str().to_string())
            .collect(),
        manifest_entry: metadata.manifest_entry,
        manifest_sha256: metadata.manifest_sha256.to_string(),
        manifest_bytes: metadata.manifest_bytes,
        archive_entries: metadata.archive_entries,
        warnings: metadata.warnings,
        verified_content_sha256: None,
    })
}

/// 把 P07 错误映射成 P09 稳定诊断；不复制 P07 的源码或 plist 解析。
fn map_inspect_error(error: ImageError) -> Error {
    match error {
        ImageError::NotRegularFile { path } => Error::new(
            ErrorCode::IpswNotRegular,
            format!("not a regular file: {}", path.display()),
        ),
        ImageError::LinkRejected { path } => Error::new(
            ErrorCode::PathConflict,
            format!("IPSW is a link/reparse point: {}", path.display()),
        ),
        ImageError::EmptyFile { path } => Error::new(
            ErrorCode::IpswTooSmall,
            format!("empty IPSW: {}", path.display()),
        ),
        ImageError::Io { path, source } => {
            Error::io(format!("read IPSW {}", path.display()), &source)
        }
        ImageError::FileChanged { path } => Error::new(
            ErrorCode::IpswArchiveInvalid,
            format!("IPSW changed while reading: {}", path.display()),
        ),
        ImageError::MissingBuildManifest
        | ImageError::DuplicateBuildManifest
        | ImageError::BuildManifestNotFile => Error::new(
            ErrorCode::IpswArchiveInvalid,
            format!("BuildManifest.plist is missing, duplicated, or not a file: {error}"),
        ),
        ImageError::ManifestParse(_)
        | ImageError::ManifestShape { .. }
        | ImageError::MissingManifestField { .. }
        | ImageError::InvalidManifestField { .. } => Error::new(
            ErrorCode::IpswArchiveInvalid,
            format!("BuildManifest.plist is invalid: {error}"),
        ),
        ImageError::TooManyEntries { .. }
        | ImageError::DuplicateEntryName { .. }
        | ImageError::UnsafeEntryPath { .. }
        | ImageError::EncryptedEntry { .. }
        | ImageError::EntryTooLarge { .. }
        | ImageError::CompressedEntryTooLarge { .. }
        | ImageError::CompressionRatioExceeded { .. }
        | ImageError::TooManyModels { .. }
        | ImageError::Zip(_) => Error::new(
            ErrorCode::IpswArchiveInvalid,
            format!("IPSW container rejected: {error}"),
        ),
        ImageError::Cancelled => {
            Error::new(ErrorCode::IpswArchiveInvalid, "IPSW inspection cancelled")
        }
        _ => Error::new(
            ErrorCode::IpswArchiveInvalid,
            format!("IPSW inspection failed: {error}"),
        ),
    }
}

/// 架构集合比较：P04 绑定与 P07 清单必须完全一致且只含 arm64。
pub fn architectures_match(binding: &[String], detected: &[String]) -> bool {
    if binding != detected {
        return false;
    }
    detected.len() == 1 && detected[0] == "arm64"
}

/// 供测试直接检查架构集合；不依赖本 crate 自造的映射。
pub fn architecture_text(arch: taovm_images::Architecture) -> &'static str {
    arch.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;

    /// 构造带 P07 可解析 BuildManifest 的最小 ZIP；只含最小字段。
    fn synthetic_ipsw(path: &Path, build: &str, model: &str) {
        let file = fs::File::create(path).expect("create ipsw");
        let mut writer = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default();
        writer
            .start_file("BuildManifest.plist", options)
            .expect("start");
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>ProductVersion</key><string>27.2.1</string>
<key>ProductBuildVersion</key><string>{build}</string>
<key>SupportedProductTypes</key><array><string>{model}</string></array>
<key>BuildIdentities</key><array><dict>
<key>Ap,SDKPlatform</key><string>macosx</string>
<key>Ap,ProductType</key><string>{model}</string>
<key>Info</key><dict><key>BuildNumber</key><string>{build}</string></dict>
</dict></array>
</dict></plist>"#
        );
        writer.write_all(xml.as_bytes()).expect("write");
        writer.finish().expect("finish");
    }

    /// 验证 P07 从内部清单给出 build/架构，而不是文件名。
    #[test]
    fn p07_manifest_is_source_of_build_and_arch() {
        let dir = std::env::temp_dir().join(format!("taovm-p09-p07-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).expect("dir");
        let path = dir.join("totally-wrong-name.ipsw");
        synthetic_ipsw(&path, "26B131", "VirtualMac2,1");
        let identity = probe_ipsw(&path, &IpswPolicy { min_bytes: 1 }).expect("probe");
        assert_eq!(identity.product_build, "26B131");
        assert_eq!(identity.product_version, "27.2.1");
        assert!(identity.is_arm64_only());
        assert!(identity.warnings.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
