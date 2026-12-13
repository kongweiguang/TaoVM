// @author kongweiguang

//! Install-medium binding for a machine.
//!
//! A machine stores what it was created with, not a live pointer into the image
//! catalog. The reference id plus the content digest are the identity; the
//! remaining fields are a display snapshot taken from the image's internal
//! manifest. Keeping the snapshot in the machine record means reopening the
//! workbench can show the chosen image even when the catalog is temporarily
//! unavailable, while the catalog remains the only authority for the reference
//! itself.
//!
//! Compatibility: `MachineSpec.image` is optional and defaulted on
//! deserialization. P04 records written before this field existed load with
//! `None` and are not migrated or rewritten until the user changes something.
//! The domain deliberately has no dependency on `taovm-images`: it validates the
//! binding's shape and guest compatibility, while format recognition stays in the
//! image crate.

use crate::{
    error::{DomainError, DomainResult, ErrorCode},
    guest::{GuestArch, GuestFamily, GuestProfile},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Architecture declared by an image manifest.
///
/// `Unknown` is a real value: an unfamiliar model list means the architecture
/// was not proven, so the image must not be offered for a concrete guest. It is
/// kept in the binding for display instead of being silently dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageArch {
    Arm64,
    X86_64,
    Unknown,
}

impl ImageArch {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Arm64 => "ARM64",
            Self::X86_64 => "x86_64",
            Self::Unknown => "未识别",
        }
    }

    /// 稳定的持久化与日志文本；未知值不会被接受。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64",
            Self::X86_64 => "x86_64",
            Self::Unknown => "unknown",
        }
    }

    /// Whether this declared architecture can satisfy a guest architecture.
    /// `Unknown` never matches, so an unclassified image cannot be bound by
    /// accident.
    pub const fn matches_guest(self, arch: GuestArch) -> bool {
        matches!(
            (self, arch),
            (Self::Arm64, GuestArch::Aarch64) | (Self::X86_64, GuestArch::X86_64)
        )
    }
}

/// How the binding's digest was established.
///
/// This is intentionally narrower than "verified": `VerifiedDigest` means the
/// streaming SHA-256 matched an expected digest the caller supplied. It does not
/// mean Apple signed the file or that the expected digest came from Apple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageTrust {
    /// The digest was computed locally but not compared with a trusted value.
    Unverified,
    /// The digest matched a caller-supplied expected value.
    VerifiedDigest,
}

impl ImageTrust {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unverified => "已计算 SHA-256",
            Self::VerifiedDigest => "导入/校验时摘要一致",
        }
    }

    /// 稳定的持久化与日志文本；未知值不会被接受。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::VerifiedDigest => "verified_digest",
        }
    }
}

/// Snapshot of the install medium a machine was created with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageBinding {
    /// Image catalog reference id at creation time.
    pub reference_id: i64,
    /// Full-file SHA-256, lowercase hex. Content identity, not a path.
    pub content_sha256: String,
    /// Canonical path recorded by the catalog. Used for display and relocation
    /// hints only; the catalog remains the authority for the current path.
    pub path: String,
    /// Display name from the path's final component.
    pub display_name: String,
    /// Guest family this medium installs.
    pub family: GuestFamily,
    /// Platform label read from the image manifest.
    pub platform: String,
    /// Marketing product version from the manifest.
    pub product_version: String,
    /// Build number from the manifest.
    pub product_build: String,
    /// Architectures proven from the manifest's model list.
    pub architectures: Vec<ImageArch>,
    /// File length in bytes at binding time.
    pub size_bytes: u64,
    /// Digest trust at creation time.
    pub trust: ImageTrust,
}

impl ImageBinding {
    /// Validate the stored snapshot before trusting it.
    ///
    /// Every value is bounded and control-free because it is rendered and
    /// persisted; the digest is checked for exact length so a truncated value
    /// cannot be treated as a prefix match later. `Unknown` architectures are
    /// allowed for display but cannot make the binding applicable.
    pub fn validate(&self) -> DomainResult<()> {
        if self.reference_id <= 0 {
            return Err(DomainError::new(ErrorCode::InvalidSpec, "镜像引用编号无效"));
        }
        if !is_sha256_hex(&self.content_sha256) {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                "镜像内容摘要必须是 64 位十六进制",
            ));
        }
        check_text("镜像路径", &self.path, 4096)?;
        check_text("镜像名称", &self.display_name, 512)?;
        check_text("镜像平台", &self.platform, 64)?;
        check_text("镜像版本", &self.product_version, 128)?;
        check_text("镜像 Build", &self.product_build, 128)?;
        if self.architectures.is_empty() {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                "镜像没有可用的架构信息",
            ));
        }
        let unique: BTreeSet<ImageArch> = self.architectures.iter().copied().collect();
        if unique.len() != self.architectures.len() {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                "镜像架构列表包含重复项",
            ));
        }
        if !self
            .architectures
            .iter()
            .any(|arch| *arch != ImageArch::Unknown)
        {
            return Err(
                DomainError::new(ErrorCode::InvalidSpec, "镜像机型列表未能识别出可用架构")
                    .with_hint("无法确认架构的镜像不能被虚拟机使用；可继续留在镜像库中"),
            );
        }
        if self.size_bytes == 0 {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                "镜像大小为 0，不能作为安装介质",
            ));
        }
        Ok(())
    }

    /// Whether this medium can install the selected guest.
    pub fn supports(&self, guest: GuestProfile) -> bool {
        self.family == guest.family
            && self
                .architectures
                .iter()
                .any(|arch| arch.matches_guest(guest.arch))
    }

    /// Reject a binding that cannot install the guest instead of letting the
    /// wizard or a hand-edited record carry a mismatched medium into creation.
    pub fn validate_for(&self, guest: GuestProfile) -> DomainResult<()> {
        if !self.supports(guest) {
            return Err(DomainError::new(
                ErrorCode::InvalidSpec,
                format!("镜像「{}」不适用于 {}", self.display_name, guest),
            )
            .with_hint("重新选择与系统家族和架构匹配的安装镜像"));
        }
        Ok(())
    }
}

/// Requires exactly 64 ASCII hex characters; case is accepted because digests
/// are copied from different tools, but the stored value is not normalized here.
fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Shared text bound for display/persistence fields. Trimming is rejected rather
/// than normalized so two visually identical media cannot become different rows.
fn check_text(label: &str, value: &str, max_chars: usize) -> DomainResult<()> {
    if value.trim().is_empty() {
        return Err(DomainError::new(
            ErrorCode::InvalidSpec,
            format!("{label}不能为空"),
        ));
    }
    if value.trim() != value {
        return Err(DomainError::new(
            ErrorCode::InvalidSpec,
            format!("{label}不能包含首尾空白"),
        ));
    }
    if value.chars().count() > max_chars {
        return Err(DomainError::new(
            ErrorCode::InvalidSpec,
            format!("{label}最多 {max_chars} 个字符"),
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(DomainError::new(
            ErrorCode::InvalidSpec,
            format!("{label}不能包含控制字符"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{MachineName, MachineSpec};
    use serde_json::json;

    /// Build a valid macOS ARM64 binding so each test can change one field.
    fn macos_binding() -> ImageBinding {
        ImageBinding {
            reference_id: 7,
            content_sha256: "a".repeat(64),
            path: "D:\\images\\UniversalMac_27.2.1.ipsw".to_owned(),
            display_name: "UniversalMac_27.2.1_Restore.ipsw".to_owned(),
            family: GuestFamily::Macos,
            platform: "macOS".to_owned(),
            product_version: "27.2.1".to_owned(),
            product_build: "26B131".to_owned(),
            architectures: vec![ImageArch::Arm64],
            size_bytes: 25_595_954_706,
            trust: ImageTrust::Unverified,
        }
    }

    /// The binding must only apply to the family and architecture it declares,
    /// so a macOS ARM64 medium cannot be attached to a Windows or Intel guest.
    #[test]
    fn applicability_requires_family_and_architecture() {
        let binding = macos_binding();
        assert!(binding.supports(GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64)));
        assert!(!binding.supports(GuestProfile::new(GuestFamily::Macos, GuestArch::X86_64)));
        assert!(!binding.supports(GuestProfile::new(GuestFamily::Windows, GuestArch::Aarch64)));
        assert_eq!(
            binding
                .validate_for(GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64))
                .unwrap_err()
                .code(),
            ErrorCode::InvalidSpec
        );
    }

    /// An image whose models are all unfamiliar has no proven architecture and
    /// must not become selectable, even though it can stay in the catalog.
    #[test]
    fn unknown_only_architecture_is_not_bindable() {
        let mut binding = macos_binding();
        binding.architectures = vec![ImageArch::Unknown];
        assert_eq!(
            binding.validate().unwrap_err().code(),
            ErrorCode::InvalidSpec
        );
        assert!(!binding.supports(GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64)));
    }

    /// A truncated digest or a zero size would silently weaken identity checks.
    #[test]
    fn binding_rejects_malformed_identity() {
        let mut binding = macos_binding();
        binding.content_sha256.pop();
        assert!(binding.validate().is_err());

        let mut binding = macos_binding();
        binding.size_bytes = 0;
        assert!(binding.validate().is_err());

        let mut binding = macos_binding();
        binding.architectures = vec![ImageArch::Arm64, ImageArch::Arm64];
        assert!(binding.validate().is_err());
    }

    /// A hand-edited or forged binding that does not match the guest is rejected
    /// by `MachineSpec::validate`, not just by the wizard.
    #[test]
    fn machine_spec_validates_the_binding_against_the_guest() {
        let mut spec = MachineSpec::new(
            MachineName::parse("macOS 开发").unwrap(),
            GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
        )
        .with_memory_mib(16_384);
        spec.image = Some(macos_binding());
        assert!(
            spec.validate(crate::guest::HostPlatform::WindowsX64)
                .is_ok()
        );

        spec.image = Some(ImageBinding {
            family: GuestFamily::Windows,
            architectures: vec![ImageArch::X86_64],
            ..macos_binding()
        });
        assert_eq!(
            spec.validate(crate::guest::HostPlatform::WindowsX64)
                .unwrap_err()
                .code(),
            ErrorCode::InvalidSpec
        );
    }

    /// P04 records were written before `image` existed. Both an absent key and an
    /// explicit `null` must load as "no image", without a migration step.
    #[test]
    fn old_spec_payload_without_image_still_loads() {
        let spec = MachineSpec::new(
            MachineName::parse("旧记录").unwrap(),
            GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64),
        );
        let mut value = serde_json::to_value(&spec).unwrap();
        assert!(value.get("image").is_none(), "None must not be written");

        value
            .as_object_mut()
            .unwrap()
            .insert("image".to_owned(), json!(null));
        let parsed: MachineSpec = serde_json::from_value(value.clone()).unwrap();
        assert!(parsed.image.is_none());

        value.as_object_mut().unwrap().remove("image");
        let parsed: MachineSpec = serde_json::from_value(value).unwrap();
        assert!(parsed.image.is_none());
    }

    /// The persisted binding must round-trip through JSON byte-for-byte, because
    /// SQLite stores the aggregate as JSON and the projection rewrites it.
    #[test]
    fn binding_roundtrips_through_json() {
        let binding = macos_binding();
        let text = serde_json::to_string(&binding).unwrap();
        let parsed: ImageBinding = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed, binding);
        assert!(text.contains("\"architectures\":[\"arm64\"]"));
    }
}
