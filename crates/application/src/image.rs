// @author kongweiguang

//! Image library read model and import contract shared by every entry point.
//!
//! The image crate is a library with no UI or storage policy. This module is the
//! application boundary: the UI and future CLI/MCP consume these stable values,
//! and the manager adapts `taovm-images` to them. Keeping the adapter out of the
//! UI is what guarantees hashing, ZIP parsing and ISO 9660 parsing never run on a
//! GPUI frame.
//!
//! `binding` is the only value the wizard may copy into a machine spec. It is a
//! snapshot (reference id + digest + manifest/release metadata), so a later
//! removal or relocation of the catalog row cannot silently change an existing
//! machine.

use crate::ServiceError;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use taovm_domain::{GuestFamily, ImageArch, ImageBinding, ImageTrust, MachineId};

/// Observed state of a referenced path at the last refresh.
///
/// Presence is derived by `stat`-level checks, never by opening or hashing the
/// image. `Changed` means the stored file identity no longer matches; the digest
/// is still the stored one until the user explicitly re-verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImagePresence {
    Present,
    Missing,
    Changed,
    Unreadable,
}

impl ImagePresence {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Present => "可用",
            Self::Missing => "文件缺失",
            Self::Changed => "文件已变化",
            Self::Unreadable => "无法读取",
        }
    }

    /// 只有已知内容与身份都未变化的引用才允许绑定或启动安装。
    pub const fn is_usable(self) -> bool {
        matches!(self, Self::Present)
    }
}

/// Reviewed Apple source facts attached to a reference whose streamed digest
/// matched the built-in record. This is display evidence only: it never
/// replaces the digest comparison or the manifest checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageSourceReference {
    /// Official HTTPS URL reviewed together with the digest.
    pub source_url: String,
    /// Product version from the reviewed record.
    pub product_version: String,
    /// Build number from the reviewed record.
    pub product_build: String,
}

/// Container family of a catalog reference.
///
/// This is a stable discriminator, not display text: trust wording, boot labels
/// and binding rules branch on it. The variants stay separate so an ISO is never
/// described with IPSW-specific Apple wording.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ImageContainer {
    /// Apple restore image (ZIP with a manifest).
    Ipsw,
    /// ISO 9660 optical image.
    Iso,
}

impl Default for ImageContainer {
    /// Older read-model payloads written before ISO support decode as IPSW.
    fn default() -> Self {
        Self::Ipsw
    }
}

impl ImageContainer {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ipsw => "IPSW",
            Self::Iso => "ISO 9660",
        }
    }
}

/// Boot mechanisms proven present in an ISO image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageBootModes {
    /// An x86 BIOS boot path was proven.
    pub bios: bool,
    /// A UEFI boot path was proven.
    pub uefi: bool,
}

impl ImageBootModes {
    /// 只由已证实的两项标志组成的展示文本。
    pub fn label(self) -> String {
        match (self.bios, self.uefi) {
            (true, true) => "BIOS + UEFI".to_owned(),
            (true, false) => "BIOS".to_owned(),
            (false, true) => "UEFI".to_owned(),
            (false, false) => "未发现".to_owned(),
        }
    }
}

/// Windows install-volume evidence attached to one ISO row. These fields come
/// from bounded WIM/ESD header and XML reads; they are media facts, not a
/// claim that Secure Boot, firmware or the image signature has been verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageWindowsMedia {
    /// `WIM` or `ESD` from the ISO tree entry.
    pub format_label: String,
    /// Normalized ISO tree entry that supplied the metadata.
    pub entry: String,
    /// First edition name from the WIM XML.
    pub edition: String,
    /// Number of distinct edition names in the install volume.
    pub edition_count: u32,
    /// Number of images declared by the WIM header/XML.
    pub image_count: u32,
    /// Marketing version label (`Windows 11`, `Windows 10`, `Windows Server`).
    pub version: String,
    /// Build label including UBR when present (`26100.1742`).
    pub build: String,
    /// True only when every image is a Windows 11 client image.
    pub is_windows_11: bool,
}

/// One catalog reference with its derived presence and bindable snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageRecord {
    pub reference_id: i64,
    pub content_sha256: String,
    pub path: String,
    pub display_name: String,
    /// Container family. Defaults to `Ipsw` for read-model payloads written
    /// before ISO support existed.
    #[serde(default)]
    pub container: ImageContainer,
    /// Container label for display (`IPSW`, `ISO 9660`). Unknown formats are
    /// never described as recognized images.
    pub format_label: String,
    /// Where the reference came from (for example `本地文件`). Kept separate from
    /// the trust state: a local file is never shown as source-verified.
    pub origin_label: String,
    pub platform: String,
    pub product_version: String,
    pub product_build: String,
    pub architectures: Vec<ImageArch>,
    pub size_bytes: u64,
    pub trust: ImageTrust,
    /// Proven boot modes for an ISO; `None` for a ZIP/IPSW.
    #[serde(default)]
    pub boot: Option<ImageBootModes>,
    /// Every `casper/*.SQUASHFS` component passed the SquashFS superblock and
    /// length checks, and the combined rootfs meets the size floor. This is not a
    /// signature or digest-trust claim.
    #[serde(default)]
    pub rootfs_verified: bool,
    /// A `casper/SHA256SUMS` manifest was present, parseable and covered exactly
    /// the validated components by name. Digest contents were not recomputed.
    #[serde(default)]
    pub rootfs_manifest_checked: bool,
    /// Windows install-volume evidence for an ISO row, when present.
    #[serde(default)]
    pub windows_media: Option<ImageWindowsMedia>,
    /// Normalized EFI boot file proven in an ISO tree, when any.
    #[serde(default)]
    pub efi_boot_file: Option<String>,
    /// Why this row cannot be bound to a machine, when it cannot. It is display
    /// text derived from library facts, never a guess. A `None` here with
    /// `binding == None` means the container does not map to a family.
    #[serde(default)]
    pub bind_note: Option<String>,
    pub verified_at: Option<i64>,
    /// Present only when the live catalog row was promoted by an actual
    /// streamed digest comparison against a reviewed Apple record. An image
    /// whose stored digest merely looks similar is not described here.
    #[serde(default)]
    pub source_reference: Option<ImageSourceReference>,
    /// The recorded digest, size and manifest identity equal a reviewed record,
    /// so an explicit re-verify can promote this reference. It is not a claim
    /// that the file on disk is still those bytes.
    #[serde(default)]
    pub builtin_reference_known: bool,
    /// Unix seconds of the last successful import/relocation/verification. Used
    /// to order the table; it is not a freshness guarantee for the file bytes.
    pub last_seen_at: i64,
    pub presence: ImagePresence,
    /// Snapshot acceptable for a machine binding. `None` means the container or
    /// architecture could not be mapped to a supported guest family; the record is
    /// still listed so the user can see and remove it.
    pub binding: Option<ImageBinding>,
}

impl ImageRecord {
    /// Only a present file with a bindable family/architecture is selectable.
    /// The binding is re-validated here so an image whose models are all unknown
    /// (or whose metadata is malformed) cannot be offered merely because a
    /// snapshot object exists.
    pub fn is_selectable(&self) -> bool {
        self.presence.is_usable()
            && self
                .binding
                .as_ref()
                .is_some_and(|binding| binding.validate().is_ok())
    }

    /// Version/Build summary that never falls back to the file name.
    pub fn version_label(&self) -> String {
        match (
            self.product_version.is_empty(),
            self.product_build.is_empty(),
        ) {
            (true, true) => "版本未识别".to_owned(),
            (false, true) => self.product_version.clone(),
            (true, false) => self.product_build.clone(),
            (false, false) => format!("{} ({})", self.product_version, self.product_build),
        }
    }

    /// Proven boot modes, when the container has any.
    pub fn boot_label(&self) -> Option<String> {
        self.boot.map(ImageBootModes::label)
    }

    /// Rootfs evidence line for Ubuntu ISO rows, kept separate from catalog
    /// trust and boot-mode evidence. `None` for formats without a live rootfs
    /// and for Windows media so a WIM/ESD row never shows a misleading SquashFS
    /// failure.
    pub fn rootfs_label(&self) -> Option<String> {
        if self.container != ImageContainer::Iso
            || self.windows_media.is_some()
            || self.platform.starts_with("Windows")
        {
            return None;
        }
        Some(if self.rootfs_verified {
            if self.rootfs_manifest_checked {
                "根文件系统：SquashFS 头/长度已核对 · 清单覆盖（未重算摘要）".to_owned()
            } else {
                "根文件系统：SquashFS 头/长度已核对".to_owned()
            }
        } else {
            "根文件系统：未通过 SquashFS 核对".to_owned()
        })
    }

    /// Windows install-volume evidence line, separate from digest trust and
    /// boot evidence. `None` for formats without Windows install-media facts.
    pub fn windows_label(&self) -> Option<String> {
        let media = self.windows_media.as_ref()?;
        Some(format!(
            "Windows 安装卷：{}（{}）· {} · {} 个版本",
            media.format_label, media.entry, media.edition, media.edition_count
        ))
    }

    /// EFI boot evidence line for an ISO row. It reports proven El Torito EFI
    /// plus tree file evidence only; a file name without an EFI boot catalog is
    /// explicitly described as insufficient, and this never claims Secure Boot
    /// or firmware validity.
    pub fn efi_evidence_label(&self) -> Option<String> {
        if self.container != ImageContainer::Iso {
            return None;
        }
        let boot_uefi = self.boot.is_some_and(|boot| boot.uefi);
        if boot_uefi {
            return Some(match self.efi_boot_file.as_ref() {
                Some(file) => format!("EFI 启动证据：UEFI（El Torito + 启动文件）· {file}"),
                None => "EFI 启动证据：El Torito EFI 已发现，但缺少 EFI 启动文件".to_owned(),
            });
        }
        if let Some(file) = self.efi_boot_file.as_ref() {
            return Some(format!(
                "EFI 启动证据：仅发现 EFI 文件（{file}），未发现 El Torito EFI 启动入口"
            ));
        }
        if self.windows_media.is_some() {
            return Some("EFI 启动证据：未发现 El Torito EFI 启动入口或 EFI 启动文件".to_owned());
        }
        None
    }

    /// Path for display only. Windows canonicalisation returns a verbatim
    /// `\\?\` path, which is valid but unreadable in the table; stripping the
    /// prefix for display does not change the stored reference or any lookup.
    pub fn display_path(&self) -> String {
        if let Some(rest) = self.path.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{rest}")
        } else if let Some(rest) = self.path.strip_prefix(r"\\?\") {
            rest.to_owned()
        } else {
            self.path.clone()
        }
    }

    /// Architecture list for the table; unknown is shown, not hidden.
    pub fn architecture_label(&self) -> String {
        if self.architectures.is_empty() {
            return "未识别".to_owned();
        }
        self.architectures
            .iter()
            .map(|arch| arch.label())
            .collect::<Vec<_>>()
            .join(" · ")
    }

    /// Whether an explicit re-verify can promote this reference to the reviewed
    /// Apple record. When false, the UI must not promise an upgrade.
    pub fn can_promote_to_reference(&self) -> bool {
        self.builtin_reference_known
            && self.trust != ImageTrust::ReferenceVerified
            && self.presence.is_usable()
    }
}

/// One machine holding a binding to an image reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageMachineUsage {
    pub machine_id: MachineId,
    pub name: String,
}

/// Usage of one catalog reference computed from machine records, not from a
/// second copy of "referenced by" state that could drift.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageUsage {
    pub reference_id: i64,
    pub machines: Vec<ImageMachineUsage>,
}

/// Whole library snapshot plus non-fatal findings. A catalog row that cannot be
/// decoded is reported as an issue with its reference id; the healthy rows stay
/// listed and the broken row can still be removed explicitly.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageLibraryView {
    pub images: Vec<ImageRecord>,
    pub issues: Vec<ImageLibraryIssue>,
}

/// One catalog row that could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageLibraryIssue {
    /// Row id when it could be read; needed to remove exactly the broken row.
    pub reference_id: Option<i64>,
    /// Sanitized description for diagnostics.
    pub message: String,
}

/// Import request. `expected_sha256` is optional and its provenance belongs to
/// the caller: a local import uses a value the user obtained separately, while the
/// download adapter passes the digest computed while it wrote the bytes (used to
/// detect a replacement between publication and commit). The library records the
/// comparison but cannot judge the source, so neither case is an official check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageImportRequest {
    pub path: String,
    pub expected_sha256: Option<String>,
    /// Explicitly allow replacing a reference whose file at the same path changed.
    /// This always re-hashes the file; the adapter refuses when a machine still
    /// binds the reference. Defaults to false so a background/scan import cannot
    /// swap content silently.
    #[serde(default)]
    pub replace_changed: bool,
    /// Copy the file into `<data_root>/images/managed/` first and bind the copy.
    /// Defaults to false: a plain import references the file in place. The copy
    /// is content-addressed, verified, cancellable and never overwrites.
    #[serde(default)]
    pub managed_copy: bool,
}

/// Phases shown by the import task. Inspection always precedes hashing, so a
/// cancelled import cannot leave a reference row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageImportPhase {
    Inspecting,
    Hashing,
    Committing,
    Verifying,
    /// Streaming a managed copy into the data root before import.
    Copying,
    /// Verifying an existing content-addressed managed copy.
    CopyVerifying,
    /// Publishing the managed copy under its content-addressed name.
    CopyPublishing,
}

impl ImageImportPhase {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Inspecting => "识别镜像内容",
            Self::Hashing => "计算 SHA-256",
            Self::Committing => "写入镜像库",
            Self::Verifying => "重新校验内容",
            Self::Copying => "复制到托管目录",
            Self::CopyVerifying => "校验托管副本",
            Self::CopyPublishing => "发布托管副本",
        }
    }
}

/// One bounded progress observation. `total = None` means the phase has no byte
/// total (for example archive indexing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageImportProgress {
    pub phase: ImageImportPhase,
    pub processed: u64,
    pub total: Option<u64>,
}

impl ImageImportProgress {
    /// Percentage in 0..=100, or `None` when the phase has no known total. The UI
    /// must show the phase name instead of a fabricated bar in that case.
    pub fn percent(self) -> Option<u8> {
        let total = self.total.filter(|total| *total > 0)?;
        let percent = self.processed.saturating_mul(100) / total;
        Some(u8::try_from(percent.min(100)).unwrap_or(100))
    }
}

/// Receives bounded progress from the import worker. Called on that worker, so
/// implementations must not block or touch a window.
pub trait ImageImportObserver: Send + Sync {
    fn observe(&self, progress: ImageImportProgress);
}

/// No-op observer for CLI/tests; progress is optional, success is not.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopImageObserver;

impl ImageImportObserver for NoopImageObserver {
    fn observe(&self, _progress: ImageImportProgress) {}
}

/// Result of a completed import. Success here means the reference row is
/// committed; it does not mean the image was verified against an official source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageImportResult {
    pub record: ImageRecord,
    /// The digest already existed and was reused for this reference.
    pub deduplicated: bool,
    /// The full file was streamed through SHA-256 during this call.
    pub hash_computed: bool,
    /// An existing reference at the same path was explicitly replaced.
    pub replaced: bool,
    /// Stored container facts were re-derived and written back because they were
    /// produced by an older reader. The content digest did not change.
    #[serde(default)]
    pub metadata_refreshed: bool,
}

/// One `.ipsw`/`.iso` candidate found by a non-recursive directory scan.
/// Extension only decides whether to offer the file; the import still validates
/// the content and a `.iso` name is never taken as proof of a format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageScanCandidate {
    pub path: String,
    pub display_name: String,
    pub size_bytes: u64,
}

/// Result of a bounded directory scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageScanResult {
    pub directory: String,
    pub candidates: Vec<ImageScanCandidate>,
    pub skipped: usize,
    /// More than the display cap were found; only the first entries are listed.
    pub truncated: bool,
}

/// Official download entry. TaoVM does not download in this phase; opening the
/// official page is the only action, so no mirror or unofficial URL is offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficialImageSource {
    pub family: GuestFamily,
    pub label: &'static str,
    pub url: &'static str,
    pub note: &'static str,
}

/// Reviewed official entries. Apple's developer download page is the only
/// official place that publishes Universal Mac restore images; it requires an
/// Apple ID and is not a TaoVM download endpoint.
pub const OFFICIAL_IMAGE_SOURCES: [OfficialImageSource; 3] = [
    OfficialImageSource {
        family: GuestFamily::Macos,
        label: "Apple 开发者下载",
        url: "https://developer.apple.com/download/all/",
        note: "官方页面；需要 Apple ID，镜像由 Apple 提供",
    },
    OfficialImageSource {
        family: GuestFamily::Windows,
        label: "Microsoft 软件下载",
        url: "https://www.microsoft.com/software-download/",
        note: "官方页面；ISO 下载与版本选择由 Microsoft 提供",
    },
    OfficialImageSource {
        family: GuestFamily::Linux,
        label: "Ubuntu 官方下载",
        url: "https://ubuntu.com/download",
        note: "官方页面；其他发行版请使用其官网",
    },
];

/// Adapter-facing image library contract. Implemented by `taovm-manager` over
/// `taovm-images`; kept here so the UI can be built and tested against the
/// application types without linking the image crate.
pub trait ImageLibrary: Send + Sync {
    /// Current library snapshot with presence derived from the filesystem.
    fn list(&self) -> Result<ImageLibraryView, ServiceError>;

    /// Import one local file on the caller's worker thread.
    fn import(
        &self,
        request: &ImageImportRequest,
        cancel: &crate::CancelToken,
        observer: Arc<dyn ImageImportObserver>,
    ) -> Result<ImageImportResult, ServiceError>;

    /// Re-stat only; never hashes.
    fn refresh(&self) -> Result<ImageLibraryView, ServiceError>;

    /// Non-recursive `.ipsw`/`.iso` listing for the explicit directory the user
    /// chose. Names only select candidates; content decides what is imported.
    fn scan_directory(&self, directory: &str) -> Result<ImageScanResult, ServiceError>;

    /// Relocate a missing reference. Identity must match; otherwise the caller
    /// must import the file as a new reference.
    fn relocate(&self, reference_id: i64, new_path: &str) -> Result<ImageRecord, ServiceError>;

    /// Recompute the digest, optionally against a caller-supplied expected
    /// value. With no expected value the adapter still compares the streamed
    /// digest with the reviewed Apple records: that comparison is what may
    /// promote the reference to `ReferenceVerified`, and an unlisted image stays
    /// unverified with an explicit state.
    fn verify(
        &self,
        reference_id: i64,
        expected_sha256: Option<String>,
        cancel: &crate::CancelToken,
        observer: Arc<dyn ImageImportObserver>,
    ) -> Result<ImageRecord, ServiceError>;

    /// Remove the catalog reference only. The real file is never deleted.
    fn remove(&self, reference_id: i64) -> Result<(), ServiceError>;

    /// Reject a stale or incompatible binding before a machine record is created.
    fn validate_binding(&self, binding: &ImageBinding) -> Result<(), ServiceError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Percentages must never exceed 100 or divide by zero; a phase without a
    /// total must yield `None` so the UI cannot draw a fake bar.
    #[test]
    fn progress_percentage_is_bounded() {
        let known = ImageImportProgress {
            phase: ImageImportPhase::Hashing,
            processed: 50,
            total: Some(200),
        };
        assert_eq!(known.percent(), Some(25));
        let overshoot = ImageImportProgress {
            processed: 500,
            total: Some(200),
            ..known
        };
        assert_eq!(overshoot.percent(), Some(100));
        let unknown = ImageImportProgress {
            total: None,
            ..known
        };
        assert_eq!(unknown.percent(), None);
        let zero = ImageImportProgress {
            total: Some(0),
            ..known
        };
        assert_eq!(zero.percent(), None);
    }

    use taovm_domain::{GuestFamily, ImageArch, ImageBinding, ImageTrust};

    /// Build a valid binding used by the selectable/usage tests.
    fn binding() -> ImageBinding {
        ImageBinding {
            reference_id: 1,
            content_sha256: "a".repeat(64),
            path: "D:\\a.ipsw".to_owned(),
            display_name: "a.ipsw".to_owned(),
            family: GuestFamily::Macos,
            platform: "macOS".to_owned(),
            product_version: "27.2.1".to_owned(),
            product_build: "26B131".to_owned(),
            architectures: vec![ImageArch::Arm64],
            size_bytes: 1,
            trust: ImageTrust::Unverified,
        }
    }

    /// Only a present file with a supported binding may be selected; a missing or
    /// unrecognized row stays visible but is not offered as install media.
    #[test]
    fn selectable_requires_presence_and_binding() {
        let mut record = ImageRecord {
            reference_id: 1,
            content_sha256: "a".repeat(64),
            path: "D:\\a.ipsw".to_owned(),
            display_name: "a.ipsw".to_owned(),
            container: ImageContainer::Ipsw,
            format_label: "IPSW".to_owned(),
            origin_label: "本地文件".to_owned(),
            platform: "macOS".to_owned(),
            product_version: "27.2.1".to_owned(),
            product_build: "26B131".to_owned(),
            architectures: vec![ImageArch::Arm64],
            size_bytes: 1,
            trust: ImageTrust::Unverified,
            boot: None,
            rootfs_verified: false,
            rootfs_manifest_checked: false,
            windows_media: None,
            efi_boot_file: None,
            bind_note: None,
            verified_at: None,
            source_reference: None,
            builtin_reference_known: false,
            last_seen_at: 0,
            presence: ImagePresence::Present,
            binding: None,
        };
        assert!(!record.is_selectable());
        record.presence = ImagePresence::Missing;
        assert!(!record.is_selectable());
        assert_eq!(record.version_label(), "27.2.1 (26B131)");
        assert_eq!(record.architecture_label(), "ARM64");

        // A snapshot whose models are all unknown is listed but not bindable.
        let mut unknown = binding();
        unknown.architectures = vec![ImageArch::Unknown];
        record.presence = ImagePresence::Present;
        record.binding = Some(unknown);
        assert!(!record.is_selectable());

        record.binding = Some(binding());
        assert!(record.is_selectable());

        // The catalog stores the canonical verbatim path on Windows; the table
        // must show a path the user can compare with Explorer.
        record.path = r"\\?\C:\images\a.ipsw".to_owned();
        assert_eq!(record.display_path(), r"C:\images\a.ipsw");
        record.path = r"\\?\UNC\server\share\a.ipsw".to_owned();
        assert_eq!(record.display_path(), r"\\server\share\a.ipsw");
    }

    /// Only a usable record whose recorded identity matches a reviewed record can
    /// be promoted, and an existing reference-verified record has nothing to do.
    #[test]
    fn reference_promotion_is_explicit_and_presence_bound() {
        let mut record = ImageRecord {
            reference_id: 1,
            content_sha256: "a".repeat(64),
            path: "D:\\a.ipsw".to_owned(),
            display_name: "a.ipsw".to_owned(),
            container: ImageContainer::Ipsw,
            format_label: "IPSW".to_owned(),
            origin_label: "本地文件".to_owned(),
            platform: "macOS".to_owned(),
            product_version: "27.2.1".to_owned(),
            product_build: "26B131".to_owned(),
            architectures: vec![ImageArch::Arm64],
            size_bytes: 1,
            trust: ImageTrust::Unverified,
            boot: None,
            rootfs_verified: false,
            rootfs_manifest_checked: false,
            windows_media: None,
            efi_boot_file: None,
            bind_note: None,
            verified_at: None,
            source_reference: None,
            builtin_reference_known: true,
            last_seen_at: 0,
            presence: ImagePresence::Present,
            binding: Some(binding()),
        };
        assert!(record.can_promote_to_reference());
        record.presence = ImagePresence::Missing;
        assert!(!record.can_promote_to_reference());
        record.presence = ImagePresence::Present;
        record.builtin_reference_known = false;
        assert!(!record.can_promote_to_reference());
        record.builtin_reference_known = true;
        record.trust = ImageTrust::ReferenceVerified;
        assert!(!record.can_promote_to_reference());
    }

    /// The official list is link-only and must not contain a download endpoint or
    /// a non-HTTPS URL.
    #[test]
    fn official_sources_are_https_pages() {
        for source in OFFICIAL_IMAGE_SOURCES {
            assert!(source.url.starts_with("https://"));
            assert!(!source.url.contains("mirror"));
        }
    }

    /// ISO labels must stay honest: a version without a build stamp is not
    /// rendered as `version ()`, and boot text exists only when the library
    /// proved a boot path.
    #[test]
    fn iso_version_and_boot_labels_are_honest() {
        let mut record = ImageRecord {
            reference_id: 9,
            content_sha256: "b".repeat(64),
            path: "D:\\ubuntu.iso".to_owned(),
            display_name: "ubuntu.iso".to_owned(),
            container: ImageContainer::Iso,
            format_label: "ISO 9660".to_owned(),
            origin_label: "本地文件".to_owned(),
            platform: "Ubuntu".to_owned(),
            product_version: "24.04.3 LTS".to_owned(),
            product_build: String::new(),
            architectures: vec![ImageArch::X86_64],
            size_bytes: 1,
            trust: ImageTrust::Unverified,
            boot: Some(ImageBootModes {
                bios: true,
                uefi: false,
            }),
            rootfs_verified: true,
            rootfs_manifest_checked: false,
            windows_media: None,
            efi_boot_file: None,
            bind_note: None,
            verified_at: None,
            source_reference: None,
            builtin_reference_known: false,
            last_seen_at: 0,
            presence: ImagePresence::Present,
            binding: None,
        };
        assert_eq!(record.version_label(), "24.04.3 LTS");
        assert_eq!(record.boot_label().as_deref(), Some("BIOS"));
        assert!(
            record
                .rootfs_label()
                .as_deref()
                .is_some_and(|label| label.contains("SquashFS 头"))
        );
        record.rootfs_manifest_checked = true;
        assert!(
            record
                .rootfs_label()
                .as_deref()
                .is_some_and(|label| label.contains("清单覆盖"))
        );
        record.rootfs_verified = false;
        assert!(
            record
                .rootfs_label()
                .as_deref()
                .is_some_and(|label| label.contains("未通过"))
        );
        record.product_version.clear();
        record.product_build = "20250805".to_owned();
        assert_eq!(record.version_label(), "20250805");
        record.product_build.clear();
        assert_eq!(record.version_label(), "版本未识别");
        record.boot = None;
        assert_eq!(record.boot_label(), None);
    }
}
