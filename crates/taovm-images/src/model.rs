// @author kongweiguang
//!
//! Serializable image metadata and the small amount of provenance vocabulary
//! shared by the inspector and the catalog.
//!
//! All fields here are derived from the IPSW's internal manifest. A file name
//! is never parsed for version, build, model or architecture information.

use std::fs::Metadata;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use crate::hash::Sha256Digest;

/// Image container formats understood by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ImageFormat {
    /// Apple Universal Mac restore image (ZIP with BuildManifest.plist).
    Ipsw,
}

impl ImageFormat {
    /// Stable database representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ipsw => "ipsw",
        }
    }

    /// Parses the stable database representation.
    #[must_use]
    pub fn from_db(value: &str) -> Option<Self> {
        match value {
            "ipsw" => Some(Self::Ipsw),
            _ => None,
        }
    }
}

/// Architectures the inspector can prove from the manifest's model list.
///
/// `Unknown` is a real outcome, not a guess. If every model is unfamiliar the
/// caller must show the image as unclassified instead of assuming the host
/// architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Architecture {
    /// Apple Silicon (arm64).
    Arm64,
    /// Intel (x86_64).
    X86_64,
    /// The model identifier is valid but not in the documented table.
    Unknown,
}

impl Architecture {
    /// Stable database/UI representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64",
            Self::X86_64 => "x86_64",
            Self::Unknown => "unknown",
        }
    }
}

/// Origin of a catalog reference.
///
/// There is intentionally no `Trusted` variant here. Origin answers "where did
/// the user get this reference", while [`TrustState`] answers "was the digest
/// checked against a trusted expectation". Keeping them separate prevents a
/// local file from being displayed as verified merely because it was imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ImageOrigin {
    /// No provenance was supplied. This is the default for background scans and
    /// must be displayed as unknown rather than silently upgraded.
    Unknown,
    /// The user explicitly selected a local file. It is still unverified until
    /// an expected digest is supplied.
    LocalFile,
    /// The user downloaded the file through TaoVM from an HTTPS address the user
    /// supplied. The address is user input, not an official credential or a
    /// reviewed source, so this origin must never be rendered as "official".
    HttpsDownload,
    /// The reference points at an explicit, verified copy under
    /// `<data_root>/images/managed/`. The original file remains in place.
    ManagedCopy,
    /// A known digest was found at the download target, so the file was verified
    /// and imported without transferring it again. It is not a download claim.
    ReusedFile,
}

impl ImageOrigin {
    /// Stable database representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::LocalFile => "local_file",
            Self::HttpsDownload => "https_download",
            Self::ManagedCopy => "managed_copy",
            Self::ReusedFile => "reused_file",
        }
    }

    /// Parses the stable database representation.
    #[must_use]
    pub fn from_db(value: &str) -> Option<Self> {
        match value {
            "unknown" => Some(Self::Unknown),
            "local_file" => Some(Self::LocalFile),
            "https_download" => Some(Self::HttpsDownload),
            "managed_copy" => Some(Self::ManagedCopy),
            "reused_file" => Some(Self::ReusedFile),
            _ => None,
        }
    }
}

/// Digest verification state for one reference.
///
/// The variants are kept separate because they answer different questions: a
/// locally computed digest, a match against a value the caller pasted, and a
/// match against a reviewed built-in Apple record. Only the last one may be
/// presented as a trusted source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TrustState {
    /// The SHA-256 was computed locally, but no trusted expected digest was
    /// supplied. This is the normal state for a user-selected local file.
    Unverified,
    /// The computed digest matched a caller-supplied expected digest. The
    /// library cannot judge where that expectation came from; it records only
    /// that the comparison passed.
    TrustedDigest,
    /// The streamed digest, size and manifest identity matched a reviewed
    /// Apple reference record from [`crate::apple`]. This is not a signature
    /// check, and it is never inferred from a file name or a pasted value.
    #[serde(rename = "verified_reference")]
    ReferenceVerified,
}

impl TrustState {
    /// Stable database representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::TrustedDigest => "trusted_digest",
            Self::ReferenceVerified => "verified_reference",
        }
    }

    /// Parses the stable database representation.
    #[must_use]
    pub fn from_db(value: &str) -> Option<Self> {
        match value {
            "unverified" => Some(Self::Unverified),
            "trusted_digest" => Some(Self::TrustedDigest),
            "verified_reference" => Some(Self::ReferenceVerified),
            _ => None,
        }
    }
}

/// File identity used to avoid re-hashing an unchanged path.
///
/// This is a filesystem observation, not a content proof. A caller that needs
/// content assurance must use an expected SHA-256 or [`crate::ImageCatalog::verify_reference`].
/// The platform key is best-effort: Windows uses volume serial + file index,
/// Unix uses device + inode. When it is unavailable, size and modification time
/// remain, and the documentation tells callers that this is a weaker check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentity {
    /// File length in bytes.
    pub size_bytes: u64,
    /// Modification time as nanoseconds since the Unix epoch, when available.
    pub modified_unix_nanos: Option<u64>,
    /// Stable platform identifier (`win:...` or `unix:...`) when available.
    pub platform_key: Option<String>,
}

impl FileIdentity {
    /// Captures the identity fields available on the current platform.
    #[must_use]
    pub fn from_metadata(metadata: &Metadata) -> Self {
        let modified_unix_nanos = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|duration| u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX));

        Self {
            size_bytes: metadata.len(),
            modified_unix_nanos,
            platform_key: platform_key(metadata),
        }
    }

    /// Compares size, modification time and platform identity.
    ///
    /// The comparison is intentionally strict: if a platform key exists on one
    /// side but not the other, the identities are not equal. A fast-path reuse
    /// must never be based on a subset that happens to be available.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        self.size_bytes == other.size_bytes
            && self.modified_unix_nanos == other.modified_unix_nanos
            && self.platform_key == other.platform_key
    }
}

/// Windows identity uses metadata that is stable across a rename but does not
/// require the still-unstable file-index APIs on the pinned toolchain.
#[cfg(windows)]
fn platform_key(metadata: &Metadata) -> Option<String> {
    use std::os::windows::fs::MetadataExt;

    // `volume_serial_number` and `file_index` remain unstable on the pinned
    // toolchain. Creation time is not a true file id, but unlike modification
    // time it is preserved by a rename and is normally new for a copy. The
    // catalog documents this as best-effort identity, not content proof.
    let creation = metadata.creation_time();
    let write = metadata.last_write_time();
    let attributes = metadata.file_attributes();
    Some(format!("win:{creation:016x}:{write:016x}:{attributes:08x}"))
}

/// Unix identity uses the device/inode pair, which changes on copy and is
/// preserved by rename within a filesystem.
#[cfg(unix)]
fn platform_key(metadata: &Metadata) -> Option<String> {
    use std::os::unix::fs::MetadataExt;

    Some(format!(
        "unix:{:016x}:{:016x}",
        metadata.dev(),
        metadata.ino()
    ))
}

/// Non-Windows, non-Unix targets cannot provide a stable key; callers still
/// have size and modification time and must treat the fast path as weaker.
#[cfg(not(any(windows, unix)))]
fn platform_key(_metadata: &Metadata) -> Option<String> {
    None
}

/// Verified metadata extracted from an IPSW's internal BuildManifest.
///
/// The fields are validated for type, length and character set before this
/// value is produced. They remain untrusted strings for display purposes:
/// callers must escape them in the UI, and must not interpret them as paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageMetadata {
    /// Container format detected by content, never by file extension.
    pub format: ImageFormat,
    /// Platform label derived from the manifest (`macOS` for `macosx`).
    pub platform: String,
    /// Marketing product version, for example `27.2.1`.
    pub product_version: String,
    /// Build number, for example `26B131`.
    pub product_build: String,
    /// Human-readable label composed only from manifest fields.
    pub display_name: String,
    /// Supported machine model identifiers, sorted and de-duplicated.
    pub models: Vec<String>,
    /// Architectures inferred from the documented model families.
    pub architectures: Vec<Architecture>,
    /// Exact ZIP entry that supplied the manifest.
    pub manifest_entry: String,
    /// SHA-256 of the decompressed BuildManifest bytes.
    pub manifest_sha256: Sha256Digest,
    /// Decompressed manifest length.
    pub manifest_bytes: u64,
    /// Number of entries in the ZIP central directory.
    pub archive_entries: u32,
    /// File length observed during inspection.
    pub file_size_bytes: u64,
    /// Non-fatal inconsistencies, expressed with fixed library text rather than
    /// raw manifest values.
    pub warnings: Vec<String>,
}

/// Returns the architecture implied by a documented Mac model identifier.
///
/// The table is deliberately conservative. Apple Silicon and Intel overlap in
/// model-number ranges across families (for example `MacBookPro16,x` is Intel
/// while `MacBookPro17,x` is Apple Silicon), so a single "major >= N" rule would
/// misclassify older Intel machines. Unknown families stay `Unknown` and are
/// surfaced instead of being assumed to match the host.
#[must_use]
pub fn architecture_for_model(model: &str) -> Architecture {
    if model.starts_with("VirtualMac") {
        return Architecture::Arm64;
    }
    if model.starts_with("iMacPro") || model.starts_with("MacPro") || model.starts_with("Xserve") {
        return Architecture::X86_64;
    }

    let Some((family, variant)) = model.split_once(',') else {
        return Architecture::Unknown;
    };
    if variant.is_empty() {
        return Architecture::Unknown;
    }

    // Split the family into its alphabetic prefix and the trailing model
    // generation. This avoids a broad prefix match classifying an Intel
    // `MacBookPro16,1` as Apple Silicon just because it starts with `Mac`.
    let prefix_len = family.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    if prefix_len == family.len() {
        return Architecture::Unknown;
    }
    let prefix = &family[..prefix_len];
    let Ok(major) = family[prefix_len..].parse::<u32>() else {
        return Architecture::Unknown;
    };

    match prefix {
        "MacBookAir" if (10..=32).contains(&major) => Architecture::Arm64,
        "MacBookAir" if (1..=9).contains(&major) => Architecture::X86_64,
        "MacBookPro" if (17..=32).contains(&major) => Architecture::Arm64,
        "MacBookPro" if (1..=16).contains(&major) => Architecture::X86_64,
        "MacBook" if (1..=10).contains(&major) => Architecture::X86_64,
        "Macmini" if (9..=32).contains(&major) => Architecture::Arm64,
        "Macmini" if (1..=8).contains(&major) => Architecture::X86_64,
        "iMac" if (21..=32).contains(&major) => Architecture::Arm64,
        "iMac" if (1..=20).contains(&major) => Architecture::X86_64,
        "Mac" if (13..=32).contains(&major) => Architecture::Arm64,
        _ => Architecture::Unknown,
    }
}

/// Collapses a model list into the architectures that can actually be proven.
///
/// The order is stable so JSON and tests do not depend on manifest ordering.
#[must_use]
pub(crate) fn classify_architectures(models: &[String]) -> Vec<Architecture> {
    let mut arm64 = false;
    let mut x86_64 = false;
    let mut unknown = false;
    for model in models {
        match architecture_for_model(model) {
            Architecture::Arm64 => arm64 = true,
            Architecture::X86_64 => x86_64 = true,
            Architecture::Unknown => unknown = true,
        }
    }

    let mut result = Vec::with_capacity(3);
    if arm64 {
        result.push(Architecture::Arm64);
    }
    if x86_64 {
        result.push(Architecture::X86_64);
    }
    if unknown {
        result.push(Architecture::Unknown);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Origin strings cross the SQLite boundary, so every variant must round-trip
    /// through the same stable value. `HttpsDownload` is deliberately a separate
    /// value from `LocalFile`: the catalog must be able to show that the bytes
    /// arrived through a user-supplied download, which is not an official source.
    #[test]
    fn origin_values_round_trip_through_the_database_form() {
        for origin in [
            ImageOrigin::Unknown,
            ImageOrigin::LocalFile,
            ImageOrigin::HttpsDownload,
            ImageOrigin::ManagedCopy,
            ImageOrigin::ReusedFile,
        ] {
            assert_eq!(ImageOrigin::from_db(origin.as_str()), Some(origin));
        }
        assert_eq!(
            ImageOrigin::from_db("https_download"),
            Some(ImageOrigin::HttpsDownload)
        );
        assert_eq!(
            ImageOrigin::from_db("managed_copy"),
            Some(ImageOrigin::ManagedCopy)
        );
        assert_eq!(ImageOrigin::from_db("verified_source"), None);
    }
}
