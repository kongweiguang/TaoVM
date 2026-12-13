// @author kongweiguang
//!
//! Reviewed Apple restore-image reference records.
//!
//! Why a built-in table instead of trusting a user-supplied expected digest:
//!
//! * The product must be able to say "this file is the reviewed Apple image"
//!   without contacting Apple during an import, a re-verification or a restore
//!   preparation.
//! * A pasted expected SHA-256 says only that the bytes matched *that value*.
//!   Whoever pasted it could have supplied any value, so an arbitrary expected
//!   digest must never be displayed as an official source.
//! * A file name is never evidence. Matching here takes the streamed digest,
//!   the file size and the manifest-derived platform/version/build/architecture;
//!   there is deliberately no file-name parameter.
//!
//! The table is reviewed source code, not user state: records are added or
//! corrected by a code change and a test, never by scanning a directory or by
//! copying a value out of the catalog database. Only an exact match of every
//! field produces [`crate::TrustState::ReferenceVerified`]; an unlisted image
//! stays unverified and the UI says so.
//!
//! The record is content proof, not a signature check. Apple signing, SEP/ACM
//! and the actual installer path remain separate, unproven facts.

use crate::hash::Sha256Digest;
use crate::model::{Architecture, ImageFormat, ImageMetadata};

/// One reviewed Apple Universal Mac restore image.
///
/// All fields are part of the identity: two different builds can share a
/// product version, and an architecture or size mismatch means the record does
/// not describe the file even when a digest was copied incorrectly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppleReference {
    /// Official HTTPS source URL the record was reviewed from.
    pub source_url: &'static str,
    /// Marketing product version from Apple's manifest, for example `27.2.1`.
    pub product_version: &'static str,
    /// Build number from Apple's manifest, for example `26B131`.
    pub product_build: &'static str,
    /// Architectures proven by the manifest's model list, in sorted order.
    pub architectures: &'static [Architecture],
    /// Exact full-file length in bytes.
    pub size_bytes: u64,
    /// Lowercase full-file SHA-256.
    pub sha256: &'static str,
}

/// Reviewed records. Keeping this list sorted and small makes review practical;
/// an entry is added only with the URL, version, build, architecture, size and
/// digest that were checked together.
pub const APPLE_REFERENCES: &[AppleReference] = &[AppleReference {
    source_url: "https://updates.cdn-apple.com/2026FallFCS/c202a724-db7e-4d56-917b-110aa0226507/UniversalMac_27.2.1_26B131_Restore.ipsw",
    product_version: "27.2.1",
    product_build: "26B131",
    architectures: &[Architecture::Arm64],
    size_bytes: 25_595_954_706,
    sha256: "233e85a09887579d47d0b195e7db72be7f204261059c6946f719acf6b300814f",
}];

/// Finds the reviewed record whose official HTTPS source is exactly `url`.
///
/// This is a source-address lookup, not a trust upgrade: the returned digest is
/// used only to verify a local file before reuse or to check the bytes a user
/// asked to download from that address. A redirect, query string or rewritten
/// link does not match, so an arbitrary URL cannot borrow the record's digest.
#[must_use]
pub fn reference_for_url(url: &str) -> Option<&'static AppleReference> {
    let url = url.trim();
    APPLE_REFERENCES
        .iter()
        .find(|reference| reference.source_url == url)
}

/// Finds a reviewed record for content that was just streamed.
///
/// The comparison is strict on purpose: format, size, digest and every
/// manifest field must match. A digest match alone with a contradictory
/// manifest is treated as not reviewed, because the catalog would otherwise
/// present two incompatible facts as one verified image. `metadata.warnings`
/// must be empty for the same reason.
#[must_use]
pub fn match_reference<'a>(
    references: &'a [AppleReference],
    digest: &Sha256Digest,
    size_bytes: u64,
    format: ImageFormat,
    metadata: &ImageMetadata,
) -> Option<&'a AppleReference> {
    if format != ImageFormat::Ipsw
        || metadata.format != ImageFormat::Ipsw
        || metadata.platform != "macOS"
        || !metadata.warnings.is_empty()
        || metadata.file_size_bytes != size_bytes
    {
        return None;
    }
    let digest_text = digest.to_string();
    references.iter().find(|reference| {
        reference.size_bytes == size_bytes
            && reference.sha256.eq_ignore_ascii_case(&digest_text)
            && reference.product_version == metadata.product_version
            && reference.product_build == metadata.product_build
            && reference.architectures == metadata.architectures.as_slice()
    })
}

/// Whether a digest and source URL are one *reviewed pair*.
///
/// A caller may present an arbitrary HTTPS string; only the exact digest/URL
/// combination from the reviewed table is a source proof. This is separate from
/// [`match_reference`] so trust checks can validate the pair without re-reading
/// the manifest.
#[must_use]
pub fn matches_reviewed_source(
    references: &[AppleReference],
    sha256: &str,
    source_url: &str,
) -> bool {
    references.iter().any(|reference| {
        reference.sha256.eq_ignore_ascii_case(sha256) && reference.source_url == source_url
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ImageFormat;

    /// Build metadata that matches the reviewed record except for the fields a
    /// test changes. No real image file is read.
    fn metadata() -> ImageMetadata {
        ImageMetadata {
            format: ImageFormat::Ipsw,
            platform: "macOS".to_owned(),
            product_version: "27.2.1".to_owned(),
            product_build: "26B131".to_owned(),
            display_name: "macOS 27.2.1 (26B131)".to_owned(),
            models: vec!["VirtualMac2,1".to_owned()],
            architectures: vec![Architecture::Arm64],
            manifest_entry: "BuildManifest.plist".to_owned(),
            manifest_sha256: Sha256Digest::from_hex(&"0".repeat(64)).expect("digest"),
            manifest_bytes: 1,
            archive_entries: 1,
            file_size_bytes: 25_595_954_706,
            warnings: Vec::new(),
        }
    }

    /// 内置记录本身必须自洽：HTTPS 地址、64 位十六进制摘要、非零大小。
    #[test]
    fn reviewed_records_are_well_formed() {
        assert!(!APPLE_REFERENCES.is_empty());
        for reference in APPLE_REFERENCES {
            assert!(reference.source_url.starts_with("https://"));
            assert_eq!(reference.sha256.len(), 64);
            assert!(
                reference
                    .sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            );
            assert!(reference.size_bytes > 0);
            assert!(!reference.product_version.trim().is_empty());
            assert!(!reference.product_build.trim().is_empty());
            assert!(!reference.architectures.is_empty());
        }
    }

    /// Matching requires every field; a digest alone is not enough. This is the
    /// rule that keeps a renamed or replaced file from inheriting trust.
    #[test]
    fn matching_requires_digest_size_and_manifest_identity() {
        let reference = &APPLE_REFERENCES[0];
        let digest = Sha256Digest::from_hex(reference.sha256).expect("digest");
        let metadata = metadata();
        assert_eq!(
            match_reference(
                APPLE_REFERENCES,
                &digest,
                reference.size_bytes,
                ImageFormat::Ipsw,
                &metadata
            ),
            Some(reference)
        );

        // Same digest, different size.
        assert!(
            match_reference(
                APPLE_REFERENCES,
                &digest,
                reference.size_bytes + 1,
                ImageFormat::Ipsw,
                &metadata
            )
            .is_none()
        );
        // Same digest, manifest from another build.
        let mut other_build = metadata.clone();
        other_build.product_build = "26B132".to_owned();
        assert!(
            match_reference(
                APPLE_REFERENCES,
                &digest,
                reference.size_bytes,
                ImageFormat::Ipsw,
                &other_build
            )
            .is_none()
        );
        // Same digest, unknown/extra architecture contradicts the record.
        let mut wrong_arch = metadata.clone();
        wrong_arch.architectures = vec![Architecture::X86_64];
        assert!(
            match_reference(
                APPLE_REFERENCES,
                &digest,
                reference.size_bytes,
                ImageFormat::Ipsw,
                &wrong_arch
            )
            .is_none()
        );
        // A non-macOS platform label is not the reviewed record even with the
        // same digest and version fields.
        let mut wrong_platform = metadata.clone();
        wrong_platform.platform = "unknown".to_owned();
        assert!(
            match_reference(
                APPLE_REFERENCES,
                &digest,
                reference.size_bytes,
                ImageFormat::Ipsw,
                &wrong_platform
            )
            .is_none()
        );
        // A manifest that already contradicts itself is not a clean identity.
        let mut warned = metadata.clone();
        warned.warnings.push("mixed architecture".to_owned());
        assert!(
            match_reference(
                APPLE_REFERENCES,
                &digest,
                reference.size_bytes,
                ImageFormat::Ipsw,
                &warned
            )
            .is_none()
        );
        // A different digest never matches even with identical metadata.
        let other_digest = Sha256Digest::from_hex(&"a".repeat(64)).expect("digest");
        assert!(
            match_reference(
                APPLE_REFERENCES,
                &other_digest,
                reference.size_bytes,
                ImageFormat::Ipsw,
                &metadata
            )
            .is_none()
        );
    }

    /// An empty reviewed table (the safe default for an unlisted image) never
    /// upgrades anything.
    #[test]
    fn unknown_content_is_not_upgraded() {
        let metadata = metadata();
        let digest = Sha256Digest::from_hex(&"b".repeat(64)).expect("digest");
        assert!(
            match_reference(
                &[],
                &digest,
                metadata.file_size_bytes,
                ImageFormat::Ipsw,
                &metadata
            )
            .is_none()
        );
    }

    /// A digest only becomes source evidence together with the reviewed URL; a
    /// new HTTPS string with the same digest is not accepted.
    #[test]
    fn reviewed_source_requires_the_exact_digest_and_url_pair() {
        let reference = &APPLE_REFERENCES[0];
        assert!(matches_reviewed_source(
            APPLE_REFERENCES,
            reference.sha256,
            reference.source_url
        ));
        assert!(matches_reviewed_source(
            APPLE_REFERENCES,
            &reference.sha256.to_ascii_uppercase(),
            reference.source_url
        ));
        assert!(!matches_reviewed_source(
            APPLE_REFERENCES,
            reference.sha256,
            "https://example.test/UniversalMac_27.2.1_26B131_Restore.ipsw"
        ));
        assert!(!matches_reviewed_source(
            APPLE_REFERENCES,
            &"a".repeat(64),
            reference.source_url
        ));
    }

    /// A URL lookup is exact: a query string, redirect or lookalike host must not
    /// borrow the reviewed digest for reuse or download verification.
    #[test]
    fn reference_url_lookup_is_exact() {
        let reference = &APPLE_REFERENCES[0];
        assert_eq!(
            reference_for_url(reference.source_url).map(|record| record.sha256),
            Some(reference.sha256)
        );
        assert_eq!(
            reference_for_url(&format!(" {} ", reference.source_url)).map(|r| r.sha256),
            Some(reference.sha256)
        );
        assert!(reference_for_url("https://example.test/a.ipsw").is_none());
        assert!(reference_for_url(&format!("{}?token=1", reference.source_url)).is_none());
        assert!(
            reference_for_url(
                &reference
                    .source_url
                    .replace("updates.cdn-apple.com", "updates.example.com")
            )
            .is_none()
        );
    }
}
