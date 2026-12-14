// @author kongweiguang
//!
//! Behaviour tests for bounded IPSW inspection.

mod common;

use std::fs;
use std::path::Path;

use common::{
    ZipEntry, create_directory_link, manifest_xml, manifest_xml_with, simple_ipsw, unique_dir,
    write_duplicate_zip, write_file, write_ipsw, write_zip,
};
use taovm_images::{Architecture, ImageError, InspectOptions, IpswInspector, IpswLimits};

/// Convenience wrapper with default limits and no cancellation for positive
/// fixtures; negative tests construct their own options where needed.
fn inspect(path: &Path) -> taovm_images::Result<taovm_images::ImageMetadata> {
    IpswInspector.inspect_ipsw(path, &InspectOptions::default(), &mut ())
}

// A misleading extension must not influence metadata; the manifest is the
// only source of version, build and model information.
#[test]
fn reads_metadata_from_manifest_not_filename() {
    let directory = unique_dir("ipsw-filename");
    let path = simple_ipsw(&directory.join("Windows_11_25H2_x64.iso"), &["Mac14,2"]);

    let metadata = inspect(&path).expect("valid synthetic IPSW");
    assert_eq!(metadata.product_version, "27.2.1");
    assert_eq!(metadata.product_build, "26B131");
    assert_eq!(metadata.platform, "macOS");
    assert_eq!(metadata.display_name, "macOS 27.2.1 (26B131)");
    assert_eq!(metadata.models, vec!["Mac14,2".to_string()]);
    assert_eq!(metadata.architectures, vec![Architecture::Arm64]);
    assert_eq!(metadata.manifest_entry, "BuildManifest.plist");
    assert_eq!(metadata.archive_entries, 1);
    assert_eq!(
        metadata.file_size_bytes,
        fs::metadata(&path).expect("fixture metadata").len()
    );
    assert!(metadata.warnings.is_empty());
}

// Intel families overlap numerically with Apple Silicon, so the classifier
// needs explicit family boundaries rather than a single generation threshold.
#[test]
fn accepts_intel_model_families() {
    let directory = unique_dir("ipsw-intel");
    let path = simple_ipsw(
        &directory.join("input.ipsw"),
        &["MacBookPro16,1", "iMac20,2"],
    );
    let metadata = inspect(&path).expect("Intel model manifest");
    assert_eq!(metadata.architectures, vec![Architecture::X86_64]);
}

// A mixed manifest is reported as mixed instead of choosing the host or the
// first model's architecture.
#[test]
fn mixed_architectures_are_reported() {
    let directory = unique_dir("ipsw-mixed");
    let path = simple_ipsw(&directory.join("input.ipsw"), &["Mac14,2", "MacPro7,1"]);
    let metadata = inspect(&path).expect("mixed manifest");
    assert_eq!(
        metadata.architectures,
        vec![Architecture::Arm64, Architecture::X86_64]
    );
    assert!(
        metadata
            .warnings
            .iter()
            .any(|warning| warning.contains("Apple Silicon and Intel"))
    );
}

// An unfamiliar model identifier must remain `Unknown`; guessing would make
// the UI claim compatibility the manifest does not prove.
#[test]
fn unknown_models_remain_unknown() {
    let directory = unique_dir("ipsw-unknown-model");
    let path = simple_ipsw(&directory.join("input.ipsw"), &["Mac99,1"]);
    let metadata = inspect(&path).expect("unknown model manifest");
    assert_eq!(metadata.architectures, vec![Architecture::Unknown]);
    assert!(
        metadata
            .warnings
            .iter()
            .any(|warning| warning.contains("not in the known architecture table"))
    );
}

// Metadata crosses the worker/catalog/UI boundary as JSON, so both directions
// must preserve the exact validated values.
#[test]
fn metadata_roundtrips_as_json() {
    let directory = unique_dir("ipsw-json");
    let path = simple_ipsw(&directory.join("input.ipsw"), &["Mac14,2"]);
    let metadata = inspect(&path).expect("valid synthetic IPSW");
    let json = serde_json::to_string(&metadata).expect("serialize metadata");
    let decoded: taovm_images::ImageMetadata =
        serde_json::from_str(&json).expect("deserialize metadata");
    assert_eq!(decoded, metadata);
}

// A ZIP without the root manifest is not an IPSW; there is no filename
// fallback and no best-effort guess.
#[test]
fn missing_manifest_is_rejected() {
    let directory = unique_dir("ipsw-missing-manifest");
    let path = directory.join("input.ipsw");
    write_zip(
        &path,
        &[ZipEntry {
            name: "Restore.plist",
            data: b"not the manifest",
            deflated: false,
        }],
    );
    assert!(matches!(
        inspect(&path),
        Err(ImageError::MissingBuildManifest)
    ));
}

// Two root manifests make the source ambiguous. The central-directory
// preflight must catch this even though the zip crate de-duplicates names.
#[test]
fn duplicate_manifest_is_rejected() {
    let directory = unique_dir("ipsw-duplicate-manifest");
    let path = directory.join("input.ipsw");
    let manifest = manifest_xml("27.2.1", "26B131", &["Mac14,2"]);
    write_duplicate_zip(
        &path,
        &[
            ("BuildManifest.plist", &manifest),
            ("BuildManifest.plist", &manifest),
        ],
    );
    assert!(matches!(
        inspect(&path),
        Err(ImageError::DuplicateBuildManifest)
    ));
}

// Names are validated even though nothing is extracted, so a future extraction
// feature cannot inherit a traversal hole from this reader.
#[test]
fn unsafe_entry_paths_are_rejected_even_without_extraction() {
    let directory = unique_dir("ipsw-unsafe-paths");
    let manifest = manifest_xml("27.2.1", "26B131", &["Mac14,2"]);
    let cases = [
        "../escape",
        "/absolute",
        "C:drive",
        "boot\\firmware",
        "nested/../escape",
        "double//slash",
    ];
    for (index, name) in cases.iter().enumerate() {
        let path = directory.join(format!("input-{index}.ipsw"));
        write_ipsw(
            &path,
            &manifest,
            &[ZipEntry {
                name,
                data: b"payload",
                deflated: false,
            }],
        );
        assert!(
            matches!(inspect(&path), Err(ImageError::UnsafeEntryPath { .. })),
            "entry {name:?} should be rejected"
        );
    }
}

// Duplicate non-manifest names are rejected for the same ambiguity reason.
#[test]
fn duplicate_non_manifest_entry_is_rejected() {
    let directory = unique_dir("ipsw-duplicate-entry");
    let path = directory.join("input.ipsw");
    let manifest = manifest_xml("27.2.1", "26B131", &["Mac14,2"]);
    write_duplicate_zip(
        &path,
        &[
            ("BuildManifest.plist", &manifest),
            ("Firmware/x", b"one"),
            ("Firmware/x", b"two"),
        ],
    );
    assert!(matches!(
        inspect(&path),
        Err(ImageError::DuplicateEntryName { .. })
    ));
}

// The entry limit is checked before the per-entry scan and before the zip
// index is used, keeping hostile archives from multiplying work.
#[test]
fn entry_count_limit_is_enforced() {
    let directory = unique_dir("ipsw-entry-limit");
    let path = directory.join("input.ipsw");
    let manifest = manifest_xml("27.2.1", "26B131", &["Mac14,2"]);
    write_ipsw(
        &path,
        &manifest,
        &[ZipEntry {
            name: "Firmware/pad.bin",
            data: b"1",
            deflated: false,
        }],
    );
    let options = InspectOptions {
        limits: IpswLimits {
            max_entries: 1,
            ..IpswLimits::default()
        },
        ..InspectOptions::default()
    };
    assert!(matches!(
        IpswInspector.inspect_ipsw(&path, &options, &mut ()),
        Err(ImageError::TooManyEntries { count: 2, max: 1 })
    ));
}

// The declared decompressed size is checked before allocating the manifest
// buffer.
#[test]
fn manifest_size_limit_is_enforced() {
    let directory = unique_dir("ipsw-size-limit");
    let path = simple_ipsw(&directory.join("input.ipsw"), &["Mac14,2"]);
    let options = InspectOptions {
        limits: IpswLimits {
            max_manifest_bytes: 64,
            ..IpswLimits::default()
        },
        ..InspectOptions::default()
    };
    assert!(matches!(
        IpswInspector.inspect_ipsw(&path, &options, &mut ()),
        Err(ImageError::EntryTooLarge { .. })
    ));
}

// A highly compressible entry is a bomb signal. This is checked before plist
// parsing and before the buffer grows to the declared size.
#[test]
fn compression_ratio_bomb_is_rejected_before_parsing() {
    let directory = unique_dir("ipsw-ratio");
    let path = directory.join("input.ipsw");
    let bomb = vec![0_u8; 2 * 1024 * 1024];
    write_ipsw(&path, &bomb, &[]);
    let options = InspectOptions {
        limits: IpswLimits {
            max_compression_ratio: 2,
            ..IpswLimits::default()
        },
        ..InspectOptions::default()
    };
    assert!(matches!(
        IpswInspector.inspect_ipsw(&path, &options, &mut ()),
        Err(ImageError::CompressionRatioExceeded { .. })
    ));
}

// Invalid plist bytes produce a parse error rather than a partially populated
// metadata value.
#[test]
fn malformed_plist_is_rejected() {
    let directory = unique_dir("ipsw-malformed");
    let path = directory.join("input.ipsw");
    write_ipsw(&path, b"this is not a plist", &[]);
    assert!(matches!(inspect(&path), Err(ImageError::ManifestParse(_))));
}

// A required top-level field is not optional even if other fields parse.
#[test]
fn missing_product_version_is_rejected() {
    let directory = unique_dir("ipsw-missing-version");
    let path = directory.join("input.ipsw");
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>ProductBuildVersion</key><string>26B131</string>
<key>SupportedProductTypes</key><array><string>Mac14,2</string></array>
</dict></plist>"#;
    write_ipsw(&path, xml, &[]);
    assert!(matches!(
        inspect(&path),
        Err(ImageError::MissingManifestField {
            field: "ProductVersion"
        })
    ));
}

// Some manifests omit the top-level product list; build identities are a
// documented fallback, still without reading the file name.
#[test]
fn models_can_fall_back_to_build_identities() {
    let directory = unique_dir("ipsw-model-fallback");
    let path = directory.join("input.ipsw");
    let manifest = manifest_xml_with("27.2.1", "26B131", &["Mac14,2"], false, Some("macosx"));
    write_ipsw(&path, &manifest, &[]);
    let metadata = inspect(&path).expect("identity fallback manifest");
    assert_eq!(metadata.models, vec!["Mac14,2".to_string()]);
    assert_eq!(metadata.architectures, vec![Architecture::Arm64]);
}

// With no model source at all, the inspector refuses rather than claiming an
// architecture based on the host.
#[test]
fn missing_models_are_rejected() {
    let directory = unique_dir("ipsw-missing-models");
    let path = directory.join("input.ipsw");
    let manifest = manifest_xml_with("27.2.1", "26B131", &[], false, Some("macosx"));
    write_ipsw(&path, &manifest, &[]);
    assert!(matches!(
        inspect(&path),
        Err(ImageError::MissingManifestField {
            field: "SupportedProductTypes"
        })
    ));
}

// The model count bound keeps metadata and SQLite JSON payloads finite.
#[test]
fn too_many_models_are_rejected() {
    let directory = unique_dir("ipsw-model-limit");
    let path = simple_ipsw(&directory.join("input.ipsw"), &["Mac14,2", "Mac14,3"]);
    let options = InspectOptions {
        limits: IpswLimits {
            max_models: 1,
            ..IpswLimits::default()
        },
        ..InspectOptions::default()
    };
    assert!(matches!(
        IpswInspector.inspect_ipsw(&path, &options, &mut ()),
        Err(ImageError::TooManyModels { count: 2, max: 1 })
    ));
}

// A disagreement between the top-level build and identity builds is surfaced
// as a warning; the top-level value is retained, not silently replaced.
#[test]
fn inconsistent_identity_build_is_a_warning_not_a_guess() {
    let directory = unique_dir("ipsw-build-warning");
    let path = directory.join("input.ipsw");
    let manifest = manifest_xml("27.2.1", "26B131", &["Mac14,2"]);
    let text = String::from_utf8(manifest).expect("utf8 manifest");
    let manifest = text
        .replace(
            "<key>BuildNumber</key><string>26B131</string>",
            "<key>BuildNumber</key><string>26B132</string>",
        )
        .into_bytes();
    write_ipsw(&path, &manifest, &[]);
    let metadata = inspect(&path).expect("warning manifest");
    assert_eq!(metadata.product_build, "26B131");
    assert!(
        metadata
            .warnings
            .iter()
            .any(|warning| warning.contains("top-level build number"))
    );
}

// Cancellation is observed before opening so a cancelled background scan does
// not even start ZIP work.
#[test]
fn cancellation_before_opening_is_observed() {
    let directory = unique_dir("ipsw-cancel");
    let path = simple_ipsw(&directory.join("input.ipsw"), &["Mac14,2"]);
    let cancel = taovm_images::CancelToken::new();
    cancel.cancel();
    let options = InspectOptions {
        cancel,
        ..InspectOptions::default()
    };
    assert!(matches!(
        IpswInspector.inspect_ipsw(&path, &options, &mut ()),
        Err(ImageError::Cancelled)
    ));
}

// Directories are not regular files and must never become references.
#[test]
fn directory_is_rejected() {
    let directory = unique_dir("ipsw-directory");
    assert!(matches!(
        inspect(&directory),
        Err(ImageError::NotRegularFile { .. })
    ));
}

// Windows junctions and Unix symlinks are reparse/link objects; following them
// would let a reference point at a different file than the one inspected.
#[test]
fn link_is_rejected() {
    let directory = unique_dir("ipsw-link");
    let target = directory.join("target");
    fs::create_dir_all(&target).expect("link target");
    let link = directory.join("link");
    assert!(
        create_directory_link(&link, &target),
        "test environment could not create a directory link"
    );
    assert!(matches!(
        inspect(&link),
        Err(ImageError::LinkRejected { .. })
    ));
}

// A truncated archive must produce a container error, not a partial metadata
// result or a panic.
#[test]
fn truncated_zip_is_rejected() {
    let directory = unique_dir("ipsw-truncated");
    let valid = simple_ipsw(&directory.join("valid.ipsw"), &["Mac14,2"]);
    let bytes = fs::read(&valid).expect("valid zip bytes");
    let truncated = &bytes[..bytes.len() / 2];
    let path = directory.join("truncated.ipsw");
    write_file(&path, truncated);
    assert!(matches!(inspect(&path), Err(ImageError::Zip(_))));
}
