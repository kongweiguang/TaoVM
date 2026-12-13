// @author kongweiguang
//!
//! Opt-in independent validation against the user's original restore IPSW.
//!
//! This test never writes to the image. It is ignored by default because the
//! file is large and belongs to the user; run it explicitly:
//!
//! `$env:TAOVM_TEST_IPSW = '<path>'; cargo test --test real_ipsw -- --ignored --nocapture`

use std::path::PathBuf;

use taovm_images::{Architecture, FileIdentity, ImageInspector, InspectOptions, IpswInspector};

// This is the independent real-file check: it asserts values derived from the
// actual manifest, pins the manifest digest, and verifies the source identity
// is unchanged after a read-only inspection.
#[test]
#[ignore = "requires TAOVM_TEST_IPSW and reads a user-owned restore image"]
fn real_ipsw_metadata_is_read_from_the_internal_manifest() {
    let Some(path) = std::env::var_os("TAOVM_TEST_IPSW") else {
        eprintln!("TAOVM_TEST_IPSW is not set; real IPSW validation skipped");
        return;
    };
    let path = PathBuf::from(path);
    let before = std::fs::metadata(&path).expect("source IPSW must exist");
    let before_identity = FileIdentity::from_metadata(&before);

    let inspector = IpswInspector;
    let mut progress = ();
    let metadata = inspector
        .inspect(&path, &InspectOptions::default(), &mut progress)
        .expect("real IPSW must be inspectable read-only");

    assert_eq!(metadata.product_version, "27.2.1");
    assert_eq!(metadata.product_build, "26B131");
    assert_eq!(metadata.platform, "macOS");
    assert_eq!(metadata.manifest_entry, "BuildManifest.plist");
    assert!(
        metadata.models.iter().any(|model| model == "Mac14,2"),
        "expected Mac14,2 in supported models"
    );
    assert!(
        metadata.architectures.contains(&Architecture::Arm64),
        "expected an Apple Silicon architecture, got {:?}",
        metadata.architectures
    );
    assert!(!metadata.architectures.contains(&Architecture::X86_64));
    assert_eq!(
        metadata.manifest_sha256.to_string(),
        "45be69d19a69efd09e7ccf75664e524117604dc8257a4e1a03e6462f952face2"
    );
    assert_eq!(metadata.file_size_bytes, 25_595_954_706);
    assert_eq!(metadata.archive_entries, 1_602);
    assert_eq!(metadata.manifest_bytes, 31_197_074);

    let after = std::fs::metadata(&path).expect("source IPSW must still exist");
    let after_identity = FileIdentity::from_metadata(&after);
    assert!(
        before_identity.matches(&after_identity),
        "inspection must not modify the source IPSW"
    );
}
