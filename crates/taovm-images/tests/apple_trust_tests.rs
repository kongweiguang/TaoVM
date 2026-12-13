// @author kongweiguang
//!
//! Trust promotion against reviewed Apple reference records, using only
//! synthetic images whose digest is known. No real IPSW is read and the
//! production reference table is never generated from fixture data: the test
//! passes its own table through the explicitly testable library entry points.

mod common;

use std::path::Path;

use common::{padded_ipsw, read_file, sha256, simple_ipsw, unique_dir};
use taovm_images::{
    AppleReference, Architecture, CancelToken, ChangedPathPolicy, ImageCatalog, ImportOptions,
    ImportOutcome, IpswInspector, Sha256Digest, TrustState,
};

/// Build a reviewed-record stand-in for one fixture file. Every field is copied
/// from the fixture that was actually inspected, except the digest, which is
/// computed from the fixture bytes.
fn reviewed_record(fixture: &Path, source_url: &'static str) -> (AppleReference, String) {
    let bytes = read_file(fixture);
    let digest = sha256(&bytes);
    (
        AppleReference {
            source_url,
            product_version: "27.2.1",
            product_build: "26B131",
            architectures: &[Architecture::Arm64],
            size_bytes: u64::try_from(bytes.len()).expect("fixture size"),
            // The matcher compares against the runtime digest; this field is
            // only a documentation anchor, so it must be the real fixture value.
            sha256: Box::leak(digest.clone().into_boxed_str()),
        },
        digest,
    )
}

/// Import with an explicit reviewed table.
fn import_with(
    catalog: &mut ImageCatalog,
    path: &Path,
    references: &[AppleReference],
    options: ImportOptions,
) -> taovm_images::ImportOutcome {
    catalog
        .import_ipsw_with_references(&IpswInspector, path, &options, &mut (), references)
        .expect("import fixture")
}

// A first import whose streamed digest matches a reviewed record is promoted;
// the same bytes imported without a reviewed table stay unverified. This is the
// difference between "official reference" and "local digest".
#[test]
fn reviewed_table_promotes_only_matching_content() {
    let root = unique_dir("apple-trust-import");
    let reviewed_path = simple_ipsw(&root.join("reviewed.ipsw"), &["Mac14,2"]);
    let other_path = root.join("same-bytes-other-name.ipsw");
    std::fs::write(&other_path, read_file(&reviewed_path)).expect("copy fixture");
    let (reviewed, _) = reviewed_record(&reviewed_path, "https://example.test/reviewed.ipsw");
    let mut catalog = ImageCatalog::open(&root).expect("catalog");

    let promoted = import_with(
        &mut catalog,
        &reviewed_path,
        std::slice::from_ref(&reviewed),
        ImportOptions::default(),
    );
    assert_eq!(
        promoted.reference().trust,
        TrustState::ReferenceVerified,
        "streamed digest and manifest identity must promote"
    );
    assert!(
        promoted.reference().verified_at.is_some(),
        "promotion records when the comparison happened"
    );

    let unlisted = import_with(&mut catalog, &other_path, &[], ImportOptions::default());
    assert_eq!(
        unlisted.reference().trust,
        TrustState::Unverified,
        "an unlisted image must not inherit another reference's trust"
    );
    assert!(unlisted.reference().verified_at.is_none());
}

// An existing unverified reference is upgraded only by an explicit re-hash
// against the reviewed record. This is the UI "重新校验" path for images that
// were imported before the reference table existed.
#[test]
fn explicit_reverify_upgrades_existing_unverified_reference() {
    let root = unique_dir("apple-trust-verify");
    let path = simple_ipsw(&root.join("old-import.ipsw"), &["Mac14,2"]);
    let (reviewed, digest) = reviewed_record(&path, "https://example.test/reviewed.ipsw");
    let mut catalog = ImageCatalog::open(&root).expect("catalog");

    let imported = import_with(&mut catalog, &path, &[], ImportOptions::default());
    let reference_id = imported.reference().ref_id;
    assert_eq!(imported.reference().trust, TrustState::Unverified);

    // Without the reviewed table a re-hash that matches the stored digest is
    // still not a source verification.
    let unchanged = catalog
        .verify_reference_with_references(reference_id, None, &CancelToken::new(), &mut (), &[])
        .expect("re-hash");
    assert_eq!(unchanged.reference.trust, TrustState::Unverified);
    assert!(unchanged.reference.verified_at.is_none());

    let upgraded = catalog
        .verify_reference_with_references(
            reference_id,
            None,
            &CancelToken::new(),
            &mut (),
            std::slice::from_ref(&reviewed),
        )
        .expect("reviewed re-hash");
    assert_eq!(upgraded.reference.trust, TrustState::ReferenceVerified);
    assert_eq!(upgraded.digest.to_string(), digest);
    assert!(upgraded.reference.verified_at.is_some());
}

// A pasted expected digest is recorded as "matched the expected value" even
// when it equals the stored digest; it is never promoted to the official
// reference state by itself.
#[test]
fn caller_expected_digest_is_not_an_official_reference() {
    let root = unique_dir("apple-trust-expected");
    let path = simple_ipsw(&root.join("expected.ipsw"), &["Mac14,2"]);
    let (reviewed, digest) = reviewed_record(&path, "https://example.test/reviewed.ipsw");
    let mut catalog = ImageCatalog::open(&root).expect("catalog");

    let imported = import_with(&mut catalog, &path, &[], ImportOptions::default());
    let reference_id = imported.reference().ref_id;
    let verified = catalog
        .verify_reference_with_references(
            reference_id,
            Some(Sha256Digest::from_hex(&digest).expect("digest")),
            &CancelToken::new(),
            &mut (),
            &[],
        )
        .expect("expected-digest verify");
    assert_eq!(verified.reference.trust, TrustState::TrustedDigest);
    assert_ne!(verified.reference.trust, TrustState::ReferenceVerified);

    // When the same stream also matches the reviewed record, the stronger
    // evidence wins; a pasted value cannot undo a real content match.
    let promoted = catalog
        .verify_reference_with_references(
            reference_id,
            Some(Sha256Digest::from_hex(&digest).expect("digest")),
            &CancelToken::new(),
            &mut (),
            std::slice::from_ref(&reviewed),
        )
        .expect("reviewed verify");
    assert_eq!(promoted.reference.trust, TrustState::ReferenceVerified);
}

// Replacing the content at an existing path must not carry the old reference's
// trust. The replacement import re-hashes and starts from the new bytes.
#[test]
fn replacement_content_does_not_inherit_trust() {
    let root = unique_dir("apple-trust-replace");
    let path = simple_ipsw(&root.join("replace.ipsw"), &["Mac14,2"]);
    let (reviewed, _) = reviewed_record(&path, "https://example.test/reviewed.ipsw");
    let mut catalog = ImageCatalog::open(&root).expect("catalog");

    let first = import_with(
        &mut catalog,
        &path,
        std::slice::from_ref(&reviewed),
        ImportOptions::default(),
    );
    assert_eq!(first.reference().trust, TrustState::ReferenceVerified);
    let old_digest = first.reference().sha256;

    // Different bytes with the same manifest identity (the padding entry only
    // changes the full-file digest, never the product version or build).
    padded_ipsw(&path, 4096);
    let replaced = import_with(
        &mut catalog,
        &path,
        std::slice::from_ref(&reviewed),
        ImportOptions {
            on_changed: ChangedPathPolicy::ReplaceReference,
            ..ImportOptions::default()
        },
    );
    let ImportOutcome::Imported { reference, .. } = replaced else {
        panic!("explicit replacement must report an import");
    };
    assert_ne!(reference.sha256, old_digest);
    assert_eq!(
        reference.trust,
        TrustState::Unverified,
        "new bytes must be judged on their own digest"
    );
    assert!(reference.verified_at.is_none());
}
