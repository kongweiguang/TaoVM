// @author kongweiguang
//!
//! Behaviour tests for content deduplication, persistence, relocation and the
//! "remove reference only" contract.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::thread;

use common::{
    create_directory_link, directory_entries, file_snapshot, iso_dir, iso_file, padded_ipsw,
    read_file, simple_ipsw, sqlite_sidecars, squashfs_bytes, unique_dir, write_file,
    write_test_iso,
};
use rusqlite::Connection;
use taovm_images::{
    CATALOG_APPLICATION_ID, CATALOG_FILE_NAME, CancelToken, ChangedPathPolicy, CommitCheck,
    ImageCatalog, ImageError, ImageOrigin, ImportOptions, ImportOutcome, IpswInspector,
    IsoInspector, Progress, ProgressPhase, ProgressSink, SCHEMA_VERSION, Sha256Digest, TrustState,
};

/// Asserts that no reserved temp database survived in the images directory.
fn assert_no_init_files(directory: &Path) {
    let names = directory_entries(directory);
    assert!(
        !names.iter().any(|name| name.starts_with(".catalog-init-")),
        "temporary catalog files remain: {names:?}"
    );
}

/// Creates an isolated data root and opens its separate catalog database.
fn catalog_for(label: &str) -> (PathBuf, ImageCatalog) {
    let root = unique_dir(label);
    let catalog = ImageCatalog::open(&root).expect("open catalog");
    assert_no_init_files(&root.join("images"));
    (root, catalog)
}

/// Small adapter so tests do not repeat the inspector/progress arguments.
fn import(
    catalog: &mut ImageCatalog,
    path: &Path,
    options: &ImportOptions,
) -> taovm_images::Result<ImportOutcome> {
    catalog.import_ipsw(&IpswInspector, path, options, &mut ())
}

/// Cancels from inside the first hash progress callback, exercising the
/// between-read cancellation check rather than a pre-cancelled token.
struct CancelOnHash {
    token: CancelToken,
}

/// Cancels when the catalog announces its commit phase, proving the transaction
/// is rolled back instead of leaving a partially accepted reference.
struct CancelOnCommit {
    token: CancelToken,
}

impl ProgressSink for CancelOnHash {
    /// Cancels at the first Hashing event so the next bounded read is the point
    /// where the operation must stop.
    fn on_progress(&mut self, progress: Progress) {
        if progress.phase == ProgressPhase::Hashing {
            self.token.cancel();
        }
    }
}

impl ProgressSink for CancelOnCommit {
    /// Cancels after the transaction exists but before it is committed.
    fn on_progress(&mut self, progress: Progress) {
        if progress.phase == ProgressPhase::Committing {
            self.token.cancel();
        }
    }
}

/// Appends one byte while the hash is in progress, producing a deterministic
/// FileChanged without racing a separate writer thread.
struct AppendOnce {
    path: PathBuf,
    appended: bool,
}

impl ProgressSink for AppendOnce {
    /// Mutates only test-owned data and only once, avoiding an unbounded writer.
    fn on_progress(&mut self, progress: Progress) {
        if progress.phase == ProgressPhase::Hashing && !self.appended {
            self.appended = true;
            use std::io::Write;
            let mut file = fs::OpenOptions::new()
                .append(true)
                .open(&self.path)
                .expect("append handle");
            file.write_all(b"x").expect("append during import");
        }
    }
}

/// Counts hash progress events to prove the unchanged fast path did not hash.
struct CountHashes {
    events: usize,
}

impl ProgressSink for CountHashes {
    /// Counts Hashing observations; zero means the fast path reused the digest.
    fn on_progress(&mut self, progress: Progress) {
        if progress.phase == ProgressPhase::Hashing {
            self.events += 1;
        }
    }
}

// Equal bytes at different paths must share one content row while keeping two
// references, and that relationship must survive closing the connection.
#[test]
fn deduplicates_by_content_and_reopens() {
    let (root, mut catalog) = catalog_for("catalog-dedup");
    let first_path = simple_ipsw(&root.join("first.ipsw"), &["Mac14,2"]);
    let bytes = read_file(&first_path);
    let second_path = root.join("second.ipsw");
    write_file(&second_path, &bytes);

    let first = import(&mut catalog, &first_path, &ImportOptions::default()).expect("first import");
    let second =
        import(&mut catalog, &second_path, &ImportOptions::default()).expect("second import");
    let ImportOutcome::Imported {
        reference: first_reference,
        deduplicated: first_deduplicated,
        hash_computed: first_hash_computed,
        ..
    } = first
    else {
        panic!("first import should be new");
    };
    let ImportOutcome::Imported {
        reference: second_reference,
        deduplicated: second_deduplicated,
        ..
    } = second
    else {
        panic!("second import should be new");
    };
    assert!(!first_deduplicated);
    assert!(second_deduplicated);
    assert!(first_hash_computed);
    assert_eq!(first_reference.origin, ImageOrigin::Unknown);
    assert_eq!(first_reference.trust, TrustState::Unverified);
    assert_eq!(first_reference.content_id, second_reference.content_id);
    assert_eq!(first_reference.sha256, second_reference.sha256);
    assert_eq!(catalog.list_contents().expect("contents").len(), 1);
    assert_eq!(catalog.list_references().expect("references").len(), 2);

    drop(catalog);
    let reopened = ImageCatalog::open(&root).expect("reopen");
    let references = reopened.list_references().expect("references after reopen");
    assert_eq!(references.len(), 2);
    assert_eq!(references[0].content_id, references[1].content_id);
    assert_eq!(references[0].sha256, references[1].sha256);
    assert_eq!(reopened.list_contents().expect("contents").len(), 1);
}

// The second import is the no-rehash path: no Hashing progress may occur and
// the stored digest is reused only because the path identity is unchanged.
#[test]
fn unchanged_import_reuses_stored_digest_without_hashing() {
    let (root, mut catalog) = catalog_for("catalog-unchanged");
    let path = simple_ipsw(&root.join("image.ipsw"), &["Mac14,2"]);
    import(&mut catalog, &path, &ImportOptions::default()).expect("first import");

    let mut progress = CountHashes { events: 0 };
    let outcome = catalog
        .import_ipsw(
            &IpswInspector,
            &path,
            &ImportOptions::default(),
            &mut progress,
        )
        .expect("second import");
    assert_eq!(progress.events, 0, "unchanged path must not be re-hashed");
    assert!(matches!(
        outcome,
        ImportOutcome::Unchanged {
            hash_computed: false,
            ..
        }
    ));
    assert_eq!(catalog.list_references().expect("references").len(), 1);
    assert!(
        catalog
            .list_references()
            .expect("references")
            .first()
            .expect("reference")
            .verified_at
            .is_none()
    );
}

// A wrong expected digest must reject before any row is written; a correct one
// upgrades provenance to `trusted_digest` without touching the real file.
#[test]
fn expected_digest_marks_trusted_and_mismatch_rejects() {
    let (root, mut catalog) = catalog_for("catalog-trust");
    let path = simple_ipsw(&root.join("image.ipsw"), &["Mac14,2"]);
    let bytes = read_file(&path);
    let expected = Sha256Digest::from_hex(&common::sha256(&bytes)).expect("expected digest");
    let wrong = Sha256Digest::from_hex(&"0".repeat(64)).expect("wrong digest");

    let wrong_options = ImportOptions {
        origin: ImageOrigin::LocalFile,
        expected_sha256: Some(wrong),
        ..ImportOptions::default()
    };
    assert!(matches!(
        import(&mut catalog, &path, &wrong_options),
        Err(ImageError::DigestMismatch { .. })
    ));
    assert!(catalog.list_references().expect("references").is_empty());
    assert!(path.exists(), "rejected digest must not touch the file");

    let correct_options = ImportOptions {
        origin: ImageOrigin::LocalFile,
        expected_sha256: Some(expected),
        ..ImportOptions::default()
    };
    let outcome = import(&mut catalog, &path, &correct_options).expect("trusted import");
    assert_eq!(outcome.reference().trust, TrustState::TrustedDigest);
    assert!(outcome.reference().verified_at.is_some());
    assert_eq!(outcome.reference().origin, ImageOrigin::LocalFile);
}

// Explicit verification re-hashes and must leave trust unchanged on a mismatch,
// then promote it only after the expected digest matches.
#[test]
fn verify_reference_rehashes_and_rejects_wrong_expectation() {
    let (root, mut catalog) = catalog_for("catalog-verify");
    let path = simple_ipsw(&root.join("image.ipsw"), &["Mac14,2"]);
    let outcome = import(&mut catalog, &path, &ImportOptions::default()).expect("import");
    assert_eq!(outcome.reference().trust, TrustState::Unverified);
    let ref_id = outcome.reference().ref_id;
    let expected = Sha256Digest::from_hex(&common::sha256(&read_file(&path))).expect("digest");
    let wrong = Sha256Digest::from_hex(&"f".repeat(64)).expect("wrong digest");
    let cancel = CancelToken::new();

    assert!(matches!(
        catalog.verify_reference(ref_id, Some(wrong), &cancel, &mut ()),
        Err(ImageError::DigestMismatch { .. })
    ));
    let stored = catalog
        .get_reference(ref_id)
        .expect("get reference")
        .expect("reference");
    assert_eq!(stored.trust, TrustState::Unverified);
    assert!(stored.verified_at.is_none());

    let verified = catalog
        .verify_reference(ref_id, Some(expected), &cancel, &mut ())
        .expect("verify reference");
    assert_eq!(verified.digest, expected);
    assert_eq!(verified.reference.trust, TrustState::TrustedDigest);
    assert!(verified.reference.verified_at.is_some());
    assert_eq!(verified.reference.content_id, stored.content_id);
}

// Removing the last reference may remove catalog metadata, but both real files
// must remain on disk; this is the core no-delete contract.
#[test]
fn remove_reference_never_deletes_the_real_file() {
    let (root, mut catalog) = catalog_for("catalog-remove");
    let first_path = simple_ipsw(&root.join("first.ipsw"), &["Mac14,2"]);
    let bytes = read_file(&first_path);
    let second_path = root.join("second.ipsw");
    write_file(&second_path, &bytes);
    let first = import(&mut catalog, &first_path, &ImportOptions::default()).expect("first");
    let second = import(&mut catalog, &second_path, &ImportOptions::default()).expect("second");
    let first_id = first.reference().ref_id;
    let second_id = second.reference().ref_id;

    let removed = catalog.remove_reference(first_id).expect("remove first");
    assert!(!removed.content_removed);
    assert!(first_path.exists());
    assert!(second_path.exists());
    assert_eq!(catalog.list_contents().expect("contents").len(), 1);

    let removed = catalog.remove_reference(second_id).expect("remove second");
    assert!(removed.content_removed);
    assert!(first_path.exists());
    assert!(second_path.exists());
    assert!(catalog.list_references().expect("references").is_empty());
    assert!(catalog.list_contents().expect("contents").is_empty());

    drop(catalog);
    let reopened = ImageCatalog::open(&root).expect("reopen");
    assert!(reopened.list_references().expect("references").is_empty());
    assert!(first_path.exists());
    assert!(second_path.exists());
}

// A same-volume move preserves the file identity; relocation should update the
// path and digest mapping without re-hashing, persisting after reopen.
#[test]
fn relocation_updates_a_moved_reference_without_hashing() {
    let (root, mut catalog) = catalog_for("catalog-relocate");
    let old_path = simple_ipsw(&root.join("old.ipsw"), &["Mac14,2"]);
    let outcome = import(&mut catalog, &old_path, &ImportOptions::default()).expect("import");
    let ref_id = outcome.reference().ref_id;
    let digest = outcome.reference().sha256;
    let new_path = root.join("moved.ipsw");
    fs::rename(&old_path, &new_path).expect("rename fixture");

    let relocated = catalog
        .relocate_reference(ref_id, &new_path)
        .expect("relocate");
    assert_eq!(relocated.sha256, digest);
    assert_eq!(
        relocated.path,
        fs::canonicalize(&new_path).expect("canonical new")
    );
    assert!(!old_path.exists());
    assert!(new_path.exists());

    drop(catalog);
    let reopened = ImageCatalog::open(&root).expect("reopen");
    let stored = reopened
        .get_reference(ref_id)
        .expect("get reference")
        .expect("reference exists");
    assert_eq!(stored.sha256, digest);
    assert_eq!(stored.path, relocated.path);
}

// A different object at the destination must be rejected, leaving the stored
// path and digest unchanged for an explicit re-import decision.
#[test]
fn relocation_rejects_a_different_file() {
    let (root, mut catalog) = catalog_for("catalog-relocate-reject");
    let original = simple_ipsw(&root.join("original.ipsw"), &["Mac14,2"]);
    let outcome = import(&mut catalog, &original, &ImportOptions::default()).expect("import");
    let ref_id = outcome.reference().ref_id;
    let different = root.join("different.ipsw");
    write_file(&different, b"not the same object");

    assert!(matches!(
        catalog.relocate_reference(ref_id, &different),
        Err(ImageError::RelocationIdentityMismatch { .. })
    ));
    let stored = catalog
        .get_reference(ref_id)
        .expect("get reference")
        .expect("reference");
    assert_eq!(
        stored.path,
        fs::canonicalize(&original).expect("canonical original")
    );
}

// Relocation uses the same path boundary checks as import: directories and
// links cannot become reference targets.
#[test]
fn relocation_rejects_directory_and_link_targets() {
    let (root, mut catalog) = catalog_for("catalog-relocate-paths");
    let original = simple_ipsw(&root.join("original.ipsw"), &["Mac14,2"]);
    let outcome = import(&mut catalog, &original, &ImportOptions::default()).expect("import");
    let ref_id = outcome.reference().ref_id;

    assert!(matches!(
        catalog.relocate_reference(ref_id, &root),
        Err(ImageError::NotRegularFile { .. })
    ));

    let target = root.join("target");
    fs::create_dir_all(&target).expect("target");
    let link = root.join("link");
    assert!(
        create_directory_link(&link, &target),
        "test environment could not create a directory link"
    );
    assert!(matches!(
        catalog.relocate_reference(ref_id, &link),
        Err(ImageError::LinkRejected { .. })
    ));
}

// A changed path is rejected by default, the old reference stays intact, and
// removing it explicitly allows a clean re-import. The P04 marker must not move.
#[test]
fn changed_path_is_rejected_then_recoverable() {
    let root = unique_dir("catalog-changed");
    let marker = root.join("state.db");
    write_file(&marker, b"p04 state marker");
    let mut catalog = ImageCatalog::open(&root).expect("open catalog");
    let path = simple_ipsw(&root.join("image.ipsw"), &["Mac14,2"]);
    let first = import(&mut catalog, &path, &ImportOptions::default()).expect("first import");
    let old_digest = first.reference().sha256;
    let ref_id = first.reference().ref_id;

    // Rewrite the same path with a different valid IPSW. This is a test-owned
    // fixture, not a user file; the catalog must not silently follow it.
    let replacement = simple_ipsw(&path, &["Mac14,3"]);
    assert!(replacement.exists());
    assert!(matches!(
        import(&mut catalog, &path, &ImportOptions::default()),
        Err(ImageError::ExistingReferenceChanged { ref_id: changed_id, .. }) if changed_id == ref_id
    ));
    assert_eq!(
        catalog
            .get_reference(ref_id)
            .expect("get reference")
            .expect("reference")
            .sha256,
        old_digest
    );
    assert_eq!(
        fs::read(&marker).expect("state marker readable"),
        b"p04 state marker"
    );

    catalog
        .remove_reference(ref_id)
        .expect("remove stale reference");
    let recovered = import(&mut catalog, &path, &ImportOptions::default()).expect("re-import");
    assert_ne!(recovered.reference().sha256, old_digest);
    assert_eq!(catalog.list_references().expect("references").len(), 1);
}

// The explicit replace policy hashes the new bytes, updates one reference and
// must not leave an orphan content row when the old digest is no longer used.
#[test]
fn explicit_replace_policy_updates_a_changed_path() {
    let (root, mut catalog) = catalog_for("catalog-replace");
    let path = simple_ipsw(&root.join("image.ipsw"), &["Mac14,2"]);
    let first = import(&mut catalog, &path, &ImportOptions::default()).expect("first import");
    let old_digest = first.reference().sha256;
    simple_ipsw(&path, &["Mac14,3"]);

    let options = ImportOptions {
        on_changed: ChangedPathPolicy::ReplaceReference,
        ..ImportOptions::default()
    };
    let replaced = import(&mut catalog, &path, &options).expect("replace import");
    let ImportOutcome::Imported {
        replaced: was_replaced,
        deduplicated,
        reference,
        ..
    } = replaced
    else {
        panic!("replace should produce an imported outcome");
    };
    assert!(was_replaced);
    assert!(!deduplicated);
    assert_ne!(reference.sha256, old_digest);
    assert_eq!(catalog.list_references().expect("references").len(), 1);
    assert_eq!(catalog.list_contents().expect("contents").len(), 1);
}

// Cancellation during hashing happens before the transaction, so the catalog
// must be empty and a later retry must succeed.
#[test]
fn cancellation_during_import_leaves_catalog_empty() {
    let (root, mut catalog) = catalog_for("catalog-cancel");
    let path = padded_ipsw(&root.join("image.ipsw"), 4 * 1024 * 1024);
    let token = CancelToken::new();
    let mut sink = CancelOnHash {
        token: token.clone(),
    };
    let options = ImportOptions {
        cancel: token,
        ..ImportOptions::default()
    };
    assert!(matches!(
        catalog.import_ipsw(&IpswInspector, &path, &options, &mut sink),
        Err(ImageError::Cancelled)
    ));
    assert!(catalog.list_references().expect("references").is_empty());
    assert!(catalog.list_contents().expect("contents").is_empty());

    let retry = import(&mut catalog, &path, &ImportOptions::default()).expect("retry import");
    assert_eq!(
        retry.reference().size_bytes,
        fs::metadata(&path).expect("metadata").len()
    );
    assert_eq!(catalog.list_references().expect("references").len(), 1);
}

// Cancellation announced at the commit phase must roll back the transaction;
// no reference or content row may survive a cancelled import.
#[test]
fn cancellation_during_commit_rolls_back_transaction() {
    let (root, mut catalog) = catalog_for("catalog-commit-cancel");
    let path = simple_ipsw(&root.join("image.ipsw"), &["Mac14,2"]);
    let token = CancelToken::new();
    let mut sink = CancelOnCommit {
        token: token.clone(),
    };
    let options = ImportOptions {
        cancel: token,
        ..ImportOptions::default()
    };
    assert!(matches!(
        catalog.import_ipsw(&IpswInspector, &path, &options, &mut sink),
        Err(ImageError::Cancelled)
    ));
    assert!(catalog.list_references().expect("references").is_empty());
    assert!(catalog.list_contents().expect("contents").is_empty());

    let retry = import(&mut catalog, &path, &ImportOptions::default()).expect("retry");
    assert_eq!(catalog.list_references().expect("references").len(), 1);
    assert_eq!(retry.reference().sha256, {
        Sha256Digest::from_hex(&common::sha256(&read_file(&path))).expect("digest")
    });
}

// Concurrent growth is detected as FileChanged, leaves no partial rows, and a
// stable retry proves error recovery.
#[test]
fn file_change_during_import_leaves_catalog_empty_and_recovers() {
    let (root, mut catalog) = catalog_for("catalog-file-change");
    let path = padded_ipsw(&root.join("image.ipsw"), 4 * 1024 * 1024);
    let mut sink = AppendOnce {
        path: path.clone(),
        appended: false,
    };
    assert!(matches!(
        catalog.import_ipsw(&IpswInspector, &path, &ImportOptions::default(), &mut sink),
        Err(ImageError::FileChanged { .. })
    ));
    assert!(sink.appended);
    assert!(catalog.list_references().expect("references").is_empty());
    assert!(catalog.list_contents().expect("contents").is_empty());

    let retry = import(&mut catalog, &path, &ImportOptions::default()).expect("retry import");
    assert_eq!(
        retry.reference().size_bytes,
        fs::metadata(&path).expect("metadata").len()
    );
}

// The catalog must be a separate file under images/ and must never open or
// migrate P04's state.db.
#[test]
fn catalog_uses_a_separate_file_and_never_touches_state_db() {
    let root = unique_dir("catalog-separate");
    let marker = root.join("state.db");
    write_file(&marker, b"p04 state marker");
    let marker_before = file_snapshot(&marker);

    let catalog = ImageCatalog::open(&root).expect("open catalog");
    assert_eq!(
        catalog.path().file_name().and_then(|name| name.to_str()),
        Some(CATALOG_FILE_NAME)
    );
    assert!(
        catalog
            .path()
            .components()
            .any(|component| component.as_os_str() == "images")
    );
    drop(catalog);

    assert!(matches!(
        ImageCatalog::open_database(&marker),
        Err(ImageError::CatalogPathRejected { .. })
    ));
    assert_eq!(file_snapshot(&marker), marker_before);
    assert!(sqlite_sidecars(&root).is_empty());
}

// Import rejects directories and missing paths before any database work.
#[test]
fn import_rejects_directory_and_missing_paths() {
    let (root, mut catalog) = catalog_for("catalog-invalid-paths");
    assert!(matches!(
        import(&mut catalog, &root, &ImportOptions::default()),
        Err(ImageError::NotRegularFile { .. })
    ));
    let missing = root.join("missing.ipsw");
    assert!(matches!(
        import(&mut catalog, &missing, &ImportOptions::default()),
        Err(ImageError::Io { .. })
    ));
}

// Reference counts are derived from the join, not cached in content rows, so a
// stale duplicate cannot hide the real sharing relationship.
#[test]
fn list_contents_reports_reference_counts() {
    let (root, mut catalog) = catalog_for("catalog-counts");
    let first_path = simple_ipsw(&root.join("first.ipsw"), &["Mac14,2"]);
    let bytes = read_file(&first_path);
    let second_path = root.join("second.ipsw");
    write_file(&second_path, &bytes);
    import(&mut catalog, &first_path, &ImportOptions::default()).expect("first");
    import(&mut catalog, &second_path, &ImportOptions::default()).expect("second");
    let contents = catalog.list_contents().expect("contents");
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0].reference_count, 2);
    assert_eq!(contents[0].metadata.product_version(), "27.2.1");
}

/// Reads application id and user version directly from the SQLite header; this
/// avoids opening a second connection while the catalog is still live.
fn header_fields(path: &Path) -> (i32, i64) {
    let bytes = fs::read(path).expect("catalog header bytes");
    assert!(bytes.len() >= 72);
    let application_id = i32::from_be_bytes(bytes[68..72].try_into().expect("app id bytes"));
    let user_version = i32::from_be_bytes(bytes[60..64].try_into().expect("version bytes"));
    (application_id, i64::from(user_version))
}

/// Creates a genuine, closed SQLite database with a foreign owner id.
fn write_foreign_sqlite(path: &Path) {
    let connection = Connection::open(path).expect("foreign sqlite");
    connection
        .execute_batch("CREATE TABLE foreign_data (id INTEGER); PRAGMA user_version = 7;")
        .expect("foreign schema");
}

/// Creates a database with the TaoVM application id and version but the wrong
/// table shape, exercising the post-header schema check.
fn write_owned_wrong_schema(path: &Path) {
    let connection = Connection::open(path).expect("wrong schema sqlite");
    connection
        .pragma_update(None, "application_id", CATALOG_APPLICATION_ID)
        .expect("app id");
    connection
        .pragma_update(None, "user_version", SCHEMA_VERSION)
        .expect("version");
    connection
        .execute_batch("CREATE TABLE image_contents (content_id INTEGER);")
        .expect("wrong table");
}

/// Creates a valid-looking header with the TaoVM owner id but an invalid page
/// size, forcing the read-only SQLite validation to reject it.
fn write_corrupt_owned_sqlite(path: &Path) {
    let mut bytes = vec![0_u8; 512];
    bytes[0..16].copy_from_slice(b"SQLite format 3\0");
    bytes[16..18].copy_from_slice(&0_u16.to_be_bytes());
    bytes[60..64].copy_from_slice(&(SCHEMA_VERSION as i32).to_be_bytes());
    bytes[68..72].copy_from_slice(&CATALOG_APPLICATION_ID.to_be_bytes());
    write_file(path, &bytes);
}

// A real SQLite database owned by another application must be rejected before
// any WAL pragma, byte change or sidecar appears.
#[test]
fn foreign_sqlite_is_rejected_unchanged_without_sidecars() {
    let root = unique_dir("catalog-foreign");
    let path = root.join(CATALOG_FILE_NAME);
    write_foreign_sqlite(&path);
    let before = file_snapshot(&path);
    assert!(matches!(
        ImageCatalog::open_database(&path),
        Err(ImageError::CatalogForeign {
            application_id: 0,
            ..
        })
    ));
    assert_eq!(file_snapshot(&path), before);
    assert!(sqlite_sidecars(&root).is_empty());
}

// Zero-byte placeholders are not adopted; they could belong to another tool.
#[test]
fn empty_existing_catalog_is_rejected_unchanged() {
    let root = unique_dir("catalog-empty");
    let path = root.join(CATALOG_FILE_NAME);
    write_file(&path, b"");
    let before = file_snapshot(&path);
    assert!(matches!(
        ImageCatalog::open_database(&path),
        Err(ImageError::CatalogEmpty { .. })
    ));
    assert_eq!(file_snapshot(&path), before);
    assert!(sqlite_sidecars(&root).is_empty());
}

// A non-SQLite file with the expected name is rejected by header bytes, before
// SQLite can interpret or journal it.
#[test]
fn non_sqlite_catalog_is_rejected_unchanged() {
    let root = unique_dir("catalog-not-sqlite");
    let path = root.join(CATALOG_FILE_NAME);
    write_file(&path, &vec![0x41_u8; 256]);
    let before = file_snapshot(&path);
    assert!(matches!(
        ImageCatalog::open_database(&path),
        Err(ImageError::CatalogNotSqlite { .. })
    ));
    assert_eq!(file_snapshot(&path), before);
    assert!(sqlite_sidecars(&root).is_empty());
}

// A future user_version is rejected from the raw header; it must not be
// migrated or opened read-write.
#[test]
fn future_catalog_version_is_rejected_unchanged() {
    let root = unique_dir("catalog-future");
    let path = root.join(CATALOG_FILE_NAME);
    let connection = Connection::open(&path).expect("future sqlite");
    connection
        .pragma_update(None, "application_id", CATALOG_APPLICATION_ID)
        .expect("app id");
    connection
        .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
        .expect("future version");
    drop(connection);
    let before = file_snapshot(&path);
    assert!(matches!(
        ImageCatalog::open_database(&path),
        Err(ImageError::UnsupportedSchema { found, .. }) if found == SCHEMA_VERSION + 1
    ));
    assert_eq!(file_snapshot(&path), before);
    assert!(sqlite_sidecars(&root).is_empty());
}

// A database with the right owner id but the wrong table/index/column shape is
// not repaired in place; it is rejected before WAL is enabled.
#[test]
fn owned_but_wrong_schema_is_rejected_unchanged() {
    let root = unique_dir("catalog-wrong-schema");
    let path = root.join(CATALOG_FILE_NAME);
    write_owned_wrong_schema(&path);
    let before = file_snapshot(&path);
    assert!(matches!(
        ImageCatalog::open_database(&path),
        Err(ImageError::CatalogSchemaMismatch { .. })
    ));
    assert_eq!(file_snapshot(&path), before);
    assert!(sqlite_sidecars(&root).is_empty());
}

// Corrupt pages under a valid owner id are rejected read-only; the file is not
// repaired and no sidecar is established.
#[test]
fn corrupt_owned_sqlite_is_rejected_unchanged() {
    let root = unique_dir("catalog-corrupt");
    let path = root.join(CATALOG_FILE_NAME);
    write_corrupt_owned_sqlite(&path);
    let before = file_snapshot(&path);
    assert!(matches!(
        ImageCatalog::open_database(&path),
        Err(ImageError::CatalogCorrupt { .. })
    ));
    assert_eq!(file_snapshot(&path), before);
    assert!(sqlite_sidecars(&root).is_empty());
}

// A link at the catalog filename must be rejected rather than followed, so a
// foreign target cannot be opened or journaled.
#[test]
fn linked_catalog_file_is_rejected_without_touching_target() {
    let root = unique_dir("catalog-file-link");
    let target = root.join("target");
    fs::create_dir_all(&target).expect("link target");
    let link = root.join(CATALOG_FILE_NAME);
    assert!(
        create_directory_link(&link, &target),
        "test environment could not create a directory link"
    );
    let before = directory_entries(&target);
    assert!(matches!(
        ImageCatalog::open_database(&link),
        Err(ImageError::LinkRejected { .. })
    ));
    assert_eq!(directory_entries(&target), before);
}

// A junction at the images directory must be rejected before any create_dir_all
// could write into its target.
#[test]
fn images_junction_is_rejected_before_creation() {
    let root = unique_dir("catalog-images-junction");
    let target = root.join("target");
    fs::create_dir_all(&target).expect("junction target");
    let images = root.join("images");
    assert!(
        create_directory_link(&images, &target),
        "test environment could not create a directory link"
    );
    assert!(matches!(
        ImageCatalog::open(&root),
        Err(ImageError::LinkRejected { .. })
    ));
    assert!(directory_entries(&target).is_empty());
    assert!(!root.join("images").join(CATALOG_FILE_NAME).exists());
}

// A link in any existing parent component must stop the walker before it
// creates the missing data directory inside the link target.
#[test]
fn parent_junction_is_rejected_before_creation() {
    let base = unique_dir("catalog-parent-junction");
    let target = base.join("target");
    fs::create_dir_all(&target).expect("junction target");
    let linked_parent = base.join("linked-parent");
    assert!(
        create_directory_link(&linked_parent, &target),
        "test environment could not create a directory link"
    );
    let data_root = linked_parent.join("data");
    assert!(matches!(
        ImageCatalog::open(&data_root),
        Err(ImageError::LinkRejected { .. })
    ));
    assert!(directory_entries(&target).is_empty());
}

// A new catalog carries the TaoVM app id and schema version, and the RAII temp
// guard removes its reservation after both immediate open and normal close.
#[test]
fn new_catalog_is_initialised_with_identity() {
    let root = unique_dir("catalog-new-identity");
    let catalog = ImageCatalog::open(&root).expect("new catalog");
    let path = catalog.path().to_path_buf();
    assert_eq!(
        header_fields(&path),
        (CATALOG_APPLICATION_ID, SCHEMA_VERSION)
    );
    assert_no_init_files(&root.join("images"));
    assert!(catalog.list_references().expect("references").is_empty());
    drop(catalog);
    assert_no_init_files(&root.join("images"));
    let reopened = ImageCatalog::open(&root).expect("reopen new catalog");
    assert_no_init_files(&root.join("images"));
    assert_eq!(
        header_fields(reopened.path()),
        (CATALOG_APPLICATION_ID, SCHEMA_VERSION)
    );
}

// The read-only URI encoder must survive common Windows user paths with spaces
// and non-ASCII characters; otherwise a valid catalog would be falsely rejected.
#[test]
fn unicode_and_space_data_path_reopens() {
    let base = unique_dir("catalog-unicode");
    let root = base.join("数据 目录");
    let mut catalog = ImageCatalog::open(&root).expect("open unicode path");
    let path = simple_ipsw(&root.join("镜像 文件.ipsw"), &["Mac14,2"]);
    import(&mut catalog, &path, &ImportOptions::default()).expect("import unicode path");
    drop(catalog);
    let reopened = ImageCatalog::open(&root).expect("reopen unicode path");
    assert_eq!(reopened.list_references().expect("references").len(), 1);
}

// An explicit expected digest is a request for fresh verification, even when
// the same path already has a trusted cached digest. It must re-hash and only
// then refresh verified_at.
#[test]
fn expected_digest_always_rehashes_cached_path() {
    let (root, mut catalog) = catalog_for("catalog-explicit-rehash");
    let path = simple_ipsw(&root.join("image.ipsw"), &["Mac14,2"]);
    let expected = Sha256Digest::from_hex(&common::sha256(&read_file(&path))).expect("digest");
    let options = ImportOptions {
        expected_sha256: Some(expected),
        ..ImportOptions::default()
    };
    let first = import(&mut catalog, &path, &options).expect("trusted import");
    assert_eq!(first.reference().trust, TrustState::TrustedDigest);
    assert!(first.reference().verified_at.is_some());

    let mut progress = CountHashes { events: 0 };
    let second = catalog
        .import_ipsw(&IpswInspector, &path, &options, &mut progress)
        .expect("explicit re-verification");
    assert!(progress.events > 0, "explicit expectation must hash again");
    assert!(matches!(
        second,
        ImportOutcome::Unchanged {
            hash_computed: true,
            ..
        }
    ));
    assert_eq!(second.reference().trust, TrustState::TrustedDigest);
    assert!(second.reference().verified_at.is_some());
}

// Identity-only reuse must not turn a new origin into a new trust proof or
// refresh the verification timestamp.
#[test]
fn identity_fast_path_does_not_promote_trust_or_origin() {
    let (root, mut catalog) = catalog_for("catalog-fast-path-trust");
    let path = simple_ipsw(&root.join("image.ipsw"), &["Mac14,2"]);
    let first = import(&mut catalog, &path, &ImportOptions::default()).expect("import");
    assert_eq!(first.reference().origin, ImageOrigin::Unknown);
    assert_eq!(first.reference().trust, TrustState::Unverified);
    assert!(first.reference().verified_at.is_none());

    let options = ImportOptions {
        origin: ImageOrigin::LocalFile,
        ..ImportOptions::default()
    };
    let mut progress = CountHashes { events: 0 };
    let second = catalog
        .import_ipsw(&IpswInspector, &path, &options, &mut progress)
        .expect("unchanged import");
    assert_eq!(progress.events, 0);
    assert!(matches!(
        second,
        ImportOutcome::Unchanged {
            hash_computed: false,
            ..
        }
    ));
    assert_eq!(second.reference().origin, ImageOrigin::Unknown);
    assert_eq!(second.reference().trust, TrustState::Unverified);
    assert!(second.reference().verified_at.is_none());
}

// Replacing changed content is a new object; trust and verification time from
// the old bytes must not be inherited.
#[test]
fn replace_resets_trust_and_verification_time() {
    let (root, mut catalog) = catalog_for("catalog-replace-trust");
    let path = simple_ipsw(&root.join("image.ipsw"), &["Mac14,2"]);
    let expected = Sha256Digest::from_hex(&common::sha256(&read_file(&path))).expect("digest");
    let trusted = ImportOptions {
        expected_sha256: Some(expected),
        ..ImportOptions::default()
    };
    let first = import(&mut catalog, &path, &trusted).expect("trusted import");
    assert!(first.reference().verified_at.is_some());
    simple_ipsw(&path, &["Mac14,3"]);

    let replaced = import(
        &mut catalog,
        &path,
        &ImportOptions {
            on_changed: ChangedPathPolicy::ReplaceReference,
            ..ImportOptions::default()
        },
    )
    .expect("replace");
    assert_eq!(replaced.reference().trust, TrustState::Unverified);
    assert!(replaced.reference().verified_at.is_none());
}

// Moving a verified file does not re-verify it and must not fabricate a newer
// verified_at; the old timestamp remains visible.
#[test]
fn relocation_preserves_verification_time_without_refreshing() {
    let (root, mut catalog) = catalog_for("catalog-relocate-trust");
    let old_path = simple_ipsw(&root.join("old.ipsw"), &["Mac14,2"]);
    let expected = Sha256Digest::from_hex(&common::sha256(&read_file(&old_path))).expect("digest");
    let trusted = ImportOptions {
        expected_sha256: Some(expected),
        ..ImportOptions::default()
    };
    let imported = import(&mut catalog, &old_path, &trusted).expect("trusted import");
    let verified_at = imported.reference().verified_at.expect("verified_at");
    let ref_id = imported.reference().ref_id;
    let new_path = root.join("moved.ipsw");
    fs::rename(&old_path, &new_path).expect("rename");
    let relocated = catalog
        .relocate_reference(ref_id, &new_path)
        .expect("relocate");
    assert_eq!(relocated.trust, TrustState::TrustedDigest);
    assert_eq!(relocated.verified_at, Some(verified_at));
}

// Two workers opening a fresh catalog and importing different files must not
// corrupt schema, references or content; the reopened catalog sees both.
#[test]
fn concurrent_open_and_imports_do_not_corrupt_catalog() {
    let root = unique_dir("catalog-concurrent");
    let first = simple_ipsw(&root.join("first.ipsw"), &["Mac14,2"]);
    let second = simple_ipsw(&root.join("second.ipsw"), &["Mac14,3"]);
    thread::scope(|scope| {
        let first_root = &root;
        let first_path = &first;
        let handle = scope.spawn(move || -> taovm_images::Result<()> {
            let mut catalog = ImageCatalog::open(first_root)?;
            catalog.import_ipsw(
                &IpswInspector,
                first_path,
                &ImportOptions::default(),
                &mut (),
            )?;
            Ok(())
        });
        let second_root = &root;
        let second_path = &second;
        let handle2 = scope.spawn(move || -> taovm_images::Result<()> {
            let mut catalog = ImageCatalog::open(second_root)?;
            catalog.import_ipsw(
                &IpswInspector,
                second_path,
                &ImportOptions::default(),
                &mut (),
            )?;
            Ok(())
        });
        handle.join().expect("first thread").expect("first import");
        handle2
            .join()
            .expect("second thread")
            .expect("second import");
    });
    let reopened = ImageCatalog::open(&root).expect("reopen concurrent catalog");
    assert_no_init_files(&root.join("images"));
    let references = reopened.list_references().expect("references");
    assert_eq!(references.len(), 2);
    assert_eq!(reopened.list_contents().expect("contents").len(), 2);
    assert_ne!(references[0].sha256, references[1].sha256);
}

// ---------------------------------------------------------------------------
// P07b rework: tolerant listing, cross-store checks and concurrent imports
// ---------------------------------------------------------------------------

// A single malformed row must not hide healthy references. The issue keeps the
// ref id so the caller can remove exactly that row.
#[test]
fn corrupt_row_is_reported_with_its_id_and_can_be_removed() {
    let (root, mut catalog) = catalog_for("catalog-tolerant");
    let first_path = simple_ipsw(&root.join("first.ipsw"), &["Mac14,2"]);
    let second_path = simple_ipsw(&root.join("second.ipsw"), &["Mac14,3"]);
    let first = import(&mut catalog, &first_path, &ImportOptions::default()).expect("first");
    let second = import(&mut catalog, &second_path, &ImportOptions::default()).expect("second");
    let broken_id = second.reference().ref_id;
    let catalog_path = catalog.path().to_path_buf();
    drop(catalog);

    let connection = Connection::open(&catalog_path).expect("open catalog for corruption");
    connection
        .execute(
            "UPDATE image_contents SET metadata_json = '{'
             WHERE content_id = (SELECT content_id FROM image_references WHERE ref_id = ?1)",
            [broken_id],
        )
        .expect("corrupt one metadata row");
    drop(connection);

    let mut catalog = ImageCatalog::open(&root).expect("reopen tolerant catalog");
    let (references, issues) = catalog.list_references_tolerant().expect("tolerant list");
    assert_eq!(references.len(), 1);
    assert_eq!(references[0].ref_id, first.reference().ref_id);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].ref_id, broken_id);
    assert!(!issues[0].detail.is_empty());
    // The strict form still fails rather than hiding the row.
    assert!(matches!(
        catalog.list_references(),
        Err(ImageError::CatalogCorrupt { .. })
    ));

    let removed = catalog
        .remove_reference(issues[0].ref_id)
        .expect("remove broken reference");
    assert_eq!(removed.ref_id, broken_id);
    assert!(second_path.exists(), "removing a reference keeps the file");
    let (references, issues) = catalog
        .list_references_tolerant()
        .expect("clean tolerant list");
    assert_eq!(references.len(), 1);
    assert!(issues.is_empty());
    assert_eq!(catalog.list_contents().expect("contents").len(), 1);
}

// A caller check runs inside the removal transaction. A refusal must roll back
// before deleting the reference or its content row.
#[test]
fn checked_removal_refusal_leaves_reference_and_content_intact() {
    let (root, mut catalog) = catalog_for("catalog-remove-check");
    let path = simple_ipsw(&root.join("image.ipsw"), &["Mac14,2"]);
    let outcome = import(&mut catalog, &path, &ImportOptions::default()).expect("import");
    let ref_id = outcome.reference().ref_id;
    let check =
        CommitCheck::new(|reported: i64| Err(ImageError::ReferenceInUse { ref_id: reported }));
    assert!(matches!(
        catalog.remove_reference_checked(ref_id, Some(&check)),
        Err(ImageError::ReferenceInUse { ref_id: reported }) if reported == ref_id
    ));
    assert_eq!(catalog.list_references().expect("references").len(), 1);
    assert_eq!(catalog.list_contents().expect("contents").len(), 1);
    assert!(path.exists());

    // Without the check the same row can be removed explicitly.
    catalog
        .remove_reference_checked(ref_id, None)
        .expect("unchecked removal");
    assert!(catalog.list_references().expect("references").is_empty());
    assert!(catalog.list_contents().expect("contents").is_empty());
    assert!(path.exists());
}

// Two workers importing the same path must converge on one reference instead of
// a UNIQUE(path) failure. The in-transaction re-read decides insert vs reuse.
#[test]
fn concurrent_same_path_imports_converge_on_one_reference() {
    let root = unique_dir("catalog-same-path");
    let path = padded_ipsw(&root.join("same.ipsw"), 4 * 1024 * 1024);
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let outcomes = thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..2 {
            let root = &root;
            let path = &path;
            let barrier = barrier.clone();
            handles.push(scope.spawn(move || {
                let mut catalog = ImageCatalog::open(root)?;
                barrier.wait();
                catalog.import_ipsw(&IpswInspector, path, &ImportOptions::default(), &mut ())
            }));
        }
        handles
            .into_iter()
            .map(|handle| handle.join().expect("import thread"))
            .collect::<Vec<_>>()
    });
    assert!(
        outcomes.iter().all(Result::is_ok),
        "concurrent imports must not fail: {outcomes:?}"
    );
    let catalog = ImageCatalog::open(&root).expect("reopen");
    assert_eq!(catalog.list_references().expect("references").len(), 1);
    assert_eq!(catalog.list_contents().expect("contents").len(), 1);
}

// The write guard is a real SQLite write lock: a removal cannot complete while a
// caller holds it, and succeeds after the guard is released.
#[test]
fn write_guard_serializes_with_reference_removal() {
    use std::sync::mpsc;
    use std::time::Duration;

    let (root, mut catalog) = catalog_for("catalog-write-guard");
    let path = simple_ipsw(&root.join("image.ipsw"), &["Mac14,2"]);
    let outcome = import(&mut catalog, &path, &ImportOptions::default()).expect("import");
    let ref_id = outcome.reference().ref_id;
    drop(catalog);

    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (started_tx, started_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    thread::scope(|scope| {
        let root_ref = &root;
        let guard_held = held_tx;
        let guard_release = release_rx;
        let guard_thread = scope.spawn(move || {
            let catalog = ImageCatalog::open(root_ref).expect("guard catalog");
            catalog
                .with_write_guard(|| {
                    guard_held.send(()).expect("signal held");
                    guard_release.recv().expect("wait release");
                    Ok::<(), ImageError>(())
                })
                .expect("guard acquisition")
                .expect("guard action");
        });
        held_rx.recv().expect("guard is held");

        let remove_started = started_tx;
        let remove_done = done_tx;
        let remove_thread = scope.spawn(move || {
            let mut catalog = ImageCatalog::open(root_ref).expect("remove catalog");
            remove_started.send(()).expect("signal start");
            let result = catalog.remove_reference_checked(ref_id, None);
            remove_done.send(()).expect("signal done");
            result
        });
        started_rx.recv().expect("removal started");
        thread::sleep(Duration::from_millis(80));
        assert!(
            done_rx.try_recv().is_err(),
            "removal must wait while the write guard is held"
        );
        release_tx.send(()).expect("release guard");
        let removed = remove_thread
            .join()
            .expect("remove thread")
            .expect("removal");
        assert_eq!(removed.ref_id, ref_id);
        done_rx.recv().expect("removal completed");
        guard_thread.join().expect("guard thread");
    });
    let catalog = ImageCatalog::open(&root).expect("reopen");
    assert!(catalog.list_references().expect("references").is_empty());
}

// Relocating onto a path already used by another reference must return the path
// conflict, not a generic concurrent-import error, and must not rewrite the row.
#[test]
fn relocation_rejects_a_path_already_referenced() {
    let (root, mut catalog) = catalog_for("catalog-relocate-conflict");
    let original = simple_ipsw(&root.join("a.ipsw"), &["Mac14,2"]);
    let first = import(&mut catalog, &original, &ImportOptions::default()).expect("first");
    let first_id = first.reference().ref_id;
    let first_path = first.reference().path.clone();

    // Move the same file, then import the new path: a second reference with the
    // same identity and content now occupies `moved`.
    let moved = root.join("b.ipsw");
    fs::rename(&original, &moved).expect("move fixture");
    let second = import(&mut catalog, &moved, &ImportOptions::default()).expect("second");
    assert_eq!(
        second.reference().content_id,
        first.reference().content_id,
        "same bytes share one content row"
    );

    assert!(matches!(
        catalog.relocate_reference(first_id, &moved),
        Err(ImageError::PathAlreadyReferenced { .. })
    ));
    let stored = catalog
        .get_reference(first_id)
        .expect("get first")
        .expect("first exists");
    assert_eq!(
        stored.path, first_path,
        "conflict must not rewrite the path"
    );
}

// Replacing a path with the same bytes but a new file identity must refresh the
// stored identity; otherwise the immediate presence check would report Changed
// right after a successful import.
#[test]
fn same_content_with_new_identity_refreshes_identity_and_seen_time() {
    let (root, mut catalog) = catalog_for("catalog-same-content-new-identity");
    let path = simple_ipsw(&root.join("image.ipsw"), &["Mac14,2"]);
    let first = import(&mut catalog, &path, &ImportOptions::default()).expect("first");
    let digest = first.reference().sha256;
    let bytes = read_file(&path);
    let copy = root.join("copy.ipsw");
    write_file(&copy, &bytes);
    let moved = root.join("original.ipsw");
    fs::rename(&path, &moved).expect("move original aside");
    fs::rename(&copy, &path).expect("place identical copy");

    let replacement = ImportOptions {
        on_changed: ChangedPathPolicy::ReplaceReference,
        ..ImportOptions::default()
    };
    let outcome = import(&mut catalog, &path, &replacement).expect("same-content import");
    assert_eq!(outcome.reference().sha256, digest);
    assert!(matches!(outcome, ImportOutcome::Unchanged { .. }));

    let stored = catalog
        .get_reference(first.reference().ref_id)
        .expect("get reference")
        .expect("reference exists");
    let current =
        taovm_images::FileIdentity::from_metadata(&fs::metadata(&path).expect("current metadata"));
    assert!(
        stored.identity.matches(&current),
        "stored identity must match the file left at the path"
    );
    assert!(stored.last_seen_at >= first.reference().last_seen_at);
}

/// Builds one small valid Ubuntu ISO tree for the metadata-refresh test.
fn small_ubuntu_iso(path: &Path) {
    const BOOT: &[u8] = &[0x00, 0xEF];
    let tree = vec![
        iso_dir(
            ".DISK",
            vec![iso_file(
                "INFO.;1",
                "Ubuntu 24.04.3 LTS \"Noble Numbat\" - Release amd64 (20250805)\n",
            )],
        ),
        iso_dir(
            "CASPER",
            vec![
                iso_file("VMLINUZ.;1", vec![1_u8; 64]),
                iso_file("INITRD.;1", vec![2_u8; 64]),
                iso_file("FILESYSTEM.SQUASHFS;1", squashfs_bytes(1_100_000)),
            ],
        ),
        iso_dir(
            "EFI",
            vec![iso_dir(
                "BOOT",
                vec![iso_file("BOOTX64.EFI;1", vec![0_u8; 512])],
            )],
        ),
    ];
    write_test_iso(path, "UBUNTU TEST", tree, Some(BOOT));
}

/// Rows written by a reader that assumed one `filesystem.squashfs` name carry
/// `facts_revision: 0` and an empty architecture list. Re-importing the same
/// unchanged path must re-hash once, re-inspect and repair the shared content
/// row, so every reference with that digest becomes bindable again.
#[test]
fn stale_iso_facts_are_refreshed_on_reimport() {
    let root = unique_dir("catalog-iso-refresh");
    let path = root.join("ubuntu.iso");
    small_ubuntu_iso(&path);
    let second_path = root.join("ubuntu-copy.iso");
    fs::copy(&path, &second_path).expect("copy fixture");
    let size = fs::metadata(&path).expect("fixture metadata").len();

    let mut catalog = ImageCatalog::open(&root).expect("open catalog");
    let options = ImportOptions::default();
    let first = catalog
        .import_image(&IsoInspector, &path, &options, &mut ())
        .expect("import origin");
    let second = catalog
        .import_image(&IsoInspector, &second_path, &options, &mut ())
        .expect("import copy");
    assert_eq!(
        first.reference().content_id,
        second.reference().content_id,
        "same bytes must share one content row"
    );
    assert_eq!(
        first.reference().metadata.iso().unwrap().facts_revision,
        taovm_images::ISO_FACTS_REVISION
    );
    drop(catalog);

    // Simulate a catalog written by the previous reader: the content row keeps
    // the old facts (no revision field, empty architectures, no Ubuntu record).
    let catalog_path = root.join("images").join(CATALOG_FILE_NAME);
    let connection = Connection::open(&catalog_path).expect("open raw catalog");
    let old_metadata = serde_json::json!({
        "format": "iso",
        "platform": "Linux（未识别发行版）",
        "product_version": "",
        "product_build": "",
        "display_name": "ISO 9660 OLD",
        "architectures": [],
        "ubuntu": null,
        "boot": {"bios": true, "uefi": true, "el_torito": true},
        "volume_label": "OLD",
        "root_entries": 0,
        "directories": 0,
        "entries": 0,
        "efi_boot_file": null,
        "file_size_bytes": size,
        "warnings": ["release file is present but the casper kernel, initrd or root file system is missing"]
    });
    connection
        .execute(
            "UPDATE image_contents SET metadata_json = ?1",
            [old_metadata.to_string()],
        )
        .expect("downgrade metadata");
    drop(connection);

    let mut reopened = ImageCatalog::open(&root).expect("reopen catalog");
    let refreshed = reopened
        .import_image(&IsoInspector, &path, &options, &mut ())
        .expect("reimport refreshes facts");
    assert!(matches!(
        refreshed,
        ImportOutcome::Unchanged {
            hash_computed: true,
            metadata_refreshed: true,
            ..
        }
    ));
    assert_eq!(
        refreshed.reference().metadata.iso().unwrap().architectures,
        vec![taovm_images::Architecture::X86_64]
    );
    assert_eq!(
        refreshed
            .reference()
            .metadata
            .iso()
            .unwrap()
            .product_version,
        "24.04.3 LTS"
    );
    assert_eq!(refreshed.reference().trust, TrustState::Unverified);

    // The shared content row and the second reference are repaired too.
    let sibling = reopened
        .get_reference(second.reference().ref_id)
        .expect("read sibling")
        .expect("sibling exists");
    assert_eq!(
        sibling.metadata.iso().unwrap().architectures,
        vec![taovm_images::Architecture::X86_64]
    );
    let contents = reopened.list_contents().expect("contents");
    assert_eq!(contents.len(), 1);
    assert_eq!(
        contents[0].metadata.iso().unwrap().architectures,
        vec![taovm_images::Architecture::X86_64]
    );

    // Once current, a repeated import is the plain identity fast path again.
    let plain = reopened
        .import_image(&IsoInspector, &path, &options, &mut ())
        .expect("plain reimport");
    assert!(matches!(
        plain,
        ImportOutcome::Unchanged {
            hash_computed: false,
            metadata_refreshed: false,
            ..
        }
    ));
}
