// @author kongweiguang
//!
//! Content-addressed local image reference catalog.
//!
//! The catalog stores metadata and references only. Importing never copies an
//! image and removing a reference never deletes one. Content identity is the
//! SHA-256 column, not a path: two references with different paths share one
//! content row when the streaming hash is equal.
//!
//! The database file is always `images/catalog.sqlite` under the caller's data
//! root. P04 owns `state.db`; this module rejects any other file name so an
//! accidental path mistake cannot migrate the wrong schema.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::error::{ImageError, Result};
use crate::fscheck;
use crate::hash::{self, HashOptions, Sha256Digest};
use crate::inspector::{ImageInspector, InspectOptions};
use crate::ipsw::IpswLimits;
use crate::iso::IsoLimits;
use crate::model::{FileIdentity, ImageFacts, ImageFormat, ImageOrigin, TrustState};
use crate::progress::{CancelToken, Progress, ProgressPhase, ProgressSink};

/// Fixed catalog file name. The parent directory is normally `<data>/images`.
pub const CATALOG_FILE_NAME: &str = "catalog.sqlite";

/// TaoVM images application id stored in the SQLite header.
///
/// The value is ASCII `TVIM`. It is written only into a freshly initialised
/// catalog and checked read-only before any journal-mode change, so an existing
/// database with this file name but another owner is never adopted.
pub const CATALOG_APPLICATION_ID: i32 = 0x5456_494D;

/// Current on-disk schema version stored in `PRAGMA user_version`.
pub const SCHEMA_VERSION: i64 = 2;

const CREATE_SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS image_contents (
    content_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256       TEXT    NOT NULL UNIQUE,
    size_bytes   INTEGER NOT NULL CHECK (size_bytes >= 0),
    format       TEXT    NOT NULL,
    metadata_json TEXT   NOT NULL,
    created_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS image_references (
    ref_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    content_id   INTEGER NOT NULL REFERENCES image_contents(content_id) ON DELETE CASCADE,
    path         TEXT    NOT NULL UNIQUE,
    display_name TEXT    NOT NULL,
    origin       TEXT    NOT NULL,
    trust        TEXT    NOT NULL,
    identity_json TEXT   NOT NULL,
    verified_at  INTEGER,
    added_at     INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_image_references_content
    ON image_references(content_id);
";

const EXPECTED_TABLES: [&str; 2] = ["image_contents", "image_references"];
const EXPECTED_INDEXES: [&str; 1] = ["idx_image_references_content"];
const CONTENT_COLUMNS: [&str; 6] = [
    "content_id:INTEGER:0:1",
    "sha256:TEXT:1:0",
    "size_bytes:INTEGER:1:0",
    "format:TEXT:1:0",
    "metadata_json:TEXT:1:0",
    "created_at:INTEGER:1:0",
];
const REFERENCE_COLUMNS: [&str; 10] = [
    "ref_id:INTEGER:0:1",
    "content_id:INTEGER:1:0",
    "path:TEXT:1:0",
    "display_name:TEXT:1:0",
    "origin:TEXT:1:0",
    "trust:TEXT:1:0",
    "identity_json:TEXT:1:0",
    "verified_at:INTEGER:0:0",
    "added_at:INTEGER:1:0",
    "last_seen_at:INTEGER:1:0",
];

/// Policy for a path that already has a reference but whose file identity
/// changed. `Reject` is the default so a background scan cannot silently swap
/// content behind an installed machine. `ReplaceReference` is an explicit user
/// action and still hashes the new bytes before writing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangedPathPolicy {
    /// Return [`ImageError::ExistingReferenceChanged`] without modifying the DB.
    Reject,
    /// Hash the changed file and update the existing reference to the new
    /// content. The old content row is removed only if no other reference uses
    /// it; no real file is touched.
    ReplaceReference,
}

/// Import policy.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// Provenance to record. `Unknown` is the safe default.
    pub origin: ImageOrigin,
    /// Optional digest supplied by a trusted source. A mismatch rejects the
    /// import and leaves the catalog unchanged.
    pub expected_sha256: Option<Sha256Digest>,
    /// Limits applied to the IPSW manifest read.
    pub limits: IpswLimits,
    /// Limits applied to the ISO 9660 directory walk and metadata read.
    pub iso_limits: IsoLimits,
    /// Cancellation observed during inspection, hashing and before commit.
    pub cancel: CancelToken,
    /// Behavior when the same canonical path changed identity.
    pub on_changed: ChangedPathPolicy,
    /// Optional cross-store gate run inside the import transaction, after the
    /// existing reference is re-read and before any replacement. The embedding
    /// application can refuse to replace a reference a machine still binds. It is
    /// called only for an actual replacement, never for the identity fast path or
    /// a same-content concurrent import.
    pub commit_check: Option<CommitCheck>,
}

/// Cross-store check called inside a catalog write transaction.
///
/// The catalog deliberately has no machine knowledge. The callback lets the
/// caller enforce its own invariant (for example usage) while the catalog write
/// lock is held, closing the read-then-write window. It must be short and must
/// not start another catalog write transaction.
#[derive(Clone)]
pub struct CommitCheck(
    std::sync::Arc<dyn Fn(i64) -> std::result::Result<(), ImageError> + Send + Sync>,
);

impl CommitCheck {
    /// Wrap a caller closure; the closure runs with the catalog write lock held.
    pub fn new(
        check: impl Fn(i64) -> std::result::Result<(), ImageError> + Send + Sync + 'static,
    ) -> Self {
        Self(std::sync::Arc::new(check))
    }

    /// Run the check for one reference id.
    pub fn call(&self, ref_id: i64) -> Result<()> {
        (self.0)(ref_id)
    }
}

impl std::fmt::Debug for CommitCheck {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CommitCheck(..)")
    }
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            origin: ImageOrigin::Unknown,
            expected_sha256: None,
            limits: IpswLimits::default(),
            iso_limits: IsoLimits::default(),
            cancel: CancelToken::new(),
            on_changed: ChangedPathPolicy::Reject,
            commit_check: None,
        }
    }
}

/// One reference joined with its content row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogReference {
    /// Reference identifier.
    pub ref_id: i64,
    /// Content identifier shared by equal SHA-256 values.
    pub content_id: i64,
    /// Canonical absolute path at the time of import/relocation.
    pub path: PathBuf,
    /// Display name derived from the path's final component.
    pub display_name: String,
    /// Content SHA-256.
    pub sha256: Sha256Digest,
    /// Content length.
    pub size_bytes: u64,
    /// Content format.
    pub format: ImageFormat,
    /// Container-specific facts. IPSW and ISO metadata are separate variants;
    /// the catalog serializes the inner value so existing IPSW rows keep their
    /// historical JSON shape.
    pub metadata: ImageFacts,
    /// Provenance supplied at import time.
    pub origin: ImageOrigin,
    /// Digest verification state.
    pub trust: TrustState,
    /// Unix timestamp of the last successful expected-digest check, or `None`
    /// if the current content has never been checked against a trusted
    /// expectation. This is intentionally separate from `last_seen_at` and is
    /// never refreshed by an identity-only fast path.
    pub verified_at: Option<i64>,
    /// Last filesystem identity observed for this reference.
    pub identity: FileIdentity,
    /// Unix timestamp when the reference was first added.
    pub added_at: i64,
    /// Unix timestamp of the last successful import/relocation/verification.
    pub last_seen_at: i64,
}

/// One reference row that could not be decoded.
///
/// `ref_id` is still available so the caller can remove the broken row by id;
/// the healthy rows remain usable instead of hiding the whole library.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferenceIssue {
    /// Row id, or `-1` if the id column itself could not be read.
    pub ref_id: i64,
    /// Sanitized decode error; no raw image bytes.
    pub detail: String,
}

/// One content row with its reference count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogContent {
    /// Content identifier.
    pub content_id: i64,
    /// Content SHA-256.
    pub sha256: Sha256Digest,
    /// Content length.
    pub size_bytes: u64,
    /// Content format.
    pub format: ImageFormat,
    /// Container-specific facts stored once per content.
    pub metadata: ImageFacts,
    /// Unix timestamp when the content was first imported.
    pub created_at: i64,
    /// Number of references currently pointing at this content.
    pub reference_count: u64,
}

/// Result of an import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImportOutcome {
    /// New reference, or an explicit replacement of a changed reference.
    Imported {
        /// Current reference state.
        reference: CatalogReference,
        /// Whether the content already existed and was reused by digest.
        deduplicated: bool,
        /// Always true for a newly hashed import.
        hash_computed: bool,
        /// Whether an existing changed reference was replaced.
        replaced: bool,
    },
    /// The same canonical path had an unchanged identity. A stored digest is
    /// reused unless the caller requested verification or the stored facts were
    /// produced by an older reader and must be re-derived.
    Unchanged {
        /// Current reference state.
        reference: CatalogReference,
        /// True when a full SHA-256 was actually re-run (explicit verification or
        /// a metadata refresh).
        hash_computed: bool,
        /// True when stale container facts were re-inspected and written back.
        #[serde(default)]
        metadata_refreshed: bool,
    },
}

impl ImportOutcome {
    /// Returns the current reference regardless of outcome.
    #[must_use]
    pub fn reference(&self) -> &CatalogReference {
        match self {
            Self::Imported { reference, .. } | Self::Unchanged { reference, .. } => reference,
        }
    }

    /// Reports whether the full file was hashed during this call.
    #[must_use]
    pub fn hash_computed(&self) -> bool {
        match self {
            Self::Imported { hash_computed, .. } | Self::Unchanged { hash_computed, .. } => {
                *hash_computed
            }
        }
    }

    /// Reports whether stale container facts were re-inspected and written back.
    #[must_use]
    pub fn metadata_refreshed(&self) -> bool {
        match self {
            Self::Imported { .. } => false,
            Self::Unchanged {
                metadata_refreshed, ..
            } => *metadata_refreshed,
        }
    }
}

/// Result of removing a reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalOutcome {
    /// Removed reference id.
    pub ref_id: i64,
    /// Content the reference pointed at.
    pub content_id: i64,
    /// True when the content row had no remaining references and was removed
    /// from the database. The real image file is never touched.
    pub content_removed: bool,
}

/// Result of explicit re-verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyOutcome {
    /// Current reference state.
    pub reference: CatalogReference,
    /// Digest computed during verification.
    pub digest: Sha256Digest,
    /// Bytes hashed.
    pub bytes_hashed: u64,
}

/// The local reference catalog.
///
/// `rusqlite::Connection` is owned by this type; move it to a dedicated worker
/// thread for background imports. It is intentionally not shared across
/// threads by the library.
pub struct ImageCatalog {
    connection: Connection,
    path: PathBuf,
}

impl ImageCatalog {
    /// Opens `<data_root>/images/catalog.sqlite`, creating the directory tree
    /// and schema only when the catalog does not exist. Only catalog state is
    /// created; no image is copied.
    pub fn open(data_root: &Path) -> Result<Self> {
        Self::open_database(&data_root.join("images").join(CATALOG_FILE_NAME))
    }

    /// Opens or atomically creates `<parent>/catalog.sqlite`.
    ///
    /// Existing files are identified read-only first: file type and links,
    /// SQLite header, application id, schema version and table shape. Only a
    /// complete match is reopened read-write; empty, foreign, future, corrupt
    /// and linked files are rejected without changing their bytes, mode or
    /// creating WAL/SHM sidecars. Any other file name is rejected so P04's
    /// `state.db` cannot enter this migration path.
    pub fn open_database(database_path: &Path) -> Result<Self> {
        let file_name = database_path.file_name().and_then(|name| name.to_str());
        if file_name != Some(CATALOG_FILE_NAME) {
            return Err(ImageError::CatalogPathRejected {
                path: database_path.to_path_buf(),
            });
        }
        let parent = database_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        // Never call create_dir_all: it follows junctions and could create the
        // catalog outside the requested data root. The walker validates every
        // existing component before creating the next one.
        let canonical_parent = fscheck::ensure_safe_directory_tree(parent)?;
        let path = canonical_parent.join(CATALOG_FILE_NAME);

        match fs::symlink_metadata(&path) {
            Ok(_) => {
                fscheck::validate_regular_path(&path)?;
                Self::open_existing(path)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Self::create_new(path),
            Err(error) => Err(fscheck::io_error(&path, error)),
        }
    }

    /// Canonical path of the open database.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Validates an existing catalog with read-only connections, then opens it
    /// read-write and enables WAL. The read-only phase uses `immutable=1` so it
    /// cannot create or update WAL/SHM sidecars on a rejected file.
    fn open_existing(path: PathBuf) -> Result<Self> {
        let header = read_catalog_header(&path)?;
        if header.application_id != CATALOG_APPLICATION_ID {
            return Err(ImageError::CatalogForeign {
                path,
                application_id: header.application_id,
                expected: CATALOG_APPLICATION_ID,
            });
        }
        if header.user_version != SCHEMA_VERSION {
            return Err(ImageError::UnsupportedSchema {
                found: header.user_version,
                supported: SCHEMA_VERSION,
            });
        }
        validate_existing_schema(&path)?;
        fscheck::validate_regular_path(&path)?;
        let connection = open_read_write(&path)?;
        Ok(Self { connection, path })
    }

    /// Initialises a unique temp database completely, fsyncs it, and publishes
    /// it with an atomic create-if-absent hard link. The destination is never
    /// written before publication, so a crash cannot leave a half-initialised
    /// `catalog.sqlite`. If another creator wins, the existing catalog is
    /// validated and the temp link is left untouched rather than deleted.
    fn create_new(path: PathBuf) -> Result<Self> {
        let parent = path
            .parent()
            .ok_or_else(|| ImageError::CatalogPathRejected { path: path.clone() })?;
        let temporary = create_temporary_database(parent)?;
        initialize_new_database(temporary.path())?;
        // `rename` replaces an existing destination on both Unix and Windows.
        // A second initializer could therefore overwrite a catalog that already
        // contains committed references. `hard_link` is create-if-absent: it
        // fails atomically when the destination exists.
        let publication = fs::hard_link(temporary.path(), &path);
        // RAII removes only this operation's temp link and any temp sidecars;
        // the published catalog remains as the authoritative allocation.
        drop(temporary);
        match publication {
            Ok(()) => Self::open_existing(path),
            Err(error) => {
                if fs::symlink_metadata(&path).is_ok() {
                    // Another writer won the race. Open and validate that file;
                    // never overwrite it.
                    Self::open_existing(path)
                } else {
                    Err(fscheck::io_error(&path, error))
                }
            }
        }
    }

    /// Lists all references, ordered by reference id.
    ///
    /// Strict form kept for callers that must see every row or nothing. The
    /// workbench uses [`Self::list_references_tolerant`] so one broken row cannot
    /// hide the rest.
    pub fn list_references(&self) -> Result<Vec<CatalogReference>> {
        let (references, issues) = self.list_references_tolerant()?;
        if let Some(issue) = issues.first() {
            return Err(ImageError::CatalogCorrupt {
                detail: issue.detail.clone(),
            });
        }
        Ok(references)
    }

    /// Lists every decodable reference and reports the rest instead of failing.
    ///
    /// A malformed JSON/discriminator row is returned as a [`ReferenceIssue`]
    /// with its `ref_id`; the caller can still remove it by id. Only a failure to
    /// prepare or step the query is a whole-library error.
    pub fn list_references_tolerant(&self) -> Result<(Vec<CatalogReference>, Vec<ReferenceIssue>)> {
        let mut statement = self.connection.prepare(
            "SELECT r.ref_id, r.content_id, r.path, r.display_name, c.sha256, c.size_bytes,
                    c.format, c.metadata_json, r.origin, r.trust, r.identity_json,
                    r.verified_at, r.added_at, r.last_seen_at
             FROM image_references r
             JOIN image_contents c ON c.content_id = r.content_id
             ORDER BY r.ref_id ASC",
        )?;
        let mut rows = statement.query([])?;
        let mut references = Vec::new();
        let mut issues = Vec::new();
        while let Some(row) = rows.next()? {
            // Read the id separately so a corrupt payload still carries the exact
            // row to remove. A type failure in the id column itself uses -1.
            let ref_id = row.get::<_, i64>(0).unwrap_or(-1);
            let decoded = stored_reference_from_row(row)
                .map_err(|error| error.to_string())
                .and_then(|stored| stored.into_reference().map_err(|error| error.to_string()));
            match decoded {
                Ok(reference) => references.push(reference),
                Err(detail) => issues.push(ReferenceIssue { ref_id, detail }),
            }
        }
        Ok((references, issues))
    }

    /// Lists all content records with reference counts.
    pub fn list_contents(&self) -> Result<Vec<CatalogContent>> {
        let mut statement = self.connection.prepare(
            "SELECT c.content_id, c.sha256, c.size_bytes, c.format, c.metadata_json,
                    c.created_at,
                    (SELECT COUNT(*) FROM image_references r WHERE r.content_id = c.content_id)
             FROM image_contents c
             ORDER BY c.content_id ASC",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })?;
        let mut contents = Vec::new();
        for row in rows {
            let (content_id, sha256, size_bytes, format, metadata_json, created_at, count) = row?;
            let format =
                ImageFormat::from_db(&format).ok_or_else(|| ImageError::CatalogCorrupt {
                    detail: "unknown image format in content row".to_string(),
                })?;
            let metadata = ImageFacts::from_metadata_json(format, &metadata_json)?;
            if metadata.format() != format {
                return Err(ImageError::CatalogCorrupt {
                    detail: "content format and metadata format disagree".to_string(),
                });
            }
            contents.push(CatalogContent {
                content_id,
                sha256: Sha256Digest::from_hex(&sha256)?,
                size_bytes: u64::try_from(size_bytes).map_err(|_| ImageError::CatalogCorrupt {
                    detail: "negative content size".to_string(),
                })?,
                format,
                metadata,
                created_at,
                reference_count: u64::try_from(count).unwrap_or(0),
            });
        }
        Ok(contents)
    }

    /// Returns a reference by id.
    pub fn get_reference(&self, ref_id: i64) -> Result<Option<CatalogReference>> {
        reference_by_id_in(&self.connection, ref_id)
    }

    /// Finds a reference by an existing path. Missing paths return `None`.
    pub fn find_reference_by_path(&self, path: &Path) -> Result<Option<CatalogReference>> {
        let canonical = match fs::canonicalize(path) {
            Ok(path) => path,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(fscheck::io_error(path, error)),
        };
        self.reference_by_canonical_path(&canonical)
    }

    /// Looks up by the canonical path already produced by `open_regular`.
    /// Keeping this private prevents callers from bypassing path validation.
    fn reference_by_canonical_path(&self, path: &Path) -> Result<Option<CatalogReference>> {
        reference_by_path_in(&self.connection, path)
    }

    /// Imports a local image reference with the supplied inspector.
    ///
    /// A new path always goes through a bounded content read and a streaming
    /// SHA-256. The transaction is written only after both complete and the
    /// digest expectation, if any, matches. Cancellation or a changed file
    /// therefore leaves no partial row.
    ///
    /// The manager passes the inspector that matches the detected container
    /// (IPSW or ISO). The catalog itself stays format-neutral: it stores the
    /// facts the inspector proves and never infers a format from a path.
    pub fn import_image(
        &mut self,
        inspector: &dyn ImageInspector,
        path: &Path,
        options: &ImportOptions,
        progress: &mut dyn ProgressSink,
    ) -> Result<ImportOutcome> {
        self.import_image_with_references(
            inspector,
            path,
            options,
            progress,
            crate::apple::APPLE_REFERENCES,
        )
    }

    /// Imports an IPSW reference, hashing it once unless the same path is
    /// unchanged.
    ///
    /// Kept as a named entry point for callers that already know the file is an
    /// IPSW (examples, evidence runs and the existing tests). The production
    /// path uses [`Self::import_image`] after content detection.
    pub fn import_ipsw(
        &mut self,
        inspector: &dyn ImageInspector,
        path: &Path,
        options: &ImportOptions,
        progress: &mut dyn ProgressSink,
    ) -> Result<ImportOutcome> {
        self.import_image(inspector, path, options, progress)
    }

    /// Imports an IPSW with an explicit reviewed Apple reference table.
    ///
    /// Retained for the promotion tests, which prove that only a full field
    /// match against a reviewed record upgrades trust.
    pub fn import_ipsw_with_references(
        &mut self,
        inspector: &dyn ImageInspector,
        path: &Path,
        options: &ImportOptions,
        progress: &mut dyn ProgressSink,
        references: &[crate::apple::AppleReference],
    ) -> Result<ImportOutcome> {
        self.import_image_with_references(inspector, path, options, progress, references)
    }

    /// Import with an explicit reviewed Apple reference table.
    ///
    /// The table is a parameter rather than a hidden global so the upgrade rule
    /// can be tested with a synthetic image whose digest is known. It is consulted
    /// only for IPSW facts: an ISO never inherits an Apple record, and the stored
    /// trust is always decided from the bytes read in this call.
    pub fn import_image_with_references(
        &mut self,
        inspector: &dyn ImageInspector,
        path: &Path,
        options: &ImportOptions,
        progress: &mut dyn ProgressSink,
        references: &[crate::apple::AppleReference],
    ) -> Result<ImportOutcome> {
        options.cancel.check()?;
        let opened = fscheck::open_regular(path)?;
        let before = opened.identity.clone();
        let canonical = opened.canonical_path.clone();
        drop(opened.file);
        if before.size_bytes == 0 {
            return Err(ImageError::EmptyFile { path: canonical });
        }

        let existing = self.reference_by_canonical_path(&canonical)?;

        if let Some(existing) = &existing {
            if existing.identity.matches(&before) {
                if let Some(expected) = options.expected_sha256 {
                    // A cached digest is not a fresh verification. Even when the
                    // stored trust is already `TrustedDigest`, an explicit
                    // expected digest forces a real re-hash and updates the
                    // verification timestamp only after it matches.
                    let report = hash::hash_file(
                        path,
                        &HashOptions {
                            cancel: options.cancel.clone(),
                            ..HashOptions::default()
                        },
                        progress,
                    )?;
                    if report.digest != expected {
                        return Err(ImageError::DigestMismatch {
                            expected,
                            actual: report.digest,
                        });
                    }
                    if report.digest != existing.sha256
                        || report.bytes_hashed != existing.size_bytes
                    {
                        return Err(ImageError::ReferenceContentMismatch {
                            ref_id: existing.ref_id,
                        });
                    }
                    let trust = if existing.metadata.ipsw().is_some_and(|ipsw| {
                        crate::apple::match_reference(
                            references,
                            &report.digest,
                            report.bytes_hashed,
                            ipsw.format,
                            ipsw,
                        )
                        .is_some()
                    }) {
                        TrustState::ReferenceVerified
                    } else {
                        // The caller supplied the expected value; the library
                        // cannot judge its origin, so this is not official.
                        TrustState::TrustedDigest
                    };
                    if existing.metadata.needs_metadata_refresh() {
                        // An explicit expected digest also repairs facts produced
                        // by an older reader; the already computed report is
                        // reused so the file is not hashed twice.
                        return self.refresh_with_report(
                            path,
                            existing,
                            &before,
                            &report,
                            inspector,
                            options,
                            progress,
                            Some(trust),
                        );
                    }
                    let updated = self.get_reference(existing.ref_id)?.ok_or(
                        ImageError::ReferenceNotFound {
                            ref_id: existing.ref_id,
                        },
                    )?;
                    return Ok(ImportOutcome::Unchanged {
                        reference: updated,
                        hash_computed: true,
                        metadata_refreshed: false,
                    });
                }
                if existing.metadata.needs_metadata_refresh() {
                    // Identity-only reuse would keep facts that an older reader
                    // derived incorrectly (for example an empty architecture
                    // list). Re-hash once so the refreshed facts belong to the
                    // same bytes as the stored digest, then inspect again.
                    let report = hash::hash_file(
                        path,
                        &HashOptions {
                            cancel: options.cancel.clone(),
                            ..HashOptions::default()
                        },
                        progress,
                    )?;
                    return self.refresh_with_report(
                        path, existing, &before, &report, inspector, options, progress, None,
                    );
                }
                // Identity-only reuse: no new digest, no trust upgrade and no
                // verified_at refresh. A changed origin is not applied here.
                return Ok(ImportOutcome::Unchanged {
                    reference: existing.clone(),
                    hash_computed: false,
                    metadata_refreshed: false,
                });
            }
            if options.on_changed == ChangedPathPolicy::Reject {
                return Err(ImageError::ExistingReferenceChanged {
                    ref_id: existing.ref_id,
                    path: canonical,
                });
            }
        }

        let metadata = inspector.inspect(
            path,
            &InspectOptions {
                limits: options.limits.clone(),
                iso_limits: options.iso_limits.clone(),
                cancel: options.cancel.clone(),
            },
            progress,
        )?;
        if metadata.file_size_bytes() != before.size_bytes {
            return Err(ImageError::FileChanged { path: canonical });
        }

        let report = hash::hash_file(
            path,
            &HashOptions {
                cancel: options.cancel.clone(),
                ..HashOptions::default()
            },
            progress,
        )?;
        if !before.matches(&report.identity) || report.bytes_hashed != before.size_bytes {
            return Err(ImageError::FileChanged { path: canonical });
        }
        fscheck::ensure_path_identity(path, &before)?;
        if let Some(expected) = options.expected_sha256
            && report.digest != expected
        {
            return Err(ImageError::DigestMismatch {
                expected,
                actual: report.digest,
            });
        }
        self.commit_import(
            &canonical, &metadata, &report, options, progress, references,
        )
    }

    /// Commits one inspected/hashed import.
    ///
    /// The existing reference is re-read inside the `BEGIN IMMEDIATE`
    /// transaction. The pre-import lookup is only a fast path: another process may
    /// have imported or removed this path while the hash was running, so the
    /// decision to insert, reuse or replace is made under the write lock. A
    /// concurrent same-content import therefore becomes `Unchanged` instead of a
    /// UNIQUE(path) failure.
    fn commit_import(
        &mut self,
        canonical: &Path,
        metadata: &ImageFacts,
        report: &hash::HashReport,
        options: &ImportOptions,
        progress: &mut dyn ProgressSink,
        references: &[crate::apple::AppleReference],
    ) -> Result<ImportOutcome> {
        options.cancel.check()?;
        progress.on_progress(Progress::new(ProgressPhase::Committing, 0, None));
        let now = unix_now();
        let path_text = canonical.to_string_lossy().into_owned();
        let display_name = display_name(canonical);
        let sha256_text = report.digest.to_string();
        let format_text = metadata.format().as_str();
        let metadata_json = metadata.to_metadata_json()?;
        let identity_json = serde_json::to_string(&report.identity)?;
        // Trust is decided from this call's streamed bytes. A reviewed Apple
        // record outranks a caller-supplied expected digest; a pasted value is
        // never promoted to "official source". ISO facts are deliberately not
        // compared with the Apple table: the two formats stay isolated.
        let matched_reference = metadata.ipsw().and_then(|ipsw| {
            crate::apple::match_reference(
                references,
                &report.digest,
                report.bytes_hashed,
                ipsw.format,
                ipsw,
            )
        });
        let trust = if matched_reference.is_some() {
            TrustState::ReferenceVerified
        } else if options.expected_sha256.is_some() {
            TrustState::TrustedDigest
        } else {
            TrustState::Unverified
        };
        let verified_at = if trust == TrustState::Unverified {
            None
        } else {
            Some(now)
        };
        let size_bytes =
            i64::try_from(report.bytes_hashed).map_err(|_| ImageError::CatalogCorrupt {
                detail: "content size does not fit in SQLite INTEGER".to_string(),
            })?;

        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = reference_by_path_in(&transaction, canonical)?;

        if let Some(existing) = &existing {
            if existing.sha256 == report.digest {
                if existing.size_bytes != report.bytes_hashed {
                    return Err(ImageError::CatalogCorrupt {
                        detail: "reference digest has an inconsistent size".to_string(),
                    });
                }
                // Another writer imported the same bytes while this call was
                // hashing, or the same bytes were copied over an existing path.
                // The content is unchanged, but the file identity is a fact and
                // must be refreshed, otherwise the next presence check reports
                // "changed" immediately after a reported success.
                options.cancel.check()?;
                // A fresh hash happened in this call. If it matched a reviewed
                // Apple record (or the caller supplied an expected digest),
                // record that evidence; otherwise an identity refresh is not a
                // new verification and must preserve the stored trust state.
                let (trust_value, verified_at_value) = if matched_reference.is_some() {
                    (TrustState::ReferenceVerified, Some(now))
                } else if options.expected_sha256.is_some() {
                    (TrustState::TrustedDigest, Some(now))
                } else {
                    (existing.trust, existing.verified_at)
                };
                let updated = transaction.execute(
                    "UPDATE image_references
                     SET identity_json = ?1, last_seen_at = ?2, trust = ?3, verified_at = ?4
                     WHERE ref_id = ?5",
                    params![
                        identity_json,
                        now,
                        trust_value.as_str(),
                        verified_at_value,
                        existing.ref_id
                    ],
                )?;
                if updated == 0 {
                    return Err(ImageError::ReferenceNotFound {
                        ref_id: existing.ref_id,
                    });
                }
                let reference = reference_by_id_in(&transaction, existing.ref_id)?.ok_or(
                    ImageError::ReferenceNotFound {
                        ref_id: existing.ref_id,
                    },
                )?;
                // The identity refresh is a write: commit it. Dropping a
                // transaction rolls back and would leave the old identity in
                // place, reproducing the reported "success then changed" bug.
                transaction.commit()?;
                progress.on_progress(Progress::new(ProgressPhase::Committing, 1, Some(1)));
                return Ok(ImportOutcome::Unchanged {
                    reference,
                    hash_computed: true,
                    metadata_refreshed: false,
                });
            }
            if options.on_changed == ChangedPathPolicy::Reject {
                return Err(ImageError::ExistingReferenceChanged {
                    ref_id: existing.ref_id,
                    path: canonical.to_path_buf(),
                });
            }
            // The embedding application may refuse to replace a reference a
            // machine still binds. The check runs while this transaction holds
            // the catalog write lock, so a concurrent binding cannot slip in.
            if let Some(check) = &options.commit_check {
                check.call(existing.ref_id)?;
            }
        }

        let existing_content = transaction
            .query_row(
                "SELECT content_id, size_bytes, format FROM image_contents WHERE sha256 = ?1",
                params![sha256_text],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?;

        let (content_id, deduplicated) = match existing_content {
            Some((content_id, stored_size, stored_format)) => {
                if stored_size != size_bytes || stored_format != format_text {
                    return Err(ImageError::CatalogCorrupt {
                        detail: "content digest maps to a different size or format".to_string(),
                    });
                }
                (content_id, true)
            }
            None => {
                transaction.execute(
                    "INSERT INTO image_contents
                        (sha256, size_bytes, format, metadata_json, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![sha256_text, size_bytes, format_text, metadata_json, now],
                )?;
                (transaction.last_insert_rowid(), false)
            }
        };

        let (ref_id, replaced) = match &existing {
            Some(existing) => {
                let updated = transaction.execute(
                    "UPDATE image_references
                     SET content_id = ?1, display_name = ?2, origin = ?3, trust = ?4,
                         identity_json = ?5, verified_at = ?6, last_seen_at = ?7
                     WHERE ref_id = ?8",
                    params![
                        content_id,
                        display_name,
                        options.origin.as_str(),
                        trust.as_str(),
                        identity_json,
                        verified_at,
                        now,
                        existing.ref_id
                    ],
                )?;
                if updated == 0 {
                    // The row disappeared after the in-transaction read. Roll back
                    // the content insert instead of leaving an orphan content row.
                    return Err(ImageError::ReferenceNotFound {
                        ref_id: existing.ref_id,
                    });
                }
                if existing.content_id != content_id {
                    transaction.execute(
                        "DELETE FROM image_contents
                         WHERE content_id = ?1
                           AND NOT EXISTS (
                               SELECT 1 FROM image_references WHERE content_id = ?1
                           )",
                        params![existing.content_id],
                    )?;
                }
                (existing.ref_id, true)
            }
            None => {
                transaction.execute(
                    "INSERT INTO image_references
                        (content_id, path, display_name, origin, trust, identity_json,
                         verified_at, added_at, last_seen_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
                    params![
                        content_id,
                        path_text,
                        display_name,
                        options.origin.as_str(),
                        trust.as_str(),
                        identity_json,
                        verified_at,
                        now
                    ],
                )?;
                (transaction.last_insert_rowid(), false)
            }
        };

        // Read the committed shape inside the transaction so a concurrent remove
        // cannot turn a successful commit into a post-commit NotFound.
        let reference = reference_by_id_in(&transaction, ref_id)?
            .ok_or(ImageError::ReferenceNotFound { ref_id })?;
        options.cancel.check()?;
        transaction.commit()?;
        progress.on_progress(Progress::new(ProgressPhase::Committing, 1, Some(1)));
        Ok(ImportOutcome::Imported {
            reference,
            deduplicated,
            hash_computed: true,
            replaced,
        })
    }

    /// Re-inspects an unchanged path whose stored facts were produced by an
    /// older reader.
    ///
    /// A full digest is required before the new facts are written so metadata
    /// cannot be attributed to different bytes under the old content id. The
    /// digest comparison keeps the content row and every reference sharing it
    /// consistent; a mismatch is a real content change and must be handled by the
    /// caller's explicit replacement policy.
    #[allow(clippy::too_many_arguments)]
    fn refresh_with_report(
        &mut self,
        path: &Path,
        existing: &CatalogReference,
        before: &FileIdentity,
        report: &hash::HashReport,
        inspector: &dyn ImageInspector,
        options: &ImportOptions,
        progress: &mut dyn ProgressSink,
        trust: Option<TrustState>,
    ) -> Result<ImportOutcome> {
        if report.digest != existing.sha256 || report.bytes_hashed != existing.size_bytes {
            return Err(ImageError::ReferenceContentMismatch {
                ref_id: existing.ref_id,
            });
        }
        if !before.matches(&report.identity) {
            return Err(ImageError::FileChanged {
                path: path.to_path_buf(),
            });
        }
        options.cancel.check()?;
        let metadata = inspector.inspect(
            path,
            &InspectOptions {
                limits: options.limits.clone(),
                iso_limits: options.iso_limits.clone(),
                cancel: options.cancel.clone(),
            },
            progress,
        )?;
        if metadata.format() != existing.format || metadata.file_size_bytes() != existing.size_bytes
        {
            return Err(ImageError::CatalogCorrupt {
                detail: "re-inspected facts do not match the stored content identity".to_string(),
            });
        }
        let updated =
            self.store_refreshed_metadata(existing.ref_id, &metadata, &report.identity, trust)?;
        Ok(ImportOutcome::Unchanged {
            reference: updated,
            hash_computed: true,
            metadata_refreshed: true,
        })
    }

    /// Writes re-derived facts for one content row and refreshes the reference
    /// identity.
    ///
    /// `image_contents.metadata_json` is shared by every reference with the same
    /// digest, so updating it repairs all of them at once. Trust is only changed
    /// when the caller performed an explicit expected-digest verification; a
    /// plain metadata refresh preserves the historical trust and verified time.
    fn store_refreshed_metadata(
        &mut self,
        ref_id: i64,
        metadata: &ImageFacts,
        identity: &FileIdentity,
        trust: Option<TrustState>,
    ) -> Result<CatalogReference> {
        let metadata_json = metadata.to_metadata_json()?;
        let format_text = metadata.format().as_str();
        let size_bytes =
            i64::try_from(metadata.file_size_bytes()).map_err(|_| ImageError::CatalogCorrupt {
                detail: "refreshed content size does not fit in SQLite INTEGER".to_string(),
            })?;
        let identity_json = serde_json::to_string(identity)?;
        let now = unix_now();
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let content_id: i64 = transaction
            .query_row(
                "SELECT content_id FROM image_references WHERE ref_id = ?1",
                params![ref_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(ImageError::ReferenceNotFound { ref_id })?;
        let (stored_size, stored_format): (i64, String) = transaction
            .query_row(
                "SELECT size_bytes, format FROM image_contents WHERE content_id = ?1",
                params![content_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ImageError::CatalogCorrupt {
                detail: "content row for the refreshed reference is missing".to_string(),
            })?;
        if stored_size != size_bytes || stored_format != format_text {
            return Err(ImageError::CatalogCorrupt {
                detail: "re-inspected facts disagree with the stored content row".to_string(),
            });
        }
        transaction.execute(
            "UPDATE image_contents SET metadata_json = ?1 WHERE content_id = ?2",
            params![metadata_json, content_id],
        )?;
        match trust {
            Some(trust) => {
                transaction.execute(
                    "UPDATE image_references
                     SET identity_json = ?1, last_seen_at = ?2, trust = ?3, verified_at = ?2
                     WHERE ref_id = ?4",
                    params![identity_json, now, trust.as_str(), ref_id],
                )?;
            }
            None => {
                transaction.execute(
                    "UPDATE image_references
                     SET identity_json = ?1, last_seen_at = ?2
                     WHERE ref_id = ?3",
                    params![identity_json, now, ref_id],
                )?;
            }
        }
        let reference = reference_by_id_in(&transaction, ref_id)?
            .ok_or(ImageError::ReferenceNotFound { ref_id })?;
        transaction.commit()?;
        Ok(reference)
    }

    /// Runs a short callback while holding the catalog's SQLite write lock on a
    /// separate connection, without holding it during inspection or hashing.
    ///
    /// The callback is intended to read the catalog and write the *machine*
    /// database, so a binding decision and the catalog state cannot interleave
    /// with an import commit or a removal. The callback must not write through the
    /// catalog's own connection (it would block on this guard).
    pub fn with_write_guard<T, E>(
        &self,
        action: impl FnOnce() -> std::result::Result<T, E>,
    ) -> std::result::Result<std::result::Result<T, E>, ImageError> {
        let connection = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch("BEGIN IMMEDIATE;")?;
        let guard = CatalogWriteGuard { connection };
        let outcome = action();
        drop(guard);
        Ok(outcome)
    }

    /// Removes one reference with a caller check run inside the write transaction.
    ///
    /// The check sees the catalog write lock, so a concurrent create/rebind (which
    /// uses [`Self::with_write_guard`]) cannot bind this reference between the
    /// usage read and the delete. A check error rolls back before any row is
    /// removed.
    pub fn remove_reference_checked(
        &mut self,
        ref_id: i64,
        check: Option<&CommitCheck>,
    ) -> Result<RemovalOutcome> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let content_id: i64 = transaction
            .query_row(
                "SELECT content_id FROM image_references WHERE ref_id = ?1",
                params![ref_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(ImageError::ReferenceNotFound { ref_id })?;
        if let Some(check) = check {
            check.call(ref_id)?;
        }
        let deleted = transaction.execute(
            "DELETE FROM image_references WHERE ref_id = ?1",
            params![ref_id],
        )?;
        if deleted == 0 {
            return Err(ImageError::ReferenceNotFound { ref_id });
        }
        let remaining: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM image_references WHERE content_id = ?1",
            params![content_id],
            |row| row.get(0),
        )?;
        let content_removed = if remaining == 0 {
            transaction.execute(
                "DELETE FROM image_contents WHERE content_id = ?1",
                params![content_id],
            )?;
            true
        } else {
            false
        };
        transaction.commit()?;
        Ok(RemovalOutcome {
            ref_id,
            content_id,
            content_removed,
        })
    }

    /// Removes one reference from the catalog.
    ///
    /// The real file is never opened or deleted. The content row is removed
    /// only when this was its last reference, so deduplication is preserved for
    /// other references.
    pub fn remove_reference(&mut self, ref_id: i64) -> Result<RemovalOutcome> {
        self.remove_reference_checked(ref_id, None)
    }

    /// Relocates a reference after the user moved its file.
    ///
    /// Relocation never hashes implicitly. It accepts the new path only when
    /// the size, modification time and platform file identity match the stored
    /// values; otherwise the caller must re-import, making the cost explicit.
    pub fn relocate_reference(&mut self, ref_id: i64, new_path: &Path) -> Result<CatalogReference> {
        // Open/validate the target file before taking the database write lock; the
        // lock covers only the identity re-read, conflict check and path update.
        let opened = fscheck::open_regular(new_path)?;
        let identity = opened.identity.clone();
        let canonical = opened.canonical_path.clone();
        drop(opened.file);

        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Re-read inside the transaction: a concurrent import/relocation may have
        // changed or removed the row after the file was opened.
        let existing = reference_by_id_in(&transaction, ref_id)?
            .ok_or(ImageError::ReferenceNotFound { ref_id })?;
        if !existing.identity.matches(&identity) {
            return Err(ImageError::RelocationIdentityMismatch { ref_id });
        }
        if canonical == existing.path {
            return Ok(existing);
        }
        let conflict: Option<i64> = transaction
            .query_row(
                "SELECT ref_id FROM image_references WHERE path = ?1 AND ref_id <> ?2",
                params![canonical.to_string_lossy(), ref_id],
                |row| row.get(0),
            )
            .optional()?;
        if conflict.is_some() {
            // This is a real path conflict, not a concurrent import failure; the
            // manager maps it separately so the user is not told to retry blindly.
            return Err(ImageError::PathAlreadyReferenced { path: canonical });
        }

        let identity_json = serde_json::to_string(&identity)?;
        let now = unix_now();
        let updated = transaction.execute(
            "UPDATE image_references
             SET path = ?1, display_name = ?2, identity_json = ?3, last_seen_at = ?4
             WHERE ref_id = ?5",
            params![
                canonical.to_string_lossy(),
                display_name(&canonical),
                identity_json,
                now,
                ref_id
            ],
        )?;
        if updated == 0 {
            return Err(ImageError::ReferenceNotFound { ref_id });
        }
        let relocated = reference_by_id_in(&transaction, ref_id)?
            .ok_or(ImageError::ReferenceNotFound { ref_id })?;
        transaction.commit()?;
        Ok(relocated)
    }

    /// Re-hashes an existing reference and optionally checks it against a
    /// caller-supplied expected digest.
    ///
    /// This is the explicit content-verification path. A normal unchanged
    /// import fast-path does not call it and therefore does not claim that the
    /// bytes were re-verified.
    ///
    /// A digest match against a reviewed Apple record promotes the reference even
    /// when the user left the expected field empty: the proof is the streamed
    /// bytes and the built-in record, not a pasted value or a file name. An
    /// unlisted image keeps its stored trust and is not silently upgraded.
    pub fn verify_reference(
        &mut self,
        ref_id: i64,
        expected: Option<Sha256Digest>,
        cancel: &CancelToken,
        progress: &mut dyn ProgressSink,
    ) -> Result<VerifyOutcome> {
        self.verify_reference_with_references(
            ref_id,
            expected,
            cancel,
            progress,
            crate::apple::APPLE_REFERENCES,
        )
    }

    /// Explicit re-hash against a caller-supplied reviewed Apple table.
    ///
    /// The table parameter exists so an isolated test can prove the promotion
    /// rule without a real 25 GB image. Production always passes the reviewed
    /// constant list.
    pub fn verify_reference_with_references(
        &mut self,
        ref_id: i64,
        expected: Option<Sha256Digest>,
        cancel: &CancelToken,
        progress: &mut dyn ProgressSink,
        references: &[crate::apple::AppleReference],
    ) -> Result<VerifyOutcome> {
        let existing = self
            .get_reference(ref_id)?
            .ok_or(ImageError::ReferenceNotFound { ref_id })?;
        progress.on_progress(Progress::new(
            ProgressPhase::Verifying,
            0,
            Some(existing.size_bytes),
        ));
        let report = hash::hash_file(
            &existing.path,
            &HashOptions {
                cancel: cancel.clone(),
                ..HashOptions::default()
            },
            progress,
        )?;
        if let Some(expected) = expected
            && report.digest != expected
        {
            return Err(ImageError::DigestMismatch {
                expected,
                actual: report.digest,
            });
        }
        if report.digest != existing.sha256 || report.bytes_hashed != existing.size_bytes {
            return Err(ImageError::ReferenceContentMismatch { ref_id });
        }
        let matched_reference = existing.metadata.ipsw().and_then(|ipsw| {
            crate::apple::match_reference(
                references,
                &report.digest,
                report.bytes_hashed,
                ipsw.format,
                ipsw,
            )
        });
        if matched_reference.is_some() {
            self.mark_trust(ref_id, TrustState::ReferenceVerified, &report.identity)?;
        } else if expected.is_some() {
            self.mark_trust(ref_id, TrustState::TrustedDigest, &report.identity)?;
        } else {
            // A re-hash without a reviewed match or trusted expectation proves
            // the bytes still match the stored digest, but it is not a new
            // trusted verification and must not change `verified_at`.
            self.update_identity_and_seen(ref_id, &report.identity)?;
        }
        let reference = self
            .get_reference(ref_id)?
            .ok_or(ImageError::ReferenceNotFound { ref_id })?;
        Ok(VerifyOutcome {
            reference,
            digest: report.digest,
            bytes_hashed: report.bytes_hashed,
        })
    }

    /// Promotes a reference after an actual hash established the given trust,
    /// recording the verification timestamp rather than reusing an old proof.
    fn mark_trust(
        &mut self,
        ref_id: i64,
        trust: TrustState,
        identity: &FileIdentity,
    ) -> Result<()> {
        let identity_json = serde_json::to_string(identity)?;
        let now = unix_now();
        let updated = self.connection.execute(
            "UPDATE image_references
             SET trust = ?1, identity_json = ?2, verified_at = ?3, last_seen_at = ?3
             WHERE ref_id = ?4",
            params![trust.as_str(), identity_json, now, ref_id],
        )?;
        if updated == 0 {
            return Err(ImageError::ReferenceNotFound { ref_id });
        }
        Ok(())
    }

    /// Refreshes the observed identity and last-seen time without touching
    /// trust or verified_at. Used by identity checks and un-trusted re-hashes.
    fn update_identity_and_seen(&mut self, ref_id: i64, identity: &FileIdentity) -> Result<()> {
        let identity_json = serde_json::to_string(identity)?;
        let updated = self.connection.execute(
            "UPDATE image_references
             SET identity_json = ?1, last_seen_at = ?2
             WHERE ref_id = ?3",
            params![identity_json, unix_now(), ref_id],
        )?;
        if updated == 0 {
            return Err(ImageError::ReferenceNotFound { ref_id });
        }
        Ok(())
    }
}

/// Reads one reference by id through the supplied connection/transaction.
///
/// Taking `&Connection` lets the import/removal paths read inside the same
/// `BEGIN IMMEDIATE` transaction that writes, so the decision and the write see
/// one state.
fn reference_by_id_in(connection: &Connection, ref_id: i64) -> Result<Option<CatalogReference>> {
    let stored = connection
        .query_row(
            "SELECT r.ref_id, r.content_id, r.path, r.display_name, c.sha256, c.size_bytes,
                    c.format, c.metadata_json, r.origin, r.trust, r.identity_json,
                    r.verified_at, r.added_at, r.last_seen_at
             FROM image_references r
             JOIN image_contents c ON c.content_id = r.content_id
             WHERE r.ref_id = ?1",
            params![ref_id],
            stored_reference_from_row,
        )
        .optional()?;
    stored.map(StoredReference::into_reference).transpose()
}

/// Reads one reference by canonical path through the supplied connection.
fn reference_by_path_in(connection: &Connection, path: &Path) -> Result<Option<CatalogReference>> {
    let stored = connection
        .query_row(
            "SELECT r.ref_id, r.content_id, r.path, r.display_name, c.sha256, c.size_bytes,
                    c.format, c.metadata_json, r.origin, r.trust, r.identity_json,
                    r.verified_at, r.added_at, r.last_seen_at
             FROM image_references r
             JOIN image_contents c ON c.content_id = r.content_id
             WHERE r.path = ?1",
            params![path.to_string_lossy()],
            stored_reference_from_row,
        )
        .optional()?;
    stored.map(StoredReference::into_reference).transpose()
}

/// Header fields read directly from the SQLite file, before any SQLite write
/// connection is opened.
struct CatalogHeader {
    application_id: i32,
    user_version: i64,
}

/// Reads the 100-byte SQLite header through a link-checked handle.
///
/// This is the first ownership check: an empty, non-SQLite or foreign file is
/// rejected before a read-write connection or WAL pragma exists.
fn read_catalog_header(path: &Path) -> Result<CatalogHeader> {
    let fscheck::OpenedFile {
        mut file, identity, ..
    } = fscheck::open_regular(path)?;
    if identity.size_bytes == 0 {
        return Err(ImageError::CatalogEmpty {
            path: path.to_path_buf(),
        });
    }
    if identity.size_bytes < 100 {
        return Err(ImageError::CatalogNotSqlite {
            path: path.to_path_buf(),
        });
    }
    let mut header = [0_u8; 100];
    file.read_exact(&mut header)
        .map_err(|error| fscheck::io_error(path, error))?;
    if &header[0..16] != b"SQLite format 3\0" {
        return Err(ImageError::CatalogNotSqlite {
            path: path.to_path_buf(),
        });
    }
    let user_version =
        i32::from_be_bytes(
            header[60..64]
                .try_into()
                .map_err(|_| ImageError::CatalogCorrupt {
                    detail: "invalid SQLite user_version field".to_string(),
                })?,
        );
    let application_id =
        i32::from_be_bytes(
            header[68..72]
                .try_into()
                .map_err(|_| ImageError::CatalogCorrupt {
                    detail: "invalid SQLite application_id field".to_string(),
                })?,
        );
    Ok(CatalogHeader {
        application_id,
        user_version: i64::from(user_version),
    })
}

/// Validates the database with an immutable read-only connection.
///
/// `immutable=1` prevents SQLite from creating `-wal`/`-shm` files while the
/// shape is inspected. The main schema was committed before the new file was
/// renamed into place, so this view is sufficient for a clean catalog.
fn validate_existing_schema(path: &Path) -> Result<()> {
    let uri = sqlite_read_only_uri(path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection =
        Connection::open_with_flags(&uri, flags).map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot open SQLite database read-only: {error}"),
        })?;

    let application_id: i64 = connection
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot read application_id: {error}"),
        })?;
    if application_id != i64::from(CATALOG_APPLICATION_ID) {
        return Err(ImageError::CatalogForeign {
            path: path.to_path_buf(),
            application_id: i32::try_from(application_id).unwrap_or(i32::MIN),
            expected: CATALOG_APPLICATION_ID,
        });
    }
    let version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot read user_version: {error}"),
        })?;
    if version != SCHEMA_VERSION {
        return Err(ImageError::UnsupportedSchema {
            found: version,
            supported: SCHEMA_VERSION,
        });
    }
    validate_schema_objects(&connection)?;
    Ok(())
}

/// Checks the exact table, index, column and foreign-key shape of v2.
fn validate_schema_objects(connection: &Connection) -> Result<()> {
    let tables = catalog_object_names(connection, "table")?;
    if tables.iter().map(String::as_str).ne(EXPECTED_TABLES) {
        return Err(ImageError::CatalogSchemaMismatch {
            detail: "unexpected table set".to_string(),
        });
    }
    let indexes = catalog_object_names(connection, "index")?;
    if indexes.iter().map(String::as_str).ne(EXPECTED_INDEXES) {
        return Err(ImageError::CatalogSchemaMismatch {
            detail: "unexpected index set".to_string(),
        });
    }
    if table_columns(connection, "image_contents")?
        .iter()
        .map(String::as_str)
        .ne(CONTENT_COLUMNS)
    {
        return Err(ImageError::CatalogSchemaMismatch {
            detail: "unexpected image_contents columns".to_string(),
        });
    }
    if table_columns(connection, "image_references")?
        .iter()
        .map(String::as_str)
        .ne(REFERENCE_COLUMNS)
    {
        return Err(ImageError::CatalogSchemaMismatch {
            detail: "unexpected image_references columns".to_string(),
        });
    }
    if !index_has_column(connection, "idx_image_references_content", "content_id")? {
        return Err(ImageError::CatalogSchemaMismatch {
            detail: "unexpected content index definition".to_string(),
        });
    }
    if !has_content_foreign_key(connection)? {
        return Err(ImageError::CatalogSchemaMismatch {
            detail: "missing content_id foreign key".to_string(),
        });
    }
    Ok(())
}

/// Returns at most 16 non-SQLite object names of one type. The cap keeps a
/// malformed database from making the validation allocate an unbounded name
/// list before it is rejected.
fn catalog_object_names(connection: &Connection, kind: &str) -> Result<Vec<String>> {
    let mut statement = connection
        .prepare(
            "SELECT name FROM sqlite_master
             WHERE type = ?1 AND name NOT LIKE 'sqlite_%'
             ORDER BY name LIMIT 16",
        )
        .map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot inspect schema: {error}"),
        })?;
    let rows = statement
        .query_map(params![kind], |row| row.get::<_, String>(0))
        .map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot query schema: {error}"),
        })?;
    rows.collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot read schema names: {error}"),
        })
}

/// Reads `name:type:notnull:pk` descriptions in declared order for the two
/// fixed catalog tables. Checking types and key flags prevents a same-named but
/// structurally different database from being adopted.
fn table_columns(connection: &Connection, table: &'static str) -> Result<Vec<String>> {
    let sql = format!("PRAGMA table_info({table})");
    let mut statement = connection
        .prepare(&sql)
        .map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot inspect {table} columns: {error}"),
        })?;
    let rows = statement
        .query_map([], |row| {
            let name: String = row.get(1)?;
            let kind: String = row.get(2)?;
            let not_null: i64 = row.get(3)?;
            let primary_key: i64 = row.get(5)?;
            Ok(format!("{name}:{kind}:{not_null}:{primary_key}"))
        })
        .map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot query {table} columns: {error}"),
        })?;
    rows.collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot read {table} columns: {error}"),
        })
}

/// Requires the named index to cover exactly the expected single column.
fn index_has_column(
    connection: &Connection,
    index: &'static str,
    column: &'static str,
) -> Result<bool> {
    let sql = format!("PRAGMA index_info({index})");
    let mut statement = connection
        .prepare(&sql)
        .map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot inspect index: {error}"),
        })?;
    let mut rows = statement
        .query([])
        .map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot query index: {error}"),
        })?;
    let mut columns = Vec::new();
    while let Some(row) = rows.next().map_err(|error| ImageError::CatalogCorrupt {
        detail: format!("cannot read index: {error}"),
    })? {
        columns.push(
            row.get::<_, String>(2)
                .map_err(|error| ImageError::CatalogCorrupt {
                    detail: format!("cannot read index column: {error}"),
                })?,
        );
    }
    Ok(columns.len() == 1 && columns[0] == column)
}

/// Requires the reference table to point at content with a cascading delete.
fn has_content_foreign_key(connection: &Connection) -> Result<bool> {
    let mut statement = connection
        .prepare("PRAGMA foreign_key_list(image_references)")
        .map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot inspect foreign keys: {error}"),
        })?;
    let mut rows = statement
        .query([])
        .map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot query foreign keys: {error}"),
        })?;
    while let Some(row) = rows.next().map_err(|error| ImageError::CatalogCorrupt {
        detail: format!("cannot read foreign keys: {error}"),
    })? {
        let table: String = row.get(2).map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot read foreign-key table: {error}"),
        })?;
        let from: String = row.get(3).map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot read foreign-key column: {error}"),
        })?;
        let on_delete: String = row.get(6).map_err(|error| ImageError::CatalogCorrupt {
            detail: format!("cannot read foreign-key action: {error}"),
        })?;
        if table == "image_contents"
            && from == "content_id"
            && on_delete.eq_ignore_ascii_case("CASCADE")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Opens an already validated catalog read-write. WAL is enabled only here,
/// after ownership and shape checks have passed.
fn open_read_write(path: &Path) -> Result<Connection> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(Duration::from_millis(250))?;
    ensure_wal_mode(&connection)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.execute_batch("PRAGMA foreign_keys = ON;")?;
    Ok(connection)
}

/// Enables WAL only when the persistent database mode is not WAL already.
///
/// Repeatedly issuing `PRAGMA journal_mode=WAL` from concurrent openers takes
/// an exclusive lock and can make an otherwise valid reader see `SQLITE_BUSY`.
/// Re-reading the mode and retrying bounded busy failures avoids that churn.
fn ensure_wal_mode(connection: &Connection) -> Result<()> {
    for _ in 0..40 {
        match connection.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0)) {
            Ok(mode) if mode.eq_ignore_ascii_case("wal") => return Ok(()),
            Ok(_) => {
                match connection.query_row("PRAGMA journal_mode = WAL", [], |row| {
                    row.get::<_, String>(0)
                }) {
                    Ok(mode) if mode.eq_ignore_ascii_case("wal") => return Ok(()),
                    Ok(_) => {}
                    Err(error) if is_busy(&error) => {}
                    Err(error) => return Err(ImageError::Catalog(error)),
                }
            }
            Err(error) if is_busy(&error) => {}
            Err(error) => return Err(ImageError::Catalog(error)),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(ImageError::CatalogCorrupt {
        detail: "could not enable WAL within the bounded retry window".to_string(),
    })
}

/// Recognises SQLite's transient contention codes; all other errors are
/// returned immediately rather than hidden by a retry loop.
fn is_busy(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}

static TEMP_DATABASE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII write lock on the catalog's SQLite file.
///
/// It is a second connection running `BEGIN IMMEDIATE` and deliberately performs
/// no SQL of its own except the rollback: the guard exists to serialize a
/// cross-database decision (catalog read + machine write) with other catalog
/// writers. Dropping it always rolls back, so it can never leave a write intent.
struct CatalogWriteGuard {
    connection: Connection,
}

impl Drop for CatalogWriteGuard {
    fn drop(&mut self) {
        let _ = self.connection.execute_batch("ROLLBACK;");
    }
}

/// RAII ownership for one reserved temp database.
///
/// The open handle is the ownership proof: on drop the path is removed only if
/// it still refers to the same file identity (size, modification time and
/// platform key). If another actor replaced the temp path, the replacement is
/// left untouched. Cleanup targets only this exact path and its SQLite sidecars
/// (`-journal`, `-wal`, `-shm`); it never scans a directory.
struct TempDatabaseGuard {
    path: PathBuf,
    handle: File,
}

impl TempDatabaseGuard {
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDatabaseGuard {
    fn drop(&mut self) {
        let Ok(expected_metadata) = self.handle.metadata() else {
            return;
        };
        let expected = FileIdentity::from_metadata(&expected_metadata);
        let Ok(current_metadata) = fs::symlink_metadata(&self.path) else {
            return;
        };
        if fscheck::validate_regular_path(&self.path).is_err() {
            return;
        }
        if !expected.matches(&FileIdentity::from_metadata(&current_metadata)) {
            return;
        }
        // Remove only our reserved temp name. The published hard link (if any)
        // is a different directory entry and is never touched by this drop.
        let _ = fs::remove_file(&self.path);
        cleanup_temp_sidecars(&self.path);
    }
}

/// Removes sidecars derived from one unique temp path. No directory scan is
/// performed, and links/directories with the derived name are skipped.
fn cleanup_temp_sidecars(path: &Path) {
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        let sidecar = PathBuf::from(name);
        if fscheck::validate_regular_path(&sidecar).is_ok() {
            let _ = fs::remove_file(&sidecar);
        }
    }
}

/// Reserves a unique temp database path in the target directory. `create_new`
/// makes the reservation atomic and keeps a handle as ownership proof; the
/// guard cleans only this operation's temp file and sidecars on drop.
fn create_temporary_database(parent: &Path) -> Result<TempDatabaseGuard> {
    for _ in 0..16 {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let counter = TEMP_DATABASE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(
            ".catalog-init-{}-{stamp}-{counter}",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE. SQLite
            // and the cleanup path must be able to open/remove the temp file
            // while this ownership handle remains open.
            options.share_mode(0x7);
        }
        match options.open(&temporary) {
            Ok(handle) => {
                return Ok(TempDatabaseGuard {
                    path: temporary,
                    handle,
                });
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(fscheck::io_error(&temporary, error)),
        }
    }
    Err(ImageError::CatalogCorrupt {
        detail: "could not reserve a temporary catalog file".to_string(),
    })
}

/// Initialises schema, application id and schema version in one transaction,
/// then fsyncs the main file. The caller publishes it only after this returns
/// successfully.
fn initialize_new_database(path: &Path) -> Result<()> {
    let mut connection = Connection::open(path)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL;")?;
    let transaction = connection.transaction()?;
    transaction.execute_batch(CREATE_SCHEMA)?;
    transaction.pragma_update(None, "application_id", CATALOG_APPLICATION_ID)?;
    transaction.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    transaction.commit()?;
    drop(connection);
    OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|error| fscheck::io_error(path, error))?
        .sync_all()
        .map_err(|error| fscheck::io_error(path, error))?;
    Ok(())
}

/// Builds an immutable read-only SQLite URI.
///
/// The URI avoids creating WAL/SHM files during identification. Windows
/// verbatim prefixes (`\\?\`) are removed and separators normalised; every
/// byte outside the safe URI set is percent-encoded so spaces and `?`/`#` in
/// a user path cannot change the query parameters.
fn sqlite_read_only_uri(path: &Path) -> Result<String> {
    let text = path.to_string_lossy().replace('\\', "/");
    let text = if let Some(rest) = text.strip_prefix("//?/UNC/") {
        format!("//{rest}")
    } else if let Some(rest) = text.strip_prefix("//?/") {
        rest.to_string()
    } else {
        text
    };
    let mut uri = String::from("file:");
    if !text.starts_with('/') {
        uri.push('/');
    }
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' | b':' => {
                uri.push(char::from(byte))
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(uri, "%{byte:02X}");
            }
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Ok(uri)
}

/// Raw row used to keep rusqlite's row mapper free of JSON parsing.
struct StoredReference {
    ref_id: i64,
    content_id: i64,
    path: String,
    display_name: String,
    sha256: String,
    size_bytes: i64,
    format: String,
    metadata_json: String,
    origin: String,
    trust: String,
    identity_json: String,
    verified_at: Option<i64>,
    added_at: i64,
    last_seen_at: i64,
}

/// Maps SQL columns to raw strings; JSON/digest parsing happens in
/// `into_reference` where a descriptive catalog error can be produced.
fn stored_reference_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredReference> {
    Ok(StoredReference {
        ref_id: row.get(0)?,
        content_id: row.get(1)?,
        path: row.get(2)?,
        display_name: row.get(3)?,
        sha256: row.get(4)?,
        size_bytes: row.get(5)?,
        format: row.get(6)?,
        metadata_json: row.get(7)?,
        origin: row.get(8)?,
        trust: row.get(9)?,
        identity_json: row.get(10)?,
        verified_at: row.get(11)?,
        added_at: row.get(12)?,
        last_seen_at: row.get(13)?,
    })
}

impl StoredReference {
    /// Validates every persisted discriminator and JSON payload before exposing
    /// a reference. A schema-valid but semantically inconsistent row is treated
    /// as corruption rather than guessed at.
    fn into_reference(self) -> Result<CatalogReference> {
        let format =
            ImageFormat::from_db(&self.format).ok_or_else(|| ImageError::CatalogCorrupt {
                detail: "unknown image format in reference row".to_string(),
            })?;
        let origin =
            ImageOrigin::from_db(&self.origin).ok_or_else(|| ImageError::CatalogCorrupt {
                detail: "unknown image origin in reference row".to_string(),
            })?;
        let trust = TrustState::from_db(&self.trust).ok_or_else(|| ImageError::CatalogCorrupt {
            detail: "unknown trust state in reference row".to_string(),
        })?;
        let metadata = ImageFacts::from_metadata_json(format, &self.metadata_json)?;
        if metadata.format() != format {
            return Err(ImageError::CatalogCorrupt {
                detail: "reference format and metadata format disagree".to_string(),
            });
        }
        let identity: FileIdentity = serde_json::from_str(&self.identity_json)?;
        Ok(CatalogReference {
            ref_id: self.ref_id,
            content_id: self.content_id,
            path: PathBuf::from(self.path),
            display_name: self.display_name,
            sha256: Sha256Digest::from_hex(&self.sha256)?,
            size_bytes: u64::try_from(self.size_bytes).map_err(|_| ImageError::CatalogCorrupt {
                detail: "negative reference size".to_string(),
            })?,
            format,
            metadata,
            origin,
            trust,
            verified_at: self.verified_at,
            identity,
            added_at: self.added_at,
            last_seen_at: self.last_seen_at,
        })
    }
}

/// Derives a display label from the final path component only. The canonical
/// path remains the identity used by the database.
fn display_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

/// Returns Unix seconds for catalog ordering; a clock before the epoch is
/// clamped to zero rather than failing the whole operation.
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Creates a unique directory under the process temp root. The tests must
    /// not create artifacts inside the repository: `target/` is shared by
    /// concurrent builds and a test run must not look like source changes.
    fn unit_dir(label: &str) -> PathBuf {
        let base = std::env::temp_dir().join("taovm-images-tests");
        fs::create_dir_all(&base).expect("unit artifact root");
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let counter = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let directory = base.join(format!(
            "unit-{label}-{}-{stamp}-{counter}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).expect("unit directory");
        directory
    }

    fn sidecar(path: &Path, suffix: &str) -> PathBuf {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    }

    fn assert_no_temp(directory: &Path) {
        let entries = fs::read_dir(directory)
            .expect("unit listing")
            .map(|entry| {
                entry
                    .expect("unit entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect::<Vec<_>>();
        assert!(
            !entries
                .iter()
                .any(|name| name.starts_with(".catalog-init-")),
            "temp files remain: {entries:?}"
        );
    }

    // A failed write can leave a partial main file and SQLite sidecars. The
    // guard must remove exactly those derived names and nothing else.
    #[test]
    fn temp_guard_removes_partial_database_and_sidecars() {
        let directory = unit_dir("temp-partial");
        let guard = create_temporary_database(&directory).expect("temp guard");
        let path = guard.path().to_path_buf();
        fs::write(&path, b"partial database").expect("partial write");
        for suffix in ["-journal", "-wal", "-shm"] {
            fs::write(sidecar(&path, suffix), b"sidecar").expect("sidecar write");
        }
        drop(guard);
        assert!(!path.exists(), "partial temp database must be removed");
        for suffix in ["-journal", "-wal", "-shm"] {
            assert!(
                !sidecar(&path, suffix).exists(),
                "temp sidecar {suffix} must be removed"
            );
        }
        assert_no_temp(&directory);
    }

    // If the unique temp path was replaced by another file, the guard must not
    // remove the replacement. This protects user data from a cleanup race.
    #[test]
    fn temp_guard_refuses_to_remove_replaced_file() {
        let directory = unit_dir("temp-replaced");
        let guard = create_temporary_database(&directory).expect("temp guard");
        let path = guard.path().to_path_buf();
        let moved = directory.join("moved-original");
        fs::rename(&path, &moved).expect("move owned temp");
        fs::write(&path, b"replacement owned by another actor").expect("replacement");
        drop(guard);
        assert!(
            moved.exists(),
            "the handle-owned file remains where it was moved"
        );
        assert_eq!(
            fs::read(&path).expect("replacement readable"),
            b"replacement owned by another actor"
        );
        // Keep the intentional replacement as evidence without leaving a
        // `.catalog-init-*` name that could be mistaken for a library leak.
        let preserved = directory.join("preserved-replacement");
        fs::rename(&path, &preserved).expect("rename preserved replacement");
        assert_eq!(
            fs::read(&preserved).expect("preserved replacement"),
            b"replacement owned by another actor"
        );
        assert_no_temp(&directory);
    }

    // Publication uses hard_link, not rename. If a catalog appeared at the
    // destination, create_new must reject/parse it without overwriting its
    // bytes, and the temp guard must still clean up on the error path.
    #[test]
    fn failed_publication_preserves_existing_target_and_cleans_temp() {
        let directory = unit_dir("publish-failure");
        let target = directory.join(CATALOG_FILE_NAME);
        fs::write(&target, b"user-owned non-catalog bytes").expect("existing target");
        let before = fs::read(&target).expect("target bytes");
        let result = ImageCatalog::create_new(target.clone());
        assert!(matches!(result, Err(ImageError::CatalogNotSqlite { .. })));
        assert_eq!(fs::read(&target).expect("target bytes after"), before);
        assert_no_temp(&directory);
    }
}
