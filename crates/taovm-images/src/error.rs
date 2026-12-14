// @author kongweiguang
//!
//! Error surface shared by inspection, hashing and the local catalog.
//!
//! The variants keep user-visible causes separate on purpose. In particular a
//! digest mismatch, a file that changed while it was read, a path that is a
//! link, and a SQLite failure must not collapse into one generic message: the
//! UI and the background task policy need to distinguish "retry safely" from
//! "the bytes on disk are not the bytes that were verified".

use std::io;
use std::path::PathBuf;

use thiserror::Error;

use crate::hash::Sha256Digest;

/// Result alias used by the whole crate.
pub type Result<T> = std::result::Result<T, ImageError>;

/// Errors produced by image inspection, streaming hashes or the local catalog.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ImageError {
    /// A filesystem operation failed. The path is retained for diagnosis; it is
    /// never treated as proof of the file content.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path involved in the failed operation.
        path: PathBuf,
        /// Underlying operating-system error.
        #[source]
        source: io::Error,
    },

    /// The path exists but is not a regular file (for example a directory).
    #[error("not a regular file: {path}")]
    NotRegularFile {
        /// Rejected path.
        path: PathBuf,
    },

    /// Symlinks, junctions and other reparse points are rejected. The catalog
    /// only records references to real files, so relocating or verifying a
    /// reference cannot silently follow a link to a different object.
    #[error("links and reparse points are not accepted as image references: {path}")]
    LinkRejected {
        /// Rejected path.
        path: PathBuf,
    },

    /// A zero-byte file cannot be a ZIP/IPSW or a useful image reference.
    #[error("empty image file: {path}")]
    EmptyFile {
        /// Rejected path.
        path: PathBuf,
    },

    /// The ZIP central directory or an entry could not be read.
    #[error("invalid ZIP/IPSW container: {0}")]
    Zip(#[from] zip::result::ZipError),

    /// A ZIP entry count above the configured limit is rejected before any
    /// per-entry work. This bounds both time and memory for hostile archives.
    #[error("archive has {count} entries, limit is {max}")]
    TooManyEntries {
        /// Observed entry count.
        count: usize,
        /// Configured maximum.
        max: usize,
    },

    /// Duplicate entry names make selection ambiguous. Extraction is never
    /// performed, but rejecting duplicates still prevents a caller from
    /// accidentally reading a different entry than the one that was validated.
    #[error("duplicate archive entry name: {name}")]
    DuplicateEntryName {
        /// Duplicated name.
        name: String,
    },

    /// An entry name is absolute, contains `..`, a backslash, a drive prefix or
    /// control characters. The inspection path never extracts, yet validating
    /// every name keeps a future extraction step from inheriting a traversal
    /// bug.
    #[error("unsafe archive entry path ({reason}): {name}")]
    UnsafeEntryPath {
        /// Offending entry name.
        name: String,
        /// Short reason suitable for logs and tests.
        reason: &'static str,
    },

    /// An IPSW must contain the root BuildManifest.plist.
    #[error("BuildManifest.plist is missing from the IPSW")]
    MissingBuildManifest,

    /// More than one root BuildManifest.plist makes the source ambiguous.
    #[error("BuildManifest.plist occurs more than once in the IPSW")]
    DuplicateBuildManifest,

    /// The selected BuildManifest entry is a directory, not a file.
    #[error("BuildManifest.plist is not a regular archive entry")]
    BuildManifestNotFile,

    /// Encrypted entries cannot be inspected without a password, and an IPSW
    /// manifest is never expected to be encrypted.
    #[error("encrypted archive entry is not supported: {name}")]
    EncryptedEntry {
        /// Entry name.
        name: String,
    },

    /// Declared uncompressed size exceeds the manifest bound.
    #[error("archive entry {name} is {size} bytes, limit is {max}")]
    EntryTooLarge {
        /// Entry name.
        name: String,
        /// Declared uncompressed size.
        size: u64,
        /// Configured maximum.
        max: u64,
    },

    /// Declared compressed size exceeds the compressed bound.
    #[error("archive entry {name} compresses to {size} bytes, limit is {max}")]
    CompressedEntryTooLarge {
        /// Entry name.
        name: String,
        /// Declared compressed size.
        size: u64,
        /// Configured maximum.
        max: u64,
    },

    /// A highly compressible entry is rejected before decompression. Real
    /// BuildManifest files are around 20:1; a much larger ratio is a
    /// decompression-bomb signal, not a normal IPSW.
    #[error("archive entry {name} has compression ratio {ratio}:1, limit is {max}:1")]
    CompressionRatioExceeded {
        /// Entry name.
        name: String,
        /// Observed uncompressed/compressed ratio.
        ratio: u64,
        /// Configured maximum.
        max: u64,
    },

    /// The plist parser rejected the bytes. The parser never writes the
    /// manifest anywhere, so malformed input has no side effect beyond memory
    /// already bounded by `IpswLimits::max_manifest_bytes`.
    #[error("BuildManifest.plist is not a valid plist: {0}")]
    ManifestParse(#[from] plist::Error),

    /// The plist is valid but its shape is not a dictionary, or a required
    /// container has the wrong type.
    #[error("BuildManifest.plist has an unexpected shape: {detail}")]
    ManifestShape {
        /// Fixed or sanitized description; no raw untrusted text is echoed.
        detail: String,
    },

    /// A required top-level or identity field is absent.
    #[error("BuildManifest.plist is missing required field {field}")]
    MissingManifestField {
        /// Field name from the documented BuildManifest contract.
        field: &'static str,
    },

    /// A field exists but violates a type, length or character constraint.
    #[error("BuildManifest.plist field {field} is invalid: {detail}")]
    InvalidManifestField {
        /// Field name.
        field: &'static str,
        /// Sanitized reason.
        detail: String,
    },

    /// The manifest lists more models than the configured limit. This keeps UI
    /// payloads and catalog JSON bounded even for hostile inputs.
    #[error("BuildManifest.plist lists {count} models, limit is {max}")]
    TooManyModels {
        /// Observed model count.
        count: usize,
        /// Configured maximum.
        max: usize,
    },

    /// The file does not carry an ISO 9660 volume descriptor at sector 16. This
    /// is separate from [`Self::IsoStructure`] so the manager can say "not a
    /// recognised image" instead of "a damaged image".
    #[error("not an ISO 9660 image: {detail}")]
    IsoNotIso9660 {
        /// Fixed or sanitized description.
        detail: String,
    },

    /// An ISO 9660 structure is internally inconsistent or points outside the
    /// declared volume. The reader never repairs or guesses around it.
    #[error("ISO 9660 structure error: {detail}")]
    IsoStructure {
        /// Fixed or sanitized description.
        detail: String,
    },

    /// A configured ISO bound was exceeded. The image stays untouched; the
    /// caller may import it with a deliberately larger (but still clamped)
    /// limit only if the limit is a product decision, not a user toggle.
    #[error("ISO limit exceeded: {detail}")]
    IsoLimit {
        /// Fixed or sanitized description.
        detail: String,
    },

    /// Ubuntu's `/.disk/info` release record is present but not parseable. A
    /// malformed record is rejected rather than displayed as an unknown distro
    /// because the file is the image's own claim about its version.
    #[error("Ubuntu release metadata is invalid: {detail}")]
    UbuntuMetadata {
        /// Fixed or sanitized description.
        detail: String,
    },

    /// The file is a compressed container. TaoVM never decompresses an image to
    /// inspect or install it, so the caller must extract it first. Detecting
    /// this is a courtesy: the alternative would be a misleading "not an ISO"
    /// error after reading only the first bytes.
    #[error("compressed image containers are not supported: {kind}")]
    CompressedImage {
        /// Fixed container family, for example `gzip` or `xz`.
        kind: String,
    },

    /// The caller cancelled the operation. Cancellation is checked between
    /// bounded reads and before the catalog transaction, so a cancelled import
    /// leaves no partial reference or content row.
    #[error("operation cancelled")]
    Cancelled,

    /// The file's size, modification time or platform file identity changed
    /// while it was being inspected or hashed. A digest computed from such a
    /// file is not attributable to one stable object.
    #[error("file changed while it was being read: {path}")]
    FileChanged {
        /// Path whose identity changed.
        path: PathBuf,
    },

    /// The digest supplied by a trusted caller does not match the bytes read.
    /// No catalog row is written for a rejected digest.
    #[error("SHA-256 mismatch: expected {expected}, computed {actual}")]
    DigestMismatch {
        /// Digest the caller expected.
        expected: Sha256Digest,
        /// Digest actually computed.
        actual: Sha256Digest,
    },

    /// A digest string is not exactly 64 hexadecimal characters.
    #[error("invalid SHA-256 digest: {0}")]
    InvalidDigest(String),

    /// SQLite failed. The message comes from rusqlite and may contain schema
    /// details, but never image bytes or credentials.
    #[error("catalog database error: {0}")]
    Catalog(#[source] rusqlite::Error),

    /// SQLite reported busy/locked. This is the only catalog failure the caller
    /// may retry immediately without changing anything; keeping it separate from
    /// other `Catalog` errors prevents the UI from offering a retry for a
    /// corrupt or foreign database.
    #[error("catalog database is busy")]
    CatalogBusy,

    /// Two imports raced on the same path or digest. The transaction was rolled
    /// back; the caller can refresh and retry without trusting a partial row.
    #[error("catalog was modified concurrently; refresh and retry")]
    CatalogConflict,

    /// A stored JSON field or catalog invariant is inconsistent. The catalog
    /// refuses to guess rather than silently repairing content identity.
    #[error("catalog data is inconsistent: {detail}")]
    CatalogCorrupt {
        /// Sanitized description.
        detail: String,
    },

    /// The requested database file is not `catalog.sqlite`. P04 owns
    /// `state.db`; this guard prevents the image library from opening or
    /// migrating the wrong schema by accident.
    #[error("catalog must use catalog.sqlite, not {path}")]
    CatalogPathRejected {
        /// Rejected path.
        path: PathBuf,
    },

    /// The catalog schema version is not supported by this crate. This covers
    /// both older, unrecognised layouts and newer schemas; neither is migrated
    /// or written before an explicit decision.
    #[error("catalog schema version {found} is not supported (supported: {supported})")]
    UnsupportedSchema {
        /// Version found in `PRAGMA user_version`.
        found: i64,
        /// Version implemented by this crate.
        supported: i64,
    },

    /// An existing catalog file is empty. A zero-byte file is not adopted or
    /// initialised in place, because it may be another component's placeholder.
    #[error("existing catalog file is empty: {path}")]
    CatalogEmpty {
        /// Rejected path.
        path: PathBuf,
    },

    /// An existing file has the catalog name but is not a SQLite database.
    #[error("existing catalog file is not a SQLite database: {path}")]
    CatalogNotSqlite {
        /// Rejected path.
        path: PathBuf,
    },

    /// A SQLite database belongs to another application. The application id is
    /// checked read-only before any journal-mode change or sidecar creation.
    #[error(
        "catalog file belongs to application_id 0x{application_id:08x}, expected 0x{expected:08x}: {path}"
    )]
    CatalogForeign {
        /// Rejected path.
        path: PathBuf,
        /// Application id found in the SQLite header.
        application_id: i32,
        /// TaoVM images application id.
        expected: i32,
    },

    /// A database has the TaoVM application id but not the expected v2 table
    /// and index shape. It is refused instead of being migrated opportunistically.
    #[error("catalog schema is not supported: {detail}")]
    CatalogSchemaMismatch {
        /// Sanitized schema difference.
        detail: String,
    },

    /// A path component is unsafe (for example `..`) or an existing component
    /// is not a plain directory. The check runs before `create_dir_all` so a
    /// junction cannot redirect catalog creation.
    #[error("unsafe catalog path ({reason}): {path}")]
    UnsafePath {
        /// Rejected path.
        path: PathBuf,
        /// Short fixed reason.
        reason: &'static str,
    },

    /// A reference is still bound by a machine, or an embedding check refused a
    /// destructive change. The catalog does not know about machines; this variant
    /// lets the caller's check participate inside the same write transaction.
    #[error("catalog reference {ref_id} is still in use")]
    ReferenceInUse {
        /// Reference that must not be replaced or removed.
        ref_id: i64,
    },

    /// Machine usage could not be proven because the machine records could not be
    /// decoded. Destructive catalog changes are refused rather than guessing.
    #[error("machine usage cannot be verified; repair damaged records first")]
    UsageUnverifiable,

    /// A referenced image has moved or been replaced and the caller did not
    /// authorize an explicit re-import/replacement.
    #[error("catalog reference {ref_id} at {path} changed on disk")]
    ExistingReferenceChanged {
        /// Reference that needs an explicit decision.
        ref_id: i64,
        /// Referenced path.
        path: PathBuf,
    },

    /// A reference id was not found.
    #[error("catalog reference {ref_id} does not exist")]
    ReferenceNotFound {
        /// Missing reference id.
        ref_id: i64,
    },

    /// The new path does not look like the file that was originally imported.
    /// Relocation intentionally refuses to hash implicitly: the caller must
    /// re-import if this is a different object, which makes the cost visible.
    #[error("relocation rejected for reference {ref_id}: file identity does not match")]
    RelocationIdentityMismatch {
        /// Reference being relocated.
        ref_id: i64,
    },

    /// Another reference already uses the destination path.
    #[error("path is already referenced: {path}")]
    PathAlreadyReferenced {
        /// Conflicting path.
        path: PathBuf,
    },

    /// A re-hash of an existing reference produced a different digest. The
    /// stored identity is not updated automatically because this is either
    /// external modification or a catalog inconsistency.
    #[error("reference {ref_id} content no longer matches the stored SHA-256")]
    ReferenceContentMismatch {
        /// Reference whose bytes changed.
        ref_id: i64,
    },

    /// JSON serialization or deserialization of metadata/identity failed.
    #[error("catalog JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// SQLite contention is the only database failure that is safe to retry. Mapping
/// it here keeps every `?` on a rusqlite call consistent, while all other
/// database failures remain a catalog error that the caller must inspect.
impl From<rusqlite::Error> for ImageError {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                Self::CatalogBusy
            }
            // A unique path/sha constraint means another writer committed between
            // this import's read and its transaction. It is retryable after a
            // refresh, unlike a general database error.
            Some(rusqlite::ErrorCode::ConstraintViolation) => Self::CatalogConflict,
            _ => Self::Catalog(error),
        }
    }
}
