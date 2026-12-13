// @author kongweiguang
//!
//! TaoVM image inspection and local reference catalog (P07).
//!
//! This crate is deliberately limited to the local IPSW path:
//!
//! * read `BuildManifest.plist` from a ZIP/IPSW without extracting anything,
//! * derive version, build, supported models and architectures from that
//!   manifest (never from the file name),
//! * stream SHA-256 with bounded buffers, progress and cancellation,
//! * persist content-addressed references in a separate `images/catalog.sqlite`
//!   without copying or deleting user files.
//!
//! ISO inspection, downloads and UI integration are out of scope for this
//! phase. The crate has no UI, runtime or user-profile dependency; all paths
//! are supplied by the caller.

#![forbid(unsafe_code)]

pub mod apple;
pub mod catalog;
pub mod error;
pub mod hash;
pub mod inspector;
pub mod ipsw;
pub mod model;
pub mod progress;

mod fscheck;

pub use apple::{
    APPLE_REFERENCES, AppleReference, match_reference, matches_reviewed_source, reference_for_url,
};
pub use catalog::{
    CATALOG_APPLICATION_ID, CATALOG_FILE_NAME, CatalogContent, CatalogReference, ChangedPathPolicy,
    CommitCheck, ImageCatalog, ImportOptions, ImportOutcome, ReferenceIssue, RemovalOutcome,
    SCHEMA_VERSION, VerifyOutcome,
};
pub use error::{ImageError, Result};
pub use hash::{
    DEFAULT_HASH_BUFFER_BYTES, HashOptions, HashReport, MAX_HASH_BUFFER_BYTES,
    MIN_HASH_BUFFER_BYTES, Sha256Digest, hash_file,
};
pub use inspector::{ImageInspector, InspectOptions};
pub use ipsw::{
    ABSOLUTE_MAX_COMPRESSED_MANIFEST_BYTES, ABSOLUTE_MAX_COMPRESSION_RATIO, ABSOLUTE_MAX_ENTRIES,
    ABSOLUTE_MAX_ENTRY_NAME_BYTES, ABSOLUTE_MAX_FIELD_CHARS, ABSOLUTE_MAX_MANIFEST_BYTES,
    ABSOLUTE_MAX_MODELS, BUILD_MANIFEST_ENTRY, IpswInspector, IpswLimits,
};
pub use model::{
    Architecture, FileIdentity, ImageFormat, ImageMetadata, ImageOrigin, TrustState,
    architecture_for_model,
};
pub use progress::{CancelToken, FnProgress, NoopProgress, Progress, ProgressPhase, ProgressSink};
