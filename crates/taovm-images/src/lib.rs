// @author kongweiguang
//!
//! TaoVM image inspection and local reference catalog (P07).
//!
//! This crate is deliberately limited to local image reading and a local
//! reference catalog:
//!
//! * read `BuildManifest.plist` from a ZIP/IPSW without extracting anything,
//! * read the ISO 9660 directory tree and Ubuntu's `/.disk/info` release record
//!   from an ISO without mounting or extracting it,
//! * derive version, build, architectures and boot modes from that internal
//!   content (never from the file name),
//! * stream SHA-256 with bounded buffers, progress and cancellation,
//! * persist content-addressed references in a separate `images/catalog.sqlite`
//!   without copying or deleting user files.
//!
//! Downloads and UI integration are out of scope for this crate. The crate has no
//! UI, runtime or user-profile dependency; all paths are supplied by the caller.

#![forbid(unsafe_code)]

pub mod apple;
pub mod catalog;
pub mod container;
pub mod error;
pub mod hash;
pub mod inspector;
pub mod ipsw;
pub mod iso;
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
pub use container::{ContainerKind, detect_container};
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
pub use iso::{
    ABSOLUTE_MAX_BOOT_ENTRIES, ABSOLUTE_MAX_DIRECTORIES, ABSOLUTE_MAX_DIRECTORY_BYTES,
    ABSOLUTE_MAX_DIRECTORY_DEPTH, ABSOLUTE_MAX_ENTRIES as ABSOLUTE_MAX_ISO_ENTRIES,
    ABSOLUTE_MAX_ENTRIES_PER_DIRECTORY, ABSOLUTE_MAX_FIELD_CHARS as ABSOLUTE_MAX_ISO_FIELD_CHARS,
    ABSOLUTE_MAX_ISO_BYTES, ABSOLUTE_MAX_METADATA_BYTES, ABSOLUTE_MAX_VOLUME_DESCRIPTORS,
    ABSOLUTE_MAX_WIM_IMAGES, ABSOLUTE_MAX_WIM_XML_BYTES, CASPER_INITRD_ENTRY, CASPER_KERNEL_ENTRY,
    CASPER_ROOTFS_ENTRY, EFI_BOOT_ARM64, EFI_BOOT_X86_64, EFI_WINDOWS_BOOT_X86_64,
    EFI_WINDOWS_BOOT_X86_64_NOPROMPT, ISO_FACTS_REVISION, ISO_LOGICAL_BLOCK_BYTES, ISOLINUX_BINARY,
    IsoBootModes, IsoInspector, IsoLimits, IsoMetadata, MIN_LIVE_ROOTFS_BYTES, RootfsEvidence,
    SQUASHFS_SUPERBLOCK_BYTES, SquashfsComponent, UBUNTU_RELEASE_ENTRY, UbuntuRelease,
    VOLUME_DESCRIPTOR_START_SECTOR, WIM_HEADER_BYTES, WINDOWS_INSTALL_ESD_ENTRY,
    WINDOWS_INSTALL_WIM_ENTRY, WindowsMedia, WindowsVersion, WindowsWimKind, parse_ubuntu_release,
};
pub use model::{
    Architecture, FileIdentity, ImageFacts, ImageFormat, ImageMetadata, ImageOrigin, TrustState,
    architecture_for_model,
};
pub use progress::{CancelToken, FnProgress, NoopProgress, Progress, ProgressPhase, ProgressSink};
