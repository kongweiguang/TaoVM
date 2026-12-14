// @author kongweiguang
//!
//! Bounded ISO 9660 inspection for Ubuntu install media.
//!
//! Why this reader is separate from [`crate::ipsw`]:
//!
//! * An IPSW is a ZIP; an ISO is a fixed-size image whose volume descriptor sits
//!   at sector 16. Sharing a parser or a metadata struct would let a renamed
//!   file borrow the other format's trust story, so both the parser and the
//!   resulting metadata type are kept apart. The only shared vocabulary is
//!   [`ImageFormat`] and the catalog's content identity.
//! * Nothing is extracted, mounted or executed. The reader seeks to the bytes it
//!   needs, never writes a temporary file, and every allocation is bounded by
//!   [`IsoLimits`] plus the absolute guards below.
//! * Version, architecture and boot evidence come from the ISO 9660 structures
//!   and Ubuntu's own `/.disk/info` release file, never from the file name. An
//!   ISO without that file is reported as an unidentified ISO instead of being
//!   guessed to be Ubuntu.
//!
//! The release file is content declared by the image itself. It is **not** an
//! Ubuntu signature check: it proves that the image carries an Ubuntu release
//! record and the live-media tree Ubuntu ships, while the streamed SHA-256
//! proves the bytes did not change after import. Confirming the published
//! Ubuntu checksum still requires the caller to supply the expected SHA-256
//! through [`crate::ImportOptions::expected_sha256`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{ImageError, Result};
use crate::fscheck;
use crate::inspector::{ImageInspector, InspectOptions};
use crate::model::{Architecture, FileIdentity, ImageFacts, ImageFormat};
use crate::progress::{Progress, ProgressPhase, ProgressSink};

/// Logical block size of every ISO 9660 image this reader accepts. Ubuntu media
/// is 2048-byte ISO 9660 with Rock Ridge; accepting other block sizes would
/// require a second, untested layout, so a different value is rejected with a
/// specific error instead of being read incorrectly.
pub const ISO_LOGICAL_BLOCK_BYTES: u64 = 2048;

/// First sector that can hold a volume descriptor.
pub const VOLUME_DESCRIPTOR_START_SECTOR: u64 = 16;

/// Hard upper bound for an ISO image. Ubuntu amd64 desktop is about 6 GB and
/// server about 3 GB; 64 GiB leaves room for future releases and dual-layer
/// media without letting a bogus volume size drive unbounded work.
pub const ABSOLUTE_MAX_ISO_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Hard upper bound for volume descriptors scanned from sector 16.
pub const ABSOLUTE_MAX_VOLUME_DESCRIPTORS: usize = 32;

/// Hard upper bound for directories visited in one image.
pub const ABSOLUTE_MAX_DIRECTORIES: usize = 4_096;

/// Hard upper bound for directory records collected from one image.
pub const ABSOLUTE_MAX_ENTRIES: usize = 65_536;

/// Hard upper bound for records in a single directory.
pub const ABSOLUTE_MAX_ENTRIES_PER_DIRECTORY: usize = 8_192;

/// Hard upper bound for directory depth below the volume root.
pub const ABSOLUTE_MAX_DIRECTORY_DEPTH: usize = 16;

/// Hard upper bound for one directory's data extent.
pub const ABSOLUTE_MAX_DIRECTORY_BYTES: u64 = 4 * 1024 * 1024;

/// Hard upper bound for one metadata file read into memory (`/.disk/info`).
pub const ABSOLUTE_MAX_METADATA_BYTES: u64 = 64 * 1024;

/// Hard upper bound for a text field kept in metadata.
pub const ABSOLUTE_MAX_FIELD_CHARS: usize = 1_024;

/// Hard upper bound for boot catalog entries parsed in one image.
pub const ABSOLUTE_MAX_BOOT_ENTRIES: usize = 64;

/// Minimum compressed bytes for a live root file system. This is a sanity
/// floor, not a trust proof: a real Ubuntu desktop/server rootfs is far larger,
/// while a header-only or tiny decoy file must not make an image installable.
pub const MIN_LIVE_ROOTFS_BYTES: u64 = 1024 * 1024;

/// SquashFS 4.0 superblock length read for each component.
pub const SQUASHFS_SUPERBLOCK_BYTES: u64 = 96;

/// Revision of the ISO facts this reader produces.
///
/// It is stored with every ISO row and lets a newer reader refresh metadata that
/// an older build derived incorrectly (for example an empty architecture list
/// caused by a root-file-system naming assumption). Revision `0`/missing means
/// "written by a reader that predates this field".
pub const ISO_FACTS_REVISION: u32 = 2;

/// Directory that holds Ubuntu's live-media components.
pub const CASPER_DIRECTORY: &str = "CASPER";

/// Ubuntu's release description file at the volume root.
pub const UBUNTU_RELEASE_ENTRY: &str = ".DISK/INFO";

/// Kernel shipped by Ubuntu live media.
pub const CASPER_KERNEL_ENTRY: &str = "CASPER/VMLINUZ";
/// Initial RAM disk shipped by Ubuntu live media.
pub const CASPER_INITRD_ENTRY: &str = "CASPER/INITRD";
/// Alternative initial RAM disk name used by some rebuilds.
pub const CASPER_INITRD_GZ_ENTRY: &str = "CASPER/INITRD.GZ";
/// SquashFS root file system shipped by Ubuntu live media.
pub const CASPER_ROOTFS_ENTRY: &str = "CASPER/FILESYSTEM.SQUASHFS";

/// Boot file used by amd64 EFI media.
pub const EFI_BOOT_X86_64: &str = "EFI/BOOT/BOOTX64.EFI";
/// Boot file used by arm64 EFI media.
pub const EFI_BOOT_ARM64: &str = "EFI/BOOT/BOOTAA64.EFI";
/// BIOS boot image referenced by Ubuntu's ISOLINUX configuration.
pub const ISOLINUX_BINARY: &str = "ISOLINUX/ISOLINUX.BIN";

const VOLUME_DESCRIPTOR_PRIMARY: u8 = 1;
const VOLUME_DESCRIPTOR_BOOT_RECORD: u8 = 0;
const VOLUME_DESCRIPTOR_TERMINATOR: u8 = 255;
const DESCRIPTOR_IDENTIFIER: &[u8; 5] = b"CD001";
const EL_TORITO_IDENTIFIER: &[u8] = b"EL TORITO SPECIFICATION";
const EL_TORITO_VALIDATION: u8 = 0x01;
const EL_TORITO_BOOTABLE: u8 = 0x88;
const EL_TORITO_NOT_BOOTABLE: u8 = 0x00;
const EL_TORITO_SECTION_MORE: u8 = 0x90;
const EL_TORITO_SECTION_FINAL: u8 = 0x91;
const EL_TORITO_PLATFORM_X86_BIOS: u8 = 0x00;
const EL_TORITO_PLATFORM_EFI: u8 = 0xEF;

/// Resource limits for ISO inspection.
///
/// Every field is an upper bound and is additionally clamped by the absolute
/// guard in this module, so a caller cannot disable a protection by passing a
/// large value.
#[derive(Debug, Clone)]
pub struct IsoLimits {
    /// Maximum volume descriptors scanned from sector 16.
    pub max_volume_descriptors: usize,
    /// Maximum directories visited.
    pub max_directories: usize,
    /// Maximum directory records collected across the image.
    pub max_entries: usize,
    /// Maximum records in a single directory extent.
    pub max_entries_per_directory: usize,
    /// Maximum directory depth below the root.
    pub max_directory_depth: usize,
    /// Maximum bytes read for one directory extent.
    pub max_directory_bytes: u64,
    /// Maximum bytes read for one metadata file.
    pub max_metadata_bytes: u64,
    /// Maximum characters kept for one text field.
    pub max_field_chars: usize,
    /// Maximum El Torito catalog entries parsed.
    pub max_boot_entries: usize,
}

impl Default for IsoLimits {
    fn default() -> Self {
        Self {
            max_volume_descriptors: 16,
            max_directories: 512,
            max_entries: 8_192,
            max_entries_per_directory: 1_024,
            max_directory_depth: 8,
            max_directory_bytes: 1024 * 1024,
            max_metadata_bytes: 8 * 1024,
            max_field_chars: 256,
            max_boot_entries: 16,
        }
    }
}

impl IsoLimits {
    /// Clamps descriptor scanning; the absolute guard is the real ceiling.
    fn effective_volume_descriptors(&self) -> usize {
        self.max_volume_descriptors
            .min(ABSOLUTE_MAX_VOLUME_DESCRIPTORS)
    }

    /// Clamps the number of directories that may be walked.
    fn effective_directories(&self) -> usize {
        self.max_directories.min(ABSOLUTE_MAX_DIRECTORIES)
    }

    /// Clamps the total record count so metadata memory stays bounded.
    fn effective_entries(&self) -> usize {
        self.max_entries.min(ABSOLUTE_MAX_ENTRIES)
    }

    /// Clamps one directory's record count.
    fn effective_entries_per_directory(&self) -> usize {
        self.max_entries_per_directory
            .min(ABSOLUTE_MAX_ENTRIES_PER_DIRECTORY)
    }

    /// Clamps directory depth; `..` is never followed, so this bounds nesting.
    fn effective_depth(&self) -> usize {
        self.max_directory_depth.min(ABSOLUTE_MAX_DIRECTORY_DEPTH)
    }

    /// Clamps one directory extent read.
    fn effective_directory_bytes(&self) -> u64 {
        self.max_directory_bytes.min(ABSOLUTE_MAX_DIRECTORY_BYTES)
    }

    /// Clamps one metadata file read.
    fn effective_metadata_bytes(&self) -> u64 {
        self.max_metadata_bytes.min(ABSOLUTE_MAX_METADATA_BYTES)
    }

    /// Clamps a stored text field.
    fn effective_field_chars(&self) -> usize {
        self.max_field_chars.min(ABSOLUTE_MAX_FIELD_CHARS)
    }

    /// Clamps the boot catalog entry count.
    fn effective_boot_entries(&self) -> usize {
        self.max_boot_entries.min(ABSOLUTE_MAX_BOOT_ENTRIES)
    }
}

/// Boot mechanisms proven present in the image.
///
/// The flags combine two independent observations: an El Torito boot catalog
/// entry for the platform and the platform's boot file inside the ISO tree. A
/// caller must not present "UEFI" from a file name or from the presence of an
/// `EFI` directory alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsoBootModes {
    /// An x86 BIOS boot entry or `isolinux/isolinux.bin` was found.
    pub bios: bool,
    /// An EFI boot catalog entry or an EFI boot file was found.
    pub uefi: bool,
    /// The El Torito boot catalog was present and validated.
    #[serde(default)]
    pub el_torito: bool,
}

impl IsoBootModes {
    /// True when at least one boot path was proven.
    #[must_use]
    pub const fn any(self) -> bool {
        self.bios || self.uefi
    }

    /// Compact label built from proven flags only.
    #[must_use]
    pub fn label(self) -> String {
        match (self.bios, self.uefi) {
            (true, true) => "BIOS + UEFI".to_owned(),
            (true, false) => "BIOS".to_owned(),
            (false, true) => "UEFI".to_owned(),
            (false, false) => "未发现".to_owned(),
        }
    }
}

/// One validated SquashFS component under `casper/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SquashfsComponent {
    /// Normalized primary-tree path, for example
    /// `CASPER/UBUNTU_SERVER_MINIMAL.SQUASHFS`.
    pub entry: String,
    /// Rock Ridge name when the image provides one; the primary 8.3 name can be
    /// truncated and is not used for checksum-manifest matching.
    pub rock_ridge_name: Option<String>,
    /// `bytes_used` from the SquashFS superblock. It must fit inside the ISO
    /// directory record's declared file length.
    pub bytes_used: u64,
    /// Inode count from the superblock; zero is not a usable rootfs.
    pub inode_count: u32,
    /// SquashFS block size from the superblock.
    pub block_size: u32,
    /// Compression family label (`gzip`, `xz`, `zstd`, ...).
    pub compression: String,
    /// Whether a parsed `casper/SHA256SUMS` names this component.
    pub manifest_listed: bool,
}

/// Evidence that the image contains a real SquashFS live root file system.
///
/// This is deliberately separate from catalog trust: header/table/length checks
/// prove the files are SquashFS images of plausible size, not that their bytes
/// match an Ubuntu-published digest. `manifest_checked` only means a
/// `casper/SHA256SUMS` file was present, parseable, and covered exactly these
/// components by name; the manifest digests are not recomputed here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootfsEvidence {
    /// Validated direct children of `casper/` whose names end in `.SQUASHFS`.
    pub components: Vec<SquashfsComponent>,
    /// Sum of each component's SquashFS `bytes_used`.
    pub total_bytes_used: u64,
    /// A checksum manifest was present and named every component (and no extra
    /// squashfs component). Digest contents are not re-hashed during inspection.
    pub manifest_checked: bool,
}

impl RootfsEvidence {
    /// Whether this evidence is strong enough to count as live install media.
    ///
    /// Every component was validated by the SquashFS parser and the combined
    /// rootfs meets the minimum size floor. A manifest is optional because
    /// Ubuntu Desktop images do not all ship `casper/SHA256SUMS`; when one is
    /// present, any mismatch is reported as a warning that blocks binding.
    #[must_use]
    pub fn verified(&self) -> bool {
        !self.components.is_empty() && self.total_bytes_used >= MIN_LIVE_ROOTFS_BYTES
    }
}

/// Ubuntu release identity read from `/.disk/info`.
///
/// The fields are the release file's own words, bounded and validated. They are
/// still untrusted display text: the UI escapes them and nothing here is used as
/// a path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UbuntuRelease {
    /// Product name before the version (`Ubuntu`, `Ubuntu-Server`, ...).
    pub product: String,
    /// Marketing version including its suffix (`24.04.3 LTS`).
    pub version: String,
    /// Codename in quotes when the release file provides one.
    pub codename: Option<String>,
    /// Release stage word (`Release`, `Daily`, ...).
    pub stage: String,
    /// Ubuntu architecture word (`amd64`, `arm64`, ...).
    pub arch: String,
    /// Build stamp inside parentheses (`20250805`).
    pub stamp: String,
}

/// Facts proven by reading an ISO 9660 image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsoMetadata {
    /// Container format detected by content (`Iso`).
    pub format: ImageFormat,
    /// Revision of the reader that produced these facts. `0` means an older
    /// build; the catalog refreshes such a row when the file is re-imported.
    #[serde(default)]
    pub facts_revision: u32,
    /// Platform label: `Ubuntu` only when the release file and live tree agree.
    pub platform: String,
    /// Product version from `/.disk/info`, or empty when unidentified.
    pub product_version: String,
    /// Release stamp from `/.disk/info`, or empty when unidentified.
    pub product_build: String,
    /// Human-readable label composed only from inspected content.
    pub display_name: String,
    /// Architectures proved from the release architecture word.
    pub architectures: Vec<Architecture>,
    /// Ubuntu release record when the image proves one.
    pub ubuntu: Option<UbuntuRelease>,
    /// Validated SquashFS live root file system, when present.
    #[serde(default)]
    pub rootfs: Option<RootfsEvidence>,
    /// Boot mechanisms proven from the tree and the El Torito catalog.
    pub boot: IsoBootModes,
    /// Volume identifier from the primary volume descriptor.
    pub volume_label: String,
    /// Number of records in the root directory, including `.` and `..`.
    pub root_entries: u32,
    /// Number of directories visited.
    pub directories: u32,
    /// Total directory records collected.
    pub entries: u32,
    /// Normalized path of the EFI boot file that was found, if any.
    pub efi_boot_file: Option<String>,
    /// File length observed during inspection.
    pub file_size_bytes: u64,
    /// Non-fatal inconsistencies, expressed with fixed library text.
    pub warnings: Vec<String>,
}

impl IsoMetadata {
    /// Whether this is a verified Ubuntu install medium. A record without the
    /// release file or the casper live tree stays visible in the library but
    /// must never be offered to a machine.
    #[must_use]
    pub fn is_ubuntu(&self) -> bool {
        self.ubuntu.is_some()
    }

    /// Whether the evidence is complete enough to build a Linux binding.
    ///
    /// Any warning blocks binding on purpose: a contradictory architecture or a
    /// damaged boot tree is exactly the case where a user must not be told the
    /// image can install Ubuntu.
    #[must_use]
    pub fn bindable(&self) -> bool {
        self.is_ubuntu()
            && self.warnings.is_empty()
            && self.boot.any()
            && self.rootfs.as_ref().is_some_and(RootfsEvidence::verified)
            && self
                .architectures
                .iter()
                .any(|arch| *arch != Architecture::Unknown)
    }
}

/// ISO 9660 inspector.
///
/// Stateless so it can be reused by the manager's inspector registry and tests
/// without holding a file handle.
#[derive(Debug, Default, Clone, Copy)]
pub struct IsoInspector;

impl ImageInspector for IsoInspector {
    fn format(&self) -> ImageFormat {
        ImageFormat::Iso
    }

    fn inspect(
        &self,
        path: &Path,
        options: &InspectOptions,
        progress: &mut dyn ProgressSink,
    ) -> Result<ImageFacts> {
        self.inspect_iso(path, options, progress)
            .map(ImageFacts::Iso)
    }
}

impl IsoInspector {
    /// Reads the ISO 9660 descriptors, directory tree and Ubuntu release file.
    ///
    /// The file is opened once and its identity is captured before and after all
    /// reads. A cancelled call returns [`ImageError::Cancelled`] without a
    /// filesystem side effect; a file that changed underneath returns
    /// [`ImageError::FileChanged`] instead of producing facts for mixed bytes.
    pub fn inspect_iso(
        &self,
        path: &Path,
        options: &InspectOptions,
        progress: &mut dyn ProgressSink,
    ) -> Result<IsoMetadata> {
        options.cancel.check()?;
        let fscheck::OpenedFile {
            mut file,
            identity: before,
            ..
        } = fscheck::open_regular(path)?;
        if before.size_bytes == 0 {
            return Err(ImageError::EmptyFile {
                path: path.to_path_buf(),
            });
        }
        if before.size_bytes > ABSOLUTE_MAX_ISO_BYTES {
            return Err(ImageError::IsoLimit {
                detail: format!(
                    "image is {} bytes, absolute limit is {ABSOLUTE_MAX_ISO_BYTES}",
                    before.size_bytes
                ),
            });
        }
        let limits = &options.iso_limits;

        progress.on_progress(Progress::new(
            ProgressPhase::ReadingDescriptors,
            VOLUME_DESCRIPTOR_START_SECTOR,
            Some(VOLUME_DESCRIPTOR_START_SECTOR + 8),
        ));
        let mut primary = None;
        let mut boot_catalog_lba = None;
        let mut seen_terminator = false;
        let max_descriptors = limits.effective_volume_descriptors();
        for index in 0..max_descriptors {
            options.cancel.check()?;
            let sector = VOLUME_DESCRIPTOR_START_SECTOR + index as u64;
            let offset = sector.checked_mul(ISO_LOGICAL_BLOCK_BYTES).ok_or_else(|| {
                ImageError::IsoStructure {
                    detail: "volume descriptor offset overflows".to_string(),
                }
            })?;
            if offset + ISO_LOGICAL_BLOCK_BYTES > before.size_bytes {
                break;
            }
            let mut buffer = vec![0_u8; ISO_LOGICAL_BLOCK_BYTES as usize];
            read_at(&mut file, path, offset, &mut buffer)?;
            if &buffer[1..6] != DESCRIPTOR_IDENTIFIER {
                if index == 0 && primary.is_none() {
                    return Err(ImageError::IsoNotIso9660 {
                        detail: "sector 16 does not contain a CD001 volume descriptor".to_string(),
                    });
                }
                return Err(ImageError::IsoStructure {
                    detail: "volume descriptor set contains a sector without CD001".to_string(),
                });
            }
            if buffer[6] != 1 {
                return Err(ImageError::IsoStructure {
                    detail: "volume descriptor version is not 1".to_string(),
                });
            }
            match buffer[0] {
                VOLUME_DESCRIPTOR_PRIMARY => {
                    if primary.is_some() {
                        return Err(ImageError::IsoStructure {
                            detail: "multiple primary volume descriptors are ambiguous".to_string(),
                        });
                    }
                    primary = Some(parse_primary_volume(&buffer, before.size_bytes)?);
                }
                VOLUME_DESCRIPTOR_BOOT_RECORD
                    if boot_catalog_lba.is_none()
                        && buffer[7..].starts_with(EL_TORITO_IDENTIFIER) =>
                {
                    boot_catalog_lba = Some(u64::from(le_u32(&buffer, 71).ok_or_else(|| {
                        ImageError::IsoStructure {
                            detail: "boot record has no catalog address".to_string(),
                        }
                    })?));
                }
                VOLUME_DESCRIPTOR_TERMINATOR => {
                    seen_terminator = true;
                    break;
                }
                // Supplementary (Joliet) descriptors are intentionally ignored:
                // the primary tree is the one this reader validates and the one
                // a boot loader uses for the files checked here.
                _ => {}
            }
        }
        let Some(primary) = primary else {
            return Err(ImageError::IsoStructure {
                detail: "no primary volume descriptor was found".to_string(),
            });
        };
        if !seen_terminator {
            return Err(ImageError::IsoStructure {
                detail: "volume descriptor set has no terminator within the limit".to_string(),
            });
        }

        progress.on_progress(Progress::new(
            ProgressPhase::ScanningDirectories,
            0,
            Some(primary.volume_space_sectors),
        ));
        let walked = walk_tree(&mut file, path, &before, &primary, limits, options)?;

        let release_bytes = walked
            .entries
            .get(UBUNTU_RELEASE_ENTRY)
            .filter(|entry| !entry.is_dir && entry.size_bytes > 0)
            .map(|entry| {
                read_small_file(
                    &mut file,
                    path,
                    &before,
                    entry,
                    limits.effective_metadata_bytes(),
                )
            })
            .transpose()?;
        options.cancel.check()?;

        let mut warnings = Vec::new();
        progress.on_progress(Progress::new(ProgressPhase::ReadingMetadata, 0, None));
        // A release file that is present but not an Ubuntu record degrades the
        // image to an unidentified ISO instead of rejecting the whole import:
        // other distributions use the same file with a different grammar, and a
        // user must be able to see (and remove) the reference. The fixed warning
        // never echoes the untrusted text.
        let release = match release_bytes.as_deref() {
            Some(bytes) => match std::str::from_utf8(bytes) {
                Ok(text) => match parse_ubuntu_release(text, limits.effective_field_chars()) {
                    Ok(release) => Some(release),
                    Err(_) => {
                        warnings
                            .push("release file is not a valid Ubuntu release record".to_string());
                        None
                    }
                },
                Err(_) => {
                    warnings.push(
                        "release file is not valid UTF-8; it was not interpreted".to_string(),
                    );
                    None
                }
            },
            None => None,
        };

        let (rootfs, rootfs_warnings) =
            collect_rootfs_evidence(&mut file, path, &before, &walked.entries, limits)?;
        warnings.extend(rootfs_warnings);
        let has_kernel = has_file(&walked.entries, CASPER_KERNEL_ENTRY);
        let has_initrd = has_file(&walked.entries, CASPER_INITRD_ENTRY)
            || has_file(&walked.entries, CASPER_INITRD_GZ_ENTRY);
        let live_media =
            has_kernel && has_initrd && rootfs.as_ref().is_some_and(RootfsEvidence::verified);
        if release.is_some() && (!has_kernel || !has_initrd) {
            warnings.push(
                "release file is present but the casper kernel or initrd is missing".to_string(),
            );
        }
        let ubuntu = release.filter(|_| live_media);
        let (architectures, arch_warning) = match &ubuntu {
            Some(release) => {
                architectures_for_release(&release.arch, limits.effective_field_chars())
            }
            None => (Vec::new(), None),
        };
        if let Some(warning) = arch_warning {
            warnings.push(warning);
        }

        let boot_evidence =
            read_boot_evidence(&mut file, path, &before, &primary, boot_catalog_lba, limits)?;
        let efi_x86_64 = walked.entries.contains_key(EFI_BOOT_X86_64);
        let efi_arm64 = walked.entries.contains_key(EFI_BOOT_ARM64);
        let efi_boot_file = if efi_x86_64 {
            Some(EFI_BOOT_X86_64.to_owned())
        } else if efi_arm64 {
            Some(EFI_BOOT_ARM64.to_owned())
        } else {
            None
        };
        let mut boot = IsoBootModes {
            bios: boot_evidence.bios || walked.entries.contains_key(ISOLINUX_BINARY),
            uefi: boot_evidence.uefi || efi_boot_file.is_some(),
            el_torito: boot_catalog_lba.is_some(),
        };
        if boot.uefi {
            // The release architecture and the EFI boot file must agree. An
            // amd64 release that only ships an arm64 loader (or the reverse) is
            // not a coherent install medium even though both files are valid.
            match architectures.first() {
                Some(Architecture::X86_64) if efi_arm64 && !efi_x86_64 => {
                    warnings.push(
                        "release architecture is amd64 but only an arm64 EFI boot file is present"
                            .to_string(),
                    );
                    boot.uefi = false;
                }
                Some(Architecture::Arm64) if efi_x86_64 && !efi_arm64 => {
                    warnings.push(
                        "release architecture is arm64 but only an amd64 EFI boot file is present"
                            .to_string(),
                    );
                    boot.uefi = false;
                }
                _ => {}
            }
        }
        if ubuntu.is_some() && !boot.any() {
            warnings.push("no bootable BIOS/UEFI path was proven".to_string());
        }

        let display_name = match &ubuntu {
            Some(release) => format!(
                "{} {} ({})",
                release.product, release.version, release.stamp
            ),
            None => {
                let label = primary.volume_label.trim();
                if label.is_empty() {
                    "ISO 9660 镜像（未识别发行版）".to_string()
                } else {
                    format!("ISO 9660 {label}")
                }
            }
        };
        let platform = if ubuntu.is_some() {
            "Ubuntu".to_string()
        } else if release_bytes.is_some() {
            // A `.disk/info` that is not an Ubuntu release record: report the
            // fact without naming a distribution we did not verify.
            "Linux（未识别发行版）".to_string()
        } else {
            "ISO 9660（未识别发行版）".to_string()
        };
        let (product_version, product_build) = match &ubuntu {
            Some(release) => (release.version.clone(), release.stamp.clone()),
            None => (String::new(), String::new()),
        };

        let after_metadata = file
            .metadata()
            .map_err(|error| fscheck::io_error(path, error))?;
        let after = FileIdentity::from_metadata(&after_metadata);
        if !before.matches(&after) {
            return Err(ImageError::FileChanged {
                path: path.to_path_buf(),
            });
        }
        fscheck::ensure_path_identity(path, &before)?;
        options.cancel.check()?;
        progress.on_progress(Progress::new(ProgressPhase::ReadingMetadata, 1, Some(1)));

        Ok(IsoMetadata {
            format: ImageFormat::Iso,
            facts_revision: ISO_FACTS_REVISION,
            platform,
            product_version,
            product_build,
            display_name,
            architectures,
            ubuntu,
            rootfs,
            boot,
            volume_label: primary.volume_label,
            root_entries: walked.root_entries,
            directories: walked.directories,
            entries: u32::try_from(walked.entries.len()).unwrap_or(u32::MAX),
            efi_boot_file,
            file_size_bytes: before.size_bytes,
            warnings,
        })
    }
}

/// `true` when the normalized path exists and is a non-empty regular file.
fn has_file(entries: &BTreeMap<String, WalkedEntry>, path: &str) -> bool {
    entries
        .get(path)
        .is_some_and(|entry| !entry.is_dir && entry.size_bytes > 0)
}

/// Reads and validates every direct `casper/*.SQUASHFS` component.
///
/// The name family is intentionally not hard-coded: Desktop's
/// `FILESYSTEM.SQUASHFS` and Server 24.04.5's split `UBUNTU_SERVER_MINIMAL*`
/// parts are both accepted. Each candidate must carry a real SquashFS 4.0
/// superblock whose `bytes_used` fits the ISO directory record; a checksum
/// manifest is checked by name coverage when present, but its digests are not
/// recomputed during inspection (the whole-image SHA-256 remains the content
/// proof).
fn collect_rootfs_evidence(
    file: &mut File,
    path: &Path,
    identity: &FileIdentity,
    entries: &BTreeMap<String, WalkedEntry>,
    limits: &IsoLimits,
) -> Result<(Option<RootfsEvidence>, Vec<String>)> {
    let mut warnings = Vec::new();
    let candidates: Vec<(&String, &WalkedEntry)> = entries
        .iter()
        .filter(|(entry_path, entry)| {
            if entry.is_dir || entry.size_bytes == 0 {
                return false;
            }
            let primary_matches = entry_path
                .strip_prefix(CASPER_DIRECTORY)
                .and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(|name| {
                    !name.is_empty() && !name.contains('/') && name.ends_with(".SQUASHFS")
                });
            let rock_ridge_matches = entry
                .rock_ridge_name
                .as_deref()
                .is_some_and(|name| name.to_ascii_lowercase().ends_with(".squashfs"));
            primary_matches || rock_ridge_matches
        })
        .collect();
    if candidates.is_empty() {
        warnings.push("no casper squashfs root file system was found".to_string());
        return Ok((None, warnings));
    }

    let mut components = Vec::new();
    let mut invalid = 0_usize;
    for (entry_path, entry) in candidates {
        match validate_squashfs_component(file, path, identity, entry) {
            Ok(header) => components.push(SquashfsComponent {
                entry: entry_path.clone(),
                rock_ridge_name: entry.rock_ridge_name.clone(),
                bytes_used: header.bytes_used,
                inode_count: header.inode_count,
                block_size: header.block_size,
                compression: header.compression.to_owned(),
                manifest_listed: false,
            }),
            Err(ImageError::IsoStructure { .. }) => invalid += 1,
            Err(error) => return Err(error),
        }
    }
    if invalid > 0 {
        warnings.push("a casper squashfs component is not a valid SquashFS image".to_string());
    }
    if components.is_empty() {
        return Ok((None, warnings));
    }

    let total_bytes_used = components.iter().fold(0_u64, |total, component| {
        total.saturating_add(component.bytes_used)
    });
    let mut manifest_checked = false;
    if let Some(manifest_entry) = entries
        .get("CASPER/SHA256SUMS")
        .filter(|entry| !entry.is_dir && entry.size_bytes > 0)
    {
        match read_small_file(
            file,
            path,
            identity,
            manifest_entry,
            limits.effective_metadata_bytes(),
        ) {
            Ok(bytes) => match parse_sha256sums(&bytes) {
                Ok(names) => {
                    if names.is_empty() {
                        warnings
                            .push("casper checksum manifest has no squashfs entries".to_string());
                    } else {
                        let manifest_names: BTreeSet<String> =
                            names.iter().map(|name| name.to_ascii_lowercase()).collect();
                        let mut mapping_complete = true;
                        let mut missing = false;
                        let mut component_keys = BTreeSet::new();
                        for component in &mut components {
                            let key = match &component.rock_ridge_name {
                                Some(name) => Some(name.to_ascii_lowercase()),
                                None => {
                                    let primary = component
                                        .entry
                                        .rsplit('/')
                                        .next()
                                        .unwrap_or(&component.entry)
                                        .to_ascii_lowercase();
                                    // A primary name with the full `.SQUASHFS`
                                    // extension is a complete name; a truncated
                                    // 8.3 name (for example `...UBUN0.SQU`) is not
                                    // mappable to the manifest without Rock Ridge.
                                    primary.ends_with(".squashfs").then_some(primary)
                                }
                            };
                            match key {
                                Some(key) => {
                                    let listed = manifest_names.contains(&key);
                                    component.manifest_listed = listed;
                                    if !listed {
                                        missing = true;
                                    }
                                    component_keys.insert(key);
                                }
                                // The primary 8.3 name is truncated and no inline
                                // Rock Ridge name was available: coverage cannot be
                                // proven, so do not claim or reject it.
                                None => mapping_complete = false,
                            }
                        }
                        let extras = manifest_names
                            .iter()
                            .any(|name| !component_keys.contains(name));
                        if mapping_complete && !missing && !extras {
                            manifest_checked = true;
                        } else if mapping_complete {
                            warnings.push(
                                "casper checksum manifest does not cover the squashfs components exactly"
                                    .to_string(),
                            );
                        }
                    }
                }
                Err(_) => warnings.push("casper checksum manifest is not parseable".to_string()),
            },
            Err(ImageError::IsoLimit { .. }) => {
                warnings.push("casper checksum manifest is too large to check".to_string());
            }
            Err(error) => return Err(error),
        }
    }
    if total_bytes_used < MIN_LIVE_ROOTFS_BYTES {
        warnings.push("casper root file system is too small to be live install media".to_string());
    }
    Ok((
        Some(RootfsEvidence {
            components,
            total_bytes_used,
            manifest_checked,
        }),
        warnings,
    ))
}

/// Validates one SquashFS component's superblock and length.
fn validate_squashfs_component(
    file: &mut File,
    path: &Path,
    identity: &FileIdentity,
    entry: &WalkedEntry,
) -> Result<SquashfsHeader> {
    if entry.size_bytes < SQUASHFS_SUPERBLOCK_BYTES {
        return Err(ImageError::IsoStructure {
            detail: "squashfs component is shorter than its superblock".to_string(),
        });
    }
    let prefix = WalkedEntry {
        extent_lba: entry.extent_lba,
        size_bytes: SQUASHFS_SUPERBLOCK_BYTES,
        is_dir: false,
        rock_ridge_name: None,
    };
    let bytes = read_bytes_at_checked(file, path, identity, &prefix, SQUASHFS_SUPERBLOCK_BYTES)?;
    parse_squashfs_header(&bytes, entry.size_bytes)
}

/// Parsed and bounded SquashFS superblock facts.
struct SquashfsHeader {
    bytes_used: u64,
    inode_count: u32,
    block_size: u32,
    compression: &'static str,
}

/// Parses a little-endian SquashFS 4.0 superblock.
///
/// Ubuntu media is little-endian; a big-endian variant is rejected rather than
/// guessed. Structural fields (table offsets, `bytes_used`, inode count) are
/// checked so a file that merely starts with `hsqs` cannot be counted as a live
/// root file system.
fn parse_squashfs_header(bytes: &[u8], entry_size: u64) -> Result<SquashfsHeader> {
    if bytes.len() < SQUASHFS_SUPERBLOCK_BYTES as usize || &bytes[..4] != b"hsqs" {
        return Err(ImageError::IsoStructure {
            detail: "squashfs component has no supported 4.0 superblock".to_string(),
        });
    }
    let inode_count = le_u32(bytes, 4).ok_or_else(|| ImageError::IsoStructure {
        detail: "squashfs inode count is truncated".to_string(),
    })?;
    let block_size = le_u32(bytes, 12).ok_or_else(|| ImageError::IsoStructure {
        detail: "squashfs block size is truncated".to_string(),
    })?;
    let compression_id = le_u16(bytes, 20).ok_or_else(|| ImageError::IsoStructure {
        detail: "squashfs compression id is truncated".to_string(),
    })?;
    let id_count = le_u16(bytes, 26).ok_or_else(|| ImageError::IsoStructure {
        detail: "squashfs id count is truncated".to_string(),
    })?;
    let version_major = le_u16(bytes, 28).ok_or_else(|| ImageError::IsoStructure {
        detail: "squashfs version is truncated".to_string(),
    })?;
    let version_minor = le_u16(bytes, 30).ok_or_else(|| ImageError::IsoStructure {
        detail: "squashfs version is truncated".to_string(),
    })?;
    let root_inode_ref = le_u64(bytes, 32).ok_or_else(|| ImageError::IsoStructure {
        detail: "squashfs root inode is truncated".to_string(),
    })?;
    let bytes_used = le_u64(bytes, 40).ok_or_else(|| ImageError::IsoStructure {
        detail: "squashfs used length is truncated".to_string(),
    })?;
    let id_table = le_u64(bytes, 48).ok_or_else(|| ImageError::IsoStructure {
        detail: "squashfs id table is truncated".to_string(),
    })?;
    let xattr_table = le_u64(bytes, 56).ok_or_else(|| ImageError::IsoStructure {
        detail: "squashfs xattr table is truncated".to_string(),
    })?;
    let inode_table = le_u64(bytes, 64).ok_or_else(|| ImageError::IsoStructure {
        detail: "squashfs inode table is truncated".to_string(),
    })?;
    let directory_table = le_u64(bytes, 72).ok_or_else(|| ImageError::IsoStructure {
        detail: "squashfs directory table is truncated".to_string(),
    })?;
    let fragment_table = le_u64(bytes, 80).ok_or_else(|| ImageError::IsoStructure {
        detail: "squashfs fragment table is truncated".to_string(),
    })?;
    let export_table = le_u64(bytes, 88).ok_or_else(|| ImageError::IsoStructure {
        detail: "squashfs export table is truncated".to_string(),
    })?;
    if version_major != 4 || version_minor != 0 {
        return Err(ImageError::IsoStructure {
            detail: "squashfs component is not version 4.0".to_string(),
        });
    }
    if inode_count == 0 || id_count == 0 || root_inode_ref == 0 {
        return Err(ImageError::IsoStructure {
            detail: "squashfs component has no root inode or id table".to_string(),
        });
    }
    if !block_size.is_power_of_two() || !(4_096..=1_048_576).contains(&block_size) {
        return Err(ImageError::IsoStructure {
            detail: "squashfs block size is outside the supported range".to_string(),
        });
    }
    let compression = match compression_id {
        1 => "gzip",
        2 => "lzma",
        3 => "lzo",
        4 => "xz",
        5 => "lz4",
        6 => "zstd",
        _ => {
            return Err(ImageError::IsoStructure {
                detail: "squashfs compression id is not supported".to_string(),
            });
        }
    };
    if bytes_used < SQUASHFS_SUPERBLOCK_BYTES || bytes_used > entry_size {
        return Err(ImageError::IsoStructure {
            detail: "squashfs used length does not fit the ISO file record".to_string(),
        });
    }
    for (label, start) in [
        ("inode", inode_table),
        ("directory", directory_table),
        ("id", id_table),
        ("fragment", fragment_table),
        ("xattr", xattr_table),
        ("export", export_table),
    ] {
        if start != u64::MAX && (start < SQUASHFS_SUPERBLOCK_BYTES || start > bytes_used) {
            return Err(ImageError::IsoStructure {
                detail: format!("squashfs {label} table lies outside the image"),
            });
        }
    }
    if inode_table == u64::MAX || directory_table == u64::MAX || id_table == u64::MAX {
        return Err(ImageError::IsoStructure {
            detail: "squashfs required table is missing".to_string(),
        });
    }
    Ok(SquashfsHeader {
        bytes_used,
        inode_count,
        block_size,
        compression,
    })
}

/// Parses a `casper/SHA256SUMS` file and returns its `.squashfs` file names.
///
/// Every line must carry a 64-hex digest and a safe relative name; the digest is
/// validated syntactically but not recomputed during inspection. Only names that
/// end in `.squashfs` participate in component coverage.
fn parse_sha256sums(bytes: &[u8]) -> Result<Vec<String>> {
    let text = std::str::from_utf8(bytes).map_err(|_| ImageError::UbuntuMetadata {
        detail: "checksum manifest is not valid UTF-8".to_string(),
    })?;
    let mut names = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (digest, rest) = line
            .split_once(' ')
            .ok_or_else(|| ImageError::UbuntuMetadata {
                detail: "checksum manifest line has no separator".to_string(),
            })?;
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(ImageError::UbuntuMetadata {
                detail: "checksum manifest digest is not 64 hex characters".to_string(),
            });
        }
        let name = rest.trim_start_matches(['*', ' ']).trim();
        if name.is_empty()
            || name.len() > 255
            || name.chars().any(char::is_control)
            || name.contains('/')
            || name.contains('\\')
            || name == "."
            || name == ".."
        {
            return Err(ImageError::UbuntuMetadata {
                detail: "checksum manifest file name is unsafe".to_string(),
            });
        }
        if name.to_ascii_lowercase().ends_with(".squashfs") {
            names.push(name.to_string());
        }
    }
    Ok(names)
}

/// Maps Ubuntu's release architecture word to a proven architecture.
///
/// Unknown words stay `Unknown` and produce a fixed warning; the caller keeps
/// the image in the library but cannot bind it. This is deliberate: reporting
/// `riscv64` as x86_64 because of the host would be a false claim.
fn architectures_for_release(
    arch: &str,
    max_field_chars: usize,
) -> (Vec<Architecture>, Option<String>) {
    let validated = match validate_text("release architecture", arch, max_field_chars) {
        Ok(value) => value,
        Err(_) => {
            return (
                vec![Architecture::Unknown],
                Some("release architecture field is invalid".to_string()),
            );
        }
    };
    match validated.as_str() {
        "amd64" => (vec![Architecture::X86_64], None),
        "arm64" => (vec![Architecture::Arm64], None),
        other => (
            vec![Architecture::Unknown],
            Some(format!("release architecture {other} is not supported")),
        ),
    }
}

/// Validates a text field before it reaches metadata or SQLite.
///
/// Leading/trailing whitespace is rejected rather than trimmed so two visually
/// identical values cannot become different persisted rows.
fn validate_text(field: &str, value: &str, max_chars: usize) -> Result<String> {
    if value.is_empty() {
        return Err(ImageError::UbuntuMetadata {
            detail: format!("{field} is empty"),
        });
    }
    if value.trim() != value {
        return Err(ImageError::UbuntuMetadata {
            detail: format!("{field} has leading or trailing whitespace"),
        });
    }
    if value.chars().count() > max_chars {
        return Err(ImageError::UbuntuMetadata {
            detail: format!("{field} exceeds the configured length"),
        });
    }
    if value.chars().any(char::is_control) {
        return Err(ImageError::UbuntuMetadata {
            detail: format!("{field} contains a control character"),
        });
    }
    Ok(value.to_string())
}

/// Parses Ubuntu's `/.disk/info` release line.
///
/// The expected shape is
/// `Ubuntu 24.04.3 LTS "Noble Numbat" - Release amd64 (20250805)`.
/// Only the first line is considered; a second non-empty line is rejected
/// because two release records would make the identity ambiguous. The parser is
/// intentionally strict so a file that merely contains the word "Ubuntu" is not
/// accepted as a release record.
pub fn parse_ubuntu_release(text: &str, max_field_chars: usize) -> Result<UbuntuRelease> {
    let trimmed = text.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(ImageError::UbuntuMetadata {
            detail: "release file is empty".to_string(),
        });
    }
    if trimmed.contains(['\r', '\n']) {
        return Err(ImageError::UbuntuMetadata {
            detail: "release file has more than one line".to_string(),
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ImageError::UbuntuMetadata {
            detail: "release file contains a control character".to_string(),
        });
    }
    let (left, right) = trimmed
        .rsplit_once(" - ")
        .ok_or_else(|| ImageError::UbuntuMetadata {
            detail: "release file has no \" - \" release marker".to_string(),
        })?;

    let (stage_and_arch, stamp_part) =
        right
            .rsplit_once(' ')
            .ok_or_else(|| ImageError::UbuntuMetadata {
                detail: "release file has no build stamp".to_string(),
            })?;
    let stamp = stamp_part
        .strip_prefix('(')
        .and_then(|value| value.strip_suffix(')'))
        .ok_or_else(|| ImageError::UbuntuMetadata {
            detail: "release build stamp is not parenthesized".to_string(),
        })?;
    if stamp.is_empty()
        || !stamp
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        || !stamp.as_bytes()[0].is_ascii_digit()
    {
        return Err(ImageError::UbuntuMetadata {
            detail: "release build stamp is not a numeric stamp".to_string(),
        });
    }
    let (stage, arch) =
        stage_and_arch
            .rsplit_once(' ')
            .ok_or_else(|| ImageError::UbuntuMetadata {
                detail: "release file has no stage and architecture".to_string(),
            })?;
    if arch.is_empty()
        || arch.len() > 16
        || !arch
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(ImageError::UbuntuMetadata {
            detail: "release architecture is not a lowercase architecture word".to_string(),
        });
    }
    let stage = validate_text("release stage", stage, max_field_chars)?;
    if !stage
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == ' ')
    {
        return Err(ImageError::UbuntuMetadata {
            detail: "release stage contains unsupported characters".to_string(),
        });
    }

    let (product_version, codename) = match left.rsplit_once(" \"") {
        Some((product_version, quoted)) => {
            let codename = quoted
                .strip_suffix('"')
                .ok_or_else(|| ImageError::UbuntuMetadata {
                    detail: "release codename is not quoted".to_string(),
                })?;
            let codename = validate_text("release codename", codename, max_field_chars)?;
            (product_version, Some(codename))
        }
        None => (left, None),
    };
    let mut product_tokens = Vec::new();
    let mut version_tokens = Vec::new();
    let mut version_started = false;
    for token in product_version.split(' ') {
        if token.is_empty() {
            return Err(ImageError::UbuntuMetadata {
                detail: "release product and version contain an empty word".to_string(),
            });
        }
        if !version_started && token.as_bytes()[0].is_ascii_digit() {
            version_started = true;
        }
        if version_started {
            version_tokens.push(token);
        } else {
            product_tokens.push(token);
        }
    }
    if product_tokens.is_empty() || version_tokens.is_empty() {
        return Err(ImageError::UbuntuMetadata {
            detail: "release product or version is missing".to_string(),
        });
    }
    let product = validate_text(
        "release product",
        &product_tokens.join(" "),
        max_field_chars,
    )?;
    if !product.starts_with("Ubuntu") {
        return Err(ImageError::UbuntuMetadata {
            detail: "release product is not an Ubuntu product".to_string(),
        });
    }
    if !product
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '.' | '_' | '-'))
    {
        return Err(ImageError::UbuntuMetadata {
            detail: "release product contains unsupported characters".to_string(),
        });
    }
    let version = validate_text(
        "release version",
        &version_tokens.join(" "),
        max_field_chars,
    )?;
    let version_valid = version
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '.' | '_' | '-' | '+'));
    if !version_valid || !version.contains('.') {
        return Err(ImageError::UbuntuMetadata {
            detail: "release version is not a dotted version".to_string(),
        });
    }

    Ok(UbuntuRelease {
        product,
        version,
        codename,
        stage,
        arch: arch.to_string(),
        stamp: stamp.to_string(),
    })
}

/// Primary volume descriptor facts the walker needs.
struct PrimaryVolume {
    volume_space_sectors: u64,
    volume_bytes: u64,
    root: DirectoryRecord,
    volume_label: String,
}

/// One parsed ISO 9660 directory record.
struct DirectoryRecord {
    extent_lba: u64,
    size_bytes: u64,
    is_dir: bool,
    name: RecordName,
    /// Rock Ridge `NM` name, when present. Primary 8.3 names may be truncated
    /// (for example `...UBUN0.SQU;1`), so manifest matching uses this value.
    rock_ridge_name: Option<String>,
}

/// Name of one directory record.
enum RecordName {
    SelfEntry,
    ParentEntry,
    /// Normalized name (`;1` and a trailing dot removed, upper-cased).
    Named(String),
    /// A name outside the matcher's character set; the entry is skipped.
    Skip,
}

/// One collected directory entry.
struct WalkedEntry {
    extent_lba: u64,
    size_bytes: u64,
    is_dir: bool,
    rock_ridge_name: Option<String>,
}

/// Result of walking the whole tree.
struct Walked {
    entries: BTreeMap<String, WalkedEntry>,
    root_entries: u32,
    directories: u32,
}

/// Boot catalog evidence.
#[derive(Debug, Default)]
struct BootEvidence {
    bios: bool,
    uefi: bool,
}

/// Parses the primary volume descriptor at sector 16.
///
/// Both-endian fields are checked for agreement before use: an ISO that declares
/// two different volume sizes is corrupt, and choosing one half would let a
/// truncated image look complete.
fn parse_primary_volume(sector: &[u8], file_size: u64) -> Result<PrimaryVolume> {
    let volume_space_sectors =
        both_endian_u32(sector, 80).ok_or_else(|| ImageError::IsoStructure {
            detail: "primary volume space size is missing or inconsistent".to_string(),
        })?;
    let block_size = both_endian_u16(sector, 128).ok_or_else(|| ImageError::IsoStructure {
        detail: "logical block size is missing or inconsistent".to_string(),
    })?;
    if u64::from(block_size) != ISO_LOGICAL_BLOCK_BYTES {
        return Err(ImageError::IsoLimit {
            detail: format!(
                "logical block size {block_size} is not the supported {ISO_LOGICAL_BLOCK_BYTES}"
            ),
        });
    }
    if volume_space_sectors == 0 {
        return Err(ImageError::IsoStructure {
            detail: "volume space size is zero".to_string(),
        });
    }
    let volume_bytes = u64::from(volume_space_sectors)
        .checked_mul(ISO_LOGICAL_BLOCK_BYTES)
        .ok_or_else(|| ImageError::IsoStructure {
            detail: "volume byte size overflows".to_string(),
        })?;
    if volume_bytes > file_size {
        return Err(ImageError::IsoStructure {
            detail: "declared volume is larger than the file".to_string(),
        });
    }
    let volume_label = decode_ascii_field(&sector[40..72], "volume identifier").unwrap_or_default();
    let root = parse_directory_record(&sector[156..190])?;
    if !root.is_dir || root.size_bytes == 0 {
        return Err(ImageError::IsoStructure {
            detail: "volume root record is not a non-empty directory".to_string(),
        });
    }
    Ok(PrimaryVolume {
        volume_space_sectors: u64::from(volume_space_sectors),
        volume_bytes,
        root,
        volume_label,
    })
}

/// Walks the directory tree depth-first within the configured bounds.
///
/// `..` records are never followed, so a crafted parent pointer cannot make the
/// walk escape the volume or loop. Every directory extent is read into a buffer
/// capped by [`IsoLimits::max_directory_bytes`].
fn walk_tree(
    file: &mut File,
    path: &Path,
    identity: &FileIdentity,
    primary: &PrimaryVolume,
    limits: &IsoLimits,
    options: &InspectOptions,
) -> Result<Walked> {
    let max_entries = limits.effective_entries();
    let max_per_directory = limits.effective_entries_per_directory();
    let max_depth = limits.effective_depth();
    let max_directories = limits.effective_directories();
    let max_directory_bytes = limits.effective_directory_bytes();

    let mut entries: BTreeMap<String, WalkedEntry> = BTreeMap::new();
    // Visited directory extents. Legitimate ISO trees allocate a unique extent
    // per directory; a repeated extent is a loop or an amplification attempt and
    // is rejected instead of being walked again under another name.
    let mut visited_extents = std::collections::BTreeSet::new();
    // (normalized prefix, extent, size, depth)
    let mut stack: Vec<(String, u64, u64, usize)> = vec![(
        String::new(),
        primary.root.extent_lba,
        primary.root.size_bytes,
        0,
    )];
    let mut directories = 0_usize;
    let mut root_entries = 0_u32;

    while let Some((prefix, extent_lba, size_bytes, depth)) = stack.pop() {
        options.cancel.check()?;
        if directories >= max_directories {
            return Err(ImageError::IsoLimit {
                detail: format!("directory count exceeds the limit of {max_directories}"),
            });
        }
        directories += 1;
        ensure_extent(
            extent_lba,
            size_bytes,
            primary.volume_bytes,
            "directory extent",
        )?;
        if !visited_extents.insert(extent_lba) {
            return Err(ImageError::IsoStructure {
                detail: format!("directory extent {extent_lba} is referenced twice"),
            });
        }
        if size_bytes > max_directory_bytes {
            return Err(ImageError::IsoLimit {
                detail: format!(
                    "directory {prefix:?} is {size_bytes} bytes, limit is {max_directory_bytes}"
                ),
            });
        }
        let directory = WalkedEntry {
            extent_lba,
            size_bytes,
            is_dir: true,
            rock_ridge_name: None,
        };
        let data = read_bytes_at_checked(file, path, identity, &directory, max_directory_bytes)?;
        let mut offset = 0_usize;
        let mut in_directory = 0_usize;
        while offset < data.len() {
            let length = data[offset] as usize;
            if length == 0 {
                // A zero length marks padding up to the next logical block.
                let next = ((offset / ISO_LOGICAL_BLOCK_BYTES as usize) + 1)
                    * ISO_LOGICAL_BLOCK_BYTES as usize;
                if next <= offset {
                    return Err(ImageError::IsoStructure {
                        detail: "directory padding does not advance".to_string(),
                    });
                }
                offset = next;
                continue;
            }
            if length < 34 || offset + length > data.len() {
                return Err(ImageError::IsoStructure {
                    detail: "directory record length is out of range".to_string(),
                });
            }
            let record = parse_directory_record(&data[offset..offset + length])?;
            offset += length;
            in_directory += 1;
            if in_directory > max_per_directory {
                return Err(ImageError::IsoLimit {
                    detail: format!(
                        "directory {prefix:?} has more than {max_per_directory} records"
                    ),
                });
            }
            match record.name {
                RecordName::SelfEntry => {
                    if !record.is_dir {
                        return Err(ImageError::IsoStructure {
                            detail: "self entry is not a directory".to_string(),
                        });
                    }
                    ensure_extent(
                        record.extent_lba,
                        record.size_bytes,
                        primary.volume_bytes,
                        "self directory extent",
                    )?;
                }
                RecordName::ParentEntry => {
                    if !record.is_dir {
                        return Err(ImageError::IsoStructure {
                            detail: "parent entry is not a directory".to_string(),
                        });
                    }
                }
                RecordName::Skip => {}
                RecordName::Named(name) => {
                    let child_path = if prefix.is_empty() {
                        name
                    } else {
                        format!("{prefix}/{name}")
                    };
                    ensure_extent(
                        record.extent_lba,
                        record.size_bytes,
                        primary.volume_bytes,
                        "directory entry extent",
                    )?;
                    if entries.contains_key(&child_path) {
                        return Err(ImageError::IsoStructure {
                            detail: format!("duplicate directory entry {child_path:?}"),
                        });
                    }
                    if entries.len() >= max_entries {
                        return Err(ImageError::IsoLimit {
                            detail: format!("entry count exceeds the limit of {max_entries}"),
                        });
                    }
                    entries.insert(
                        child_path.clone(),
                        WalkedEntry {
                            extent_lba: record.extent_lba,
                            size_bytes: record.size_bytes,
                            is_dir: record.is_dir,
                            rock_ridge_name: record.rock_ridge_name.clone(),
                        },
                    );
                    if record.is_dir {
                        let child_depth = depth + 1;
                        if child_depth > max_depth {
                            return Err(ImageError::IsoLimit {
                                detail: format!("directory depth exceeds the limit of {max_depth}"),
                            });
                        }
                        stack.push((
                            child_path,
                            record.extent_lba,
                            record.size_bytes,
                            child_depth,
                        ));
                    }
                }
            }
        }
        if depth == 0 {
            root_entries = u32::try_from(in_directory).unwrap_or(u32::MAX);
        }
    }
    Ok(Walked {
        entries,
        root_entries,
        directories: u32::try_from(directories).unwrap_or(u32::MAX),
    })
}

/// Reads and parses the El Torito boot catalog.
///
/// A damaged catalog is rejected instead of silently reporting "no boot mode":
/// the catalog is the structure that makes the media bootable, and an image
/// whose catalog is present but inconsistent is a corrupt image, not a valid one
/// with a missing feature.
fn read_boot_evidence(
    file: &mut File,
    path: &Path,
    identity: &FileIdentity,
    primary: &PrimaryVolume,
    catalog_lba: Option<u64>,
    limits: &IsoLimits,
) -> Result<BootEvidence> {
    let Some(catalog_lba) = catalog_lba else {
        return Ok(BootEvidence::default());
    };
    let catalog_bytes = ISO_LOGICAL_BLOCK_BYTES;
    let sector_start = catalog_lba
        .checked_mul(ISO_LOGICAL_BLOCK_BYTES)
        .ok_or_else(|| ImageError::IsoStructure {
            detail: "boot catalog offset overflows".to_string(),
        })?;
    if sector_start + catalog_bytes > primary.volume_bytes {
        return Err(ImageError::IsoStructure {
            detail: "boot catalog lies outside the volume".to_string(),
        });
    }
    let entry = WalkedEntry {
        extent_lba: catalog_lba,
        size_bytes: catalog_bytes,
        is_dir: false,
        rock_ridge_name: None,
    };
    let data = read_bytes_at_checked(file, path, identity, &entry, catalog_bytes)?;
    parse_boot_catalog(&data, limits.effective_boot_entries())
}

/// Parses an El Torito catalog into proven platform flags.
///
/// The validation entry's checksum and `0x55AA` signature are verified before
/// any boot entry is trusted; the section-header entries select the platform of
/// the entries that follow them.
fn parse_boot_catalog(data: &[u8], max_entries: usize) -> Result<BootEvidence> {
    if data.len() < 64 {
        return Err(ImageError::IsoStructure {
            detail: "boot catalog is shorter than a validation entry".to_string(),
        });
    }
    let mut evidence = BootEvidence::default();
    let mut platform = validate_boot_validation_entry(&data[0..32])?;
    let mut position = 32_usize;
    let mut parsed = 1_usize;
    let mut final_section = false;
    while position + 32 <= data.len() && parsed < max_entries {
        let entry = &data[position..position + 32];
        match entry[0] {
            EL_TORITO_VALIDATION => {
                platform = validate_boot_validation_entry(entry)?;
                position += 32;
                parsed += 1;
            }
            EL_TORITO_BOOTABLE | EL_TORITO_NOT_BOOTABLE => {
                if entry[0] == EL_TORITO_BOOTABLE {
                    match platform {
                        EL_TORITO_PLATFORM_X86_BIOS => evidence.bios = true,
                        EL_TORITO_PLATFORM_EFI => evidence.uefi = true,
                        // Other platforms (Mac, PPC) are real but not part of
                        // the supported install path; they are ignored rather
                        // than mapped to BIOS or UEFI.
                        _ => {}
                    }
                }
                position += 32;
                parsed += 1;
                if final_section {
                    break;
                }
            }
            EL_TORITO_SECTION_MORE | EL_TORITO_SECTION_FINAL => {
                platform = entry[1];
                final_section = entry[0] == EL_TORITO_SECTION_FINAL;
                position += 32;
                parsed += 1;
                if final_section && position + 32 > data.len() {
                    break;
                }
            }
            _ => {
                return Err(ImageError::IsoStructure {
                    detail: "boot catalog contains an unknown entry type".to_string(),
                });
            }
        }
    }
    Ok(evidence)
}

/// Validates one El Torito validation entry and returns its platform id.
fn validate_boot_validation_entry(entry: &[u8]) -> Result<u8> {
    if entry.len() < 32 || entry[0] != EL_TORITO_VALIDATION {
        return Err(ImageError::IsoStructure {
            detail: "boot catalog validation entry is missing".to_string(),
        });
    }
    let checksum = entry[..32].chunks_exact(2).fold(0_u16, |sum, pair| {
        sum.wrapping_add(u16::from_le_bytes([pair[0], pair[1]]))
    });
    if checksum != 0 {
        return Err(ImageError::IsoStructure {
            detail: "boot catalog validation checksum does not add up to zero".to_string(),
        });
    }
    if entry[30] != 0x55 || entry[31] != 0xAA {
        return Err(ImageError::IsoStructure {
            detail: "boot catalog validation entry has no 0x55AA signature".to_string(),
        });
    }
    Ok(entry[1])
}

/// Parses one ISO 9660 directory record.
///
/// Record names outside the supported d-character set are returned as
/// [`RecordName::Skip`]; that keeps real-world images with vendor extensions
/// (`[BOOT]`, Joliet-only names) readable without trusting or extracting them.
/// Structural corruption — a bad length, a mismatched both-endian value or an
/// unsupported extended-attribute record — is still rejected.
fn parse_directory_record(record: &[u8]) -> Result<DirectoryRecord> {
    if record.len() < 34 {
        return Err(ImageError::IsoStructure {
            detail: "directory record is shorter than its fixed part".to_string(),
        });
    }
    let length = usize::from(record[0]);
    if length < 34 || length > record.len() {
        return Err(ImageError::IsoStructure {
            detail: "directory record length is out of range".to_string(),
        });
    }
    if record[1] != 0 {
        return Err(ImageError::IsoStructure {
            detail: "extended attribute records are not supported".to_string(),
        });
    }
    let extent_lba =
        u64::from(
            both_endian_u32(record, 2).ok_or_else(|| ImageError::IsoStructure {
                detail: "directory record extent is inconsistent".to_string(),
            })?,
        );
    let size_bytes =
        u64::from(
            both_endian_u32(record, 10).ok_or_else(|| ImageError::IsoStructure {
                detail: "directory record size is inconsistent".to_string(),
            })?,
        );
    let flags = record[25];
    if flags & 0x80 != 0 {
        return Err(ImageError::IsoStructure {
            detail: "multi-extent files are not supported".to_string(),
        });
    }
    let name_length = usize::from(record[32]);
    if name_length == 0 || 33 + name_length > length {
        return Err(ImageError::IsoStructure {
            detail: "directory record name length is out of range".to_string(),
        });
    }
    let raw_name = &record[33..33 + name_length];
    let name = if name_length == 1 && raw_name[0] == 0 {
        RecordName::SelfEntry
    } else if name_length == 1 && raw_name[0] == 1 {
        RecordName::ParentEntry
    } else {
        match normalize_record_name(raw_name) {
            Some(name) => RecordName::Named(name),
            None => RecordName::Skip,
        }
    };
    Ok(DirectoryRecord {
        extent_lba,
        size_bytes,
        is_dir: flags & 0x02 != 0,
        name,
        rock_ridge_name: parse_rock_ridge_name(record, name_length),
    })
}

/// Extracts a Rock Ridge `NM` name from a directory record's System Use area.
///
/// ISO 9660 primary names are truncated to 8.3 and can turn a long Ubuntu
/// component such as `ubuntu-server-minimal.installer.squashfs` into
/// `...UBUN0.SQU;1`. The checksum manifest carries the full name, so the reader
/// must recover the Rock Ridge name to compare them. `CE` continuation areas are
/// not followed; when a name is not inline the caller falls back to the primary
/// name and treats manifest coverage as not checkable rather than guessing.
fn parse_rock_ridge_name(record: &[u8], name_length: usize) -> Option<String> {
    let end = usize::from(*record.first()?);
    let mut offset = 33 + name_length;
    if !(33 + name_length).is_multiple_of(2) {
        offset += 1;
    }
    let mut name = String::new();
    let mut found = false;
    while offset + 4 <= end && offset < record.len() {
        let signature = record.get(offset..offset + 2)?;
        let length = usize::from(*record.get(offset + 2)?);
        if length < 4 || offset + length > end || offset + length > record.len() {
            break;
        }
        if signature == b"NM" {
            let flags = *record.get(offset + 4)?;
            // CURRENT/PARENT/ROOT/VOLROOT are not file names we can use.
            if flags & 0x06 != 0 || flags & 0x18 != 0 {
                return None;
            }
            let part = std::str::from_utf8(record.get(offset + 5..offset + length)?).ok()?;
            name.push_str(part);
            found = true;
            if flags & 0x01 == 0 {
                break;
            }
        }
        offset += length;
    }
    if !found || name.is_empty() || name.len() > 255 {
        return None;
    }
    if name.chars().any(char::is_control)
        || name.contains('/')
        || name.contains('\\')
        || name == "."
        || name == ".."
    {
        return None;
    }
    Some(name)
}

/// Normalizes an ISO 9660 primary-tree name for matching.
///
/// ISO 9660 level 1 stores `NAME.EXT;1`; Ubuntu media is written with mixed
/// conventions (for example `INFO.;1` and `FILESYSTEM.SQUASHFS;1`), so the
/// version suffix and one trailing dot are removed and the result is upper-cased
/// before comparison. `None` means "not a name this reader matches": the caller
/// skips the entry instead of rejecting an otherwise valid image.
fn normalize_record_name(raw: &[u8]) -> Option<String> {
    if raw.contains(&0) {
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?;
    let without_version = match text.rsplit_once(';') {
        Some((name, version))
            if !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            name
        }
        Some(_) => return None,
        None => text,
    };
    let without_dot = without_version.strip_suffix('.').unwrap_or(without_version);
    if without_dot.is_empty() || without_dot.len() > 128 {
        return None;
    }
    let upper = without_dot.to_ascii_uppercase();
    if !upper
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+'))
    {
        return None;
    }
    if upper == "." || upper == ".." {
        return None;
    }
    Some(upper)
}

/// Ensures an extent is inside the declared volume.
fn ensure_extent(lba: u64, size: u64, volume_bytes: u64, detail: &str) -> Result<()> {
    let start =
        lba.checked_mul(ISO_LOGICAL_BLOCK_BYTES)
            .ok_or_else(|| ImageError::IsoStructure {
                detail: format!("{detail} offset overflows"),
            })?;
    let sectors = size.div_ceil(ISO_LOGICAL_BLOCK_BYTES);
    let end = start
        .checked_add(sectors.saturating_mul(ISO_LOGICAL_BLOCK_BYTES))
        .ok_or_else(|| ImageError::IsoStructure {
            detail: format!("{detail} end overflows"),
        })?;
    if end > volume_bytes {
        return Err(ImageError::IsoStructure {
            detail: format!("{detail} lies outside the declared volume"),
        });
    }
    Ok(())
}

/// Reads a metadata file whose size is capped by the caller.
fn read_small_file(
    file: &mut File,
    path: &Path,
    identity: &FileIdentity,
    entry: &WalkedEntry,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    if entry.size_bytes > max_bytes {
        return Err(ImageError::IsoLimit {
            detail: format!(
                "metadata file is {} bytes, limit is {max_bytes}",
                entry.size_bytes
            ),
        });
    }
    read_bytes_at_checked(file, path, identity, entry, max_bytes)
}

/// Reads one whole extent, verifying the file identity after the read.
fn read_bytes_at_checked(
    file: &mut File,
    path: &Path,
    identity: &FileIdentity,
    entry: &WalkedEntry,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    if entry.size_bytes > max_bytes {
        return Err(ImageError::IsoLimit {
            detail: format!("extent is {} bytes, limit is {max_bytes}", entry.size_bytes),
        });
    }
    let size = usize::try_from(entry.size_bytes).map_err(|_| ImageError::IsoLimit {
        detail: "extent size does not fit in memory".to_string(),
    })?;
    let offset = entry
        .extent_lba
        .checked_mul(ISO_LOGICAL_BLOCK_BYTES)
        .ok_or_else(|| ImageError::IsoStructure {
            detail: "extent offset overflows".to_string(),
        })?;
    let mut buffer = vec![0_u8; size];
    if size > 0 {
        read_at(file, path, offset, &mut buffer)?;
    }
    let after_metadata = file
        .metadata()
        .map_err(|error| fscheck::io_error(path, error))?;
    if !identity.matches(&FileIdentity::from_metadata(&after_metadata)) {
        return Err(ImageError::FileChanged {
            path: path.to_path_buf(),
        });
    }
    Ok(buffer)
}

/// Reads exactly `buffer.len()` bytes at an absolute offset.
fn read_at(file: &mut File, path: &Path, offset: u64, buffer: &mut [u8]) -> Result<()> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| fscheck::io_error(path, error))?;
    file.read_exact(buffer).map_err(|error| match error.kind() {
        std::io::ErrorKind::UnexpectedEof => ImageError::IsoStructure {
            detail: "file ends inside a declared ISO structure".to_string(),
        },
        _ => fscheck::io_error(path, error),
    })
}

/// Reads a little-endian `u32` from the boot record descriptor.
fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes
        .get(offset..offset + 4)
        .and_then(|slice| slice.try_into().ok())
        .map(u32::from_le_bytes)
}

/// Reads a little-endian `u16` from a bounded slice.
fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    bytes
        .get(offset..offset + 2)
        .and_then(|slice| slice.try_into().ok())
        .map(u16::from_le_bytes)
}

/// Reads a little-endian `u64` from a bounded slice.
fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    bytes
        .get(offset..offset + 8)
        .and_then(|slice| slice.try_into().ok())
        .map(u64::from_le_bytes)
}

/// Reads a both-endian `u32` and requires the two halves to agree.
fn both_endian_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let little = bytes
        .get(offset..offset + 4)
        .and_then(|slice| slice.try_into().ok())
        .map(u32::from_le_bytes)?;
    let big = bytes
        .get(offset + 4..offset + 8)
        .and_then(|slice| slice.try_into().ok())
        .map(u32::from_be_bytes)?;
    (little == big).then_some(little)
}

/// Reads a both-endian `u16` and requires the two halves to agree.
fn both_endian_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let little = bytes
        .get(offset..offset + 2)
        .and_then(|slice| slice.try_into().ok())
        .map(u16::from_le_bytes)?;
    let big = bytes
        .get(offset + 2..offset + 4)
        .and_then(|slice| slice.try_into().ok())
        .map(u16::from_be_bytes)?;
    (little == big).then_some(little)
}

/// Decodes a space-padded ASCII field from a volume descriptor.
///
/// Non-ASCII bytes make the field empty rather than being replaced: the label is
/// display text and must not be invented from an arbitrary encoding.
fn decode_ascii_field(bytes: &[u8], field: &str) -> Result<String> {
    let trimmed: Vec<u8> = bytes
        .iter()
        .copied()
        .take_while(|byte| *byte != 0)
        .collect();
    let text = std::str::from_utf8(&trimmed).map_err(|_| ImageError::IsoStructure {
        detail: format!("{field} is not ASCII"),
    })?;
    let text = text.trim_end_matches(' ');
    if text.chars().any(char::is_control) {
        return Err(ImageError::IsoStructure {
            detail: format!("{field} contains a control character"),
        });
    }
    Ok(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::CancelToken;

    /// Build one El Torito validation entry for `platform`.
    fn validation_entry(platform: u8) -> [u8; 32] {
        let mut entry = [0_u8; 32];
        entry[0] = EL_TORITO_VALIDATION;
        entry[1] = platform;
        entry[4..14].copy_from_slice(b"TaoVM test");
        entry[30] = 0x55;
        entry[31] = 0xAA;
        let sum = entry.chunks_exact(2).fold(0_u16, |acc, pair| {
            acc.wrapping_add(u16::from_le_bytes([pair[0], pair[1]]))
        });
        entry[28..30].copy_from_slice(&0_u16.wrapping_sub(sum).to_le_bytes());
        entry
    }

    /// Build one bootable or non-bootable boot entry.
    fn boot_entry(bootable: bool) -> [u8; 32] {
        let mut entry = [0_u8; 32];
        entry[0] = if bootable {
            EL_TORITO_BOOTABLE
        } else {
            EL_TORITO_NOT_BOOTABLE
        };
        entry[6..8].copy_from_slice(&4_u16.to_le_bytes());
        entry[8..12].copy_from_slice(&20_u32.to_le_bytes());
        entry
    }

    /// Build a multi-section El Torito catalog used by parser tests.
    fn test_boot_catalog(platforms: &[(u8, bool)]) -> Vec<u8> {
        let Some((first, rest)) = platforms.split_first() else {
            return validation_entry(0).to_vec();
        };
        let mut catalog = validation_entry(first.0).to_vec();
        catalog.extend_from_slice(&boot_entry(first.1));
        for (index, (platform, bootable)) in rest.iter().enumerate() {
            let mut header = [0_u8; 32];
            header[0] = if index + 1 == rest.len() {
                EL_TORITO_SECTION_FINAL
            } else {
                EL_TORITO_SECTION_MORE
            };
            header[1] = *platform;
            catalog.extend_from_slice(&header);
            catalog.extend_from_slice(&boot_entry(*bootable));
        }
        catalog
    }

    /// The release parser is the only place that decides "this is Ubuntu
    /// 24.04.3 LTS"; a token-order mistake would show a wrong version in the
    /// library and in a machine binding.
    #[test]
    fn release_line_is_parsed_from_its_words() {
        let release = parse_ubuntu_release(
            "Ubuntu 24.04.3 LTS \"Noble Numbat\" - Release amd64 (20250805)\n",
            256,
        )
        .expect("release line");
        assert_eq!(release.product, "Ubuntu");
        assert_eq!(release.version, "24.04.3 LTS");
        assert_eq!(release.codename.as_deref(), Some("Noble Numbat"));
        assert_eq!(release.stage, "Release");
        assert_eq!(release.arch, "amd64");
        assert_eq!(release.stamp, "20250805");

        let server =
            parse_ubuntu_release("Ubuntu-Server 22.04.3 LTS - Release arm64 (20230810)", 256)
                .expect("server release line");
        assert_eq!(server.product, "Ubuntu-Server");
        assert_eq!(server.version, "22.04.3 LTS");
        assert_eq!(server.codename, None);
        assert_eq!(server.arch, "arm64");

        let studio = parse_ubuntu_release(
            "Ubuntu Studio 24.04 LTS \"Noble Numbat\" - Daily amd64 (20240401.1)",
            256,
        )
        .expect("flavour release line");
        assert_eq!(studio.product, "Ubuntu Studio");
        assert_eq!(studio.version, "24.04 LTS");
        assert_eq!(studio.stage, "Daily");
        assert_eq!(studio.stamp, "20240401.1");
    }

    /// A file that merely mentions Ubuntu, a second line, or a non-Ubuntu
    /// product must not become a release record.
    #[test]
    fn release_parser_rejects_ambiguous_or_foreign_records() {
        for text in [
            "",
            "Ubuntu",
            "Ubuntu 24.04",
            "Debian GNU/Linux 12 \"Bookworm\" - Official amd64 NETINST (20230610)",
            "Ubuntu 24.04.3 LTS - Release amd64 (20250805)\nsecond line",
            "Ubuntu 24.04.3 LTS - Release amd64 20250805",
            "Ubuntu 24.04.3 LTS - Release amd64 (not-a-stamp)",
            "Ubuntu 24.04.3 LTS - Release amd64 (20250805)\u{7}",
        ] {
            assert!(
                parse_ubuntu_release(text, 256).is_err(),
                "must reject {text:?}"
            );
        }
    }

    /// Release architecture words decide whether the image is x86_64 or arm64;
    /// an unknown word must stay unknown rather than inherit the host.
    #[test]
    fn release_architecture_words_are_strict() {
        assert_eq!(
            architectures_for_release("amd64", 256).0,
            vec![Architecture::X86_64]
        );
        assert_eq!(
            architectures_for_release("arm64", 256).0,
            vec![Architecture::Arm64]
        );
        let (arch, warning) = architectures_for_release("riscv64", 256);
        assert_eq!(arch, vec![Architecture::Unknown]);
        assert!(warning.is_some());
    }

    /// Record names are normalized from the primary tree; names outside the
    /// supported character set are skipped instead of rejecting a valid ISO
    /// that carries a vendor extension directory such as `[BOOT]`.
    #[test]
    fn record_names_are_normalized_without_guessing() {
        assert_eq!(normalize_record_name(b"INFO.;1").as_deref(), Some("INFO"));
        assert_eq!(
            normalize_record_name(b"FILESYSTEM.SQUASHFS;1").as_deref(),
            Some("FILESYSTEM.SQUASHFS")
        );
        assert_eq!(normalize_record_name(b"casper").as_deref(), Some("CASPER"));
        assert_eq!(normalize_record_name(b"[BOOT]"), None);
        assert_eq!(normalize_record_name(b"BAD/NAME;1"), None);
        assert_eq!(normalize_record_name(b".."), None);
        assert_eq!(normalize_record_name(b"NAME;x"), None);
    }

    /// A mismatched both-endian volume size is structural corruption, not a
    /// value to choose between.
    #[test]
    fn both_endian_fields_must_agree() {
        let mut bytes = [0_u8; 8];
        bytes[0..4].copy_from_slice(&7_u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&8_u32.to_be_bytes());
        assert_eq!(both_endian_u32(&bytes, 0), None);

        bytes[4..8].copy_from_slice(&7_u32.to_be_bytes());
        assert_eq!(both_endian_u32(&bytes, 0), Some(7));
    }

    /// The boot catalog parser must accept a two-section catalog (BIOS then EFI)
    /// and reject a catalog whose checksum was tampered with.
    #[test]
    fn boot_catalog_platforms_are_verified() {
        let catalog = test_boot_catalog(&[
            (EL_TORITO_PLATFORM_X86_BIOS, true),
            (EL_TORITO_PLATFORM_EFI, true),
        ]);
        let evidence = parse_boot_catalog(&catalog, 16).expect("catalog");
        assert!(evidence.bios);
        assert!(evidence.uefi);

        let mut tampered = catalog;
        tampered[10] ^= 0xFF;
        assert!(parse_boot_catalog(&tampered, 16).is_err());
    }

    /// Cancellation is observed before any read; a pre-cancelled token must not
    /// produce metadata.
    #[test]
    fn cancelled_inspection_returns_cancelled() {
        let cancel = CancelToken::new();
        cancel.cancel();
        let options = InspectOptions {
            cancel,
            ..InspectOptions::default()
        };
        let error = IsoInspector
            .inspect_iso(Path::new("never-read.iso"), &options, &mut ())
            .expect_err("cancelled");
        assert!(matches!(error, ImageError::Cancelled));
    }
}
