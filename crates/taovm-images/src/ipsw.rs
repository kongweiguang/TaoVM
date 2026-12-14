// @author kongweiguang
//!
//! Bounded IPSW metadata inspection.
//!
//! An IPSW is a ZIP container. The only member this crate reads is the root
//! `BuildManifest.plist`, and it is read into a capped in-memory buffer. Nothing
//! is extracted, no temporary file is created, and no metadata is derived from
//! the file name. Every archive name is validated before selection so a future
//! extraction feature cannot inherit a traversal bug from this reader.

use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;

use plist::Value;
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::error::{ImageError, Result};
use crate::fscheck;
use crate::hash::Sha256Digest;
use crate::inspector::{ImageInspector, InspectOptions};
use crate::model::{
    Architecture, FileIdentity, ImageFacts, ImageFormat, ImageMetadata, classify_architectures,
};
use crate::progress::{CancelToken, Progress, ProgressPhase, ProgressSink};

/// The only manifest member this inspector accepts.
pub const BUILD_MANIFEST_ENTRY: &str = "BuildManifest.plist";

/// Hard upper bound for entries even if a caller supplies a larger limit. An
/// IPSW normally has around 1,600 entries; this leaves room for future images
/// while bounding name-set memory and scan time.
pub const ABSOLUTE_MAX_ENTRIES: usize = 16_384;

/// Hard upper bound for an archive entry name.
pub const ABSOLUTE_MAX_ENTRY_NAME_BYTES: usize = 4 * 1024;

/// Hard upper bound for decompressed BuildManifest bytes. The verified
/// UniversalMac 27.2.1 manifest is about 31 MB; 128 MB allows growth without
/// allowing an unbounded decompression allocation.
pub const ABSOLUTE_MAX_MANIFEST_BYTES: u64 = 128 * 1024 * 1024;

/// Hard upper bound for compressed manifest bytes.
pub const ABSOLUTE_MAX_COMPRESSED_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;

/// Hard upper bound for the decompression ratio. Genuine manifests are around
/// 20:1; this is a bomb guard, not a compression-quality target.
pub const ABSOLUTE_MAX_COMPRESSION_RATIO: u64 = 500;

/// Hard upper bound for model identifiers returned to callers.
pub const ABSOLUTE_MAX_MODELS: usize = 4_096;

/// Hard upper bound for a single metadata string.
pub const ABSOLUTE_MAX_FIELD_CHARS: usize = 1_024;

/// Maximum XML container nesting accepted before the plist parser runs. This
/// prevents a small but deeply nested XML document from exhausting the worker
/// stack inside a recursive parser.
const MAX_XML_NESTING: usize = 256;

const EOCD_SIGNATURE: u32 = 0x0605_4b50;
const ZIP64_LOCATOR_SIGNATURE: u32 = 0x0706_4b50;
const ZIP64_EOCD_SIGNATURE: u32 = 0x0606_4b50;
const CENTRAL_DIRECTORY_SIGNATURE: u32 = 0x0201_4b50;

/// Resource limits for IPSW inspection.
///
/// Values are upper bounds, not hints. Each is additionally clamped to the
/// crate's absolute guard so a configuration mistake cannot disable the
/// protection entirely.
#[derive(Debug, Clone)]
pub struct IpswLimits {
    /// Maximum number of ZIP central-directory entries.
    pub max_entries: usize,
    /// Maximum byte length of any ZIP entry name.
    pub max_entry_name_bytes: usize,
    /// Maximum decompressed BuildManifest.plist size.
    pub max_manifest_bytes: u64,
    /// Maximum compressed BuildManifest.plist size.
    pub max_manifest_compressed_bytes: u64,
    /// Maximum uncompressed/compressed ratio for the manifest.
    pub max_compression_ratio: u64,
    /// Maximum number of supported model identifiers.
    pub max_models: usize,
    /// Maximum character count for version, build and model fields.
    pub max_field_chars: usize,
}

impl Default for IpswLimits {
    fn default() -> Self {
        Self {
            max_entries: 4_096,
            max_entry_name_bytes: 512,
            max_manifest_bytes: 64 * 1024 * 1024,
            max_manifest_compressed_bytes: 16 * 1024 * 1024,
            max_compression_ratio: 250,
            max_models: 512,
            max_field_chars: 128,
        }
    }
}

impl IpswLimits {
    /// Clamps the entry count so a caller cannot disable the absolute guard.
    fn effective_max_entries(&self) -> usize {
        self.max_entries.min(ABSOLUTE_MAX_ENTRIES)
    }

    /// Clamps the entry-name length so error and hash-set memory stay bounded.
    fn effective_max_entry_name_bytes(&self) -> usize {
        self.max_entry_name_bytes.min(ABSOLUTE_MAX_ENTRY_NAME_BYTES)
    }

    /// Clamps the decompressed manifest bound.
    fn effective_max_manifest_bytes(&self) -> u64 {
        self.max_manifest_bytes.min(ABSOLUTE_MAX_MANIFEST_BYTES)
    }

    /// Clamps the compressed manifest bound independently of the decompressed
    /// bound, so a corrupted central directory cannot force a huge read.
    fn effective_max_compressed_bytes(&self) -> u64 {
        self.max_manifest_compressed_bytes
            .min(ABSOLUTE_MAX_COMPRESSED_MANIFEST_BYTES)
    }

    /// Clamps the bomb-guard ratio; a caller may tighten it but not disable it.
    fn effective_max_ratio(&self) -> u64 {
        self.max_compression_ratio
            .min(ABSOLUTE_MAX_COMPRESSION_RATIO)
    }

    /// Clamps the model count returned in metadata/JSON.
    fn effective_max_models(&self) -> usize {
        self.max_models.min(ABSOLUTE_MAX_MODELS)
    }

    /// Clamps the per-field length used for UI/catalog payloads.
    fn effective_max_field_chars(&self) -> usize {
        self.max_field_chars.min(ABSOLUTE_MAX_FIELD_CHARS)
    }
}

/// IPSW inspector.
///
/// The type is stateless so it can be stored in the manager's inspector registry
/// or constructed on a worker stack.
#[derive(Debug, Default, Clone, Copy)]
pub struct IpswInspector;

impl IpswInspector {
    /// Inspects an IPSW and returns its manifest-derived metadata.
    ///
    /// This inherent method keeps the IPSW-specific return type available to
    /// examples and tests; the generic [`ImageInspector`] impl wraps it in
    /// [`ImageFacts`] so the catalog can dispatch by container without one format
    /// borrowing the other's shape.
    pub fn inspect_ipsw(
        &self,
        path: &Path,
        options: &InspectOptions,
        progress: &mut dyn ProgressSink,
    ) -> Result<ImageMetadata> {
        options.cancel.check()?;
        let fscheck::OpenedFile {
            mut file,
            identity: before,
            canonical_path: _,
        } = fscheck::open_regular(path)?;
        if before.size_bytes == 0 {
            return Err(ImageError::EmptyFile {
                path: path.to_path_buf(),
            });
        }
        let limits = &options.limits;

        // Preflight the central directory before handing the file to the zip
        // crate. The crate's index de-duplicates names, so without this scan a
        // ZIP containing two BuildManifest.plist records would silently look
        // like a one-entry archive. This scan also rejects an excessive entry
        // count before the crate allocates its index.
        let preflight = scan_central_directory(&mut file, path, limits, &options.cancel)?;
        file.seek(SeekFrom::Start(0))
            .map_err(|error| fscheck::io_error(path, error))?;

        progress.on_progress(Progress::new(ProgressPhase::OpeningArchive, 0, None));
        let mut archive = ZipArchive::new(file)?;
        let entry_count = archive.len();
        if let Some(summary) = &preflight
            && summary.entry_count != entry_count
        {
            return Err(ImageError::ManifestShape {
                detail: "central directory entry count changed during indexing".to_string(),
            });
        }
        let max_entries = limits.effective_max_entries();
        if entry_count > max_entries {
            return Err(ImageError::TooManyEntries {
                count: entry_count,
                max: max_entries,
            });
        }

        progress.on_progress(Progress::new(
            ProgressPhase::ScanningEntries,
            0,
            Some(entry_count as u64),
        ));
        let mut names = HashSet::with_capacity(entry_count);
        let mut manifest_index = None;
        let max_name_bytes = limits.effective_max_entry_name_bytes();
        for index in 0..entry_count {
            options.cancel.check()?;
            let name = archive
                .name_for_index(index)
                .ok_or_else(|| ImageError::ManifestShape {
                    detail: "archive entry name is missing".to_string(),
                })?;
            if name.len() > max_name_bytes {
                return Err(ImageError::UnsafeEntryPath {
                    name: truncate_for_error(name),
                    reason: "entry name exceeds configured length",
                });
            }
            validate_entry_name(name)?;
            if !names.insert(name.to_owned()) {
                return Err(ImageError::DuplicateEntryName {
                    name: truncate_for_error(name),
                });
            }
            if name == BUILD_MANIFEST_ENTRY {
                if manifest_index.is_some() {
                    return Err(ImageError::DuplicateBuildManifest);
                }
                manifest_index = Some(index);
            }
            if index % 256 == 0 {
                progress.on_progress(Progress::new(
                    ProgressPhase::ScanningEntries,
                    index as u64,
                    Some(entry_count as u64),
                ));
            }
        }
        progress.on_progress(Progress::new(
            ProgressPhase::ScanningEntries,
            entry_count as u64,
            Some(entry_count as u64),
        ));
        let manifest_index = manifest_index.ok_or(ImageError::MissingBuildManifest)?;

        let mut entry = archive.by_index(manifest_index)?;
        if !entry.is_file() {
            return Err(ImageError::BuildManifestNotFile);
        }
        if entry.encrypted() {
            return Err(ImageError::EncryptedEntry {
                name: BUILD_MANIFEST_ENTRY.to_string(),
            });
        }
        let manifest_size = entry.size();
        let compressed_size = entry.compressed_size();
        let max_manifest_bytes = limits.effective_max_manifest_bytes();
        let max_compressed = limits.effective_max_compressed_bytes();
        if manifest_size > max_manifest_bytes {
            return Err(ImageError::EntryTooLarge {
                name: BUILD_MANIFEST_ENTRY.to_string(),
                size: manifest_size,
                max: max_manifest_bytes,
            });
        }
        if compressed_size > max_compressed {
            return Err(ImageError::CompressedEntryTooLarge {
                name: BUILD_MANIFEST_ENTRY.to_string(),
                size: compressed_size,
                max: max_compressed,
            });
        }
        let ratio = manifest_size / compressed_size.max(1);
        let max_ratio = limits.effective_max_ratio();
        if ratio > max_ratio {
            return Err(ImageError::CompressionRatioExceeded {
                name: BUILD_MANIFEST_ENTRY.to_string(),
                ratio,
                max: max_ratio,
            });
        }

        progress.on_progress(Progress::new(
            ProgressPhase::ReadingManifest,
            0,
            Some(manifest_size),
        ));
        // Reserve at most 4 MiB up front; the vector grows only up to the
        // configured manifest bound. A hostile declared size cannot force an
        // immediate multi-gigabyte allocation.
        let reserve = manifest_size.min(4 * 1024 * 1024) as usize;
        let mut manifest_bytes = Vec::with_capacity(reserve);
        let mut read_buffer = vec![0_u8; 64 * 1024];
        let report_interval = (manifest_size / 100).max(64 * 1024).max(1);
        let mut processed = 0_u64;
        let mut last_report = 0_u64;
        loop {
            options.cancel.check()?;
            let read = entry
                .read(&mut read_buffer)
                .map_err(|error| fscheck::io_error(path, error))?;
            if read == 0 {
                break;
            }
            processed = processed.saturating_add(read as u64);
            if processed > manifest_size || processed > max_manifest_bytes {
                return Err(ImageError::EntryTooLarge {
                    name: BUILD_MANIFEST_ENTRY.to_string(),
                    size: processed,
                    max: max_manifest_bytes,
                });
            }
            manifest_bytes.extend_from_slice(&read_buffer[..read]);
            if processed - last_report >= report_interval || processed == manifest_size {
                last_report = processed;
                progress.on_progress(Progress::new(
                    ProgressPhase::ReadingManifest,
                    processed,
                    Some(manifest_size),
                ));
            }
        }
        if processed != manifest_size {
            return Err(ImageError::ManifestShape {
                detail: "manifest length does not match the central directory".to_string(),
            });
        }
        drop(entry);

        // Capture identity after the archive has been read. The manifest bytes
        // are only parsed after this check, so a digest cannot be returned for a
        // file that changed during the read.
        let after_file = archive.into_inner();
        let after_metadata = after_file
            .metadata()
            .map_err(|error| fscheck::io_error(path, error))?;
        let after = FileIdentity::from_metadata(&after_metadata);
        if !before.matches(&after) {
            return Err(ImageError::FileChanged {
                path: path.to_path_buf(),
            });
        }
        drop(after_file);
        fscheck::ensure_path_identity(path, &before)?;

        options.cancel.check()?;
        progress.on_progress(Progress::new(
            ProgressPhase::ParsingManifest,
            0,
            Some(manifest_bytes.len() as u64),
        ));
        precheck_xml(&manifest_bytes)?;
        let value = Value::from_reader(Cursor::new(manifest_bytes.as_slice()))?;
        options.cancel.check()?;
        let manifest_sha256 =
            Sha256Digest::from_bytes(Sha256::digest(manifest_bytes.as_slice()).into());
        let metadata = parse_manifest(
            &value,
            manifest_sha256,
            manifest_bytes.len() as u64,
            entry_count,
            before.size_bytes,
            limits,
            &options.cancel,
        )?;
        // The projection walk is bounded but not interruptible; honor a cancel
        // requested while it ran before reporting success.
        options.cancel.check()?;
        progress.on_progress(Progress::new(
            ProgressPhase::ParsingManifest,
            manifest_bytes.len() as u64,
            Some(manifest_bytes.len() as u64),
        ));
        Ok(metadata)
    }
}

impl ImageInspector for IpswInspector {
    fn format(&self) -> ImageFormat {
        ImageFormat::Ipsw
    }

    /// Wraps the IPSW result so a caller can dispatch on container format. The
    /// tag comes from the parsed manifest, not from the requested inspector.
    fn inspect(
        &self,
        path: &Path,
        options: &InspectOptions,
        progress: &mut dyn ProgressSink,
    ) -> Result<ImageFacts> {
        self.inspect_ipsw(path, options, progress)
            .map(ImageFacts::Ipsw)
    }
}

/// Result of the central-directory preflight.
struct ScanSummary {
    entry_count: usize,
}

/// Scans the ZIP central directory without trusting the zip crate's de-duplicated
/// index.
///
/// Returns `Ok(None)` for malformed structures that the zip crate should report
/// with its own error. Explicit limit, unsafe-path and duplicate-name findings
/// are returned as [`ImageError`] so they cannot be hidden by the index.
fn scan_central_directory(
    file: &mut File,
    path: &Path,
    limits: &IpswLimits,
    cancel: &CancelToken,
) -> Result<Option<ScanSummary>> {
    let file_len = file
        .metadata()
        .map_err(|error| fscheck::io_error(path, error))?
        .len();
    if file_len < 22 {
        return Ok(None);
    }

    let tail_len = file_len.min(65_557) as usize;
    file.seek(SeekFrom::End(-(tail_len as i64)))
        .map_err(|error| fscheck::io_error(path, error))?;
    let mut tail = vec![0_u8; tail_len];
    if !read_exact_optional(file, &mut tail, path)? {
        return Ok(None);
    }
    let Some(eocd_position) = rfind_bytes(&tail, &EOCD_SIGNATURE.to_le_bytes()) else {
        return Ok(None);
    };
    let eocd = &tail[eocd_position..];
    if eocd.len() < 22 {
        return Ok(None);
    }
    let Some(total_16) = le_u16(eocd, 10) else {
        return Ok(None);
    };
    let Some(cd_size_32) = le_u32(eocd, 12) else {
        return Ok(None);
    };
    let Some(cd_offset_32) = le_u32(eocd, 16) else {
        return Ok(None);
    };
    let Some(comment_len) = le_u16(eocd, 20) else {
        return Ok(None);
    };
    if eocd_position + 22 + usize::from(comment_len) > tail.len() {
        return Ok(None);
    }

    let (total, cd_size, cd_offset) =
        if total_16 == u16::MAX || cd_size_32 == u32::MAX || cd_offset_32 == u32::MAX {
            let eocd_absolute = file_len - tail_len as u64 + eocd_position as u64;
            if eocd_absolute < 20 {
                return Ok(None);
            }
            let mut locator = [0_u8; 20];
            if !read_at(file, eocd_absolute - 20, &mut locator, path)? {
                return Ok(None);
            }
            if le_u32(&locator, 0) != Some(ZIP64_LOCATOR_SIGNATURE) {
                return Ok(None);
            }
            let Some(zip64_offset) = le_u64(&locator, 8) else {
                return Ok(None);
            };
            let mut record = [0_u8; 56];
            if !read_at(file, zip64_offset, &mut record, path)? {
                return Ok(None);
            }
            if le_u32(&record, 0) != Some(ZIP64_EOCD_SIGNATURE) {
                return Ok(None);
            }
            let Some(total) = le_u64(&record, 32) else {
                return Ok(None);
            };
            let Some(size) = le_u64(&record, 40) else {
                return Ok(None);
            };
            let Some(offset) = le_u64(&record, 48) else {
                return Ok(None);
            };
            (total, size, offset)
        } else {
            (
                u64::from(total_16),
                u64::from(cd_size_32),
                u64::from(cd_offset_32),
            )
        };

    let max_entries = limits.effective_max_entries() as u64;
    if total > max_entries {
        return Err(ImageError::TooManyEntries {
            count: usize::try_from(total).unwrap_or(usize::MAX),
            max: limits.effective_max_entries(),
        });
    }
    let Some(directory_end) = cd_offset.checked_add(cd_size) else {
        return Ok(None);
    };
    if directory_end > file_len {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(cd_offset))
        .map_err(|error| fscheck::io_error(path, error))?;

    let max_name_bytes = limits.effective_max_entry_name_bytes();
    let count = usize::try_from(total).unwrap_or(usize::MAX);
    let mut names = HashSet::with_capacity(count);
    for index in 0..count {
        if index % 128 == 0 {
            cancel.check()?;
        }
        let mut header = [0_u8; 46];
        if !read_exact_optional(file, &mut header, path)? {
            return Ok(None);
        }
        if le_u32(&header, 0) != Some(CENTRAL_DIRECTORY_SIGNATURE) {
            return Ok(None);
        }
        let Some(name_len) = le_u16(&header, 28).map(usize::from) else {
            return Ok(None);
        };
        let Some(extra_len) = le_u16(&header, 30).map(usize::from) else {
            return Ok(None);
        };
        let Some(comment_len) = le_u16(&header, 32).map(usize::from) else {
            return Ok(None);
        };
        if name_len == 0 || name_len > max_name_bytes {
            return Err(ImageError::UnsafeEntryPath {
                name: "<entry name exceeds configured length>".to_string(),
                reason: "entry name exceeds configured length",
            });
        }
        let mut name_bytes = vec![0_u8; name_len];
        if !read_exact_optional(file, &mut name_bytes, path)? {
            return Ok(None);
        }
        let name = String::from_utf8_lossy(&name_bytes).into_owned();
        validate_entry_name(&name)?;
        if !names.insert(name.clone()) {
            if name == BUILD_MANIFEST_ENTRY {
                return Err(ImageError::DuplicateBuildManifest);
            }
            return Err(ImageError::DuplicateEntryName {
                name: truncate_for_error(&name),
            });
        }
        let skip = u64::try_from(extra_len + comment_len).unwrap_or(u64::MAX);
        file.seek(SeekFrom::Current(i64::try_from(skip).unwrap_or(i64::MAX)))
            .map_err(|error| fscheck::io_error(path, error))?;
    }
    Ok(Some(ScanSummary { entry_count: count }))
}

/// Reads exactly `buffer.len()` bytes, reporting a short file as `false` so
/// preflight can defer malformed-container errors to the zip crate.
fn read_exact_optional(file: &mut File, buffer: &mut [u8], path: &Path) -> Result<bool> {
    match file.read_exact(buffer) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(fscheck::io_error(path, error)),
    }
}

/// Seeks to an absolute offset and reads a fixed header.
fn read_at(file: &mut File, offset: u64, buffer: &mut [u8], path: &Path) -> Result<bool> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| fscheck::io_error(path, error))?;
    read_exact_optional(file, buffer, path)
}

/// Finds the last occurrence so a ZIP comment containing an EOCD signature
/// cannot mask the real end record.
fn rfind_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

/// Reads a little-endian `u16` without panicking on a short slice.
fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    bytes
        .get(offset..offset + 2)
        .and_then(|slice| slice.try_into().ok())
        .map(u16::from_le_bytes)
}

/// Reads a little-endian `u32` without panicking on a short slice.
fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes
        .get(offset..offset + 4)
        .and_then(|slice| slice.try_into().ok())
        .map(u32::from_le_bytes)
}

/// Reads a little-endian `u64` used by the ZIP64 end record.
fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    bytes
        .get(offset..offset + 8)
        .and_then(|slice| slice.try_into().ok())
        .map(u64::from_le_bytes)
}

/// Validates one ZIP entry name against traversal and platform hazards.
///
/// Even though this reader never extracts, rejecting `..`, absolute paths,
/// drive prefixes, backslashes and control characters keeps the invariant
/// local to the archive boundary rather than relying on a future extractor to
/// repeat it.
fn validate_entry_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(ImageError::UnsafeEntryPath {
            name: "<empty>".to_string(),
            reason: "empty entry name",
        });
    }
    if name.chars().any(char::is_control) {
        return Err(ImageError::UnsafeEntryPath {
            name: truncate_for_error(name),
            reason: "control character",
        });
    }
    if name.contains('\\') {
        return Err(ImageError::UnsafeEntryPath {
            name: truncate_for_error(name),
            reason: "backslash separator",
        });
    }
    if name.starts_with('/') {
        return Err(ImageError::UnsafeEntryPath {
            name: truncate_for_error(name),
            reason: "absolute path",
        });
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ImageError::UnsafeEntryPath {
            name: truncate_for_error(name),
            reason: "drive prefix",
        });
    }
    let mut parts = name.split('/').peekable();
    while let Some(part) = parts.next() {
        if part == ".." {
            return Err(ImageError::UnsafeEntryPath {
                name: truncate_for_error(name),
                reason: "parent traversal",
            });
        }
        if part == "." {
            return Err(ImageError::UnsafeEntryPath {
                name: truncate_for_error(name),
                reason: "current-directory component",
            });
        }
        if part.is_empty() && parts.peek().is_some() {
            return Err(ImageError::UnsafeEntryPath {
                name: truncate_for_error(name),
                reason: "empty path component",
            });
        }
    }
    Ok(())
}

/// Truncates untrusted entry names included in errors so a hostile archive
/// cannot make the error payload arbitrarily large.
fn truncate_for_error(name: &str) -> String {
    name.chars().take(256).collect()
}

/// Rejects XML constructs that are never present in Apple's BuildManifest and
/// that make recursive parsing risky: custom entities and excessive container
/// nesting. Binary plists are left to the plist crate.
fn precheck_xml(bytes: &[u8]) -> Result<()> {
    let starts_like_xml = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .is_some_and(|offset| bytes.get(offset) == Some(&b'<'));
    if !starts_like_xml {
        return Ok(());
    }
    if find_bytes(bytes, b"<!ENTITY").is_some() {
        return Err(ImageError::ManifestShape {
            detail: "XML entity declarations are not accepted".to_string(),
        });
    }

    let mut depth = 0_usize;
    let mut offset = 0_usize;
    while let Some(relative) = find_bytes(&bytes[offset..], b"<") {
        let start = offset + relative;
        let rest = &bytes[start..];
        let closing = rest.get(1) == Some(&b'/');
        let tag_start = if closing { 2 } else { 1 };
        let tag = rest.get(tag_start..).unwrap_or_default();
        let is_container =
            tag.starts_with(b"dict") || tag.starts_with(b"array") || tag.starts_with(b"plist");
        if is_container {
            if closing {
                depth = depth.saturating_sub(1);
            } else {
                depth += 1;
                if depth > MAX_XML_NESTING {
                    return Err(ImageError::ManifestShape {
                        detail: "XML nesting exceeds the inspection limit".to_string(),
                    });
                }
            }
        }
        offset = start + 1;
    }
    Ok(())
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Projects the manifest into the small typed representation the rest of the
/// product consumes.
///
/// The raw `BuildIdentities` section can be hundreds of megabytes when parsed
/// as a Value tree; this function only walks it for build-number consistency,
/// platform and a fallback model list. It never clones the `Manifest` sections,
/// and checks cancellation every 32 identities.
fn parse_manifest(
    value: &Value,
    manifest_sha256: Sha256Digest,
    manifest_bytes: u64,
    archive_entries: usize,
    file_size_bytes: u64,
    limits: &IpswLimits,
    cancel: &CancelToken,
) -> Result<ImageMetadata> {
    let root = value
        .as_dictionary()
        .ok_or_else(|| ImageError::ManifestShape {
            detail: "root is not a dictionary".to_string(),
        })?;
    let max_field_chars = limits.effective_max_field_chars();
    let product_version = required_string(root, "ProductVersion", max_field_chars)?;
    let product_build = required_string(root, "ProductBuildVersion", max_field_chars)?;

    let identities = match root.get("BuildIdentities") {
        Some(value) => Some(value.as_array().ok_or_else(|| ImageError::ManifestShape {
            detail: "BuildIdentities is not an array".to_string(),
        })?),
        None => None,
    };

    let mut warnings = Vec::new();
    let mut platform_values = BTreeSet::new();
    let mut identity_builds = BTreeSet::new();
    let mut identity_models = BTreeSet::new();
    if let Some(identities) = identities {
        for (index, identity) in identities.iter().enumerate() {
            if index % 32 == 0 {
                cancel.check()?;
            }
            let Some(identity) = identity.as_dictionary() else {
                continue;
            };
            if let Some(sdk) = identity.get("Ap,SDKPlatform").and_then(Value::as_string) {
                platform_values.insert(sdk.to_string());
            }
            if let Some(model) = identity.get("Ap,ProductType").and_then(Value::as_string) {
                identity_models.insert(model.to_string());
            }
            if let Some(build) = identity
                .get("Info")
                .and_then(Value::as_dictionary)
                .and_then(|info| info.get("BuildNumber"))
                .and_then(Value::as_string)
            {
                identity_builds.insert(build.to_string());
            }
        }
    }

    let mut models = match root.get("SupportedProductTypes") {
        Some(value) => {
            let array = value
                .as_array()
                .ok_or_else(|| ImageError::InvalidManifestField {
                    field: "SupportedProductTypes",
                    detail: "expected an array".to_string(),
                })?;
            array
                .iter()
                .map(|item| {
                    item.as_string().map(ToString::to_string).ok_or_else(|| {
                        ImageError::InvalidManifestField {
                            field: "SupportedProductTypes",
                            detail: "expected only strings".to_string(),
                        }
                    })
                })
                .collect::<Result<Vec<_>>>()?
        }
        None => Vec::new(),
    };
    if models.is_empty() {
        models.extend(identity_models);
    }
    let models: Vec<String> = models
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if models.is_empty() {
        return Err(ImageError::MissingManifestField {
            field: "SupportedProductTypes",
        });
    }
    if models.len() > limits.effective_max_models() {
        return Err(ImageError::TooManyModels {
            count: models.len(),
            max: limits.effective_max_models(),
        });
    }
    for model in &models {
        validate_model(model, max_field_chars)?;
    }

    let platform = match platform_values.iter().next() {
        Some(sdk) if sdk == "macosx" => "macOS".to_string(),
        Some(sdk) => validate_text("Ap,SDKPlatform", sdk, max_field_chars)?,
        None => "unknown".to_string(),
    };
    if platform_values.len() > 1 {
        warnings.push("manifest identities report multiple SDK platforms".to_string());
    }
    if identity_builds.is_empty() {
        warnings.push("manifest identities do not report a build number".to_string());
    } else {
        if identity_builds.len() > 1 {
            warnings.push("manifest identities report multiple build numbers".to_string());
        }
        if !identity_builds.contains(&product_build) {
            warnings.push("top-level build number is not present in build identities".to_string());
        }
    }

    let architectures = classify_architectures(&models);
    if architectures.contains(&Architecture::Unknown) {
        warnings.push("some model identifiers are not in the known architecture table".to_string());
    }
    if architectures.contains(&Architecture::Arm64) && architectures.contains(&Architecture::X86_64)
    {
        warnings.push("manifest lists both Apple Silicon and Intel models".to_string());
    }

    let display_name = if platform == "macOS" {
        format!("macOS {product_version} ({product_build})")
    } else {
        format!("{product_version} ({product_build})")
    };

    Ok(ImageMetadata {
        format: ImageFormat::Ipsw,
        platform,
        product_version,
        product_build,
        display_name,
        models,
        architectures,
        manifest_entry: BUILD_MANIFEST_ENTRY.to_string(),
        manifest_sha256,
        manifest_bytes,
        archive_entries: u32::try_from(archive_entries).unwrap_or(u32::MAX),
        file_size_bytes,
        warnings,
    })
}

/// Requires a top-level string and applies the same validation used for every
/// manifest field before it can reach metadata or SQLite.
fn required_string(
    dict: &plist::Dictionary,
    field: &'static str,
    max_field_chars: usize,
) -> Result<String> {
    let value = dict
        .get(field)
        .ok_or(ImageError::MissingManifestField { field })?;
    let value = value
        .as_string()
        .ok_or_else(|| ImageError::InvalidManifestField {
            field,
            detail: "expected a string".to_string(),
        })?;
    validate_text(field, value, max_field_chars)
}

/// Validates a manifest string before it is persisted or displayed.
///
/// The value remains untrusted; this only enforces a bounded, control-free
/// string. Rejecting leading/trailing whitespace prevents two visually
/// identical versions from becoming different database values.
fn validate_text(field: &'static str, value: &str, max_field_chars: usize) -> Result<String> {
    if value.is_empty() {
        return Err(ImageError::InvalidManifestField {
            field,
            detail: "empty value".to_string(),
        });
    }
    if value.trim() != value {
        return Err(ImageError::InvalidManifestField {
            field,
            detail: "leading or trailing whitespace".to_string(),
        });
    }
    if value.chars().count() > max_field_chars {
        return Err(ImageError::InvalidManifestField {
            field,
            detail: "value exceeds the configured length".to_string(),
        });
    }
    if value.chars().any(char::is_control) {
        return Err(ImageError::InvalidManifestField {
            field,
            detail: "control character".to_string(),
        });
    }
    Ok(value.to_string())
}

fn validate_model(model: &str, max_field_chars: usize) -> Result<()> {
    let validated = validate_text("SupportedProductTypes", model, max_field_chars)?;
    if !validated
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ',' | '.' | '-' | '_'))
    {
        return Err(ImageError::InvalidManifestField {
            field: "SupportedProductTypes",
            detail: "model identifier contains unsupported characters".to_string(),
        });
    }
    Ok(())
}
