// @author kongweiguang
//!
//! Resume metadata: validators, complete length and the actual prefix digest.
//!
//! The sidecar intentionally stores far less than a request dump. It has no URL,
//! no query string, no headers and no hasher midstate:
//!
//! - No URL or query, only the SHA-256 of the full source URL. Signed links carry
//!   their permission in the query; the fingerprint is one-way and is never
//!   printed. It now covers the query, so two `?v=` values are different sources
//!   and cannot delete or continue each other's partial bytes.
//! - No header map, because a header can be a credential and because nothing in
//!   the resume path needs one.
//! - No hasher midstate, because `sha2` cannot serialize its midstate. What is
//!   stored instead is the SHA-256 of the prefix bytes that already exist and its
//!   exact length. A resume re-hashes the file and must match both before any
//!   append or publish; a replaced equal-length file is therefore detected.
//!
//! What remains is exactly what the protocol needs to continue safely: the
//! opaque source fingerprint, strong validators for `If-Range`, the declared
//! complete length, and the content proof of the saved prefix.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{DownloadError, Result};

/// Version of the sidecar layout. A file with any other version is ignored
/// rather than reinterpreted; v1 had no prefix digest and must not be treated as
/// proof that the bytes are intact.
const META_VERSION: u32 = 3;

/// Version 2 added the prefix digest but not the checkpoint interval. It is
/// still accepted because its prefix proof is complete: refusing it would
/// misjudge a pause written by the previous build as a foreign file and strand
/// its bytes. The interval is only diagnostic (and a bound on the crash tail),
/// so an older sidecar simply resumes with its prefix verified as before.
const LEGACY_META_VERSION: u32 = 2;

/// Upper bound for the sidecar. A real one is a few hundred bytes; a larger file
/// is not ours and must never be parsed into memory.
const MAX_META_BYTES: u64 = 4 * 1024;

/// Longest accepted validator text. ETags are short by convention; a longer one
/// is treated as unusable rather than stored.
const MAX_VALIDATOR_CHARS: usize = 128;

/// Validators that can prove a partial file and a response belong together.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Validators {
    /// Strong ETag only. A weak ETag (`W/"..."`) is never used in `If-Range`,
    /// because RFC 9110 forbids weak validators there and a server that accepted
    /// one would prove nothing about byte identity.
    pub(crate) etag: Option<String>,
    /// `Last-Modified` value, used when no strong ETag is available.
    pub(crate) last_modified: Option<String>,
}

impl Validators {
    /// Extracts usable validators from response header values.
    ///
    /// Values are sanitized and bounded here, before they reach the sidecar, so
    /// a malformed or hostile header cannot inject control characters into a
    /// later request line or bloat the metadata file.
    pub(crate) fn from_headers(etag: Option<&str>, last_modified: Option<&str>) -> Self {
        let etag = etag
            .and_then(sanitize_validator)
            .filter(|value| !value.starts_with("W/"));
        let last_modified = last_modified.and_then(sanitize_validator);
        Self {
            etag,
            last_modified,
        }
    }

    /// Reports whether resuming is possible at all.
    pub(crate) fn is_empty(&self) -> bool {
        self.etag.is_none() && self.last_modified.is_none()
    }

    /// Returns the value to send in `If-Range`.
    pub(crate) fn if_range(&self) -> Option<&str> {
        self.etag.as_deref().or(self.last_modified.as_deref())
    }

    /// Proves that a `206` response still describes the same representation.
    ///
    /// Equality is required against the stored value, not against "some
    /// validator is present": the whole point of `If-Range` is that an append
    /// only happens when the server confirms the representation did not change.
    pub(crate) fn continues(&self, etag: Option<&str>, last_modified: Option<&str>) -> bool {
        if let Some(stored) = &self.etag {
            return etag == Some(stored.as_str());
        }
        if let Some(stored) = &self.last_modified {
            return last_modified == Some(stored.as_str());
        }
        false
    }
}

/// Keeps only short, printable ASCII validator text.
///
/// Control characters would break the header syntax when the value is sent back
/// in `If-Range`; anything longer than the bound is not a plausible ETag or date.
fn sanitize_validator(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_VALIDATOR_CHARS {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Contents of the resume sidecar.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ResumeMeta {
    /// Layout version.
    pub(crate) version: u32,
    /// Opaque SHA-256 of the full source URL (including query, excluding the
    /// fragment and user information). Never the URL itself.
    pub(crate) source_id: String,
    /// Strong validator for `If-Range`, if the server offered one.
    pub(crate) etag: Option<String>,
    /// Date validator for `If-Range`, if the server offered one.
    pub(crate) last_modified: Option<String>,
    /// Complete length declared by the server, when it declared one.
    pub(crate) total: Option<u64>,
    /// Exact number of prefix bytes represented by `prefix_sha256`.
    pub(crate) prefix_bytes: u64,
    /// SHA-256 of the actual bytes in the partial file at `prefix_bytes`.
    pub(crate) prefix_sha256: String,
    /// Checkpoint interval in force when this sidecar was written.
    ///
    /// `None` for a version 2 sidecar. The value is not needed to verify the
    /// prefix; it tells the recovery UI how large a crash tail to expect.
    #[serde(default)]
    pub(crate) segment_bytes: Option<u64>,
}

/// Wire form of the sidecar, kept separate so a missing v2 field cannot make a
/// v3 file unreadable and an unknown version is rejected instead of guessed.
#[derive(Deserialize)]
struct StoredMeta {
    version: u32,
    source_id: String,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    last_modified: Option<String>,
    #[serde(default)]
    total: Option<u64>,
    prefix_bytes: u64,
    prefix_sha256: String,
    #[serde(default)]
    segment_bytes: Option<u64>,
}

impl ResumeMeta {
    /// Builds the sidecar for the bytes currently on disk.
    pub(crate) fn new(
        source_id: String,
        validators: Validators,
        total: Option<u64>,
        prefix_bytes: u64,
        prefix_sha256: String,
        segment_bytes: Option<u64>,
    ) -> Self {
        Self {
            version: META_VERSION,
            source_id,
            etag: validators.etag,
            last_modified: validators.last_modified,
            total,
            prefix_bytes,
            prefix_sha256,
            segment_bytes,
        }
    }

    /// Returns the validators stored in this sidecar.
    pub(crate) fn validators(&self) -> Validators {
        Validators {
            etag: self.etag.clone(),
            last_modified: self.last_modified.clone(),
        }
    }

    /// Loads the sidecar, returning `None` for anything unusable.
    ///
    /// Every failure mode collapses to "no resume state", because the caller's
    /// only safe reaction to a missing, truncated, foreign or future-versioned
    /// file is to discard the partial data. Reporting a parse error would tempt a
    /// caller into trying to recover it. Version 2 sidecars are accepted: their
    /// prefix proof is complete and treating them as foreign would strand the
    /// bytes of a pause written by the previous build.
    pub(crate) fn load(path: &Path) -> Option<Self> {
        let metadata = fs::metadata(path).ok()?;
        if !metadata.is_file() || metadata.len() > MAX_META_BYTES {
            return None;
        }
        let bytes = fs::read(path).ok()?;
        let meta: StoredMeta = serde_json::from_slice(&bytes).ok()?;
        if !matches!(meta.version, LEGACY_META_VERSION | META_VERSION) {
            return None;
        }
        if meta.source_id.len() != 64 {
            return None;
        }
        if !meta.source_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        if meta.prefix_sha256.len() != 64
            || !meta
                .prefix_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return None;
        }
        if meta.total.is_some_and(|total| meta.prefix_bytes > total) {
            return None;
        }
        // Re-sanitize on the way in: the file is outside our trust boundary even
        // though we wrote it, because a local process can edit it.
        let validators =
            Validators::from_headers(meta.etag.as_deref(), meta.last_modified.as_deref());
        Some(Self {
            // Normalize to the current layout; the caller only needs the proof.
            version: META_VERSION,
            source_id: meta.source_id,
            etag: validators.etag,
            last_modified: validators.last_modified,
            total: meta.total,
            prefix_bytes: meta.prefix_bytes,
            prefix_sha256: meta.prefix_sha256.to_ascii_lowercase(),
            segment_bytes: meta.segment_bytes.filter(|bytes| *bytes > 0),
        })
    }

    /// Writes the sidecar atomically and durably.
    ///
    /// A direct truncating write used to be deliberate, but a crash in that
    /// window leaves a torn file and a partial that can never be proven to
    /// belong to its source again. The checkpoint is the only proof of ownership,
    /// so it must always be either the previous complete version or the new one:
    /// write a uniquely named temporary file, flush it, then replace the sidecar
    /// with one rename. `rename` over our own sidecar is atomic on NTFS and APFS;
    /// the temporary name is created with `create_new`, so it can never overwrite
    /// a user file that happens to share the pattern.
    pub(crate) fn store(&self, path: &Path) -> Result<()> {
        let encoded = serde_json::to_vec(self).map_err(|_| DownloadError::Internal {
            reason: "the resume metadata could not be encoded",
        })?;
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let (tmp, mut file) = create_temp(dir, path).map_err(|source| DownloadError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let write = (|| {
            file.write_all(&encoded)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, path)?;
            Ok::<(), std::io::Error>(())
        })();
        if let Err(source) = write {
            let _ = fs::remove_file(&tmp);
            return Err(DownloadError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
        // Persist the rename itself where the platform supports syncing a
        // directory; on Windows a directory handle cannot be synced this way and
        // the rename is already durable enough for a file that can be rebuilt.
        #[cfg(unix)]
        {
            if let Ok(handle) = fs::File::open(dir) {
                let _ = handle.sync_all();
            }
        }
        Ok(())
    }
}

/// Creates a unique temporary file next to `path`.
///
/// The name is derived from the sidecar name and a bounded counter so it stays
/// recognizable, and `create_new` guarantees that an existing file is never
/// replaced. A directory that already holds all candidates produces an I/O error
/// instead of overwriting anything.
fn create_temp(dir: &Path, path: &Path) -> std::io::Result<(PathBuf, fs::File)> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "resume.part.json".to_owned());
    for attempt in 0..8_u32 {
        let candidate = if attempt == 0 {
            dir.join(format!("{name}.tmp"))
        } else {
            dir.join(format!("{name}.tmp-{attempt}"))
        };
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "no unused temporary name for the resume metadata",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SHA-256 of zero bytes; a fresh partial starts with this prefix proof.
    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// A weak ETag must never be used in `If-Range`, and a value with control
    /// characters must never reach a request line.
    #[test]
    fn weak_and_dirty_validators_are_dropped() {
        let weak =
            Validators::from_headers(Some("W/\"abc\""), Some("Wed, 21 Oct 2015 07:28:00 GMT"));
        assert!(weak.etag.is_none());
        assert_eq!(weak.if_range(), Some("Wed, 21 Oct 2015 07:28:00 GMT"));

        let dirty = Validators::from_headers(Some("\"a\r\nInjected: 1\""), None);
        assert!(dirty.is_empty());
        assert!(!dirty.continues(None, None));
    }

    /// Continuity must require the exact stored validator, because that is the
    /// only proof that the appended bytes belong to the same representation.
    #[test]
    fn continuity_requires_the_stored_validator() {
        let stored = Validators::from_headers(Some("\"v1\""), None);
        assert!(stored.continues(Some("\"v1\""), None));
        assert!(!stored.continues(Some("\"v2\""), None));
        assert!(!stored.continues(None, None));

        let dated = Validators::from_headers(None, Some("Wed, 21 Oct 2015 07:28:00 GMT"));
        assert!(dated.continues(None, Some("Wed, 21 Oct 2015 07:28:00 GMT")));
        assert!(!dated.continues(None, Some("Thu, 22 Oct 2015 07:28:00 GMT")));
    }

    /// A sidecar from another source, another version or with junk text must not
    /// be used to continue a partial file.
    #[test]
    fn unusable_sidecars_are_ignored() {
        let dir = std::env::temp_dir().join(format!("taovm-download-meta-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("image.part.json");

        fs::write(&path, b"{not json").expect("write");
        assert!(ResumeMeta::load(&path).is_none());

        let other_version = ResumeMeta {
            version: 99,
            source_id: "a".repeat(64),
            etag: Some("\"v1\"".to_owned()),
            last_modified: None,
            total: Some(10),
            prefix_bytes: 0,
            prefix_sha256: EMPTY_SHA256.to_owned(),
            segment_bytes: None,
        };
        other_version.store(&path).expect("store");
        assert!(ResumeMeta::load(&path).is_none());

        let keep = ResumeMeta {
            version: META_VERSION,
            source_id: "b".repeat(64),
            etag: Some("\"v1\"".to_owned()),
            last_modified: None,
            total: Some(10),
            prefix_bytes: 0,
            prefix_sha256: EMPTY_SHA256.to_owned(),
            segment_bytes: Some(1024 * 1024),
        };
        keep.store(&path).expect("store");
        let loaded = ResumeMeta::load(&path).expect("loaded");
        assert_eq!(loaded.total, Some(10));
        assert_eq!(loaded.prefix_bytes, 0);
        assert_eq!(loaded.prefix_sha256, EMPTY_SHA256);
        assert_eq!(loaded.validators().if_range(), Some("\"v1\""));

        // A v2 sidecar with an invalid prefix digest is not proof of anything.
        let mut dirty = keep.clone();
        dirty.prefix_sha256 = "not-a-digest".to_owned();
        dirty.store(&path).expect("store");
        assert!(ResumeMeta::load(&path).is_none());

        let mut over_total = keep;
        over_total.prefix_bytes = 11;
        over_total.store(&path).expect("store");
        assert!(ResumeMeta::load(&path).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    /// A sidecar written by the previous build (version 2) still proves its
    /// prefix. Treating it as foreign would strand the partial bytes of a pause
    /// recorded before the upgrade, which is exactly the misjudgement the crash
    /// recovery must avoid.
    #[test]
    fn previous_layout_is_accepted_without_the_checkpoint_bound() {
        let dir =
            std::env::temp_dir().join(format!("taovm-download-meta-v2-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("image.part.json");
        let legacy = format!(
            "{{\"version\":2,\"source_id\":\"{}\",\"etag\":\"\\\"v1\\\"\",\"last_modified\":null,\"total\":10,\"prefix_bytes\":4,\"prefix_sha256\":\"{}\"}}",
            "c".repeat(64),
            EMPTY_SHA256
        );
        fs::write(&path, legacy).expect("write");
        let loaded = ResumeMeta::load(&path).expect("v2 accepted");
        assert_eq!(loaded.prefix_bytes, 4);
        assert_eq!(loaded.total, Some(10));
        assert_eq!(loaded.segment_bytes, None);
        assert_eq!(loaded.validators().if_range(), Some("\"v1\""));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Storing the checkpoint must replace the old one and leave no temporary
    /// file behind; the temporary name uses `create_new`, so a user file that
    /// happens to share it is never overwritten and the write reports an error
    /// instead.
    #[test]
    fn the_checkpoint_is_replaced_without_leaving_a_temporary_file() {
        let dir =
            std::env::temp_dir().join(format!("taovm-download-meta-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("image.part.json");
        let first = ResumeMeta::new(
            "d".repeat(64),
            Validators::from_headers(Some("\"v1\""), None),
            Some(10),
            2,
            EMPTY_SHA256.to_owned(),
            Some(1024),
        );
        first.store(&path).expect("first store");
        let second = ResumeMeta::new(
            "d".repeat(64),
            Validators::from_headers(Some("\"v1\""), None),
            Some(10),
            6,
            EMPTY_SHA256.to_owned(),
            Some(1024),
        );
        second.store(&path).expect("second store");
        let loaded = ResumeMeta::load(&path).expect("loaded");
        assert_eq!(loaded.prefix_bytes, 6);
        assert_eq!(loaded.segment_bytes, Some(1024));
        let names = fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["image.part.json".to_owned()]);
        let _ = fs::remove_dir_all(&dir);
    }
}
