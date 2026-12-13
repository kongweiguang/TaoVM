// @author kongweiguang
//!
//! Streaming SHA-256 with a bounded buffer, progress and cancellation.
//!
//! Hashing opens the file once and hashes the handle that was identity-checked.
//! The digest is therefore tied to a stable object for as long as the
//! filesystem can report it. This module never re-reads the file in fixed-size
//! chunks without also checking cancellation, and it never allocates memory
//! proportional to the image size.

use std::fmt;
use std::io::Read;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::error::{ImageError, Result};
use crate::fscheck;
use crate::model::FileIdentity;
use crate::progress::{CancelToken, Progress, ProgressPhase, ProgressSink};

/// Smallest accepted hash buffer. Smaller values are clamped because per-read
/// overhead dominates long before this point on a multi-gigabyte IPSW.
pub const MIN_HASH_BUFFER_BYTES: usize = 4 * 1024;

/// Largest accepted hash buffer. This keeps worker memory bounded even if a
/// caller passes an accidental huge value.
pub const MAX_HASH_BUFFER_BYTES: usize = 8 * 1024 * 1024;

/// Default streaming buffer.
pub const DEFAULT_HASH_BUFFER_BYTES: usize = 1024 * 1024;

/// A SHA-256 digest stored as 32 bytes and serialized as lowercase hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Wraps raw digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parses exactly 64 hexadecimal characters, case-insensitively.
    ///
    /// A fixed length and character set are enforced so a digest copied from a
    /// download page cannot be partially interpreted as a prefix match.
    pub fn from_hex(value: &str) -> Result<Self> {
        if value.len() != 64 {
            return Err(ImageError::InvalidDigest(redact(value)));
        }
        let mut bytes = [0_u8; 32];
        for (index, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
            let high =
                hex_nibble(chunk[0]).ok_or_else(|| ImageError::InvalidDigest(redact(value)))?;
            let low =
                hex_nibble(chunk[1]).ok_or_else(|| ImageError::InvalidDigest(redact(value)))?;
            bytes[index] = (high << 4) | low;
        }
        Ok(Self(bytes))
    }
}

/// Keeps malformed input out of logs while still giving the caller a hint.
fn redact(value: &str) -> String {
    value.chars().take(96).collect()
}

/// Maps one ASCII hex digit to its nibble; non-hex input is rejected rather
/// than coerced so a truncated digest cannot be accepted accidentally.
fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Sha256Digest({self})")
    }
}

impl FromStr for Sha256Digest {
    type Err = ImageError;

    fn from_str(value: &str) -> Result<Self> {
        Self::from_hex(value)
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::from_hex(&value).map_err(serde::de::Error::custom)
    }
}

/// Hashing knobs. Buffer size is clamped to the documented range so a mistaken
/// configuration cannot allocate an unbounded buffer.
#[derive(Debug, Clone)]
pub struct HashOptions {
    /// Requested streaming buffer size in bytes.
    pub buffer_bytes: usize,
    /// Cooperative cancellation observed between reads.
    pub cancel: CancelToken,
}

impl Default for HashOptions {
    fn default() -> Self {
        Self {
            buffer_bytes: DEFAULT_HASH_BUFFER_BYTES,
            cancel: CancelToken::new(),
        }
    }
}

impl HashOptions {
    /// Returns the effective buffer size after clamping.
    #[must_use]
    pub fn effective_buffer_bytes(&self) -> usize {
        self.buffer_bytes
            .clamp(MIN_HASH_BUFFER_BYTES, MAX_HASH_BUFFER_BYTES)
    }
}

/// Result of a completed streaming hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashReport {
    /// Computed SHA-256.
    pub digest: Sha256Digest,
    /// Number of bytes read.
    pub bytes_hashed: u64,
    /// Identity observed after the final read. It must match the identity
    /// captured before hashing or the operation fails.
    pub identity: FileIdentity,
}

/// Hashes a regular file without loading it into memory.
///
/// The digest is returned only after the opened handle's size and identity are
/// unchanged between the first and last read. A file that grows, shrinks, or is
/// replaced during the read produces [`ImageError::FileChanged`] instead of a
/// digest that could be attributed to the wrong bytes.
pub fn hash_file(
    path: &Path,
    options: &HashOptions,
    progress: &mut dyn ProgressSink,
) -> Result<HashReport> {
    options.cancel.check()?;
    let fscheck::OpenedFile {
        mut file,
        identity: before,
        ..
    } = fscheck::open_regular(path)?;
    let total = before.size_bytes;
    let buffer_bytes = options.effective_buffer_bytes();
    let mut buffer = vec![0_u8; buffer_bytes];
    let report_interval = (total / 100).max(buffer_bytes as u64).max(1);

    let mut hasher = Sha256::new();
    let mut processed = 0_u64;
    let mut last_report = 0_u64;

    progress.on_progress(Progress::new(ProgressPhase::Hashing, 0, Some(total)));

    loop {
        options.cancel.check()?;
        let read = file
            .read(&mut buffer)
            .map_err(|error| fscheck::io_error(path, error))?;
        if read == 0 {
            break;
        }
        processed = processed
            .checked_add(read as u64)
            .ok_or(ImageError::FileChanged {
                path: path.to_path_buf(),
            })?;
        if processed > total {
            // The file grew while it was read. Stop immediately rather than
            // following an unbounded writer for the rest of the disk.
            return Err(ImageError::FileChanged {
                path: path.to_path_buf(),
            });
        }
        hasher.update(&buffer[..read]);

        if processed - last_report >= report_interval || processed == total {
            last_report = processed;
            progress.on_progress(Progress::new(
                ProgressPhase::Hashing,
                processed,
                Some(total),
            ));
            // A callback is allowed to cancel the operation; checking here
            // makes a UI cancel take effect without waiting for the next read.
            options.cancel.check()?;
        }
    }

    if processed != total {
        return Err(ImageError::FileChanged {
            path: path.to_path_buf(),
        });
    }

    let after_metadata = file
        .metadata()
        .map_err(|error| fscheck::io_error(path, error))?;
    let after = FileIdentity::from_metadata(&after_metadata);
    if !before.matches(&after) {
        return Err(ImageError::FileChanged {
            path: path.to_path_buf(),
        });
    }
    // The digest belongs to the open handle. Re-check the path before returning
    // so a replacement during the read cannot be attributed to the old bytes.
    fscheck::ensure_path_identity(path, &before)?;

    let digest = Sha256Digest(hasher.finalize().into());
    progress.on_progress(Progress::new(ProgressPhase::Hashing, total, Some(total)));
    options.cancel.check()?;

    Ok(HashReport {
        digest,
        bytes_hashed: processed,
        identity: after,
    })
}
