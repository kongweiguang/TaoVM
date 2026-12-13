// @author kongweiguang
//!
//! Behaviour tests for the bounded SHA-256 stream.

mod common;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use common::{unique_dir, write_file};
use taovm_images::{
    CancelToken, HashOptions, ImageError, MAX_HASH_BUFFER_BYTES, MIN_HASH_BUFFER_BYTES, Progress,
    ProgressPhase, ProgressSink, Sha256Digest, hash_file,
};

/// Cancels from the first hash callback to prove cancellation is checked
/// between bounded reads, not only before the call.
struct CancelOnHash {
    token: CancelToken,
    cancelled: bool,
}

impl ProgressSink for CancelOnHash {
    /// Cancels once; the hash loop must observe it before the next read.
    fn on_progress(&mut self, progress: Progress) {
        if progress.phase == ProgressPhase::Hashing && !self.cancelled {
            self.cancelled = true;
            self.token.cancel();
        }
    }
}

/// Appends one byte after hashing has started, making the file identity change
/// deterministically from the worker callback.
struct AppendOnce {
    path: PathBuf,
    appended: bool,
}

impl ProgressSink for AppendOnce {
    /// Appends once; subsequent progress events leave the file stable.
    fn on_progress(&mut self, progress: Progress) {
        if progress.phase == ProgressPhase::Hashing && progress.processed > 0 && !self.appended {
            self.appended = true;
            let mut file = OpenOptions::new()
                .append(true)
                .open(&self.path)
                .expect("append handle");
            file.write_all(b"x").expect("append during hash");
        }
    }
}

/// Records the maximum and final progress so tests can assert the buffer does
/// not report beyond the file size.
struct ObservedProgress {
    max_processed: u64,
    final_processed: Option<u64>,
    events: usize,
}

impl ProgressSink for ObservedProgress {
    /// Keeps only aggregate values; no per-event allocation is needed.
    fn on_progress(&mut self, progress: Progress) {
        self.events += 1;
        self.max_processed = self.max_processed.max(progress.processed);
        if progress.total == Some(progress.processed) {
            self.final_processed = Some(progress.processed);
        }
    }
}

// A fixed NIST vector catches endian/encoding mistakes in the digest type
// independently of IPSW logic.
#[test]
fn known_sha256_vector() {
    let directory = unique_dir("hash-known");
    let path = directory.join("abc.bin");
    write_file(&path, b"abc");
    let mut progress = ();
    let report = hash_file(&path, &HashOptions::default(), &mut progress).expect("hash abc");
    assert_eq!(
        report.digest.to_string(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(report.bytes_hashed, 3);
    assert_eq!(report.identity.size_bytes, 3);
}

// The empty-file digest is a real SHA-256 result; hash_file is allowed to hash
// empty files, while image inspection/import reject them separately.
#[test]
fn empty_file_has_the_standard_empty_digest() {
    let directory = unique_dir("hash-empty");
    let path = directory.join("empty.bin");
    write_file(&path, b"");
    let mut progress = ();
    let report = hash_file(&path, &HashOptions::default(), &mut progress).expect("hash empty");
    assert_eq!(
        report.digest.to_string(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(report.bytes_hashed, 0);
}

// Progress must be monotonic, bounded by the file length and finish exactly at
// the total so a UI cannot show >100% or a stalled completion.
#[test]
fn progress_is_bounded_and_reaches_total() {
    let directory = unique_dir("hash-progress");
    let path = directory.join("data.bin");
    write_file(&path, &vec![0x5a_u8; 2 * 1024 * 1024]);
    let options = HashOptions {
        buffer_bytes: 8 * 1024,
        ..HashOptions::default()
    };
    let mut observed = ObservedProgress {
        max_processed: 0,
        final_processed: None,
        events: 0,
    };
    let report = hash_file(&path, &options, &mut observed).expect("hash progress");
    assert!(observed.events > 1);
    assert!(observed.max_processed <= report.bytes_hashed);
    assert_eq!(observed.final_processed, Some(report.bytes_hashed));
    assert_eq!(report.bytes_hashed, 2 * 1024 * 1024);
}

// Cancellation from inside a progress callback must stop before the next read
// and return a typed error, not a partial digest.
#[test]
fn cancellation_stops_the_hash() {
    let directory = unique_dir("hash-cancel");
    let path = directory.join("data.bin");
    write_file(&path, &vec![0x11_u8; 4 * 1024 * 1024]);
    let token = CancelToken::new();
    let mut sink = CancelOnHash {
        token: token.clone(),
        cancelled: false,
    };
    let options = HashOptions {
        cancel: token,
        ..HashOptions::default()
    };
    assert!(matches!(
        hash_file(&path, &options, &mut sink),
        Err(ImageError::Cancelled)
    ));
    assert!(sink.cancelled);
}

// A file that grows while being read must not be hashed as if it were the
// original object; the test appends from the progress callback.
#[test]
fn growth_during_hash_is_rejected() {
    let directory = unique_dir("hash-growth");
    let path = directory.join("data.bin");
    write_file(&path, &vec![0x22_u8; 4 * 1024 * 1024]);
    let mut sink = AppendOnce {
        path: path.clone(),
        appended: false,
    };
    let result = hash_file(&path, &HashOptions::default(), &mut sink);
    assert!(sink.appended, "progress callback should run before EOF");
    assert!(matches!(result, Err(ImageError::FileChanged { .. })));
}

// hashing a directory is a boundary error, not an I/O retry loop.
#[test]
fn directory_is_rejected() {
    let directory = unique_dir("hash-directory");
    assert!(matches!(
        hash_file(&directory, &HashOptions::default(), &mut ()),
        Err(ImageError::NotRegularFile { .. })
    ));
}

// Digest parsing accepts exactly 64 hex characters; prefixes and longer input
// are rejected so a truncated expected digest cannot pass as a match.
#[test]
fn digest_parse_is_strict() {
    let text = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let digest = Sha256Digest::from_hex(text).expect("valid digest");
    assert_eq!(digest.to_string(), text);
    assert!(Sha256Digest::from_hex(&text[..63]).is_err());
    assert!(Sha256Digest::from_hex(&format!("{text}0")).is_err());
    assert!(Sha256Digest::from_hex(&"z".repeat(64)).is_err());
}

// Buffer clamping protects worker memory from accidental zero or huge values.
#[test]
fn buffer_size_is_clamped() {
    let small = HashOptions {
        buffer_bytes: 1,
        ..HashOptions::default()
    };
    assert_eq!(small.effective_buffer_bytes(), MIN_HASH_BUFFER_BYTES);
    let huge = HashOptions {
        buffer_bytes: usize::MAX,
        ..HashOptions::default()
    };
    assert_eq!(huge.effective_buffer_bytes(), MAX_HASH_BUFFER_BYTES);
}

// A missing path is reported as an I/O error with context, not as a changed
// file or an empty digest.
#[test]
fn missing_file_is_reported_as_io() {
    let directory = unique_dir("hash-missing");
    let path = directory.join("missing.bin");
    assert!(matches!(
        hash_file(&path, &HashOptions::default(), &mut ()),
        Err(ImageError::Io { .. })
    ));
}

// Rewriting content changes the observed identity; this is the signal the
// catalog uses to refuse an implicit replace.
#[test]
fn file_identity_changes_with_content_rewrite() {
    let directory = unique_dir("hash-identity");
    let path = directory.join("data.bin");
    write_file(&path, b"first");
    let first = fs::metadata(&path).expect("first metadata");
    write_file(&path, b"second");
    let second = fs::metadata(&path).expect("second metadata");
    let first_identity = taovm_images::FileIdentity::from_metadata(&first);
    let second_identity = taovm_images::FileIdentity::from_metadata(&second);
    assert!(!first_identity.matches(&second_identity));
}

// This test documents the security contract: a path is not evidence, only the
// streamed bytes are. The catalog fast path is explicitly a weaker optimization.
#[test]
fn path_reference_is_not_a_content_proof() {
    // Documents the intended contract: `hash_file` reads bytes, while the
    // identity fast-path is only an optimization used by the catalog.
    let directory = unique_dir("hash-contract");
    let path = directory.join("data.bin");
    write_file(&path, b"content");
    let mut progress = ();
    let report = hash_file(&path, &HashOptions::default(), &mut progress).expect("hash");
    assert_eq!(report.bytes_hashed, b"content".len() as u64);
    assert_eq!(
        report.digest,
        Sha256Digest::from_hex(&common::sha256(b"content")).unwrap()
    );
}
