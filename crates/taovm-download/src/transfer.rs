// @author kongweiguang
//!
//! Orchestration: request, bounded streaming, resume, verification, publication.
//!
//! The transfer is one blocking call. It owns a single-threaded Tokio runtime
//! for its whole lifetime and performs file I/O with `std::fs` directly. That is
//! a deliberate tradeoff: the runtime has no other tasks, so a blocking write
//! cannot starve anything, and the crate avoids `tokio::fs` plus a
//! `spawn_blocking` pool for a strictly sequential byte stream.
//!
//! The request loop is written around one invariant: **the length of the partial
//! file is the only trusted resume offset.** Nothing else is persisted that could
//! disagree with the bytes on disk, and a body is only appended when the server
//! proves continuity through `Content-Range` and the stored validator.

use reqwest::Response;
use reqwest::header::{
    ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, ETAG, IF_RANGE,
    LAST_MODIFIED, LOCATION, RANGE,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::client;
use crate::digest::Sha256Digest;
use crate::disk;
use crate::error::{DownloadError, HttpStage, Result};
use crate::meta::{ResumeMeta, Validators};
use crate::policy::DownloadPolicy;
use crate::progress::{CancelToken, Phase, Progress, ProgressSink};
use crate::protocol::{self, Plan, ResponseView};
use crate::source::{self, CheckedSource};
use crate::target::{self, PartFile, TargetPaths};

/// How many times one call may discard its partial data and request the file
/// again. More than two restarts in one call means the server keeps answering
/// with a range that cannot be continued; the user needs to see that instead of
/// watching an endless loop.
const MAX_RESTARTS: u32 = 2;

/// Progress is reported at this granularity. It has to be small enough that a
/// cancelled transfer stops within a fraction of a second on a fast link, and
/// large enough that a 25 GB download does not flood the caller with callbacks.
const PROGRESS_STEP: u64 = 256 * 1024;

/// Free space is re-checked at this granularity during a transfer, because the
/// volume can shrink while a multi-hour download runs.
const DISK_RECHECK_STEP: u64 = 64 * 1024 * 1024;

/// How often a blocked body read looks at the cancellation flag.
///
/// A read can block for the whole `read_timeout`, and a user who pressed stop
/// should not wait a minute for the task card to react. The poll runs beside the
/// read instead of inside it, so the read keeps its full deadline and the timer
/// only exists while a chunk is outstanding.
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// What to download, where it goes and which digest the user trusts.
///
/// `Debug` is implemented by hand: the default derive would print the full URL,
/// including a signed query string. The crate never logs, but a future caller
/// formatting a request must not be able to leak the permission into a log.
#[derive(Clone, PartialEq, Eq)]
pub struct DownloadRequest {
    /// HTTPS source the user selected.
    pub url: String,
    /// Directory the user chose. It must already exist and be link-free.
    pub target_dir: PathBuf,
    /// Final file name, one plain path component.
    pub file_name: String,
    /// Optional SHA-256 copied from the vendor's checksum page. When it is set
    /// and does not match, nothing is published.
    pub expected_sha256: Option<String>,
}

impl DownloadRequest {
    /// Builds a request without a trusted digest.
    ///
    /// Without the digest the file is still hashed, but the report says
    /// `verified: false`; the image library must not present that as "checked
    /// against the vendor".
    #[must_use]
    pub fn new(url: String, target_dir: PathBuf, file_name: String) -> Self {
        Self {
            url,
            target_dir,
            file_name,
            expected_sha256: None,
        }
    }

    /// Adds the optional trusted digest.
    #[must_use]
    pub fn with_expected_sha256(mut self, digest: impl Into<String>) -> Self {
        self.expected_sha256 = Some(digest.into());
        self
    }
}

impl std::fmt::Debug for DownloadRequest {
    /// Prints the target and digest but never the source URL or its query.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DownloadRequest")
            .field("url", &"<source>")
            .field("target_dir", &self.target_dir)
            .field("file_name", &self.file_name)
            .field("expected_sha256", &self.expected_sha256)
            .finish()
    }
}

/// Result of a completed download.
///
/// `verified` is only true when the caller supplied a digest and it matched. The
/// `sha256` is always present, so the image library can store the locally
/// computed digest and later distinguish "computed" from "matched a trusted
/// value", the same separation P07b already uses for local files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadReport {
    /// Published file.
    pub path: PathBuf,
    /// Published size in bytes.
    pub size: u64,
    /// SHA-256 of the published bytes, lower-case hex.
    pub sha256: String,
    /// Whether a caller-supplied digest was compared and matched.
    pub verified: bool,
    /// Length of the partial file at the moment the body started.
    pub resumed_from: u64,
    /// Complete length when the server declared one.
    pub total: Option<u64>,
}

/// State of an existing partial file, without contacting the origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartialState {
    /// Bytes currently on disk.
    pub bytes: u64,
    /// Whether the sidecar names this request's source. Only then may the caller
    /// consider the bytes at all.
    pub belongs_to_source: bool,
    /// Whether the bytes up to the checkpoint still match the saved length and
    /// SHA-256. A crash tail after the checkpoint does not clear this flag.
    pub prefix_intact: bool,
    /// Whether a validator exists and the prefix is intact, so the server can
    /// prove continuity for a range append.
    pub resumable: bool,
    /// Bytes written after the last checkpoint. After a hard kill this is the
    /// bounded tail that the next attempt overwrites from the checkpoint; it is
    /// never truncated by the downloader.
    pub tail_bytes: u64,
}

/// A partial file that was preserved under a recovery name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreservedPartial {
    /// New name of the partial file, when one existed.
    pub part: Option<PathBuf>,
    /// New name of the sidecar, when one existed.
    pub meta: Option<PathBuf>,
    /// Size of the preserved partial in bytes (before the move).
    pub bytes: u64,
}

/// A configured downloader.
///
/// Holding only the policy keeps the type cheap to move between threads and lets
/// the manager build one instance per user setting.
pub struct Downloader {
    policy: DownloadPolicy,
}

impl Downloader {
    /// Validates and stores the policy.
    pub fn new(mut policy: DownloadPolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self { policy })
    }

    /// Exposes the effective policy, including clamped values.
    #[must_use]
    pub fn policy(&self) -> &DownloadPolicy {
        &self.policy
    }

    /// Reports how many bytes of a previous attempt are waiting to be resumed.
    ///
    /// This is a plain `stat` plus the sidecar's source check; it does not read
    /// the partial bytes. Use [`Self::partial_state`] when the caller must also
    /// know whether the saved prefix is intact.
    pub fn partial_len(&self, request: &DownloadRequest) -> Result<Option<u64>> {
        let paths = target::resolve(
            &request.target_dir,
            &request.file_name,
            &self.policy.reserved_roots,
        )?;
        let bytes = target::part_length(&paths)?;
        if bytes == 0 {
            return Ok(None);
        }
        let source = source::check_source(&request.url, self.policy.transport)?;
        let belongs = ResumeMeta::load(&paths.meta).is_some_and(|meta| meta.source_id == source.id);
        Ok(belongs.then_some(bytes))
    }

    /// Reports whether an existing partial file belongs to this request and its
    /// bytes still match the saved checkpoint.
    ///
    /// This is a stat, a sidecar parse and one bounded read of the partial, never
    /// a network request. A partial without a readable sidecar is reported as
    /// "not belonging" rather than assumed; the caller must not delete it. A
    /// replaced or truncated partial is `prefix_intact = false`; it is also kept.
    /// `resumable` additionally requires a strong/date validator, because without
    /// one the next response cannot prove continuity.
    pub fn partial_state(&self, request: &DownloadRequest) -> Result<Option<PartialState>> {
        let paths = target::resolve(
            &request.target_dir,
            &request.file_name,
            &self.policy.reserved_roots,
        )?;
        let bytes = target::part_length(&paths)?;
        if bytes == 0 {
            return Ok(None);
        }
        let source = source::check_source(&request.url, self.policy.transport)?;
        let meta = ResumeMeta::load(&paths.meta);
        let belongs_to_source = meta
            .as_ref()
            .is_some_and(|meta| meta.source_id == source.id);
        let (prefix_intact, tail_bytes) = match meta.as_ref() {
            Some(meta) if belongs_to_source => {
                let intact =
                    prefix_matches(&paths, bytes, meta, self.policy.buffer_bytes).unwrap_or(false);
                // A tail is the difference between the physical file and the last
                // checkpoint. It is expected after a hard kill and is re-fetched
                // from the checkpoint, never truncated. A file longer than the
                // declared total cannot be a tail of this representation.
                let tail = bytes.saturating_sub(meta.prefix_bytes);
                let bounded = meta.total.is_some_and(|total| bytes <= total);
                (intact && (tail == 0 || bounded), tail)
            }
            _ => (false, 0),
        };
        let resumable = prefix_intact
            && meta
                .as_ref()
                .is_some_and(|meta| !meta.validators().is_empty())
            // An overwritten tail is only safe when the complete length is known;
            // otherwise the physical end cannot be proven to be a serveable
            // offset and the bytes are reported but not resumed.
            && (tail_bytes == 0
                || meta
                    .as_ref()
                    .is_some_and(|meta| meta.total.is_some_and(|total| bytes <= total)));
        Ok(Some(PartialState {
            bytes,
            belongs_to_source,
            prefix_intact,
            resumable,
            tail_bytes,
        }))
    }

    /// Deletes the partial file and its metadata only when they provably belong
    /// to this request's source **and** the bytes still match the saved prefix.
    ///
    /// This is the explicit "throw away" action. A missing partial is success. An
    /// existing partial without a matching sidecar is refused with
    /// [`DownloadError::PartialForeign`]; a replaced partial is refused with
    /// [`DownloadError::PartialChanged`]. In both cases the bytes stay on disk.
    pub fn discard_partial(&self, request: &DownloadRequest) -> Result<()> {
        let paths = target::resolve(
            &request.target_dir,
            &request.file_name,
            &self.policy.reserved_roots,
        )?;
        let bytes = target::part_length(&paths)?;
        let source = source::check_source(&request.url, self.policy.transport)?;
        let meta = ResumeMeta::load(&paths.meta);
        if bytes == 0 {
            // A sidecar without a partial is only removed when it names this
            // source and expects no prefix bytes. Anything else is a mismatch
            // (or unknown) and is left untouched.
            if let Some(meta) = meta {
                if meta.source_id != source.id {
                    return Err(DownloadError::PartialForeign {
                        path: paths.part.clone(),
                    });
                }
                if meta.prefix_bytes != 0 {
                    return Err(DownloadError::PartialChanged {
                        path: paths.part.clone(),
                    });
                }
                let _ = fs::remove_file(&paths.meta);
            }
            return Ok(());
        }
        let Some(meta) = meta else {
            return Err(DownloadError::PartialForeign {
                path: paths.part.clone(),
            });
        };
        if meta.source_id != source.id {
            return Err(DownloadError::PartialForeign {
                path: paths.part.clone(),
            });
        }
        // Ownership is proven by the source fingerprint and by the saved prefix.
        // A longer file is a crash tail from this same transfer; deleting it is
        // what the user asked for, and keeping it would leave the exact orphan
        // this action exists to remove.
        if !prefix_matches(&paths, bytes, &meta, self.policy.buffer_bytes)? {
            return Err(DownloadError::PartialChanged {
                path: paths.part.clone(),
            });
        }
        target::remove_partial(&paths)
    }

    /// Moves an unusable partial and its sidecar aside under recovery names.
    ///
    /// This is the explicit "keep it, do not delete it" action offered for bytes
    /// whose prefix no longer matches the checkpoint, for a tail that cannot be
    /// bounded, or for an older sidecar layout. Ownership must still be proven by
    /// the source fingerprint: a partial that belongs to another link is left
    /// exactly where it is, because moving it would break that transfer.
    pub fn preserve_partial(&self, request: &DownloadRequest) -> Result<Option<PreservedPartial>> {
        let paths = target::resolve(
            &request.target_dir,
            &request.file_name,
            &self.policy.reserved_roots,
        )?;
        let bytes = target::part_length(&paths)?;
        let source = source::check_source(&request.url, self.policy.transport)?;
        let meta = ResumeMeta::load(&paths.meta);
        match meta {
            Some(meta) if meta.source_id == source.id => {}
            _ => {
                return Err(DownloadError::PartialForeign {
                    path: paths.part.clone(),
                });
            }
        }
        let moved = target::preserve_files(&paths)?;
        if moved.part.is_none() && moved.meta.is_none() {
            return Ok(None);
        }
        Ok(Some(PreservedPartial {
            part: moved.part,
            meta: moved.meta,
            bytes,
        }))
    }

    /// Validates the target directory and name without requiring the final file
    /// to be absent.
    ///
    /// `download` already resolves the paths, but the image library looks for a
    /// known digest and an existing target *before* it starts a transfer. Those
    /// probes must apply the same reserved-directory and link rules, otherwise a
    /// pasted link whose digest is already known could still point at the data
    /// root and reuse a file there.
    pub fn check_target(&self, request: &DownloadRequest) -> Result<()> {
        target::validate_file_name(&request.file_name)?;
        let dir = target::check_directory(&request.target_dir)?;
        target::ensure_not_reserved(&dir, &self.policy.reserved_roots)
    }

    /// Downloads, resumes or restarts, then publishes the file.
    ///
    /// Cancellation is a request: the transfer stops before the next bounded
    /// write and leaves a resumable partial file.
    pub fn download(
        &self,
        request: &DownloadRequest,
        sink: &mut dyn ProgressSink,
        cancel: &CancelToken,
    ) -> Result<DownloadReport> {
        execute(&self.policy, request, sink, cancel)
    }
}

/// Validates the request, builds the transport and runs the transfer.
fn execute(
    policy: &DownloadPolicy,
    request: &DownloadRequest,
    sink: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> Result<DownloadReport> {
    let expected = request
        .expected_sha256
        .as_deref()
        .map(Sha256Digest::parse_hex)
        .transpose()?;
    let source = source::check_source(&request.url, policy.transport)?;
    let paths = target::resolve(
        &request.target_dir,
        &request.file_name,
        &policy.reserved_roots,
    )?;
    let client = client::build(policy)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| DownloadError::Internal {
            reason: "the download runtime could not be created",
        })?;
    runtime.block_on(run(
        policy,
        &client,
        &source,
        &paths,
        expected.as_ref(),
        sink,
        cancel,
    ))
}

/// Progress plus cancellation, passed down as one object.
struct ProgressCtx<'a> {
    sink: &'a mut dyn ProgressSink,
    cancel: &'a CancelToken,
}

impl ProgressCtx<'_> {
    /// Forwards one observation to the caller's sink.
    fn report(&mut self, phase: Phase, processed: u64, total: Option<u64>) {
        self.sink
            .on_progress(Progress::new(phase, processed, total));
    }

    /// Fails with [`DownloadError::Cancelled`] when the user asked to stop.
    fn check(&self) -> Result<()> {
        self.cancel.check()
    }
}

/// A partial file that is ready to be published.
struct Transfer {
    part: PartFile,
    hasher: Sha256,
    /// Bytes covered by the hasher; the publication must not be longer.
    size: u64,
    resumed_from: u64,
    total: Option<u64>,
}

/// The checkpoint written when the body starts and every bounded segment.
///
/// It carries everything needed to prove the saved prefix later: the opaque
/// source fingerprint, the strong validator, the declared total and the digest of
/// exactly the bytes written so far. A fresh scope is built per response because
/// the validator and total come from that response.
struct CheckpointScope<'a> {
    paths: &'a TargetPaths,
    source: &'a CheckedSource,
    validators: Validators,
    total: Option<u64>,
    segment: u64,
}

impl CheckpointScope<'_> {
    /// Persists the checkpoint for `prefix` hashed bytes.
    ///
    /// The caller must have flushed the partial file first: a checkpoint that
    /// claims more bytes than the disk holds would become unusable after a power
    /// loss. The metadata write itself is atomic, so a crash keeps the previous
    /// checkpoint.
    fn store(&self, hasher: &Sha256, prefix: u64) -> Result<()> {
        let meta = ResumeMeta::new(
            self.source.id.clone(),
            self.validators.clone(),
            self.total,
            prefix,
            digest_hex(hasher),
            Some(self.segment),
        );
        meta.store(&self.paths.meta)
    }
}

/// Runs the resume decision, the request loop and the publication.
async fn run(
    policy: &DownloadPolicy,
    client: &reqwest::Client,
    source: &CheckedSource,
    paths: &TargetPaths,
    expected: Option<&Sha256Digest>,
    sink: &mut dyn ProgressSink,
    cancel: &CancelToken,
) -> Result<DownloadReport> {
    let mut ctx = ProgressCtx { sink, cancel };
    ctx.report(Phase::Preparing, 0, None);

    let mut physical = target::part_length(paths)?;
    let stored = if physical > 0 {
        ResumeMeta::load(&paths.meta)
    } else {
        None
    };
    let mut resume = match stored {
        Some(meta) if meta.source_id == source.id => {
            // Ownership is proven by the source fingerprint, but the checkpoint
            // must still match the bytes before any append or publish.
            if !prefix_matches(paths, physical, &meta, policy.buffer_bytes)? {
                return Err(DownloadError::PartialChanged {
                    path: paths.part.clone(),
                });
            }
            if meta.validators().is_empty() {
                // Without a validator the next response cannot prove continuity.
                // The bytes are provably ours, so a restart is the only way
                // forward; this is the one case where a verified partial is
                // discarded without an extra prompt.
                target::remove_partial(paths)?;
                physical = 0;
                None
            } else {
                Some(meta)
            }
        }
        Some(_) => {
            // A partial from a different source must never be deleted: the user may
            // still want it, and this request cannot prove it is ours. Refusing is
            // the only safe action; the UI offers another file name.
            return Err(DownloadError::PartialForeign {
                path: paths.part.clone(),
            });
        }
        None if physical > 0 => {
            // No readable sidecar: ownership is unknown. Do not guess and do not
            // remove; report it so the user can choose another name or supply the
            // original source.
            return Err(DownloadError::PartialForeign {
                path: paths.part.clone(),
            });
        }
        None => None,
    };
    ctx.check()?;

    // The verified prefix is what the server may continue from. A longer file is
    // a crash tail: those bytes are re-fetched from the checkpoint and are never
    // truncated, so nothing the user might still want is destroyed. Without a
    // declared total the physical end cannot be proven to be a serveable offset,
    // so the bytes are kept and reported instead of resumed.
    let prefix = match resume.as_ref() {
        Some(meta) => {
            if physical < meta.prefix_bytes {
                return Err(DownloadError::PartialChanged {
                    path: paths.part.clone(),
                });
            }
            if physical > meta.prefix_bytes && meta.total.is_none_or(|total| physical > total) {
                return Err(DownloadError::PartialChanged {
                    path: paths.part.clone(),
                });
            }
            meta.prefix_bytes
        }
        None => 0,
    };

    // A previous call may have received every byte and stopped before the
    // publication step. Re-hashing what is on disk is enough to finish, and
    // re-downloading 25 GB to recover from a crash would be indefensible. A tail
    // disqualifies this shortcut: it is re-fetched from the checkpoint instead.
    if let Some(meta) = resume.as_ref()
        && prefix > 0
        && physical == prefix
        && meta.total == Some(prefix)
    {
        let mut part = target::open_part(paths, true)?;
        let mut hasher = Sha256::new();
        rehash_prefix(
            &mut part,
            prefix,
            policy.buffer_bytes,
            &mut hasher,
            &mut ctx,
        )?;
        verify_rehashed_prefix(paths, &hasher, prefix, meta)?;
        return finish(
            policy,
            paths,
            Transfer {
                part,
                hasher,
                size: prefix,
                resumed_from: physical,
                total: Some(prefix),
            },
            expected,
            &mut ctx,
        );
    }

    // Opening at the checkpoint offset (instead of truncating) is what makes a
    // crash tail recoverable: the bytes after the checkpoint are overwritten by
    // the re-fetched range and the file is never shortened here.
    let mut part = if resume.is_some() && physical > 0 {
        target::open_part_at(paths, prefix)?
    } else {
        target::open_part(paths, false)?
    };
    let mut hasher = Sha256::new();
    if prefix > 0 {
        rehash_prefix(
            &mut part,
            prefix,
            policy.buffer_bytes,
            &mut hasher,
            &mut ctx,
        )?;
    }
    if let Some(meta) = resume.as_ref() {
        verify_rehashed_prefix(paths, &hasher, prefix, meta)?;
    }

    let mut offset = prefix;
    let mut restarts: u32 = 0;
    loop {
        ctx.check()?;
        let validators = resume.as_ref().map(ResumeMeta::validators);
        let known_total = resume.as_ref().and_then(|meta| meta.total);
        if let Some(total) = known_total {
            disk::ensure_headroom(
                &paths.dir,
                total.saturating_sub(offset),
                policy.disk_reserve_bytes,
            )?;
        }

        ctx.report(Phase::Connecting, offset, known_total);
        let response = match send_request(client, source, policy, offset, validators.as_ref()).await
        {
            Ok(response) => response,
            Err(error) => {
                part.sync_best_effort();
                return Err(error);
            }
        };

        let view = response_view(&response);
        let plan =
            match protocol::plan_response(&view, offset, validators.as_ref(), policy.max_bytes) {
                Ok(plan) => plan,
                Err(error) => {
                    part.sync_best_effort();
                    return Err(error);
                }
            };

        match plan {
            Plan::Restart => {
                restarts += 1;
                if restarts > MAX_RESTARTS {
                    part.sync_best_effort();
                    return Err(DownloadError::RangeMismatch {
                        reason: "the server kept answering with a body that cannot continue this file",
                    });
                }
                // The bytes on disk belong to a representation the server will
                // not continue, so they are dropped rather than reused. This is
                // the only truncation in the transfer: the server proved the
                // saved prefix is for different content.
                part.reset()?;
                hasher = Sha256::new();
                offset = 0;
                resume = None;
                let _ = fs::remove_file(&paths.meta);
                continue;
            }
            Plan::Body {
                offset: body_offset,
                total,
                validators,
            } => {
                if body_offset != offset {
                    // A full representation answered the ranged request. The
                    // prefix belongs to a different representation, so it is
                    // dropped before the first body byte is written instead of
                    // being kept next to the new content.
                    part.reset()?;
                    hasher = Sha256::new();
                    offset = body_offset;
                }
                if let Some(total) = total {
                    if total < offset {
                        part.sync_best_effort();
                        return Err(DownloadError::RangeMismatch {
                            reason: "the complete length is shorter than the partial file",
                        });
                    }
                    disk::ensure_headroom(&paths.dir, total - offset, policy.disk_reserve_bytes)?;
                }
                let scope = CheckpointScope {
                    paths,
                    source,
                    validators,
                    total,
                    segment: policy.checkpoint_bytes,
                };
                // The body starts at a verified offset, so record that prefix
                // before any new byte. No flush is needed: these bytes were just
                // read and verified.
                scope.store(&hasher, offset)?;

                let written = match stream_body(
                    response,
                    &mut part,
                    &mut hasher,
                    offset,
                    policy,
                    &scope,
                    &mut ctx,
                )
                .await
                {
                    Ok(written) => written,
                    Err(error) => {
                        // Flush first, then claim the bytes: the sidecar must never
                        // describe data the disk does not have after a power loss.
                        if part.sync_best_effort() {
                            let _ = scope.store(&hasher, part.position());
                        }
                        return Err(error);
                    }
                };
                if let Some(expected_total) = total
                    && written != expected_total
                {
                    if part.sync_best_effort() {
                        let _ = scope.store(&hasher, written);
                    }
                    return Err(DownloadError::Incomplete {
                        received: written,
                        expected: Some(expected_total),
                    });
                }
                // The final chunk is on disk and the hasher now covers the whole
                // prefix. Flush and save that checkpoint before honouring a late
                // cancel, so the next call can verify and publish without
                // re-downloading.
                part.sync()?;
                scope.store(&hasher, written)?;
                // A cancellation that arrived with the final chunk must not be
                // turned into a published file: the user asked to stop, and the
                // complete partial file is published by the next call instead.
                ctx.check()?;
                if part.len() != written {
                    // Defensive: a publication would link bytes the digest does
                    // not cover. Keep the file; the next attempt re-fetches from
                    // the checkpoint.
                    return Err(DownloadError::Internal {
                        reason: "the partial file is longer than the verified bytes",
                    });
                }
                return finish(
                    policy,
                    paths,
                    Transfer {
                        part,
                        hasher,
                        size: written,
                        resumed_from: offset,
                        total,
                    },
                    expected,
                    &mut ctx,
                );
            }
        }
    }
}

/// Streams the body into the partial file, the hasher and the progress sink.
///
/// The write happens before the hash so the file length is never ahead of the
/// bytes it represents; on resume the hasher is rebuilt from exactly those
/// bytes. Cancellation is checked before every write, and every failure returns
/// with the partial file intact and flushed, and with a checkpoint no more than
/// one segment behind.
async fn stream_body(
    mut response: Response,
    part: &mut PartFile,
    hasher: &mut Sha256,
    offset: u64,
    policy: &DownloadPolicy,
    scope: &CheckpointScope<'_>,
    ctx: &mut ProgressCtx<'_>,
) -> Result<u64> {
    let total = scope.total;
    let mut written = offset;
    let mut last_report = offset;
    let mut last_disk_check = offset;
    let mut last_checkpoint = offset;
    let mut throttle = Throttle::new(policy.max_bytes_per_second);

    loop {
        ctx.check()?;
        // Cancellation is polled beside the read so a stalled connection cannot
        // hold the task card open until the read deadline expires.
        let chunk_result = tokio::select! {
            result = response.chunk() => result,
            () = wait_for_cancel(ctx.cancel) => return Err(DownloadError::Cancelled),
        };
        let chunk = match chunk_result {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(error) => {
                // A missed deadline is reported as a timeout even when bytes are
                // still missing, because the task card has to say why the
                // transfer stopped and both failures are equally resumable.
                if error.is_timeout() {
                    return Err(transport_error(&error, policy, HttpStage::Body));
                }
                if let Some(expected_total) = total
                    && written < expected_total
                {
                    return Err(DownloadError::Incomplete {
                        received: written,
                        expected: Some(expected_total),
                    });
                }
                return Err(transport_error(&error, policy, HttpStage::Body));
            }
        };
        if chunk.is_empty() {
            continue;
        }
        written = written
            .checked_add(chunk.len() as u64)
            .ok_or(DownloadError::Internal {
                reason: "the transfer length overflowed",
            })?;
        if written > policy.max_bytes {
            return Err(DownloadError::TooLarge {
                limit: policy.max_bytes,
                observed: Some(written),
            });
        }
        part.write_all(&chunk)?;
        hasher.update(&chunk);
        // Pacing happens after the write so the file length always matches the
        // bytes already accepted; a pause during the throttle leaves a clean
        // resume point instead of a half-written chunk.
        throttle.pace(chunk.len() as u64, ctx.cancel).await?;

        if written - last_report >= PROGRESS_STEP {
            ctx.report(Phase::Transferring, written, total);
            last_report = written;
        }
        // A checkpoint flushes the data before the sidecar claims it. The cost is
        // bounded by `checkpoint_bytes`, and the payoff is that a hard kill can
        // only lose a bounded tail that the next attempt re-fetches instead of
        // leaving a partial that can neither be resumed nor deleted.
        if written - last_checkpoint >= scope.segment {
            part.sync()?;
            scope.store(hasher, written)?;
            last_checkpoint = written;
        }
        if written - last_disk_check >= DISK_RECHECK_STEP {
            disk::ensure_headroom(
                part.directory(),
                total.map_or(0, |total| total.saturating_sub(written)),
                policy.disk_reserve_bytes,
            )?;
            last_disk_check = written;
        }
    }

    ctx.report(Phase::Transferring, written, total);
    Ok(written)
}

/// Waits until the user asks to stop.
///
/// The flag is re-read between short sleeps instead of being awaited, because the
/// token is a plain atomic shared with the progress callback; a wake-up primitive
/// would add a second synchronization path for no benefit at this granularity.
async fn wait_for_cancel(cancel: &CancelToken) {
    while !cancel.is_cancelled() {
        tokio::time::sleep(CANCEL_POLL_INTERVAL).await;
    }
}

/// Paces body writes so the average throughput stays under the configured cap.
///
/// The schedule is cumulative from the first byte of this response. Sleeping
/// only `target - elapsed` means a slow link (already slower than the cap) is not
/// delayed twice, while a fast one is slowed to the requested pace. The target
/// is computed with integer division into seconds and microseconds so a 32 GiB
/// transfer cannot overflow and a fractional rate stays accurate. Cancellation
/// is polled during the pause, so pausing reacts as quickly as a body read.
struct Throttle {
    /// Configured bytes per second, or `None` for an unpaced transfer.
    rate: Option<u64>,
    /// When this response's first body byte arrived.
    started: Instant,
    /// Bytes written by this response so far.
    bytes: u64,
}

impl Throttle {
    /// Starts the schedule for one response body.
    fn new(rate: Option<u64>) -> Self {
        Self {
            rate,
            started: Instant::now(),
            bytes: 0,
        }
    }

    /// Waits when the written bytes are ahead of the configured pace.
    async fn pace(&mut self, added: u64, cancel: &CancelToken) -> Result<()> {
        let Some(rate) = self.rate else {
            return Ok(());
        };
        self.bytes = self.bytes.saturating_add(added);
        let seconds = self.bytes / rate;
        let micros = (self.bytes % rate).saturating_mul(1_000_000) / rate;
        let target = Duration::from_secs(seconds).saturating_add(Duration::from_micros(micros));
        let elapsed = self.started.elapsed();
        if target > elapsed {
            let wait = target - elapsed;
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = wait_for_cancel(cancel) => return Err(DownloadError::Cancelled),
            }
        }
        Ok(())
    }
}

/// Rebuilds the hasher from the bytes already on disk.
///
/// This is the reason a resume is trustworthy: the digest covers the prefix that
/// actually exists, not a state file that claims a length. Only the checkpoint
/// prefix is hashed; bytes after it are a crash tail that will be overwritten by
/// the next range request, not trusted here.
fn rehash_prefix(
    part: &mut PartFile,
    prefix: u64,
    buffer_bytes: usize,
    hasher: &mut Sha256,
    ctx: &mut ProgressCtx<'_>,
) -> Result<()> {
    if prefix == 0 {
        return Ok(());
    }
    let path = part.path().to_path_buf();
    let map = |source| DownloadError::Io {
        path: path.clone(),
        source,
    };
    let mut buffer = vec![0_u8; buffer_bytes];
    let file = part.file_mut();
    file.seek(SeekFrom::Start(0)).map_err(map)?;
    let mut position = 0_u64;
    let mut last_report = 0_u64;
    while position < prefix {
        ctx.check()?;
        let want = (prefix - position).min(buffer_bytes as u64) as usize;
        let read = file.read(&mut buffer[..want]).map_err(map)?;
        if read == 0 {
            return Err(DownloadError::Io {
                path,
                source: std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "the partial file is shorter than its own length",
                ),
            });
        }
        hasher.update(&buffer[..read]);
        position += read as u64;
        if position - last_report >= PROGRESS_STEP {
            ctx.report(Phase::Rehashing, position, Some(prefix));
            last_report = position;
        }
    }
    // The next body byte has to follow the checkpoint, so the handle is left at
    // the prefix even when the physical file is longer.
    file.seek(SeekFrom::Start(prefix)).map_err(map)?;
    ctx.report(Phase::Rehashing, prefix, Some(prefix));
    Ok(())
}

/// Hex digest of the bytes hashed so far, without consuming the hasher.
fn digest_hex(hasher: &Sha256) -> String {
    Sha256Digest::from_bytes(hasher.clone().finalize().into()).to_hex()
}

/// Verifies a rehashed prefix against the sidecar checkpoint.
///
/// The prefix length and digest are both part of the proof: an equal-length
/// replacement of the partial file is caught here before any append or publish.
fn verify_rehashed_prefix(
    paths: &TargetPaths,
    hasher: &Sha256,
    part_len: u64,
    meta: &ResumeMeta,
) -> Result<()> {
    if part_len != meta.prefix_bytes || digest_hex(hasher) != meta.prefix_sha256 {
        return Err(DownloadError::PartialChanged {
            path: paths.part.clone(),
        });
    }
    Ok(())
}

/// Reads the checkpoint prefix and compares its length and SHA-256 with the
/// sidecar.
///
/// This is the read-only proof used by `partial_state`, by deletion and by
/// resume. A longer physical file is a crash tail and does not invalidate the
/// prefix; a shorter one cannot contain the checkpoint and is `false`. Errors are
/// returned as I/O/unsafe-target failures so the caller can keep the bytes.
fn prefix_matches(
    paths: &TargetPaths,
    physical: u64,
    meta: &ResumeMeta,
    buffer_bytes: usize,
) -> Result<bool> {
    if physical < meta.prefix_bytes {
        return Ok(false);
    }
    if meta.prefix_bytes == 0 {
        return Ok(meta.prefix_sha256 == crate::digest::sha256_hex(b""));
    }
    let mut file = fs::File::open(&paths.part).map_err(|source| DownloadError::Io {
        path: paths.part.clone(),
        source,
    })?;
    let metadata = file.metadata().map_err(|source| DownloadError::Io {
        path: paths.part.clone(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(DownloadError::UnsafeTarget {
            path: paths.part.clone(),
            reason: "the partial file is not a regular file",
        });
    }
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; buffer_bytes];
    let mut read_total = 0_u64;
    while read_total < meta.prefix_bytes {
        let want = (meta.prefix_bytes - read_total).min(buffer_bytes as u64) as usize;
        let read = file
            .read(&mut buffer[..want])
            .map_err(|source| DownloadError::Io {
                path: paths.part.clone(),
                source,
            })?;
        if read == 0 {
            return Ok(false);
        }
        read_total = read_total
            .checked_add(read as u64)
            .ok_or(DownloadError::Internal {
                reason: "the partial length overflowed while hashing",
            })?;
        hasher.update(&buffer[..read]);
    }
    Ok(digest_hex(&hasher) == meta.prefix_sha256)
}

/// Flushes, compares the optional trusted digest and publishes.
///
/// A mismatch removes the partial file: those bytes must not stay on disk where
/// a later attempt could resume them into a published image. The error carries
/// both digests so the user can compare against the vendor page.
fn finish(
    policy: &DownloadPolicy,
    paths: &TargetPaths,
    mut transfer: Transfer,
    expected: Option<&Sha256Digest>,
    ctx: &mut ProgressCtx<'_>,
) -> Result<DownloadReport> {
    let size = transfer.size;
    if transfer.part.len() != size {
        // A publication links the whole physical file, so a longer file would
        // publish bytes the digest does not cover. Keep everything; the next
        // attempt re-fetches from the checkpoint.
        return Err(DownloadError::Internal {
            reason: "the partial file is longer than the verified bytes",
        });
    }
    ctx.report(Phase::Finalizing, size, transfer.total);
    if policy.sync_before_publish {
        transfer.part.sync()?;
    }

    let digest = Sha256Digest::from_bytes(transfer.hasher.finalize().into());
    let sha256 = digest.to_hex();
    if let Some(expected_digest) = expected
        && digest != *expected_digest
    {
        drop(transfer.part);
        target::remove_partial(paths)?;
        return Err(DownloadError::DigestMismatch {
            expected: expected_digest.to_hex(),
            actual: sha256,
        });
    }

    ctx.report(Phase::Publishing, size, transfer.total);
    // The handle (and its advisory lock) has to be released before the file is
    // linked under its final name, or Windows refuses the operation.
    drop(transfer.part);
    target::publish(paths)?;

    Ok(DownloadReport {
        path: paths.file.clone(),
        size,
        sha256,
        verified: expected.is_some(),
        resumed_from: transfer.resumed_from,
        total: transfer.total,
    })
}

/// Issues one request, following redirects manually under the same policy.
///
/// `Range` and `If-Range` are carried across every hop so a redirect does not
/// silently turn a resume into a full download. No credential header is ever
/// added, and the `Location` value is only parsed, never echoed into an error.
async fn send_request(
    client: &reqwest::Client,
    source: &CheckedSource,
    policy: &DownloadPolicy,
    offset: u64,
    validators: Option<&Validators>,
) -> Result<Response> {
    let mut current = source.url.clone();
    let mut hops: u32 = 0;
    loop {
        let mut request = client
            .get(current.clone())
            .header(ACCEPT_ENCODING, "identity");
        if offset > 0 {
            request = request.header(RANGE, format!("bytes={offset}-"));
            if let Some(value) = validators.and_then(Validators::if_range) {
                request = request.header(IF_RANGE, value);
            }
        }

        let response = request
            .send()
            .await
            .map_err(|error| transport_error(&error, policy, HttpStage::Headers))?;
        let status = response.status();
        if !status.is_redirection() {
            return Ok(response);
        }
        // Only the redirect codes that keep a single GET meaningful are followed;
        // `304 Not Modified` and the unused 300/305/306 codes are answers this
        // downloader has no use for, and treating them as redirects would produce a
        // misleading message about a missing `Location`.
        if !matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            return Err(DownloadError::Http {
                stage: HttpStage::Headers,
                status: Some(status.as_u16()),
                detail: "the server used a status this downloader does not follow",
            });
        }
        if hops >= policy.max_redirects {
            return Err(DownloadError::TooManyRedirects {
                limit: policy.max_redirects,
            });
        }
        hops += 1;
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or(DownloadError::Http {
                stage: HttpStage::Headers,
                status: Some(status.as_u16()),
                detail: "the redirect carried no usable Location header",
            })?;
        current = source::check_redirect(&current, location, policy.transport, &source.host)?;
    }
}

/// Builds the header view from a response.
///
/// Header values are read as text and parsed here so the decision logic never
/// sees a raw header map; anything that does not parse is treated as absent
/// instead of as a guess.
fn response_view(response: &Response) -> ResponseView<'_> {
    let header = |name: reqwest::header::HeaderName| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
    };
    ResponseView {
        status: response.status().as_u16(),
        content_length: header(CONTENT_LENGTH).and_then(|value| value.trim().parse::<u64>().ok()),
        content_range: header(CONTENT_RANGE),
        etag: header(ETAG),
        last_modified: header(LAST_MODIFIED),
        content_encoding: header(CONTENT_ENCODING),
    }
}

/// Maps a `reqwest` failure to a policy-level error.
///
/// The `reqwest` message is never used: it embeds the request URL, and a signed
/// image link carries its permission in the query string. Only the failure
/// category and the configured deadline are reported.
fn transport_error(
    error: &reqwest::Error,
    policy: &DownloadPolicy,
    fallback: HttpStage,
) -> DownloadError {
    if error.is_timeout() {
        let stage = if error.is_connect() {
            HttpStage::Connect
        } else {
            fallback
        };
        let deadline = if matches!(stage, HttpStage::Connect) {
            policy.connect_timeout
        } else {
            policy.read_timeout
        };
        return DownloadError::Timeout {
            stage,
            millis: deadline.as_millis() as u64,
        };
    }
    if error.is_connect() {
        return DownloadError::Http {
            stage: HttpStage::Connect,
            status: None,
            detail: "the connection could not be established",
        };
    }
    if error.is_body() || error.is_decode() {
        return DownloadError::Http {
            stage: HttpStage::Body,
            status: None,
            detail: "the response body could not be read",
        };
    }
    DownloadError::Http {
        stage: fallback,
        status: None,
        detail: "the request could not be completed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Transport;

    /// A partial file that already holds the full representation is hashed and
    /// published without touching the network, so a crash just before
    /// publication does not cost another 25 GB transfer.
    ///
    /// The URL is never contacted; the test proves the shortcut happens before
    /// any request would be made.
    #[test]
    fn complete_partial_file_is_published_without_a_request() {
        let dir = test_dir("complete");
        let payload = b"taovm complete partial payload".to_vec();
        let part = dir.join("image.ipsw.part");
        fs::write(&part, &payload).expect("partial file");

        let url = "https://downloads.example.invalid/image.ipsw";
        let source = source::check_source(url, Transport::HttpsOnly).expect("source");
        let validators = Validators::from_headers(Some("\"v1\""), None);
        let meta = ResumeMeta::new(
            source.id,
            validators,
            Some(payload.len() as u64),
            payload.len() as u64,
            crate::digest::sha256_hex(&payload),
            Some(crate::policy::DEFAULT_CHECKPOINT_BYTES),
        );
        meta.store(&dir.join("image.ipsw.part.json")).expect("meta");

        let downloader = Downloader::new(DownloadPolicy::new()).expect("downloader");
        let request = DownloadRequest::new(url.to_owned(), dir.clone(), "image.ipsw".to_owned());
        let report = downloader
            .download(&request, &mut crate::NoopProgress, &CancelToken::new())
            .expect("published");

        assert_eq!(report.resumed_from, payload.len() as u64);
        assert_eq!(report.size, payload.len() as u64);
        assert!(!report.verified);
        assert_eq!(
            fs::read(dir.join("image.ipsw")).expect("published file"),
            payload
        );
        assert!(
            !part.exists(),
            "the partial file is consumed by publication"
        );
        assert!(!dir.join("image.ipsw.part.json").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A trusted digest that does not match must leave nothing behind: no
    /// published file and no partial data that a later attempt could resume.
    #[test]
    fn digest_mismatch_publishes_nothing() {
        let dir = test_dir("mismatch");
        let payload = b"not the expected bytes".to_vec();
        fs::write(dir.join("image.ipsw.part"), &payload).expect("partial file");

        let url = "https://downloads.example.invalid/image.ipsw";
        let source = source::check_source(url, Transport::HttpsOnly).expect("source");
        let meta = ResumeMeta::new(
            source.id,
            Validators::from_headers(Some("\"v1\""), None),
            Some(payload.len() as u64),
            payload.len() as u64,
            crate::digest::sha256_hex(&payload),
            Some(crate::policy::DEFAULT_CHECKPOINT_BYTES),
        );
        meta.store(&dir.join("image.ipsw.part.json")).expect("meta");

        let downloader = Downloader::new(DownloadPolicy::new()).expect("downloader");
        let request = DownloadRequest::new(url.to_owned(), dir.clone(), "image.ipsw".to_owned())
            .with_expected_sha256(
                "0000000000000000000000000000000000000000000000000000000000000000",
            );
        let error = downloader
            .download(&request, &mut crate::NoopProgress, &CancelToken::new())
            .expect_err("digest mismatch");

        assert!(matches!(error, DownloadError::DigestMismatch { .. }));
        assert_eq!(error.code(), "TAOVM_DOWNLOAD_DIGEST_MISMATCH");
        assert!(!dir.join("image.ipsw").exists());
        assert!(!dir.join("image.ipsw.part").exists());
        assert!(!dir.join("image.ipsw.part.json").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// An equal-length replacement of the partial file must never be published.
    /// The sidecar's prefix digest is the only proof that the bytes are the ones
    /// the download actually wrote; without that check the complete-partial
    /// shortcut would upload a local impostor under the image name.
    #[test]
    fn a_replaced_equal_length_partial_is_not_published() {
        let dir = test_dir("replaced-partial");
        let original = b"the original downloaded prefix".to_vec();
        let replacement = b"an equal length impostor!12345".to_vec();
        assert_eq!(original.len(), replacement.len());
        let part = dir.join("image.ipsw.part");
        fs::write(&part, &replacement).expect("replaced partial");

        let url = "https://downloads.example.invalid/image.ipsw";
        let source = source::check_source(url, Transport::HttpsOnly).expect("source");
        let meta = ResumeMeta::new(
            source.id,
            Validators::from_headers(Some("\"v1\""), None),
            Some(original.len() as u64),
            original.len() as u64,
            crate::digest::sha256_hex(&original),
            Some(crate::policy::DEFAULT_CHECKPOINT_BYTES),
        );
        meta.store(&dir.join("image.ipsw.part.json")).expect("meta");

        let downloader = Downloader::new(DownloadPolicy::new()).expect("downloader");
        let request = DownloadRequest::new(url.to_owned(), dir.clone(), "image.ipsw".to_owned());
        let error = downloader
            .download(&request, &mut crate::NoopProgress, &CancelToken::new())
            .expect_err("replaced partial refused");

        assert!(matches!(error, DownloadError::PartialChanged { .. }));
        assert_eq!(error.code(), "TAOVM_DOWNLOAD_PARTIAL_CHANGED");
        assert!(!error.is_resumable());
        assert!(!dir.join("image.ipsw").exists());
        assert_eq!(fs::read(&part).expect("partial kept"), replacement);
        assert!(dir.join("image.ipsw.part.json").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Creates an empty directory named after the test, without any shared
    /// state, so unit tests cannot observe each other's files.
    fn test_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("taovm-download-unit-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("test directory");
        dir
    }
}
