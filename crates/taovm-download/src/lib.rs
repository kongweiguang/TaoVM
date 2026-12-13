// @author kongweiguang
//!
//! Bounded, resumable HTTPS downloads for the TaoVM local image library.
//!
//! The component exists for one product rule: TaoVM does not distribute system
//! images. The user picks an official HTTPS source, the bytes are fetched
//! directly into a directory the user chose, and the local image library later
//! takes over the finished file. Nothing is proxied, mirrored or re-published.
//!
//! # What the caller gets
//!
//! A single blocking call, meant to run on a worker thread:
//!
//! ```no_run
//! use std::path::PathBuf;
//! use taovm_download::{CancelToken, DownloadPolicy, DownloadRequest, Downloader, NoopProgress};
//!
//! # fn main() -> Result<(), taovm_download::DownloadError> {
//! let downloader = Downloader::new(DownloadPolicy::new())?;
//! let request = DownloadRequest::new(
//!     "https://example.invalid/image.ipsw".to_owned(),
//!     PathBuf::from("D:\\TaoVM\\images"),
//!     "image.ipsw".to_owned(),
//! );
//! let cancel = CancelToken::new();
//! let report = downloader.download(&request, &mut NoopProgress, &cancel)?;
//! println!("{} bytes, sha256 {}", report.size, report.sha256);
//! # Ok(())
//! # }
//! ```
//!
//! # Invariants the implementation keeps
//!
//! - **HTTPS only.** [`DownloadPolicy::transport`] defaults to
//!   [`Transport::HttpsOnly`]; plain HTTP is refused before any socket is
//!   opened. The loopback exception exists so the test suite can talk to a real
//!   HTTP server on `127.0.0.1`, and it only accepts loopback literals.
//! - **No credentials, ever.** URLs carrying user information are rejected, no
//!   `Authorization` header is produced, and no error, sidecar or report ever
//!   contains a URL, its query string or a header value. Signed download links
//!   therefore cannot leak into logs or the resume state.
//! - **TLS verification is never relaxed.** The client is built from reqwest's
//!   rustls defaults; there is no code path that disables certificate or
//!   hostname checking.
//! - **Redirects are followed manually** so every hop can be re-validated
//!   against the same rules, and a hop into loopback, private, link-local or
//!   intranet address space is refused instead of being dialled.
//! - **Bounded content.** `max_bytes` is enforced from `Content-Length`, from
//!   `Content-Range` and again against the number of bytes actually written.
//! - **Optional pacing.** `max_bytes_per_second` slows the body down without
//!   changing a byte; cancellation and pause are still observed during the
//!   wait, so a limit never makes the task card unresponsive.
//! - **Byte-accurate resume.** A partial file is continued only when the server
//!   proves continuity with `206 Partial Content`, `Content-Range` and the same
//!   strong validator that was stored under `If-Range`. Anything else restarts
//!   from zero, so content that changed remotely can never be spliced together.
//! - **No overwrite.** An existing target is never replaced; publication uses a
//!   create-if-absent link and refuses when the name is already taken.
//! - **No traversal or links.** The file name is one plain path component, the
//!   target directory is walked component by component, and symlinks, junctions
//!   and other reparse points are refused on the directory, the target and the
//!   partial file.
//! - **Stoppable and resumable.** Cancelling keeps the partial file and its
//!   metadata; the next call with the same request continues where it stopped.
//!   Every bounded segment flushes the file and atomically replaces the resume
//!   metadata, so a hard kill can only leave a bounded tail. The next attempt
//!   re-fetches from the last checkpoint and overwrites that tail instead of
//!   truncating it. [`Downloader::discard_partial`] is the explicit way to throw
//!   the bytes away, and it only removes bytes whose sidecar proves they belong to
//!   the same source and whose checkpoint prefix still matches. Anything else is
//!   kept; [`Downloader::preserve_partial`] renames an unverifiable partial and
//!   its sidecar to recovery names so the user keeps the bytes and frees the file
//!   name. A missing or foreign sidecar is reported as
//!   [`DownloadError::PartialForeign`] and left untouched, so a paused download
//!   after a restart can never delete another download's data.
//! - **Product directories are reserved.** A policy can name directories the
//!   downloader must never write into; the image library reserves its data root
//!   so a temporary file can never appear next to the catalog, a machine
//!   directory or the managed store.
//!
//! # Not in scope
//!
//! No UI, no queue, no scheduling, no automatic retry loop, no mirror or catalog
//! writes, no digest-catalog trust decisions, and no `Local file:` or `file://`
//! sources. Retry policy belongs to the caller (the image library) because it
//! owns the task card the user sees.

#![forbid(unsafe_code)]

mod client;
mod digest;
mod disk;
mod error;
mod meta;
mod policy;
mod progress;
mod protocol;
mod source;
mod target;
mod transfer;

pub use error::{DownloadError, HttpStage, Result};
pub use policy::{
    DEFAULT_CHECKPOINT_BYTES, DEFAULT_MAX_BYTES, DownloadPolicy, MAX_CHECKPOINT_BYTES,
    MAX_REDIRECTS_CAP, MIN_CHECKPOINT_BYTES, Transport,
};
pub use progress::{CancelToken, FnProgress, NoopProgress, Phase, Progress, ProgressSink};
pub use transfer::{DownloadReport, DownloadRequest, Downloader, PartialState, PreservedPartial};
