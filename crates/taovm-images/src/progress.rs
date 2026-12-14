// @author kongweiguang
//!
//! Background-friendly progress and cancellation primitives.
//!
//! The image library is deliberately synchronous: callers run it on a worker
//! thread and receive bounded progress callbacks there. Avoiding a runtime
//! dependency keeps the crate usable from GPUI, the manager process, the CLI
//! and tests without pulling Tokio into the image layer.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::{ImageError, Result};

/// Stage of an inspection, hash or catalog write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProgressPhase {
    /// Opening the ZIP container and reading its central directory.
    OpeningArchive,
    /// Validating entry count, names and duplicates.
    ScanningEntries,
    /// Reading the selected manifest entry with a bounded buffer.
    ReadingManifest,
    /// Parsing the manifest. This phase is bounded by the manifest size limit
    /// but cannot be interrupted inside the plist parser.
    ParsingManifest,
    /// Reading ISO 9660 volume descriptors from sector 16.
    ReadingDescriptors,
    /// Walking ISO 9660 directory extents.
    ScanningDirectories,
    /// Reading one bounded metadata file (for example `/.disk/info`).
    ReadingMetadata,
    /// Streaming the whole file through SHA-256.
    Hashing,
    /// Re-hashing an existing reference for explicit verification.
    Verifying,
    /// Writing the catalog transaction.
    Committing,
}

/// One bounded progress observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    /// Current phase.
    pub phase: ProgressPhase,
    /// Units processed in this phase (bytes for reads and hashes, entries for
    /// scanning).
    pub processed: u64,
    /// Total units when known. `None` is used for phases where a total is not
    /// meaningful.
    pub total: Option<u64>,
}

impl Progress {
    /// Builds a progress value. Keeping this constructor small makes the
    /// call sites explicit about which unit they report.
    #[must_use]
    pub const fn new(phase: ProgressPhase, processed: u64, total: Option<u64>) -> Self {
        Self {
            phase,
            processed,
            total,
        }
    }
}

/// Receiver for progress observations.
///
/// Implementations should return quickly; the image worker calls this inline
/// between bounded reads. They may also cancel the shared [`CancelToken`] from
/// the callback, which is checked immediately afterwards.
pub trait ProgressSink {
    /// Handles one observation.
    fn on_progress(&mut self, progress: Progress);
}

/// No-op progress sink for callers that only need the final result.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopProgress;

impl ProgressSink for NoopProgress {
    fn on_progress(&mut self, _progress: Progress) {}
}

impl ProgressSink for () {
    fn on_progress(&mut self, _progress: Progress) {}
}

/// Adapter that lets a closure act as a [`ProgressSink`].
///
/// A dedicated wrapper is used instead of a blanket `FnMut` implementation so
/// callers cannot accidentally get two conflicting impls for the same type and
/// so the public contract stays explicit.
pub struct FnProgress<F>(pub F);

impl<F> ProgressSink for FnProgress<F>
where
    F: FnMut(Progress),
{
    fn on_progress(&mut self, progress: Progress) {
        (self.0)(progress);
    }
}

/// Thread-safe cooperative cancellation flag.
///
/// `Relaxed` ordering is sufficient: the flag is a hint checked at bounded
/// intervals, not a synchronization primitive for publishing other data. A
/// cancelled operation either observes the flag at the next check or completes
/// its current bounded read before returning.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
}

impl CancelToken {
    /// Creates a fresh, uncancelled token.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 与产品内的其它层共享同一取消标志。
    ///
    /// 为什么需要：P20c 的 Ubuntu 启动要在安装介质哈希（4 GB 级）阶段响应界面
    /// 的“停止”。应用层令牌只暴露 `Arc<AtomicBool>`，这里只能观察、不能替用户
    /// 写入，两边的语义因此保持一致。
    #[must_use]
    pub fn from_flag(flag: Arc<AtomicBool>) -> Self {
        Self { cancelled: flag }
    }

    /// Requests cancellation. Safe to call from any thread, including a
    /// progress callback on the worker itself.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    /// Reports whether cancellation was requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    /// Returns [`ImageError::Cancelled`] when cancellation was requested.
    ///
    /// This is the single place that maps the boolean to the public error so
    /// every read loop behaves consistently.
    pub fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(ImageError::Cancelled)
        } else {
            Ok(())
        }
    }
}
