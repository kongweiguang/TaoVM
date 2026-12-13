// @author kongweiguang
//!
//! Progress and cancellation primitives.
//!
//! The downloader is a blocking component that the caller runs on its own
//! worker thread (the image library already works that way). Progress is
//! therefore a plain synchronous callback, not a channel: no second runtime, no
//! `Send` requirement, and the UI can coalesce observations itself. The sink is
//! also the only supported place from which to request cancellation, which
//! keeps "pause" and "cancel" the same clearly-bounded operation.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::{DownloadError, Result};

/// Stage of a download.
///
/// The phases are ordered the way a user sees them in a task card. `Rehashing`
/// is separate because resuming a 25 GB partial first re-reads that prefix, and
/// showing it as transfer progress would misreport network activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Phase {
    /// Checking the target, existing partial state and policy before any I/O.
    Preparing,
    /// Re-reading an existing partial file to rebuild the SHA-256 state.
    Rehashing,
    /// Waiting for the response headers.
    Connecting,
    /// Writing response bytes to the partial file.
    Transferring,
    /// Flushing to disk and comparing the optional trusted digest.
    Finalizing,
    /// Publishing the partial file under its final, non-existing name.
    Publishing,
}

impl Phase {
    /// Stable lower-case name for logs and UI labels.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::Rehashing => "rehashing",
            Self::Connecting => "connecting",
            Self::Transferring => "transferring",
            Self::Finalizing => "finalizing",
            Self::Publishing => "publishing",
        }
    }
}

/// One bounded progress observation.
///
/// `processed` is the byte position reached in the final file, so a resumed
/// download starts at the length of the partial file instead of jumping back to
/// zero. `total` is only present when the server declared a complete length;
/// the UI must show a phase, not a fake percentage, when it is `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    /// Current phase.
    pub phase: Phase,
    /// Bytes represented by this phase.
    pub processed: u64,
    /// Complete size when the server declared one.
    pub total: Option<u64>,
}

impl Progress {
    /// Builds one observation. A plain constructor keeps the call sites
    /// explicit about which counter they report.
    #[must_use]
    pub const fn new(phase: Phase, processed: u64, total: Option<u64>) -> Self {
        Self {
            phase,
            processed,
            total,
        }
    }
}

/// Receiver for progress observations.
///
/// Implementations run inline in the transfer loop, so they must return
/// quickly. They may call [`CancelToken::cancel`] on the token they were given,
/// which the loop observes before the next bounded write.
pub trait ProgressSink {
    /// Handles one observation.
    fn on_progress(&mut self, progress: Progress);
}

/// No-op sink for callers that only need the final result.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopProgress;

impl ProgressSink for NoopProgress {
    /// Discards the observation; the caller only wants the final report.
    fn on_progress(&mut self, _progress: Progress) {}
}

impl ProgressSink for () {
    /// Same as [`NoopProgress`], for call sites that prefer a unit value.
    fn on_progress(&mut self, _progress: Progress) {}
}

/// Adapter that lets a closure act as a [`ProgressSink`].
///
/// A dedicated wrapper is used instead of a blanket `FnMut` implementation so
/// a caller cannot end up with two conflicting impls for one type.
pub struct FnProgress<F>(pub F);

impl<F> ProgressSink for FnProgress<F>
where
    F: FnMut(Progress),
{
    /// Forwards straight to the closure, which is where a UI coalesces updates
    /// and where a test cancels the transfer.
    fn on_progress(&mut self, progress: Progress) {
        (self.0)(progress);
    }
}

/// Thread-safe cooperative cancellation flag.
///
/// `Relaxed` ordering is sufficient: the flag is a hint checked between bounded
/// writes, not a synchronization primitive for publishing other data. A
/// cancelled transfer either sees the flag before the next write or completes
/// the write in progress, and the partial file length is then the resume point.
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

    /// Requests cancellation from any thread, including the sink callback.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    /// Reports whether cancellation was requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    /// Returns [`DownloadError::Cancelled`] when cancellation was requested.
    ///
    /// This is the single place that maps the flag to the public error so every
    /// loop in the crate stops with the same documented outcome.
    pub fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(DownloadError::Cancelled)
        } else {
            Ok(())
        }
    }
}
