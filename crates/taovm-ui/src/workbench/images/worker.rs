// @author kongweiguang

//! Shared background runner for image import and re-verification.
//!
//! Both the workbench page and the new-machine wizard need the same guarantees:
//! the file is never read on the UI thread, progress is bounded and visible, and
//! the final state is the real backend result. The worker writes its result into a
//! shared slot; the foreground loop polls the progress snapshot and applies both
//! on the entity. Polling is deliberate: it avoids depending on GPU/executor
//! internals and keeps a cancelled or closed window from blocking the worker.

use ::gpui::{AppContext as _, Context};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};
use taovm_application::{
    CancelToken, ImageImportObserver, ImageImportPhase, ImageImportProgress, ImageImportRequest,
    ImageImportResult, ImageRecord, ServiceError, WorkbenchBackend,
};

/// How often the foreground applies a progress update. Fast enough to feel live,
/// slow enough that a 25 GB hash does not schedule hundreds of frames.
const POLL_INTERVAL: Duration = Duration::from_millis(120);

/// One long-running image operation.
pub(crate) enum ImageWorkerJob {
    Import(ImageImportRequest),
    Verify {
        reference_id: i64,
        expected_sha256: Option<String>,
    },
}

/// Result of either operation, tagged so callers do not need two runners.
pub(crate) enum ImageWorkerResult {
    Imported(ImageImportResult),
    Verified(ImageRecord),
}

/// Lock-free progress snapshot shared by the worker and the view.
///
/// The image library calls the observer from its own thread between bounded
/// reads. Atomics keep that callback allocation-free; the view reads a consistent
/// pair often enough for a progress bar.
#[derive(Debug, Default)]
pub(crate) struct ImportProgressSnapshot {
    phase: AtomicU8,
    processed: AtomicU64,
    total: AtomicU64,
}

impl ImportProgressSnapshot {
    /// Fresh snapshot with no reported progress yet.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Current values. `total == 0` means the phase has no known byte total.
    pub(crate) fn snapshot(&self) -> ImageImportProgress {
        let phase = match self.phase.load(Ordering::Relaxed) {
            0 => ImageImportPhase::Inspecting,
            1 => ImageImportPhase::Hashing,
            2 => ImageImportPhase::Committing,
            _ => ImageImportPhase::Verifying,
        };
        let total = self.total.load(Ordering::Relaxed);
        ImageImportProgress {
            phase,
            processed: self.processed.load(Ordering::Relaxed),
            total: (total > 0).then_some(total),
        }
    }
}

impl ImageImportObserver for ImportProgressSnapshot {
    /// Record one observation. Called on the import worker; no locks, no I/O.
    fn observe(&self, progress: ImageImportProgress) {
        let phase = match progress.phase {
            ImageImportPhase::Inspecting => 0,
            ImageImportPhase::Hashing => 1,
            ImageImportPhase::Committing => 2,
            ImageImportPhase::Verifying => 3,
        };
        self.phase.store(phase, Ordering::Relaxed);
        self.processed.store(progress.processed, Ordering::Relaxed);
        self.total
            .store(progress.total.unwrap_or(0), Ordering::Relaxed);
    }
}

/// Run one image job in the background and report it on `T`.
///
/// `on_done` runs exactly once, with the worker's real result. If the entity is
/// dropped first, the loop stops updating and the worker still finishes; callers
/// that must not lose a commit (a wizard import) block closing until this
/// callback runs.
pub(crate) fn spawn_image_worker<T: 'static>(
    cx: &mut Context<T>,
    backend: Arc<dyn WorkbenchBackend>,
    job: ImageWorkerJob,
    cancel: CancelToken,
    tracker: Arc<ImportProgressSnapshot>,
    mut on_progress: impl FnMut(&mut T, &mut Context<T>, ImageImportProgress) + 'static,
    on_done: impl FnOnce(&mut T, &mut Context<T>, Result<ImageWorkerResult, ServiceError>) + 'static,
) {
    let slot: Arc<Mutex<Option<Result<ImageWorkerResult, ServiceError>>>> =
        Arc::new(Mutex::new(None));
    let worker_slot = slot.clone();
    let mut on_done = Some(on_done);
    cx.spawn(async move |this, cx| {
        let worker_tracker = tracker.clone();
        cx.background_spawn(async move {
            let observer: Arc<dyn ImageImportObserver> = worker_tracker;
            let result = match job {
                ImageWorkerJob::Import(request) => backend
                    .import_image(request, &cancel, observer)
                    .map(ImageWorkerResult::Imported),
                ImageWorkerJob::Verify {
                    reference_id,
                    expected_sha256,
                } => backend
                    .verify_image(reference_id, expected_sha256, &cancel, observer)
                    .map(ImageWorkerResult::Verified),
            };
            *worker_slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(result);
        })
        .detach();

        loop {
            cx.background_executor().timer(POLL_INTERVAL).await;
            let progress = tracker.snapshot();
            let finished = slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            let keep_running = this
                .update(cx, |this, cx| {
                    on_progress(this, cx, progress);
                    match finished {
                        Some(result) => {
                            if let Some(callback) = on_done.take() {
                                callback(this, cx, result);
                            }
                            false
                        }
                        None => true,
                    }
                })
                .unwrap_or(false);
            if !keep_running {
                break;
            }
        }
    })
    .detach();
}
