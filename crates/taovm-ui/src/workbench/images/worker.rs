// @author kongweiguang

//! Shared background runner for image import, re-verification and download.
//!
//! All three jobs have the same guarantees: the file is never read and no socket
//! is opened on the UI thread, progress is bounded and visible, and the final
//! state is the real backend result. The worker writes its result into a shared
//! slot; the foreground loop polls the progress snapshot and applies both on the
//! entity. Polling is deliberate: it avoids depending on GPU/executor internals
//! and keeps a cancelled or closed window from blocking the worker.
//!
//! A download has two stop paths. "暂停" sets the pause token and keeps the
//! partial file; "取消" sets the cancel token and, after the UI confirmed the
//! action, the adapter removes the partial state. Import and verification only
//! use the cancel token, so the shared task state keeps a single optional pause
//! handle rather than inventing a second task type.

use ::gpui::{AppContext as _, Context};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};
use taovm_application::{
    CancelToken, ImageDownloadObserver, ImageDownloadOutcome, ImageDownloadPhase,
    ImageDownloadProgress, ImageDownloadRequest, ImageImportObserver, ImageImportPhase,
    ImageImportProgress, ImageImportRequest, ImageImportResult, ImageRecord, ServiceError,
    WorkbenchBackend,
};

/// How often the foreground applies a progress update. Fast enough to feel live,
/// slow enough that a 25 GB hash or download does not schedule hundreds of frames.
const POLL_INTERVAL: Duration = Duration::from_millis(120);

/// One long-running image operation.
pub(crate) enum ImageWorkerJob {
    Import(ImageImportRequest),
    Verify {
        reference_id: i64,
        expected_sha256: Option<String>,
    },
    Download {
        request: ImageDownloadRequest,
        /// Keeps the partial file and returns `Paused`.
        pause: CancelToken,
        /// Stops and, because the user confirmed it, removes the partial files.
        cancel: CancelToken,
    },
}

/// Result of any operation, tagged so callers do not need several runners.
pub(crate) enum ImageWorkerResult {
    Imported(ImageImportResult),
    Verified(ImageRecord),
    Downloaded(ImageDownloadOutcome),
}

/// One UI phase shared by import and download tasks.
///
/// The two flows use different application enums; flattening them here keeps the
/// task card rendering one type. Codes are stable only inside this process, so a
/// new phase can be appended without touching persistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TaskPhase {
    ImportInspecting,
    ImportHashing,
    ImportCommitting,
    ImportVerifying,
    PreparingDownload,
    Rehashing,
    Connecting,
    Transferring,
    Finalizing,
    Publishing,
    DownloadInspecting,
    DownloadHashing,
    DownloadCommitting,
    CheckingExisting,
    Copying,
    CopyVerifying,
    CopyPublishing,
}

impl TaskPhase {
    /// Compact code stored in the lock-free snapshot.
    const fn code(self) -> u8 {
        match self {
            Self::ImportInspecting => 0,
            Self::ImportHashing => 1,
            Self::ImportCommitting => 2,
            Self::ImportVerifying => 3,
            Self::PreparingDownload => 4,
            Self::Rehashing => 5,
            Self::Connecting => 6,
            Self::Transferring => 7,
            Self::Finalizing => 8,
            Self::Publishing => 9,
            Self::DownloadInspecting => 10,
            Self::DownloadHashing => 11,
            Self::DownloadCommitting => 12,
            Self::CheckingExisting => 13,
            Self::Copying => 14,
            Self::CopyVerifying => 15,
            Self::CopyPublishing => 16,
        }
    }

    /// Decodes a snapshot code. Unknown values fall back to a truthful phase
    /// ("preparing") instead of guessing transfer progress.
    const fn from_code(code: u8) -> Self {
        match code {
            0 => Self::ImportInspecting,
            1 => Self::ImportHashing,
            2 => Self::ImportCommitting,
            3 => Self::ImportVerifying,
            5 => Self::Rehashing,
            6 => Self::Connecting,
            7 => Self::Transferring,
            8 => Self::Finalizing,
            9 => Self::Publishing,
            10 => Self::DownloadInspecting,
            11 => Self::DownloadHashing,
            12 => Self::DownloadCommitting,
            13 => Self::CheckingExisting,
            14 => Self::Copying,
            15 => Self::CopyVerifying,
            16 => Self::CopyPublishing,
            _ => Self::PreparingDownload,
        }
    }

    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::ImportInspecting => "识别镜像内容",
            Self::ImportHashing => "计算 SHA-256",
            Self::ImportCommitting => "写入镜像库",
            Self::ImportVerifying => "重新校验内容",
            Self::PreparingDownload => "准备下载",
            Self::Rehashing => "核对已有临时文件",
            Self::Connecting => "连接服务器",
            Self::Transferring => "传输数据",
            Self::Finalizing => "校验摘要",
            Self::Publishing => "发布文件",
            Self::DownloadInspecting => "识别镜像内容",
            Self::DownloadHashing => "计算 SHA-256",
            Self::DownloadCommitting => "写入镜像库",
            Self::CheckingExisting => "核对已有文件",
            Self::Copying => "复制到托管目录",
            Self::CopyVerifying => "校验托管副本",
            Self::CopyPublishing => "发布托管副本",
        }
    }
}

impl From<ImageImportPhase> for TaskPhase {
    /// Renames the import phases into the shared task vocabulary so the card
    /// does not need two render paths.
    fn from(phase: ImageImportPhase) -> Self {
        match phase {
            ImageImportPhase::Inspecting => Self::ImportInspecting,
            ImageImportPhase::Hashing => Self::ImportHashing,
            ImageImportPhase::Committing => Self::ImportCommitting,
            ImageImportPhase::Verifying => Self::ImportVerifying,
            ImageImportPhase::Copying => Self::Copying,
            ImageImportPhase::CopyVerifying => Self::CopyVerifying,
            ImageImportPhase::CopyPublishing => Self::CopyPublishing,
        }
    }
}

impl From<ImageDownloadPhase> for TaskPhase {
    /// Renames the download phases into the shared task vocabulary. `Verifying`
    /// is shown as a hash because that is the only work it denotes here.
    fn from(phase: ImageDownloadPhase) -> Self {
        match phase {
            ImageDownloadPhase::Preparing => Self::PreparingDownload,
            ImageDownloadPhase::Rehashing => Self::Rehashing,
            ImageDownloadPhase::Connecting => Self::Connecting,
            ImageDownloadPhase::Transferring => Self::Transferring,
            ImageDownloadPhase::Finalizing => Self::Finalizing,
            ImageDownloadPhase::Publishing => Self::Publishing,
            ImageDownloadPhase::CheckingExisting => Self::CheckingExisting,
            ImageDownloadPhase::Copying => Self::Copying,
            ImageDownloadPhase::CopyVerifying => Self::CopyVerifying,
            ImageDownloadPhase::CopyPublishing => Self::CopyPublishing,
            ImageDownloadPhase::Inspecting => Self::DownloadInspecting,
            ImageDownloadPhase::Hashing => Self::DownloadHashing,
            ImageDownloadPhase::Committing => Self::DownloadCommitting,
            ImageDownloadPhase::Verifying => Self::DownloadHashing,
        }
    }
}

/// One bounded observation shown by the task card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TaskProgress {
    pub phase: TaskPhase,
    pub processed: u64,
    pub total: Option<u64>,
}

impl TaskProgress {
    /// Fresh state before the first backend callback.
    pub(crate) fn new(phase: TaskPhase, processed: u64, total: Option<u64>) -> Self {
        Self {
            phase,
            processed,
            total,
        }
    }

    /// Percentage in 0..=100, or `None` when the phase has no known total.
    pub(crate) fn percent(self) -> Option<u8> {
        let total = self.total.filter(|total| *total > 0)?;
        let percent = self.processed.saturating_mul(100) / total;
        Some(u8::try_from(percent.min(100)).unwrap_or(100))
    }
}

impl Default for TaskProgress {
    /// Defaults to the import inspection phase, the state before any worker
    /// callback; a download replaces it immediately with "准备下载".
    fn default() -> Self {
        Self::new(TaskPhase::ImportInspecting, 0, None)
    }
}

/// Lock-free progress snapshot shared by the worker and the view.
///
/// The backend calls the observer from its own thread between bounded reads. Atomics
/// keep that callback allocation-free; the view reads a consistent triple often
/// enough for a progress bar.
#[derive(Debug, Default)]
pub(crate) struct TaskProgressSnapshot {
    phase: AtomicU8,
    processed: AtomicU64,
    total: AtomicU64,
}

impl TaskProgressSnapshot {
    /// Fresh snapshot with no reported progress yet.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Current values. `total == 0` means the phase has no known byte total.
    pub(crate) fn snapshot(&self) -> TaskProgress {
        let total = self.total.load(Ordering::Relaxed);
        TaskProgress {
            phase: TaskPhase::from_code(self.phase.load(Ordering::Relaxed)),
            processed: self.processed.load(Ordering::Relaxed),
            total: (total > 0).then_some(total),
        }
    }

    /// Stores one observation; no locks, no I/O.
    fn store(&self, phase: TaskPhase, processed: u64, total: Option<u64>) {
        self.phase.store(phase.code(), Ordering::Relaxed);
        self.processed.store(processed, Ordering::Relaxed);
        self.total.store(total.unwrap_or(0), Ordering::Relaxed);
    }
}

impl ImageImportObserver for TaskProgressSnapshot {
    /// Record one import observation.
    fn observe(&self, progress: ImageImportProgress) {
        self.store(progress.phase.into(), progress.processed, progress.total);
    }
}

impl ImageDownloadObserver for TaskProgressSnapshot {
    /// Record one download observation.
    fn observe(&self, progress: ImageDownloadProgress) {
        self.store(progress.phase.into(), progress.processed, progress.total);
    }
}

/// Run one image job in the background and report it on `T`.
///
/// `on_done` runs exactly once, with the worker's real result. If the entity is
/// dropped first, the loop stops updating and the worker still finishes; callers
/// that must not lose a commit (a wizard import) block closing until this
/// callback runs. `cancel` is the import/verify token; a download carries its own
/// pause and cancel tokens so both stop paths survive the job payload.
pub(crate) fn spawn_image_worker<T: 'static>(
    cx: &mut Context<T>,
    backend: Arc<dyn WorkbenchBackend>,
    job: ImageWorkerJob,
    cancel: CancelToken,
    tracker: Arc<TaskProgressSnapshot>,
    mut on_progress: impl FnMut(&mut T, &mut Context<T>, TaskProgress) + 'static,
    on_done: impl FnOnce(&mut T, &mut Context<T>, Result<ImageWorkerResult, ServiceError>) + 'static,
) {
    let slot: Arc<Mutex<Option<Result<ImageWorkerResult, ServiceError>>>> =
        Arc::new(Mutex::new(None));
    let worker_slot = slot.clone();
    let mut on_done = Some(on_done);
    cx.spawn(async move |this, cx| {
        let worker_tracker = tracker.clone();
        cx.background_spawn(async move {
            let result = match job {
                ImageWorkerJob::Import(request) => backend
                    .import_image(request, &cancel, worker_tracker)
                    .map(ImageWorkerResult::Imported),
                ImageWorkerJob::Verify {
                    reference_id,
                    expected_sha256,
                } => backend
                    .verify_image(reference_id, expected_sha256, &cancel, worker_tracker)
                    .map(ImageWorkerResult::Verified),
                ImageWorkerJob::Download {
                    request,
                    pause,
                    cancel,
                } => backend
                    .download_image(&request, &pause, &cancel, worker_tracker)
                    .map(ImageWorkerResult::Downloaded),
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
