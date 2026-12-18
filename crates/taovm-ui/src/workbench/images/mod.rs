// @author kongweiguang

//! Native image library page and the shared import task state.
//!
//! The page is a pure view over `ImageRecord`/`ImageUsage` values. It never keeps
//! a path handle or a catalog connection: every action goes through
//! `WorkbenchBackend` on the background executor, and progress arrives from the
//! worker snapshot. Presence is derived by the adapter's stat pass, so the view
//! never calls `std::fs` (the architecture gate enforces this too).
//!
//! Two user-facing rules are encoded here rather than in copy:
//! * A record that is missing, unreadable or unrecognized stays visible but is not
//!   selectable, and its actions explain the next step.
//! * Removing a reference is blocked while a machine binds it; the real image file
//!   is never deleted by this page.

mod worker;

use super::{
    BusyKind, RetryAction, ShownError, ToastKind, Workbench, dialog_surface, dialog_width,
};
use crate::components;
use crate::error::UiError;
use crate::model;
use ::gpui::{
    AnyElement, App, Context, ExternalPaths, IntoElement, ParentElement as _, PathPromptOptions,
    SharedString, Styled as _, Window, div, px, relative,
};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, IconName, Selectable as _, Sizable as _,
    StyledExt as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputState},
    menu::{DropdownMenu as _, PopupMenuItem},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use std::{collections::BTreeSet, sync::Arc};
use taovm_application::{
    CancelToken, DOWNLOAD_RATE_PRESETS, DownloadOnlyReason, DownloadReuseReason,
    IMAGE_DOWNLOAD_MAX_BYTES, ImageContainer, ImageDownloadOutcome, ImageDownloadRequest,
    ImageImportRequest, ImageLibraryIssue, ImageLibraryView, ImagePresence, ImageRecord,
    ImageScanResult, ImageUsage, OFFICIAL_IMAGE_SOURCES, PausedDownload, ServiceError,
    ServiceErrorCode, suggested_file_name, unix_now,
};
use taovm_domain::{
    ConfigChange, GuestFamily, GuestProfile, ImageBinding, ImageTrust, Machine, MachineId,
};
pub(crate) use worker::{
    ImageWorkerJob, ImageWorkerResult, TaskPhase, TaskProgress, TaskProgressSnapshot,
    spawn_image_worker,
};

/// Family filter on the image table. Records without a bindable family only
/// appear under `All`, so they cannot masquerade as an install medium.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum ImageFamilyFilter {
    #[default]
    All,
    Macos,
    Windows,
    Linux,
}

impl ImageFamilyFilter {
    /// Ordered segments shown in the toolbar.
    pub(super) const ALL: [Self; 4] = [Self::All, Self::Macos, Self::Windows, Self::Linux];

    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Macos => "macOS",
            Self::Windows => "Windows",
            Self::Linux => "Linux",
        }
    }

    /// 只按镜像声明的家族筛选；未识别的记录不进入具体家族分组。
    pub(super) fn matches(self, record: &ImageRecord) -> bool {
        let family = record.binding.as_ref().map(|binding| binding.family);
        match self {
            Self::All => true,
            Self::Macos => family == Some(GuestFamily::Macos),
            Self::Windows => family == Some(GuestFamily::Windows),
            Self::Linux => family == Some(GuestFamily::Linux),
        }
    }
}

/// One retryable image operation. Keeping the request payload lets "重试" repeat
/// exactly the operation that failed, including the expected digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ImageRetryJob {
    Import {
        path: String,
        expected_sha256: Option<String>,
        replace_changed: bool,
        managed_copy: bool,
    },
    Verify {
        reference_id: i64,
        expected_sha256: Option<String>,
    },
    /// A user-confirmed HTTPS download. The URL stays inside this in-memory job
    /// and is never written to preferences or the catalog.
    Download(ImageDownloadRequest),
}

impl ImageRetryJob {
    /// 任务标题区分导入、校验与下载，避免同一个进度条被误读。
    pub(super) fn label(&self) -> &'static str {
        match self {
            Self::Import { .. } => "导入镜像",
            Self::Verify { .. } => "重新校验镜像",
            Self::Download(_) => "下载镜像",
        }
    }

    /// Whether this task has the separate pause/cancel pair of a download.
    pub(crate) fn is_download(&self) -> bool {
        matches!(self, Self::Download(_))
    }

    /// Convert to a worker job. A download keeps both stop tokens; import and
    /// verification only use the shared cancel token.
    pub(crate) fn worker_job(&self, pause: CancelToken, cancel: CancelToken) -> ImageWorkerJob {
        match self {
            Self::Import {
                path,
                expected_sha256,
                replace_changed,
                managed_copy,
            } => ImageWorkerJob::Import(ImageImportRequest {
                path: path.clone(),
                expected_sha256: expected_sha256.clone(),
                replace_changed: *replace_changed,
                managed_copy: *managed_copy,
            }),
            Self::Verify {
                reference_id,
                expected_sha256,
            } => ImageWorkerJob::Verify {
                reference_id: *reference_id,
                expected_sha256: expected_sha256.clone(),
            },
            Self::Download(request) => ImageWorkerJob::Download {
                request: request.clone(),
                pause,
                cancel,
            },
        }
    }
}

/// Visible state of the single running image task.
pub(crate) struct ImageTask {
    pub job: ImageRetryJob,
    pub cancel: CancelToken,
    /// Present for a download: stops after the current bounded write and keeps
    /// the partial file. Import and verification do not have a pause path.
    pub pause: Option<CancelToken>,
    pub progress: TaskProgress,
    pub running: bool,
    pub error: Option<UiError>,
    pub summary: Option<SharedString>,
    /// A user-requested cancellation is a terminal state with a real retry
    /// action; it is not an error and must not look like a failure.
    pub cancelled: bool,
    /// A paused download keeps its partial file; the retry starts where it stopped.
    pub paused: bool,
}

impl ImageTask {
    /// 百分比；仅在总量已知时返回，避免为未知阶段画假进度条。
    pub(crate) fn percent(&self) -> Option<u8> {
        self.progress.percent()
    }

    /// Label for the retry button, or `None` when repeating the same request
    /// cannot help. A non-retryable download failure (digest mismatch, existing
    /// target, catalog import failure) must be corrected in the panel first;
    /// offering "重试" would start another multi-gigabyte transfer that fails the
    /// same way.
    pub(crate) fn retry_label(&self) -> Option<&'static str> {
        if self.running {
            return None;
        }
        if self.paused {
            return Some("继续下载");
        }
        if self.cancelled {
            return Some(if self.job.is_download() {
                "重新下载"
            } else {
                "重新导入"
            });
        }
        let error = self.error.as_ref()?;
        if self.job.is_download() && !error.retryable {
            return None;
        }
        Some("重试")
    }

    /// 用户可见的阶段描述；未知总量时只显示阶段，不画假百分比。
    pub(crate) fn phase_label(&self) -> String {
        match self.progress.percent() {
            Some(percent) => format!("{} · {percent}%", self.progress.phase.label()),
            None => self.progress.phase.label().to_owned(),
        }
    }

    /// 已处理/总量的可读文本；总量未知时只说“正在处理”。
    pub(crate) fn amount_label(&self) -> String {
        match self.progress.total {
            Some(total) if total > 0 => format!(
                "{} / {}",
                format_image_bytes(self.progress.processed),
                format_image_bytes(total)
            ),
            _ => "正在处理…".to_owned(),
        }
    }
}

/// Page state. Kept together so a page change does not drop a running task or an
/// import panel the user was filling in.
pub(super) struct ImageLibraryState {
    pub records: Vec<ImageRecord>,
    pub usage: Vec<ImageUsage>,
    /// Catalog rows that failed to decode; each may still carry a ref id for an
    /// explicit removal.
    pub issues: Vec<ImageLibraryIssue>,
    pub loading: bool,
    pub loaded: bool,
    pub error: Option<UiError>,
    pub filter: ImageFamilyFilter,
    pub panel_open: bool,
    /// Inline HTTPS download panel. It is separate from the local-import panel so
    /// a pasted URL cannot be confused with a local path.
    pub download_open: bool,
    /// Index into `DOWNLOAD_RATE_PRESETS`; 0 is unlimited.
    pub download_speed: usize,
    pub download_notice: Option<SharedString>,
    /// Automatic import for a completed IPSW. ISO and other formats ignore it.
    pub download_import: bool,
    /// Explicit managed copy before import. Only valid with `download_import`.
    pub download_managed: bool,
    /// Set by the pause-list "取消…" action. The panel asks for the same link so
    /// deletion can only happen after the sidecar proves ownership.
    pub download_delete_target: Option<(String, String)>,
    /// Explicit opt-in to copy the imported local file into the managed store.
    pub managed_copy: bool,
    /// Explicitly allow replacing a reference whose file at the same path changed.
    /// The manager still refuses while a machine binds the reference.
    pub replace_changed: bool,
    pub scanning: bool,
    pub scan: Option<ImageScanResult>,
    pub scan_error: Option<UiError>,
    pub busy: bool,
    pub task: Option<ImageTask>,
    pub notice: Option<SharedString>,
    /// Per-row technical evidence is opt-in so the default library stays scannable.
    pub details_open: BTreeSet<i64>,
    pub request_generation: u64,
}

impl Default for ImageLibraryState {
    /// Download auto-import defaults to on; every other toggle starts off. The
    /// explicit implementation exists because `derive(Default)` would make
    /// automatic import off, which is not the reviewed default.
    fn default() -> Self {
        Self {
            records: Vec::new(),
            usage: Vec::new(),
            issues: Vec::new(),
            loading: false,
            loaded: false,
            error: None,
            filter: ImageFamilyFilter::default(),
            panel_open: false,
            download_open: false,
            download_speed: 0,
            download_notice: None,
            download_import: true,
            download_managed: false,
            download_delete_target: None,
            managed_copy: false,
            replace_changed: false,
            scanning: false,
            scan: None,
            scan_error: None,
            busy: false,
            task: None,
            notice: None,
            details_open: BTreeSet::new(),
            request_generation: 0,
        }
    }
}

/// Filter the table by family and a case-insensitive query over name, version,
/// build and architecture. Path is included because users recognise folders, but
/// the query never changes what is imported.
pub(super) fn filter_images<'a>(
    records: &'a [ImageRecord],
    query: &str,
    filter: ImageFamilyFilter,
) -> Vec<&'a ImageRecord> {
    let query = query.trim().to_lowercase();
    records
        .iter()
        .filter(|record| filter.matches(record))
        .filter(|record| {
            if query.is_empty() {
                return true;
            }
            let haystack = format!(
                "{} {} {} {} {}",
                record.display_name,
                record.product_version,
                record.product_build,
                record.architecture_label(),
                record.path
            )
            .to_lowercase();
            haystack.contains(&query)
        })
        .collect()
}

/// Images the wizard may offer for a concrete guest.
///
/// Selectability requires presence and a binding; applicability additionally
/// requires the manifest-declared family and architecture. A same-family image
/// with only unknown models is therefore listed in the library but never offered.
pub(crate) fn applicable_images(records: &[ImageRecord], guest: GuestProfile) -> Vec<&ImageRecord> {
    records
        .iter()
        .filter(|record| record.is_selectable())
        .filter(|record| {
            record
                .binding
                .as_ref()
                .is_some_and(|binding| binding.supports(guest))
        })
        .collect()
}

/// Whether a wizard-held snapshot still matches a selectable library row.
///
/// The digest is compared as well as the id: a reference removed and re-imported
/// with different bytes reuses no id, but comparing both makes the invariant
/// explicit and protects a future id reuse. This is the pure half of clearing a
/// stale selection when the guest family/architecture changes.
pub(crate) fn binding_still_selectable(
    selected: &ImageBinding,
    records: &[ImageRecord],
    guest: GuestProfile,
) -> bool {
    records.iter().any(|record| {
        record.is_selectable()
            && record.binding.as_ref().is_some_and(|binding| {
                binding.reference_id == selected.reference_id
                    && binding.content_sha256 == selected.content_sha256
                    && binding.supports(guest)
            })
    })
}

/// Whether the visible file name opts into automatic import at all. The content
/// is still validated by the inspector; this only decides whether the product
/// promises import, so an ISO is reported as download-only instead of an import
/// failure after the whole transfer.
pub(crate) fn is_ipsw_file_name(name: &str) -> bool {
    name.trim().to_ascii_lowercase().ends_with(".ipsw")
}

/// Decimal size label. Image sizes are quoted in decimal GB by the plan and by
/// download pages, so a 25,595,954,706-byte IPSW reads as `25.6 GB` instead of a
/// binary unit the user cannot compare with the source page.
pub(crate) fn format_image_bytes(bytes: u64) -> String {
    if bytes >= 1_000_000_000 {
        format!("{:.1} GB", bytes as f64 / 1_000_000_000.)
    } else if bytes >= 1_000_000 {
        format!("{:.0} MB", bytes as f64 / 1_000_000.)
    } else if bytes >= 1_000 {
        format!("{:.0} KB", bytes as f64 / 1_000.)
    } else {
        format!("{bytes} B")
    }
}

/// Human trust line. "已计算", "摘要一致" and "内置参考记录" are deliberately
/// different words: a local hash proves nothing about the source, a pasted or
/// transfer-derived digest only proves that one comparison passed, and only the
/// built-in record was reviewed together with the product.
///
/// ISO rows never mention the Apple table: the two formats have separate evidence
/// chains, so an Ubuntu digest is described only as a local hash or a match with
/// a caller-supplied checksum.
///
/// When the file is not currently present, the line must not imply that the
/// current bytes are verified: the digest and source are historical facts about
/// the imported content, and the presence badge tells the user what to do next.
pub(crate) fn trust_label(record: &ImageRecord) -> String {
    let iso = record.container == ImageContainer::Iso;
    if iso && record.trust == taovm_domain::ImageTrust::ReferenceVerified {
        return if record.presence != ImagePresence::Present {
            "不适用于 ISO（内置 Apple 参考记录仅适用于 IPSW）；当前文件不可用".to_owned()
        } else {
            "不适用于 ISO（内置 Apple 参考记录仅适用于 IPSW）".to_owned()
        };
    }
    if record.presence != ImagePresence::Present {
        return match record.trust {
            taovm_domain::ImageTrust::ReferenceVerified => {
                "曾核对内置 Apple 参考记录；当前文件不可用，需重新定位或校验".to_owned()
            }
            taovm_domain::ImageTrust::VerifiedDigest if iso => {
                "导入/校验时摘要一致（非官方来源）；当前文件不可用".to_owned()
            }
            taovm_domain::ImageTrust::VerifiedDigest => {
                if record.origin_label.contains("HTTPS 下载") {
                    "下载与入库摘要一致；当前文件不可用".to_owned()
                } else if record.origin_label.contains("托管副本") {
                    "托管副本摘要一致；当前文件不可用".to_owned()
                } else {
                    "导入/校验时摘要一致；当前文件不可用".to_owned()
                }
            }
            taovm_domain::ImageTrust::Unverified if iso => {
                "已计算 SHA-256（未与官方校验值比对）；当前文件不可用".to_owned()
            }
            taovm_domain::ImageTrust::Unverified if record.builtin_reference_known => {
                "已计算 SHA-256；当前文件不可用".to_owned()
            }
            taovm_domain::ImageTrust::Unverified => {
                "未收录于内置 Apple 参考记录；当前文件不可用".to_owned()
            }
        };
    }
    match record.trust {
        taovm_domain::ImageTrust::ReferenceVerified => {
            "内置 Apple 参考记录已核对（实际摘要一致）".to_owned()
        }
        taovm_domain::ImageTrust::VerifiedDigest if iso => {
            "导入/校验时摘要一致（非官方来源）".to_owned()
        }
        taovm_domain::ImageTrust::VerifiedDigest => {
            // The expectation for a downloaded file is the digest computed while
            // the bytes were written, then re-checked during import. Calling that
            // "user-provided" would overstate it; the source is still not
            // official in either case.
            if record.origin_label.contains("HTTPS 下载") {
                "下载与入库摘要一致（非官方来源）".to_owned()
            } else if record.origin_label.contains("托管副本") {
                "托管副本摘要一致（非官方来源）".to_owned()
            } else {
                "导入/校验时摘要一致（非官方来源）".to_owned()
            }
        }
        taovm_domain::ImageTrust::Unverified if iso => {
            "已计算 SHA-256（未与官方校验值比对）".to_owned()
        }
        taovm_domain::ImageTrust::Unverified if record.builtin_reference_known => {
            "已计算 SHA-256（内置参考记录可核对，待重新校验）".to_owned()
        }
        taovm_domain::ImageTrust::Unverified => {
            "已计算 SHA-256（未收录于内置 Apple 参考记录）".to_owned()
        }
    }
}

/// Usage count for one reference from a usage list.
pub(super) fn usage_count(usage: &[ImageUsage], reference_id: i64) -> usize {
    usage
        .iter()
        .find(|entry| entry.reference_id == reference_id)
        .map(|entry| entry.machines.len())
        .unwrap_or(0)
}

/// Names of machines using a reference, joined for a compact row.
pub(super) fn usage_names(usage: &[ImageUsage], reference_id: i64) -> String {
    let Some(entry) = usage
        .iter()
        .find(|entry| entry.reference_id == reference_id)
    else {
        return String::new();
    };
    entry
        .machines
        .iter()
        .map(|machine| format!("「{}」", machine.name))
        .collect::<Vec<_>>()
        .join("、")
}

impl Workbench {
    /// Load the library and usage together. Two backend calls are issued in one
    /// background job so the badge and the rows come from the same instant.
    pub(crate) fn load_images(&mut self, cx: &mut Context<Self>) {
        self.images.request_generation = self.images.request_generation.wrapping_add(1);
        let generation = self.images.request_generation;
        self.images.loading = true;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    let library = backend.image_library()?;
                    let usage = backend.image_usage()?;
                    Ok::<_, ServiceError>((library, usage))
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.images.request_generation != generation {
                    return;
                }
                this.images.loading = false;
                this.images.loaded = true;
                match result {
                    Ok((library, usage)) => {
                        this.apply_image_library(library, usage);
                        this.images.error = None;
                    }
                    Err(error) => {
                        this.images.error = Some(error.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Replace the read model. Applied separately so a usage-only refresh cannot
    /// overwrite rows with stale ones.
    fn apply_image_library(&mut self, library: ImageLibraryView, usage: Vec<ImageUsage>) {
        self.images.records = library.images;
        self.images.usage = usage;
        self.images.issues = library.issues;
    }

    /// Reload after a mutation; keeps the toolbar query and filter.
    fn reload_images_after_task(&mut self, cx: &mut Context<Self>) {
        self.load_images(cx);
    }

    /// Start (or retry) one background job. A second job cannot start while one is
    /// running, so two workers can never race on the same catalog row from here.
    pub(super) fn start_image_task(&mut self, job: ImageRetryJob, cx: &mut Context<Self>) {
        if self.images.task.as_ref().is_some_and(|task| task.running) {
            return;
        }
        let tracker = Arc::new(TaskProgressSnapshot::new());
        let cancel = CancelToken::new();
        let pause = job.is_download().then(CancelToken::new);
        let initial_phase = if job.is_download() {
            TaskPhase::PreparingDownload
        } else {
            TaskPhase::ImportInspecting
        };
        self.images.task = Some(ImageTask {
            job: job.clone(),
            cancel: cancel.clone(),
            pause: pause.clone(),
            progress: TaskProgress::new(initial_phase, 0, None),
            running: true,
            error: None,
            summary: None,
            cancelled: false,
            paused: false,
        });
        self.images.notice = None;
        let backend = self.backend.clone();
        spawn_image_worker(
            cx,
            backend,
            job.worker_job(pause.unwrap_or_default(), cancel.clone()),
            cancel,
            tracker,
            |this, cx, progress| {
                if let Some(task) = this.images.task.as_mut() {
                    task.progress = progress;
                }
                cx.notify();
            },
            |this, cx, result| this.finish_image_task(result, cx),
        );
        cx.notify();
    }

    /// Apply the real worker result. Success is only shown here, after the
    /// catalog committed; a cancelled or failed run never renders as imported.
    fn finish_image_task(
        &mut self,
        result: Result<ImageWorkerResult, ServiceError>,
        cx: &mut Context<Self>,
    ) {
        let Some(task) = self.images.task.as_mut() else {
            return;
        };
        task.running = false;
        task.error = None;
        task.summary = None;
        task.cancelled = false;
        task.paused = false;
        let job = task.job.clone();
        let mut pause_record: Option<(ImageDownloadRequest, u64)> = None;
        let mut clear_paused = false;
        match result {
            Ok(ImageWorkerResult::Imported(result)) => {
                let record = &result.record;
                let mut summary = if result.metadata_refreshed {
                    // Re-importing an old row re-hashed the file and re-derived
                    // its facts. Saying "已导入" would suggest a new reference.
                    format!(
                        "已刷新「{}」的识别结果（内容未变）· {} · {}",
                        record.display_name,
                        record.version_label(),
                        record.architecture_label()
                    )
                } else if result.hash_computed {
                    format!(
                        "已导入「{}」· {} · {}",
                        record.display_name,
                        record.version_label(),
                        record.architecture_label()
                    )
                } else {
                    // The unchanged fast path reused the stored digest. Saying
                    // "已导入" would imply a new read that did not happen.
                    format!(
                        "已在镜像库中「{}」（内容未变，未重新计算 SHA-256）",
                        record.display_name
                    )
                };
                if result.deduplicated {
                    summary.push_str(" · 内容已存在，复用同一份记录");
                }
                if record.origin_label.contains("托管副本") {
                    summary.push_str(" · 已复制到托管目录");
                }
                if result.metadata_refreshed {
                    summary.push_str(" · 已重新核对 SHA-256");
                } else if result.hash_computed {
                    summary.push_str(" · 已计算 SHA-256");
                }
                task.summary = Some(summary.clone().into());
                self.show_toast(summary, ToastKind::Success, cx);
                self.images.panel_open = false;
                self.images.scan = None;
                // Replacement and managed copy are explicit one-shot choices; a
                // later import must opt in again instead of inheriting them.
                self.images.replace_changed = false;
                self.images.managed_copy = false;
                self.reload_images_after_task(cx);
            }
            Ok(ImageWorkerResult::Verified(record)) => {
                let summary = format!(
                    "已重新读取「{}」；SHA-256 与记录一致（{}）",
                    record.display_name,
                    trust_label(&record)
                );
                task.summary = Some(summary.clone().into());
                self.show_toast(summary, ToastKind::Success, cx);
                self.reload_images_after_task(cx);
            }
            Ok(ImageWorkerResult::Downloaded(ImageDownloadOutcome::Completed(completed))) => {
                let summary = &completed.summary;
                let import = &completed.import;
                let record = &import.record;
                let mut text = format!(
                    "已下载并入库「{}」· {} · {}",
                    record.display_name,
                    record.version_label(),
                    record.architecture_label()
                );
                // The downloader's digest check and the catalog's own streamed
                // digest are two different facts; only the first is described
                // by the user-supplied value.
                if summary.digest_verified {
                    text.push_str(" · 下载摘要与提供的值一致");
                } else {
                    text.push_str(" · 已计算 SHA-256");
                }
                if import.deduplicated {
                    text.push_str(" · 内容已存在，复用同一份记录");
                }
                if summary.managed_path.is_some() {
                    text.push_str(" · 已复制到托管目录");
                }
                task.summary = Some(text.clone().into());
                self.show_toast(text, ToastKind::Success, cx);
                self.images.download_notice =
                    Some("下载已完成并入库；可继续粘贴下一个地址，或关闭下载面板".into());
                clear_paused = true;
                self.reload_images_after_task(cx);
            }
            Ok(ImageWorkerResult::Downloaded(ImageDownloadOutcome::DownloadOnly {
                summary,
                reason,
            })) => {
                let name = model::short_file_name(&summary.path);
                let text = match reason {
                    DownloadOnlyReason::NotIpsw => format!(
                        "已下载「{name}」；非 Apple IPSW，未入库。文件保留在 {}",
                        summary.path
                    ),
                    DownloadOnlyReason::UserChosen => {
                        format!("已下载「{name}」；按你的选择仅保存文件，未入库")
                    }
                    DownloadOnlyReason::ExistingFileVerified => format!(
                        "目标文件已存在且摘要匹配，未重新下载；按设置未入库：{}",
                        summary.path
                    ),
                };
                task.summary = Some(text.clone().into());
                self.show_toast(text, ToastKind::Success, cx);
                self.images.download_notice = Some(
                    "文件已保存；非 IPSW 不会出现在镜像库。自动入库只支持 Apple IPSW。".into(),
                );
                // A verified existing target did not transfer anything, so a
                // paused partial at the same path may still exist; keep its entry
                // rather than orphaning it. A fresh download has no partial left.
                clear_paused = !matches!(reason, DownloadOnlyReason::ExistingFileVerified);
            }
            Ok(ImageWorkerResult::Downloaded(ImageDownloadOutcome::Reused {
                record: _,
                reason,
                note,
            })) => {
                // The manager owns the wording: it knows whether this was a pure
                // library reuse or an explicit managed copy of an existing file.
                task.summary = Some(note.clone().into());
                self.show_toast(note.clone(), ToastKind::Success, cx);
                self.images.download_notice = Some(note.into());
                // Library/existing-file reuse did not transfer or delete a
                // partial; keep a matching pause entry so its .part is not lost.
                clear_paused = matches!(
                    reason,
                    DownloadReuseReason::DownloadedContent | DownloadReuseReason::ManagedContent
                );
                self.reload_images_after_task(cx);
            }
            Ok(ImageWorkerResult::Downloaded(ImageDownloadOutcome::Paused { partial_bytes })) => {
                task.paused = true;
                let text = format!(
                    "已暂停；已保存 {}。继续下载会优先从断点续传，服务器不支持范围时会重新开始",
                    format_image_bytes(partial_bytes)
                );
                task.summary = Some(text.into());
                if let ImageRetryJob::Download(request) = &job {
                    pause_record = Some((request.clone(), partial_bytes));
                }
                self.show_toast("下载已暂停；临时文件保留，可继续下载", ToastKind::Info, cx);
            }
            Ok(ImageWorkerResult::Downloaded(ImageDownloadOutcome::Cancelled)) => {
                task.cancelled = true;
                task.summary = Some("已取消；未完成的临时文件已删除，未写入镜像库".into());
                clear_paused = true;
            }
            Err(error) => {
                if error.code() == ServiceErrorCode::Cancelled {
                    task.cancelled = true;
                    task.summary = Some("已取消；未写入或修改任何引用".into());
                    clear_paused = true;
                } else {
                    task.error = Some(error.into());
                }
                self.reload_images_after_task(cx);
            }
        }
        if let Some((request, bytes)) = pause_record {
            self.record_paused_download(&request, bytes, cx);
        }
        if clear_paused {
            self.clear_paused_download_for_job(&job, cx);
        }
        cx.notify();
    }

    /// Remember a paused download without the URL, so a restart can offer a
    /// continue/cancel entry while still requiring the link to be pasted again.
    fn record_paused_download(
        &mut self,
        request: &ImageDownloadRequest,
        partial_bytes: u64,
        cx: &mut Context<Self>,
    ) {
        let directory = request.directory.trim().to_owned();
        let file_name = request.file_name.trim().to_owned();
        self.preferences
            .paused_downloads
            .retain(|entry| !entry.same_target(&directory, &file_name));
        self.preferences
            .paused_downloads
            .push(PausedDownload::from_request(
                request,
                partial_bytes,
                unix_now(),
            ));
        self.preferences
            .paused_downloads
            .sort_by_key(|entry| std::cmp::Reverse(entry.updated_at));
        self.preferences.paused_downloads.truncate(16);
        self.persist_preferences(cx);
    }

    /// Remove the remembered pause for a finished/cancelled job.
    fn clear_paused_download_for_job(&mut self, job: &ImageRetryJob, cx: &mut Context<Self>) {
        if let ImageRetryJob::Download(request) = job {
            self.clear_paused_download(&request.directory, &request.file_name, cx);
        }
    }

    /// Remove one pause entry. This never deletes a file; deletion is a separate
    /// action that requires the pasted link's ownership proof.
    fn clear_paused_download(&mut self, directory: &str, file_name: &str, cx: &mut Context<Self>) {
        let before = self.preferences.paused_downloads.len();
        self.preferences
            .paused_downloads
            .retain(|entry| !entry.same_target(directory.trim(), file_name.trim()));
        if self.preferences.paused_downloads.len() != before {
            self.persist_preferences(cx);
        }
    }

    /// Request cancellation. The task keeps saying "正在取消" until the worker
    /// observes it and returns `Cancelled`; the row is not removed optimistically.
    pub(super) fn cancel_image_task(&mut self, cx: &mut Context<Self>) {
        if let Some(task) = self.images.task.as_mut()
            && task.running
        {
            task.cancel.cancel();
            task.summary = Some("正在取消；当前读取结束后停止".into());
            cx.notify();
        }
    }

    /// Request a download pause. The partial file stays on disk, and "继续下载"
    /// reuses the same request so the transfer resumes at the stored offset.
    pub(super) fn pause_image_task(&mut self, cx: &mut Context<Self>) {
        if let Some(task) = self.images.task.as_mut()
            && task.running
        {
            if let Some(pause) = &task.pause {
                pause.cancel();
                task.summary = Some("正在暂停；当前数据块写完后停止，已下载部分保留".into());
            } else {
                // Import/verification have no pause path; the generic cancel is
                // still a correct stop, but the UI never offers "暂停" for them.
                task.cancel.cancel();
                task.summary = Some("正在取消；当前读取结束后停止".into());
            }
            cx.notify();
        }
    }

    /// Open the download panel and focus the address field.
    pub(super) fn open_download_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.images.download_open = true;
        self.images.download_notice = None;
        self.images.download_delete_target = None;
        let handle = self.download_url.read(cx).focus_handle(cx).clone();
        handle.focus(window, cx);
        cx.notify();
    }

    /// Directory picker for the download target. The chosen folder is visible in
    /// the input so the user can verify it before the confirmation dialog.
    pub(super) fn pick_download_directory(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("选择下载保存文件夹".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let picked = receiver.await;
            let _ = this.update_in(cx, |this, window, cx| match picked {
                Ok(Ok(Some(paths))) => {
                    if let Some(path) = paths.first() {
                        let path = path.to_string_lossy().into_owned();
                        this.download_dir
                            .update(cx, |state, cx| state.set_value(path, window, cx));
                        if this.download_name.read(cx).value().trim().is_empty() {
                            let url = this.download_url.read(cx).value().trim().to_owned();
                            if let Some(name) = suggested_file_name(&url) {
                                this.download_name
                                    .update(cx, |state, cx| state.set_value(name, window, cx));
                            }
                        }
                        this.images.download_notice = None;
                    }
                    cx.notify();
                }
                Ok(Ok(None)) => {}
                Ok(Err(error)) => {
                    this.images.download_notice =
                        Some(format!("无法打开文件夹选择器：{error}").into());
                    cx.notify();
                }
                Err(error) => {
                    this.images.download_notice =
                        Some(format!("文件夹选择器已关闭：{error}").into());
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Read the panel, validate it, then ask for explicit confirmation.
    ///
    /// Nothing is downloaded before the dialog's "开始下载" button: opening the
    /// page, pasting a URL or choosing a folder must never contact a server.
    pub(super) fn start_download_from_panel(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.images.task.as_ref().is_some_and(|task| task.running) {
            return;
        }
        if self.images.busy {
            return;
        }
        let url = self.download_url.read(cx).value().trim().to_owned();
        let directory = self.download_dir.read(cx).value().trim().to_owned();
        let file_name = self.download_name.read(cx).value().trim().to_owned();
        let expected = self.download_expected.read(cx).value().trim().to_owned();
        let expected = (!expected.is_empty()).then_some(expected);
        let speed = DOWNLOAD_RATE_PRESETS
            .get(self.images.download_speed)
            .and_then(|preset| preset.bytes_per_second);
        let import_after = self.images.download_import;
        let managed = self.images.download_managed && import_after && is_ipsw_file_name(&file_name);
        self.images.download_delete_target = None;
        let request = ImageDownloadRequest::new(url, directory, file_name)
            .with_expected_sha256(expected)
            .with_speed_limit(speed)
            .with_import_after_download(import_after)
            .with_managed_copy(managed);
        if let Err(message) = request.validate() {
            self.images.download_notice = Some(message.into());
            cx.notify();
            return;
        }
        self.confirm_download(request, window, cx);
    }

    /// Confirmation dialog. It names the redacted source, the exact directory and
    /// the limits, and repeats that no official credential is used.
    fn confirm_download(
        &mut self,
        request: ImageDownloadRequest,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let width = dialog_width(window.bounds().size.width, 540.);
        let weak = cx.entity().downgrade();
        let source = request.redacted_source();
        let directory = request.directory.clone();
        let file_name = request.file_name.clone();
        let import_label = if !request.import_after_download {
            "仅保存文件（你已关闭自动入库）".to_owned()
        } else if !is_ipsw_file_name(&request.file_name) {
            "仅保存文件（非 Apple IPSW，暂不入库）".to_owned()
        } else if request.managed_copy {
            "自动入库（仅 Apple IPSW），并先复制到托管目录".to_owned()
        } else {
            "自动入库（仅 Apple IPSW）".to_owned()
        };
        let speed_label = DOWNLOAD_RATE_PRESETS
            .get(self.images.download_speed)
            .map_or("不限速", |preset| preset.label);
        let max_gb = IMAGE_DOWNLOAD_MAX_BYTES / (1024 * 1024 * 1024);
        window.open_dialog(cx, move |dialog, _window, cx| {
            let dialog = dialog_surface(dialog, cx);
            let weak = weak.clone();
            let request_for_confirm = request.clone();
            dialog.title("下载镜像").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .child(format!(
                                "将从 {source} 下载到「{directory}」，文件名为「{file_name}」。"
                            )),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "地址由你提供，TaoVM 不托管镜像，也不经过 TaoVM 服务器。\
                                 地址不会保存；TaoVM 不会登录，也不会保存或转发 Apple ID 等官方凭据。",
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!(
                                "只接受 HTTPS；单个镜像上限 {max_gb} GB；限速：{speed_label}；\
                                 同名文件不会被覆盖。完成后：{import_label}。\
                                 暂停会保留临时文件，取消会删除未完成的临时文件。"
                            )),
                    )
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("image-download-confirm-cancel")
                                    .secondary()
                                    .label("取消")
                                    .on_click(|_, window, cx| window.close_dialog(cx)),
                            )
                            .child(
                                Button::new("image-download-confirm-start")
                                    .primary()
                                    .label("开始下载")
                                    .on_click(move |_, window, cx| {
                                        window.close_dialog(cx);
                                        let request = request_for_confirm.clone();
                                        let _ = weak.update(cx, |this, cx| {
                                            this.images.download_notice =
                                                Some("正在准备下载…".into());
                                            this.start_image_task(
                                                ImageRetryJob::Download(request),
                                                cx,
                                            );
                                        });
                                    }),
                            ),
                    ),
            )
        });
    }

    /// Confirm a download cancellation before deleting the partial files.
    pub(super) fn open_cancel_download(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self
            .images
            .task
            .as_ref()
            .is_some_and(|task| task.running && task.job.is_download())
        {
            return;
        }
        let width = dialog_width(window.bounds().size.width, 460.);
        let weak = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let dialog = dialog_surface(dialog, cx);
            let weak = weak.clone();
            dialog.title("取消下载").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "将停止下载并删除未完成的临时文件（.part 与 .part.json）。\
                                 已发布的镜像、同名文件和下载目录中的其他文件不会被删除。",
                            ),
                    )
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("image-download-cancel-abort")
                                    .secondary()
                                    .label("继续下载")
                                    .on_click(|_, window, cx| window.close_dialog(cx)),
                            )
                            .child(
                                Button::new("image-download-cancel-confirm")
                                    .danger()
                                    .label("取消并删除临时文件")
                                    .on_click(move |_, window, cx| {
                                        window.close_dialog(cx);
                                        let _ = weak
                                            .update(cx, |this, cx| this.cancel_download_task(cx));
                                    }),
                            ),
                    ),
            )
        });
    }

    /// Stop the download and let the adapter delete the partial state.
    fn cancel_download_task(&mut self, cx: &mut Context<Self>) {
        if let Some(task) = self.images.task.as_mut()
            && task.running
            && task.job.is_download()
        {
            task.cancel.cancel();
            task.summary = Some("正在取消；停止后删除未完成的临时文件".into());
            cx.notify();
        }
    }

    /// Confirm deleting the partial state of a finished (paused/cancelled) task.
    pub(super) fn open_discard_paused_download(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(task) = self.images.task.as_ref() else {
            return;
        };
        if task.running || !task.job.is_download() {
            return;
        }
        let ImageRetryJob::Download(request) = task.job.clone() else {
            return;
        };
        let width = dialog_width(window.bounds().size.width, 460.);
        let weak = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let dialog = dialog_surface(dialog, cx);
            let weak = weak.clone();
            let request = request.clone();
            dialog.title("删除未完成的下载").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "只删除这次下载的临时文件（.part 与 .part.json）。\
                                 已发布的镜像、同名文件和下载目录中的其他文件不会被删除。",
                            ),
                    )
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("image-download-discard-abort")
                                    .secondary()
                                    .label("保留临时文件")
                                    .on_click(|_, window, cx| window.close_dialog(cx)),
                            )
                            .child(
                                Button::new("image-download-discard-confirm")
                                    .danger()
                                    .label("删除临时文件")
                                    .on_click(move |_, window, cx| {
                                        window.close_dialog(cx);
                                        let request = request.clone();
                                        let _ = weak.update(cx, |this, cx| {
                                            this.run_discard_download(request, cx)
                                        });
                                    }),
                            ),
                    ),
            )
        });
    }

    /// Background delete of the partial state after the confirmation.
    fn run_discard_download(&mut self, request: ImageDownloadRequest, cx: &mut Context<Self>) {
        if self.images.busy {
            return;
        }
        self.images.busy = true;
        let directory = request.directory.clone();
        let file_name = request.file_name.clone();
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.discard_image_download(&request) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.images.busy = false;
                match result {
                    Ok(()) => {
                        let clears_task = this.images.task.as_ref().is_some_and(|task| match &task
                            .job
                        {
                            ImageRetryJob::Download(request) => {
                                request
                                    .directory
                                    .trim()
                                    .eq_ignore_ascii_case(directory.trim())
                                    && request.file_name.trim() == file_name.trim()
                            }
                            _ => false,
                        });
                        if clears_task {
                            this.images.task = None;
                        }
                        this.images.download_delete_target = None;
                        this.clear_paused_download(&directory, &file_name, cx);
                        this.images.download_notice =
                            Some("已删除未完成的临时文件；未写入镜像库".into());
                        this.show_toast("已删除未完成的临时文件", ToastKind::Info, cx);
                    }
                    Err(error) => {
                        this.images.download_notice = Some(error.message().to_owned().into());
                        this.images.error = Some(error.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Prefill the download panel from a remembered pause. The URL field is
    /// deliberately cleared: TaoVM never stored it, and both continue and delete
    /// require the user to paste the same link again so ownership can be proven.
    fn prefill_paused_download(
        &mut self,
        entry: &PausedDownload,
        delete: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.images.download_open = true;
        self.images.panel_open = false;
        self.images.download_delete_target =
            delete.then(|| (entry.directory.clone(), entry.file_name.clone()));
        self.images.download_import = entry.import_after_download;
        self.images.download_managed = entry.managed_copy;
        self.download_dir.update(cx, |state, cx| {
            state.set_value(entry.directory.clone(), window, cx)
        });
        self.download_name.update(cx, |state, cx| {
            state.set_value(entry.file_name.clone(), window, cx)
        });
        self.download_expected.update(cx, |state, cx| {
            state.set_value(
                entry.expected_sha256.clone().unwrap_or_default(),
                window,
                cx,
            )
        });
        self.download_url
            .update(cx, |state, cx| state.set_value("", window, cx));
        let notice = if delete {
            format!(
                "为证明临时文件归属，请重新粘贴原来生成「{}」的同一 HTTPS 链接，然后点“核对并删除临时文件”。TaoVM 不会删除无法证明归属的 .part。",
                entry.file_name
            )
        } else {
            format!(
                "TaoVM 不保存下载地址；请重新粘贴原来生成「{}」的同一 HTTPS 链接，然后点“开始下载”。临时文件会在核对归属后续传。",
                entry.file_name
            )
        };
        self.images.download_notice = Some(notice.into());
        let handle = self.download_url.read(cx).focus_handle(cx).clone();
        handle.focus(window, cx);
        cx.notify();
    }

    /// Open the panel to continue a remembered pause. The user must paste the
    /// original link; the transfer then checks the sidecar before resuming.
    pub(super) fn resume_paused_download(
        &mut self,
        entry: PausedDownload,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.prefill_paused_download(&entry, false, window, cx);
    }

    /// Open the panel to cancel a remembered pause. Deleting the partial is a
    /// second step after the pasted link proves ownership.
    pub(super) fn cancel_paused_download(
        &mut self,
        entry: PausedDownload,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.prefill_paused_download(&entry, true, window, cx);
    }

    /// Check the pasted link against the partial sidecar before offering deletion.
    ///
    /// A foreign or unreadable sidecar is reported and left untouched; the pause
    /// record is only removed when there is no partial file at all.
    pub(super) fn prepare_discard_from_panel(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.images.task.as_ref().is_some_and(|task| task.running) || self.images.busy {
            return;
        }
        let Some((directory, file_name)) = self.images.download_delete_target.clone() else {
            return;
        };
        let visible_directory = self.download_dir.read(cx).value().trim().to_owned();
        let visible_name = self.download_name.read(cx).value().trim().to_owned();
        if !visible_directory.eq_ignore_ascii_case(&directory) || visible_name != file_name {
            self.images.download_notice = Some(
                "目录或文件名与暂停记录不一致；请恢复原值后再核对删除，TaoVM 不会猜测目标".into(),
            );
            cx.notify();
            return;
        }
        let url = self.download_url.read(cx).value().trim().to_owned();
        let request = ImageDownloadRequest::new(url, directory.clone(), file_name.clone());
        if let Err(message) = request.validate() {
            self.images.download_notice = Some(message.into());
            cx.notify();
            return;
        }
        let backend = self.backend.clone();
        let dialog_request = request.clone();
        self.images.busy = true;
        cx.spawn_in(window, async move |this, cx| {
            let status = cx
                .background_spawn(async move { backend.image_download_status(&request) })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.images.busy = false;
                match status {
                    Ok(None) => {
                        this.images.download_delete_target = None;
                        this.clear_paused_download(&directory, &file_name, cx);
                        this.images.download_notice = Some(
                            "没有找到可删除的临时文件；已移除暂停记录，未删除任何文件".into(),
                        );
                    }
                    Ok(Some(state))
                        if state.partial_bytes > 0
                            && state.belongs_to_source
                            && state.prefix_intact =>
                    {
                        this.open_ownership_discard_confirm(
                            dialog_request.clone(),
                            state.partial_bytes,
                            window,
                            cx,
                        );
                    }
                    Ok(Some(state)) if state.belongs_to_source && !state.prefix_intact => {
                        // Ownership is proven but the bytes no longer match the
                        // checkpoint. Nothing may be deleted or truncated; offer
                        // the explicit "keep it and save it aside" action.
                        this.open_preserve_confirm(dialog_request.clone(), window, cx);
                    }
                    Ok(Some(_)) => {
                        this.images.download_notice = Some(
                            "该地址与现有临时文件不匹配，不能删除；TaoVM 不会删除无法证明归属的 .part。请粘贴原来生成该临时文件的地址。"
                                .into(),
                        );
                    }
                    Err(error) => {
                        this.images.download_notice = Some(error.message().to_owned().into());
                        this.images.error = Some(error.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Show the final confirmation for a proven partial deletion.
    fn open_ownership_discard_confirm(
        &mut self,
        request: ImageDownloadRequest,
        partial_bytes: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let width = dialog_width(window.bounds().size.width, 460.);
        let weak = cx.entity().downgrade();
        let name = request.file_name.clone();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let dialog = dialog_surface(dialog, cx);
            let weak = weak.clone();
            let request = request.clone();
            dialog.title("删除未完成的下载").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!(
                                "重新粘贴的地址与「{name}」的临时文件归属一致（已保存 {}）。\
                                 只删除 .part 与 .part.json；已发布的镜像、同名文件和其他文件不会被删除。",
                                format_image_bytes(partial_bytes)
                            )),
                    )
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("paused-download-discard-cancel")
                                    .secondary()
                                    .label("保留临时文件")
                                    .on_click(|_, window, cx| window.close_dialog(cx)),
                            )
                            .child(
                                Button::new("paused-download-discard-confirm")
                                    .danger()
                                    .label("删除临时文件")
                                    .on_click(move |_, window, cx| {
                                        window.close_dialog(cx);
                                        let request = request.clone();
                                        let _ = weak.update(cx, |this, cx| {
                                            this.run_discard_download(request, cx)
                                        });
                                    }),
                            ),
                    ),
            )
        });
    }

    /// Confirm moving an unverifiable partial aside instead of deleting it.
    ///
    /// This is the only action offered for bytes whose prefix no longer matches
    /// the checkpoint: they are never deleted or truncated, and the user keeps
    /// them under a recovery name while the original file name becomes free.
    fn open_preserve_confirm(
        &mut self,
        request: ImageDownloadRequest,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let width = dialog_width(window.bounds().size.width, 480.);
        let weak = cx.entity().downgrade();
        let name = request.file_name.clone();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let dialog = dialog_surface(dialog, cx);
            let weak = weak.clone();
            let request = request.clone();
            dialog.title("保留未完成的下载").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!(
                                "「{name}」的临时文件无法通过检查点校验，TaoVM 不会删除、截断或发布它。\
                                 可以把它与 .part.json 一起另存为 .recovered 名称，腾出原文件名；\
                                 不覆盖任何已有文件。",
                            )),
                    )
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("paused-download-preserve-cancel")
                                    .secondary()
                                    .label("保留在原处")
                                    .on_click(|_, window, cx| window.close_dialog(cx)),
                            )
                            .child(
                                Button::new("paused-download-preserve-confirm")
                                    .primary()
                                    .label("保留并另存")
                                    .on_click(move |_, window, cx| {
                                        window.close_dialog(cx);
                                        let request = request.clone();
                                        let _ = weak.update(cx, |this, cx| {
                                            this.run_preserve_download(request, cx)
                                        });
                                    }),
                            ),
                    ),
            )
        });
    }

    /// Keep the task's request for a preserve action opened from the error card.
    pub(super) fn open_preserve_task_download(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(task) = self.images.task.as_ref() else {
            return;
        };
        if task.running {
            return;
        }
        let ImageRetryJob::Download(request) = task.job.clone() else {
            return;
        };
        self.open_preserve_confirm(request, window, cx);
    }

    /// Background preserve after the confirmation.
    fn run_preserve_download(&mut self, request: ImageDownloadRequest, cx: &mut Context<Self>) {
        if self.images.busy {
            return;
        }
        self.images.busy = true;
        let directory = request.directory.clone();
        let file_name = request.file_name.clone();
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.preserve_image_download(&request) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.images.busy = false;
                match result {
                    Ok(Some(preserved)) => {
                        let kept = preserved
                            .part_path
                            .clone()
                            .unwrap_or_else(|| "（仅元数据）".to_owned());
                        this.clear_paused_download(&directory, &file_name, cx);
                        this.images.download_delete_target = None;
                        this.images.task = None;
                        this.images.download_notice = Some(
                            format!("已保留并另存为 {kept}；未删除或截断任何内容，原文件名已释放")
                                .into(),
                        );
                        this.show_toast("已保留临时文件并另存", ToastKind::Success, cx);
                    }
                    Ok(None) => {
                        this.clear_paused_download(&directory, &file_name, cx);
                        this.images.download_notice =
                            Some("没有找到可保留的临时文件；未删除任何文件".into());
                    }
                    Err(error) => {
                        this.images.download_notice = Some(error.message().to_owned().into());
                        this.images.error = Some(error.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn retry_image_task(&mut self, cx: &mut Context<Self>) {
        let Some(task) = self.images.task.as_ref() else {
            return;
        };
        if task.running {
            return;
        }
        let job = task.job.clone();
        self.start_image_task(job, cx);
    }

    /// Dismiss a finished task card; a running task cannot be dismissed silently.
    pub(super) fn dismiss_image_task(&mut self, cx: &mut Context<Self>) {
        if self.images.task.as_ref().is_some_and(|task| task.running) {
            return;
        }
        self.images.task = None;
        cx.notify();
    }

    /// Open the inline rebind panel for the selected machine and ensure the
    /// catalog is loaded. The panel is the reachable way to release an in-use
    /// reference without deleting the machine.
    pub(super) fn open_image_rebind(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        self.image_rebind_open = true;
        self.load_images(cx);
        cx.notify();
    }

    /// Close the rebind panel without changing the binding.
    pub(super) fn close_image_rebind(&mut self, cx: &mut Context<Self>) {
        self.image_rebind_open = false;
        cx.notify();
    }

    /// Apply a stopped-only image change (Some) or clear the binding (None).
    ///
    /// The manager re-validates a new snapshot under the catalog write lock and
    /// the domain rejects an active machine. A failure leaves the old binding and
    /// shows the structured reason; success refreshes usage so the old reference
    /// becomes removable.
    fn apply_machine_image_change(
        &mut self,
        machine_id: MachineId,
        expected_revision: u64,
        image: Option<ImageBinding>,
        success: String,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() {
            return;
        }
        self.busy = Some(BusyKind::Mutation);
        self.error = None;
        let backend = self.backend.clone();
        let changes = vec![ConfigChange::image(image)];
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    backend.update_config(machine_id, expected_revision, changes)
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                match result {
                    Ok(updated) => {
                        this.invalidate_list_requests();
                        this.replace_machine(updated.machine);
                        this.image_rebind_open = false;
                        this.error = None;
                        this.show_toast(success, ToastKind::Success, cx);
                        this.load_images(cx);
                    }
                    Err(error) => {
                        this.error = Some(ShownError {
                            error: error.into(),
                            retry: Some(RetryAction::ReloadMachines),
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Select a new install image from the loaded library.
    pub(super) fn choose_machine_image(
        &mut self,
        machine_id: MachineId,
        expected_revision: u64,
        binding: ImageBinding,
        cx: &mut Context<Self>,
    ) {
        let name = binding.display_name.clone();
        self.apply_machine_image_change(
            machine_id,
            expected_revision,
            Some(binding),
            format!("安装镜像已更换为「{name}」"),
            cx,
        );
    }

    /// Confirm clearing the binding. The catalog reference and file stay intact.
    pub(super) fn confirm_clear_machine_image(
        &mut self,
        machine_id: MachineId,
        expected_revision: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let width = dialog_width(window.bounds().size.width, 460.);
        let weak = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let dialog = dialog_surface(dialog, cx);
            let weak = weak.clone();
            dialog.title("移除安装镜像绑定").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "只清除这台虚拟机的安装镜像绑定，不删除镜像库引用或真实文件。\
                                 之后可在镜像库中移除不再使用的引用。",
                            ),
                    )
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("machine-image-clear-cancel")
                                    .secondary()
                                    .label("取消")
                                    .on_click(|_, window, cx| window.close_dialog(cx)),
                            )
                            .child(
                                Button::new("machine-image-clear-confirm")
                                    .danger()
                                    .label("移除绑定")
                                    .on_click(move |_, window, cx| {
                                        window.close_dialog(cx);
                                        let _ = weak.update(cx, |this, cx| {
                                            this.apply_machine_image_change(
                                                machine_id,
                                                expected_revision,
                                                None,
                                                "已移除安装镜像绑定；文件与库引用保留".to_owned(),
                                                cx,
                                            )
                                        });
                                    }),
                            ),
                    ),
            )
        });
    }

    /// Inline rebind panel rendered on the overview. It only lists images that
    /// are present, decodable and compatible with this machine's guest.
    pub(super) fn render_image_rebind_panel(
        &self,
        machine: &Machine,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let applicable = applicable_images(&self.images.records, machine.spec().guest);
        let active = machine.state().is_active();
        let busy = self.busy.is_some();
        let mut rows = v_flex().w_full().gap_2();
        if self.images.loading && !self.images.loaded {
            rows = rows.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().muted_foreground)
                    .child("正在读取镜像库…"),
            );
        } else if let Some(error) = &self.images.error {
            rows = rows.child(render_image_error(cx, error, false));
        } else if applicable.is_empty() {
            rows = rows.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().muted_foreground)
                    .child(format!(
                        "镜像库没有适用于 {} 的可用镜像。先在镜像库导入或重新定位后再更换。",
                        machine.spec().guest
                    )),
            );
        } else {
            for record in applicable {
                let Some(binding) = record.binding.clone() else {
                    continue;
                };
                let same = machine.spec().image.as_ref().is_some_and(|current| {
                    current.reference_id == binding.reference_id
                        && current.content_sha256 == binding.content_sha256
                });
                let machine_id = machine.id();
                let revision = machine.revision();
                let binding_for_click = binding.clone();
                rows = rows.child(
                    h_flex()
                        .w_full()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .p_2()
                        .rounded(px(7.))
                        .bg(cx.theme().muted)
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w(px(200.))
                                .gap_0p5()
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .font_medium()
                                        .truncate()
                                        .child(record.display_name.clone()),
                                )
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(format!(
                                            "{} · {} · {} · {}{}",
                                            record.version_label(),
                                            record.architecture_label(),
                                            format_image_bytes(record.size_bytes),
                                            trust_label(record),
                                            record
                                                .boot_label()
                                                .map(|boot| format!(" · {boot} 启动"))
                                                .unwrap_or_default()
                                        )),
                                ),
                        )
                        .child(
                            Button::new(format!("machine-image-use-{}", record.reference_id))
                                .small()
                                .compact()
                                .selected(same)
                                .label(if same { "当前" } else { "使用此镜像" })
                                .disabled(same || busy || active)
                                .when(active, |this| {
                                    this.tooltip("运行中不能更换安装镜像；先正常关机")
                                })
                                .on_click(cx.listener(move |this, _, _window, cx| {
                                    this.choose_machine_image(
                                        machine_id,
                                        revision,
                                        binding_for_click.clone(),
                                        cx,
                                    )
                                })),
                        ),
                );
            }
        }

        components::card(cx).child(
            v_flex()
                .p_4()
                .gap_3()
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            v_flex()
                                .gap_0p5()
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CONTROL))
                                        .font_semibold()
                                        .child("更换安装镜像"),
                                )
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(
                                            "只在关机状态可换；更换后旧引用不再被这台虚拟机占用。",
                                        ),
                                ),
                        )
                        .child(
                            h_flex()
                                .gap_1()
                                .child(
                                    Button::new("overview-image-rebind-refresh")
                                        .ghost()
                                        .small()
                                        .label("刷新")
                                        .disabled(self.images.loading)
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.load_images(cx)
                                        })),
                                )
                                .child(
                                    Button::new("overview-image-rebind-close")
                                        .ghost()
                                        .small()
                                        .label("收起")
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.close_image_rebind(cx)
                                        })),
                                ),
                        ),
                )
                .when(active, |this| {
                    this.child(components::notice_panel(
                        cx,
                        "运行中不能更换",
                        "请先正常关机；本次不会修改当前配置。",
                    ))
                })
                .child(rows),
        )
        .into_any_element()
    }

    /// File picker for the import panel. The picked path is written into the
    /// visible input so the user can confirm or edit it before starting.
    pub(super) fn pick_image_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择 IPSW 或 ISO 安装镜像".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let picked = receiver.await;
            let _ = this.update_in(cx, |this, window, cx| match picked {
                Ok(Ok(Some(paths))) => {
                    if let Some(path) = paths.first() {
                        let path = path.to_string_lossy().into_owned();
                        this.image_path
                            .update(cx, |state, cx| state.set_value(path, window, cx));
                        // The previous file's expected digest does not describe
                        // this file; clear it before the user starts the import.
                        this.image_expected
                            .update(cx, |state, cx| state.set_value("", window, cx));
                        this.images.panel_open = true;
                        this.images.scan = None;
                        this.images.scan_error = None;
                        this.images.notice =
                            Some("已选择文件；点击“开始导入”读取内容并计算 SHA-256".into());
                    }
                    cx.notify();
                }
                Ok(Ok(None)) => {}
                Ok(Err(error)) => {
                    this.images.notice = Some(format!("无法打开文件选择器：{error}").into());
                    cx.notify();
                }
                Err(error) => {
                    this.images.notice = Some(format!("文件选择器已关闭：{error}").into());
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Directory picker then non-recursive scan. The scan itself runs in the
    /// background; only candidate names and sizes come back.
    pub(super) fn pick_image_directory(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("选择包含 IPSW 或 ISO 的文件夹（只扫描这一层）".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let picked = receiver.await;
            let _ = this.update_in(cx, |this, _window, cx| match picked {
                Ok(Ok(Some(paths))) => {
                    if let Some(path) = paths.first() {
                        this.scan_image_directory(path.to_string_lossy().into_owned(), cx);
                    }
                }
                Ok(Ok(None)) => {}
                Ok(Err(error)) => {
                    this.images.scan_error = Some(UiError::new(
                        "TAOVM_IMAGE_PICKER",
                        format!("无法打开文件夹选择器：{error}"),
                        Some("也可以粘贴绝对路径后使用文件夹扫描"),
                    ));
                    cx.notify();
                }
                Err(error) => {
                    this.images.scan_error = Some(UiError::new(
                        "TAOVM_IMAGE_PICKER",
                        format!("文件夹选择器已关闭：{error}"),
                        None::<String>,
                    ));
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Scan one explicit directory. Non-recursive by contract; the adapter filters
    /// `.ipsw`/`.iso` candidates and never hashes them.
    pub(super) fn scan_image_directory(&mut self, directory: String, cx: &mut Context<Self>) {
        if directory.trim().is_empty() {
            self.images.scan_error = Some(UiError::new(
                "TAOVM_IMAGE_SCAN",
                "先填写要扫描的文件夹",
                Some("只扫描这一层，不递归"),
            ));
            cx.notify();
            return;
        }
        self.images.scanning = true;
        self.images.scan_error = None;
        self.images.scan = None;
        self.images.panel_open = true;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.scan_image_directory(&directory) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.images.scanning = false;
                match result {
                    Ok(scan) => this.images.scan = Some(scan),
                    Err(error) => this.images.scan_error = Some(error.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Start an import for a path from the panel, a scan row or a dropped file.
    pub(super) fn import_image_path(
        &mut self,
        path: String,
        expected_sha256: Option<String>,
        replace_changed: bool,
        cx: &mut Context<Self>,
    ) {
        if path.trim().is_empty() {
            self.images.scan_error = Some(UiError::new(
                "TAOVM_IMAGE_PATH",
                "先填写或选择镜像文件",
                Some("支持 Apple IPSW、Ubuntu ISO 与 Windows 11 ISO；文件不会被复制或修改"),
            ));
            cx.notify();
            return;
        }
        if self.images.task.as_ref().is_some_and(|task| task.running) {
            return;
        }
        self.start_image_task(
            ImageRetryJob::Import {
                path,
                expected_sha256,
                replace_changed,
                managed_copy: self.images.managed_copy,
            },
            cx,
        );
    }

    /// Read the visible panel inputs and start the import.
    pub(super) fn import_image_from_panel(&mut self, cx: &mut Context<Self>) {
        let path = self.image_path.read(cx).value().trim().to_owned();
        let expected = self.image_expected.read(cx).value().trim().to_owned();
        let expected = (!expected.is_empty()).then_some(expected);
        self.import_image_path(path, expected, self.images.replace_changed, cx);
    }

    /// Dropped OS files become imports. A directory is not silently scanned: the
    /// hint tells the user which explicit folder action to use.
    pub(super) fn on_image_drop(
        &mut self,
        paths: &ExternalPaths,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let dropped = paths
            .paths()
            .iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let Some(first) = dropped.first() else {
            return;
        };
        self.images.panel_open = true;
        self.image_path
            .update(cx, |state, cx| state.set_value(first.clone(), window, cx));
        // A dropped file is imported without an expected digest; clear a value
        // left from a previous file so the visible panel matches the action.
        self.image_expected
            .update(cx, |state, cx| state.set_value("", window, cx));
        if dropped.len() > 1 {
            self.images.notice = Some(
                format!(
                    "一次只导入一个文件；已选择「{}」，其余 {} 个未处理",
                    model::short_file_name(first),
                    dropped.len() - 1
                )
                .into(),
            );
        } else {
            self.images.notice = Some(
                format!(
                    "已拖入「{}」；确认文件名与选项后点“开始导入”，不会自动读取",
                    model::short_file_name(first)
                )
                .into(),
            );
        }
        cx.notify();
    }

    /// Open the explicit re-hash confirmation. The whole file is read again, so
    /// the cost is stated before the action, not after it.
    pub(super) fn open_verify_image(
        &mut self,
        record: ImageRecord,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let width = dialog_width(window.bounds().size.width, 460.);
        let reference_id = record.reference_id;
        let name = record.display_name.clone();
        let size = format_image_bytes(record.size_bytes);
        let expected = cx.new(|cx| {
            InputState::new(window, cx).placeholder("可选：粘贴官方或发布方提供的 64 位 SHA-256")
        });
        let expected_for_confirm = expected.clone();
        let weak = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let dialog = dialog_surface(dialog, cx);
            let weak = weak.clone();
            let expected_for_button = expected_for_confirm.clone();
            dialog.title("重新校验镜像").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!(
                                "将重新读取「{name}」（{size}）并计算 SHA-256；不会修改文件。\
                                 留空时按镜像类型核对：IPSW 与内置 Apple 参考记录比对，命中才升级；\
                                 ISO 不使用 Apple 记录，只保留本地摘要。填写期望摘要则同时核对\
                                 提供的值，匹配只记录为“摘要一致”（不是官方来源）。不一致会报告并保持原记录。"
                            )),
                    )
                    .child(Input::new(&expected_for_confirm).small().w_full())
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("image-verify-cancel")
                                    .secondary()
                                    .label("取消")
                                    .on_click(|_, window, cx| window.close_dialog(cx)),
                            )
                            .child(
                                Button::new("image-verify-start")
                                    .primary()
                                    .label("重新计算")
                                    .on_click(move |_, window, cx| {
                                        let value =
                                            expected_for_button.read(cx).value().trim().to_owned();
                                        let expected = (!value.is_empty()).then_some(value);
                                        window.close_dialog(cx);
                                        let _ = weak.update(cx, |this, cx| {
                                            this.start_image_task(
                                                ImageRetryJob::Verify {
                                                    reference_id,
                                                    expected_sha256: expected,
                                                },
                                                cx,
                                            );
                                        });
                                    }),
                            ),
                    ),
            )
        });
    }

    /// Relocate a missing reference through the OS picker. Identity matching is
    /// enforced by the adapter, so this cannot silently point at a different file.
    pub(super) fn relocate_image(
        &mut self,
        record: ImageRecord,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.images.busy {
            return;
        }
        let reference_id = record.reference_id;
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择移动后的镜像文件".into()),
        });
        self.images.busy = true;
        cx.spawn_in(window, async move |this, cx| {
            let picked = receiver.await;
            let _ = this.update_in(cx, |this, _window, cx| {
                this.images.busy = false;
                match picked {
                    Ok(Ok(Some(paths))) => {
                        let Some(path) = paths.first() else {
                            cx.notify();
                            return;
                        };
                        let path = path.to_string_lossy().into_owned();
                        this.run_relocate(reference_id, path, cx);
                    }
                    Ok(Ok(None)) => {
                        this.images.notice = Some("已取消重新定位；引用保持缺失状态".into());
                        cx.notify();
                    }
                    Ok(Err(error)) => {
                        this.images.notice = Some(format!("无法打开文件选择器：{error}").into());
                        cx.notify();
                    }
                    Err(error) => {
                        this.images.notice = Some(format!("文件选择器已关闭：{error}").into());
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    /// Background relocate. Success only comes from the adapter's identity check.
    fn run_relocate(&mut self, reference_id: i64, path: String, cx: &mut Context<Self>) {
        self.images.busy = true;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.relocate_image(reference_id, &path) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.images.busy = false;
                match result {
                    Ok(record) => {
                        this.show_toast(
                            format!("已重新定位「{}」；未重新计算哈希", record.display_name),
                            ToastKind::Success,
                            cx,
                        );
                        this.images.notice = None;
                        this.load_images(cx);
                    }
                    Err(error) => {
                        this.images.notice = Some(error.message().to_owned().into());
                        this.images.error = Some(error.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Confirm removal. The dialog lists the machines so the guard is visible
    /// before the user clicks, not only after the backend refuses.
    pub(super) fn open_remove_image(
        &mut self,
        record: ImageRecord,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let width = dialog_width(window.bounds().size.width, 480.);
        let reference_id = record.reference_id;
        let name = record.display_name.clone();
        let machines = usage_names(&self.images.usage, reference_id);
        let in_use = !machines.is_empty();
        let weak = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let dialog = dialog_surface(dialog, cx);
            let weak = weak.clone();
            let body = if in_use {
                format!(
                    "「{name}」正被 {machines} 使用。仍在使用的引用不能移除；\
                     请先在对应虚拟机的概览中“更换镜像…”或“移除绑定…”，\
                     不需要删除虚拟机。原文件不会被删除。"
                )
            } else {
                format!(
                    "将从镜像库移除「{name}」的引用。原文件不会被删除或修改；\
                     之后可以重新导入同一文件。"
                )
            };
            let mut actions = h_flex().justify_end().gap_2().child(
                Button::new("image-remove-cancel")
                    .secondary()
                    .label(if in_use { "关闭" } else { "取消" })
                    .on_click(|_, window, cx| window.close_dialog(cx)),
            );
            if !in_use {
                actions = actions.child(
                    Button::new("image-remove-confirm")
                        .danger()
                        .label("移除引用")
                        .on_click(move |_, window, cx| {
                            window.close_dialog(cx);
                            let _ =
                                weak.update(cx, |this, cx| this.run_remove_image(reference_id, cx));
                        }),
                );
            }
            dialog.title("移除镜像引用").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child(body),
                    )
                    .child(actions),
            )
        });
    }

    /// Remove a catalog row that cannot be decoded. The row is identified by id,
    /// not by a reconstructed record, because decoding it is exactly what failed.
    pub(super) fn open_remove_broken_reference(
        &mut self,
        reference_id: i64,
        message: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let width = dialog_width(window.bounds().size.width, 480.);
        let weak = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let dialog = dialog_surface(dialog, cx);
            let weak = weak.clone();
            dialog.title("移除损坏的镜像引用").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!(
                                "镜像引用 {reference_id} 无法解码：{message}\n\
                                 移除只删除镜像库中的这条损坏记录，不删除或修改任何真实文件。"
                            )),
                    )
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("image-issue-cancel")
                                    .secondary()
                                    .label("取消")
                                    .on_click(|_, window, cx| window.close_dialog(cx)),
                            )
                            .child(
                                Button::new("image-issue-confirm")
                                    .danger()
                                    .label("移除引用")
                                    .on_click(move |_, window, cx| {
                                        window.close_dialog(cx);
                                        let _ = weak.update(cx, |this, cx| {
                                            this.run_remove_image(reference_id, cx)
                                        });
                                    }),
                            ),
                    ),
            )
        });
    }

    /// Background remove. Usage is re-read by the adapter in the same call.
    fn run_remove_image(&mut self, reference_id: i64, cx: &mut Context<Self>) {
        if self.images.busy {
            return;
        }
        self.images.busy = true;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.remove_image(reference_id) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.images.busy = false;
                match result {
                    Ok(()) => {
                        this.show_toast("已移除引用；原文件仍在原位置", ToastKind::Success, cx);
                        this.images.notice = None;
                        this.load_images(cx);
                    }
                    Err(error) => {
                        this.images.error = Some(error.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Open the reviewed official download pages. Only https pages from the
    /// platform vendor/发行版 are listed; TaoVM does not download in this phase.
    pub(super) fn open_official_sources(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let width = dialog_width(window.bounds().size.width, 560.);
        window.open_dialog(cx, move |dialog, _window, cx| {
            let dialog = dialog_surface(dialog, cx);
            let mut body = v_flex().gap_2();
            for source in OFFICIAL_IMAGE_SOURCES {
                body = body.child(
                    components::card(cx).child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .p_3()
                            .child(
                                v_flex()
                                    .min_w_0()
                                    .gap_0p5()
                                    .child(
                                        div()
                                            .text_size(px(components::TEXT_CAPTION))
                                            .font_semibold()
                                            .child(source.label),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(components::TEXT_CAPTION))
                                            .text_color(cx.theme().muted_foreground)
                                            .child(source.note),
                                    ),
                            )
                            .child(
                                Button::new(format!("image-official-{}", source.family.as_str()))
                                    .secondary()
                                    .small()
                                    .label("打开官方页面")
                                    .on_click(move |_, _window, cx| {
                                        cx.open_url(source.url);
                                    }),
                            ),
                    ),
                );
            }
            dialog.title("获取系统镜像").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "只打开系统提供方的官方页面。TaoVM 不提供镜像站或第三方链接，\
                                 也不会代登录或保存 Apple ID 等官方凭据；可在官网自行登录取得直链，\
                                 或在镜像库“下载镜像”面板粘贴 HTTPS 地址。",
                            ),
                    )
                    .child(body)
                    .child(
                        h_flex().justify_end().child(
                            Button::new("image-official-close")
                                .secondary()
                                .label("关闭")
                                .on_click(|_, window, cx| window.close_dialog(cx)),
                        ),
                    ),
            )
        });
    }

    /// Remembered pauses from previous sessions. The card explains that no URL is
    /// stored and that both actions need the same link pasted again.
    fn render_paused_downloads(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut rows = v_flex().w_full().gap_2();
        for (index, entry) in self.preferences.paused_downloads.iter().enumerate() {
            let resume = entry.clone();
            let cancel = entry.clone();
            rows = rows.child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .p_2()
                    .rounded(px(7.))
                    .bg(cx.theme().muted)
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w(px(220.))
                            .gap_0p5()
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .font_medium()
                                    .truncate()
                                    .child(entry.file_name.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .text_color(cx.theme().muted_foreground)
                                    .truncate()
                                    .child(entry.directory.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!(
                                        "已保存 {} · 下载地址未保存{}{}",
                                        format_image_bytes(entry.partial_bytes),
                                        if entry.expected_sha256.is_some() {
                                            " · 已保存期望摘要"
                                        } else {
                                            ""
                                        },
                                        if entry.import_after_download {
                                            " · 自动入库"
                                        } else {
                                            " · 仅保存"
                                        }
                                    )),
                            ),
                    )
                    .child(
                        h_flex()
                            .flex_wrap()
                            .gap_1()
                            .child(
                                Button::new(format!("paused-download-resume-{index}"))
                                    .secondary()
                                    .small()
                                    .label("继续…")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.resume_paused_download(resume.clone(), window, cx)
                                    })),
                            )
                            .child(
                                Button::new(format!("paused-download-cancel-{index}"))
                                    .ghost()
                                    .small()
                                    .label("取消…")
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.cancel_paused_download(cancel.clone(), window, cx)
                                    })),
                            ),
                    ),
            );
        }
        components::card(cx)
            .child(
                v_flex()
                    .p_3()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .font_semibold()
                            .child(format!(
                                "未完成的下载（{}）",
                                self.preferences.paused_downloads.len()
                            )),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "TaoVM 不保存下载地址；继续或取消都需要重新粘贴同一链接。\
                                 取消只会在核对临时文件归属后删除 .part，无法证明归属的文件不会被删除。",
                            ),
                    )
                    .child(rows),
            )
            .into_any_element()
    }

    /// Full page. Narrow windows get the same card rows with wrapping actions; the
    /// table has no fixed pixel width, so it cannot clip horizontally.
    pub(super) fn render_images_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let query = self.image_search.read(cx).value().trim().to_owned();
        let visible = filter_images(&self.images.records, &query, self.images.filter);
        let backend = self.backend.clone();

        let mut toolbar = h_flex().w_full().flex_wrap().items_center().gap_2();
        toolbar =
            toolbar
                .child(Input::new(&self.image_search).small().w(px(220.)))
                .child(h_flex().flex_wrap().gap_1().children(
                    ImageFamilyFilter::ALL.into_iter().map(|filter| {
                        Button::new(format!("image-filter-{}", filter.label()))
                            .small()
                            .compact()
                            .selected(self.images.filter == filter)
                            .label(filter.label())
                            .on_click(cx.listener(move |this, _, _window, cx| {
                                this.images.filter = filter;
                                cx.notify();
                            }))
                    }),
                ))
                .child(div().flex_1())
                .child(
                    Button::new("images-import")
                        .primary()
                        .small()
                        .icon(IconName::Plus)
                        .label("导入镜像")
                        .disabled(self.images.busy)
                        .when(self.images.busy, |this| {
                            this.tooltip("正在移除或重新定位镜像引用，请稍候")
                        })
                        .on_click(cx.listener(|this, _, window, cx| {
                            let opening = !this.images.panel_open;
                            this.images.panel_open = opening;
                            this.images.scan_error = None;
                            if opening {
                                // A digest copied for a previous file must not
                                // silently apply to the next import. The task
                                // keeps its own copy for retry; the visible field
                                // starts clean.
                                this.image_expected
                                    .update(cx, |state, cx| state.set_value("", window, cx));
                            }
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("images-download")
                        .secondary()
                        .small()
                        .icon(IconName::ArrowDown)
                        .label("下载镜像")
                        .on_click(cx.listener(|this, _, window, cx| {
                            let opening = !this.images.download_open;
                            if opening {
                                this.open_download_panel(window, cx);
                            } else {
                                this.images.download_open = false;
                                this.images.download_delete_target = None;
                                cx.notify();
                            }
                        })),
                )
                .child(
                    Button::new("images-official")
                        .secondary()
                        .small()
                        .icon(IconName::ExternalLink)
                        .label("获取系统镜像")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.open_official_sources(window, cx)
                        })),
                )
                .child(
                    Button::new("images-refresh")
                        .secondary()
                        .small()
                        .icon(IconName::RefreshCw)
                        .label("刷新")
                        .disabled(self.images.loading)
                        .when(self.images.loading, |this| {
                            this.tooltip("正在重新读取镜像库与使用关系")
                        })
                        .on_click(cx.listener(|this, _, _window, cx| this.load_images(cx))),
                );

        let mut page = v_flex()
            .w_full()
            .gap_4()
            .child(toolbar)
            .on_drop(cx.listener(|this, paths: &ExternalPaths, window, cx| {
                this.on_image_drop(paths, window, cx)
            }));

        if self.images.panel_open {
            page = page.child(self.render_import_panel(cx));
        }
        if self.images.download_open {
            page = page.child(self.render_download_panel(cx));
        }
        if let Some(task) = &self.images.task {
            page = page.child(self.render_image_task(task, cx));
        }
        if !self.preferences.paused_downloads.is_empty() {
            page = page.child(self.render_paused_downloads(cx));
        }
        if let Some(error) = &self.images.error {
            page = page.child(render_image_error(cx, error, true));
        }
        if let Some(notice) = &self.images.notice {
            page = page.child(components::notice_panel(cx, "镜像库提示", notice.clone()));
        }
        if !self.images.issues.is_empty() {
            page = page.child(self.render_image_issues(cx));
        }
        if self.images.loading && !self.images.loaded {
            page = page.child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .p_4()
                    .child(
                        Icon::new(IconName::Loader)
                            .size(px(14.))
                            .text_color(cx.theme().muted_foreground),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child("正在读取镜像库…"),
                    ),
            );
        } else if visible.is_empty() && self.images.error.is_none() {
            let (title, body) = if self.images.records.is_empty() {
                (
                    "镜像库为空",
                    "导入本地 IPSW/ISO，或通过 HTTPS 下载；默认引用原文件，不会移动或删除源文件。",
                )
            } else {
                (
                    "没有匹配的镜像",
                    "清除搜索或切换系统筛选；镜像仍保留在库中。",
                )
            };
            page = page.child(components::empty_state(
                cx,
                IconName::GalleryVerticalEnd,
                title,
                body,
                None,
            ));
        } else {
            let mut list = v_flex().w_full().gap_2();
            for record in visible {
                list = list.child(self.render_image_row(record, cx));
            }
            page = page.child(
                v_flex()
                    .w_full()
                    .gap_2()
                    .child(
                        h_flex().justify_between().child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child(format!("{} 个镜像引用", self.images.records.len())),
                        ),
                    )
                    .child(list),
            );
        }

        let _ = backend;
        page.into_any_element()
    }

    /// Broken catalog rows stay visible with the exact ref id. Healthy rows are
    /// rendered normally; removing a broken row only deletes the catalog record.
    fn render_image_issues(&self, cx: &mut Context<Self>) -> AnyElement {
        let task_running = image_task_running(&self.images.task);
        let mut rows = v_flex().w_full().gap_2();
        for issue in &self.images.issues {
            let reference_id = issue.reference_id;
            let message = issue.message.clone();
            let weak = cx.entity().downgrade();
            rows = rows.child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .p_2()
                    .rounded(px(7.))
                    .bg(cx.theme().muted)
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w(px(200.))
                            .gap_0p5()
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .text_color(cx.theme().danger)
                                    .child(message.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .text_color(cx.theme().muted_foreground)
                                    .child("健康记录不受影响；修复前不要按文件名重建。"),
                            ),
                    )
                    .when_some(reference_id, |this, id| {
                        this.child(
                            Button::new(format!("image-issue-remove-{id}"))
                                .secondary()
                                .small()
                                .label("移除损坏引用…")
                                .disabled(self.images.busy || task_running)
                                .on_click(move |_, window, cx| {
                                    let _ = weak.update(cx, |this, cx| {
                                        this.open_remove_broken_reference(
                                            id,
                                            message.clone(),
                                            window,
                                            cx,
                                        )
                                    });
                                }),
                        )
                    }),
            );
        }
        components::card(cx)
            .child(
                v_flex()
                    .p_3()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .font_semibold()
                            .child(format!(
                                "无法解码的镜像引用（{}）",
                                self.images.issues.len()
                            )),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child("这些行不会被当作可用镜像；可逐条移除库记录，真实文件保留。"),
                    )
                    .child(rows),
            )
            .into_any_element()
    }

    /// Import panel. It is inline, not modal, so a long hash keeps the toolbar and
    /// the task card usable. The path stays visible after import for reference.
    fn render_import_panel(&self, cx: &mut Context<Self>) -> AnyElement {
        let running = self.images.task.as_ref().is_some_and(|task| task.running);
        let mut body =
            v_flex()
                .w_full()
                .gap_3()
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .font_semibold()
                        .child("导入本地镜像"),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(
                            "按内容识别 IPSW/ISO 的系统、版本与架构，并计算 SHA-256；默认引用原文件。",
                        ),
                )
                .child(
                    v_flex()
                        .gap_1()
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .font_medium()
                                .child("镜像文件或文件夹"),
                        )
                        .child(
                            h_flex()
                                .flex_wrap()
                                .gap_2()
                                .child(Input::new(&self.image_path).small().w(px(360.)))
                                .child(
                                    Button::new("images-pick-file")
                                        .secondary()
                                        .small()
                                        .icon(IconName::FolderOpen)
                                        .label("选择文件…")
                                        .disabled(running)
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.pick_image_file(window, cx)
                                        })),
                                )
                                .child(
                                    Button::new("images-scan-dir")
                                        .secondary()
                                        .small()
                                        .icon(IconName::Folder)
                                        .label("选择文件夹…")
                                        .disabled(running)
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.pick_image_directory(window, cx)
                                        })),
                                )
                                .child(
                                    Button::new("images-scan-typed")
                                        .ghost()
                                        .small()
                                        .label("扫描已填路径")
                                        .tooltip("把输入框当作文件夹，只扫描这一层")
                                        .disabled(running)
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            let directory =
                                                this.image_path.read(cx).value().trim().to_owned();
                                            this.scan_image_directory(directory, cx);
                                        })),
                                ),
                        ),
                )
                .child(
                    v_flex()
                        .gap_1()
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .font_medium()
                                .child("期望的 SHA-256（可选）"),
                        )
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child(
                                    "内置 Apple 参考记录会与实际摘要自动比对；填写期望摘要只核对\
                                     用户提供的值，不代表官方来源。留空时仍计算本地 SHA-256，\
                                     未命中内置记录则明确标记为未核对。",
                                ),
                        )
                        .child(Input::new(&self.image_expected).small().w(px(520.))),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(
                            Button::new("images-replace-changed")
                                .small()
                                .compact()
                                .selected(self.images.replace_changed)
                                .label("替换同一路径的旧引用")
                                .disabled(running)
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.images.replace_changed = !this.images.replace_changed;
                                    cx.notify();
                                })),
                        )
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child(
                                    "仅在原路径文件内容已变化时生效，会重新计算 SHA-256；\
                                     被虚拟机使用的引用不会被替换。",
                                ),
                        ),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(
                            Button::new("images-managed-copy")
                                .small()
                                .compact()
                                .selected(self.images.managed_copy)
                                .label("复制到托管目录（可选）")
                                .disabled(running)
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.images.managed_copy = !this.images.managed_copy;
                                    cx.notify();
                                })),
                        )
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child(
                                    "复制到数据根下的托管目录后再引用；原文件保留。\
                                     内容相同会复用已有副本，不覆盖；大文件会显示复制进度并可取消。",
                                ),
                        ),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .gap_2()
                        .child(
                            Button::new("images-start-import")
                                .primary()
                                .small()
                                .label(if running {
                                    "正在导入…"
                                } else {
                                    "开始导入"
                                })
                                .disabled(running || self.images.busy)
                                .when(self.images.busy && !running, |this| {
                                    this.tooltip("正在移除或重新定位镜像引用，请稍候")
                                })
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.import_image_from_panel(cx)
                                })),
                        )
                        .child(
                            Button::new("images-close-panel")
                                .ghost()
                                .small()
                                .label("收起")
                                .disabled(running)
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.images.panel_open = false;
                                    cx.notify();
                                })),
                        )
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child("也可把 IPSW 或 ISO 文件直接拖到本页"),
                        ),
                );

        if self.images.scanning {
            body = body.child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .child(
                        Icon::new(IconName::Loader)
                            .size(px(13.))
                            .text_color(cx.theme().muted_foreground),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child("正在扫描文件夹（只读取这一层的文件名与大小）…"),
                    ),
            );
        }
        if let Some(error) = &self.images.scan_error {
            body = body.child(render_image_error(cx, error, false));
        }
        if let Some(scan) = &self.images.scan {
            let mut rows = v_flex().w_full().gap_1();
            for candidate in &scan.candidates {
                let path = candidate.path.clone();
                rows = rows.child(
                    h_flex()
                        .w_full()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .p_2()
                        .rounded(px(7.))
                        .bg(cx.theme().muted)
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w(px(180.))
                                .gap_0p5()
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .font_medium()
                                        .truncate()
                                        .child(candidate.display_name.clone()),
                                )
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(format_image_bytes(candidate.size_bytes)),
                                ),
                        )
                        .child(
                            Button::new(format!("image-scan-import-{}", candidate.display_name))
                                .secondary()
                                .small()
                                .label("导入")
                                .disabled(running)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.image_path.update(cx, |state, cx| {
                                        state.set_value(path.clone(), window, cx)
                                    });
                                    this.image_expected
                                        .update(cx, |state, cx| state.set_value("", window, cx));
                                    this.import_image_path(path.clone(), None, false, cx)
                                })),
                        ),
                );
            }
            if scan.candidates.is_empty() {
                rows = rows.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child("这个文件夹（这一层）没有 .ipsw 或 .iso 文件。"),
                );
            }
            if scan.truncated {
                rows = rows.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().warning)
                        .child("文件过多，只列出前 64 个；请换一个更具体的文件夹。"),
                );
            }
            body = body.child(
                v_flex()
                    .w_full()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .font_medium()
                            .child(format!("扫描结果 · {}", scan.directory)),
                    )
                    .child(rows),
            );
        }

        components::card(cx)
            .child(v_flex().p_4().gap_3().child(body))
            .into_any_element()
    }

    /// Inline HTTPS download panel.
    ///
    /// The copy separates three facts the table must not blur: the address is
    /// user input, the official pages remain the only reviewed source entries,
    /// and TaoVM never attaches an account credential. Fields are full width and
    /// the actions wrap, so every control stays reachable in a narrow window.
    fn render_download_panel(&self, cx: &mut Context<Self>) -> AnyElement {
        let running = self.images.task.as_ref().is_some_and(|task| task.running);
        let preset_index = self.images.download_speed;
        let speed_label = DOWNLOAD_RATE_PRESETS
            .get(preset_index)
            .map_or("不限速", |preset| preset.label);
        let max_gb = IMAGE_DOWNLOAD_MAX_BYTES / (1024 * 1024 * 1024);
        let file_name = self.download_name.read(cx).value().trim().to_owned();
        let ipsw = is_ipsw_file_name(&file_name);
        let import_on = self.images.download_import;
        let managed_on = self.images.download_managed && import_on && ipsw;
        let delete_mode = self.images.download_delete_target.is_some();
        let field_label = |text: &'static str| {
            div()
                .text_size(px(components::TEXT_CAPTION))
                .font_medium()
                .child(text)
        };
        let hint = |text: String| {
            div()
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child(text)
        };

        let mut body = v_flex()
            .w_full()
            .gap_3()
            .child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .font_semibold()
                    .child("从 HTTPS 地址下载"),
            )
            .child(hint(
                "粘贴系统提供方页面上的 HTTPS 直链。TaoVM 直接下载到你选择的文件夹，\
                 不托管镜像、不经过 TaoVM 服务器；地址只保留在本次任务中，不写入设置或镜像库。\
                 官方页面仍需自行登录，TaoVM 不保存、不转发 Apple ID 等官方凭据。"
                    .to_owned(),
            ))
            .child(
                v_flex()
                    .w_full()
                    .gap_1()
                    .child(field_label("HTTPS 地址"))
                    .child(Input::new(&self.download_url).small().w_full()),
            )
            .child(
                v_flex()
                    .w_full()
                    .gap_1()
                    .child(field_label("保存文件夹"))
                    .child(
                        h_flex()
                            .w_full()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(220.))
                                    .child(Input::new(&self.download_dir).small().w_full()),
                            )
                            .child(
                                Button::new("images-download-pick-dir")
                                    .secondary()
                                    .small()
                                    .icon(IconName::FolderOpen)
                                    .label("选择文件夹…")
                                    .disabled(running)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.pick_download_directory(window, cx)
                                    })),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .gap_3()
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w(px(220.))
                            .gap_1()
                            .child(field_label("文件名"))
                            .child(Input::new(&self.download_name).small().w_full()),
                    )
                    .child(
                        v_flex().gap_1().child(field_label("限速")).child(
                            h_flex().flex_wrap().gap_1().children(
                                DOWNLOAD_RATE_PRESETS
                                    .iter()
                                    .enumerate()
                                    .map(|(index, preset)| {
                                        Button::new(format!("image-download-speed-{index}"))
                                            .small()
                                            .compact()
                                            .selected(preset_index == index)
                                            .label(preset.label)
                                            .disabled(running)
                                            .on_click(cx.listener(move |this, _, _window, cx| {
                                                this.images.download_speed = index;
                                                cx.notify();
                                            }))
                                    }),
                            ),
                        ),
                    ),
            )
            .child(
                v_flex()
                    .w_full()
                    .gap_1()
                    .child(field_label("期望的 SHA-256（可选）"))
                    .child(Input::new(&self.download_expected).small().w_full())
                    .child(hint(
                        "填写后，下载摘要不一致会拒绝入库并删除临时文件；留空仍计算本地摘要。\
                         它只核对你的值，不代表官方来源。"
                            .to_owned(),
                    )),
            )
            .child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        Button::new("images-download-import-toggle")
                            .small()
                            .compact()
                            .selected(import_on && ipsw)
                            .label(if ipsw {
                                "下载后自动入库（仅 IPSW）"
                            } else {
                                "非 IPSW：仅保存文件"
                            })
                            .disabled(running || !ipsw)
                            .tooltip("ISO 等非 IPSW 只保存文件，不入库；入库前会重新校验摘要")
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.images.download_import = !this.images.download_import;
                                if !this.images.download_import {
                                    this.images.download_managed = false;
                                }
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("images-download-managed-toggle")
                            .small()
                            .compact()
                            .selected(managed_on)
                            .label("复制到托管目录（可选）")
                            .disabled(running || !import_on || !ipsw)
                            .when(!ipsw, |this| {
                                this.tooltip("只有 Apple IPSW 支持自动入库与托管复制")
                            })
                            .when(ipsw && !import_on, |this| {
                                this.tooltip("先开启自动入库；仅下载不会复制")
                            })
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.images.download_managed = !this.images.download_managed;
                                cx.notify();
                            })),
                    )
                    .child(hint(
                        "自动入库仅支持 Apple IPSW；ISO 等格式只保存文件，不会出现在镜像库。\
                         托管复制需要入库；内容相同会复用现有副本，不覆盖。"
                            .to_owned(),
                    )),
            )
            .child(hint(format!(
                "单文件上限 {max_gb} GB；同名文件不会被覆盖；同一地址与文件名会尝试从断点继续，\
                 服务器不支持范围时会从零重新开始。当前限速：{speed_label}。"
            )))
            .child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        Button::new("images-download-start")
                            .primary()
                            .small()
                            .label(if running {
                                "任务进行中…"
                            } else {
                                "开始下载…"
                            })
                            .disabled(running || self.images.busy)
                            .when(running, |this| this.tooltip("先在任务卡暂停或取消当前下载"))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.start_download_from_panel(window, cx)
                            })),
                    )
                    .child(
                        Button::new("images-download-close")
                            .ghost()
                            .small()
                            .label("收起")
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.images.download_open = false;
                                this.images.download_delete_target = None;
                                cx.notify();
                            })),
                    )
                    .child(hint(
                        "本地导入、拖拽和文件夹扫描仍在“导入镜像”面板；两者使用同一镜像库。"
                            .to_owned(),
                    )),
            );

        if delete_mode {
            body = body.child(
                v_flex()
                    .w_full()
                    .gap_2()
                    .p_3()
                    .rounded(px(8.))
                    .bg(cx.theme().warning.alpha(0.08))
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .font_medium()
                            .text_color(cx.theme().warning)
                            .child("正在处理暂停的下载"),
                    )
                    .child(hint(
                        "TaoVM 不保存地址。请重新粘贴原来生成该临时文件的同一 HTTPS 链接，\
                         先核对归属；只有核对通过后才会删除 .part 与 .part.json。"
                            .to_owned(),
                    ))
                    .child(
                        Button::new("images-download-check-delete")
                            .secondary()
                            .small()
                            .label("核对并删除临时文件…")
                            .disabled(running || self.images.busy)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.prepare_discard_from_panel(window, cx)
                            })),
                    ),
            );
        }

        if let Some(notice) = &self.images.download_notice {
            body = body.child(components::notice_panel(cx, "下载提示", notice.clone()));
        }

        components::card(cx)
            .child(v_flex().p_4().gap_3().child(body))
            .into_any_element()
    }

    /// Task card with real phase/progress, a cancel action while running, and a
    /// retry action only after a real failure.
    fn render_image_task(&self, task: &ImageTask, cx: &mut Context<Self>) -> AnyElement {
        let percent = task.progress.percent();
        let running = task.running;
        let failed = task.error.is_some();
        let cancelled = task.cancelled;
        let paused = task.paused;
        let is_download = task.job.is_download();
        // Pausing only stops the network body. Once the verified file is being
        // finalized, published or imported, the only meaningful stop is cancel;
        // showing an ineffective pause button there would lie about the effect.
        let pause_available = is_download
            && matches!(
                task.progress.phase,
                TaskPhase::PreparingDownload
                    | TaskPhase::Rehashing
                    | TaskPhase::Connecting
                    | TaskPhase::Transferring
            );
        let retry_label = task.retry_label();
        let mut card = components::card(cx).child(
            v_flex()
                .p_4()
                .gap_2()
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            h_flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    Icon::new(if running {
                                        IconName::Loader
                                    } else if failed {
                                        IconName::CircleAlert
                                    } else if paused {
                                        IconName::Pause
                                    } else if cancelled {
                                        IconName::CircleX
                                    } else {
                                        IconName::CircleCheck
                                    })
                                    .size(px(15.))
                                    .text_color(if running {
                                        cx.theme().ring
                                    } else if failed {
                                        cx.theme().danger
                                    } else if paused {
                                        cx.theme().warning
                                    } else if cancelled {
                                        cx.theme().muted_foreground
                                    } else {
                                        cx.theme().success
                                    }),
                                )
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .font_semibold()
                                        .child(task.job.label()),
                                )
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(task.phase_label()),
                                ),
                        )
                        .child(
                            h_flex()
                                .flex_wrap()
                                .gap_2()
                                .when(running && is_download && pause_available, |this| {
                                    this.child(
                                        Button::new("image-task-pause")
                                            .secondary()
                                            .small()
                                            .label("暂停")
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.pause_image_task(cx)
                                            })),
                                    )
                                })
                                .when(running && is_download, |this| {
                                    this.child(
                                        Button::new("image-task-cancel-download")
                                            .secondary()
                                            .small()
                                            .label("取消…")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.open_cancel_download(window, cx)
                                            })),
                                    )
                                })
                                .when(running && !is_download, |this| {
                                    this.child(
                                        Button::new("image-task-cancel")
                                            .secondary()
                                            .small()
                                            .label("取消")
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.cancel_image_task(cx)
                                            })),
                                    )
                                })
                                .when(!running, |this| {
                                    this.child(
                                        Button::new("image-task-dismiss")
                                            .ghost()
                                            .small()
                                            .label("关闭")
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.dismiss_image_task(cx)
                                            })),
                                    )
                                })
                                .when_some(retry_label, |this, label| {
                                    this.child(
                                        Button::new("image-task-retry")
                                            .secondary()
                                            .small()
                                            .label(label)
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.retry_image_task(cx)
                                            })),
                                    )
                                })
                                .when(!running && is_download && paused, |this| {
                                    this.child(
                                        Button::new("image-task-discard")
                                            .ghost()
                                            .small()
                                            .label("删除临时文件…")
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.open_discard_paused_download(window, cx)
                                            })),
                                    )
                                })
                                // A failed download whose partial cannot be verified
                                // gets the preserve action instead of a retry: the
                                // bytes are kept and only the name is freed.
                                .when(
                                    !running
                                        && is_download
                                        && task.error.as_ref().is_some_and(|error| {
                                            error.code.as_ref()
                                                == "TAOVM_APP_IMAGE_PARTIAL_UNUSABLE"
                                        }),
                                    |this| {
                                        this.child(
                                            Button::new("image-task-preserve")
                                                .secondary()
                                                .small()
                                                .label("保留并另存…")
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    this.open_preserve_task_download(window, cx)
                                                })),
                                        )
                                    },
                                ),
                        ),
                )
                .when_some(percent, |this, percent| {
                    this.child(
                        div()
                            .w_full()
                            .h(px(4.))
                            .rounded(px(2.))
                            .bg(cx.theme().muted)
                            .child(
                                div()
                                    .h_full()
                                    .rounded(px(2.))
                                    .bg(cx.theme().ring)
                                    .w(relative(f32::from(percent) / 100.)),
                            ),
                    )
                })
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child(task.amount_label()),
                )
                .when_some(task.summary.clone(), |this, summary| {
                    this.child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().foreground)
                            .child(summary),
                    )
                })
                .when_some(task.error.clone(), |this, error| {
                    this.child(render_image_error(cx, &error, false))
                }),
        );
        if task.running {
            let hint = if is_download {
                "离开本页不会中断下载；暂停会保留已下载部分，取消会删除未完成的临时文件。\
                 下载不经过 TaoVM 服务器。"
            } else {
                "离开本页不会中断导入；取消会在当前读取结束后生效，已写入的引用保持原样。"
            };
            card = card.child(
                div()
                    .px_4()
                    .pb_3()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().muted_foreground)
                    .child(hint),
            );
        }
        card.into_any_element()
    }

    /// Toggle one row's technical evidence without losing the user's place in the library.
    fn toggle_image_details(&mut self, reference_id: i64, cx: &mut Context<Self>) {
        if !self.images.details_open.remove(&reference_id) {
            self.images.details_open.insert(reference_id);
        }
        cx.notify();
    }

    /// One calm image card. Primary content is limited to identity, architecture,
    /// size, one verification state, usage and a single action menu; technical
    /// parser evidence remains available through the opt-in details view.
    fn render_image_row(&self, record: &ImageRecord, cx: &mut Context<Self>) -> AnyElement {
        let used = usage_count(&self.images.usage, record.reference_id);
        let names = usage_names(&self.images.usage, record.reference_id);
        let task_running = image_task_running(&self.images.task);
        let mutation_disabled = self.images.busy || task_running;
        let removable = used == 0 && !mutation_disabled;
        let missing = record.presence != ImagePresence::Present;
        let relocatable = record.presence == ImagePresence::Missing;
        let verify_disabled = missing || mutation_disabled;
        let selectable = record.is_selectable();
        let details_open = self.images.details_open.contains(&record.reference_id);
        let title = if record.platform.trim().is_empty() {
            record.display_name.clone()
        } else {
            format!("{} · {}", record.platform, record.version_label())
        };
        let verification_color = match record.presence {
            ImagePresence::Missing | ImagePresence::Unreadable => cx.theme().danger,
            ImagePresence::Changed => cx.theme().warning,
            ImagePresence::Present => match record.trust {
                ImageTrust::Unverified => cx.theme().muted_foreground,
                ImageTrust::ReferenceVerified if record.container == ImageContainer::Iso => {
                    cx.theme().muted_foreground
                }
                ImageTrust::VerifiedDigest | ImageTrust::ReferenceVerified => cx.theme().success,
            },
        };
        let usage_text = if used == 0 {
            "未使用".to_owned()
        } else {
            format!("{used} 台虚拟机使用中")
        };

        let weak = cx.entity().downgrade();
        let weak_details = weak.clone();
        let weak_verify = weak.clone();
        let weak_relocate = weak.clone();
        let weak_remove = weak.clone();
        let record_for_verify = record.clone();
        let record_for_relocate = record.clone();
        let record_for_remove = record.clone();
        let reference_id = record.reference_id;
        let row_id = format!("image-row-{reference_id}");
        let path_for_menu = record.display_path();
        let verify_label = if missing {
            "重新校验…（文件当前不可用）".to_owned()
        } else if mutation_disabled {
            "重新校验…（请等待当前任务完成）".to_owned()
        } else {
            "重新校验…".to_owned()
        };
        let remove_label = if used > 0 {
            format!("移除引用…（正在被{names}使用）")
        } else if mutation_disabled {
            "移除引用…（请等待当前任务完成）".to_owned()
        } else {
            "移除引用…".to_owned()
        };

        let actions = components::icon_button(
            format!("{row_id}-actions"),
            IconName::Ellipsis,
            "镜像操作",
            "镜像操作",
        )
        .dropdown_menu(move |menu, _, _| {
            // Dropdown builders are Fn and may run for every opening; clone each
            // captured action payload into this invocation before moving it into items.
            let weak_details = weak_details.clone();
            let weak_verify = weak_verify.clone();
            let weak_relocate = weak_relocate.clone();
            let weak_remove = weak_remove.clone();
            let record_for_verify = record_for_verify.clone();
            let record_for_relocate = record_for_relocate.clone();
            let record_for_remove = record_for_remove.clone();
            let mut menu = menu
                .item(
                    PopupMenuItem::new(if details_open {
                        "收起详情"
                    } else {
                        "查看详情"
                    })
                    .on_click(move |_, _window, cx| {
                        let _ = weak_details.update(cx, |this, cx| {
                            this.toggle_image_details(reference_id, cx);
                        });
                    }),
                )
                .item(PopupMenuItem::new("复制路径").on_click({
                    let path = path_for_menu.clone();
                    move |_, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(path.clone()));
                    }
                }))
                .item(
                    PopupMenuItem::new(verify_label.clone())
                        .disabled(verify_disabled)
                        .on_click(move |_, window, cx| {
                            let _ = weak_verify.update(cx, |this, cx| {
                                this.open_verify_image(record_for_verify.clone(), window, cx);
                            });
                        }),
                );
            if relocatable {
                menu = menu.item(
                    PopupMenuItem::new(if mutation_disabled {
                        "重新定位…（请等待当前任务完成）"
                    } else {
                        "重新定位…"
                    })
                    .disabled(mutation_disabled)
                    .on_click(move |_, window, cx| {
                        let _ = weak_relocate.update(cx, |this, cx| {
                            this.relocate_image(record_for_relocate.clone(), window, cx);
                        });
                    }),
                );
            }
            menu.item(
                PopupMenuItem::new(remove_label.clone())
                    .disabled(!removable)
                    .on_click(move |_, window, cx| {
                        let _ = weak_remove.update(cx, |this, cx| {
                            this.open_remove_image(record_for_remove.clone(), window, cx);
                        });
                    }),
            )
        });

        let mut body = v_flex().w_full().gap_2().p_3().child(
            h_flex()
                .w_full()
                .items_start()
                .justify_between()
                .gap_3()
                .child(
                    v_flex()
                        .flex_1()
                        .min_w(px(200.))
                        .gap_1()
                        .child(
                            div()
                                .text_size(px(components::TEXT_CONTROL))
                                .font_semibold()
                                .truncate()
                                .child(title),
                        )
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child(format!(
                                    "{} · {} · {}",
                                    record.architecture_label(),
                                    format_image_bytes(record.size_bytes),
                                    record.format_label
                                )),
                        ),
                )
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(
                            h_flex()
                                .items_center()
                                .gap_1()
                                .child(components::status_dot(verification_color))
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .text_color(verification_color)
                                        .child(image_verification_label(record)),
                                ),
                        )
                        .child(actions),
                ),
        );
        if !selectable {
            let note = record
                .bind_note
                .clone()
                .unwrap_or_else(|| "当前格式或系统无法匹配新建虚拟机。".to_owned());
            body = body.child(
                div()
                    .w_full()
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(18.))
                    .text_color(cx.theme().warning)
                    .child(format!("不可用于建机：{note}")),
            );
        }
        if details_open {
            body = body.child(render_image_details(record, cx));
        }
        body = body.child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .text_color(cx.theme().muted_foreground)
                .child(usage_text),
        );
        components::card(cx).child(body).into_any_element()
    }
}

/// One concise verification label for the primary card. Full evidence remains
/// available in details instead of stacking presence and trust pills together.
fn image_verification_label(record: &ImageRecord) -> &'static str {
    if record.presence != ImagePresence::Present {
        return record.presence.label();
    }
    match record.trust {
        ImageTrust::Unverified => "未核对",
        ImageTrust::VerifiedDigest => "摘要一致",
        ImageTrust::ReferenceVerified if record.container == ImageContainer::Iso => "未核对",
        ImageTrust::ReferenceVerified => "已核对",
    }
}

/// Optional technical evidence for one image row. This is deliberately not a
/// nested card: it is a separated region inside the row the user already opened.
fn render_image_details(record: &ImageRecord, cx: &App) -> AnyElement {
    let mut details = v_flex()
        .w_full()
        .gap_2()
        .pt_2()
        .border_t_1()
        .border_color(cx.theme().border)
        .child(
            div()
                .w_full()
                .text_size(px(components::TEXT_CAPTION))
                .font_family(cx.theme().mono_font_family.clone())
                .text_color(cx.theme().muted_foreground)
                .child(record.display_path()),
        )
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(18.))
                .text_color(cx.theme().muted_foreground)
                .child(format!("校验：{}", trust_label(record))),
        )
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .text_color(cx.theme().muted_foreground)
                .child(format!("记录来源：{}", record.origin_label)),
        );
    if let Some(source) = record.source_reference.clone() {
        let prefix = if record.presence == ImagePresence::Present {
            "来源"
        } else {
            "历史来源"
        };
        details = details.child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(18.))
                .text_color(cx.theme().success)
                .child(format!(
                    "{prefix}：Apple 官方记录 · {} ({}) · {}",
                    source.product_version, source.product_build, source.source_url
                )),
        );
    }
    if let Some(label) = record.boot_label() {
        details = details.child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .text_color(cx.theme().muted_foreground)
                .child(format!("启动方式：{label}")),
        );
    }
    if let Some(label) = record.rootfs_label() {
        details = details.child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(18.))
                .text_color(if record.rootfs_verified {
                    cx.theme().muted_foreground
                } else {
                    cx.theme().warning
                })
                .child(label),
        );
    }
    if let Some(label) = record.windows_label() {
        details = details.child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(18.))
                .text_color(if record.is_selectable() {
                    cx.theme().muted_foreground
                } else {
                    cx.theme().warning
                })
                .child(label),
        );
    }
    if let Some(label) = record.efi_evidence_label() {
        details = details.child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(18.))
                .text_color(if record.efi_boot_file.is_some() {
                    cx.theme().muted_foreground
                } else {
                    cx.theme().warning
                })
                .child(label),
        );
    }
    if record.can_promote_to_reference() {
        details = details.child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(18.))
                .text_color(cx.theme().warning)
                .child("重新校验并实际读取文件后，才会升级为已核对。"),
        );
    }
    details.into_any_element()
}

/// Shared inline error block. `retry` decides whether the copy suggests a reload
/// or only reports the failure next to the field that caused it.
fn render_image_error(cx: &App, error: &UiError, retry: bool) -> AnyElement {
    h_flex()
        .w_full()
        .items_start()
        .gap_2()
        .p_3()
        .rounded(px(8.))
        .border_1()
        .border_color(cx.theme().danger.alpha(0.35))
        .bg(cx.theme().danger.alpha(0.08))
        .child(
            Icon::new(IconName::CircleAlert)
                .size(px(15.))
                .text_color(cx.theme().danger),
        )
        .child(
            v_flex()
                .min_w_0()
                .flex_1()
                .gap_0p5()
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .font_medium()
                        .text_color(cx.theme().danger)
                        .child(error.message.clone()),
                )
                .when_some(error.hint.clone(), |this, hint| {
                    this.child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child(hint),
                    )
                })
                .when(retry, |this| {
                    this.child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child("可点“刷新”重新读取镜像库；未写入的内容不会显示为成功。"),
                    )
                }),
        )
        .into_any_element()
}

pub(crate) fn image_task_running(task: &Option<ImageTask>) -> bool {
    task.as_ref().is_some_and(|task| task.running)
}

#[cfg(test)]
mod tests {
    // Explicit imports, not `use super::*`: the parent imports `gpui_kit::*`,
    // which re-exports GPUI's own `test` macro and would shadow Rust's built-in
    // `#[test]` in a glob-importing child module.
    use super::{
        ImageFamilyFilter, ImageRetryJob, ImageTask, TaskPhase, TaskProgress, applicable_images,
        binding_still_selectable, filter_images, format_image_bytes, image_verification_label,
        is_ipsw_file_name, trust_label, usage_count, usage_names,
    };
    use crate::error::UiError;
    use taovm_application::{
        CancelToken, ImageContainer, ImageDownloadRequest, ImageMachineUsage, ImagePresence,
        ImageRecord, ImageUsage,
    };
    use taovm_domain::{
        GuestArch, GuestFamily, GuestProfile, ImageArch, ImageBinding, ImageTrust, MachineId,
    };

    /// Build one record with a valid binding for applicability tests.
    fn record(family: GuestFamily, arch: ImageArch, presence: ImagePresence) -> ImageRecord {
        let binding = ImageBinding {
            reference_id: 3,
            content_sha256: "a".repeat(64),
            path: "D:\\images\\a.ipsw".to_owned(),
            display_name: "UniversalMac_27.2.1_26B131_Restore.ipsw".to_owned(),
            family,
            platform: "macOS".to_owned(),
            product_version: "27.2.1".to_owned(),
            product_build: "26B131".to_owned(),
            architectures: vec![arch],
            size_bytes: 25_595_954_706,
            trust: ImageTrust::Unverified,
        };
        ImageRecord {
            reference_id: 3,
            content_sha256: binding.content_sha256.clone(),
            path: binding.path.clone(),
            display_name: binding.display_name.clone(),
            container: taovm_application::ImageContainer::Ipsw,
            format_label: "IPSW".to_owned(),
            origin_label: "本地文件".to_owned(),
            platform: "macOS".to_owned(),
            product_version: "27.2.1".to_owned(),
            product_build: "26B131".to_owned(),
            architectures: vec![arch],
            size_bytes: binding.size_bytes,
            trust: ImageTrust::Unverified,
            boot: None,
            rootfs_verified: false,
            rootfs_manifest_checked: false,
            windows_media: None,
            efi_boot_file: None,
            bind_note: None,
            verified_at: None,
            source_reference: None,
            builtin_reference_known: false,
            last_seen_at: 0,
            presence,
            binding: Some(binding),
        }
    }

    /// Build an Ubuntu ISO record for Linux applicability and wording tests.
    fn iso_record(arch: ImageArch, presence: ImagePresence) -> ImageRecord {
        let binding = ImageBinding {
            reference_id: 9,
            content_sha256: "b".repeat(64),
            path: "D:\\images\\ubuntu-24.04.3-desktop-amd64.iso".to_owned(),
            display_name: "ubuntu-24.04.3-desktop-amd64.iso".to_owned(),
            family: GuestFamily::Linux,
            platform: "Ubuntu".to_owned(),
            product_version: "24.04.3 LTS".to_owned(),
            product_build: "20250805".to_owned(),
            architectures: vec![arch],
            size_bytes: 6_200_000_000,
            trust: ImageTrust::Unverified,
        };
        ImageRecord {
            reference_id: 9,
            content_sha256: binding.content_sha256.clone(),
            path: binding.path.clone(),
            display_name: binding.display_name.clone(),
            container: taovm_application::ImageContainer::Iso,
            format_label: "ISO 9660".to_owned(),
            origin_label: "本地文件".to_owned(),
            platform: "Ubuntu".to_owned(),
            product_version: "24.04.3 LTS".to_owned(),
            product_build: "20250805".to_owned(),
            architectures: vec![arch],
            size_bytes: binding.size_bytes,
            trust: ImageTrust::Unverified,
            boot: Some(taovm_application::ImageBootModes {
                bios: true,
                uefi: true,
            }),
            rootfs_verified: true,
            rootfs_manifest_checked: false,
            windows_media: None,
            efi_boot_file: None,
            bind_note: None,
            verified_at: None,
            source_reference: None,
            builtin_reference_known: false,
            last_seen_at: 0,
            presence,
            binding: Some(binding),
        }
    }

    /// Build a Windows 11 x64 ISO record for applicability and wording tests.
    fn windows_iso_record(arch: ImageArch, presence: ImagePresence) -> ImageRecord {
        let binding = ImageBinding {
            reference_id: 11,
            content_sha256: "c".repeat(64),
            path: "D:\\images\\windows-11.iso".to_owned(),
            display_name: "windows-11.iso".to_owned(),
            family: GuestFamily::Windows,
            platform: "Windows".to_owned(),
            product_version: "Windows 11".to_owned(),
            product_build: "26100.1742".to_owned(),
            architectures: vec![arch],
            size_bytes: 6_000_000_000,
            trust: ImageTrust::Unverified,
        };
        ImageRecord {
            reference_id: 11,
            content_sha256: binding.content_sha256.clone(),
            path: binding.path.clone(),
            display_name: binding.display_name.clone(),
            container: taovm_application::ImageContainer::Iso,
            format_label: "ISO 9660".to_owned(),
            origin_label: "本地文件".to_owned(),
            platform: "Windows".to_owned(),
            product_version: "Windows 11".to_owned(),
            product_build: "26100.1742".to_owned(),
            architectures: vec![arch],
            size_bytes: binding.size_bytes,
            trust: ImageTrust::Unverified,
            boot: Some(taovm_application::ImageBootModes {
                bios: true,
                uefi: true,
            }),
            rootfs_verified: false,
            rootfs_manifest_checked: false,
            windows_media: Some(taovm_application::ImageWindowsMedia {
                format_label: "WIM".to_owned(),
                entry: "SOURCES/INSTALL.WIM".to_owned(),
                edition: "Windows 11 Pro".to_owned(),
                edition_count: 1,
                image_count: 1,
                version: "Windows 11".to_owned(),
                build: "26100.1742".to_owned(),
                is_windows_11: true,
            }),
            efi_boot_file: Some("EFI/BOOT/BOOTX64.EFI".to_owned()),
            bind_note: None,
            verified_at: None,
            source_reference: None,
            builtin_reference_known: false,
            last_seen_at: 0,
            presence,
            binding: Some(binding),
        }
    }

    /// Only a present, family- and architecture-compatible image is offered to
    /// the wizard; a missing file or an Intel image must not be selectable for a
    /// macOS ARM guest.
    #[test]
    fn only_present_compatible_images_are_offered() {
        let present = record(GuestFamily::Macos, ImageArch::Arm64, ImagePresence::Present);
        let missing = record(GuestFamily::Macos, ImageArch::Arm64, ImagePresence::Missing);
        let intel = record(
            GuestFamily::Macos,
            ImageArch::X86_64,
            ImagePresence::Present,
        );
        let unknown = record(
            GuestFamily::Macos,
            ImageArch::Unknown,
            ImagePresence::Present,
        );
        assert!(
            !unknown.is_selectable(),
            "unknown-only must not be bindable"
        );
        let records = vec![present, missing, intel, unknown];
        let offered = applicable_images(
            &records,
            GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
        );
        assert_eq!(offered.len(), 1);
        assert_eq!(offered[0].presence, ImagePresence::Present);
        assert!(offered[0].architectures.contains(&ImageArch::Arm64));
    }

    /// Search and family filters must not hide a record's actual family or match a
    /// bare file name guess; they only filter the already-recognized table.
    #[test]
    fn filter_uses_manifest_fields_and_family() {
        let mac = record(GuestFamily::Macos, ImageArch::Arm64, ImagePresence::Present);
        let mut linux = record(
            GuestFamily::Linux,
            ImageArch::X86_64,
            ImagePresence::Present,
        );
        linux.display_name = "ubuntu.ipsw".to_owned();
        linux.product_version = "24.04".to_owned();
        linux.product_build = "".to_owned();
        let records = vec![mac, linux];

        let all = filter_images(&records, "26B131", ImageFamilyFilter::All);
        assert_eq!(all.len(), 1);
        let linux_only = filter_images(&records, "", ImageFamilyFilter::Linux);
        assert_eq!(linux_only.len(), 1);
        assert_eq!(linux_only[0].product_version, "24.04");
        let mac_on_linux = filter_images(&records, "", ImageFamilyFilter::Macos);
        assert_eq!(mac_on_linux.len(), 1);
        assert!(filter_images(&records, "no-such-name", ImageFamilyFilter::All).is_empty());
    }

    /// Size labels must follow decimal units so they can be compared with the
    /// source page, and small values must not round to zero.
    #[test]
    fn byte_labels_are_comparable_with_source_pages() {
        assert_eq!(format_image_bytes(25_595_954_706), "25.6 GB");
        assert_eq!(format_image_bytes(7_200_000_000), "7.2 GB");
        assert_eq!(format_image_bytes(1_500_000), "2 MB");
        assert_eq!(format_image_bytes(12), "12 B");
    }

    /// Usage is derived from machine bindings; counts and names must agree with
    /// the protection rule used by the remove dialog.
    #[test]
    fn usage_counts_and_names_are_consistent() {
        let usage = vec![ImageUsage {
            reference_id: 3,
            machines: vec![
                ImageMachineUsage {
                    machine_id: MachineId::new_v4(),
                    name: "开发环境".to_owned(),
                },
                ImageMachineUsage {
                    machine_id: MachineId::new_v4(),
                    name: "测试环境".to_owned(),
                },
            ],
        }];
        assert_eq!(usage_count(&usage, 3), 2);
        assert_eq!(usage_names(&usage, 3), "「开发环境」、「测试环境」");
        assert_eq!(usage_count(&usage, 9), 0);
        assert!(usage_names(&usage, 9).is_empty());
    }

    /// The trust wording separates three different facts: a local hash, a pasted
    /// expected value, and a reviewed built-in Apple record. A reference whose
    /// digest merely matches the record is not described as verified yet.
    #[test]
    fn trust_labels_separate_local_hash_expected_value_and_reviewed_record() {
        let mut image = record(GuestFamily::Macos, ImageArch::Arm64, ImagePresence::Present);
        assert!(trust_label(&image).contains("未收录于内置 Apple 参考记录"));
        image.builtin_reference_known = true;
        assert!(trust_label(&image).contains("待重新校验"));
        image.trust = ImageTrust::VerifiedDigest;
        assert_eq!(trust_label(&image), "导入/校验时摘要一致（非官方来源）");
        // A downloaded file is checked against the transfer digest during import;
        // naming it "user-provided" would be wrong, and it is still not official.
        image.origin_label = "HTTPS 下载（用户提供地址）".to_owned();
        assert_eq!(trust_label(&image), "下载与入库摘要一致（非官方来源）");
        image.origin_label = "托管副本".to_owned();
        assert_eq!(trust_label(&image), "托管副本摘要一致（非官方来源）");
        image.origin_label = "本地文件".to_owned();
        image.trust = ImageTrust::ReferenceVerified;
        image.source_reference = Some(taovm_application::ImageSourceReference {
            source_url: "https://example.test/a.ipsw".to_owned(),
            product_version: "27.2.1".to_owned(),
            product_build: "26B131".to_owned(),
        });
        assert_eq!(
            trust_label(&image),
            "内置 Apple 参考记录已核对（实际摘要一致）"
        );

        // The same trust must not claim the current bytes are verified when the
        // file is missing or has changed.
        image.presence = ImagePresence::Changed;
        assert!(trust_label(&image).contains("当前文件不可用"));
        assert!(!trust_label(&image).contains("实际摘要一致"));
        image.presence = ImagePresence::Missing;
        assert!(trust_label(&image).contains("当前文件不可用"));
    }

    /// Compact status never turns an Apple-only reference value into ISO verification.
    #[test]
    fn compact_verification_does_not_mislabel_iso_reference_trust() {
        let mut image = record(GuestFamily::Macos, ImageArch::Arm64, ImagePresence::Present);
        image.trust = ImageTrust::ReferenceVerified;
        assert_eq!(image_verification_label(&image), "已核对");
        image.container = ImageContainer::Iso;
        assert_eq!(image_verification_label(&image), "未核对");
        image.presence = ImagePresence::Missing;
        assert_eq!(image_verification_label(&image), "文件缺失");
    }

    /// Build an import task with the requested terminal flags.
    fn import_task(running: bool, failed: bool, cancelled: bool) -> ImageTask {
        ImageTask {
            job: ImageRetryJob::Import {
                path: "D:\\a.ipsw".to_owned(),
                expected_sha256: None,
                replace_changed: false,
                managed_copy: false,
            },
            cancel: CancelToken::new(),
            pause: None,
            progress: TaskProgress::new(TaskPhase::ImportInspecting, 0, None),
            running,
            error: failed.then(|| UiError::new("TAOVM_APP_IMAGE_REJECTED", "失败", None::<String>)),
            summary: None,
            cancelled,
            paused: false,
        }
    }

    /// A cancelled task is a terminal state with a real retry entry; a running
    /// task is not retryable, and a clean success has nothing to retry.
    #[test]
    fn cancelled_and_failed_tasks_keep_a_retry_path() {
        assert_eq!(import_task(true, false, true).retry_label(), None);
        assert_eq!(
            import_task(false, false, true).retry_label(),
            Some("重新导入")
        );
        assert_eq!(import_task(false, true, false).retry_label(), Some("重试"));
        assert_eq!(import_task(false, false, false).retry_label(), None);
    }

    /// A download failure that needs a new address or digest must not offer the
    /// same request again; pausing is the one terminal state whose retry is a
    /// real "continue".
    #[test]
    fn download_retry_labels_follow_the_real_recovery_path() {
        let mut download = ImageTask {
            job: ImageRetryJob::Download(ImageDownloadRequest::new(
                "https://example.com/a.ipsw",
                "D:\\downloads",
                "a.ipsw",
            )),
            cancel: CancelToken::new(),
            pause: Some(CancelToken::new()),
            progress: TaskProgress::new(TaskPhase::Transferring, 10, Some(100)),
            running: false,
            error: Some(UiError::new(
                "TAOVM_APP_IMAGE_DOWNLOAD_FAILED",
                "SHA-256 不一致",
                None::<String>,
            )),
            summary: None,
            cancelled: false,
            paused: false,
        };
        assert_eq!(
            download.retry_label(),
            None,
            "a non-retryable download must be corrected in the panel first"
        );

        download.error = None;
        download.paused = true;
        assert_eq!(download.retry_label(), Some("继续下载"));
        download.paused = false;
        download.cancelled = true;
        assert_eq!(download.retry_label(), Some("重新下载"));

        let import = import_task(false, false, false);
        assert_eq!(import.retry_label(), None);
        let cancelled_import = import_task(false, false, true);
        assert_eq!(cancelled_import.retry_label(), Some("重新导入"));
    }

    /// Automatic import is promised only for a `.ipsw` name. An ISO must be a
    /// download-only success, not an import failure after the whole transfer.
    #[test]
    fn only_ipsw_names_opt_into_automatic_import() {
        assert!(is_ipsw_file_name("UniversalMac_27.2.1.ipsw"));
        assert!(is_ipsw_file_name("IMAGE.IPSW"));
        assert!(is_ipsw_file_name("  image.ipsw  "));
        assert!(!is_ipsw_file_name("ubuntu.iso"));
        assert!(!is_ipsw_file_name("image.ipsw.part"));
        assert!(!is_ipsw_file_name(""));
    }

    /// A wizard selection must become invalid when the family/architecture changes
    /// or the row disappears; only this guard stands between the draft and a
    /// mismatched install medium.
    #[test]
    fn selection_is_valid_only_for_the_current_guest_and_live_row() {
        let image = record(GuestFamily::Macos, ImageArch::Arm64, ImagePresence::Present);
        let binding = image.binding.clone().unwrap();
        let records = vec![image.clone()];
        assert!(binding_still_selectable(
            &binding,
            &records,
            GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64)
        ));
        assert!(!binding_still_selectable(
            &binding,
            &records,
            GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64)
        ));
        assert!(!binding_still_selectable(
            &binding,
            &[],
            GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64)
        ));
        let mut missing = image;
        missing.presence = ImagePresence::Missing;
        assert!(!binding_still_selectable(
            &binding,
            &[missing],
            GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64)
        ));
    }

    /// A Ubuntu ISO is offered to a Linux guest of the same architecture and to
    /// no other family or architecture.
    #[test]
    fn linux_iso_is_offered_only_to_matching_linux_guests() {
        let iso = iso_record(ImageArch::X86_64, ImagePresence::Present);
        assert!(
            iso.is_selectable(),
            "a present Linux ISO must be selectable"
        );
        assert_eq!(iso.boot_label().as_deref(), Some("BIOS + UEFI"));
        let records = vec![iso.clone()];
        let offered = applicable_images(
            &records,
            GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64),
        );
        assert_eq!(offered.len(), 1);
        assert!(
            applicable_images(
                &records,
                GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64)
            )
            .is_empty(),
            "a Linux ISO must not install Windows"
        );
        assert!(
            applicable_images(
                &records,
                GuestProfile::new(GuestFamily::Linux, GuestArch::Aarch64)
            )
            .is_empty(),
            "an amd64 ISO must not install arm64 Linux"
        );
        assert!(
            applicable_images(
                &records,
                GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64)
            )
            .is_empty(),
            "a Linux ISO must not install macOS"
        );
    }

    /// ISO trust wording must never claim an Apple reference; the two evidence
    /// chains are intentionally separate.
    #[test]
    fn iso_trust_wording_never_mentions_apple() {
        let mut iso = iso_record(ImageArch::X86_64, ImagePresence::Present);
        let unverified = trust_label(&iso);
        assert!(unverified.contains("未与官方校验值比对"), "{unverified}");
        assert!(!unverified.contains("Apple"), "{unverified}");
        assert!(!unverified.contains("内置 Apple"), "{unverified}");

        iso.trust = ImageTrust::VerifiedDigest;
        let verified = trust_label(&iso);
        assert!(verified.contains("非官方来源"), "{verified}");
        assert!(!verified.contains("Apple"), "{verified}");

        iso.presence = ImagePresence::Missing;
        let missing = trust_label(&iso);
        assert!(missing.contains("当前文件不可用"), "{missing}");
        assert!(!missing.contains("Apple"), "{missing}");
    }

    /// ISO rootfs evidence is displayed separately from digest trust and boot
    /// modes; a failed SquashFS check must be visible, not hidden by a digest.
    #[test]
    fn iso_rootfs_evidence_is_separate_from_trust_and_boot() {
        let mut iso = iso_record(ImageArch::X86_64, ImagePresence::Present);
        assert!(
            iso.rootfs_label()
                .as_deref()
                .is_some_and(|label| label.contains("SquashFS 头"))
        );
        iso.rootfs_manifest_checked = true;
        assert!(
            iso.rootfs_label()
                .as_deref()
                .is_some_and(|label| label.contains("清单覆盖"))
        );
        iso.rootfs_verified = false;
        assert!(
            iso.rootfs_label()
                .as_deref()
                .is_some_and(|label| label.contains("未通过"))
        );
        assert_eq!(iso.boot_label().as_deref(), Some("BIOS + UEFI"));
    }

    /// Windows 11 x64 ISO is offered only to Windows x64, shows WIM and EFI
    /// evidence separately, and never shows a SquashFS failure or Apple claim.
    #[test]
    fn windows_iso_is_offered_only_to_windows_x64_with_media_evidence() {
        let iso = windows_iso_record(ImageArch::X86_64, ImagePresence::Present);
        assert!(iso.is_selectable());
        assert_eq!(iso.boot_label().as_deref(), Some("BIOS + UEFI"));
        assert!(
            iso.rootfs_label().is_none(),
            "Windows must not show SquashFS"
        );
        let windows = iso.windows_label().expect("windows media label");
        assert!(windows.contains("WIM"), "{windows}");
        assert!(windows.contains("SOURCES/INSTALL.WIM"), "{windows}");
        assert!(windows.contains("Windows 11 Pro"), "{windows}");
        let efi = iso.efi_evidence_label().expect("EFI evidence label");
        assert!(efi.contains("UEFI") && efi.contains("BOOTX64.EFI"), "{efi}");
        let mut file_only = iso.clone();
        file_only.boot = Some(taovm_application::ImageBootModes {
            bios: true,
            uefi: false,
        });
        let file_only_label = file_only.efi_evidence_label().expect("diagnostic label");
        assert!(
            file_only_label.contains("仅发现 EFI 文件"),
            "{file_only_label}"
        );
        assert!(
            !file_only_label.contains("UEFI（El Torito"),
            "{file_only_label}"
        );
        assert!(
            file_only_label.contains("未发现 El Torito EFI"),
            "{file_only_label}"
        );
        let trust = trust_label(&iso);
        assert!(trust.contains("未与官方校验值比对"), "{trust}");
        assert!(!trust.contains("内置 Apple"), "{trust}");

        let records = vec![iso.clone()];
        assert_eq!(
            applicable_images(
                &records,
                GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64)
            )
            .len(),
            1
        );
        assert!(
            applicable_images(
                &records,
                GuestProfile::new(GuestFamily::Windows, GuestArch::Aarch64)
            )
            .is_empty()
        );
        assert!(
            applicable_images(
                &records,
                GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64)
            )
            .is_empty()
        );
        assert_eq!(
            filter_images(&records, "", ImageFamilyFilter::Windows).len(),
            1
        );
        let mut forged = iso;
        forged.trust = ImageTrust::ReferenceVerified;
        let forged_label = trust_label(&forged);
        assert!(forged_label.contains("不适用于 ISO"), "{forged_label}");
        assert!(!forged_label.contains("已核对"), "{forged_label}");
    }

    /// An unbindable ISO carries a concrete reason instead of becoming silently
    /// absent or selectable.
    #[test]
    fn unbindable_iso_stays_visible_with_a_reason() {
        let mut iso = iso_record(ImageArch::Unknown, ImagePresence::Present);
        iso.binding = None;
        iso.bind_note = Some("发行版架构不受支持（只支持 amd64/arm64）".to_owned());
        assert!(!iso.is_selectable());
        assert_eq!(iso.format_label, "ISO 9660");
        assert_eq!(
            iso.bind_note.as_deref(),
            Some("发行版架构不受支持（只支持 amd64/arm64）")
        );
    }
}
