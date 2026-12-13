// @author kongweiguang

//! Native HTTPS image download adapter.
//!
//! This is the only place that links `taovm-download`. It exists so the view can
//! offer "paste a link, pause, resume, retry" without owning a socket, and so a
//! finished transfer always becomes a catalog reference through the same import
//! path as a local file.
//!
//! Safety rules enforced here:
//!
//! * The production policy is HTTPS-only. The loopback HTTP exception belongs to
//!   the downloader's test policy and is unreachable from [`ManagerBackend`]:
//!   `download_image` always builds a production policy, while
//!   `download_image_with_policy` is crate-visible only so tests can exercise
//!   the full pipeline against a real loopback server.
//! * The user's URL is neither persisted nor copied into an error. Messages come
//!   from fixed Chinese phrases plus a local path or an HTTP status; no official
//!   credential is ever attached.
//! * Pause keeps the partial file and returns `Paused`; cancel deletes only the
//!   `.part`/`.part.json` files after the caller confirmed it. A final image is
//!   never removed, overwritten or guessed at.
//! * A download is reported as completed only after the catalog import commits.
//!   An import failure keeps the verified file and names it, so the user can
//!   finish with the existing import panel instead of downloading again.

use crate::ManagerBackend;
use crate::paths::volume_key;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use taovm_application::{
    CancelToken, CompletedImageDownload, DownloadOnlyReason, DownloadReuseReason,
    IMAGE_DOWNLOAD_MAX_BYTES, ImageDownloadObserver, ImageDownloadOutcome, ImageDownloadPhase,
    ImageDownloadProgress, ImageDownloadRequest, ImageDownloadStatus, ImageDownloadSummary,
    ImageImportObserver, ImageImportPhase, ImageImportProgress, ImageImportRequest,
    PreservedDownload, ServiceError, ServiceErrorCode,
};
use taovm_download::{
    CancelToken as DownloadCancel, DownloadError, DownloadPolicy, DownloadRequest, Downloader,
    Progress as DownloadProgress, ProgressSink,
};
use taovm_images::{ImageOrigin, Progress as HashProgress, ProgressSink as HashSink, Sha256Digest};

/// How often the cancellation bridge copies the application tokens into the
/// downloader token. Short enough that pause feels immediate even while a body
/// read or a rate-limit sleep is in progress, long enough not to spin a core.
const CANCEL_POLL: Duration = Duration::from_millis(25);

impl ManagerBackend {
    /// Report resumable bytes for the panel without opening a socket.
    pub(crate) fn image_download_partial(
        &self,
        request: &ImageDownloadRequest,
    ) -> Result<Option<u64>, ServiceError> {
        request.validate().map_err(request_rejected)?;
        let downloader = Downloader::new(download_policy(&self.data_root, request))
            .map_err(map_download_error)?;
        downloader
            .partial_len(&download_request(request))
            .map_err(map_download_error)
    }

    /// Delete only the partial state of one request.
    ///
    /// A completed final file means there is nothing to discard; the downloader
    /// would report `TargetExists` from its target resolver, which is not a user
    /// error here. The final file is never touched.
    pub(crate) fn discard_image_download(
        &self,
        request: &ImageDownloadRequest,
    ) -> Result<(), ServiceError> {
        request.validate().map_err(request_rejected)?;
        self.discard_image_download_with_policy(request, download_policy(&self.data_root, request))
    }

    /// Shared internal discard used by production and loopback tests.
    pub(crate) fn discard_image_download_with_policy(
        &self,
        request: &ImageDownloadRequest,
        policy: DownloadPolicy,
    ) -> Result<(), ServiceError> {
        let downloader = Downloader::new(policy).map_err(map_download_error)?;
        match downloader.discard_partial(&download_request(request)) {
            Ok(()) | Err(DownloadError::TargetExists { .. }) => Ok(()),
            Err(error) => Err(map_download_error(error)),
        }
    }

    /// Move an unverifiable partial aside without deleting or truncating it.
    ///
    /// The explicit recovery action for a replaced prefix, an unbounded tail or
    /// an older sidecar layout. Ownership must still be proven by the pasted link;
    /// a partial that belongs to another source is refused and left in place.
    /// `None` means there was nothing on disk to preserve.
    pub(crate) fn preserve_image_download(
        &self,
        request: &ImageDownloadRequest,
    ) -> Result<Option<PreservedDownload>, ServiceError> {
        request.validate().map_err(request_rejected)?;
        self.preserve_image_download_with_policy(request, download_policy(&self.data_root, request))
    }

    /// Shared preserve used by production and by loopback tests.
    pub(crate) fn preserve_image_download_with_policy(
        &self,
        request: &ImageDownloadRequest,
        policy: DownloadPolicy,
    ) -> Result<Option<PreservedDownload>, ServiceError> {
        let downloader = Downloader::new(policy).map_err(map_download_error)?;
        let preserved = downloader
            .preserve_partial(&download_request(request))
            .map_err(map_download_error)?;
        Ok(preserved.map(|preserved| PreservedDownload {
            part_path: preserved
                .part
                .map(|path| path.to_string_lossy().into_owned()),
            meta_path: preserved
                .meta
                .map(|path| path.to_string_lossy().into_owned()),
            bytes: preserved.bytes,
        }))
    }

    /// Production entry: HTTPS only, bounded size, user-selected pacing.
    ///
    /// Before any socket, a known digest (user-supplied or from a reviewed Apple
    /// URL) is checked against the library and the chosen target. A present
    /// library row is reused directly; an existing target is verified and either
    /// imported (IPSW) or reported as verified-only (non-IPSW). This is what keeps
    /// a pasted official link from downloading 25 GB that already exists locally.
    pub(crate) fn download_image(
        &self,
        request: &ImageDownloadRequest,
        pause: &CancelToken,
        cancel: &CancelToken,
        observer: Arc<dyn ImageDownloadObserver>,
    ) -> Result<ImageDownloadOutcome, ServiceError> {
        request.validate().map_err(request_rejected)?;
        // A download writes the chosen folder, and a managed copy also writes the
        // data root. Both are registered before a socket or a file exists so an
        // installation that measures free space on either volume cannot start at
        // the same time. A target on another disk is still allowed.
        let mut volumes = vec![volume_key(std::path::Path::new(request.directory.trim()))];
        if request.managed_copy && request.import_after_download {
            volumes.push(volume_key(&self.data_root));
        }
        let _lease = self.begin_download_session(volumes, "镜像下载")?;
        // The reserved-directory and link rules are re-checked here because the
        // known-digest branch below can reuse an existing file without entering
        // the downloader's own resolver.
        let target_check = Downloader::new(download_policy(&self.data_root, request))
            .map_err(map_download_error)?;
        target_check
            .check_target(&download_request(request))
            .map_err(map_download_error)?;
        let known = known_download_digest(request)?;
        if let Some((digest, known_size)) = known {
            // A file already at the chosen target is handled before the library:
            // a download-only request still wants that file, and a verified target
            // is reused regardless of where else the content exists.
            let target = target_path(request);
            if let Some(metadata) = existing_target(&target)? {
                if let Some(expected_size) = known_size
                    && metadata.len() != expected_size
                {
                    return Err(target_mismatch(
                        &target,
                        "已有同名文件的大小与已知摘要记录不一致",
                    ));
                }
                return self
                    .reuse_existing_target(request, &target, digest, known_size, cancel, observer);
            }
            // Library reuse skips the transfer only when the user asked for
            // automatic import. An explicit "download only" request with no target
            // still transfers the file; otherwise the user would get no file.
            // The lookup is an optimization, never a gate: a broken catalog must
            // not prevent a download-only transfer, and an auto-import attempt
            // will report the catalog error after publishing and keep the file.
            if request.import_after_download
                && let Ok(Some(record)) = self.images.find_present_by_digest(&digest.to_string())
            {
                // An explicit managed copy is honored even when the content is
                // already in the library as a local reference: copy that verified
                // file into the managed store instead of downloading it again.
                if request.managed_copy && !record.origin_label.contains("托管副本") {
                    let import_request = ImageImportRequest {
                        path: record.path.clone(),
                        expected_sha256: Some(digest.to_string()),
                        replace_changed: false,
                        managed_copy: true,
                    };
                    match self.images.import(
                        &import_request,
                        ImageOrigin::ManagedCopy,
                        cancel,
                        Arc::new(ImportSink {
                            observer: observer.clone(),
                        }),
                        None,
                    ) {
                        Ok(imported) => {
                            return Ok(ImageDownloadOutcome::Reused {
                                record: Box::new(imported.record),
                                reason: DownloadReuseReason::LibraryContent,
                                note: format!(
                                    "镜像库已有同一内容「{}」，已复制到托管目录并复用，未重新下载",
                                    record.display_name
                                ),
                            });
                        }
                        Err(error) if error.code() == ServiceErrorCode::Cancelled => {
                            return Err(error);
                        }
                        Err(_) => {
                            // The existing file could not be copied (changed or an
                            // I/O error); fall through and transfer a fresh copy.
                        }
                    }
                } else {
                    // Full streamed verification before calling the library row
                    // "reused": a stat-level presence is not content proof. A
                    // mismatch falls through to a fresh download instead of
                    // returning a stale record.
                    match verify_existing_file(&record.path, digest, cancel, observer.clone()) {
                        Ok(()) => {
                            return Ok(ImageDownloadOutcome::Reused {
                                record: Box::new(record.clone()),
                                reason: DownloadReuseReason::LibraryContent,
                                note: format!(
                                    "镜像库已有同一内容「{}」，已重新读取并验证摘要，未重新下载；引用 {} 可直接使用",
                                    record.display_name, record.reference_id
                                ),
                            });
                        }
                        Err(error) if error.code() == ServiceErrorCode::Cancelled => {
                            return Err(error);
                        }
                        Err(_) => {
                            // Changed/unreadable existing file: download instead.
                        }
                    }
                }
            }
        }

        // A reviewed Apple URL or the user's expected digest becomes the
        // transfer expectation even when the panel field was empty. The bytes are
        // then verified against the same value before publication.
        let mut effective = request.clone();
        if let Some((digest, _)) = known {
            effective.expected_sha256 = Some(digest.to_string());
        }
        self.download_image_with_policy(
            &effective,
            download_policy(&self.data_root, &effective),
            pause,
            cancel,
            observer,
        )
    }

    /// Shared pipeline used by production and by loopback integration tests.
    ///
    /// Keeping the policy as a parameter is what lets a test prove the real
    /// download → verify → import path without exposing a test switch on the
    /// production entry point. The caller owns request validation: the production
    /// entry validates before reaching here, while the test policy deliberately
    /// accepts loopback HTTP.
    pub(crate) fn download_image_with_policy(
        &self,
        request: &ImageDownloadRequest,
        policy: DownloadPolicy,
        pause: &CancelToken,
        cancel: &CancelToken,
        observer: Arc<dyn ImageDownloadObserver>,
    ) -> Result<ImageDownloadOutcome, ServiceError> {
        let downloader = Downloader::new(policy).map_err(map_download_error)?;
        let target = download_request(request);
        let download_cancel = DownloadCancel::new();
        let watch = CancelWatch::start(pause.clone(), cancel.clone(), download_cancel.clone());
        let mut sink = DownloadSink {
            observer: observer.clone(),
            download_cancel: download_cancel.clone(),
            pause: pause.clone(),
            cancel: cancel.clone(),
        };
        let result = downloader.download(&target, &mut sink, &download_cancel);
        watch.stop();
        match result {
            Ok(report) => self.finish_download(request, report, cancel, observer),
            Err(DownloadError::Cancelled) => {
                if cancel.is_cancelled() {
                    // The UI asks for confirmation before setting this token, so
                    // deleting the partial state here is the confirmed action.
                    match downloader.discard_partial(&target) {
                        Ok(()) | Err(DownloadError::TargetExists { .. }) => {
                            Ok(ImageDownloadOutcome::Cancelled)
                        }
                        Err(error) => Err(map_download_error(error).with_hint(
                            "已停止下载，但未完成的临时文件未能删除；稍后可在下载面板重试取消",
                        )),
                    }
                } else {
                    // A pause (or an unexpected cancellation request) must keep
                    // every byte already written; reading the length is a stat,
                    // not a network call.
                    let partial = downloader
                        .partial_state(&target)
                        .ok()
                        .flatten()
                        .map(|state| state.bytes)
                        .unwrap_or_default();
                    Ok(ImageDownloadOutcome::Paused {
                        partial_bytes: partial,
                    })
                }
            }
            Err(error) => Err(map_download_error(error)),
        }
    }

    /// Report the partial state and whether the pasted link owns those bytes.
    pub(crate) fn image_download_status(
        &self,
        request: &ImageDownloadRequest,
    ) -> Result<Option<ImageDownloadStatus>, ServiceError> {
        request.validate().map_err(request_rejected)?;
        self.image_download_status_with_policy(request, download_policy(&self.data_root, request))
    }

    /// Shared internal status probe used by production and loopback tests.
    pub(crate) fn image_download_status_with_policy(
        &self,
        request: &ImageDownloadRequest,
        policy: DownloadPolicy,
    ) -> Result<Option<ImageDownloadStatus>, ServiceError> {
        let downloader = Downloader::new(policy).map_err(map_download_error)?;
        let state = downloader
            .partial_state(&download_request(request))
            .map_err(map_download_error)?;
        Ok(state.map(|state| ImageDownloadStatus {
            partial_bytes: state.bytes,
            belongs_to_source: state.belongs_to_source,
            prefix_intact: state.prefix_intact,
            resumable: state.resumable,
            tail_bytes: state.tail_bytes,
        }))
    }

    /// Verify and reuse an existing target before any transfer.
    ///
    /// An IPSW with automatic import enabled goes through the normal import path,
    /// which re-hashes and compares the known digest before committing. A
    /// non-IPSW (or an import the user disabled) is streamed through SHA-256 and
    /// returned as `DownloadOnly`, because the library cannot represent it. A
    /// mismatch never overwrites the file.
    fn reuse_existing_target(
        &self,
        request: &ImageDownloadRequest,
        target: &Path,
        digest: Sha256Digest,
        known_size: Option<u64>,
        cancel: &CancelToken,
        observer: Arc<dyn ImageDownloadObserver>,
    ) -> Result<ImageDownloadOutcome, ServiceError> {
        let path = target.to_string_lossy().into_owned();
        if request.import_after_download && is_ipsw_name(&request.file_name) {
            let import_request = ImageImportRequest {
                path: path.clone(),
                expected_sha256: Some(digest.to_string()),
                replace_changed: false,
                managed_copy: request.managed_copy,
            };
            let origin = if request.managed_copy {
                ImageOrigin::ManagedCopy
            } else {
                ImageOrigin::ReusedFile
            };
            let imported = self
                .images
                .import(
                    &import_request,
                    origin,
                    cancel,
                    Arc::new(ImportSink {
                        observer: observer.clone(),
                    }),
                    None,
                )
                .map_err(|error| existing_import_failure(error, &path))?;
            return Ok(ImageDownloadOutcome::Reused {
                record: Box::new(imported.record),
                reason: DownloadReuseReason::ExistingFile,
                note: if request.managed_copy {
                    format!("目标文件已存在且摘要匹配，已复制到托管目录并入库，未重新下载：{path}")
                } else {
                    format!("目标文件已存在且摘要匹配，已直接入库，未重新下载：{path}")
                },
            });
        }

        let mut sink = ExistingFileSink { observer };
        let bridge = crate::images::CancelBridge::new(cancel.clone());
        let report = taovm_images::hash_file(
            target,
            &taovm_images::HashOptions {
                cancel: bridge.image_token(),
                ..Default::default()
            },
            &mut sink,
        );
        bridge.stop();
        let report = report.map_err(crate::images::map_image_error)?;
        if report.digest != digest || known_size.is_some_and(|size| report.bytes_hashed != size) {
            return Err(target_mismatch(target, "已有同名文件的摘要与已知值不一致"));
        }
        let size = report.bytes_hashed;
        let summary = ImageDownloadSummary {
            path: path.clone(),
            size_bytes: size,
            sha256: report.digest.to_string(),
            digest_verified: true,
            resumed_from: 0,
            total: Some(size),
            managed_copy: false,
            managed_path: None,
        };
        let reason = DownloadOnlyReason::ExistingFileVerified;
        Ok(ImageDownloadOutcome::DownloadOnly {
            summary: Box::new(summary),
            reason,
        })
    }

    /// Decide what to do with a completed transfer.
    ///
    /// Non-IPSW files are published and left alone with an explicit
    /// `DownloadOnly` outcome; automatic import is defined for the Apple IPSW
    /// content the inspector understands. An IPSW is imported directly, or copied
    /// into the managed store first when the user selected that option. If the
    /// digest is already present in the library, the existing reference is reused
    /// and the downloaded file is retained.
    fn finish_download(
        &self,
        request: &ImageDownloadRequest,
        report: taovm_download::DownloadReport,
        cancel: &CancelToken,
        observer: Arc<dyn ImageDownloadObserver>,
    ) -> Result<ImageDownloadOutcome, ServiceError> {
        let mut summary = ImageDownloadSummary {
            path: report.path.to_string_lossy().into_owned(),
            size_bytes: report.size,
            sha256: report.sha256.clone(),
            digest_verified: report.verified,
            resumed_from: report.resumed_from,
            total: report.total,
            managed_copy: request.managed_copy && is_ipsw_name(&request.file_name),
            managed_path: None,
        };

        if !request.import_after_download || !is_ipsw_name(&request.file_name) {
            let reason = if request.import_after_download {
                DownloadOnlyReason::NotIpsw
            } else {
                DownloadOnlyReason::UserChosen
            };
            return Ok(ImageDownloadOutcome::DownloadOnly {
                summary: Box::new(summary),
                reason,
            });
        }

        // The post-transfer lookup is also best-effort; a broken catalog must
        // not hide the published file behind an error without a path hint. The
        // import below will report the catalog problem with the retained path.
        if let Ok(Some(record)) = self.images.find_present_by_digest(&report.sha256) {
            // An explicit managed choice is never skipped: only an existing managed
            // copy can satisfy it. A local reference still needs the managed copy
            // created from the bytes just downloaded (not a second download).
            if !request.managed_copy || record.origin_label.contains("托管副本") {
                return Ok(ImageDownloadOutcome::Reused {
                    record: Box::new(record),
                    reason: DownloadReuseReason::DownloadedContent,
                    note: format!(
                        "下载完成，但镜像库已有同一内容；下载文件保留在 {}",
                        summary.path
                    ),
                });
            }
        }

        let import_path = if request.managed_copy {
            let store = crate::managed::ManagedStore::new(&self.data_root);
            let digest = Sha256Digest::from_hex(&report.sha256).map_err(|_| {
                ServiceError::new(
                    ServiceErrorCode::ImageDownloadFailed,
                    "下载摘要无法解析，未复制到托管目录",
                )
                .with_hint(format!("下载文件保留在 {}", summary.path))
            })?;
            let copy = store
                .copy(
                    &report.path,
                    None,
                    Some((digest, report.size)),
                    cancel,
                    &mut |progress| {
                        observer.observe(ImageDownloadProgress::new(
                            map_copy_phase(progress.phase),
                            progress.processed,
                            progress.total,
                        ));
                    },
                )
                .map_err(|error| {
                    let hint = error.hint().unwrap_or("托管复制未完成").to_owned();
                    error.with_hint(format!(
                        "下载文件保留在 {}；{hint}；镜像库未写入引用",
                        summary.path
                    ))
                })?;
            summary.managed_path = Some(copy.path.to_string_lossy().into_owned());
            copy.path
        } else {
            report.path.clone()
        };

        observer.observe(ImageDownloadProgress::new(
            ImageDownloadPhase::Inspecting,
            0,
            None,
        ));
        let import_request = ImageImportRequest {
            path: import_path.to_string_lossy().into_owned(),
            expected_sha256: Some(summary.sha256.clone()),
            replace_changed: false,
            managed_copy: false,
        };
        let origin = if request.managed_copy {
            ImageOrigin::ManagedCopy
        } else {
            ImageOrigin::HttpsDownload
        };
        // Only cancellation aborts the commit. A pause that arrives after the
        // last body byte must not leave a fully downloaded file with no row.
        let imported = self
            .images
            .import(
                &import_request,
                origin,
                cancel,
                Arc::new(ImportSink { observer }),
                None,
            )
            .map_err(|error| {
                import_failure(error, &summary.path, summary.managed_path.as_deref())
            })?;
        Ok(ImageDownloadOutcome::Completed(Box::new(
            CompletedImageDownload {
                summary,
                import: imported,
            },
        )))
    }
}

/// Builds the production policy for one request.
///
/// The size cap is the product constant, not a request field, so the view cannot
/// raise it. The pacing value was already range-checked by the request. The data
/// root is reserved: a download target inside it would mix temporary files with
/// the catalog, machine directories and managed copies, so it is refused before
/// the first byte and on the canonical path as well.
fn download_policy(data_root: &Path, request: &ImageDownloadRequest) -> DownloadPolicy {
    let mut policy = DownloadPolicy::new();
    policy.max_bytes = IMAGE_DOWNLOAD_MAX_BYTES;
    policy.max_bytes_per_second = request.speed_limit_bytes_per_second;
    policy.reserved_roots = vec![data_root.to_path_buf()];
    policy
}

/// Returns the digest (and size when known) that can prove local content before a
/// transfer. The user's pasted value wins; otherwise an exact reviewed Apple URL
/// supplies the reviewed digest. No URL rewrite, redirect or file name is used.
fn known_download_digest(
    request: &ImageDownloadRequest,
) -> Result<Option<(Sha256Digest, Option<u64>)>, ServiceError> {
    if let Some(text) = request
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let digest = Sha256Digest::from_hex(text)
            .map_err(|_| request_rejected("期望的 SHA-256 必须是 64 位十六进制".to_owned()))?;
        return Ok(Some((digest, None)));
    }
    if let Some(reference) = taovm_images::reference_for_url(&request.url) {
        let digest = Sha256Digest::from_hex(reference.sha256)
            .map_err(|_| request_rejected("内置参考记录的摘要无效，已停止".to_owned()))?;
        return Ok(Some((digest, Some(reference.size_bytes))));
    }
    Ok(None)
}

/// Target path for the request, using the same trim the downloader applies.
fn target_path(request: &ImageDownloadRequest) -> PathBuf {
    Path::new(request.directory.trim()).join(request.file_name.trim())
}

/// Rejects a link, directory or unreadable entry at the target path; a missing
/// entry is a normal `None`.
fn existing_target(path: &Path) -> Result<Option<fs::Metadata>, ServiceError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if crate::managed::is_link(&metadata) => Err(target_mismatch(
            path,
            "已存在的同名目标是链接或重解析点，TaoVM 不会跟随",
        )),
        Ok(metadata) if metadata.is_file() => Ok(Some(metadata)),
        Ok(_) => Err(target_mismatch(path, "已存在的同名目标不是普通文件")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(ServiceError::new(
            ServiceErrorCode::Storage,
            format!("无法检查目标文件：{}（{error}）", path.display()),
        )
        .with_hint("确认目标目录可读后重试；未建立任何网络连接")
        .retryable(true)),
    }
}

/// Only a `.ipsw` file name is offered to the automatic import path. The content
/// is still validated by the inspector; the extension decides whether the product
/// promises import at all, so an ISO is never reported as an import failure.
fn is_ipsw_name(name: &str) -> bool {
    name.trim().to_ascii_lowercase().ends_with(".ipsw")
}

/// A target that exists with different or unverifiable bytes is never replaced.
fn target_mismatch(path: &Path, reason: &str) -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::ImageRejected,
        format!("{reason}：{}", path.display()),
    )
    .with_hint("换一个文件名，或先移走原文件后重试；TaoVM 不会覆盖已有文件")
}

/// Maps managed-copy phases onto the download task vocabulary.
fn map_copy_phase(phase: crate::managed::CopyPhase) -> ImageDownloadPhase {
    match phase {
        crate::managed::CopyPhase::Hashing => ImageDownloadPhase::Hashing,
        crate::managed::CopyPhase::Copying => ImageDownloadPhase::Copying,
        crate::managed::CopyPhase::Verifying => ImageDownloadPhase::CopyVerifying,
        crate::managed::CopyPhase::Publishing => ImageDownloadPhase::CopyPublishing,
    }
}

/// Convert the application request into the downloader request.
///
/// Trimming happens here once so the file name the user sees is the name that is
/// validated and published.
fn download_request(request: &ImageDownloadRequest) -> DownloadRequest {
    let mut target = DownloadRequest::new(
        request.url.trim().to_owned(),
        PathBuf::from(request.directory.trim()),
        request.file_name.trim().to_owned(),
    );
    if let Some(expected) = request
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        target = target.with_expected_sha256(expected);
    }
    target
}

/// Reject a request the view could have validated.
fn request_rejected(message: String) -> ServiceError {
    ServiceError::new(ServiceErrorCode::ImageRejected, message)
        .with_hint("检查下载地址、保存文件夹与文件名后重试；只接受 HTTPS，且不会覆盖同名文件")
}

/// Watches the pause and cancel tokens and forwards either into the downloader.
///
/// The downloader polls its own token every 100 ms, including during a stalled
/// read and during rate limiting. A 25 ms copy keeps both stop paths responsive
/// without changing the downloader's tested cancellation semantics. `Drop` stops
/// the thread so an early validation error cannot leak it.
struct CancelWatch {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl CancelWatch {
    /// Start the watchdog for one attempt.
    fn start(pause: CancelToken, cancel: CancelToken, target: DownloadCancel) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let watch_stop = stop.clone();
        let handle = thread::Builder::new()
            .name("taovm-image-download".to_owned())
            .spawn(move || {
                while !watch_stop.load(Ordering::Relaxed) {
                    if pause.is_cancelled() || cancel.is_cancelled() {
                        target.cancel();
                        return;
                    }
                    thread::sleep(CANCEL_POLL);
                }
            })
            // If the watchdog cannot start, the progress sink still forwards a
            // cancellation on the next bounded callback; the transfer remains
            // correct but may stop later than usual.
            .ok();
        Self { stop, handle }
    }

    /// Stop the watchdog and wait for it.
    fn stop(mut self) {
        self.shutdown();
    }

    /// Shared shutdown used by the explicit stop and by `Drop`.
    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for CancelWatch {
    /// Stop the watchdog even on an early return, so no thread outlives the task.
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Forwards download progress and mirrors an in-progress stop request.
///
/// The sink runs inline in the transfer loop, so it only stores atomics on the
/// UI side; the actual work is reading an `Arc<AtomicBool>`.
struct DownloadSink {
    observer: Arc<dyn ImageDownloadObserver>,
    download_cancel: DownloadCancel,
    pause: CancelToken,
    cancel: CancelToken,
}

impl ProgressSink for DownloadSink {
    /// Mirrors a pending stop and forwards the phase; the sink runs inline in
    /// the transfer loop, so it only touches atomics on the UI side.
    fn on_progress(&mut self, progress: DownloadProgress) {
        if self.pause.is_cancelled() || self.cancel.is_cancelled() {
            self.download_cancel.cancel();
        }
        self.observer.observe(ImageDownloadProgress::new(
            map_download_phase(progress.phase),
            progress.processed,
            progress.total,
        ));
    }
}

/// Maps the downloader's phases onto the application vocabulary without adding
/// a UI dependency.
fn map_download_phase(phase: taovm_download::Phase) -> ImageDownloadPhase {
    use taovm_download::Phase;
    match phase {
        Phase::Preparing => ImageDownloadPhase::Preparing,
        Phase::Rehashing => ImageDownloadPhase::Rehashing,
        Phase::Connecting => ImageDownloadPhase::Connecting,
        Phase::Transferring => ImageDownloadPhase::Transferring,
        Phase::Finalizing => ImageDownloadPhase::Finalizing,
        Phase::Publishing => ImageDownloadPhase::Publishing,
        // `Phase` is non-exhaustive; a future phase is reported as preparation
        // rather than guessed as transfer progress.
        _ => ImageDownloadPhase::Preparing,
    }
}

/// Forwards existing-file hashing progress to the download task card.
struct ExistingFileSink {
    observer: Arc<dyn ImageDownloadObserver>,
}

impl HashSink for ExistingFileSink {
    /// The hash of an existing target is one "核对已有文件" phase; the file is not
    /// part of a transfer, so the task card must not show transfer progress.
    fn on_progress(&mut self, progress: HashProgress) {
        self.observer.observe(ImageDownloadProgress::new(
            ImageDownloadPhase::CheckingExisting,
            progress.processed,
            progress.total,
        ));
    }
}

/// Adapts the catalog import observer onto the download observer.
struct ImportSink {
    observer: Arc<dyn ImageDownloadObserver>,
}

impl ImageImportObserver for ImportSink {
    /// Renames the catalog phases so the task card shows one vocabulary while the
    /// import runs behind the download.
    fn observe(&self, progress: ImageImportProgress) {
        let phase = match progress.phase {
            ImageImportPhase::Inspecting => ImageDownloadPhase::Inspecting,
            ImageImportPhase::Hashing => ImageDownloadPhase::Hashing,
            ImageImportPhase::Committing => ImageDownloadPhase::Committing,
            ImageImportPhase::Verifying => ImageDownloadPhase::Verifying,
            ImageImportPhase::Copying => ImageDownloadPhase::Copying,
            ImageImportPhase::CopyVerifying => ImageDownloadPhase::CopyVerifying,
            ImageImportPhase::CopyPublishing => ImageDownloadPhase::CopyPublishing,
        };
        self.observer.observe(ImageDownloadProgress::new(
            phase,
            progress.processed,
            progress.total,
        ));
    }
}

/// Keep a verified download when only the catalog step failed.
///
/// Retrying the whole download would hit "target exists" and delete nothing, so
/// the hint points at the existing manual import instead. The error keeps its
/// original category (busy/corrupt/cancelled) so the UI can still explain why the
/// commit failed.
fn import_failure(
    error: ServiceError,
    downloaded_path: &str,
    managed_path: Option<&str>,
) -> ServiceError {
    let kept = match managed_path {
        Some(managed) => {
            format!("{managed}（下载原文件仍在 {downloaded_path}）")
        }
        None => downloaded_path.to_owned(),
    };
    let retryable = false;
    if error.code() == ServiceErrorCode::Cancelled {
        return ServiceError::new(
            ServiceErrorCode::ImageDownloadFailed,
            "下载已完成，但入库前收到取消请求；镜像库未写入任何引用",
        )
        .with_hint(format!("文件保留在 {kept}"))
        .retryable(retryable);
    }
    if error.code() == ServiceErrorCode::ImageRejected {
        return ServiceError::new(
            ServiceErrorCode::ImageDownloadFailed,
            format!("文件已下载，但未写入镜像库：{}", error.message()),
        )
        .with_hint(format!(
            "文件保留在 {kept}；自动入库仅支持包含 BuildManifest.plist 的 Apple IPSW；该文件不会加入镜像库，也不会被删除"
        ))
        .retryable(retryable);
    }
    ServiceError::new(
        ServiceErrorCode::ImageDownloadFailed,
        format!("文件已下载，但写入镜像库失败：{}", error.message()),
    )
    .with_hint(format!(
        "文件保留在 {kept}；修复原因后用“导入镜像”选择该文件完成入库，不需要重新下载"
    ))
    .retryable(retryable)
}

/// Fully re-reads a library file before reporting it as reused.
///
/// A catalog `Present` value is a stat identity, not content proof. The known
/// digest makes a full read affordable compared with re-downloading, and a
/// mismatch or I/O failure lets the caller fall through to a fresh download.
fn verify_existing_file(
    path: &str,
    expected: Sha256Digest,
    cancel: &CancelToken,
    observer: Arc<dyn ImageDownloadObserver>,
) -> Result<(), ServiceError> {
    let bridge = crate::images::CancelBridge::new(cancel.clone());
    let mut sink = ExistingFileSink { observer };
    let result = taovm_images::hash_file(
        Path::new(path),
        &taovm_images::HashOptions {
            cancel: bridge.image_token(),
            ..Default::default()
        },
        &mut sink,
    );
    bridge.stop();
    let report = result.map_err(crate::images::map_image_error)?;
    if report.digest != expected {
        return Err(target_mismatch(
            Path::new(path),
            "镜像库文件的摘要与已知值不一致",
        ));
    }
    Ok(())
}

/// Wrap an import failure for an existing target. This path did not download
/// anything, so saying "文件已下载" would be false; the hint points at the target
/// (and at a managed copy when one was created).
fn existing_import_failure(error: ServiceError, path: &str) -> ServiceError {
    let hint = error.hint().unwrap_or("未写入镜像库").to_owned();
    ServiceError::new(
        ServiceErrorCode::ImageDownloadFailed,
        format!("目标文件已存在，但未写入镜像库：{}", error.message()),
    )
    .with_hint(format!("文件保留在 {path}；{hint}"))
    .retryable(false)
}

/// Classify a downloader failure for the task card.
///
/// No message includes the URL: `DownloadError` itself never carries one, and the
/// only dynamic values used here are local paths, fixed status codes and digest
/// hex. Retryability follows "does the bytes on disk remain usable": a transport,
/// timeout or disk failure is retryable, while a rejected source, an existing
/// target or a digest mismatch requires the user to change something first.
fn map_download_error(error: DownloadError) -> ServiceError {
    use DownloadError as E;
    match error {
        E::InvalidSource { .. } => request_rejected(
            "下载地址不符合安全要求：只接受 HTTPS，地址不能包含用户名或密码".to_owned(),
        )
        .with_hint("从系统提供方页面复制下载直链；TaoVM 不登录、不保存地址"),
        E::ForbiddenTarget { .. } => ServiceError::new(
            ServiceErrorCode::ImageRejected,
            "服务器重定向到本机或内网地址，已拒绝下载",
        )
        .with_hint("使用系统提供方的官方直链；不要通过未知短链或跳转页下载"),
        E::TooManyRedirects { limit } => ServiceError::new(
            ServiceErrorCode::ImageDownloadFailed,
            format!("重定向超过 {limit} 次，已停止"),
        )
        .with_hint("改用最终下载地址后重试"),
        E::UnsafeTarget { path, .. } => ServiceError::new(
            ServiceErrorCode::ImageRejected,
            format!("保存位置或文件名不安全：{}", path.display()),
        )
        .with_hint(
            "选择已存在的文件夹；文件名不能包含路径分隔符、Windows 保留设备名，也不能以空格或句点结尾",
        ),
        E::TargetReserved { path } => ServiceError::new(
            ServiceErrorCode::ImageRejected,
            format!(
                "保存文件夹属于 TaoVM 自己的数据目录，不能作为下载目标：{}",
                path.display()
            ),
        )
        .with_hint(
            "选择数据目录以外的现有文件夹；托管副本由 TaoVM 自己写入 images/managed，不需要手动指定",
        ),
        E::PreserveUnsupported { path } => ServiceError::new(
            ServiceErrorCode::ImageRejected,
            format!("无法在不覆盖现有文件的情况下另存临时文件：{}", path.display()),
        )
        .with_hint("用文件管理器把 .part 与 .part.json 移到别处；TaoVM 不会覆盖、删除或截断任何文件"),
        E::TargetExists { path } => ServiceError::new(
            ServiceErrorCode::ImageRejected,
            format!("目标文件已存在，TaoVM 不会覆盖：{}", path.display()),
        )
        .with_hint("换一个文件名；若文件已下载完成，可直接用“导入镜像”选择它入库"),
        E::PublishUnsupported { path } => ServiceError::new(
            ServiceErrorCode::ImageRejected,
            format!(
                "目标文件系统不支持不覆盖发布（硬链接），未发布：{}",
                path.display()
            ),
        )
        .with_hint(
            "把下载目录换到 NTFS/APFS 本地目录后重试；临时文件保留在原目录，TaoVM 不会用可覆盖的改名回退",
        ),
        E::Busy { path } => ServiceError::new(
            ServiceErrorCode::ImageDownloadFailed,
            format!("另一个任务正在写同一个临时文件：{}", path.display()),
        )
        .with_hint("等待当前下载结束，或换一个文件名")
        .retryable(true),
        E::PartialForeign { path } => ServiceError::new(
            ServiceErrorCode::ImageRejected,
            format!(
                "同名临时文件无法证明属于这个地址，已停止且未删除：{}",
                path.display()
            ),
        )
        .with_hint(
            "换一个文件名，或粘贴原来生成该临时文件的地址后再处理；TaoVM 不会删除无法证明归属的 .part",
        ),
        E::PartialChanged { path } => ServiceError::new(
            ServiceErrorCode::ImagePartialUnusable,
            format!(
                "临时文件内容与暂停记录不一致，已停止且未删除：{}",
                path.display()
            ),
        )
        .with_hint(
            "粘贴原来生成该临时文件的链接后点“保留并另存”，把 .part 与 .part.json 移到 recovery 名称；TaoVM 不会截断、删除或发布被替换的字节",
        ),
        E::Io { path, .. } => ServiceError::new(
            ServiceErrorCode::ImageDownloadFailed,
            format!("写入或读取失败：{}", path.display()),
        )
        .with_hint("确认目标磁盘可写、空间足够后重试；已下载的部分会保留")
        .retryable(true),
        E::Http {
            status: Some(401 | 403),
            ..
        } => ServiceError::new(
            ServiceErrorCode::ImageRejected,
            "该地址需要登录（HTTP 401/403），TaoVM 不会代为登录",
        )
        .with_hint(
            "TaoVM 不保存、不转发 Apple ID 或其他官方凭据；请在官网登录后取得直链，或手动下载后用“导入镜像”选择文件",
        ),
        E::Http {
            status: Some(status),
            ..
        } => ServiceError::new(
            ServiceErrorCode::ImageDownloadFailed,
            format!("服务器返回 HTTP {status}"),
        )
        .with_hint("检查地址是否仍有效；5xx 可稍后重试，已下载的部分会保留")
        .retryable(status >= 500),
        E::Http { .. } => ServiceError::new(
            ServiceErrorCode::ImageDownloadFailed,
            "网络请求失败（连接中断或响应无效）",
        )
        .with_hint("检查网络后重试；已下载的部分会保留")
        .retryable(true),
        E::Timeout { .. } => ServiceError::new(
            ServiceErrorCode::ImageDownloadFailed,
            "连接或读取超时",
        )
        .with_hint("检查网络后重试；已下载的部分会保留")
        .retryable(true),
        E::TooLarge { limit, .. } => ServiceError::new(
            ServiceErrorCode::ImageRejected,
            format!("镜像超过 {} GB 上限", limit / (1024 * 1024 * 1024)),
        )
        .with_hint("当前只允许单个镜像不超过 32 GB；确认地址指向的是系统镜像"),
        E::RangeMismatch { .. } => ServiceError::new(
            ServiceErrorCode::ImageDownloadFailed,
            "服务器返回的断点范围无法安全续传",
        )
        .with_hint("重试会从零重新下载，不会把不同版本的内容拼接在一起")
        .retryable(true),
        E::Incomplete { received, expected } => ServiceError::new(
            ServiceErrorCode::ImageDownloadFailed,
            match expected {
                Some(expected) => format!("下载中断：已收到 {received}/{expected} 字节"),
                None => format!("下载中断：已收到 {received} 字节"),
            },
        )
        .with_hint("重试会从已完成的字节继续，不会重新下载全部内容")
        .retryable(true),
        E::InsufficientDisk {
            required,
            available,
            ..
        } => ServiceError::new(
            ServiceErrorCode::ImageRejected,
            format!(
                "磁盘空间不足：需要 {required} 字节，当前可用 {available} 字节（含保留空间）"
            ),
        )
        .with_hint("释放目标磁盘空间后重试；TaoVM 不会自动清理其他文件")
        .retryable(true),
        E::DigestInvalid => request_rejected(
            "期望的 SHA-256 必须是 64 位十六进制".to_owned(),
        )
        .with_hint("从官方校验页复制完整摘要，或留空只计算本地摘要"),
        E::DigestMismatch { expected, actual } => ServiceError::new(
            ServiceErrorCode::ImageDownloadFailed,
            format!("SHA-256 不一致：期望 {expected}，实际 {actual}"),
        )
        .with_hint("确认地址与校验页来自同一版本；未通过校验的文件不会入库，临时文件已删除"),
        E::Cancelled => ServiceError::cancelled(),
        E::InvalidPolicy { .. } => ServiceError::new(
            ServiceErrorCode::ImageDownloadFailed,
            "下载策略无效，已停止",
        )
        .with_hint("重新选择限速或重开应用后再试"),
        E::Internal { .. } => ServiceError::new(
            ServiceErrorCode::ImageDownloadFailed,
            "下载内部错误，已停止",
        )
        .with_hint("重试；若持续失败请记录错误码"),
        _ => ServiceError::new(
            ServiceErrorCode::ImageDownloadFailed,
            "下载失败，已停止",
        )
        .with_hint("检查地址与网络后重试"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The production policy must keep the product size cap and the user's
    /// pacing choice, and must never pick the loopback test transport. A future
    /// edit that quietly raises the cap or allows plain HTTP would make every
    /// download test pass while the product became less safe.
    #[test]
    fn production_policy_keeps_the_cap_rate_and_https() {
        let request = ImageDownloadRequest::new(
            "https://updates.example.invalid/image.ipsw",
            "D:\\downloads",
            "image.ipsw",
        )
        .with_speed_limit(Some(5_000_000));
        let policy = download_policy(Path::new("C:\\TaoVM"), &request);
        assert_eq!(policy.max_bytes, IMAGE_DOWNLOAD_MAX_BYTES);
        assert_eq!(policy.max_bytes_per_second, Some(5_000_000));
        assert_eq!(
            policy.reserved_roots,
            vec![std::path::PathBuf::from("C:\\TaoVM")]
        );
        assert!(matches!(
            policy.transport,
            taovm_download::Transport::HttpsOnly
        ));
    }

    /// A filesystem without hard links gets a clear, non-retryable explanation;
    /// it must not be reported as a generic I/O failure or silently replaced by a
    /// rename-based publication.
    #[test]
    fn publish_unsupported_has_an_actionable_error() {
        let error = map_download_error(DownloadError::PublishUnsupported {
            path: PathBuf::from("E:\\images\\image.ipsw"),
        });
        assert_eq!(error.code(), ServiceErrorCode::ImageRejected);
        assert!(error.message().contains("硬链接"), "{}", error.message());
        assert!(!error.is_retryable());
        assert!(error.hint().unwrap_or_default().contains("NTFS"));
    }
}
