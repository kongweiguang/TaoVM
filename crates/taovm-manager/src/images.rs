// @author kongweiguang

//! Native image library adapter.
//!
//! This is the only place that opens `taovm-images`. The UI calls the
//! `WorkbenchBackend` contract; this module runs inspection, streaming hashes and
//! SQLite work on the caller's worker thread and maps failures onto stable
//! application codes. Two invariants are enforced here rather than in the view:
//!
//! * Listing only stats referenced paths. It never hashes, so opening the page or
//!   the wizard cannot start a multi-gigabyte read.
//! * Removal is refused while a machine binds the reference. The catalog and the
//!   machine database are separate files, so there is no cross-database
//!   transaction; the check is re-run against a fresh machine list immediately
//!   before the delete and any concurrent binding after that point remains a
//!   documented, non-destructive race (the machine keeps its digest snapshot).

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
    CancelToken, ImageBootModes, ImageContainer, ImageImportObserver, ImageImportPhase,
    ImageImportProgress, ImageImportRequest, ImageImportResult, ImageLibrary, ImageLibraryIssue,
    ImageLibraryView, ImageMachineUsage, ImagePresence, ImageRecord, ImageScanCandidate,
    ImageScanResult, ImageUsage, MachineService, ServiceError, ServiceErrorCode,
};
use taovm_domain::{GuestFamily, ImageArch, ImageBinding, ImageTrust, Machine};
use taovm_images::{
    CatalogReference, ChangedPathPolicy, CommitCheck, ContainerKind, FileIdentity, ImageCatalog,
    ImageError, ImageInspector, ImageOrigin, ImportOptions, ImportOutcome, IpswInspector,
    IsoInspector, Progress, ProgressPhase, ProgressSink, Sha256Digest,
};

/// Maximum number of `.ipsw` files returned by one directory scan. The cap keeps
/// a huge folder from turning the UI response into an unbounded payload; the
/// result reports `truncated` so the user knows to narrow the folder.
const MAX_SCAN_CANDIDATES: usize = 64;

/// How often the cancellation bridge copies the application token into the image
/// library token. Short enough that a cancel feels immediate, long enough that an
/// import does not spin a core.
const CANCEL_POLL: Duration = Duration::from_millis(25);

/// Image library rooted at one data directory. The catalog lives in
/// `<data_root>/images/catalog.sqlite`, never in `state.db`.
pub struct ImageWorkspace {
    data_root: PathBuf,
}

impl ImageWorkspace {
    /// Bind the workspace to a data root. No directory or file is created here;
    /// opening the catalog is deferred to the first list/import call.
    pub fn new(data_root: impl Into<PathBuf>) -> Self {
        Self {
            data_root: data_root.into(),
        }
    }

    /// 只读数据根，用于诊断与测试；调用方不直接拼接 catalog 路径。
    pub fn data_root(&self) -> &Path {
        &self.data_root
    }

    /// Open the catalog with the library's own ownership and schema checks.
    fn open_catalog(&self) -> Result<ImageCatalog, ServiceError> {
        ImageCatalog::open(&self.data_root).map_err(map_catalog_error)
    }

    /// Read the library and derive presence by stat only. A malformed row is
    /// reported with its ref id; it does not hide healthy references and remains
    /// removable by id.
    pub fn list(&self) -> Result<ImageLibraryView, ServiceError> {
        let catalog = self.open_catalog()?;
        let (references, bad_rows) = catalog
            .list_references_tolerant()
            .map_err(map_catalog_error)?;
        let mut images = Vec::with_capacity(references.len());
        for reference in references {
            let presence = observe_presence(&reference);
            images.push(record_from_reference(&reference, presence));
        }
        images.sort_by(|left, right| {
            right
                .last_seen_at
                .cmp(&left.last_seen_at)
                .then_with(|| left.display_name.cmp(&right.display_name))
        });
        let issues = bad_rows
            .into_iter()
            .map(|issue| ImageLibraryIssue {
                reference_id: (issue.ref_id > 0).then_some(issue.ref_id),
                message: format!("镜像引用 {} 无法解码：{}", issue.ref_id, issue.detail),
            })
            .collect();
        Ok(ImageLibraryView { images, issues })
    }

    /// Finds a present reference by content digest without hashing.
    ///
    /// Used before a download so a known digest (the user's expected value or a
    /// built-in Apple record) can reuse an existing image instead of transferring
    /// tens of gigabytes again. Only a `Present` file is returned; a missing or
    /// changed file cannot satisfy the request.
    pub fn find_present_by_digest(
        &self,
        sha256: &str,
    ) -> Result<Option<ImageRecord>, ServiceError> {
        let catalog = self.open_catalog()?;
        let (references, _) = catalog
            .list_references_tolerant()
            .map_err(map_catalog_error)?;
        for reference in references {
            if !reference.sha256.to_string().eq_ignore_ascii_case(sha256) {
                continue;
            }
            let presence = observe_presence(&reference);
            if presence.is_usable() {
                return Ok(Some(record_from_reference(&reference, presence)));
            }
        }
        Ok(None)
    }

    /// Read one reference with derived presence. Used by source-evidence checks
    /// (preflight) so the live catalog row, not the machine's historical
    /// snapshot, decides the current trust.
    pub fn record(&self, reference_id: i64) -> Result<Option<ImageRecord>, ServiceError> {
        let catalog = self.open_catalog()?;
        let Some(reference) = catalog
            .get_reference(reference_id)
            .map_err(map_catalog_error)?
        else {
            return Ok(None);
        };
        let presence = observe_presence(&reference);
        Ok(Some(record_from_reference(&reference, presence)))
    }

    /// Import one file. Everything here runs on the caller's worker thread.
    ///
    /// `origin` records where the bytes came from (`LocalFile` for the import
    /// panel, `HttpsDownload` for the download adapter). It is deliberately a
    /// parameter instead of being inferred: only the caller knows whether the
    /// user selected a file or confirmed a download, and guessing would make an
    /// unverified source look more trustworthy than it is.
    ///
    /// `commit_check` runs inside the catalog write transaction only when an
    /// existing reference would be replaced. It lets the assembly refuse a swap
    /// while a machine still binds the old content, without holding a lock during
    /// the long hash.
    pub fn import(
        &self,
        request: &ImageImportRequest,
        origin: ImageOrigin,
        cancel: &CancelToken,
        observer: Arc<dyn ImageImportObserver>,
        commit_check: Option<CommitCheck>,
    ) -> Result<ImageImportResult, ServiceError> {
        let path = request.path.trim();
        if path.is_empty() {
            return Err(image_rejected(
                "镜像路径为空",
                "选择或粘贴一个本地 IPSW 文件路径",
            ));
        }
        let expected = parse_expected(request.expected_sha256.as_deref())?;
        // Detect the container by content before any managed copy: an invalid or
        // compressed file must not be streamed into the data root first.
        let container = taovm_images::detect_container(Path::new(path)).map_err(map_image_error)?;
        let inspector: &dyn ImageInspector = match container {
            ContainerKind::Zip => &IpswInspector,
            ContainerKind::Iso => &IsoInspector,
            ContainerKind::Unknown => {
                return Err(image_rejected(
                    "无法识别镜像容器：既不是 Apple IPSW，也不是 ISO 9660",
                    "TaoVM 按文件内容识别，不按扩展名猜测；请选择 IPSW、Ubuntu ISO 或 Windows 11 ISO",
                ));
            }
        };
        let mut import_path = PathBuf::from(path);
        let mut import_origin = origin;
        let mut import_expected = expected;
        let mut managed_path: Option<PathBuf> = None;
        if request.managed_copy {
            // The copy runs before the catalog connection is opened and owns its
            // own progress/cancel path. The source stays untouched; the catalog
            // will reference the verified content-addressed copy.
            let store = crate::managed::ManagedStore::new(&self.data_root);
            let progress_observer = observer.clone();
            let copy = store.copy(&import_path, expected, None, cancel, &mut |progress| {
                let phase = match progress.phase {
                    crate::managed::CopyPhase::Hashing => ImageImportPhase::Hashing,
                    crate::managed::CopyPhase::Copying => ImageImportPhase::Copying,
                    crate::managed::CopyPhase::Verifying => ImageImportPhase::CopyVerifying,
                    crate::managed::CopyPhase::Publishing => ImageImportPhase::CopyPublishing,
                };
                progress_observer.observe(ImageImportProgress {
                    phase,
                    processed: progress.processed,
                    total: progress.total,
                });
            })?;
            import_path = copy.path;
            import_origin = ImageOrigin::ManagedCopy;
            import_expected = Some(copy.sha256);
            managed_path = Some(import_path.clone());
        }
        let mut catalog = self.open_catalog()?;
        let bridge = CancelBridge::new(cancel.clone());
        let mut progress = ObserverSink::new(observer, cancel.clone(), bridge.image_token());
        let on_changed = if request.replace_changed {
            ChangedPathPolicy::ReplaceReference
        } else {
            ChangedPathPolicy::Reject
        };
        let options = ImportOptions {
            origin: import_origin,
            expected_sha256: import_expected,
            limits: Default::default(),
            iso_limits: Default::default(),
            cancel: bridge.image_token(),
            on_changed,
            commit_check,
        };
        let outcome = catalog
            .import_image(inspector, &import_path, &options, &mut progress)
            .map_err(|error| {
                let mapped = map_image_error(error);
                match &managed_path {
                    Some(path) => {
                        let hint = mapped.hint().unwrap_or("").to_owned();
                        mapped.with_hint(format!(
                            "托管副本保留在 {}；原文件未修改；{hint}",
                            path.display()
                        ))
                    }
                    None => mapped,
                }
            })?;
        bridge.stop();
        let reference = outcome.reference().clone();
        let presence = observe_presence(&reference);
        let record = record_from_reference(&reference, presence);
        match outcome {
            ImportOutcome::Imported {
                deduplicated,
                hash_computed,
                replaced,
                ..
            } => Ok(ImageImportResult {
                record,
                deduplicated,
                hash_computed,
                replaced,
                metadata_refreshed: false,
            }),
            ImportOutcome::Unchanged {
                hash_computed,
                metadata_refreshed,
                ..
            } => Ok(ImageImportResult {
                record,
                deduplicated: false,
                hash_computed,
                replaced: false,
                metadata_refreshed,
            }),
        }
    }

    /// Advisory pre-check for an explicit replacement: if the path already has a
    /// reference, run the same usage check before spending minutes hashing. The
    /// authoritative check still runs inside the commit transaction.
    pub fn precheck_replace(&self, path: &str, check: &CommitCheck) -> Result<(), ServiceError> {
        let catalog = self.open_catalog()?;
        let Some(reference) = catalog
            .find_reference_by_path(Path::new(path))
            .map_err(map_catalog_error)?
        else {
            return Ok(());
        };
        // An unchanged file is not a replacement; the import will take the
        // identity fast path. Do not block it merely because the reference is
        // currently bound by a machine.
        if let Ok(metadata) = fs::symlink_metadata(Path::new(path))
            && metadata.is_file()
            && FileIdentity::from_metadata(&metadata).matches(&reference.identity)
        {
            return Ok(());
        }
        check.call(reference.ref_id).map_err(map_image_error)
    }

    /// Non-recursive scan of one explicit directory. Extension filtering only
    /// selects candidates; the import still validates content and never derives
    /// version information from the name.
    pub fn scan_directory(&self, directory: &str) -> Result<ImageScanResult, ServiceError> {
        let directory = directory.trim();
        if directory.is_empty() {
            return Err(image_rejected(
                "目录路径为空",
                "选择要扫描的文件夹；只扫描这一层，不递归",
            ));
        }
        let directory = Path::new(directory);
        if !directory.is_absolute() {
            return Err(image_rejected(
                "目录必须是绝对路径",
                "选择完整路径，TaoVM 不会相对当前工作目录猜测",
            ));
        }
        let metadata = fs::symlink_metadata(directory).map_err(|error| {
            image_rejected(
                format!("无法读取目录：{error}"),
                "确认目录存在且当前用户可以读取",
            )
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(image_rejected(
                "所选路径不是普通目录",
                "选择真实文件夹；链接和重解析点不会被扫描",
            ));
        }
        let entries = fs::read_dir(directory).map_err(|error| {
            image_rejected(format!("无法列出目录内容：{error}"), "确认目录权限后重试")
        })?;
        let mut candidates = Vec::new();
        let mut skipped = 0_usize;
        let mut truncated = false;
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            };
            let path = entry.path();
            let is_candidate = entry.file_name().to_str().is_some_and(|name| {
                let lower = name.to_ascii_lowercase();
                lower.ends_with(".ipsw") || lower.ends_with(".iso")
            }) && fs::symlink_metadata(&path)
                .map(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
                .unwrap_or(false);
            if !is_candidate {
                skipped += 1;
                continue;
            }
            if candidates.len() >= MAX_SCAN_CANDIDATES {
                truncated = true;
                continue;
            }
            let size_bytes = fs::symlink_metadata(&path)
                .map(|metadata| metadata.len())
                .unwrap_or(0);
            candidates.push(ImageScanCandidate {
                path: path.to_string_lossy().into_owned(),
                display_name: entry.file_name().to_string_lossy().into_owned(),
                size_bytes,
            });
        }
        candidates.sort_by(|left, right| left.display_name.cmp(&right.display_name));
        Ok(ImageScanResult {
            directory: directory.to_string_lossy().into_owned(),
            candidates,
            skipped,
            truncated,
        })
    }

    /// Relocate one reference after the user moved the file.
    pub fn relocate(&self, reference_id: i64, new_path: &str) -> Result<ImageRecord, ServiceError> {
        let path = new_path.trim();
        if path.is_empty() {
            return Err(image_rejected("新路径为空", "选择文件被移动到的位置"));
        }
        let mut catalog = self.open_catalog()?;
        let reference = catalog
            .relocate_reference(reference_id, Path::new(path))
            .map_err(map_image_error)?;
        let presence = observe_presence(&reference);
        Ok(record_from_reference(&reference, presence))
    }

    /// Explicit re-hash. `expected` is optional; without it the call proves the
    /// file still matches the stored digest but does not mark it source-verified.
    pub fn verify(
        &self,
        reference_id: i64,
        expected_sha256: Option<String>,
        cancel: &CancelToken,
        observer: Arc<dyn ImageImportObserver>,
    ) -> Result<ImageRecord, ServiceError> {
        let expected = parse_expected(expected_sha256.as_deref())?;
        let mut catalog = self.open_catalog()?;
        let bridge = CancelBridge::new(cancel.clone());
        let mut progress = ObserverSink::new(observer, cancel.clone(), bridge.image_token());
        let verified = catalog
            .verify_reference(reference_id, expected, &bridge.image_token(), &mut progress)
            .map_err(map_image_error)?;
        bridge.stop();
        let presence = observe_presence(&verified.reference);
        Ok(record_from_reference(&verified.reference, presence))
    }

    /// Remove a reference with the caller's usage check inside the catalog write
    /// transaction. A machine binding or an unreadable machine record refuses the
    /// remove without touching rows.
    pub fn remove_checked(
        &self,
        reference_id: i64,
        check: CommitCheck,
    ) -> Result<(), ServiceError> {
        let mut catalog = self.open_catalog()?;
        catalog
            .remove_reference_checked(reference_id, Some(&check))
            .map_err(map_image_error)?;
        Ok(())
    }

    /// Run a short action while holding the catalog write lock. The action may
    /// read the catalog and write the machine database; it must not hold the lock
    /// for inspection or hashing.
    pub fn with_catalog_write_guard<T>(
        &self,
        action: impl FnOnce(&ImageCatalog) -> Result<T, ServiceError>,
    ) -> Result<T, ServiceError> {
        let catalog = self.open_catalog()?;
        catalog
            .with_write_guard(|| action(&catalog))
            .map_err(map_catalog_error)?
    }

    /// Build a binding from the live catalog row, rejecting a stale snapshot.
    ///
    /// The digest identifies content, so a mismatch means the reference was
    /// removed/re-imported or the wizard held a row that no longer exists. A
    /// missing file is also rejected: creating a machine with an already-missing
    /// medium would only move the failure to install time.
    pub fn current_binding(&self, expected: &ImageBinding) -> Result<ImageBinding, ServiceError> {
        let catalog = self.open_catalog()?;
        current_binding_in(&catalog, expected)
    }
}

/// Validate a binding snapshot against the catalog and the file's current
/// presence. Shared by create and explicit rebind so both use one rule.
pub(crate) fn current_binding_in(
    catalog: &ImageCatalog,
    expected: &ImageBinding,
) -> Result<ImageBinding, ServiceError> {
    let reference = catalog
        .get_reference(expected.reference_id)
        .map_err(map_catalog_error)?
        .ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::ImageStaleBinding,
                format!("镜像「{}」已不在镜像库中", expected.display_name),
            )
            .with_hint("重新选择镜像；已填写配置不会丢失")
        })?;
    if reference.sha256.to_string() != expected.content_sha256 {
        return Err(ServiceError::new(
            ServiceErrorCode::ImageStaleBinding,
            format!(
                "镜像「{}」的内容已变化，不再是选择时的文件",
                expected.display_name
            ),
        )
        .with_hint("重新选择；TaoVM 不会把不同内容写到同一绑定上"));
    }
    if !observe_presence(&reference).is_usable() {
        return Err(ServiceError::new(
            ServiceErrorCode::ImageStaleBinding,
            format!("镜像「{}」当前不可用", expected.display_name),
        )
        .with_hint("在镜像库中重新定位或重新导入后再使用"));
    }
    let binding =
        binding_from_reference(&reference, taovm_images::APPLE_REFERENCES).ok_or_else(|| {
            ServiceError::new(
                ServiceErrorCode::ImageRejected,
                "所选镜像的格式或架构无法映射为可安装介质",
            )
        })?;
    Ok(binding)
}

/// Implement the application port on the assembly backend. This is where usage
/// becomes authoritative: the fresh machine list is read in the same call that
/// removes the reference.
impl ImageLibrary for ManagerBackend {
    /// Snapshot with stat-only presence; a list never hashes.
    fn list(&self) -> Result<ImageLibraryView, ServiceError> {
        self.images.list()
    }

    /// Long-running import; the adapter bridges the application cancel token.
    ///
    /// A managed copy writes tens of gigabytes into the data root, so it takes the
    /// same volume lease as a download: an active installation on that volume is
    /// refused, and an installation cannot start while the copy runs. A plain
    /// import only reads the user's file and is not gated.
    fn import(
        &self,
        request: &ImageImportRequest,
        cancel: &CancelToken,
        observer: Arc<dyn ImageImportObserver>,
    ) -> Result<ImageImportResult, ServiceError> {
        let _lease = if request.managed_copy {
            Some(self.begin_download_session(vec![volume_key(&self.data_root)], "镜像托管复制")?)
        } else {
            None
        };
        let service = self.service.clone();
        let check = CommitCheck::new(move |ref_id| machine_usage_check(&service, ref_id));
        // Advisory only: avoid a long hash when the reference is already used.
        // The commit check below remains authoritative under the write lock.
        if request.replace_changed {
            self.images.precheck_replace(&request.path, &check)?;
        }
        self.images.import(
            request,
            ImageOrigin::LocalFile,
            cancel,
            observer,
            Some(check),
        )
    }

    /// Refresh is the same stat-only read; the catalog is not rewritten.
    fn refresh(&self) -> Result<ImageLibraryView, ServiceError> {
        self.images.list()
    }

    /// Non-recursive candidate listing; nothing is imported or hashed.
    fn scan_directory(&self, directory: &str) -> Result<ImageScanResult, ServiceError> {
        self.images.scan_directory(directory)
    }

    /// Relocation is identity-checked by the library; a different file is rejected.
    fn relocate(&self, reference_id: i64, new_path: &str) -> Result<ImageRecord, ServiceError> {
        self.images.relocate(reference_id, new_path)
    }

    fn verify(
        &self,
        reference_id: i64,
        expected_sha256: Option<String>,
        cancel: &CancelToken,
        observer: Arc<dyn ImageImportObserver>,
    ) -> Result<ImageRecord, ServiceError> {
        self.images
            .verify(reference_id, expected_sha256, cancel, observer)
    }

    /// Remove with a usage check that runs inside the catalog write transaction.
    fn remove(&self, reference_id: i64) -> Result<(), ServiceError> {
        let service = self.service.clone();
        let check = CommitCheck::new(move |ref_id| machine_usage_check(&service, ref_id));
        self.images.remove_checked(reference_id, check)
    }

    /// Validate a create-time snapshot against the live catalog and file presence.
    fn validate_binding(&self, binding: &ImageBinding) -> Result<(), ServiceError> {
        self.images.current_binding(binding).map(|_| ())
    }
}

/// Cross-store usage check used by removal and replacement.
///
/// It runs while the catalog write lock is held, so a concurrent create/rebind
/// (which takes the same lock) cannot bind between this read and the write. A
/// damaged machine record makes usage unprovable and therefore refuses the
/// destructive catalog change rather than silently dropping a binding.
fn machine_usage_check(service: &MachineService, reference_id: i64) -> Result<(), ImageError> {
    // 已移除机器仍保留配置与磁盘绑定；镜像引用被它们占用时同样不能移除，
    // 否则恢复/永久删除前的机器会失去介质来源。
    let list = service
        .list_all_machines_report()
        .map_err(|_| ImageError::UsageUnverifiable)?;
    if !list.issues.is_empty() {
        return Err(ImageError::UsageUnverifiable);
    }
    if !usage_from_machines(&list.machines, reference_id).is_empty() {
        return Err(ImageError::ReferenceInUse {
            ref_id: reference_id,
        });
    }
    Ok(())
}

/// Group machine bindings by reference id. Kept pure so the cross-store
/// relationship is testable without SQLite.
pub(crate) fn machine_usage(machines: &[Machine]) -> Vec<ImageUsage> {
    let mut grouped: std::collections::BTreeMap<i64, Vec<ImageMachineUsage>> =
        std::collections::BTreeMap::new();
    for machine in machines {
        let Some(image) = machine.spec().image.as_ref() else {
            continue;
        };
        grouped
            .entry(image.reference_id)
            .or_default()
            .push(ImageMachineUsage {
                machine_id: machine.id(),
                name: machine.name().as_str().to_owned(),
            });
    }
    grouped
        .into_iter()
        .map(|(reference_id, mut machines)| {
            machines.sort_by(|left, right| left.name.cmp(&right.name));
            ImageUsage {
                reference_id,
                machines,
            }
        })
        .collect()
}

/// Usage for one reference id from a flat machine list.
pub(crate) fn usage_from_machines(
    machines: &[Machine],
    reference_id: i64,
) -> Vec<ImageMachineUsage> {
    machine_usage(machines)
        .into_iter()
        .find(|usage| usage.reference_id == reference_id)
        .map(|usage| usage.machines)
        .unwrap_or_default()
}

/// Reconcile the stored trust with the reviewed Apple records.
///
/// A stored `verified_reference` is accepted only when the row's digest, size
/// and manifest identity still match a record built into this binary; a forged
/// or stale claim is shown as unverified rather than trusted. `matched` is
/// returned even for an unverified reference so the UI can tell the user that an
/// explicit re-verify is available without implying the file is already proven.
pub(crate) fn reconcile_trust<'a>(
    reference: &CatalogReference,
    references: &'a [taovm_images::AppleReference],
) -> (ImageTrust, Option<&'a taovm_images::AppleReference>) {
    // Only IPSW facts are eligible for the built-in Apple table. An ISO row is
    // never compared with it, so a synthetic or corrupted ISO cannot become
    // "reviewed Apple content" even if a digest collides.
    let matched = reference.metadata.ipsw().and_then(|ipsw| {
        taovm_images::apple::match_reference(
            references,
            &reference.sha256,
            reference.size_bytes,
            ipsw.format,
            ipsw,
        )
    });
    let trust = match reference.trust {
        taovm_images::TrustState::ReferenceVerified if matched.is_some() => {
            ImageTrust::ReferenceVerified
        }
        taovm_images::TrustState::ReferenceVerified => ImageTrust::Unverified,
        taovm_images::TrustState::TrustedDigest => ImageTrust::VerifiedDigest,
        _ => ImageTrust::Unverified,
    };
    (trust, matched)
}

/// Maps library architecture values to the domain's binding vocabulary.
fn map_architectures(metadata: &taovm_images::ImageFacts) -> Vec<ImageArch> {
    metadata
        .architectures()
        .iter()
        .map(|arch| match arch {
            taovm_images::Architecture::Arm64 => ImageArch::Arm64,
            taovm_images::Architecture::X86_64 => ImageArch::X86_64,
            _ => ImageArch::Unknown,
        })
        .collect()
}

/// Container discriminator and display format label.
fn container_labels(format: taovm_images::ImageFormat) -> (ImageContainer, &'static str) {
    match format {
        taovm_images::ImageFormat::Ipsw => (ImageContainer::Ipsw, "IPSW"),
        taovm_images::ImageFormat::Iso => (ImageContainer::Iso, "ISO 9660"),
        _ => (ImageContainer::Ipsw, "未识别格式"),
    }
}

/// Convert a catalog row to the UI read model. The presence value is supplied by
/// the caller because it requires filesystem access the catalog does not own.
fn record_from_reference(reference: &CatalogReference, presence: ImagePresence) -> ImageRecord {
    record_from_reference_with_references(reference, presence, taovm_images::APPLE_REFERENCES)
}

/// Read-model conversion against an explicit reviewed table. Tests use this to
/// prove promotion and downgrade without a real Apple image.
pub(crate) fn record_from_reference_with_references(
    reference: &CatalogReference,
    presence: ImagePresence,
    references: &[taovm_images::AppleReference],
) -> ImageRecord {
    let metadata = &reference.metadata;
    let architectures = map_architectures(metadata);
    let (container, format_label) = container_labels(reference.format);
    let boot = metadata.iso().map(|iso| ImageBootModes {
        bios: iso.boot.bios,
        uefi: iso.boot.uefi,
    });
    let rootfs_verified = metadata
        .iso()
        .and_then(|iso| iso.rootfs.as_ref())
        .is_some_and(taovm_images::RootfsEvidence::verified);
    let rootfs_manifest_checked = metadata
        .iso()
        .and_then(|iso| iso.rootfs.as_ref())
        .is_some_and(|rootfs| rootfs.manifest_checked);
    let windows_media = metadata
        .iso()
        .and_then(|iso| iso.windows.as_ref())
        .map(|media| taovm_application::ImageWindowsMedia {
            format_label: media.kind.label().to_owned(),
            entry: media.entry.clone(),
            edition: media.edition().to_owned(),
            edition_count: u32::try_from(media.editions.len()).unwrap_or(u32::MAX),
            image_count: media.image_count,
            version: media.product_version.clone(),
            build: media.build_label(),
            is_windows_11: media.is_windows_11,
        });
    let efi_boot_file = metadata.iso().and_then(|iso| iso.efi_boot_file.clone());
    let (trust, matched) = reconcile_trust(reference, references);
    let source_reference = if trust == ImageTrust::ReferenceVerified {
        matched.map(|record| taovm_application::ImageSourceReference {
            source_url: record.source_url.to_owned(),
            product_version: record.product_version.to_owned(),
            product_build: record.product_build.to_owned(),
        })
    } else {
        None
    };
    let binding = binding_from_reference(reference, references);
    let bind_note = if binding.is_none() {
        bind_note_for(reference)
    } else {
        None
    };
    ImageRecord {
        reference_id: reference.ref_id,
        content_sha256: reference.sha256.to_string(),
        path: reference.path.to_string_lossy().into_owned(),
        display_name: reference.display_name.clone(),
        container,
        format_label: format_label.to_owned(),
        origin_label: match reference.origin {
            ImageOrigin::LocalFile => "本地文件".to_owned(),
            ImageOrigin::HttpsDownload => "HTTPS 下载（用户提供地址）".to_owned(),
            ImageOrigin::ManagedCopy => "托管副本".to_owned(),
            ImageOrigin::ReusedFile => "复用已有文件（未重新下载）".to_owned(),
            ImageOrigin::Unknown => "未知来源".to_owned(),
            _ => "未知来源".to_owned(),
        },
        platform: metadata.platform().to_owned(),
        product_version: metadata.product_version().to_owned(),
        product_build: metadata.product_build().to_owned(),
        architectures,
        size_bytes: reference.size_bytes,
        trust,
        boot,
        rootfs_verified,
        rootfs_manifest_checked,
        windows_media,
        efi_boot_file,
        bind_note,
        verified_at: reference.verified_at,
        source_reference,
        builtin_reference_known: matched.is_some(),
        last_seen_at: reference.last_seen_at,
        presence,
        binding,
    }
}

/// Why one row cannot be bound, using fixed product text.
///
/// The library warnings are English diagnostics; the UI shows one concise,
/// accurate Chinese reason instead of echoing untrusted or developer-facing text.
fn bind_note_for(reference: &CatalogReference) -> Option<String> {
    match reference.format {
        taovm_images::ImageFormat::Ipsw => {
            Some("机型列表未能识别出可用架构；镜像仍可保留在库中".to_string())
        }
        taovm_images::ImageFormat::Iso => {
            let iso = reference.metadata.iso()?;
            Some(iso_bind_note(iso))
        }
        _ => Some("容器格式无法映射为可安装介质".to_string()),
    }
}

/// Concise Chinese reason for an ISO that cannot be bound.
fn iso_bind_note(iso: &taovm_images::IsoMetadata) -> String {
    let windows_candidate = iso.windows.is_some() || iso.platform.starts_with("Windows");
    if windows_candidate {
        if iso
            .warnings
            .iter()
            .any(|warning| warning.contains("both Ubuntu live-media and Windows"))
        {
            return "ISO 同时包含 Ubuntu 与 Windows 安装证据，证据冲突，不能用于建机".to_string();
        }
        if iso.windows.is_none() {
            return "Windows 安装卷不是受支持的 WIM/ESD，或版本/架构元数据无法确认".to_string();
        }
        let media = iso.windows.as_ref().expect("checked above");
        if !media.is_windows_11 || !media.is_client {
            return format!(
                "不是受支持的 Windows 11 客户端安装卷（识别为 {}）",
                media.product_version
            );
        }
        if media.architecture != taovm_images::Architecture::X86_64 {
            return "Windows 11 x64 只接受 x86_64 安装卷；该镜像不是 x86_64".to_string();
        }
        if !iso.boot.uefi || iso.efi_boot_file.is_none() {
            return "未发现可验证的 Windows UEFI/EFI 启动文件或启动目录".to_string();
        }
        if iso
            .warnings
            .iter()
            .any(|warning| warning.contains("EFI boot file"))
        {
            return "Windows 安装卷架构与 EFI 启动文件不一致".to_string();
        }
        return "Windows 安装镜像未通过识别检查，不能用于建机".to_string();
    }
    if iso
        .warnings
        .iter()
        .any(|warning| warning.contains("not a valid SquashFS"))
    {
        return "根文件系统不是有效的 SquashFS 镜像，或长度与 ISO 记录不符".to_string();
    }
    if iso
        .warnings
        .iter()
        .any(|warning| warning.contains("root file system is too small"))
    {
        return "根文件系统小于 live 安装介质的尺寸下限".to_string();
    }
    if iso
        .warnings
        .iter()
        .any(|warning| warning.contains("checksum manifest"))
    {
        return "根文件系统校验清单不存在、不可解析或未覆盖全部组件".to_string();
    }
    if !iso.is_ubuntu() {
        let foreign = iso
            .warnings
            .iter()
            .any(|warning| warning.contains("Ubuntu release record"));
        return if foreign {
            "未识别为受支持的 Ubuntu 或 Windows 11 安装镜像：发布记录不是 Ubuntu 记录".to_string()
        } else {
            "未识别为受支持的 Ubuntu 或 Windows 11 安装镜像：缺少 /.disk/info、casper 或 Windows 安装卷证据"
                .to_string()
        };
    }
    if iso
        .architectures
        .iter()
        .all(|arch| matches!(arch, taovm_images::Architecture::Unknown))
    {
        return "发行版架构不受支持（只支持 amd64/arm64）".to_string();
    }
    if !iso.boot.any() {
        return "未发现可验证的 BIOS/UEFI 启动路径".to_string();
    }
    if iso
        .warnings
        .iter()
        .any(|warning| warning.contains("EFI boot file"))
    {
        return "发行版架构与 EFI 启动文件不一致".to_string();
    }
    "镜像未通过识别检查，不能用于建机".to_string()
}

/// Build an install-medium snapshot, or `None` when the container/platform
/// cannot map to a supported guest family.
///
/// IPSW maps to macOS; ISO maps to Linux only for complete Ubuntu evidence and
/// to Windows only for a complete Windows 11 x64 client ISO with UEFI boot
/// evidence. Nothing is inferred from a display string or file extension.
fn binding_from_reference(
    reference: &CatalogReference,
    references: &[taovm_images::AppleReference],
) -> Option<ImageBinding> {
    let family = match reference.format {
        taovm_images::ImageFormat::Ipsw => GuestFamily::Macos,
        taovm_images::ImageFormat::Iso => {
            let iso = reference.metadata.iso()?;
            if !iso.bindable() {
                return None;
            }
            if iso.windows.is_some() {
                GuestFamily::Windows
            } else if iso.is_ubuntu() {
                GuestFamily::Linux
            } else {
                return None;
            }
        }
        _ => return None,
    };
    let architectures = map_architectures(&reference.metadata);
    // A binding is only useful when at least one architecture was proven from
    // the content. "Unknown only" rows stay visible in the library and can be
    // removed, but must never be offered as install media.
    if !architectures.iter().any(|arch| *arch != ImageArch::Unknown) {
        return None;
    }
    Some(ImageBinding {
        reference_id: reference.ref_id,
        content_sha256: reference.sha256.to_string(),
        path: reference.path.to_string_lossy().into_owned(),
        display_name: reference.display_name.clone(),
        family,
        platform: reference.metadata.platform().to_owned(),
        product_version: reference.metadata.product_version().to_owned(),
        product_build: reference.metadata.product_build().to_owned(),
        architectures,
        size_bytes: reference.size_bytes,
        trust: reconcile_trust(reference, references).0,
    })
}

/// Derive presence without hashing. A link is `Unreadable` because the catalog
/// refuses links; reporting it as present would suggest it can be used.
fn observe_presence(reference: &CatalogReference) -> ImagePresence {
    let metadata = match fs::symlink_metadata(&reference.path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return ImagePresence::Missing;
        }
        Err(_) => return ImagePresence::Unreadable,
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return ImagePresence::Unreadable;
    }
    let observed = FileIdentity::from_metadata(&metadata);
    if observed.matches(&reference.identity) {
        ImagePresence::Present
    } else {
        ImagePresence::Changed
    }
}

/// Adapter from the application observer to the image library's progress sink.
/// It also copies the phase name, so the UI never sees library internals.
struct ObserverSink {
    observer: Arc<dyn ImageImportObserver>,
    app_cancel: CancelToken,
    image_cancel: taovm_images::CancelToken,
}

impl ObserverSink {
    /// Keep the observer behind an `Arc` so the worker can share it with the
    /// polling view without cloning event buffers. The two tokens let progress
    /// itself forward a cancellation even if the watchdog thread could not start.
    fn new(
        observer: Arc<dyn ImageImportObserver>,
        app_cancel: CancelToken,
        image_cancel: taovm_images::CancelToken,
    ) -> Self {
        Self {
            observer,
            app_cancel,
            image_cancel,
        }
    }
}

impl ProgressSink for ObserverSink {
    fn on_progress(&mut self, progress: Progress) {
        if self.app_cancel.is_cancelled() {
            self.image_cancel.cancel();
        }
        // Inspection reports per-subphase totals (entry scan, manifest read,
        // parse). Aggregating them as one percent bar makes the bar jump
        // 0→100 three times, so inspection is reported as a phase only.
        let (phase, processed, total) = match progress.phase {
            ProgressPhase::OpeningArchive
            | ProgressPhase::ScanningEntries
            | ProgressPhase::ReadingManifest
            | ProgressPhase::ParsingManifest => (ImageImportPhase::Inspecting, 0, None),
            ProgressPhase::Hashing => (
                ImageImportPhase::Hashing,
                progress.processed,
                progress.total,
            ),
            ProgressPhase::Committing => (
                ImageImportPhase::Committing,
                progress.processed,
                progress.total,
            ),
            ProgressPhase::Verifying => (
                ImageImportPhase::Verifying,
                progress.processed,
                progress.total,
            ),
            _ => (ImageImportPhase::Inspecting, 0, None),
        };
        self.observer.observe(ImageImportProgress {
            phase,
            processed,
            total,
        });
    }
}

/// Bridges the application cancellation token to the image library token.
///
/// The image library checks its own token between bounded reads. Copying the app
/// token from a short-lived watchdog means a cancel takes effect without changing
/// the library's tested cancellation semantics. `Drop` stops the thread so an
/// early error cannot leak a polling thread.
pub(crate) struct CancelBridge {
    token: taovm_images::CancelToken,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl CancelBridge {
    /// Start the watchdog for one operation.
    pub(crate) fn new(app: CancelToken) -> Self {
        let token = taovm_images::CancelToken::new();
        let stop = Arc::new(AtomicBool::new(false));
        let watch_stop = stop.clone();
        let watch_token = token.clone();
        let handle = thread::Builder::new()
            .name("taovm-image-cancel".to_owned())
            .spawn(move || {
                while !watch_stop.load(Ordering::Relaxed) {
                    if app.is_cancelled() {
                        watch_token.cancel();
                        return;
                    }
                    thread::sleep(CANCEL_POLL);
                }
            })
            // If the watchdog cannot start, the progress sink still forwards a
            // cancellation at the next bounded callback; the operation remains
            // correct but may stop later than usual.
            .ok();
        Self {
            token,
            stop,
            handle,
        }
    }

    /// Token handed to the image library.
    pub(crate) fn image_token(&self) -> taovm_images::CancelToken {
        self.token.clone()
    }

    /// Stop the watchdog and wait for it, so no thread survives the operation.
    pub(crate) fn stop(mut self) {
        self.shutdown();
    }

    /// Shared shutdown used by both the explicit stop and `Drop`.
    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for CancelBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Parse an optional expected digest strictly; a malformed value is a user error,
/// never silently ignored.
fn parse_expected(value: Option<&str>) -> Result<Option<Sha256Digest>, ServiceError> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    Sha256Digest::from_hex(value).map(Some).map_err(|_| {
        image_rejected(
            "期望的 SHA-256 不是 64 位十六进制",
            "从官方校验页复制完整摘要，或留空只计算本地摘要",
        )
    })
}

/// Map a catalog/inspection/digest failure to a stable application error.
///
/// Retryability is decided here: transient I/O and cancellation are retryable,
/// a digest mismatch or an unsupported file is not (the user must choose another
/// file or fix the expectation).
pub(crate) fn map_image_error(error: ImageError) -> ServiceError {
    let message = error.to_string();
    match error {
        ImageError::Cancelled => ServiceError::cancelled(),
        ImageError::Io { ref path, .. } => image_rejected(
            format!("读取失败：{message}"),
            format!("确认 {} 可读后重试", path.display()),
        )
        .retryable(true),
        ImageError::FileChanged { ref path } => image_rejected(
            format!("文件在读取期间发生变化：{}", path.display()),
            "关闭正在写入该文件的程序后重试",
        )
        .retryable(true),
        ImageError::DigestMismatch { .. } => image_rejected(
            format!("SHA-256 与提供的期望值不一致：{message}"),
            "确认文件与校验页来自同一版本；未通过校验的文件不会写入镜像库",
        ),
        ImageError::ExistingReferenceChanged { ref_id, .. } => image_rejected(
            format!("同一路径的文件已变化（引用 {ref_id}）"),
            "勾选“替换同一路径的旧引用”后重新导入；使用中的引用必须先在该虚拟机中更换或移除绑定",
        ),
        ImageError::ReferenceInUse { ref_id } => ServiceError::new(
            ServiceErrorCode::ImageInUse,
            format!("镜像引用 {ref_id} 正被虚拟机使用"),
        )
        .with_hint("在虚拟机概览的安装镜像中更换或移除绑定后重试；不要用删机绕过"),
        ImageError::UsageUnverifiable => ServiceError::new(
            ServiceErrorCode::StorageCorrupt,
            "无法确认镜像使用关系：存在损坏的虚拟机记录",
        )
        .with_hint("先在诊断中修复损坏记录，再移除或替换引用；本次未修改镜像库"),
        ImageError::RelocationIdentityMismatch { ref_id } => image_rejected(
            format!("新位置的文件身份与原引用不一致（引用 {ref_id}）"),
            "只有同一个文件移动后可以重新定位；不同文件请作为新镜像导入",
        ),
        ImageError::ReferenceContentMismatch { ref_id } => image_rejected(
            format!("引用 {ref_id} 的当前内容与记录的 SHA-256 不一致"),
            "文件已被修改；不要继续使用该引用，必要时重新导入",
        ),
        ImageError::ReferenceNotFound { ref_id } => ServiceError::new(
            ServiceErrorCode::ImageNotFound,
            format!("镜像引用 {ref_id} 不存在"),
        )
        .with_hint("刷新镜像库；不要按文件名猜测路径"),
        ImageError::PathAlreadyReferenced { ref path } => image_rejected(
            format!("该路径已被另一条镜像引用使用：{}", path.display()),
            "不要覆盖现有引用；先确认两条引用各自的位置，或把文件作为新镜像导入",
        ),
        ImageError::CatalogBusy => {
            ServiceError::new(ServiceErrorCode::StorageBusy, "镜像库正被其他操作写入")
                .retryable(true)
                .with_hint("等待当前导入结束或稍后重试")
        }
        ImageError::CatalogConflict => {
            // A concurrent import won the unique path/digest constraint. Nothing
            // was committed for this call; a refresh shows the winner.
            ServiceError::new(
                ServiceErrorCode::ImageRejected,
                "另一个导入已同时写入同一镜像；本次未提交",
            )
            .retryable(true)
            .with_hint("刷新镜像库；已存在的引用可直接使用，不需要重复导入")
        }
        ImageError::UnsupportedSchema { found, supported } => ServiceError::new(
            ServiceErrorCode::ImageLibraryUnavailable,
            format!("镜像库版本 {found} 不受当前版本支持（当前支持 {supported}）"),
        )
        .with_hint(
            "不会自动迁移、覆盖或重建；先备份或移走原 catalog.sqlite，再让 TaoVM 创建新的空镜像库并重新导入 IPSW。原镜像文件与各机器的安装镜像绑定不会被修改。",
        ),
        ImageError::CatalogForeign {
            application_id,
            expected,
            ..
        } => ServiceError::new(
            ServiceErrorCode::ImageLibraryUnavailable,
            format!(
                "镜像库文件不属于 TaoVM（application_id={application_id:#x}，期望 {expected:#x}）"
            ),
        )
        .with_hint(
            "保留原文件；先备份或移走后再让 TaoVM 创建新的空镜像库并重新导入 IPSW；机器的安装镜像绑定仍保存在机器记录中。",
        ),
        ImageError::CatalogEmpty { .. } | ImageError::CatalogNotSqlite { .. } => {
            ServiceError::new(
                ServiceErrorCode::ImageLibraryUnavailable,
                format!("镜像库文件为空或不是有效的 SQLite 库：{message}"),
            )
            .with_hint(
                "保留原文件；先备份或移走，再让 TaoVM 创建新的空镜像库并重新导入 IPSW。TaoVM 不会自动迁移、覆盖或重建，机器绑定仍可从机器记录查看。",
            )
        }
        ImageError::CatalogPathRejected { ref path } => ServiceError::new(
            ServiceErrorCode::ImageLibraryUnavailable,
            format!("镜像库路径被拒绝：{}", path.display()),
        )
        .with_hint("镜像库必须使用数据根下的 images/catalog.sqlite；不要用 state.db 或其它文件替换"),
        ImageError::CatalogSchemaMismatch { .. }
        | ImageError::CatalogCorrupt { .. }
        | ImageError::Catalog(_) => ServiceError::new(
            ServiceErrorCode::ImageLibraryUnavailable,
            format!("镜像库结构损坏或与当前版本不一致：{message}"),
        )
        .with_hint(
            "先保留原 catalog.sqlite 并人工检查；如需继续使用，备份或移走后重新导入 IPSW。TaoVM 不自动重建，机器绑定仍可从机器记录查看。",
        ),
        ImageError::NotRegularFile { ref path } => image_rejected(
            format!("所选路径不是普通文件：{}", path.display()),
            "选择或拖入一个 IPSW 或 ISO 文件；文件夹请用“选择文件夹…”做单层扫描",
        ),
        ImageError::LinkRejected { ref path } => image_rejected(
            format!("不接受链接或重解析点：{}", path.display()),
            "选择真实文件；TaoVM 不会跟随链接记录引用",
        ),
        ImageError::EmptyFile { ref path } => image_rejected(
            format!("文件为空：{}", path.display()),
            "选择有内容的 IPSW 或 ISO；文件不会被修改",
        ),
        ImageError::MissingBuildManifest => image_rejected(
            "ZIP 容器里没有根 BuildManifest.plist",
            "TaoVM 只识别 Apple IPSW；如果这是打包成 ZIP 的 ISO，请先在本地解压出 ISO 再导入。TaoVM 不会自动解压或执行镜像内容",
        ),
        ImageError::IsoNotIso9660 { detail } => image_rejected(
            format!("不是 ISO 9660 安装镜像：{detail}"),
            "TaoVM 读取第 16 扇区的 ISO 9660 卷描述符；不按文件名猜测。若文件是压缩包，请先解压",
        ),
        ImageError::IsoStructure { detail } => image_rejected(
            format!("ISO 9660 结构损坏或不一致：{detail}"),
            "镜像未被修改；请重新获取或重新下载同一版本的 ISO 后再导入",
        ),
        ImageError::IsoLimit { detail } => image_rejected(
            format!("镜像超出可安全识别的边界：{detail}"),
            "TaoVM 不会为可疑镜像放宽硬上限；可先确认文件是否完整",
        ),
        ImageError::UbuntuMetadata { detail } => image_rejected(
            format!("Ubuntu 发布记录无法解析：{detail}"),
            "发布记录来自镜像内部的 /.disk/info；TaoVM 不会按文件名推断版本，也不会执行镜像内容",
        ),
        ImageError::CompressedImage { kind } => image_rejected(
            format!("压缩镜像（{kind}）不受支持"),
            "TaoVM 不解压、不挂载、不执行镜像内容；请先在本地解压出 ISO 再导入",
        ),
        _ => image_rejected(
            format!("不是可用的安装镜像：{message}"),
            "当前支持包含 BuildManifest.plist 的 Apple IPSW 与 ISO 9660 的 Ubuntu / Windows 11 安装镜像；原文件不会被修改；托管复制是否发生取决于导入选项",
        ),
    }
}

/// Catalog open/read failures are library failures, not "no images"; the view
/// must show the reason instead of an empty library.
fn map_catalog_error(error: ImageError) -> ServiceError {
    match error {
        ImageError::ReferenceNotFound { ref_id } => ServiceError::new(
            ServiceErrorCode::ImageNotFound,
            format!("镜像引用 {ref_id} 不存在"),
        )
        .with_hint("刷新镜像库"),
        other => map_image_error(other),
    }
}

/// Standard rejection constructor.
fn image_rejected(message: impl Into<String>, hint: impl Into<String>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::ImageRejected, message).with_hint(hint)
}
