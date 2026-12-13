// @author kongweiguang

//! Explicit, optional managed copies for the local image library.
//!
//! A managed copy is the plan's answer to "default to a reference, optionally
//! copy into the managed directory": it is never implicit, never replaces a
//! file, and the catalog references the copy instead of the original. The store
//! is content-addressed (`images/managed/<sha256>/<name>`) so a second import of
//! the same image reuses the existing verified file instead of writing another
//! 25 GB.
//!
//! Safety rules:
//!
//! * The store and its `.incoming` directory are created and walked component by
//!   component; links and reparse points are refused, so a managed copy cannot be
//!   redirected outside the data root.
//! * A copy streams to a unique temporary file. Cancellation, a changed source,
//!   a digest mismatch or a publication conflict removes only that temporary
//!   file, which this operation provably created.
//! * Publication never overwrites. If the content-addressed target already
//!   exists, it is verified with the same digest and size; a match is reused, a
//!   mismatch is reported and both files stay untouched. Hard links are the only
//!   publication method: a replace-capable rename is not used as a fallback, so
//!   a filesystem without hard links gets an explicit error instead of a
//!   check-then-rename race that could destroy another file.
//! * Progress is bounded and includes hashing, copying, verification and
//!   publication, so the task card never shows a fake percentage.

use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use taovm_application::{CancelToken, ServiceError, ServiceErrorCode};
use taovm_images::{FileIdentity, Sha256Digest};

/// Streaming buffer for hashing and copying. Large enough to keep syscall
/// overhead low, small enough that cancellation is observed promptly.
const BUFFER_BYTES: usize = 64 * 1024;

/// Progress is reported at this granularity; a 25 GB copy must not flood the UI.
const PROGRESS_STEP: u64 = 256 * 1024;

/// Free space kept free on the data volume after the copy.
const DISK_RESERVE_BYTES: u64 = 256 * 1024 * 1024;

/// Monotonic part of the temporary file name, so two copies in one process never
/// race even when they start in the same nanosecond.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Phase of a managed copy, shown by the existing import/download task cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CopyPhase {
    /// Reading the source to learn its digest (only when no digest is known).
    Hashing,
    /// Writing the verified bytes into the managed store.
    Copying,
    /// Re-reading an existing content-addressed copy before reusing it.
    Verifying,
    /// Publishing the temporary file under its content-addressed name.
    Publishing,
}

/// One bounded managed-copy observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CopyProgress {
    pub phase: CopyPhase,
    pub processed: u64,
    pub total: Option<u64>,
}

/// A verified copy inside the managed store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ManagedCopy {
    pub path: PathBuf,
    pub sha256: Sha256Digest,
    pub size_bytes: u64,
    /// The content was already present and verified, so nothing was written.
    pub reused: bool,
}

/// Content-addressed managed image store under one data root.
pub(crate) struct ManagedStore {
    root: PathBuf,
    incoming: PathBuf,
}

impl ManagedStore {
    /// Binds to `<data_root>/images/managed`. No directory is created here; the
    /// first copy creates and validates the tree.
    pub(crate) fn new(data_root: &Path) -> Self {
        let root = data_root.join("images").join("managed");
        let incoming = root.join(".incoming");
        Self { root, incoming }
    }

    /// Root path, exposed to tests and diagnostics only.
    #[cfg(test)]
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// Copies `source` into the store, or reuses a verified copy with the same
    /// digest and size.
    ///
    /// `known` is the digest and size when the caller already computed them (a
    /// finished download or a user-supplied expected value). Without it the source
    /// is hashed first, so an existing managed copy can be reused before writing
    /// anything. `progress` is called on the caller's worker thread and must
    /// return quickly.
    pub(crate) fn copy(
        &self,
        source: &Path,
        expected: Option<Sha256Digest>,
        known: Option<(Sha256Digest, u64)>,
        cancel: &CancelToken,
        progress: &mut dyn FnMut(CopyProgress),
    ) -> Result<ManagedCopy, ServiceError> {
        cancel.check()?;
        if let (Some(expected), Some((known, _))) = (expected, known)
            && expected != known
        {
            return Err(image_problem(
                "已知摘要与期望摘要不一致，未复制任何内容",
                "确认文件与摘要来自同一版本后重试",
            ));
        }
        let source = canonical_regular_file(source)?;
        self.ensure_tree()?;
        let canonical_root =
            fs::canonicalize(&self.root).map_err(|error| io_error(&self.root, error))?;

        // Importing a file that is already a managed copy must not copy it into
        // itself. Verify it and report it as reused instead.
        if source.starts_with(&canonical_root) {
            let (digest, size) = hash_existing(&source, CopyPhase::Verifying, cancel, progress)?;
            if let Some((expected, expected_size)) = known
                && (digest != expected || size != expected_size)
            {
                return Err(mismatch(
                    "现有托管副本",
                    expected,
                    expected_size,
                    digest,
                    size,
                ));
            }
            if let Some(expected) = expected
                && digest != expected
            {
                return Err(mismatch("现有托管副本", expected, size, digest, size));
            }
            return Ok(ManagedCopy {
                path: source,
                sha256: digest,
                size_bytes: size,
                reused: true,
            });
        }

        let before = fs::symlink_metadata(&source).map_err(|error| io_error(&source, error))?;
        let total = before.len();
        if total == 0 {
            return Err(image_problem(
                "托管复制拒绝了空文件",
                "选择有内容的镜像文件；空文件不会被复制",
            ));
        }
        if let Some((_, expected_size)) = known
            && expected_size != total
        {
            return Err(image_problem(
                "源文件大小与已知摘要记录的长度不一致",
                "确认文件和摘要来自同一版本；未复制任何内容",
            ));
        }

        let name = source
            .file_name()
            .ok_or_else(|| image_problem("源文件没有文件名", "选择普通镜像文件后重试"))?
            .to_owned();

        let (digest, size) = match known {
            Some((digest, size)) => (digest, size),
            None => {
                let (digest, size) = hash_existing(&source, CopyPhase::Hashing, cancel, progress)?;
                if let Some(expected) = expected
                    && digest != expected
                {
                    return Err(mismatch("源文件", expected, total, digest, size));
                }
                (digest, size)
            }
        };

        if let Some(existing) = self.find_existing(&digest, &name)? {
            let (existing_digest, existing_size) =
                hash_existing(&existing, CopyPhase::Verifying, cancel, progress)?;
            if existing_digest == digest && existing_size == size {
                return Ok(ManagedCopy {
                    path: existing,
                    sha256: digest,
                    size_bytes: size,
                    reused: true,
                });
            }
            return Err(image_problem(
                "托管目录中同摘要的副本内容不一致，已停止且未覆盖",
                "保留现有文件；先人工检查托管目录，或移走它后重试",
            ));
        }

        ensure_space(&self.root, total)?;
        let digest_dir = self.root.join(digest.to_string());
        ensure_dir(&digest_dir)?;
        let final_path = digest_dir.join(&name);
        if let Ok(metadata) = fs::symlink_metadata(&final_path) {
            if is_link(&metadata) || !metadata.is_file() {
                return Err(image_problem(
                    "托管副本目标已被链接或目录占用，未覆盖",
                    "移走该位置后再试；TaoVM 不跟随链接写入",
                ));
            }
            // A regular file that find_existing did not return means the digest
            // directory contains an unexpected layout; verify it rather than
            // overwrite.
            let (existing_digest, existing_size) =
                hash_existing(&final_path, CopyPhase::Verifying, cancel, progress)?;
            if existing_digest == digest && existing_size == size {
                return Ok(ManagedCopy {
                    path: final_path,
                    sha256: digest,
                    size_bytes: size,
                    reused: true,
                });
            }
            return Err(image_problem(
                "托管副本目标已存在且内容不一致，未覆盖",
                "保留原文件；换一个文件名或人工处理该托管副本",
            ));
        }

        let mut temp = TempFile::create(&self.incoming)?;
        let (copied_digest, copied_size) = stream_source(
            &source,
            Some(&mut temp.file),
            CopyPhase::Copying,
            cancel,
            progress,
            total,
        )?;
        if copied_digest != digest || copied_size != size {
            return Err(image_problem(
                "复制期间源文件发生变化或摘要不一致，已删除临时文件",
                "关闭正在写入源文件的程序后重试；未写入镜像库",
            ));
        }
        temp.file
            .sync_all()
            .map_err(|error| io_error(temp.path(), error))?;

        progress(CopyProgress {
            phase: CopyPhase::Publishing,
            processed: size,
            total: Some(total),
        });

        match fs::hard_link(temp.path(), &final_path) {
            Ok(()) => {
                temp.published = true;
                let _ = fs::remove_file(temp.path());
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let (existing_digest, existing_size) =
                    hash_existing(&final_path, CopyPhase::Verifying, cancel, progress)?;
                if existing_digest != digest || existing_size != size {
                    return Err(image_problem(
                        "另一个托管副本先写入了同名目标且内容不一致，未覆盖",
                        "保留现有文件；检查后换一个文件名或移走冲突副本",
                    ));
                }
                return Ok(ManagedCopy {
                    path: final_path,
                    sha256: digest,
                    size_bytes: size,
                    reused: true,
                });
            }
            Err(_) => {
                // No rename fallback: `std::fs::rename` can replace an existing
                // destination, which would break the no-overwrite guarantee on
                // filesystems without hard links. Keep the source and report the
                // unsupported filesystem explicitly.
                return Err(image_problem(
                    "托管目录文件系统不支持不覆盖发布（硬链接）",
                    "把数据根换到 NTFS/APFS 本地目录后重试；原文件保留，未覆盖任何文件",
                ));
            }
        }

        Ok(ManagedCopy {
            path: final_path,
            sha256: digest,
            size_bytes: size,
            reused: false,
        })
    }

    /// Creates and validates `images`, `managed` and `.incoming`.
    fn ensure_tree(&self) -> Result<(), ServiceError> {
        ensure_dir(&self.root)?;
        ensure_dir(&self.incoming)
    }

    /// Looks for an existing regular file for this digest, preferring the source
    /// name. A link or non-directory in the digest path is refused, not skipped:
    /// writing through it would escape the store.
    fn find_existing(
        &self,
        digest: &Sha256Digest,
        preferred_name: &OsStr,
    ) -> Result<Option<PathBuf>, ServiceError> {
        let directory = self.root.join(digest.to_string());
        let metadata = match fs::symlink_metadata(&directory) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io_error(&directory, error)),
        };
        if is_link(&metadata) || !metadata.is_dir() {
            return Err(image_problem(
                "托管摘要路径不是普通目录，已停止",
                "移走该位置后再试；TaoVM 不跟随链接或重解析点",
            ));
        }
        let preferred = directory.join(preferred_name);
        if let Ok(metadata) = fs::symlink_metadata(&preferred) {
            if is_link(&metadata) || !metadata.is_file() {
                return Err(image_problem(
                    "托管副本目标不是普通文件，已停止",
                    "移走该位置后再试；TaoVM 不会覆盖或跟随链接",
                ));
            }
            return Ok(Some(preferred));
        }

        let entries = fs::read_dir(&directory).map_err(|error| io_error(&directory, error))?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| io_error(&directory, error))?;
            let metadata = fs::symlink_metadata(entry.path())
                .map_err(|error| io_error(&entry.path(), error))?;
            if is_link(&metadata) {
                return Err(image_problem(
                    "托管摘要目录中存在链接或重解析点，已停止",
                    "保留现场并人工检查；TaoVM 不会跟随或删除未知链接",
                ));
            }
            if metadata.is_file() {
                names.push(entry.path());
            }
        }
        names.sort();
        Ok(names.into_iter().next())
    }
}

/// A temporary file that removes itself unless it was published.
struct TempFile {
    path: PathBuf,
    file: File,
    published: bool,
}

impl TempFile {
    /// Creates a unique `.incoming` file with create-new semantics.
    fn create(directory: &Path) -> Result<Self, ServiceError> {
        for _ in 0..8 {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or_default();
            let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = directory.join(format!(
                ".copy-{}-{nanos}-{counter}.part",
                std::process::id()
            ));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => {
                    return Ok(Self {
                        path,
                        file,
                        published: false,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(io_error(&path, error)),
            }
        }
        Err(
            ServiceError::new(ServiceErrorCode::Storage, "无法创建托管复制的临时文件")
                .with_hint("确认数据目录可写后重试；未写入任何镜像引用"),
        )
    }

    /// Path used for publication.
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFile {
    /// Removes only this operation's unique temporary file. A published file is
    /// already gone (hard link) or renamed, so it is never deleted here.
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Streams a file through SHA-256 and, optionally, a writer.
///
/// The source identity is captured before and compared after the read, so a file
/// that grows, shrinks or is replaced during hashing/copying is rejected instead
/// of producing a digest for a state that no longer exists.
fn stream_source(
    source: &Path,
    mut sink: Option<&mut File>,
    phase: CopyPhase,
    cancel: &CancelToken,
    progress: &mut dyn FnMut(CopyProgress),
    total: u64,
) -> Result<(Sha256Digest, u64), ServiceError> {
    cancel.check()?;
    let mut file = File::open(source).map_err(|error| io_error(source, error))?;
    let before_metadata = file.metadata().map_err(|error| io_error(source, error))?;
    if !before_metadata.is_file() {
        return Err(image_problem(
            "托管复制的源不是普通文件",
            "选择真实镜像文件；目录、链接和设备不会被复制",
        ));
    }
    let before = FileIdentity::from_metadata(&before_metadata);
    if before.size_bytes != total {
        return Err(image_problem(
            "读取期间源文件长度发生变化",
            "关闭正在写入该文件的程序后重试；未复制任何内容",
        ));
    }

    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; BUFFER_BYTES];
    let mut processed = 0_u64;
    let mut last_report = 0_u64;
    progress(CopyProgress {
        phase,
        processed: 0,
        total: Some(total),
    });
    loop {
        cancel.check()?;
        let read = file
            .read(&mut buffer)
            .map_err(|error| io_error(source, error))?;
        if read == 0 {
            break;
        }
        processed = processed
            .checked_add(read as u64)
            .ok_or_else(|| image_problem("复制长度溢出", "停止复制；未写入镜像库"))?;
        if processed > total {
            return Err(image_problem(
                "读取期间源文件增长，已停止托管复制",
                "关闭正在写入该文件的程序后重试；未写入镜像库",
            ));
        }
        if let Some(writer) = sink.as_deref_mut() {
            writer
                .write_all(&buffer[..read])
                .map_err(|error| io_error(source, error))?;
        }
        hasher.update(&buffer[..read]);
        if processed - last_report >= PROGRESS_STEP {
            progress(CopyProgress {
                phase,
                processed,
                total: Some(total),
            });
            last_report = processed;
        }
    }
    let after_metadata = file.metadata().map_err(|error| io_error(source, error))?;
    if !FileIdentity::from_metadata(&after_metadata).matches(&before) || processed != total {
        return Err(image_problem(
            "读取期间源文件发生变化，已停止托管复制",
            "关闭正在写入该文件的程序后重试；未复制或写入任何引用",
        ));
    }
    progress(CopyProgress {
        phase,
        processed,
        total: Some(total),
    });
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((Sha256Digest::from_bytes(digest), processed))
}

/// Hashes one file for verification or for the initial copy decision.
fn hash_existing(
    path: &Path,
    phase: CopyPhase,
    cancel: &CancelToken,
    progress: &mut dyn FnMut(CopyProgress),
) -> Result<(Sha256Digest, u64), ServiceError> {
    let total = fs::metadata(path)
        .map_err(|error| io_error(path, error))?
        .len();
    stream_source(path, None, phase, cancel, progress, total)
}

/// Canonicalizes a regular, link-free source file.
fn canonical_regular_file(source: &Path) -> Result<PathBuf, ServiceError> {
    let metadata = fs::symlink_metadata(source).map_err(|error| io_error(source, error))?;
    if is_link(&metadata) {
        return Err(image_problem(
            "托管复制不接受链接或重解析点",
            "选择真实镜像文件；TaoVM 不会跟随链接写入托管目录",
        ));
    }
    if !metadata.is_file() {
        return Err(image_problem(
            "托管复制的源不是普通文件",
            "选择真实镜像文件；目录、链接和设备不会被复制",
        ));
    }
    let canonical = fs::canonicalize(source).map_err(|error| io_error(source, error))?;
    Ok(canonical)
}

/// Creates a directory tree one component at a time, refusing links.
fn ensure_dir(path: &Path) -> Result<(), ServiceError> {
    if !path.is_absolute() {
        return Err(image_problem(
            "托管目录必须是绝对路径",
            "数据根来自应用配置；不相对当前工作目录猜测",
        ));
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(image_problem(
                    "托管目录包含上级路径片段",
                    "使用数据根下的固定路径；TaoVM 不接受 .. 跳转",
                ));
            }
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(metadata) if is_link(&metadata) => {
                        return Err(image_problem(
                            "托管目录路径包含链接或重解析点",
                            "移走链接并保留真实目录后重试；TaoVM 不跟随链接",
                        ));
                    }
                    Ok(metadata) if metadata.is_dir() => {}
                    Ok(_) => {
                        return Err(image_problem(
                            "托管目录路径中的组件不是目录",
                            "保留现场并人工检查；未写入任何镜像引用",
                        ));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        fs::create_dir(&current).map_err(|error| io_error(&current, error))?;
                        let metadata = fs::symlink_metadata(&current)
                            .map_err(|error| io_error(&current, error))?;
                        if is_link(&metadata) || !metadata.is_dir() {
                            return Err(image_problem(
                                "创建托管目录时检测到链接或非目录",
                                "移走冲突项后重试；未写入任何镜像引用",
                            ));
                        }
                    }
                    Err(error) => return Err(io_error(&current, error)),
                }
            }
        }
    }
    Ok(())
}

/// Ensures the data volume keeps a reserve while the copy runs.
fn ensure_space(directory: &Path, needed: u64) -> Result<(), ServiceError> {
    let available = fs2::available_space(directory).map_err(|error| io_error(directory, error))?;
    let required = needed.saturating_add(DISK_RESERVE_BYTES);
    if available < required {
        return Err(ServiceError::new(
            ServiceErrorCode::ImageRejected,
            format!(
                "托管复制空间不足：需要 {required} 字节（含保留空间），当前可用 {available} 字节"
            ),
        )
        .with_hint("释放数据盘空间后重试；TaoVM 不会清理其他文件")
        .retryable(true));
    }
    Ok(())
}

/// Reports whether metadata describes a link or a Windows reparse point.
pub(crate) fn is_link(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    metadata.file_type().is_symlink()
}

/// Maps an I/O failure to a storage error with a local path.
fn io_error(path: &Path, error: std::io::Error) -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::Storage,
        format!("托管复制读写失败：{}（{error}）", path.display()),
    )
    .with_hint("确认数据目录与源文件可读写后重试；已删除本次临时文件")
    .retryable(true)
}

/// Standard user-fixable managed-copy problem.
fn image_problem(message: impl Into<String>, hint: impl Into<String>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::ImageRejected, message).with_hint(hint)
}

/// Digest/size mismatch with the known expectation.
fn mismatch(
    label: &str,
    expected: Sha256Digest,
    expected_size: u64,
    actual: Sha256Digest,
    actual_size: u64,
) -> ServiceError {
    image_problem(
        format!(
            "{label}与已知摘要不一致：期望 {expected}（{expected_size} 字节），实际 {actual}（{actual_size} 字节）"
        ),
        "确认文件与摘要来自同一版本；未复制或覆盖任何内容",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Temporary root that removes only itself.
    struct Root(PathBuf);

    impl Root {
        fn new(label: &str) -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "taovm-managed-{label}-{}-{stamp}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_source(root: &Root, name: &str, bytes: &[u8]) -> PathBuf {
        let path = root.0.join("source").join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        path
    }

    /// A copy is content-addressed, leaves the source untouched, and a second
    /// copy of the same bytes reuses the verified file without writing another.
    #[test]
    fn copy_is_content_addressed_and_reused() {
        let root = Root::new("reuse");
        let source = write_source(&root, "image.ipsw", b"managed-copy-payload");
        let store = ManagedStore::new(&root.0);
        let mut phases = Vec::new();
        let copy = store
            .copy(&source, None, None, &CancelToken::new(), &mut |progress| {
                phases.push(progress.phase)
            })
            .expect("first copy");
        assert!(!copy.reused);
        assert!(copy.path.starts_with(store.root()));
        assert!(copy.path.ends_with("image.ipsw"));
        assert_eq!(fs::read(&copy.path).unwrap(), b"managed-copy-payload");
        assert_eq!(fs::read(&source).unwrap(), b"managed-copy-payload");
        assert!(phases.contains(&CopyPhase::Hashing));
        assert!(phases.contains(&CopyPhase::Copying));

        let second = store
            .copy(&source, None, None, &CancelToken::new(), &mut |_| {})
            .expect("second copy");
        assert!(second.reused);
        assert_eq!(second.path, copy.path);
        assert_eq!(second.sha256, copy.sha256);
        let files = fs::read_dir(copy.path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().is_file())
            .count();
        assert_eq!(files, 1, "same content must not be copied twice");
        let incoming = store.root().join(".incoming");
        assert_eq!(fs::read_dir(incoming).unwrap().count(), 0);
    }

    /// A pre-existing managed file with the same name but different bytes must
    /// never be overwritten; the conflict is reported and both files stay.
    #[test]
    fn a_conflicting_managed_file_is_never_overwritten() {
        let root = Root::new("conflict");
        let source = write_source(&root, "image.ipsw", b"first content");
        let store = ManagedStore::new(&root.0);
        let copy = store
            .copy(&source, None, None, &CancelToken::new(), &mut |_| {})
            .expect("first copy");
        let original = fs::read(&copy.path).unwrap();

        // Replace the managed file with different bytes under the same name. The
        // next copy sees the digest directory and must verify, not overwrite.
        fs::write(&copy.path, b"tampered managed file").unwrap();
        let error = store
            .copy(&source, None, None, &CancelToken::new(), &mut |_| {})
            .expect_err("conflict refused");
        assert_eq!(error.code(), ServiceErrorCode::ImageRejected);
        assert!(
            error.message().contains("内容不一致"),
            "{}",
            error.message()
        );
        assert_eq!(fs::read(&copy.path).unwrap(), b"tampered managed file");
        assert_ne!(fs::read(&copy.path).unwrap(), original);
        assert_eq!(fs::read(&source).unwrap(), b"first content");
    }

    /// Cancellation is observed before any copy and leaves no temporary file.
    #[test]
    fn cancel_leaves_no_temporary_file() {
        let root = Root::new("cancel");
        let source = write_source(&root, "image.ipsw", &vec![7_u8; 512 * 1024]);
        let store = ManagedStore::new(&root.0);
        let cancel = CancelToken::new();
        cancel.cancel();
        let error = store
            .copy(&source, None, None, &cancel, &mut |_| {})
            .expect_err("cancelled");
        assert_eq!(error.code(), ServiceErrorCode::Cancelled);
        let managed = store.root();
        if managed.exists() {
            let incoming = managed.join(".incoming");
            assert!(
                !incoming.exists() || fs::read_dir(incoming).unwrap().count() == 0,
                "cancelled copy must not leave a temporary file"
            );
        }
    }

    /// A known digest with the wrong size is rejected before any write; this is
    /// the guard that keeps a download report from being applied to another file.
    #[test]
    fn a_known_size_mismatch_is_rejected_before_copying() {
        let root = Root::new("size");
        let source = write_source(&root, "image.ipsw", b"1234");
        let store = ManagedStore::new(&root.0);
        let digest = Sha256Digest::from_hex(&"a".repeat(64)).unwrap();
        let error = store
            .copy(
                &source,
                None,
                Some((digest, 99)),
                &CancelToken::new(),
                &mut |_| {},
            )
            .expect_err("size mismatch");
        assert_eq!(error.code(), ServiceErrorCode::ImageRejected);
        assert!(!store.root().join(digest.to_string()).exists());
    }
}
