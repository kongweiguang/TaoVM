// @author kongweiguang
//!
//! Target paths, partial-file handling and atomic publication.
//!
//! The downloader writes where the user said, never where a server said. That
//! has three consequences implemented here:
//!
//! - The file name is a single plain component. It is not derived from
//!   `Content-Disposition`, from the URL path or from any other remote value, so
//!   a hostile header cannot steer the write. Separators, traversal, control
//!   characters, Windows-reserved device names and names that Windows would
//!   silently trim are refused up front.
//! - The directory is walked one component at a time and every existing
//!   component is checked for symlink/reparse status before descending. Nothing
//!   in this crate calls `create_dir_all`, because it follows links.
//! - Reserved product directories (the image library's data root) are refused on
//!   both the absolute and the canonical form, so a download can never leave a
//!   temporary file inside the catalog, a machine directory or the managed store.
//! - Publication never overwrites. A create-if-absent hard link to the final
//!   name is atomic on NTFS and APFS; `rename` is only a documented fallback for
//!   filesystems without hard links.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use fs2::FileExt;

use crate::error::{DownloadError, Result};

/// Suffix of the partial file. Keeping it next to the target keeps publication
/// on the same volume, which is what makes the final link atomic.
pub(crate) const PART_SUFFIX: &str = ".part";

/// Suffix of the resume metadata sidecar.
pub(crate) const META_SUFFIX: &str = ".part.json";

/// Longest accepted file name.
///
/// NTFS and APFS both cap a component at 255 units; 200 leaves room for the
/// `.part.json` suffix and avoids the legacy `MAX_PATH` limit on Windows once
/// the data root is added.
const MAX_FILE_NAME_CHARS: usize = 200;

/// Windows reparse points (junctions, mount points, app-exec links) are not all
/// reported as symlinks by `FileType::is_symlink`, so the attribute is checked
/// as well.
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Resolved paths of one download target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TargetPaths {
    /// Explicit, link-free target directory.
    pub(crate) dir: PathBuf,
    /// Final name. Must not exist when the download starts.
    pub(crate) file: PathBuf,
    /// Partial file that receives the bytes.
    pub(crate) part: PathBuf,
    /// Resume metadata for the partial file.
    pub(crate) meta: PathBuf,
}

/// Validates the request and returns the three paths it uses.
///
/// The final path is checked here, before a single byte is fetched, so the
/// expensive part of a download never runs against a name that is already taken
/// or that cannot be published.
pub(crate) fn resolve(dir: &Path, name: &str, reserved_roots: &[PathBuf]) -> Result<TargetPaths> {
    validate_file_name(name)?;
    let dir = check_directory(dir)?;
    ensure_not_reserved(&dir, reserved_roots)?;
    let file = dir.join(name);
    match fs::symlink_metadata(&file) {
        Ok(metadata) => {
            if is_link(&metadata) {
                return Err(DownloadError::UnsafeTarget {
                    path: file,
                    reason: "the target name already exists as a link or reparse point",
                });
            }
            return Err(DownloadError::TargetExists { path: file });
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error(&file, error)),
    }
    let part = dir.join(format!("{name}{PART_SUFFIX}"));
    let meta = dir.join(format!("{name}{META_SUFFIX}"));
    Ok(TargetPaths {
        dir,
        file,
        part,
        meta,
    })
}

/// Rejects names that cannot become exactly one path component.
///
/// The Windows-invalid characters are refused on every platform so a request
/// behaves identically before and after a move between Windows and macOS, and
/// so a name that Windows would silently strip cannot become a different file
/// than the one the caller and the UI display.
pub(crate) fn validate_file_name(name: &str) -> Result<()> {
    let reject = |reason: &'static str| {
        Err(DownloadError::UnsafeTarget {
            path: PathBuf::from(name),
            reason,
        })
    };
    if name.is_empty() {
        return reject("the file name is empty");
    }
    if name.chars().count() > MAX_FILE_NAME_CHARS
        || name.encode_utf16().count() > MAX_FILE_NAME_CHARS
    {
        return reject("the file name is longer than 200 characters");
    }
    if name == "." || name == ".." {
        return reject("the file name is a traversal component");
    }
    if name.contains('/') || name.contains('\\') {
        return reject("the file name contains a path separator");
    }
    if name.chars().any(char::is_control) {
        return reject("the file name contains a control character");
    }
    if name
        .chars()
        .any(|character| matches!(character, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return reject("the file name contains a character Windows cannot store");
    }
    if name.starts_with(' ') || name.ends_with(' ') || name.ends_with('.') {
        return reject("the file name starts or ends with a character the filesystem trims");
    }
    let stem = name.split('.').next().unwrap_or_default();
    let stem = stem.to_ascii_uppercase();
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&stem.as_str()) || stem == "CONIN$" || stem == "CONOUT$" {
        return reject("the file name is a reserved Windows device name");
    }
    Ok(())
}

/// Makes the directory absolute and checks every component for links.
///
/// `std::path::absolute` is used instead of `canonicalize` because canonicalize
/// resolves links before they can be seen: a target directory reached through a
/// junction would be accepted without evidence. `..` is refused rather than
/// resolved so a caller cannot hand over a path whose real location differs from
/// the one it displayed.
pub(crate) fn check_directory(dir: &Path) -> Result<PathBuf> {
    // The caller's own components are checked before the path is made absolute:
    // on Windows `absolute` normalizes `..` away through `GetFullPathNameW`, so a
    // check afterwards would never see the traversal the caller typed.
    if dir
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(DownloadError::UnsafeTarget {
            path: dir.to_path_buf(),
            reason: "the target directory contains a parent traversal component",
        });
    }
    let absolute = std::path::absolute(dir).map_err(|error| io_error(dir, error))?;
    let mut current = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(DownloadError::UnsafeTarget {
                    path: dir.to_path_buf(),
                    reason: "the target directory contains a parent traversal component",
                });
            }
            Component::Normal(part) => {
                current.push(part);
                let metadata =
                    fs::symlink_metadata(&current).map_err(|error| io_error(&current, error))?;
                if is_link(&metadata) {
                    return Err(DownloadError::UnsafeTarget {
                        path: current,
                        reason: "the target directory path contains a link or reparse point",
                    });
                }
                if !metadata.is_dir() {
                    return Err(DownloadError::UnsafeTarget {
                        path: current,
                        reason: "a target directory component is not a directory",
                    });
                }
            }
        }
    }
    Ok(current)
}

/// Rejects a directory that is, or resolves into, a reserved product root.
///
/// Two comparisons are needed. The component-wise one works without touching the
/// filesystem twice and catches the normal case; the canonical one catches short
/// names, verbatim prefixes and directory aliases that resolve to the same
/// place. The canonical form is only used when both paths exist, and a failure to
/// canonicalize is not treated as "allowed": the already-validated absolute path
/// still got the component check.
pub(crate) fn ensure_not_reserved(dir: &Path, reserved_roots: &[PathBuf]) -> Result<()> {
    if reserved_roots.is_empty() {
        return Ok(());
    }
    let canonical_dir = fs::canonicalize(dir).ok();
    for root in reserved_roots {
        let root = std::path::absolute(root).map_err(|error| io_error(root, error))?;
        if path_is_same_or_inside(dir, &root) {
            return Err(DownloadError::TargetReserved { path: root });
        }
        if let (Some(dir), Ok(root)) = (canonical_dir.as_deref(), fs::canonicalize(&root))
            && path_is_same_or_inside(dir, &root)
        {
            return Err(DownloadError::TargetReserved { path: root });
        }
    }
    Ok(())
}

/// Component-wise containment test, case-insensitive on Windows.
///
/// `Path::starts_with` is case-sensitive, while NTFS is not; using it directly
/// would accept `c:\users\…\taovm\images` for a reserved `C:\Users\…\TaoVM`.
fn path_is_same_or_inside(path: &Path, root: &Path) -> bool {
    let path = components_for_compare(path);
    let root = components_for_compare(root);
    path.len() >= root.len()
        && root
            .iter()
            .zip(path.iter())
            .all(|(left, right)| component_eq(left, right))
}

/// Splits a path into the strings used for the containment comparison.
fn components_for_compare(path: &Path) -> Vec<String> {
    path.components()
        .map(|component| match component {
            Component::Prefix(prefix) => {
                let text = prefix.as_os_str().to_string_lossy().into_owned();
                if cfg!(windows) {
                    text.to_ascii_uppercase()
                } else {
                    text
                }
            }
            Component::RootDir => "\\".to_owned(),
            Component::CurDir => ".".to_owned(),
            Component::ParentDir => "..".to_owned(),
            Component::Normal(part) => {
                let text = part.to_string_lossy().into_owned();
                if cfg!(windows) {
                    text.to_ascii_uppercase()
                } else {
                    text
                }
            }
        })
        .collect()
}

/// Compares two path components under the platform's case rules.
fn component_eq(left: &str, right: &str) -> bool {
    if cfg!(windows) {
        left.eq_ignore_ascii_case(right)
    } else {
        left == right
    }
}

/// Reports whether the metadata describes a link or a reparse point.
fn is_link(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    metadata.file_type().is_symlink()
}

/// Maps an I/O failure to the path-carrying error variant.
fn io_error(path: &Path, source: io::Error) -> DownloadError {
    DownloadError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Returns the length of an existing partial file, or zero when there is none.
///
/// A partial entry that is a link or a directory is refused instead of being
/// reopened: resuming into it would follow the link. A zero-length partial is
/// treated as "nothing to resume" by the caller.
pub(crate) fn part_length(paths: &TargetPaths) -> Result<u64> {
    match fs::symlink_metadata(&paths.part) {
        Ok(metadata) => {
            if is_link(&metadata) {
                return Err(DownloadError::UnsafeTarget {
                    path: paths.part.clone(),
                    reason: "the partial file is a link or reparse point",
                });
            }
            if !metadata.is_file() {
                return Err(DownloadError::UnsafeTarget {
                    path: paths.part.clone(),
                    reason: "the partial file is not a regular file",
                });
            }
            Ok(metadata.len())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(io_error(&paths.part, error)),
    }
}

/// An exclusively locked partial file with a bounded write surface.
///
/// `len` is the physical file length and `position` is the next write offset.
/// Keeping them apart is what lets a resumed transfer start from an earlier
/// checkpoint than the physical end: the bytes after the checkpoint are an
/// unverified tail that will be overwritten, never truncated.
pub(crate) struct PartFile {
    file: File,
    path: PathBuf,
    len: u64,
    position: u64,
}

impl PartFile {
    /// Returns the physical length, which is what a publication would link.
    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    /// Returns the next write offset.
    pub(crate) fn position(&self) -> u64 {
        self.position
    }

    /// Writes bytes at the current position and tracks both offsets.
    ///
    /// Writes are unbuffered on purpose: the file length must always be the
    /// authoritative resume offset, so a crash can never leave a length that is
    /// ahead of the bytes actually stored.
    pub(crate) fn write_all(&mut self, buffer: &[u8]) -> Result<()> {
        self.file
            .write_all(buffer)
            .map_err(|error| io_error(&self.path, error))?;
        self.position =
            self.position
                .checked_add(buffer.len() as u64)
                .ok_or(DownloadError::Internal {
                    reason: "the partial file length overflowed",
                })?;
        self.len = self.len.max(self.position);
        Ok(())
    }

    /// Flushes the file to the physical medium.
    pub(crate) fn sync(&mut self) -> Result<()> {
        self.file
            .sync_all()
            .map_err(|error| io_error(&self.path, error))
    }

    /// Best-effort flush used on failure paths, where the error that caused the
    /// exit matters more than a second I/O error.
    ///
    /// Returns whether the flush succeeded. Callers only write a checkpoint after
    /// a successful flush, so a checkpoint never claims bytes the disk may not
    /// hold after a power loss.
    pub(crate) fn sync_best_effort(&mut self) -> bool {
        self.file.sync_all().is_ok()
    }

    /// Truncates the partial file and rewinds it before a restart.
    ///
    /// The data is dropped rather than overwritten in place so a restarted
    /// transfer cannot leave a tail of the previous content behind. This is only
    /// used after the server proved that the saved prefix belongs to a different
    /// representation; a local replacement or an unprovable tail is never
    /// truncated.
    pub(crate) fn reset(&mut self) -> Result<()> {
        self.file
            .set_len(0)
            .map_err(|error| io_error(&self.path, error))?;
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|error| io_error(&self.path, error))?;
        self.len = 0;
        self.position = 0;
        Ok(())
    }

    /// Exposes the handle for the streaming re-hash of the existing prefix.
    pub(crate) fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    /// Returns the path of the partial file, used to map read errors.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the directory used for disk-headroom checks.
    pub(crate) fn directory(&self) -> &Path {
        self.path.parent().unwrap_or(Path::new("."))
    }
}

/// Opens (and exclusively locks) the partial file.
///
/// The link check runs both before opening and on the opened handle, because the
/// path can be swapped between the two calls. `resume` selects append semantics;
/// without it the file is created or truncated, which is the only way a restart
/// can be sure the old bytes are gone.
pub(crate) fn open_part(paths: &TargetPaths, resume: bool) -> Result<PartFile> {
    match fs::symlink_metadata(&paths.part) {
        Ok(metadata) if is_link(&metadata) => {
            return Err(DownloadError::UnsafeTarget {
                path: paths.part.clone(),
                reason: "the partial file is a link or reparse point",
            });
        }
        Ok(metadata) if !metadata.is_file() => {
            return Err(DownloadError::UnsafeTarget {
                path: paths.part.clone(),
                reason: "the partial file is not a regular file",
            });
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error(&paths.part, error)),
    }

    let mut options = OpenOptions::new();
    options.read(true).write(true);
    if !resume {
        options.create(true).truncate(true);
    }
    let mut file = options
        .open(&paths.part)
        .map_err(|error| io_error(&paths.part, error))?;

    let metadata = file
        .metadata()
        .map_err(|error| io_error(&paths.part, error))?;
    if !metadata.is_file() || is_link(&metadata) {
        return Err(DownloadError::UnsafeTarget {
            path: paths.part.clone(),
            reason: "the opened partial file is not a regular file",
        });
    }

    // Any lock failure is reported as "busy": the OS error for a held advisory
    // lock is not portable enough to match on, and the caller's only useful
    // reaction is to wait for the other task.
    file.try_lock_exclusive().map_err(|_| DownloadError::Busy {
        path: paths.part.clone(),
    })?;

    let position = file
        .seek(SeekFrom::End(0))
        .map_err(|error| io_error(&paths.part, error))?;
    if position != metadata.len() {
        return Err(DownloadError::Internal {
            reason: "the partial file changed while it was opened",
        });
    }
    Ok(PartFile {
        file,
        path: paths.part.clone(),
        len: position,
        position,
    })
}

/// Opens the partial file for writing at `offset` without truncating it.
///
/// A crash can leave the sidecar at an earlier checkpoint than the physical
/// end. Re-downloading from the checkpoint writes over those unverified bytes;
/// the file is never shortened, because the tail may be the only copy of data a
/// user still wants. A link swap between the check and the open is rejected from
/// the opened handle, and the exclusive lock keeps a second task out.
pub(crate) fn open_part_at(paths: &TargetPaths, offset: u64) -> Result<PartFile> {
    match fs::symlink_metadata(&paths.part) {
        Ok(metadata) if is_link(&metadata) => {
            return Err(DownloadError::UnsafeTarget {
                path: paths.part.clone(),
                reason: "the partial file is a link or reparse point",
            });
        }
        Ok(metadata) if !metadata.is_file() => {
            return Err(DownloadError::UnsafeTarget {
                path: paths.part.clone(),
                reason: "the partial file is not a regular file",
            });
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(DownloadError::PartialChanged {
                path: paths.part.clone(),
            });
        }
        Err(error) => return Err(io_error(&paths.part, error)),
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&paths.part)
        .map_err(|error| io_error(&paths.part, error))?;
    let metadata = file
        .metadata()
        .map_err(|error| io_error(&paths.part, error))?;
    if !metadata.is_file() || is_link(&metadata) {
        return Err(DownloadError::UnsafeTarget {
            path: paths.part.clone(),
            reason: "the opened partial file is not a regular file",
        });
    }
    file.try_lock_exclusive().map_err(|_| DownloadError::Busy {
        path: paths.part.clone(),
    })?;
    if offset > metadata.len() {
        return Err(DownloadError::PartialChanged {
            path: paths.part.clone(),
        });
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| io_error(&paths.part, error))?;
    Ok(PartFile {
        file,
        path: paths.part.clone(),
        len: metadata.len(),
        position: offset,
    })
}

/// Removes the partial file and its metadata.
///
/// Missing entries are not an error: the point is the postcondition, so the
/// operation can be retried after a crash that removed only one of the two.
pub(crate) fn remove_partial(paths: &TargetPaths) -> Result<()> {
    for path in [&paths.part, &paths.meta] {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(path, error)),
        }
    }
    Ok(())
}

/// The files that a preserve action moved aside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreservedFiles {
    /// Recovered partial file, when one existed.
    pub(crate) part: Option<PathBuf>,
    /// Recovered metadata sidecar, when one existed.
    pub(crate) meta: Option<PathBuf>,
}

/// Moves a partial file and its sidecar to unique recovery names.
///
/// This is the explicit "keep it and save it aside" action for bytes the
/// downloader cannot verify (a replaced prefix, a legacy checkpoint or a tail
/// that cannot be bounded). The bytes are never deleted or truncated: the file is
/// hard-linked to a new name and only then unlinked from the old one, so a
/// failure before the link leaves everything in place and a failure after it
/// leaves the data under the recovery name. The destination is created with a
/// hard link, never with a replace-capable rename, so an existing recovery file
/// is never overwritten; a filesystem without hard links gets
/// [`DownloadError::PreserveUnsupported`] and nothing is moved.
pub(crate) fn preserve_files(paths: &TargetPaths) -> Result<PreservedFiles> {
    let part_exists = entry_exists(&paths.part)?;
    let meta_exists = entry_exists(&paths.meta)?;
    if !part_exists && !meta_exists {
        return Ok(PreservedFiles {
            part: None,
            meta: None,
        });
    }
    let mut chosen = None;
    for attempt in 0..32_u32 {
        let suffix = if attempt == 0 {
            "recovered".to_owned()
        } else {
            format!("recovered-{}", attempt + 1)
        };
        let part = PathBuf::from(format!("{}.{}", paths.part.display(), suffix));
        let meta = PathBuf::from(format!("{}.{}", paths.meta.display(), suffix));
        let part_free = !entry_exists(&part)?;
        let meta_free = !entry_exists(&meta)?;
        if part_free && meta_free {
            chosen = Some((part, meta));
            break;
        }
    }
    let Some((part_target, meta_target)) = chosen else {
        return Err(DownloadError::PreserveUnsupported {
            path: paths.part.clone(),
        });
    };
    let mut moved = PreservedFiles {
        part: None,
        meta: None,
    };
    if part_exists {
        move_by_link(&paths.part, &part_target)?;
        moved.part = Some(part_target);
    }
    if meta_exists {
        move_by_link(&paths.meta, &meta_target)?;
        moved.meta = Some(meta_target);
    }
    Ok(moved)
}

/// Creates a hard link at `destination` and removes `source`.
///
/// A hard link is create-if-absent, so a destination created by someone else
/// between the check and the call cannot be replaced. Removing the source is the
/// second half of the move and only happens after the bytes exist under the new
/// name.
fn move_by_link(source: &Path, destination: &Path) -> Result<()> {
    if fs::hard_link(source, destination).is_err() {
        return Err(DownloadError::PreserveUnsupported {
            path: destination.to_path_buf(),
        });
    }
    fs::remove_file(source).map_err(|error| io_error(source, error))?;
    Ok(())
}

/// Reports whether a path exists, without following a link.
///
/// "Not found" is a normal absence; every other failure is an I/O error, so a
/// permission problem cannot be mistaken for a free name.
fn entry_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error(path, error)),
    }
}

/// Publishes the partial file under the final name without overwriting.
///
/// A hard link fails atomically with `AlreadyExists` when the name is taken, so
/// two downloads racing for one target cannot silently replace each other's
/// file. Hard links are the **only** publication method: `std::fs::rename` is
/// not a safe fallback because on Windows (and on some Unix filesystems) it
/// replaces an existing destination, leaving a check-then-rename race that could
/// destroy a file another process just created. Filesystems without hard links
/// (some exFAT or network shares) get an explicit
/// [`DownloadError::PublishUnsupported`] and keep the partial file.
pub(crate) fn publish(paths: &TargetPaths) -> Result<()> {
    match fs::symlink_metadata(&paths.file) {
        Ok(metadata) if is_link(&metadata) => {
            return Err(DownloadError::UnsafeTarget {
                path: paths.file.clone(),
                reason: "the target name already exists as a link or reparse point",
            });
        }
        Ok(_) => {
            return Err(DownloadError::TargetExists {
                path: paths.file.clone(),
            });
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(io_error(&paths.file, error)),
    }

    match fs::hard_link(&paths.part, &paths.file) {
        Ok(()) => {
            let _ = fs::remove_file(&paths.part);
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Err(DownloadError::TargetExists {
                path: paths.file.clone(),
            });
        }
        Err(_) => {
            return Err(DownloadError::PublishUnsupported {
                path: paths.file.clone(),
            });
        }
    }

    // The sidecar is only useful while a partial file exists. A leftover is
    // harmless (the next attempt discards it), so a failure here is not fatal.
    let _ = fs::remove_file(&paths.meta);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every rejected shape corresponds to a concrete way a remote value could
    /// escape the chosen directory or address a different file than displayed.
    #[test]
    fn file_names_cannot_escape_the_target() {
        for name in [
            "",
            ".",
            "..",
            "../image.iso",
            "..\\image.iso",
            "dir/image.iso",
            "dir\\image.iso",
            "C:\\image.iso",
            "image.iso:stream",
            "image.iso.",
            " image.iso",
            "image.iso ",
            "im\u{0}age.iso",
            "CON",
            "con.iso",
            "NUL.part",
            "LPT1",
            "CONOUT$",
            "AUX.json",
            "image?.iso",
            "image*.iso",
        ] {
            assert!(
                matches!(
                    validate_file_name(name),
                    Err(DownloadError::UnsafeTarget { .. })
                ),
                "expected rejection for {name:?}"
            );
        }
        for name in ["image.ipsw", "Ubuntu 24.04.3 LTS.iso", ".hidden.iso"] {
            assert!(
                validate_file_name(name).is_ok(),
                "expected acceptance for {name:?}"
            );
        }
        assert!(matches!(
            validate_file_name(&"a".repeat(201)),
            Err(DownloadError::UnsafeTarget { .. })
        ));
        // Astral characters count twice in UTF-16, so a 120 character name is
        // already too long for a filesystem component that is measured that way.
        assert!(matches!(
            validate_file_name(&"\u{1f600}".repeat(120)),
            Err(DownloadError::UnsafeTarget { .. })
        ));
    }

    /// The `..` component must be refused rather than normalized away, so the
    /// location the caller displayed is the location that receives the bytes.
    #[test]
    fn target_directory_rejects_parent_traversal() {
        let base = std::env::temp_dir();
        let dir = base.join("taovm-download-unit").join("..").join("images");
        assert!(matches!(
            check_directory(&dir),
            Err(DownloadError::UnsafeTarget { .. })
        ));
    }

    /// A missing directory must surface as a normal I/O error, not be created:
    /// the downloader writes only into a directory the caller already owns.
    #[test]
    fn missing_target_directory_is_not_created() {
        let dir = std::env::temp_dir().join("taovm-download-unit-missing");
        let _ = fs::remove_dir_all(&dir);
        assert!(matches!(
            check_directory(&dir),
            Err(DownloadError::Io { .. })
        ));
        assert!(!dir.exists());
    }

    /// When a hard link cannot be created for a reason other than "already
    /// exists", the downloader must not fall back to a replace-capable rename.
    /// The partial stays and the error tells the caller the filesystem is not
    /// safe for publication.
    #[test]
    fn publication_without_hard_link_support_keeps_the_partial() {
        let dir = std::env::temp_dir().join(format!(
            "taovm-download-unit-publish-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("test directory");
        let part = dir.join("image.ipsw.part");
        fs::write(&part, b"partial bytes").expect("partial file");
        let paths = TargetPaths {
            dir: dir.clone(),
            // The parent of the final name does not exist, so hard-link creation
            // fails without an existing target to trigger AlreadyExists.
            file: dir.join("missing-subdir").join("image.ipsw"),
            part: part.clone(),
            meta: dir.join("image.ipsw.part.json"),
        };

        let error = publish(&paths).expect_err("hard link unavailable");
        assert!(matches!(error, DownloadError::PublishUnsupported { .. }));
        assert_eq!(error.code(), "TAOVM_DOWNLOAD_PUBLISH_UNSUPPORTED");
        assert_eq!(fs::read(&part).expect("partial kept"), b"partial bytes");
        assert!(!paths.file.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A target under the product data root must be refused before any file is
    /// created, including when the path is written in a different case. A sibling
    /// directory with a shared name prefix is not inside the root and must stay
    /// usable.
    #[test]
    fn reserved_product_directories_are_refused() {
        let base = std::env::temp_dir().join(format!(
            "taovm-download-unit-reserved-{}",
            std::process::id()
        ));
        let root = base.join("TaoVM");
        let inside = root.join("images").join("managed");
        let sibling = base.join("TaoVM-downloads");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&inside).expect("inside");
        fs::create_dir_all(&sibling).expect("sibling");

        for target in [root.clone(), inside.clone()] {
            let error = resolve(&target, "a.ipsw", std::slice::from_ref(&root))
                .expect_err("reserved target refused");
            assert!(matches!(error, DownloadError::TargetReserved { .. }));
            assert_eq!(error.code(), "TAOVM_DOWNLOAD_TARGET_RESERVED");
        }
        assert!(resolve(&sibling, "a.ipsw", std::slice::from_ref(&root)).is_ok());
        assert!(resolve(&sibling, "a.ipsw", &[]).is_ok());
        let _ = fs::remove_dir_all(&base);
    }

    /// A recovery move must keep every byte under a new name, never overwrite an
    /// existing recovery file, and leave a matching pair of names so the sidecar
    /// still explains the preserved bytes.
    #[test]
    fn preserve_moves_partial_and_sidecar_aside_without_overwriting() {
        let dir = std::env::temp_dir().join(format!(
            "taovm-download-unit-preserve-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("test directory");
        let paths = TargetPaths {
            dir: dir.clone(),
            file: dir.join("image.ipsw"),
            part: dir.join("image.ipsw.part"),
            meta: dir.join("image.ipsw.part.json"),
        };
        fs::write(&paths.part, b"unverified bytes").expect("part");
        fs::write(&paths.meta, b"{}").expect("meta");

        let first = preserve_files(&paths).expect("first preserve");
        assert_eq!(
            first.part.as_deref(),
            Some(dir.join("image.ipsw.part.recovered").as_path())
        );
        assert_eq!(
            first.meta.as_deref(),
            Some(dir.join("image.ipsw.part.json.recovered").as_path())
        );
        assert_eq!(
            fs::read(dir.join("image.ipsw.part.recovered")).expect("kept bytes"),
            b"unverified bytes"
        );
        assert!(!paths.part.exists());
        assert!(!paths.meta.exists());

        // A second preserve must not overwrite the first recovery file.
        fs::write(&paths.part, b"second bytes").expect("part again");
        let second = preserve_files(&paths).expect("second preserve");
        assert_eq!(
            second.part.as_deref(),
            Some(dir.join("image.ipsw.part.recovered-2").as_path())
        );
        assert_eq!(
            fs::read(dir.join("image.ipsw.part.recovered")).expect("first kept"),
            b"unverified bytes"
        );
        assert_eq!(
            fs::read(dir.join("image.ipsw.part.recovered-2")).expect("second kept"),
            b"second bytes"
        );
        assert_eq!(second.meta, None, "no sidecar to move the second time");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A missing partial and sidecar is a normal empty result, not an error and
    /// not a reason to create anything.
    #[test]
    fn preserve_with_nothing_on_disk_creates_nothing() {
        let dir = std::env::temp_dir().join(format!(
            "taovm-download-unit-preserve-empty-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("test directory");
        let paths = TargetPaths {
            dir: dir.clone(),
            file: dir.join("image.ipsw"),
            part: dir.join("image.ipsw.part"),
            meta: dir.join("image.ipsw.part.json"),
        };
        let moved = preserve_files(&paths).expect("nothing to preserve");
        assert!(moved.part.is_none() && moved.meta.is_none());
        assert_eq!(fs::read_dir(&dir).expect("dir").count(), 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
