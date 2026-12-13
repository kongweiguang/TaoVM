// @author kongweiguang
//!
//! Filesystem boundary checks shared by the inspector and catalog.
//!
//! The image library never extracts an archive and never deletes or copies an
//! image. It still has to reject directories, symlinks and Windows reparse
//! points so a catalog reference cannot be redirected to a different object by
//! changing a link. Rust's stable `std` has no portable `O_NOFOLLOW`, so the
//! implementation combines a pre-open reparse check, an open file handle and a
//! post-open reparse check; the handle's identity is what gets recorded.

use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::error::{ImageError, Result};
use crate::model::FileIdentity;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// An opened regular file plus the identity evidence captured from its handle.
pub(crate) struct OpenedFile {
    pub file: File,
    pub identity: FileIdentity,
    pub canonical_path: PathBuf,
}

/// Maps an I/O failure to a path-carrying error.
pub(crate) fn io_error(path: &Path, source: io::Error) -> ImageError {
    ImageError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Rejects anything that is not a plain regular file.
///
/// The check runs on `symlink_metadata` so a final-component symlink is seen
/// rather than followed. On Windows the reparse-point attribute catches
/// junctions and other reparse tags that `FileType::is_symlink` may not expose
/// identically across Rust versions.
pub(crate) fn validate_regular_path(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|error| io_error(path, error))?;
    let file_type = metadata.file_type();

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(ImageError::LinkRejected {
                path: path.to_path_buf(),
            });
        }
    }

    if file_type.is_symlink() {
        return Err(ImageError::LinkRejected {
            path: path.to_path_buf(),
        });
    }
    if !file_type.is_file() {
        return Err(ImageError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

/// Creates/validates a directory tree one component at a time.
///
/// `create_dir_all` follows junctions and symlinks and can therefore create the
/// catalog somewhere other than the requested data root. This walker checks
/// every existing component for reparse/link status before descending, rejects
/// `..`, creates missing components one at a time, and re-checks each newly
/// created directory. A concurrent attacker can still race the final check;
/// the important invariant is that the library never intentionally follows a
/// known link while creating the catalog directory.
pub(crate) fn ensure_safe_directory_tree(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path).map_err(|error| io_error(path, error))?;
    let mut current = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(ImageError::UnsafePath {
                    path: path.to_path_buf(),
                    reason: "parent traversal",
                });
            }
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(metadata) => validate_directory_metadata(&current, &metadata)?,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        match fs::create_dir(&current) {
                            Ok(()) => {}
                            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                            Err(error) => return Err(io_error(&current, error)),
                        }
                        let metadata = fs::symlink_metadata(&current)
                            .map_err(|error| io_error(&current, error))?;
                        validate_directory_metadata(&current, &metadata)?;
                    }
                    Err(error) => return Err(io_error(&current, error)),
                }
            }
        }
    }
    fs::canonicalize(&absolute).map_err(|error| io_error(path, error))
}

/// Rejects a directory component that is a link, junction or non-directory.
fn validate_directory_metadata(path: &Path, metadata: &std::fs::Metadata) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(ImageError::LinkRejected {
                path: path.to_path_buf(),
            });
        }
    }
    if metadata.file_type().is_symlink() {
        return Err(ImageError::LinkRejected {
            path: path.to_path_buf(),
        });
    }
    if !metadata.is_dir() {
        return Err(ImageError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

/// Re-opens a path and verifies it still refers to the same observed object.
///
/// A digest is computed from an open handle, but the catalog stores a path. If
/// another process replaces the path while the hash runs, committing the old
/// digest against the new path would break content attribution. This check is
/// best-effort on Windows (creation/write time and attributes, not a stable
/// file id) and is documented as such.
pub(crate) fn ensure_path_identity(path: &Path, expected: &FileIdentity) -> Result<()> {
    let opened = open_regular(path)?;
    if expected.matches(&opened.identity) {
        Ok(())
    } else {
        Err(ImageError::FileChanged {
            path: path.to_path_buf(),
        })
    }
}

/// Opens a regular file read-only and captures a stable identity.
///
/// The path is validated before and after opening to narrow the race window
/// between the reparse check and `File::open`. The returned identity comes from
/// the opened handle, not from a second path lookup, so hashing and catalog
/// fast-path checks compare the object that was actually opened.
pub(crate) fn open_regular(path: &Path) -> Result<OpenedFile> {
    validate_regular_path(path)?;
    let file = File::open(path).map_err(|error| io_error(path, error))?;
    let metadata = file.metadata().map_err(|error| io_error(path, error))?;
    if !metadata.is_file() {
        return Err(ImageError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    let identity = FileIdentity::from_metadata(&metadata);

    // A link could have replaced the path between the first check and open.
    // Reject it instead of accepting a handle that no longer corresponds to
    // the checked path.
    validate_regular_path(path)?;

    let canonical_path = fs::canonicalize(path).map_err(|error| io_error(path, error))?;
    Ok(OpenedFile {
        file,
        identity,
        canonical_path,
    })
}
