// @author kongweiguang

//! Resolve the default user data root without touching the repository.
//!
//! The path is intentionally outside the source tree: machine records, locks and
//! the SQLite database are user data. `--data-dir` replaces this default for
//! isolated acceptance runs, so this function is only consulted when the flag is
//! absent.

use std::path::{Component, Path, PathBuf};

/// Identity of the volume a directory lives on.
///
/// The product has no portable volume identifier in `std` for both platforms: a
/// Unix device number is exact, while Windows only exposes a drive letter or a
/// UNC share without an unstable API. The comparison is a safety gate for
/// concurrent writes, not a security boundary: a volume mounted at a second
/// drive letter or reached through a junction is treated as a different volume,
/// which errs towards allowing work rather than blocking an unrelated disk.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum VolumeKey {
    /// Windows drive (`C:`) or UNC share (`\\server\share`), upper-cased.
    WindowsRoot(String),
    /// Unix device number of the containing filesystem.
    #[cfg(unix)]
    UnixDevice(u64),
    /// A path whose volume could not be determined; compared verbatim.
    Unknown(String),
}

/// Returns the volume identity of an existing (or absolute) directory.
///
/// The checks that use this value run before a transfer starts, so a path that
/// does not exist yet is still answered from its drive/root prefix rather than
/// failing. On Unix the directory must exist for its device number; the callers
/// only use directories they have already validated.
pub(crate) fn volume_key(directory: &Path) -> VolumeKey {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let Ok(metadata) = std::fs::metadata(directory) {
            return VolumeKey::UnixDevice(metadata.dev());
        }
    }
    let absolute = std::path::absolute(directory).unwrap_or_else(|_| directory.to_path_buf());
    for component in absolute.components() {
        if let Component::Prefix(prefix) = component {
            return VolumeKey::WindowsRoot(
                prefix.as_os_str().to_string_lossy().to_ascii_uppercase(),
            );
        }
    }
    VolumeKey::Unknown(absolute.display().to_string())
}

/// Return the platform's local application-data directory for TaoVM.
///
/// Windows uses `%LOCALAPPDATA%` because the database and locks are
/// machine-local and must not roam. macOS follows the user's Application Support
/// directory; Linux follows `XDG_DATA_HOME`. A missing environment variable is
/// reported instead of falling back to the current working directory, which could
/// write into a source checkout.
pub fn default_data_root() -> Result<PathBuf, String> {
    let root = if cfg!(target_os = "windows") {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("USERPROFILE")
                    .map(PathBuf::from)
                    .map(|home| home.join("AppData").join("Local"))
            })
            .ok_or_else(|| "无法确定本地应用数据目录；请用 --data-dir 指定".to_owned())?;
        base.join("TaoVM")
    } else if cfg!(target_os = "macos") {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| "无法确定用户目录；请用 --data-dir 指定".to_owned())?;
        home.join("Library")
            .join("Application Support")
            .join("TaoVM")
    } else {
        let base = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .map(|home| home.join(".local").join("share"))
            })
            .ok_or_else(|| "无法确定数据目录；请用 --data-dir 指定".to_owned())?;
        base.join("TaoVM")
    };
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The default must be absolute and must never be a relative path that would
    /// resolve inside the current repository.
    #[test]
    fn default_root_is_absolute_when_the_environment_exists() {
        if let Ok(root) = default_data_root() {
            assert!(
                root.is_absolute(),
                "default root must be absolute: {root:?}"
            );
            assert!(root.ends_with("TaoVM"));
        }
    }
}
