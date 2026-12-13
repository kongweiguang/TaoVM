// @author kongweiguang

//! Resolve the default user data root without touching the repository.
//!
//! The path is intentionally outside the source tree: machine records, locks and
//! the SQLite database are user data. `--data-dir` replaces this default for
//! isolated acceptance runs, so this function is only consulted when the flag is
//! absent.

use std::path::PathBuf;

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
