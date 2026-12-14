// @author kongweiguang

//! Atomic JSON persistence for workbench preferences.
//!
//! Preferences are presentation state, so a damaged file must not block the
//! machine database. Loading still reports corruption to the caller so the UI can
//! say why it fell back to defaults; writing uses a same-directory temporary file
//! and rename so a crash cannot leave half a JSON document.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use taovm_application::{StoreError, StoreErrorCode, WorkbenchPreferences};

const MAX_BYTES: u64 = 64 * 1024;
const FILE_NAME: &str = "ui-state.json";

/// One file-backed preferences location. The path is below the data root and is
/// resolved by the manager, never by a view.
#[derive(Debug, Clone)]
pub struct PreferencesFile {
    path: PathBuf,
}

impl PreferencesFile {
    /// Bind to `<data-root>/ui-state.json`.
    pub fn in_root(root: &Path) -> Self {
        Self {
            path: root.join(FILE_NAME),
        }
    }

    /// Load and normalize preferences. A missing file is a normal first run and
    /// returns defaults; a malformed file is reported instead of silently
    /// overwritten.
    pub fn load(&self) -> Result<WorkbenchPreferences, StoreError> {
        match fs::symlink_metadata(&self.path) {
            Ok(metadata) => {
                reject_link(&self.path, &metadata)?;
                if !metadata.is_file() {
                    return Err(StoreError::new(
                        StoreErrorCode::UnsafePath,
                        format!("工作台偏好路径 `{}` 不是普通文件", self.path.display()),
                    ));
                }
                if metadata.len() > MAX_BYTES {
                    return Err(StoreError::new(
                        StoreErrorCode::Corrupt,
                        "工作台偏好文件超过 64 KiB，拒绝读取",
                    )
                    .with_hint("删除该文件后重启，外观与侧栏会恢复默认"));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(WorkbenchPreferences::default());
            }
            Err(error) => return Err(io_error("读取工作台偏好", &self.path, error)),
        }

        let bytes =
            fs::read(&self.path).map_err(|error| io_error("读取工作台偏好", &self.path, error))?;
        let mut preferences: WorkbenchPreferences =
            serde_json::from_slice(&bytes).map_err(|error| {
                StoreError::new(
                    StoreErrorCode::Corrupt,
                    format!("工作台偏好文件无法解析：{error}"),
                )
                .with_hint("删除该文件后重启，外观与侧栏会恢复默认")
            })?;
        preferences.normalize();
        Ok(preferences)
    }

    /// Persist preferences atomically. A temporary file in the same directory
    /// keeps the rename on one volume; `sync_all` makes the rename durable enough
    /// for a small UI file without pretending it is authoritative machine data.
    pub fn save(&self, preferences: &WorkbenchPreferences) -> Result<(), StoreError> {
        let mut normalized = preferences.clone();
        normalized.normalize();
        let bytes = serde_json::to_vec_pretty(&normalized)
            .map_err(|error| StoreError::new(StoreErrorCode::Internal, error.to_string()))?;

        if let Ok(metadata) = fs::symlink_metadata(&self.path) {
            reject_link(&self.path, &metadata)?;
            if !metadata.is_file() {
                return Err(StoreError::new(
                    StoreErrorCode::UnsafePath,
                    format!("工作台偏好路径 `{}` 不是普通文件", self.path.display()),
                ));
            }
        }

        // Serialize writes by generation. A slow background save carrying an
        // older snapshot must not overwrite the newer close flush.
        if let Ok(bytes) = fs::read(&self.path)
            && let Ok(current) = serde_json::from_slice::<WorkbenchPreferences>(&bytes)
            && current.generation > normalized.generation
        {
            return Ok(());
        }

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or_default();
        let temporary =
            self.path
                .with_extension(format!("json.{}.{}.tmp", std::process::id(), stamp));

        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
                .map_err(|error| io_error("创建工作台偏好临时文件", &temporary, error))?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(|error| io_error("写入工作台偏好", &temporary, error))?;
            drop(file);
            fs::rename(&temporary, &self.path)
                .map_err(|error| io_error("替换工作台偏好", &self.path, error))
        })();

        if result.is_err() {
            // Only the uniquely named file this call created is removed.
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

/// A preferences file must never be a redirect to another location. Windows
/// reparse points include more than symlinks, so the attribute is checked too.
fn reject_link(path: &Path, metadata: &fs::Metadata) -> Result<(), StoreError> {
    if metadata.file_type().is_symlink() || is_windows_reparse(metadata) {
        return Err(StoreError::new(
            StoreErrorCode::UnsafePath,
            format!(
                "工作台偏好路径 `{}` 是链接或重解析点，拒绝写入",
                path.display()
            ),
        )
        .with_hint("删除链接后重启；TaoVM 不跟随偏好文件链接"));
    }
    Ok(())
}

#[cfg(windows)]
fn is_windows_reparse(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_windows_reparse(_metadata: &fs::Metadata) -> bool {
    false
}

/// Convert a filesystem failure into the application's storage category so the
/// UI can show one error shape for preferences and machines.
fn io_error(action: &str, path: &Path, error: std::io::Error) -> StoreError {
    StoreError::new(
        StoreErrorCode::Io,
        format!("{action} `{}` 失败：{error}", path.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A unique directory per test. Only this directory is removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        /// Create under the process temp directory, never under the repository.
        fn new(label: &str) -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "taovm-manager-prefs-{label}-{}-{stamp}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        /// Remove only the isolated directory created by this test.
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A first run has no file and must not create one just by reading.
    #[test]
    fn missing_file_returns_defaults_without_writing() {
        let temp = TempDir::new("missing");
        let preferences = PreferencesFile::in_root(&temp.0);
        let loaded = preferences.load().unwrap();
        assert_eq!(loaded, WorkbenchPreferences::default());
        assert!(!temp.0.join("ui-state.json").exists());
    }

    /// Round-trip keeps appearance, width and favorites, and normalizes width.
    /// Saving twice must replace the existing file atomically; a theme or sidebar
    /// drag writes many times over a session.
    #[test]
    fn save_and_load_round_trip() {
        let temp = TempDir::new("roundtrip");
        let preferences = PreferencesFile::in_root(&temp.0);
        let value = WorkbenchPreferences {
            appearance: taovm_application::AppearanceMode::Dark,
            sidebar_width: 999.,
            ..WorkbenchPreferences::default()
        };
        preferences.save(&value).unwrap();
        let mut second = preferences.load().unwrap();
        assert_eq!(second.sidebar_width, taovm_application::MAX_SIDEBAR_WIDTH);
        second.sidebar_width = 260.;
        preferences.save(&second).unwrap();
        let loaded = preferences.load().unwrap();
        assert_eq!(loaded.appearance, taovm_application::AppearanceMode::Dark);
        assert_eq!(loaded.sidebar_width, 260.);
    }

    /// A damaged file must be reported rather than overwritten in place.
    #[test]
    fn corrupt_file_is_reported_and_preserved() {
        let temp = TempDir::new("corrupt");
        let path = temp.0.join("ui-state.json");
        fs::write(&path, b"{ not json").unwrap();
        let preferences = PreferencesFile::in_root(&temp.0);
        let error = preferences.load().unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::Corrupt);
        assert_eq!(fs::read(&path).unwrap(), b"{ not json");
    }

    /// A non-file target is refused before any temporary file is written; this is
    /// the failure path the UI reports in diagnostics instead of claiming a save.
    #[test]
    fn directory_target_is_refused_without_writing() {
        let temp = TempDir::new("directory-target");
        let path = temp.0.join("ui-state.json");
        fs::create_dir(&path).unwrap();
        let preferences = PreferencesFile::in_root(&temp.0);
        let error = preferences
            .save(&WorkbenchPreferences::default())
            .unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::UnsafePath);
        assert!(path.is_dir());
    }

    /// Global new-machine defaults round-trip through the preferences file and
    /// old files without the field load with built-in defaults.
    #[test]
    fn new_machine_defaults_round_trip_and_legacy_file_loads_defaults() {
        let temp = TempDir::new("new-defaults");
        let path = temp.0.join("ui-state.json");
        fs::write(&path, br#"{"appearance":"dark"}"#).unwrap();
        let preferences = PreferencesFile::in_root(&temp.0);
        let legacy = preferences.load().unwrap();
        assert_eq!(
            legacy.new_machine_defaults,
            taovm_application::NewMachineDefaults::default()
        );

        let value = WorkbenchPreferences {
            new_machine_defaults: taovm_application::NewMachineDefaults {
                cpu_count: 6,
                memory_mib: 12 * 1024,
                disk_gib: 128,
                network: taovm_domain::NetworkMode::Disconnected,
            },
            ..WorkbenchPreferences::default()
        };
        preferences.save(&value).unwrap();
        let loaded = preferences.load().unwrap();
        assert_eq!(loaded.new_machine_defaults, value.new_machine_defaults);
    }

    /// A failed save can be retried after the path recovers; the second save
    /// writes the requested defaults without stale generation rejection.
    #[test]
    fn failed_preferences_save_can_be_retried() {
        let temp = TempDir::new("retry-save");
        let path = temp.0.join("ui-state.json");
        fs::create_dir(&path).unwrap();
        let preferences = PreferencesFile::in_root(&temp.0);
        let failed = preferences
            .save(&WorkbenchPreferences::default())
            .unwrap_err();
        assert_eq!(failed.code(), StoreErrorCode::UnsafePath);
        fs::remove_dir(&path).unwrap();
        let mut retry = WorkbenchPreferences {
            generation: 1,
            ..WorkbenchPreferences::default()
        };
        retry.new_machine_defaults.cpu_count = 8;
        preferences.save(&retry).unwrap();
        let loaded = preferences.load().unwrap();
        assert_eq!(loaded.new_machine_defaults.cpu_count, 8);
    }

    /// A slow background save must not overwrite a newer generation. This is the
    /// close-flush race observed in review, tested at the storage boundary.
    #[test]
    fn older_generation_cannot_overwrite_newer() {
        let temp = TempDir::new("generation");
        let preferences = PreferencesFile::in_root(&temp.0);
        let newer = WorkbenchPreferences {
            generation: 5,
            sidebar_width: 300.,
            ..WorkbenchPreferences::default()
        };
        preferences.save(&newer).unwrap();
        let mut older = newer.clone();
        older.generation = 4;
        older.sidebar_width = 210.;
        preferences.save(&older).unwrap();
        let loaded = preferences.load().unwrap();
        assert_eq!(loaded.generation, 5);
        assert_eq!(loaded.sidebar_width, 300.);
    }
}
