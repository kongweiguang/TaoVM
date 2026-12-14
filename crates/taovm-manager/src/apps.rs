// @author kongweiguang

//! P17b/P18 adapter for the guest app catalog, launcher layout and proxy session.
//!
//! Three jobs, each with an explicit boundary:
//!
//! * [`AppsLayoutFile`] persists the per-machine launcher configuration as a
//!   small JSON document. It is presentation state, so a damaged file must not
//!   block the machine database; it is reported and the launcher falls back to
//!   empty instead of being silently rewritten.
//! * [`AppsRuntime`] owns one [`AppsService`] per machine and injects the *current*
//!   engine generation on every call, which is what makes "same machine, same
//!   generation" a routing rule rather than a UI convention.
//! * [`FixtureAppsChannel`] is the isolated adapter used to exercise the native
//!   windows on a host without a macOS guest. It is only constructed when the
//!   desktop entry is started with an explicit data root and the fixture flag, and
//!   it never captures, injects input, reads a real app directory or touches the
//!   user's profile. Production uses the real relay adapter; without a running
//!   Tools app relay it reports the helper as missing/disconnected, never a
//!   synthetic catalog.
//!
//! No process, network or screen call exists in this module.

use crate::apps_helper::HostHelperAppsChannel;
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use taovm_application::app_control::{
    AppAttachCommand, AppControlOutcome, AppControlStatus, AppOpenCommand, AppOpenStepKind,
    AppWindowFocusCommand, AppWindowIdentity, AppWindowOutcome, AppWindowRecord,
    AppWindowRecordStatus, AppWindowRequest, AppWindowRequestKind, AppWindowRequestView,
    HOST_WINDOW_REPORT_TTL_MILLIS, HOST_WINDOW_RETRY_DELAYS_MILLIS, HOST_WINDOW_TTL_MILLIS,
    HostWindowPull, MAX_HOST_WAIT_MILLIS, MAX_HOST_WINDOW_RECORDS, MAX_HOST_WINDOW_REQUESTS,
    MAX_HOST_WINDOW_RETRIES, bounded_requested_by, stale_window,
};
use taovm_application::app_shortcuts::{
    HOST_SHORTCUT_SCHEMA, HOST_SHORTCUT_VERSION, HostShortcut, HostShortcutExport,
    MAX_HOST_SHORTCUT_BYTES, ShortcutDispatch,
};
use taovm_application::apps::{
    AppsAdapterKind, AppsFramePoll, AppsInputEvent, AppsLayout, AppsMutation, AppsOpenResult,
    AppsOpenStep, AppsService, AppsSnapshot, AppsSort, AppsWindowCommand, GuestAppsChannel,
};
// 仅隔离夹具（`FixtureAppsChannel`）使用的适配器类型。导入与夹具共享同一个
// `cfg(any(test, debug_assertions))`：测试/调试构建保留完整合成适配器；发布构建
// 生产只装配 `HostHelperAppsChannel`（`AppsChannelMode::Fixture` 本就不存在），既消除
// 测试专用导入的未使用警告，也不改变任何真实拒绝。
#[cfg(any(test, debug_assertions))]
use taovm_application::apps::{
    AppsChannelError, AppsChannelErrorCode, AppsChannelStatus, AppsFrameRequest, AppsInputRequest,
    AppsOpenReply, AppsOpenRequest, AppsRawFrame, AppsReconnectRequest,
};
use taovm_application::{CancelToken, ServiceError, ServiceErrorCode, StoreError, StoreErrorCode};
use taovm_apps::{GroupKind, WindowKey};
// 夹具目录/图标条目只在测试/调试构建中存在；生产目录仍走真实适配器。
#[cfg(any(test, debug_assertions))]
use taovm_apps::{FIRST_ACCEPTANCE_BUNDLES, IconImage, named_entry};
// 夹具的合成能力报告只在测试/调试构建中建立；发布构建不构造任何能力报告。
#[cfg(any(test, debug_assertions))]
use taovm_apps_host::{HostPlatform, HostStatus};
use taovm_apps_protocol::{BundleId, OpenMode};
// 夹具构造 `HelperResponse`/`FrameHeader` 等线值；`BundleId`/`OpenMode` 由生产路径
// 使用，其余只属于夹具，故与夹具同条件编译。
#[cfg(any(test, debug_assertions))]
use taovm_apps_protocol::{
    AppListEntry, FrameHeader, Generation, HelperCapabilities, HelperResponse, HelperVersion,
    OpenOutcome, PROTOCOL_VERSION, PermissionStatus, RequestId, StreamId, WindowRef,
};
use taovm_domain::MachineId;

/// Upper bound for the layout file. Two groups of twelve entries per machine is
/// small; the ceiling exists so a hand-edited or corrupted file cannot make the
/// manager allocate unbounded memory before validation.
const MAX_LAYOUT_BYTES: u64 = 256 * 1024;
const LAYOUT_FILE_NAME: &str = "apps-state.json";
const LAYOUT_VERSION: u32 = 1;
/// Fixed subdirectory for explicit host shortcut exports. The UI never chooses a
/// directory, so one profile cannot write into a desktop or another profile.
const SHORTCUT_DIRECTORY: &str = "shortcuts";

/// Which adapter the desktop entry requested.
///
/// `Production` is the only mode reachable without an explicit developer flag,
/// and it reports the feature as unavailable. The fixture variant exists only in
/// test and debug builds so a release binary has no way to select synthetic
/// guest state; it is never a fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppsChannelMode {
    #[default]
    Production,
    /// Only compiled for tests and debug builds.
    #[cfg(any(test, debug_assertions))]
    Fixture,
}

impl AppsChannelMode {
    /// Build the adapter for this mode. The fixture adapter is constructed here
    /// (not by the UI) so a view cannot switch adapters on its own. Production is
    /// the real relay adapter: with no relay hub it reports helper missing and
    /// never fabricates a catalog.
    pub fn channel(self, hub: Option<taovm_apps_host::AppsRelayHub>) -> Arc<dyn GuestAppsChannel> {
        match self {
            Self::Production => Arc::new(HostHelperAppsChannel::new(hub)),
            #[cfg(any(test, debug_assertions))]
            Self::Fixture => Arc::new(FixtureAppsChannel::new()),
        }
    }

    /// Whether this mode is the isolated fixture. In a release build the only
    /// mode is production.
    pub const fn is_fixture(self) -> bool {
        #[cfg(any(test, debug_assertions))]
        {
            matches!(self, Self::Fixture)
        }
        #[cfg(not(any(test, debug_assertions)))]
        {
            false
        }
    }
}

/// Serializable launcher document. Machine ids stay strings so one malformed id
/// is an issue instead of a file-wide parse failure.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct LayoutDocument {
    version: u32,
    machines: Vec<MachineLayoutRow>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MachineLayoutRow {
    machine_id: String,
    layout: AppsLayout,
}

/// Loaded launcher file: valid layouts plus human-readable issues for entries
/// that had to be skipped. The caller shows the issues instead of pretending the
/// file was clean.
#[derive(Debug, Default)]
pub struct AppsLayouts {
    pub layouts: BTreeMap<MachineId, AppsLayout>,
    pub issues: Vec<String>,
}

/// Atomic JSON store for `<data-root>/apps-state.json`.
#[derive(Debug, Clone)]
pub struct AppsLayoutFile {
    path: PathBuf,
}

impl AppsLayoutFile {
    /// Bind to the manager-owned data root. The path is resolved once so the UI
    /// never joins paths itself.
    pub fn in_root(root: &Path) -> Self {
        Self {
            path: root.join(LAYOUT_FILE_NAME),
        }
    }

    /// Read every persisted layout. A missing file is a normal first run; a
    /// damaged file returns an issue and an empty map rather than overwriting it.
    pub fn load(&self) -> Result<AppsLayouts, StoreError> {
        let metadata = match fs::symlink_metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(AppsLayouts::default());
            }
            Err(error) => return Err(io_error("读取应用布局", &self.path, error)),
        };
        reject_link(&self.path, &metadata)?;
        if !metadata.is_file() {
            return Err(StoreError::new(
                StoreErrorCode::UnsafePath,
                format!("应用布局路径 `{}` 不是普通文件", self.path.display()),
            ));
        }
        if metadata.len() > MAX_LAYOUT_BYTES {
            return Err(StoreError::new(
                StoreErrorCode::Corrupt,
                "应用布局文件超过 256 KiB，拒绝读取",
            )
            .with_hint("删除该文件后重启，常用应用会恢复为空列表"));
        }
        let bytes =
            fs::read(&self.path).map_err(|error| io_error("读取应用布局", &self.path, error))?;
        let document: LayoutDocument = serde_json::from_slice(&bytes).map_err(|error| {
            StoreError::new(
                StoreErrorCode::Corrupt,
                format!("应用布局文件无法解析：{error}"),
            )
            .with_hint("删除该文件后重启；不会删除任何虚拟机或应用")
        })?;
        if document.version > LAYOUT_VERSION {
            return Err(StoreError::new(
                StoreErrorCode::IncompatibleFormat,
                format!(
                    "应用布局文件版本 {} 高于本版本支持的 {LAYOUT_VERSION}",
                    document.version
                ),
            )
            .with_hint("升级 TaoVM 后再打开；当前不会改写该文件"));
        }

        let mut result = AppsLayouts::default();
        for row in document.machines {
            let trimmed = row.machine_id.trim();
            let machine = match MachineId::parse(trimmed) {
                Ok(machine) => machine,
                Err(_) => {
                    result
                        .issues
                        .push(format!("应用布局中有无效的虚拟机标识「{trimmed}」已跳过"));
                    continue;
                }
            };
            let mut layout = row.layout;
            let dropped = layout.normalize();
            if dropped > 0 {
                result.issues.push(format!(
                    "虚拟机 {machine} 的应用布局有 {dropped} 个无效或重复条目已跳过"
                ));
            }
            // A duplicate machine row would make the effective layout depend on
            // file order; keep the first row and report the rest.
            if result.layouts.insert(machine, layout).is_some() {
                result
                    .issues
                    .push(format!("应用布局中虚拟机 {machine} 重复，保留首条"));
            }
        }
        Ok(result)
    }

    /// Persist all layouts atomically. A same-directory temporary file plus
    /// rename keeps a crash from leaving half a JSON document; only the file this
    /// call created is removed on failure.
    pub fn save(&self, layouts: &BTreeMap<MachineId, AppsLayout>) -> Result<(), StoreError> {
        let document = LayoutDocument {
            version: LAYOUT_VERSION,
            machines: layouts
                .iter()
                .map(|(machine, layout)| MachineLayoutRow {
                    machine_id: machine.to_string(),
                    layout: layout.clone(),
                })
                .collect(),
        };
        let bytes = serde_json::to_vec_pretty(&document)
            .map_err(|error| StoreError::new(StoreErrorCode::Internal, error.to_string()))?;
        if bytes.len() as u64 > MAX_LAYOUT_BYTES {
            return Err(StoreError::new(
                StoreErrorCode::InvalidValue,
                "应用布局超过 256 KiB，拒绝写入",
            )
            .with_hint("减少常用应用数量后重试"));
        }

        if let Ok(metadata) = fs::symlink_metadata(&self.path) {
            reject_link(&self.path, &metadata)?;
            if !metadata.is_file() {
                return Err(StoreError::new(
                    StoreErrorCode::UnsafePath,
                    format!("应用布局路径 `{}` 不是普通文件", self.path.display()),
                ));
            }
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
                .map_err(|error| io_error("创建应用布局临时文件", &temporary, error))?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(|error| io_error("写入应用布局", &temporary, error))?;
            drop(file);
            fs::rename(&temporary, &self.path)
                .map_err(|error| io_error("替换应用布局", &self.path, error))
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

/// Strict on-disk shape. It lives in the manager because JSON/file IO is a
/// storage concern; the application layer owns only the validated route.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ShortcutDocument {
    schema: String,
    version: u32,
    id: String,
    machine: String,
    bundle: String,
    mode: OpenMode,
    label: String,
}

/// Serialize one validated route. Keeping pretty JSON makes an exported file
/// reviewable without making it executable.
fn encode_shortcut(shortcut: &HostShortcut) -> Result<Vec<u8>, ServiceError> {
    let document = ShortcutDocument {
        schema: HOST_SHORTCUT_SCHEMA.to_owned(),
        version: HOST_SHORTCUT_VERSION,
        id: shortcut.id().to_owned(),
        machine: shortcut.machine().canonical(),
        bundle: shortcut.bundle().as_str().to_owned(),
        mode: shortcut.mode(),
        label: shortcut.label().to_owned(),
    };
    let bytes = serde_json::to_vec_pretty(&document).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::Internal,
            format!("快捷方式无法序列化：{error}"),
        )
    })?;
    if bytes.len() as u64 > MAX_HOST_SHORTCUT_BYTES {
        return Err(ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            "宿主快捷方式超过 16 KiB，拒绝写入",
        ));
    }
    Ok(bytes)
}

/// Parse and validate one shortcut file. Unknown fields are rejected by serde
/// before the route is built; the remaining checks are identity and bounds.
fn decode_shortcut(bytes: &[u8]) -> Result<HostShortcut, ServiceError> {
    if bytes.is_empty() {
        return Err(invalid_shortcut("快捷方式文件为空"));
    }
    if bytes.len() as u64 > MAX_HOST_SHORTCUT_BYTES {
        return Err(ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            "快捷方式文件超过 16 KiB，拒绝读取",
        )
        .with_hint("重新从“管理应用”导出；TaoVM 不会读取超限文件"));
    }
    let document: ShortcutDocument = serde_json::from_slice(bytes).map_err(|error| {
        ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            format!("快捷方式文件格式无效：{error}"),
        )
        .with_hint("文件只能包含 schema、version、id、machine、bundle、mode 与 label")
    })?;
    if document.schema != HOST_SHORTCUT_SCHEMA {
        return Err(invalid_shortcut("不是 TaoVM 宿主快捷方式（schema 不匹配）"));
    }
    if document.version != HOST_SHORTCUT_VERSION {
        return Err(ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            format!(
                "快捷方式版本 {} 与当前支持的 {HOST_SHORTCUT_VERSION} 不一致",
                document.version
            ),
        )
        .with_hint("使用当前版本 TaoVM 重新导出；不会猜测新版本字段"));
    }
    let machine = MachineId::parse(&document.machine)
        .map_err(|_| invalid_shortcut("快捷方式中的虚拟机标识不是规范 UUID"))?;
    let bundle = BundleId::parse(&document.bundle)
        .map_err(|_| invalid_shortcut("快捷方式中的应用标识不是有效 bundle id"))?;
    let shortcut = HostShortcut::new(machine, bundle, document.mode, &document.label)?;
    if shortcut.id() != document.id {
        return Err(invalid_shortcut("快捷方式标识与机器、应用或打开方式不一致"));
    }
    Ok(shortcut)
}

/// One invalid shortcut with a stable code and a next step.
fn invalid_shortcut(message: impl Into<String>) -> ServiceError {
    ServiceError::new(ServiceErrorCode::InvalidRequest, message)
        .with_hint("重新从“管理应用”显式导出快捷方式，不要手工改写")
}

/// Manager-owned shortcut directory. Files are created with `create_new`, so an
/// export can never replace an existing descriptor; an identical file is
/// reported as reused and a differing one is refused with its bytes untouched.
pub struct ShortcutStore {
    /// Data root the descriptors belong to. It is exported with each descriptor so
    /// a Windows link can pin the exact profile (`--data-dir`) instead of falling
    /// back to the default root, where the machine does not exist.
    root: PathBuf,
    directory: PathBuf,
}

impl ShortcutStore {
    /// Bind to `<data-root>/shortcuts`. The path is fixed by the manager; the UI
    /// never supplies a directory or a file name.
    pub fn in_root(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            directory: root.join(SHORTCUT_DIRECTORY),
        }
    }

    /// Data root this store is bound to; the ownership check and the `.lnk`
    /// argument derive from it, never from a caller-supplied path.
    fn root(&self) -> &Path {
        &self.root
    }

    /// Data root in the form a `.lnk` argument should use.
    ///
    /// The manager holds a canonical root, which on Windows carries the
    /// `\\?\` extended-length prefix. Passing that to `--data-dir` works, but it
    /// makes the shortcut argument unreadable for the user and easy to truncate
    /// when copied. The prefix is dropped because the manager canonicalizes the
    /// value again on the next launch, so both spellings name the same root.
    fn root_text(&self) -> String {
        let text = self.root.display().to_string();
        text.strip_prefix(r"\\?\")
            .map(str::to_owned)
            .unwrap_or(text)
    }

    /// Write one descriptor without overwriting anything.
    ///
    /// The directory is created lazily. A link/reparse directory or file is
    /// refused instead of followed, so a shortcut can never be redirected into a
    /// user desktop or another profile through a junction.
    pub fn export(&self, shortcut: &HostShortcut) -> Result<HostShortcutExport, ServiceError> {
        self.ensure_directory()?;
        let path = self.directory.join(shortcut.file_name());
        let bytes = encode_shortcut(shortcut)?;

        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                reject_shortcut_link(&path, &metadata)?;
                let existing = Self::read(&path)?;
                if existing == *shortcut {
                    return Ok(HostShortcutExport {
                        shortcut: existing,
                        path: path.display().to_string(),
                        data_root: self.root_text(),
                        created: false,
                    });
                }
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    format!("快捷方式文件 `{}` 已存在且内容不同", path.display()),
                )
                .with_hint("未覆盖原文件；删除或改名后再导出"));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::Storage,
                    format!("无法检查快捷方式文件 `{}`：{error}", path.display()),
                ));
            }
        }

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| {
                ServiceError::new(
                    ServiceErrorCode::Storage,
                    format!("无法创建快捷方式文件 `{}`：{error}", path.display()),
                )
                .with_hint("若同名文件刚被创建，请重新导出；TaoVM 不会覆盖它")
            })?;
        let write = file.write_all(&bytes).and_then(|()| file.sync_all());
        drop(file);
        if let Err(error) = write {
            // Remove only the file this call created. A partial file would fail
            // the strict read on the next activation and must not be overwritten
            // by a later export without the user seeing the conflict.
            let _ = fs::remove_file(&path);
            return Err(ServiceError::new(
                ServiceErrorCode::Storage,
                format!("写入快捷方式 `{}` 失败：{error}", path.display()),
            ));
        }
        Ok(HostShortcutExport {
            shortcut: shortcut.clone(),
            path: path.display().to_string(),
            data_root: self.root_text(),
            created: true,
        })
    }

    /// Read one explicitly named shortcut with the strict schema and size checks.
    ///
    /// The file may live outside the data root; only its content is trusted. Callers
    /// that take a path from an untrusted surface (cold start, second-launch
    /// hand-off, `.lnk` export) must use [`Self::read_owned_in`] instead, which also
    /// enforces ownership.
    pub fn read(path: &Path) -> Result<HostShortcut, ServiceError> {
        let metadata = fs::symlink_metadata(path).map_err(|error| {
            let code = if error.kind() == std::io::ErrorKind::NotFound {
                ServiceErrorCode::NotFound
            } else {
                ServiceErrorCode::Storage
            };
            ServiceError::new(
                code,
                format!("无法读取快捷方式 `{}`：{error}", path.display()),
            )
            .with_hint("确认文件仍在原位置，或重新从“管理应用”导出")
        })?;
        reject_shortcut_link(path, &metadata)?;
        if !metadata.is_file() {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                format!("快捷方式 `{}` 不是普通文件", path.display()),
            ));
        }
        if metadata.len() > MAX_HOST_SHORTCUT_BYTES {
            return Err(ServiceError::new(
                ServiceErrorCode::InvalidRequest,
                "快捷方式文件超过 16 KiB，拒绝读取",
            )
            .with_hint("重新导出；TaoVM 不读取超限文件"));
        }
        let bytes = fs::read(path).map_err(|error| {
            ServiceError::new(
                ServiceErrorCode::Storage,
                format!("无法读取快捷方式 `{}`：{error}", path.display()),
            )
        })?;
        decode_shortcut(&bytes)
    }

    /// Read one descriptor that must belong to `root`.
    ///
    /// One rule for every stage — cold start, the second-launch hand-off and the
    /// `.lnk` export — because a split rule is exactly how one profile's descriptor
    /// gets queued in another profile. The file must be a regular, link-free file
    /// directly inside `<root>/shortcuts`, the only directory the manager writes.
    ///
    /// Order matters: the descriptor's own problems (missing, linked, malformed) are
    /// reported before ownership, and ownership is decided **without** requiring the
    /// receiving root to have a `shortcuts` directory. A foreign file is therefore
    /// always refused as "not this root's" instead of a vague "no exports here", and
    /// this function never creates the directory to check it.
    pub fn read_owned_in(root: &Path, path: &Path) -> Result<HostShortcut, ServiceError> {
        let directory = root.join(SHORTCUT_DIRECTORY);
        // 1. The receiving root's directory decides first: it must exist and be a
        //    real directory. A missing one means "this root has no exports", which is
        //    the same refusal as ownership (never a reason to create it).
        match fs::symlink_metadata(&directory) {
            Ok(metadata) => {
                reject_shortcut_link(&directory, &metadata)?;
                if !metadata.is_dir() {
                    return Err(ServiceError::new(
                        ServiceErrorCode::InvalidRequest,
                        format!("快捷方式目录 `{}` 不是目录", directory.display()),
                    )
                    .with_hint("移走同名文件后重新导出；TaoVM 不会覆盖它"));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(shortcut_not_owned());
            }
            Err(error) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::Storage,
                    format!("无法检查快捷方式目录 `{}`：{error}", directory.display()),
                )
                .with_hint("确认数据目录可读后重试；TaoVM 不会创建或覆盖快捷方式目录"));
            }
        }
        // 2. The descriptor's own problems (missing, linked, malformed) come next, so a
        //    moved or deleted file still reports NotFound.
        let canonical_path = fs::canonicalize(path).map_err(|error| {
            let code = if error.kind() == std::io::ErrorKind::NotFound {
                ServiceErrorCode::NotFound
            } else {
                ServiceErrorCode::Storage
            };
            ServiceError::new(
                code,
                format!("无法读取快捷方式 `{}`：{error}", path.display()),
            )
            .with_hint("确认文件仍在原位置，或重新从“管理应用”导出")
        })?;
        // 3. Ownership: the file must sit directly in this root's directory.
        let canonical_directory = fs::canonicalize(&directory)
            .map_err(|error| io_error("解析快捷方式目录", &directory, error))?;
        if canonical_path.parent() != Some(canonical_directory.as_path()) {
            return Err(shortcut_not_owned());
        }
        Self::read(path)
    }

    /// Create the shortcut directory once. A missing directory is normal; an
    /// existing non-directory or link is refused instead of replaced.
    fn ensure_directory(&self) -> Result<(), ServiceError> {
        match fs::symlink_metadata(&self.directory) {
            Ok(metadata) => {
                reject_shortcut_link(&self.directory, &metadata)?;
                if !metadata.is_dir() {
                    return Err(ServiceError::new(
                        ServiceErrorCode::Storage,
                        format!("快捷方式目录 `{}` 不是目录", self.directory.display()),
                    ));
                }
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(&self.directory).map_err(|error| {
                    ServiceError::new(
                        ServiceErrorCode::Storage,
                        format!(
                            "无法创建快捷方式目录 `{}`：{error}",
                            self.directory.display()
                        ),
                    )
                })
            }
            Err(error) => Err(ServiceError::new(
                ServiceErrorCode::Storage,
                format!(
                    "无法检查快捷方式目录 `{}`：{error}",
                    self.directory.display()
                ),
            )),
        }
    }
}

/// Reject links and Windows reparse points for shortcut paths. A shortcut is
/// user data, but following a junction here would let an export/target escape
/// the manager-owned directory.
/// The single refusal used by every stage that is handed a descriptor path.
///
/// Keeping one text makes the cold start, the hand-off and the `.lnk` export agree,
/// and tells the user the one thing that matters: this file belongs to another
/// data root.
fn shortcut_not_owned() -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::InvalidRequest,
        "该快捷方式不属于当前数据根，未读取也未排队",
    )
    .with_hint("快捷方式只能在其导出时的数据根中打开；请从该数据根的“管理应用”重新导出")
}

fn reject_shortcut_link(path: &Path, metadata: &fs::Metadata) -> Result<(), ServiceError> {
    if metadata.file_type().is_symlink() || is_windows_reparse(metadata) {
        return Err(ServiceError::new(
            ServiceErrorCode::InvalidRequest,
            format!("快捷方式路径 `{}` 是链接或重解析点", path.display()),
        )
        .with_hint("删除链接后重试；TaoVM 不跟随快捷方式链接"));
    }
    Ok(())
}

/// Reject links and Windows reparse points before reading or replacing the file.
fn reject_link(path: &Path, metadata: &fs::Metadata) -> Result<(), StoreError> {
    if metadata.file_type().is_symlink() || is_windows_reparse(metadata) {
        return Err(StoreError::new(
            StoreErrorCode::UnsafePath,
            format!(
                "应用布局路径 `{}` 是链接或重解析点，拒绝访问",
                path.display()
            ),
        )
        .with_hint("删除链接后重启；TaoVM 不跟随布局文件链接"));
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

/// 墙钟毫秒，用于宿主窗口请求的生存期与应答里的剩余时间。
///
/// 为什么不用 `Instant`：该值要随控制应答返回给调用方，`Instant` 没有可比较的
/// 绝对值。系统时钟被调整时请求可能提前或延后几秒过期，但越权风险为零——过期只会
/// 让请求更早被丢弃，不会让已完成的记录重新排队。
fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn io_error(action: &str, path: &Path, error: std::io::Error) -> StoreError {
    StoreError::new(
        StoreErrorCode::Io,
        format!("{action} `{}` 失败：{error}", path.display()),
    )
}

/// Route key for in-flight activation coalescing. The bundle is lowercased only
/// for the key; the rule layer still preserves the original bundle string.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ActivationKey {
    machine: MachineId,
    bundle: String,
    mode: u8,
    /// Engine generation is part of the key: a request from a restarted guest
    /// must never reuse an activation result recorded for the previous process.
    generation: Option<u64>,
}

impl ActivationKey {
    /// Build the key from the validated routing facts. `mode` has only two
    /// values, so a small numeric tag avoids adding `Hash` to the wire enum.
    fn new(machine: MachineId, bundle: &str, mode: OpenMode, generation: Option<u64>) -> Self {
        Self {
            machine,
            bundle: bundle.to_ascii_lowercase(),
            mode: match mode {
                OpenMode::QuickLaunch => 1,
                OpenMode::DetachedWindow => 2,
            },
            generation,
        }
    }
}

/// One in-flight request other callers wait on. The result is cloned so a
/// follower receives the exact window step and snapshot the leader observed.
struct ActivationFlight {
    result: Mutex<Option<Result<AppsOpenResult, ServiceError>>>,
    completed: Condvar,
    /// Test-only observation of a follower that has entered the wait. It makes
    /// the coalescing regression deterministic instead of timing-based.
    #[cfg(test)]
    waiters: std::sync::atomic::AtomicUsize,
}

impl ActivationFlight {
    /// Start a flight with no result yet.
    fn new() -> Self {
        Self {
            result: Mutex::new(None),
            completed: Condvar::new(),
            #[cfg(test)]
            waiters: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Lock the result even if a previous holder panicked. The payload is a
    /// plain `Option<Result<..>>`, so recovering the guard is safe and keeps a
    /// follower from waiting forever on a poisoned mutex.
    fn lock_result(
        &self,
    ) -> std::sync::MutexGuard<'_, Option<Result<AppsOpenResult, ServiceError>>> {
        self.result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// One runtime state. Each machine has its own service lock so a frame poll for
/// one window never blocks focus, input or close for another machine, and the
/// manager releases the service lock while the adapter waits for a frame.
struct AppsState {
    services: HashMap<MachineId, Arc<Mutex<AppsService>>>,
    layouts: BTreeMap<MachineId, AppsLayout>,
    issues: Vec<String>,
}

/// 同时等待用户确认的交接请求上限。
///
/// 同一数据根第二次启动只应带来一两条请求；一个有上限的队列把“同用户进程反复
/// 启动”从内存无界增长变成一条可拒绝的稳定错误。确认一条就释放一格。
pub const MAX_PENDING_HANDOFFS: usize = 4;

/// Per-machine app state with adapter injection and persistence.
///
/// 待工作台处理的宿主窗口请求与它们的结果。
///
/// 为什么与单飞表分开：单飞表管“同一应用只启动一次”，而这里管“宿主窗口是否
/// 已经出现在 GPUI 主线程上”。两件事的生命周期不同：一次启动完成后单飞登记立即
/// 删除，而展示结果要保留到 `window_list` 能读到它，并供等待中的控制请求唤醒。
struct HostWindowState {
    next_id: u64,
    /// 仍可被工作台取走的请求。顺序即受理顺序。
    queued: VecDeque<AppWindowRequest>,
    /// 最近的结果记录。`Queued`/`Dispatching` 是仅有的两个还会变化的状态。
    records: VecDeque<AppWindowRecord>,
    /// 每条请求当前的等待者：客户端标识 → 该客户端的等待份数。同一请求会被
    /// 多个客户端去重共享；取消只能移除自己的这一份等待，不得把别人的展示
    /// 请求一并撤回。
    waiters: HashMap<u64, HashMap<String, usize>>,
    /// 交接时暂时读不到机器/快照的请求：已重试次数与下一次允许时间。
    ///
    /// 为什么单独存：请求本身要回到队列，但下一次拉取不能立即重碰同一个错误，
    /// 也不能无限重试。达到上限后请求结算为 `Failed`，`window_list` 能看到
    /// “已重试 N 次”，不会出现永久滞留。
    retries: HashMap<u64, DeferredRetry>,
}

/// 一次暂时失败的重试状态。
struct DeferredRetry {
    attempts: u8,
    next_at_millis: u64,
}

/// 宿主窗口请求的路由事实。
///
/// 为什么要打包：`machine`/`generation` 与“谁请求的”（名称/客户端标识）总是一起
/// 传递；散成位置参数既容易写反，也让 `present_open`/`enqueue` 的参数数量越过
/// clippy 上限。`client_id` 只用于撤销单个客户端时精确停止它自己的请求。
#[derive(Clone, Copy)]
struct HostWindowRoute<'a> {
    machine: MachineId,
    generation: Option<u64>,
    requested_by: &'a str,
    client_id: &'a str,
}

impl HostWindowState {
    /// 空队列与从 1 开始的请求号。
    fn new() -> Self {
        Self {
            next_id: 1,
            queued: VecDeque::new(),
            records: VecDeque::new(),
            waiters: HashMap::new(),
            retries: HashMap::new(),
        }
    }

    /// 找到一条请求的记录。
    fn record(&mut self, id: u64) -> Option<&mut AppWindowRecord> {
        self.records.iter_mut().find(|record| record.id == id)
    }

    /// 把一条仍可变化的记录结算为结束状态。
    fn settle(&mut self, id: u64, status: AppWindowRecordStatus, detail: Option<String>) -> bool {
        let Some(record) = self.record(id) else {
            return false;
        };
        if record.status.is_final() {
            return false;
        }
        record.status = status;
        if detail.is_some() {
            record.detail = detail;
        }
        true
    }

    /// 清扫两条等待链：排队超时的请求与已取走但未回报的请求。
    ///
    /// 为什么必须两边都清：`take` 是“取走”，不是“完成”。若窗口在取走后关闭、
    /// 实体被回收或回报路径卡住，记录就会永远停在“排队中/已取走”，
    /// `expires_in_ms=0` 但状态不变。独立审查把这个状态定义为缺陷，因此每次
    /// 读取、取走、入队与回报都顺手结算到期记录。
    fn sweep(&mut self, now: u64) -> bool {
        let mut changed = false;
        let expired: Vec<u64> = self
            .queued
            .iter()
            .filter(|request| request.is_expired(now))
            .map(|request| request.id)
            .collect();
        for id in expired {
            self.queued.retain(|request| request.id != id);
            changed |= self.settle(
                id,
                AppWindowRecordStatus::Expired,
                Some("工作台未在生存期内处理该请求；不会自动补开窗口".to_owned()),
            );
            self.retries.remove(&id);
        }
        let stale: Vec<u64> = self
            .records
            .iter()
            .filter(|record| {
                record.status == AppWindowRecordStatus::Dispatching
                    && now >= record.expires_at_millis
            })
            .map(|record| record.id)
            .collect();
        for id in stale {
            changed |= self.settle(
                id,
                AppWindowRecordStatus::Expired,
                Some("工作台取走请求后未在期限内回报；窗口未确认".to_owned()),
            );
            self.retries.remove(&id);
        }
        changed
    }
}

/// One runtime owns one in-process activation table. P15c will make MCP/CLI call
/// the single manager host over restricted IPC; a second process must never open
/// its own runtime and treat this table as cross-client deduplication.
pub struct AppsRuntime {
    store: AppsLayoutFile,
    shortcuts: ShortcutStore,
    channel: Arc<dyn GuestAppsChannel>,
    mode: AppsChannelMode,
    state: Mutex<AppsState>,
    /// In-flight open/activation keyed by machine, bundle and mode. A second
    /// caller for the same route waits for the leader and reuses its result; it
    /// never sends a second open to the adapter. This is the in-process half of
    /// the P19 contract; a separate MCP process must connect to the same manager
    /// rather than build another runtime.
    activations: Mutex<HashMap<ActivationKey, Arc<ActivationFlight>>>,
    /// Host shortcuts handed over by a second launch of the same data root.
    ///
    /// Why a separate queue instead of activating directly: the second launch is
    /// not the user's confirmation. The hand-off may only prove "same Windows
    /// user, same data root" and deliver one strict descriptor path; the running
    /// workbench shows it and the user decides. Queueing keeps the confirmation
    /// single-shot and survives a busy UI without a second manager.
    pending: Mutex<VecDeque<HostShortcut>>,
    /// P19d：等待 GPUI 主线程展示或聚焦的宿主窗口请求。控制通道（MCP/CLI）
    /// 入队并有限等待，工作台取走并在主线程回报；没有回报时绝不能声称“已展示”。
    host_windows: Mutex<HostWindowState>,
    /// 工作台回报结果或停止请求时唤醒等待中的控制请求。与 `host_windows` 是一对，
    /// 条件变量只保护同一份状态。
    host_window_done: Condvar,
    /// Wake-up for the process that owns this runtime (the desktop workbench).
    ///
    /// Why a callback instead of the view polling: the hand-off arrives on the
    /// control-host thread while the window may be idle and unfocused. A poll timer
    /// inside a foreground task is only serviced when the app is already doing
    /// something, which is exactly how a queued request can sit unseen for seconds.
    /// This callback is invoked once per *newly* queued app request (host shortcut
    /// hand-off or host window request) from the same process; it only wakes the
    /// view (it must not touch GPUI state, block, or read files), and the view then
    /// pulls both queues (the single authority) and shows what it found.
    ///
    /// Set once at startup; a runtime without a notifier still queues correctly
    /// (the view pulls at start and on window activation).
    request_notifier: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
}

impl AppsRuntime {
    /// Open the runtime for one data root and adapter mode. Layout load issues
    /// are kept and returned through [`AppsRuntime::notices`].
    pub fn new(root: &Path, mode: AppsChannelMode) -> Self {
        Self::with_channel(root, mode.channel(None), mode)
    }

    /// Production assembly with the paired Tools relay registry.
    ///
    /// The registry is created by the manager and shared with the guest-channel
    /// adapter; passing it here is the only way the view can reach real apps.
    /// Without a relay the adapter still reports a complete unavailable matrix.
    pub fn with_relay(root: &Path, hub: taovm_apps_host::AppsRelayHub) -> Self {
        Self::with_channel(
            root,
            AppsChannelMode::Production.channel(Some(hub)),
            AppsChannelMode::Production,
        )
    }

    /// Assemble the runtime around one adapter. Production only calls this via
    /// [`Self::new`]; tests use it to hold a concrete fixture/counting adapter and
    /// to prove launch coalescing without a real guest.
    pub fn with_channel(
        root: &Path,
        channel: Arc<dyn GuestAppsChannel>,
        mode: AppsChannelMode,
    ) -> Self {
        let store = AppsLayoutFile::in_root(root);
        let mut issues = Vec::new();
        let layouts = match store.load() {
            Ok(loaded) => {
                issues.extend(loaded.issues);
                loaded.layouts
            }
            Err(error) => {
                issues.push(format!(
                    "应用布局无法读取（{}）；本次常用应用为空，覆盖保存前不会删除原文件",
                    error.message()
                ));
                BTreeMap::new()
            }
        };
        Self {
            store,
            shortcuts: ShortcutStore::in_root(root),
            channel,
            mode,
            state: Mutex::new(AppsState {
                services: HashMap::new(),
                layouts,
                issues,
            }),
            activations: Mutex::new(HashMap::new()),
            pending: Mutex::new(VecDeque::new()),
            host_windows: Mutex::new(HostWindowState::new()),
            host_window_done: Condvar::new(),
            request_notifier: std::sync::OnceLock::new(),
        }
    }

    /// Install the view wake-up used after a request is queued.
    ///
    /// Set-once on purpose: a second owner would mean two workbenches for one data
    /// root, which the instance lock already forbids. A closed receiver (window
    /// gone) makes the wake a no-op, so this never keeps a closed view alive.
    ///
    /// P19e：同一个唤醒同时服务于快捷方式交接与宿主窗口请求。两个队列的
    /// 消费器都停在同一个容量为 1 的通道上；一次唤醒只是“回去看看两个队列”，
    /// 不会传送请求内容，也不会在空闲时产生帧。
    pub fn set_request_notifier(&self, notifier: Arc<dyn Fn() + Send + Sync>) {
        let _ = self.request_notifier.set(notifier);
    }

    /// Wake the owning view after a genuinely new request is queued. A deduplicated
    /// repeat must not produce a second wake or a redundant frame.
    fn notify_view(&self) {
        if let Some(notify) = self.request_notifier.get() {
            notify();
        }
    }

    /// Startup findings for the diagnostics page. Empty when the file was clean.
    pub fn notices(&self) -> Vec<String> {
        self.state
            .lock()
            .map(|state| state.issues.clone())
            .unwrap_or_else(|_| vec!["应用状态锁不可用；本次无法读取应用布局".to_owned()])
    }

    /// Adapter kind for the page header. It is derived from the constrained mode,
    /// not from a UI input.
    pub const fn adapter(&self) -> AppsAdapterKind {
        if self.mode.is_fixture() {
            AppsAdapterKind::Fixture
        } else {
            AppsAdapterKind::HostHelper
        }
    }

    /// Resolve the per-machine service, creating it from the persisted layout on
    /// first use. The state lock is held only for this map lookup.
    fn service(&self, machine: MachineId) -> Result<Arc<Mutex<AppsService>>, ServiceError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| ServiceError::new(ServiceErrorCode::Internal, "应用状态锁不可用"))?;
        if let Some(service) = state.services.get(&machine) {
            return Ok(service.clone());
        }
        let layout = state.layouts.get(&machine).cloned().unwrap_or_default();
        let service = Arc::new(Mutex::new(AppsService::new(
            machine,
            self.channel.clone(),
            layout,
        )));
        state.services.insert(machine, service.clone());
        Ok(service)
    }

    /// Lock one machine's service, recovering a poisoned lock instead of leaving
    /// the machine permanently unusable. A panic may have happened after the
    /// adapter saw the request, so the recovered service invalidates its guest
    /// session and requires a fresh reconnect before any open can launch again.
    fn lock_service<'a>(
        service: &'a Arc<Mutex<AppsService>>,
    ) -> Result<std::sync::MutexGuard<'a, AppsService>, ServiceError> {
        match service.lock() {
            Ok(guard) => Ok(guard),
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                guard.invalidate_after_panic();
                // `into_inner` recovers the guard but leaves the poison flag set;
                // without clearing it every later lock would invalidate the
                // session again and the explicit reconnect could never complete.
                service.clear_poison();
                Ok(guard)
            }
        }
    }

    /// Shared access: bind the machine's current generation, run one operation,
    /// and persist the layout when the operation changed it. The service lock is
    /// released before the layout file is written.
    fn with_service<R>(
        &self,
        machine: MachineId,
        generation: Option<u64>,
        mutate: bool,
        operation: impl FnOnce(&mut AppsService) -> Result<R, ServiceError>,
    ) -> Result<R, ServiceError> {
        let service = self.service(machine)?;
        let (result, layout) = {
            let mut guard = Self::lock_service(&service)?;
            guard.bind(generation)?;
            let result = operation(&mut guard)?;
            let layout = mutate.then(|| guard.layout().clone());
            (result, layout)
        };
        if let Some(layout) = layout {
            let mut state = self
                .state
                .lock()
                .map_err(|_| ServiceError::new(ServiceErrorCode::Internal, "应用状态锁不可用"))?;
            state.layouts.insert(machine, layout);
            self.store.save(&state.layouts).map_err(|error| {
                let mut mapped = ServiceError::from(error);
                mapped = mapped
                    .with_hint("更改在本次运行中已生效，但布局文件未能写入；重启后会恢复旧布局");
                mapped
            })?;
        }
        Ok(result)
    }

    /// Read the snapshot for one machine. A stopped machine keeps its launcher
    /// configuration visible and reports guest operations as unavailable.
    pub fn snapshot(
        &self,
        machine: MachineId,
        generation: Option<u64>,
    ) -> Result<AppsSnapshot, ServiceError> {
        self.with_service(machine, generation, false, |service| Ok(service.snapshot()))
    }

    /// Refresh the catalog through the adapter.
    pub fn refresh(
        &self,
        machine: MachineId,
        generation: Option<u64>,
    ) -> Result<AppsSnapshot, ServiceError> {
        self.with_service(machine, generation, false, AppsService::refresh)
    }

    /// Add bundles to one launcher group and persist the order.
    pub fn add(
        &self,
        machine: MachineId,
        generation: Option<u64>,
        group: GroupKind,
        bundles: Vec<String>,
    ) -> Result<AppsMutation, ServiceError> {
        self.with_service(machine, generation, true, |service| {
            service.add(group, &bundles)
        })
    }

    /// Remove one launcher entry.
    pub fn remove(
        &self,
        machine: MachineId,
        generation: Option<u64>,
        group: GroupKind,
        bundle: String,
    ) -> Result<AppsMutation, ServiceError> {
        self.with_service(machine, generation, true, |service| {
            service.remove(group, &bundle)
        })
    }

    /// Move one launcher entry to an absolute manual position.
    pub fn move_to(
        &self,
        machine: MachineId,
        generation: Option<u64>,
        group: GroupKind,
        bundle: String,
        target: usize,
    ) -> Result<AppsMutation, ServiceError> {
        self.with_service(machine, generation, true, |service| {
            service.move_to(group, &bundle, target)
        })
    }

    /// Persist the sort mode.
    pub fn set_sort(
        &self,
        machine: MachineId,
        generation: Option<u64>,
        sort: AppsSort,
    ) -> Result<AppsSnapshot, ServiceError> {
        self.with_service(machine, generation, true, |service| service.set_sort(sort))
    }

    /// Resolve one open gesture. Concurrent callers for the same machine, app
    /// and mode coalesce on one in-flight request; the follower reuses the same
    /// window step and is marked `deduplicated` instead of opening again.
    pub fn open(
        &self,
        machine: MachineId,
        generation: Option<u64>,
        bundle: String,
        mode: OpenMode,
    ) -> Result<AppsOpenResult, ServiceError> {
        let key = ActivationKey::new(machine, &bundle, mode, generation);
        self.run_activation(key, || {
            self.with_service(machine, generation, true, |service| {
                service.open(&bundle, mode)
            })
        })
    }

    /// Explicitly export one pinned app. No guest process is started and no
    /// existing file is replaced; an identical file is reported as reused.
    pub fn export_shortcut(
        &self,
        machine: MachineId,
        generation: Option<u64>,
        bundle: String,
        mode: OpenMode,
    ) -> Result<HostShortcutExport, ServiceError> {
        let shortcut = self.with_service(machine, generation, false, |service| {
            service.export_shortcut(&bundle, mode)
        })?;
        self.shortcuts.export(&shortcut)
    }

    /// Read a shortcut file the user explicitly selected at startup.
    ///
    /// Ownership and parsing use the same rule as the second-launch hand-off and
    /// the `.lnk` export: the file must be a regular, link-free file inside this
    /// data root's `shortcuts/` directory. Moving a descriptor out of that directory
    /// invalidates the shortcut instead of silently resolving another profile's file.
    pub fn read_shortcut(&self, path: &Path) -> Result<HostShortcut, ServiceError> {
        ShortcutStore::read_owned_in(self.shortcuts.root(), path)
    }

    /// Accept one shortcut request from a second launch of the same data root.
    ///
    /// The caller (the local control host) has already proven it belongs to this
    /// Windows user and this data root; that proof is *not* an authorization to
    /// open an app. What this function accepts is therefore only a path to a
    /// strict descriptor, and it produces nothing but a queued request:
    ///
    /// * the file is read through the same bounded, link-refusing parser as a cold
    ///   start, so a hand-written document with unknown fields is refused here too;
    /// * the route id is deduplicated, so a repeated double-click cannot stack
    ///   banners or turn into repeated activations after one confirmation;
    /// * the queue is bounded, so a same-user process cannot grow manager memory;
    /// * no machine state, layout file, pairing record or client identity changes.
    pub fn accept_handoff(&self, path: &Path) -> Result<HostShortcut, ServiceError> {
        let shortcut = self.read_shortcut(path)?;
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if pending.iter().any(|queued| queued.id() == shortcut.id()) {
            return Ok(shortcut);
        }
        if pending.len() >= MAX_PENDING_HANDOFFS {
            return Err(ServiceError::new(
                ServiceErrorCode::OperationInProgress,
                format!("已有 {MAX_PENDING_HANDOFFS} 条快捷方式请求在等待确认"),
            )
            .with_hint("先在工作台里打开或取消这些请求，再重试")
            .retryable(true));
        }
        pending.push_back(shortcut.clone());
        // Wake the view only for a request that is actually new: a deduplicated
        // repeat must not produce a second banner or a redundant frame.
        drop(pending);
        self.notify_view();
        Ok(shortcut)
    }

    /// Take the oldest request that still waits for the user's decision.
    ///
    /// Taking removes it, so one confirmation cannot be replayed by a later poll
    /// and a dismissed banner does not reappear. The caller must treat the value
    /// as *unconfirmed*: it may only be passed to
    /// [`Self::activate_shortcut`] with [`ShortcutDispatch::Confirmed`] after the
    /// user presses the button.
    pub fn take_pending_shortcut(&self) -> Option<HostShortcut> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front()
    }

    /// Activate a host shortcut through the same per-machine service and the same
    /// in-flight coalescing as a tile. This is the method P19 MCP should call
    /// through the shared backend after its own authorization.
    pub fn activate_shortcut(
        &self,
        shortcut: &HostShortcut,
        dispatch: ShortcutDispatch,
        generation: Option<u64>,
    ) -> Result<AppsOpenResult, ServiceError> {
        let key = ActivationKey::new(
            shortcut.machine(),
            shortcut.bundle().as_str(),
            shortcut.mode(),
            generation,
        );
        self.run_activation(key, || {
            self.with_service(shortcut.machine(), generation, true, |service| {
                service.activate_shortcut(shortcut, dispatch)
            })
        })
    }

    /// 启动或复用应用，并在必要时等待工作台主线程展示宿主窗口。
    ///
    /// 顺序是设计重点：先校验调用方声明的启动代次，再走与磁贴相同的打开计划，
    /// 最后才排队一条宿主窗口请求。代次不匹配时不会触达适配器，所以一台已重启的
    /// 虚拟机不会被旧请求重新启动应用。
    ///
    /// 返回值只可能声称“已受理/已展示/已聚焦”：`status` 来自工作台回报，快速
    /// 启动（只在来宾桌面激活）则永远是 `Accepted` 且没有窗口。
    pub fn launch(&self, command: &AppOpenCommand<'_>) -> Result<AppControlOutcome, ServiceError> {
        command.check()?;
        self.refresh_catalog_if_missing(command.machine, command.generation, command.bundle)?;
        let open = self.open(
            command.machine,
            command.generation,
            command.bundle.to_owned(),
            command.mode,
        )?;
        // 取消可能发生在适配器返回之后、入队之前：不能再为一次已放弃的请求弹窗。
        command.cancel.check()?;
        self.present_open(
            HostWindowRoute {
                machine: command.machine,
                generation: command.generation,
                requested_by: command.requested_by,
                client_id: command.client_id,
            },
            open,
            command.wait_millis,
            command.cancel,
        )
    }

    /// 为已运行的应用附着宿主独立窗口；绝不启动新进程。
    ///
    /// 与 [`Self::launch`] 共用单飞键，所以“MCP 启动”与“工作台单独打开”同时到达
    /// 时只会有一个请求进入适配器；差异只在服务层：打开计划若要求启动，这里拒绝。
    pub fn attach(
        &self,
        command: &AppAttachCommand<'_>,
    ) -> Result<AppControlOutcome, ServiceError> {
        command.check()?;
        self.refresh_catalog_if_missing(command.machine, command.generation, command.bundle)?;
        let key = ActivationKey::new(
            command.machine,
            command.bundle,
            OpenMode::DetachedWindow,
            command.generation,
        );
        let open = self.run_activation(key, || {
            self.with_service(command.machine, command.generation, true, |service| {
                service.attach(command.bundle)
            })
        })?;
        command.cancel.check()?;
        self.present_open(
            HostWindowRoute {
                machine: command.machine,
                generation: command.generation,
                requested_by: command.requested_by,
                client_id: command.client_id,
            },
            open,
            command.wait_millis,
            command.cancel,
        )
    }

    /// 聚焦一个已存在的代理窗口。
    ///
    /// 先由工作台把宿主窗口置前，再由服务层把输入焦点交给它。顺序不能反：若宿主
    /// 窗口不在会话里，先聚焦服务就会把输入交给一个用户看不见的窗口。
    pub fn focus_window(
        &self,
        command: &AppWindowFocusCommand<'_>,
    ) -> Result<AppControlOutcome, ServiceError> {
        command.check()?;
        // 窗口键只在当前会话内有意义：先读快照，避免把上一代的键交给工作台。
        let before = self.snapshot(command.machine, command.generation)?;
        let Some(info) = before.window(command.key) else {
            return Err(stale_window(command.key));
        };
        let identity = AppWindowIdentity::from_window_info(info);
        let request_id = self.enqueue_host_window(
            HostWindowRoute {
                machine: command.machine,
                generation: command.generation,
                requested_by: command.requested_by,
                client_id: command.client_id,
            },
            before.session_generation,
            identity,
            AppWindowRequestKind::Focus,
        )?;
        match self.wait_host_window(
            request_id,
            command.client_id,
            command.wait_millis,
            command.cancel,
        )? {
            Some(AppWindowOutcome::Focused) | Some(AppWindowOutcome::Presented) => {}
            Some(AppWindowOutcome::Failed { reason }) => {
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    format!("宿主窗口未聚焦：{reason}"),
                )
                .with_hint("用 window_list 确认窗口仍在工作台；必要时改用 app_attach 重新附着")
                .retryable(true));
            }
            None => {
                return Err(ServiceError::new(
                    ServiceErrorCode::OperationInProgress,
                    "工作台尚未处理聚焦请求",
                )
                .with_hint(
                    "确认 TaoVM 工作台已打开；窗口可在任意机器上展示，完成后用 window_list 复查焦点",
                )
                .retryable(true));
            }
        }
        // 首帧之前服务层拒绝交接输入（否则输入会落到一个还没画出来的窗口）。
        // 这不是“聚焦失败”：宿主窗口已经置前，应答必须停在“已展示”。
        let raised = self.snapshot(command.machine, command.generation)?;
        let Some(info) = raised.window(command.key) else {
            return Err(stale_window(command.key));
        };
        if !info.first_frame_seen {
            return Ok(AppControlOutcome {
                status: AppControlStatus::Presented,
                step: AppOpenStepKind::FocusProxy,
                launched: false,
                deduplicated: false,
                notice: Some("宿主窗口已置前；尚未收到首帧，输入焦点暂未交接".to_owned()),
                window: Some(command.key),
                request: self.record_view(request_id),
                snapshot: raised,
            });
        }
        let after = match self.window_command(
            command.machine,
            command.generation,
            command.key,
            AppsWindowCommand::Focus,
        ) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                // 竞态：首帧可能在两次读取之间丢失或窗口刚被关闭。只有在窗口仍然
                // 存活且确实还没画出第一帧时，才把它解释为“已展示、等首帧”。
                let current = self.snapshot(command.machine, command.generation)?;
                let waiting_first_frame = current
                    .window(command.key)
                    .is_some_and(|info| info.phase.is_live() && !info.first_frame_seen);
                if waiting_first_frame && error.code() == ServiceErrorCode::InvalidState {
                    return Ok(AppControlOutcome {
                        status: AppControlStatus::Presented,
                        step: AppOpenStepKind::FocusProxy,
                        launched: false,
                        deduplicated: false,
                        notice: Some("宿主窗口已置前；尚未收到首帧，输入焦点暂未交接".to_owned()),
                        window: Some(command.key),
                        request: self.record_view(request_id),
                        snapshot: current,
                    });
                }
                return Err(error);
            }
        };
        Ok(AppControlOutcome {
            status: AppControlStatus::Focused,
            step: AppOpenStepKind::FocusProxy,
            launched: false,
            deduplicated: false,
            notice: Some("已聚焦宿主窗口并交接输入焦点".to_owned()),
            window: Some(command.key),
            request: self.record_view(request_id),
            snapshot: after,
        })
    }

    /// 一台虚拟机最近的宿主窗口请求记录（含仍在排队的）。
    ///
    /// 读之前先清扫到期记录：`window_list` 不该展示一个永远不会变化的旧记录。
    pub fn host_window_records(&self, machine: MachineId) -> Vec<AppWindowRecord> {
        let mut state = self
            .host_windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = state.sweep(now_millis());
        let records = state
            .records
            .iter()
            .filter(|record| record.machine == machine)
            .cloned()
            .collect();
        drop(state);
        if changed {
            self.host_window_done.notify_all();
        }
        records
    }

    /// 工作台取走可处理的请求，并在**交接点**合并权威窗口身份。
    ///
    /// 为什么不依赖视图缓存：控制请求绑定的窗口键在任何面板快照里都还不存在，
    /// 若视图以缓存为准就会永久拒绝呈现（独立审查的阻断级缺陷）。这里用当前
    /// 服务快照复核会话代次与窗口记录，并用快照里的身份覆盖请求；视图拿到的是
    /// 管理器在交接点确认过的事实，不需要也不应该再查缓存。
    ///
    /// `generation` 由管理器提供当前引擎代次；读不到时不消费、不结算，留到下一次
    /// 唤醒重试，避免把一次暂时失败当成请求过期。
    pub fn take_host_window_requests(
        &self,
        generation: impl Fn(MachineId) -> Result<Option<u64>, ServiceError>,
    ) -> HostWindowPull {
        let now = now_millis();
        // 1. 先看看排队里有哪些机器（短暂持锁，不在锁内做任何读操作）。
        let machines: Vec<MachineId> = {
            let state = self
                .host_windows
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut machines: Vec<MachineId> = Vec::new();
            for request in &state.queued {
                if !machines.contains(&request.machine) {
                    machines.push(request.machine);
                }
            }
            machines
        };
        // 2. 在锁外用**当前**代次读取权威快照。
        let mut snapshots: HashMap<MachineId, AppsSnapshot> = HashMap::new();
        for machine in machines {
            let Ok(current) = generation(machine) else {
                continue;
            };
            if let Ok(snapshot) = self.snapshot(machine, current) {
                snapshots.insert(machine, snapshot);
            }
        }
        // 3. 交接：过期/会话变化/窗口消失结算为终态；暂时读不到的快照有限重试。
        let mut state = self
            .host_windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut changed = state.sweep(now);
        let mut taken = Vec::new();
        let mut deferred: Vec<AppWindowRequest> = Vec::new();
        let mut retry_in_millis: Option<u64> = None;
        while let Some(mut request) = state.queued.pop_front() {
            // 尚未到重试时间：原样放回，只给工作台一个最早等待提示。
            if let Some(retry) = state.retries.get(&request.id)
                && now < retry.next_at_millis
            {
                let wait = retry.next_at_millis - now;
                retry_in_millis = Some(match retry_in_millis {
                    Some(current) => current.min(wait),
                    None => wait,
                });
                deferred.push(request);
                continue;
            }
            let Some(snapshot) = snapshots.get(&request.machine) else {
                // 机器列表或快照暂时读不到：有限重试，不能永久滞留在队列里。
                let attempts = state
                    .retries
                    .get(&request.id)
                    .map(|retry| retry.attempts)
                    .unwrap_or(0);
                if attempts >= MAX_HOST_WINDOW_RETRIES {
                    changed |= state.settle(
                        request.id,
                        AppWindowRecordStatus::Failed,
                        Some(format!(
                            "无法读取应用状态（已重试 {attempts} 次）；请求未展示"
                        )),
                    );
                    state.retries.remove(&request.id);
                    continue;
                }
                let delay = HOST_WINDOW_RETRY_DELAYS_MILLIS[usize::from(attempts)];
                let next_at = now.saturating_add(delay);
                state.retries.insert(
                    request.id,
                    DeferredRetry {
                        attempts: attempts.saturating_add(1),
                        next_at_millis: next_at,
                    },
                );
                retry_in_millis = Some(match retry_in_millis {
                    Some(current) => current.min(delay),
                    None => delay,
                });
                deferred.push(request);
                continue;
            };
            // 读到快照后清掉重试状态：下一次失败会重新计数。
            state.retries.remove(&request.id);
            if snapshot.session_generation != request.session_generation {
                changed |= state.settle(
                    request.id,
                    AppWindowRecordStatus::Expired,
                    Some("应用会话已更新；旧窗口请求不会再展示".to_owned()),
                );
                continue;
            }
            let Some(info) = snapshot.window(request.key()) else {
                changed |= state.settle(
                    request.id,
                    AppWindowRecordStatus::Expired,
                    Some("窗口记录已不在当前应用会话中".to_owned()),
                );
                continue;
            };
            // 交接点的权威身份：用快照覆盖入队时的副本（标题/角色/尺寸可能已变）。
            request.identity = AppWindowIdentity::from_window_info(info);
            request.expires_at_millis = now.saturating_add(HOST_WINDOW_REPORT_TTL_MILLIS);
            let Some(record) = state.record(request.id) else {
                changed |= state.settle(
                    request.id,
                    AppWindowRecordStatus::Failed,
                    Some("请求记录已不可用；窗口未创建".to_owned()),
                );
                continue;
            };
            if record.status.is_final() {
                // 已被停止/过期：不能再交给工作台。
                continue;
            }
            record.status = AppWindowRecordStatus::Dispatching;
            record.expires_at_millis = request.expires_at_millis;
            record.detail = None;
            taken.push(request);
        }
        // 待重试或未到重试时间的请求按原顺序放回队首。
        for request in deferred.into_iter().rev() {
            state.queued.push_front(request);
        }
        drop(state);
        if changed || !taken.is_empty() || retry_in_millis.is_some() {
            self.host_window_done.notify_all();
        }
        HostWindowPull {
            requests: taken,
            retry_in_millis,
        }
    }

    /// 工作台回报一条请求的结果。
    ///
    /// 只更新内存记录并唤醒等待者；已完成或已过期的记录不会被晚到的回报改写，
    /// 避免“取消后仍然成功”这种自相矛盾的展示状态。
    pub fn report_host_window(&self, request_id: u64, outcome: AppWindowOutcome) {
        let status = outcome.status();
        let detail = match &outcome {
            AppWindowOutcome::Presented => None,
            AppWindowOutcome::Focused => None,
            AppWindowOutcome::Failed { reason } => Some(reason.clone()),
        };
        let mut state = self
            .host_windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut changed = state.settle(request_id, status, detail);
        changed |= state.sweep(now_millis());
        if state
            .records
            .iter()
            .any(|record| record.id == request_id && record.status.is_final())
        {
            state.retries.remove(&request_id);
        }
        drop(state);
        if changed {
            self.host_window_done.notify_all();
        }
    }

    /// 停止尚未执行的宿主窗口请求（用户接管、关闭入口、全部撤销、关闭宿主）。
    ///
    /// 已展示/已聚焦的窗口不属于“未执行”，不会被关闭；排队中与已取走的记录
    /// 结算为 `Cancelled`，工作台在创建窗口前会用记录状态再次核对。返回停止数。
    /// 单个客户端撤销不调用这里：那条只能移除自己的等待者，不能破坏其他客户端
    /// 共享的同一条请求。
    pub fn stop_host_window_requests(&self, reason: &str) -> usize {
        let mut state = self
            .host_windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending: Vec<u64> = state
            .records
            .iter()
            .filter(|record| !record.status.is_final())
            .map(|record| record.id)
            .collect();
        let mut stopped = 0;
        for id in pending {
            if state.settle(
                id,
                AppWindowRecordStatus::Cancelled,
                Some(format!("{reason}；尚未执行的窗口请求已停止")),
            ) {
                stopped += 1;
            }
        }
        state.queued.clear();
        state.retries.clear();
        drop(state);
        if stopped > 0 {
            self.host_window_done.notify_all();
        }
        stopped
    }

    /// 停止某个客户端自己创建的未执行请求（单个客户端撤销时使用）。
    ///
    /// 为什么不能直接调用全局停止：去重后的同一条请求可能被另一个客户端共享。
    /// 只有当**没有其他客户端在等**时才停止；共享请求保留给其他等待者。
    /// 已展示/已聚焦的窗口不属于“未执行”，不会被关闭。
    pub fn stop_host_window_requests_for_client(&self, client_id: &str) -> usize {
        let mut state = self
            .host_windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending: Vec<u64> = state
            .records
            .iter()
            .filter(|record| !record.status.is_final() && record.client_id == client_id)
            .filter(|record| {
                state
                    .waiters
                    .get(&record.id)
                    .map(|clients| clients.keys().all(|waiting| waiting == client_id))
                    .unwrap_or(true)
            })
            .map(|record| record.id)
            .collect();
        let mut stopped = 0;
        for id in pending {
            if state.settle(
                id,
                AppWindowRecordStatus::Cancelled,
                Some("授权已撤销；该客户端尚未执行的窗口请求已停止".to_owned()),
            ) {
                stopped += 1;
            }
            state.queued.retain(|request| request.id != id);
            state.retries.remove(&id);
        }
        drop(state);
        if stopped > 0 {
            self.host_window_done.notify_all();
        }
        stopped
    }

    /// 把一次打开结果变成“是否已展示/已聚焦”的结论。
    ///
    /// P19f：`Ensure` 类请求（启动/附着）只保证窗口存在，不主动切换焦点，所以
    /// 最多得到 `Presented`；只有显式 `window_focus` 才会返回 `Focused`。工作台在
    /// 未选中该机器时同样建窗，不改变机器选择。
    fn present_open(
        &self,
        route: HostWindowRoute<'_>,
        open: AppsOpenResult,
        wait_millis: u64,
        cancel: &CancelToken,
    ) -> Result<AppControlOutcome, ServiceError> {
        let key = match &open.step {
            AppsOpenStep::Focus { key } | AppsOpenStep::Attach { key, .. } => *key,
            // 快速启动只在来宾桌面里激活，没有宿主窗口可展示；如实返回“已受理”。
            AppsOpenStep::Activated { .. } => {
                return Ok(AppControlOutcome::from_open(
                    open,
                    AppControlStatus::Accepted,
                    None,
                ));
            }
        };
        // 入队时的权威身份：打开计划刚绑定/复用的窗口记录。缺记录时宁可拒绝，
        // 也不让视图凭猜测创建窗口。
        let identity = open
            .snapshot
            .window(key)
            .map(AppWindowIdentity::from_window_info)
            .ok_or_else(|| stale_window(key))?;
        let request_id = self.enqueue_host_window(
            route,
            open.snapshot.session_generation,
            identity,
            AppWindowRequestKind::Ensure,
        )?;
        let status =
            match self.wait_host_window(request_id, route.client_id, wait_millis, cancel)? {
                Some(AppWindowOutcome::Presented) => AppControlStatus::Presented,
                Some(AppWindowOutcome::Focused) => AppControlStatus::Focused,
                // 申请已经受理、应用已经启动，只是工作台没能展示。仍然是成功结果，
                // 但状态停在 accepted，绝不上报 presented。
                Some(AppWindowOutcome::Failed { .. }) | None => AppControlStatus::Accepted,
            };
        Ok(AppControlOutcome::from_open(
            open,
            status,
            self.record_view(request_id),
        ))
    }

    /// 入队一条宿主窗口请求，按“同一机器 + 同一窗口 + 同一会话”去重并保持有界。
    ///
    /// 去重的意义：两次点击或两个客户端请求同一个应用时，只应有一次窗口呈现；
    /// 同一请求的每个调用方都记一个等待者，取消只移除自己那一份。
    /// `Focus` 被 `Ensure` 升级（且不反向降级），因为“确保存在”能覆盖“只聚焦”；
    /// 反过来会让一个尚未存在的窗口永远无法被创建。
    fn enqueue_host_window(
        &self,
        route: HostWindowRoute<'_>,
        session_generation: u64,
        identity: AppWindowIdentity,
        kind: AppWindowRequestKind,
    ) -> Result<u64, ServiceError> {
        let now = now_millis();
        let expires_at = now.saturating_add(HOST_WINDOW_TTL_MILLIS);
        let key = identity.key;
        let mut state = self
            .host_windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.sweep(now);
        let existing = state.queued.iter().position(|request| {
            request.machine == route.machine
                && request.key() == key
                && request.session_generation == session_generation
        });
        let mut newly_queued = false;
        let id = match existing {
            Some(position) => {
                let id = state.queued[position].id;
                let upgraded = state.queued[position].kind == AppWindowRequestKind::Focus
                    && kind == AppWindowRequestKind::Ensure;
                state.queued[position].identity = identity;
                if upgraded {
                    state.queued[position].kind = AppWindowRequestKind::Ensure;
                }
                if let Some(record) = state.record(id)
                    && upgraded
                {
                    record.kind = AppWindowRequestKind::Ensure;
                }
                id
            }
            None => {
                if state.queued.len() >= MAX_HOST_WINDOW_REQUESTS {
                    return Err(ServiceError::new(
                        ServiceErrorCode::OperationInProgress,
                        format!("已有 {MAX_HOST_WINDOW_REQUESTS} 条窗口请求等待工作台处理"),
                    )
                    .with_hint("在工作台里处理现有窗口，或等这些请求过期后再试")
                    .retryable(true));
                }
                let id = state.next_id;
                state.next_id = state.next_id.saturating_add(1);
                let requested_by = bounded_requested_by(route.requested_by);
                state.queued.push_back(AppWindowRequest {
                    id,
                    machine: route.machine,
                    machine_generation: route.generation,
                    session_generation,
                    kind,
                    identity,
                    requested_by: requested_by.clone(),
                    client_id: route.client_id.to_owned(),
                    expires_at_millis: expires_at,
                });
                state.records.push_back(AppWindowRecord {
                    id,
                    machine: route.machine,
                    machine_generation: route.generation,
                    session_generation,
                    key,
                    kind,
                    status: AppWindowRecordStatus::Queued,
                    requested_by,
                    client_id: route.client_id.to_owned(),
                    expires_at_millis: expires_at,
                    detail: None,
                });
                while state.records.len() > MAX_HOST_WINDOW_RECORDS {
                    state.records.pop_front();
                }
                newly_queued = true;
                id
            }
        };
        *state
            .waiters
            .entry(id)
            .or_default()
            .entry(route.client_id.to_owned())
            .or_insert(0) += 1;
        drop(state);
        if newly_queued {
            self.notify_view();
        }
        Ok(id)
    }

    /// 有限等待工作台的回报；超时返回 `Ok(None)`（仍然已受理）。
    ///
    /// 为什么用条件变量而不是忙等：一次 `app_launch` 最多等 10 秒，期间必须能被
    /// 撤销/接管取消，而且不能在管理器线程上空转。每 50 毫秒醒一次只为了观察取消
    /// 令牌与清扫到期记录，代价是一个空循环而不是一次磁盘或适配器调用。
    fn wait_host_window(
        &self,
        request_id: u64,
        client_id: &str,
        wait_millis: u64,
        cancel: &CancelToken,
    ) -> Result<Option<AppWindowOutcome>, ServiceError> {
        let deadline =
            Instant::now() + Duration::from_millis(wait_millis.min(MAX_HOST_WAIT_MILLIS));
        let mut state = self
            .host_windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if cancel.is_cancelled() {
                drop(state);
                // 只移除本调用方的等待者；仍有其他客户端等待时请求保留。
                self.leave_wait(request_id, client_id, true);
                return Err(ServiceError::cancelled());
            }
            let changed = state.sweep(now_millis());
            if changed {
                // 清扫只会把本请求或其他请求推入终态；无需在锁内唤醒。
                // 等待者每 50 ms 会重新检查一次。
                self.host_window_done.notify_all();
            }
            let outcome = state
                .records
                .iter()
                .find(|record| record.id == request_id)
                .and_then(|record| match record.status {
                    AppWindowRecordStatus::Presented => Some(AppWindowOutcome::Presented),
                    AppWindowRecordStatus::Focused => Some(AppWindowOutcome::Focused),
                    AppWindowRecordStatus::Failed => Some(AppWindowOutcome::failed(
                        record
                            .detail
                            .clone()
                            .unwrap_or_else(|| "工作台未能展示窗口".to_owned()),
                    )),
                    AppWindowRecordStatus::Expired => Some(AppWindowOutcome::failed(
                        "宿主窗口请求已过期；工作台没有处理它".to_owned(),
                    )),
                    AppWindowRecordStatus::Cancelled => Some(AppWindowOutcome::failed(
                        record
                            .detail
                            .clone()
                            .unwrap_or_else(|| "窗口请求已被停止；重新发起一次操作".to_owned()),
                    )),
                    AppWindowRecordStatus::Queued | AppWindowRecordStatus::Dispatching => None,
                });
            if let Some(outcome) = outcome {
                drop(state);
                self.leave_wait(request_id, client_id, false);
                return Ok(Some(outcome));
            }
            let now = Instant::now();
            if now >= deadline {
                drop(state);
                self.leave_wait(request_id, client_id, false);
                return Ok(None);
            }
            let wait = (deadline - now).min(Duration::from_millis(50));
            state = self
                .host_window_done
                .wait_timeout(state, wait)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    /// 移除一个等待者；`cancelled` 为真且已是最后一位时撤回/停止请求。
    ///
    /// 为什么按等待者而不是按请求：两个客户端可以共享同一条去重后的请求。
    /// 其中一个被撤销时，另一个仍在等；此时撤回请求等于用别人的授权决定破坏
    /// 这次展示（独立审查的第二个缺陷）。
    fn leave_wait(&self, request_id: u64, client_id: &str, cancelled: bool) {
        let mut state = self
            .host_windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(clients) = state.waiters.get_mut(&request_id) else {
            return;
        };
        if let Some(count) = clients.get_mut(client_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                clients.remove(client_id);
            }
        }
        let remaining = clients.values().sum::<usize>();
        if remaining == 0 {
            state.waiters.remove(&request_id);
        }
        let mut changed = false;
        if cancelled && remaining == 0 {
            let detail = if let Some(position) = state
                .queued
                .iter()
                .position(|request| request.id == request_id)
            {
                state.queued.remove(position);
                "调用方已取消等待；请求未交给工作台".to_owned()
            } else {
                "所有等待者已取消；请求在展示前停止".to_owned()
            };
            changed = state.settle(request_id, AppWindowRecordStatus::Cancelled, Some(detail));
            state.retries.remove(&request_id);
        }
        drop(state);
        if changed {
            self.host_window_done.notify_all();
        }
    }

    /// 一条请求的当前视图；记录已被裁剪时返回 `None`。
    fn record_view(&self, request_id: u64) -> Option<AppWindowRequestView> {
        let now = now_millis();
        self.host_windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .records
            .iter()
            .find(|record| record.id == request_id)
            .map(|record| record.view(now))
    }

    /// 控制入口的首次启动可能发生在目录还没读过时。
    ///
    /// 为什么只在缺失时刷新：工作台页面有显式的“刷新目录”，而 MCP/CLI 没有；若
    /// 每个 `app_launch` 都刷新，会把一次启动变成每次一次适配器往返。缺失时刷新
    /// 一次既能处理“刚开机、目录未读”，又不改变“应用真的不存在”时的拒绝（刷新后
    /// 仍不在目录里，打开计划会给出 `TAOVM_APP_NOT_FOUND`）。非法 bundle 交给打开
    /// 计划报告，避免在刷新阶段返回一个不同的错误。
    fn refresh_catalog_if_missing(
        &self,
        machine: MachineId,
        generation: Option<u64>,
        bundle: &str,
    ) -> Result<(), ServiceError> {
        let Ok(bundle_id) = BundleId::parse(bundle) else {
            return Ok(());
        };
        let known = self
            .snapshot(machine, generation)?
            .entries
            .iter()
            .any(|entry| entry.bundle_id().matches(&bundle_id));
        if known {
            return Ok(());
        }
        self.refresh(machine, generation)?;
        Ok(())
    }

    /// 测试用：把排队与已取走请求的到期时间提前，验证过期结算。
    ///
    /// 生产代码没有缩短生存期的入口，所以这条只能在测试构建里存在；它不改变
    /// 记录状态，真正的过期结算仍由 `sweep` 完成。
    #[cfg(test)]
    pub fn force_host_window_expiry_for_test(&self) {
        let mut state = self
            .host_windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for request in state.queued.iter_mut() {
            request.expires_at_millis = 0;
        }
        for record in state.records.iter_mut() {
            if !record.status.is_final() {
                record.expires_at_millis = 0;
            }
        }
    }

    /// 测试用：立刻允许下一次有限重试，避免测试真的等 1.45 秒。
    #[cfg(test)]
    pub fn force_host_window_retry_due_for_test(&self) {
        let mut state = self
            .host_windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for retry in state.retries.values_mut() {
            retry.next_at_millis = 0;
        }
    }

    /// 测试用：读一条请求当前的等待者数，用来确定性地构造“共同等待者”交错。
    #[cfg(test)]
    pub fn host_window_waiters_for_test(&self, request_id: u64) -> usize {
        self.host_windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .waiters
            .get(&request_id)
            .map(|clients| clients.values().sum())
            .unwrap_or(0)
    }

    /// Run one activation as a single-flight operation.
    ///
    /// The first caller becomes the leader and performs the adapter work. Other
    /// callers for the same key wait on a condition variable and clone the
    /// leader's result, so a concurrent double-click or a second local client
    /// cannot send two opens. The leader removes the entry before returning; a
    /// later caller starts a fresh flight, but the session's open-proxy plan then
    /// focuses the existing window instead of launching again.
    fn run_activation(
        &self,
        key: ActivationKey,
        operation: impl FnOnce() -> Result<AppsOpenResult, ServiceError>,
    ) -> Result<AppsOpenResult, ServiceError> {
        let (flight, leader) = {
            let mut flights = self
                .activations
                .lock()
                .map_err(|_| ServiceError::new(ServiceErrorCode::Internal, "激活登记锁不可用"))?;
            match flights.get(&key) {
                Some(flight) => (flight.clone(), false),
                None => {
                    let flight = Arc::new(ActivationFlight::new());
                    flights.insert(key.clone(), flight.clone());
                    (flight, true)
                }
            }
        };

        if !leader {
            #[cfg(test)]
            flight
                .waiters
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut guard = flight.lock_result();
            loop {
                if let Some(value) = guard.as_ref() {
                    let mut value = value.clone();
                    if let Ok(result) = value.as_mut() {
                        result.deduplicated = true;
                        let reuse = "同一应用已有激活请求；已复用现有窗口，不会再次启动";
                        result.notice = Some(match result.notice.take() {
                            Some(notice) => format!("{notice}；{reuse}"),
                            None => reuse.to_owned(),
                        });
                    }
                    #[cfg(test)]
                    flight
                        .waiters
                        .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    return value;
                }
                guard = flight
                    .completed
                    .wait(guard)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }

        // Catch a panic so followers are released with a stable failure instead
        // of waiting forever. The panic is resumed after cleanup.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation));
        let result = match outcome {
            Ok(result) => result,
            Err(panic) => {
                let error = ServiceError::new(
                    ServiceErrorCode::Internal,
                    "激活请求异常终止；来宾状态未确认，请重新打开",
                );
                self.finish_flight(&key, &flight, Err(error));
                std::panic::resume_unwind(panic);
            }
        };
        self.finish_flight(&key, &flight, result.clone());
        result
    }

    /// Publish the leader result and release every follower. Failures are
    /// published too, so a shared failure is not retried independently by each
    /// waiting caller.
    fn finish_flight(
        &self,
        key: &ActivationKey,
        flight: &ActivationFlight,
        result: Result<AppsOpenResult, ServiceError>,
    ) {
        *flight.lock_result() = Some(result);
        flight.completed.notify_all();
        if let Ok(mut flights) = self.activations.lock() {
            flights.remove(key);
        }
    }

    /// Apply a window-level command (focus, close, reopen, retry).
    pub fn window_command(
        &self,
        machine: MachineId,
        generation: Option<u64>,
        key: WindowKey,
        command: AppsWindowCommand,
    ) -> Result<AppsSnapshot, ServiceError> {
        self.with_service(machine, generation, false, |service| {
            service.window_command(key, command)
        })
    }

    /// Begin or complete reconnect; no guest app is restarted.
    /// Reconnect the channel through the adapter.
    ///
    /// The adapters owns the handshake: this call returns `Ok` only when the
    /// helper answered. A refusal leaves the rule session in `Reconnecting`, so no
    /// caller can treat "reconnect requested" as "reconnected".
    pub fn reconnect(
        &self,
        machine: MachineId,
        generation: Option<u64>,
    ) -> Result<AppsSnapshot, ServiceError> {
        self.with_service(machine, generation, false, AppsService::reconnect)
    }

    /// Record a host-side size request (cross-DPI resizing).
    pub fn request_size(
        &self,
        machine: MachineId,
        generation: Option<u64>,
        key: WindowKey,
        width: u32,
        height: u32,
    ) -> Result<AppsSnapshot, ServiceError> {
        self.with_service(machine, generation, false, |service| {
            service.request_size(key, width, height)
        })
    }

    /// Poll one frame without holding the service lock during the adapter wait.
    /// Focus, input or close for the same machine remain responsive.
    pub fn next_frame(
        &self,
        machine: MachineId,
        generation: Option<u64>,
        key: WindowKey,
        after_sequence: u64,
        timeout_millis: u64,
    ) -> Result<AppsFramePoll, ServiceError> {
        let service = self.service(machine)?;
        let request = {
            let mut guard = Self::lock_service(&service)?;
            guard.bind(generation)?;
            guard.frame_poll_request(key, after_sequence, timeout_millis)?
        };
        let Some(request) = request else {
            return Ok(AppsFramePoll::NotStreaming);
        };
        let raw = match self.channel.next_frame(&request.channel_request()) {
            Ok(raw) => raw,
            Err(error) => {
                let mut guard = Self::lock_service(&service)?;
                return guard.frame_poll_failed(&request, &error);
            }
        };
        let mut guard = Self::lock_service(&service)?;
        guard.frame_poll_result(&request, raw)
    }

    /// Forward one input event through the same per-machine service.
    pub fn send_input(
        &self,
        machine: MachineId,
        generation: Option<u64>,
        key: WindowKey,
        event: AppsInputEvent,
    ) -> Result<(), ServiceError> {
        self.with_service(machine, generation, false, |service| {
            service.send_input(key, event)
        })
    }
}

/// Isolated fixture adapter for native-window verification.
///
/// It exists to prove the GPUI window layer on a host without a macOS guest: the
/// catalog is a fixed subset of the plan's first acceptance apps, launches are
/// recorded in memory, window identities are deterministic and the frame poll
/// returns a synthetic BGRA surface so the real render path is exercised. It
/// declares **no** input injection, provides no icons and never claims verified
/// capture; every frame is labelled as fixture content in the view.
///
/// The whole type is compiled only for tests and debug builds. A release binary
/// has no adapter that can produce synthetic guest state.
#[cfg(any(test, debug_assertions))]
pub struct FixtureAppsChannel {
    state: Mutex<FixtureState>,
    /// Test-only one-shot panic before the next open. It is checked before the
    /// state lock so the fixture mutex itself is not poisoned and the recovery
    /// path can still serve a snapshot.
    panic_next_open: std::sync::atomic::AtomicBool,
}

#[cfg(any(test, debug_assertions))]
#[derive(Default)]
struct FixtureState {
    running: Vec<BundleId>,
    windows: Vec<WindowRef>,
    /// Non-zero only when this fixture actually started an app. Concurrent or
    /// repeated host requests must leave this at one per app.
    launches: usize,
    /// Next sequence per stream id, so repeated polls advance monotonically.
    sequences: HashMap<u64, u64>,
    /// Input events the fixture received. The application layer refuses them
    /// because the fixture declares no input capability; recording proves that
    /// nothing reached the adapter if a defect ever skipped the gate.
    input_calls: Vec<AppsInputEvent>,
    /// Whether the text editor's app-owned dialog has been announced. The first
    /// window listing after launch reports only the main window; the next one
    /// (the explicit "find dialogs" action) reports the dialog. This makes the
    /// P18 two-window-plus-dialog case demonstrable on demand instead of
    /// pretending the child window existed from the first frame.
    dialog_ready: bool,
}

#[cfg(any(test, debug_assertions))]
impl FixtureAppsChannel {
    /// Fixed bundle → display name table for the four first acceptance apps.
    /// Names are ASCII product names, not a claim about the guest locale.
    const CATALOG: [(&'static str, &'static str); FIRST_ACCEPTANCE_BUNDLES.len()] = [
        ("com.apple.finder", "Finder"),
        ("com.apple.TextEdit", "TextEdit"),
        ("com.apple.Terminal", "Terminal"),
        ("com.apple.Safari", "Safari"),
    ];

    /// Synthetic frame size. `320 * 200 * 4` is large enough for the negotiated
    /// per-frame budget and small enough to convert quickly in a test run.
    const FRAME_WIDTH: u32 = 320;
    const FRAME_HEIGHT: u32 = 200;

    /// Create the fixture with nothing running.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(FixtureState::default()),
            panic_next_open: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Make the next `open` panic after the host has already committed to an
    /// activation. Tests use this to prove a poisoned service lock is recovered
    /// and the app is not relaunched automatically.
    #[cfg(test)]
    pub fn panic_next_open(&self) {
        self.panic_next_open
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Deterministic window identity for one bundle: the index in the catalog
    /// table is stable, so tests and repeated runs observe the same ids without a
    /// real window server.
    fn window_for(bundle: &BundleId) -> Option<WindowRef> {
        let index = Self::CATALOG.iter().position(|(candidate, _)| {
            BundleId::parse(candidate).is_ok_and(|parsed| parsed.matches(bundle))
        })?;
        WindowRef::new(1_000 + index as u64, 4_000 + index as u32, bundle.clone()).ok()
    }

    /// The fixture exposes one app-owned dialog for the text editor, mirroring
    /// the plan's save-dialog acceptance case. It is identity-only: the host binds
    /// it as a dialog and never treats it as a second launch.
    fn dialog_for(bundle: &BundleId) -> Option<WindowRef> {
        if !bundle.matches(&BundleId::parse("com.apple.TextEdit").ok()?) {
            return None;
        }
        WindowRef::new(1_201, 5_001, bundle.clone()).ok()
    }

    /// One catalog row per fixed entry, reporting the in-memory running state.
    fn rows(state: &FixtureState) -> Vec<AppListEntry> {
        Self::CATALOG
            .iter()
            .filter_map(|(bundle, name)| {
                let entry = named_entry(bundle, name).ok()?;
                let running = state
                    .running
                    .iter()
                    .any(|candidate| candidate.matches(entry.bundle_id()));
                let windows = if running { 1 } else { 0 };
                AppListEntry::new(
                    entry.bundle_id().clone(),
                    entry.display_name().clone(),
                    running,
                    windows,
                )
                .ok()
            })
            .collect()
    }

    /// Launch count for regression tests. It never leaves a test/debug build.
    pub fn launch_count(&self) -> usize {
        self.state.lock().map(|state| state.launches).unwrap_or(0)
    }

    /// Build one synthetic BGRA frame for the requested stream.
    ///
    /// The pattern is a moving vertical bar over a dim gradient. It exists so the
    /// view can prove it renders real BGRA bytes from the frame path; it is not a
    /// picture of any guest and the window labels it as fixture content.
    fn synthetic_frame(
        sequence: u64,
        window: &WindowRef,
        session_generation: u64,
    ) -> Result<AppsRawFrame, AppsChannelError> {
        let width = Self::FRAME_WIDTH;
        let height = Self::FRAME_HEIGHT;
        let stride = width * 4;
        let mut pixels = vec![0u8; (stride * height) as usize];
        let bar_start = ((sequence as u32 * 17) % width).saturating_sub(24);
        for y in 0..height {
            for x in 0..width {
                let index = ((y * stride) + x * 4) as usize;
                let in_bar = x >= bar_start && x < bar_start + 24;
                let (b, g, r) = if in_bar {
                    (0x2F, 0x6F, 0xEB)
                } else {
                    (
                        0x20 + ((y * 40) / height) as u8,
                        0x24 + ((y * 30) / height) as u8,
                        0x2A + ((y * 20) / height) as u8,
                    )
                };
                pixels[index] = b;
                pixels[index + 1] = g;
                pixels[index + 2] = r;
                pixels[index + 3] = 0xFF;
            }
        }
        Ok(AppsRawFrame {
            header: FrameHeader {
                generation: Generation::new(session_generation).map_err(|_| {
                    AppsChannelError::new(AppsChannelErrorCode::Protocol, "夹具会话代次无效")
                })?,
                stream_id: StreamId::new(1).map_err(|_| {
                    AppsChannelError::new(AppsChannelErrorCode::Protocol, "夹具流标识无效")
                })?,
                sequence,
                window_id: window.window_id,
                owner_pid: window.owner_pid,
                width,
                height,
                stride,
                timestamp_micros: 0,
            },
            pixels,
        })
    }
}

#[cfg(any(test, debug_assertions))]
impl Default for FixtureAppsChannel {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, debug_assertions))]
impl GuestAppsChannel for FixtureAppsChannel {
    /// A ready helper matrix with screen recording granted but no capture
    /// evidence and no input declaration: the fixture may be opened, never called
    /// verified, and input always stays unavailable.
    fn status(&self, _machine: MachineId, _generation: u64) -> AppsChannelStatus {
        let mut status = HostStatus::new(HostPlatform::MacOs);
        let mut capabilities = HelperCapabilities::p17a();
        capabilities.input_injection = false;
        let welcome = HelperResponse::Welcome {
            request_id: RequestId::new(1).expect("固定请求号必须有效"),
            protocol_version: PROTOCOL_VERSION,
            helper_version: HelperVersion::parse("p17b-fixture")
                .expect("固定夹具版本字符串必须有效"),
            capabilities,
        };
        let _ = status.apply_welcome(&welcome);
        let permissions = HelperResponse::PermissionReport {
            request_id: RequestId::new(2).expect("固定请求号必须有效"),
            screen_recording: PermissionStatus::Granted,
            accessibility: PermissionStatus::Denied,
        };
        let _ = status.apply_permissions(&permissions);
        AppsChannelStatus {
            report: status.report(),
            adapter: AppsAdapterKind::Fixture,
            detail: Some(
                "隔离夹具：窗口、焦点与画面来自本地合成数据，不是真实来宾；不提供输入".to_owned(),
            ),
        }
    }

    /// Return the fixed catalog with the current running flags.
    fn list_apps(
        &self,
        _machine: MachineId,
        _machine_generation: u64,
    ) -> Result<Vec<AppListEntry>, AppsChannelError> {
        let state = self
            .state
            .lock()
            .map_err(|_| AppsChannelError::new(AppsChannelErrorCode::Failed, "夹具状态锁不可用"))?;
        Ok(Self::rows(&state))
    }

    /// Main windows exist after a detached launch; the text editor's dialog is
    /// announced on the listing after launch, so the explicit discovery action
    /// has something to find while the automatic first listing stays truthful.
    fn list_windows(
        &self,
        _machine: MachineId,
        _machine_generation: u64,
        bundle: &BundleId,
    ) -> Result<Vec<WindowRef>, AppsChannelError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| AppsChannelError::new(AppsChannelErrorCode::Failed, "夹具状态锁不可用"))?;
        let mut windows: Vec<WindowRef> = state
            .windows
            .iter()
            .filter(|window| window.bundle_id.matches(bundle))
            .cloned()
            .collect();
        let running = state
            .running
            .iter()
            .any(|candidate| candidate.matches(bundle));
        if running && let Some(dialog) = Self::dialog_for(bundle) {
            if state.dialog_ready {
                if !windows.iter().any(|window| window.same_window(&dialog)) {
                    windows.push(dialog);
                }
            } else {
                state.dialog_ready = true;
            }
        }
        Ok(windows)
    }

    /// Record one launch. A detached request exposes the window identity so the
    /// host can attach a proxy; quick launch keeps the app in the guest desktop.
    fn open(&self, request: &AppsOpenRequest<'_>) -> Result<AppsOpenReply, AppsChannelError> {
        if self
            .panic_next_open
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            panic!("夹具：模拟 open 异常终止");
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| AppsChannelError::new(AppsChannelErrorCode::Failed, "夹具状态锁不可用"))?;
        let already = state
            .running
            .iter()
            .any(|candidate| candidate.matches(request.bundle));
        if !already {
            state.running.push(request.bundle.clone());
            state.launches = state.launches.saturating_add(1);
        }
        let window = match request.mode {
            OpenMode::DetachedWindow => Self::window_for(request.bundle),
            OpenMode::QuickLaunch => None,
        };
        if let Some(window) = window.as_ref()
            && !state
                .windows
                .iter()
                .any(|candidate| candidate.same_window(window))
        {
            state.windows.push(window.clone());
        }
        Ok(AppsOpenReply {
            outcome: if already {
                OpenOutcome::ActivatedExisting
            } else {
                OpenOutcome::Launched
            },
            window,
        })
    }

    /// The fixture never fabricates icon bytes; the tile uses a neutral fallback.
    fn icon(
        &self,
        _machine: MachineId,
        _machine_generation: u64,
        _bundle: &BundleId,
    ) -> Result<IconImage, AppsChannelError> {
        Err(AppsChannelError::new(
            AppsChannelErrorCode::Rejected,
            "隔离夹具不提供应用图标",
        ))
    }

    /// Synthetic frames need no capture process; accepting the lifecycle keeps
    /// the application path identical to a real adapter.
    fn start_capture(
        &self,
        _request: &taovm_application::apps::AppsCaptureRequest<'_>,
    ) -> Result<(), AppsChannelError> {
        Ok(())
    }

    /// The fixture has no real stream to stop.
    fn stop_capture(
        &self,
        _request: &taovm_application::apps::AppsStopCaptureRequest<'_>,
    ) -> Result<(), AppsChannelError> {
        Ok(())
    }

    /// Synthetic windows need no guest activation.
    fn focus_window(
        &self,
        _request: &taovm_application::apps::AppsFocusRequest<'_>,
    ) -> Result<(), AppsChannelError> {
        Ok(())
    }

    /// The fixture declares no input, so there is nothing to release.
    fn release_input(
        &self,
        _request: &taovm_application::apps::AppsReleaseInputRequest<'_>,
    ) -> Result<(), AppsChannelError> {
        Ok(())
    }

    /// Return one synthetic BGRA frame per poll. The request's session
    /// generation is echoed so the host's identity check is exercised, and the
    /// sequence advances per stream so late frames stay detectable.
    fn next_frame(
        &self,
        request: &AppsFrameRequest<'_>,
    ) -> Result<Option<AppsRawFrame>, AppsChannelError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| AppsChannelError::new(AppsChannelErrorCode::Failed, "夹具状态锁不可用"))?;
        let next = state
            .sequences
            .entry(request.stream_id.get())
            .and_modify(|sequence| *sequence = sequence.saturating_add(1))
            .or_insert(request.after_sequence.saturating_add(1));
        let mut frame = Self::synthetic_frame(*next, request.window, request.session_generation)?;
        // The fixture echoes the requested stream id so the host's stream check is
        // meaningful even though the frame is synthetic.
        frame.header.stream_id = request.stream_id;
        Ok(Some(frame))
    }

    /// Input is never accepted by the fixture; the application layer refuses it
    /// earlier because the capability is not declared. Recording the attempt
    /// proves nothing reached a guest path.
    fn input(&self, request: &AppsInputRequest<'_>) -> Result<(), AppsChannelError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| AppsChannelError::new(AppsChannelErrorCode::Failed, "夹具状态锁不可用"))?;
        state.input_calls.push(request.event.clone());
        Err(AppsChannelError::new(
            AppsChannelErrorCode::Rejected,
            "隔离夹具不接收输入",
        ))
    }

    /// The fixture is the only adapter allowed to serve a synthetic session
    /// without a running guest generation. It is compiled only for tests and
    /// debug builds, and the snapshot still reports no machine generation.
    fn allows_offline_session(&self) -> bool {
        true
    }

    /// The fixture completes the handshake itself, which is what makes it a real
    /// reconnect target for the view. Production adapters keep the refusing
    /// default until a helper can actually answer.
    fn reconnect(&self, request: &AppsReconnectRequest<'_>) -> Result<(), AppsChannelError> {
        let _ = request;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_application::WorkbenchBackend;
    use taovm_application::apps::{AppsKeyModifiers, AppsOpenStep, AppsSort};
    use taovm_apps::SessionState;

    /// Unique isolated directory per test; only this directory is removed.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("taovm-apps-{label}-{}-{stamp}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A machine id that is stable inside one test.
    fn machine() -> MachineId {
        MachineId::new_v4()
    }

    /// Layouts round-trip, including recent-use metadata and sort mode.
    #[test]
    fn layout_file_round_trips() {
        let temp = TempDir::new("roundtrip");
        let file = AppsLayoutFile::in_root(&temp.0);
        let id = machine();
        let mut layout = AppsLayout::default();
        layout
            .quick_launch
            .push(taovm_application::apps::AppsLayoutEntry {
                bundle_id: "com.apple.Safari".to_owned(),
                last_used_micros: Some(9),
            });
        layout.sort = AppsSort::LastUsed;
        let mut layouts = BTreeMap::new();
        layouts.insert(id, layout.clone());
        file.save(&layouts).unwrap();
        let loaded = file.load().unwrap();
        assert!(loaded.issues.is_empty());
        assert_eq!(loaded.layouts.get(&id), Some(&layout));
    }

    /// A corrupt file is reported and preserved, never overwritten in place.
    #[test]
    fn corrupt_layout_file_is_reported_and_preserved() {
        let temp = TempDir::new("corrupt");
        let path = temp.0.join(LAYOUT_FILE_NAME);
        fs::write(&path, b"{ not json").unwrap();
        let file = AppsLayoutFile::in_root(&temp.0);
        let error = file.load().unwrap_err();
        assert_eq!(error.code(), StoreErrorCode::Corrupt);
        assert_eq!(fs::read(&path).unwrap(), b"{ not json");
    }

    /// An invalid machine id is skipped with an issue while healthy rows load.
    #[test]
    fn invalid_machine_row_is_skipped() {
        let temp = TempDir::new("invalid-machine");
        let id = machine();
        let document = format!(
            "{{\"version\":1,\"machines\":[\
             {{\"machine_id\":\"not-a-uuid\",\"layout\":{{}}}},\
             {{\"machine_id\":\"{id}\",\"layout\":{{\"quick_launch\":[{{\"bundle_id\":\"com.apple.Safari\"}}]}}}}]}}"
        );
        fs::write(temp.0.join(LAYOUT_FILE_NAME), document).unwrap();
        let loaded = AppsLayoutFile::in_root(&temp.0).load().unwrap();
        assert_eq!(loaded.layouts.len(), 1);
        assert_eq!(loaded.issues.len(), 1);
        assert!(loaded.issues[0].contains("not-a-uuid"));
        assert_eq!(loaded.layouts[&id].quick_launch.len(), 1);
    }

    /// A machine layout is isolated from another machine's file entry.
    #[test]
    fn layouts_are_per_machine() {
        let temp = TempDir::new("per-machine");
        let file = AppsLayoutFile::in_root(&temp.0);
        let first = machine();
        let second = machine();
        let mut layouts = BTreeMap::new();
        layouts.insert(
            first,
            AppsLayout {
                quick_launch: vec![taovm_application::apps::AppsLayoutEntry {
                    bundle_id: "com.apple.Safari".to_owned(),
                    last_used_micros: None,
                }],
                ..AppsLayout::default()
            },
        );
        layouts.insert(second, AppsLayout::default());
        file.save(&layouts).unwrap();
        let loaded = file.load().unwrap();
        assert_eq!(loaded.layouts[&first].quick_launch.len(), 1);
        assert!(loaded.layouts[&second].quick_launch.is_empty());
    }

    /// Production mode reports the feature unavailable and never fabricates a
    /// catalog, even when a layout file has pins.
    #[test]
    fn production_runtime_reports_unavailable() {
        let temp = TempDir::new("production");
        let runtime = AppsRuntime::new(&temp.0, AppsChannelMode::Production);
        let id = machine();
        let snapshot = runtime.snapshot(id, Some(1)).unwrap();
        assert_eq!(snapshot.adapter, AppsAdapterKind::HostHelper);
        assert!(snapshot.entries.is_empty());
        assert!(snapshot.adapter_detail.is_some());
        let error = runtime.refresh(id, Some(1)).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::CapabilityUnverified);
        assert_eq!(runtime.adapter(), AppsAdapterKind::HostHelper);
    }

    /// Fixture mode exposes the first acceptance catalog but is labelled and
    /// never claims verified capture.
    #[test]
    fn fixture_catalog_is_labelled_and_unverified() {
        let temp = TempDir::new("fixture-catalog");
        let runtime = AppsRuntime::new(&temp.0, AppsChannelMode::Fixture);
        let id = machine();
        let mut service_snapshot = runtime.snapshot(id, Some(1)).unwrap();
        assert!(service_snapshot.entries.is_empty());
        service_snapshot = runtime.refresh(id, Some(1)).unwrap();
        assert_eq!(service_snapshot.adapter, AppsAdapterKind::Fixture);
        assert!(service_snapshot.adapter_detail.is_some());
        assert_eq!(
            service_snapshot.entries.len(),
            FIRST_ACCEPTANCE_BUNDLES.len()
        );
        assert!(!service_snapshot.is_verified());
        assert_eq!(
            service_snapshot.report.readiness,
            taovm_apps_host::Readiness::AvailableUnverified
        );
        assert!(runtime.notices().is_empty());
    }

    /// The fixture flow opens a detached window, focuses it twice without a
    /// second launch, closes the proxy and keeps the guest window record.
    #[test]
    fn fixture_detached_flow_reuses_window() {
        let temp = TempDir::new("fixture-flow");
        let runtime = AppsRuntime::new(&temp.0, AppsChannelMode::Fixture);
        let id = machine();
        runtime.refresh(id, Some(2)).unwrap();
        let opened = runtime
            .open(
                id,
                Some(2),
                "com.apple.Safari".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap();
        let key = match opened.step {
            AppsOpenStep::Attach { key, launched, .. } => {
                assert!(launched);
                key
            }
            other => panic!("期望附着窗口，实际 {other:?}"),
        };
        assert_eq!(opened.snapshot.windows.len(), 1);
        let second = runtime
            .open(
                id,
                Some(2),
                "com.apple.Safari".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap();
        assert!(matches!(second.step, AppsOpenStep::Focus { .. }));
        assert_eq!(second.snapshot.windows.len(), 1);

        let closed = runtime
            .window_command(id, Some(2), key, AppsWindowCommand::Close)
            .unwrap();
        assert_eq!(
            closed.windows[0].phase,
            taovm_apps::StreamPhase::ProxyClosed
        );
        assert!(
            closed
                .notice
                .as_deref()
                .is_some_and(|text| text.contains("保留"))
        );

        // The launcher layout survived; nothing was persisted for windows.
        let reloaded = AppsLayoutFile::in_root(&temp.0).load().unwrap();
        assert!(reloaded.layouts.contains_key(&id));
    }

    /// A new generation drops the previous proxy records and reports it.
    #[test]
    fn fixture_generation_change_drops_windows() {
        let temp = TempDir::new("fixture-generation");
        let runtime = AppsRuntime::new(&temp.0, AppsChannelMode::Fixture);
        let id = machine();
        runtime.refresh(id, Some(2)).unwrap();
        runtime
            .open(
                id,
                Some(2),
                "com.apple.Safari".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap();
        let snapshot = runtime.snapshot(id, Some(3)).unwrap();
        assert!(snapshot.windows.is_empty());
        assert!(
            snapshot
                .notice
                .as_deref()
                .is_some_and(|text| text.contains("代次"))
        );
    }

    /// A stopped machine keeps the launcher page but refuses catalog access.
    #[test]
    /// Production keeps the live-generation guard: a stopped machine has no
    /// catalog. Only the test-build fixture opts into an offline synthetic
    /// session; that is covered by `fixture_offline_session_on_a_stopped_machine`.
    fn stopped_machine_is_refused_for_catalog() {
        let temp = TempDir::new("stopped");
        let runtime = AppsRuntime::new(&temp.0, AppsChannelMode::Production);
        let id = machine();
        let error = runtime.refresh(id, None).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::CapabilityUnverified);
        let snapshot = runtime.snapshot(id, None).unwrap();
        assert!(snapshot.entries.is_empty());
        assert_eq!(snapshot.machine_generation, None);
        assert_eq!(snapshot.adapter, AppsAdapterKind::HostHelper);
    }

    /// 离线夹具（停机机器 + `allows_offline_session`）的“重新连接”必须真的完成：
    /// 规则层用与其它控制请求相同的代次哨兵（0），适配器完成合成握手后才回到
    /// `Active`；否则界面会给一个永远失败的按钮。
    #[test]
    fn fixture_offline_session_can_reconnect() {
        let temp = TempDir::new("fixture-offline-reconnect");
        let runtime = AppsRuntime::new(&temp.0, AppsChannelMode::Fixture);
        let id = machine();
        runtime.refresh(id, None).unwrap();
        let before = runtime.snapshot(id, None).unwrap().session_generation;

        let done = runtime.reconnect(id, None).unwrap();
        assert_eq!(done.session_state, SessionState::Active);
        assert_eq!(done.machine_generation, None, "夹具仍不声称机器在运行");
        assert!(done.session_generation > before);
    }

    /// The backend contract exposes the same results as the runtime, so the UI
    /// never needs manager-only types.
    #[test]
    fn runtime_matches_backend_contract_types() {
        let temp = TempDir::new("contract");
        let runtime = AppsRuntime::new(&temp.0, AppsChannelMode::Fixture);
        let id = machine();
        runtime.refresh(id, Some(1)).unwrap();
        let mutation = runtime
            .add(
                id,
                Some(1),
                GroupKind::QuickLaunch,
                vec!["com.apple.Safari".to_owned()],
            )
            .unwrap();
        assert_eq!(mutation.added, 1);
        assert_eq!(mutation.snapshot.groups[0].slots.len(), 1);
        let sort = runtime
            .set_sort(id, Some(1), AppsSort::DisplayName)
            .unwrap();
        assert_eq!(sort.sort, AppsSort::DisplayName);
        // The generic trait bound compiles against the application contract.
        fn assert_backend<T: WorkbenchBackend>() {}
        assert_backend::<crate::ManagerBackend>();
    }

    /// The fixture can produce the two-window-plus-dialog shape and a synthetic
    /// frame through the real render path. The report still says unverified and
    /// input stays unavailable.
    #[test]
    fn fixture_frames_and_dialog_are_reachable_but_unverified() {
        let temp = TempDir::new("fixture-frames");
        let runtime = AppsRuntime::new(&temp.0, AppsChannelMode::Fixture);
        let id = machine();
        runtime.refresh(id, Some(2)).unwrap();
        let opened = runtime
            .open(
                id,
                Some(2),
                "com.apple.TextEdit".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap();
        let key = match opened.step {
            AppsOpenStep::Attach { key, .. } => key,
            other => panic!("期望附着窗口，实际 {other:?}"),
        };
        let snapshot = opened.snapshot;
        assert_eq!(
            snapshot
                .windows
                .iter()
                .filter(|window| window.role == taovm_application::apps::WindowRole::Main)
                .count(),
            1
        );
        // The fixture announces the editor's dialog on the listing after launch,
        // so the explicit discovery action is what makes it appear.
        assert_eq!(
            snapshot
                .windows
                .iter()
                .filter(|window| window.role == taovm_application::apps::WindowRole::Dialog)
                .count(),
            0
        );
        assert!(!snapshot.is_verified());

        let adopted = runtime
            .window_command(
                id,
                Some(2),
                key,
                taovm_application::apps::AppsWindowCommand::AdoptDialogs,
            )
            .unwrap();
        assert_eq!(
            adopted
                .windows
                .iter()
                .filter(|window| window.role == taovm_application::apps::WindowRole::Dialog)
                .count(),
            1,
            "显式查找对话框应附着文本编辑的对话框"
        );
        let again = runtime
            .window_command(
                id,
                Some(2),
                key,
                taovm_application::apps::AppsWindowCommand::AdoptDialogs,
            )
            .unwrap();
        assert_eq!(again.windows.len(), adopted.windows.len());
        assert!(
            again
                .notice
                .as_deref()
                .is_some_and(|notice| notice.contains("没有发现新的对话框"))
        );

        match runtime.next_frame(id, Some(2), key, 0, 100).unwrap() {
            AppsFramePoll::Frame(frame) => {
                assert_eq!(frame.width, 320);
                assert_eq!(frame.height, 200);
                assert_eq!(frame.bgra.len(), 320 * 200 * 4);
            }
            other => panic!("期望夹具帧，实际 {other:?}"),
        }

        // Fixture input is refused by the capability gate, not by the channel.
        let error = runtime
            .send_input(
                id,
                Some(2),
                key,
                AppsInputEvent::Key {
                    key: "a".to_owned(),
                    modifiers: AppsKeyModifiers::none(),
                    pressed: true,
                },
            )
            .unwrap_err();
        assert_eq!(
            error.code(),
            taovm_application::ServiceErrorCode::CapabilityUnverified
        );
    }

    /// The controller's native check uses an uninstalled, stopped configuration
    /// with the fixture. The synthetic session must work there while the snapshot
    /// keeps reporting no machine generation.
    #[test]
    fn fixture_offline_session_on_a_stopped_machine() {
        let temp = TempDir::new("fixture-offline");
        let runtime = AppsRuntime::new(&temp.0, AppsChannelMode::Fixture);
        let id = machine();
        let snapshot = runtime.refresh(id, None).unwrap();
        assert_eq!(snapshot.entries.len(), FIRST_ACCEPTANCE_BUNDLES.len());
        assert_eq!(snapshot.machine_generation, None);
        assert!(snapshot.adapter.is_fixture());

        let added = runtime
            .add(
                id,
                None,
                GroupKind::DetachedWindow,
                vec![
                    "com.apple.Safari".to_owned(),
                    "com.apple.TextEdit".to_owned(),
                ],
            )
            .unwrap();
        assert_eq!(added.added, 2);

        let safari = match runtime
            .open(
                id,
                None,
                "com.apple.Safari".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap()
            .step
        {
            AppsOpenStep::Attach { key, .. } => key,
            other => panic!("期望附着窗口，实际 {other:?}"),
        };
        let textedit = match runtime
            .open(
                id,
                None,
                "com.apple.TextEdit".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap()
            .step
        {
            AppsOpenStep::Attach { key, .. } => key,
            other => panic!("期望附着窗口，实际 {other:?}"),
        };
        let adopted = runtime
            .window_command(
                id,
                None,
                textedit,
                taovm_application::apps::AppsWindowCommand::AdoptDialogs,
            )
            .unwrap();
        assert_eq!(adopted.windows.len(), 3, "两个主窗加一个对话框");
        assert_eq!(adopted.machine_generation, None);

        // Frames work through the synthetic adapter on the stopped machine.
        match runtime.next_frame(id, None, safari, 0, 100).unwrap() {
            AppsFramePoll::Frame(frame) => {
                assert_eq!(frame.bgra.len(), 320 * 200 * 4);
            }
            other => panic!("期望夹具帧，实际 {other:?}"),
        }

        // The layout for the two added apps is persisted.
        let reloaded = AppsLayoutFile::in_root(&temp.0).load().unwrap();
        let layout = reloaded.layouts.get(&id).expect("布局应已保存");
        assert_eq!(layout.detached_window.len(), 2);
    }

    /// Build a fixture runtime and keep the concrete channel for launch counts.
    fn fixture_runtime(label: &str) -> (TempDir, std::sync::Arc<FixtureAppsChannel>, AppsRuntime) {
        let temp = TempDir::new(label);
        let channel = std::sync::Arc::new(FixtureAppsChannel::new());
        let runtime = AppsRuntime::with_channel(&temp.0, channel.clone(), AppsChannelMode::Fixture);
        (temp, channel, runtime)
    }

    /// Write one valid descriptor for a route and return its path.
    ///
    /// Using `ShortcutStore::export` instead of hand-written JSON keeps these tests
    /// honest: `accept_handoff` must accept exactly what a real export produces.
    fn export_descriptor(root: &Path, machine: MachineId, bundle: &str, label: &str) -> PathBuf {
        let shortcut = HostShortcut::new(
            machine,
            BundleId::parse(bundle).unwrap(),
            OpenMode::DetachedWindow,
            label,
        )
        .unwrap();
        let export = ShortcutStore::in_root(root).export(&shortcut).unwrap();
        PathBuf::from(export.path)
    }

    /// The view is woken once per newly queued request. A deduplicated repeat or a
    /// refused file must not wake it, otherwise the banner would flash for a request
    /// the user already sees (or for one that never entered the queue).
    #[test]
    fn handoff_notifies_once_per_new_request() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (temp, _channel, runtime) = fixture_runtime("shortcut-notify");
        let id = machine();
        let wakeups = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = wakeups.clone();
        runtime.set_request_notifier(std::sync::Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }));

        let path = export_descriptor(&temp.0, id, "com.apple.Safari", "Safari");
        runtime.accept_handoff(&path).unwrap();
        assert_eq!(wakeups.load(Ordering::SeqCst), 1, "first request wakes");

        // Same route again: deduplicated in the queue, so no second wake.
        runtime.accept_handoff(&path).unwrap();
        assert_eq!(wakeups.load(Ordering::SeqCst), 1);

        // A file that fails the strict parser never enters the queue.
        let damaged = temp.0.join("shortcuts").join("damaged.taovm-shortcut.json");
        fs::write(&damaged, b"{ not json }").unwrap();
        assert!(runtime.accept_handoff(&damaged).is_err());
        assert_eq!(wakeups.load(Ordering::SeqCst), 1, "a refusal must not wake");

        // Once the view has taken the request, queueing the same route is new work.
        assert!(runtime.take_pending_shortcut().is_some());
        runtime.accept_handoff(&path).unwrap();
        assert_eq!(wakeups.load(Ordering::SeqCst), 2);
    }

    /// A hand-off only queues a request, de-duplicates the same route and refuses
    /// to grow past the documented bound. It never launches: the fixture channel
    /// start counter stays at zero even though the file is a real descriptor.
    #[test]
    fn handoff_queues_deduplicates_and_caps_the_queue() {
        let (temp, channel, runtime) = fixture_runtime("shortcut-handoff");
        let id = machine();
        let first = export_descriptor(&temp.0, id, "com.apple.Safari", "Safari");
        let accepted = runtime.accept_handoff(&first).unwrap();
        assert_eq!(accepted.machine(), id);
        // The same route twice is one request: a double-click cannot stack banners.
        runtime.accept_handoff(&first).unwrap();
        for bundle in [
            "com.apple.TextEdit",
            "com.apple.Terminal",
            "com.apple.finder",
        ] {
            let path = export_descriptor(&temp.0, id, bundle, "App");
            runtime.accept_handoff(&path).unwrap();
        }
        let overflow = export_descriptor(&temp.0, id, "com.apple.Preview", "Preview");
        let error = runtime.accept_handoff(&overflow).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::OperationInProgress);
        assert!(error.is_retryable());
        // Exactly the queued requests, in order, and no launch happened.
        let mut labels = Vec::new();
        while let Some(shortcut) = runtime.take_pending_shortcut() {
            labels.push(shortcut.label().to_owned());
        }
        assert_eq!(labels, vec!["Safari", "App", "App", "App"]);
        assert_eq!(channel.launch_count(), 0);
    }

    /// Taking is destructive on purpose: a later poll must not resurrect a request
    /// the user already confirmed or dismissed.
    #[test]
    fn taking_a_pending_shortcut_consumes_it_once() {
        let (temp, _channel, runtime) = fixture_runtime("shortcut-handoff-take");
        let id = machine();
        let path = export_descriptor(&temp.0, id, "com.apple.Safari", "Safari");
        runtime.accept_handoff(&path).unwrap();
        assert!(runtime.take_pending_shortcut().is_some());
        assert!(runtime.take_pending_shortcut().is_none());
    }

    /// A damaged or hand-edited descriptor is refused at the door; nothing enters
    /// the queue, so the workbench never shows a request it cannot route.
    #[test]
    fn handoff_refuses_a_damaged_document_without_queueing() {
        let (temp, _channel, runtime) = fixture_runtime("shortcut-handoff-damaged");
        let id = machine();
        let path = export_descriptor(&temp.0, id, "com.apple.Safari", "Safari");
        let original = fs::read_to_string(&path).unwrap();
        // A `command` field is exactly what the strict parser exists to reject.
        let tampered = original.replace("\"label\"", "\"command\": \"calc.exe\",\n  \"label\"");
        assert_ne!(tampered, original);
        fs::write(&path, tampered).unwrap();
        let error = runtime.accept_handoff(&path).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert!(runtime.take_pending_shortcut().is_none());

        // A missing file is reported, not treated as an empty route.
        let missing = temp.0.join("shortcuts").join("absent.taovm-shortcut.json");
        assert!(runtime.accept_handoff(&missing).is_err());
        assert!(runtime.take_pending_shortcut().is_none());
    }

    /// Explicit export creates one descriptor; a repeat is reported as reused,
    /// and a tampered file is never overwritten by a later export.
    #[test]
    fn shortcut_export_never_overwrites_an_existing_file() {
        let (temp, _channel, runtime) = fixture_runtime("shortcut-export");
        let id = machine();
        runtime.refresh(id, Some(1)).unwrap();
        runtime
            .add(
                id,
                Some(1),
                GroupKind::DetachedWindow,
                vec!["com.apple.Safari".to_owned()],
            )
            .unwrap();
        let first = runtime
            .export_shortcut(
                id,
                Some(1),
                "com.apple.Safari".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap();
        assert!(first.created);
        let path = PathBuf::from(&first.path);
        assert!(path.starts_with(&temp.0));
        let written = fs::read(&path).unwrap();
        assert_eq!(ShortcutStore::read(&path).unwrap(), first.shortcut);
        assert_eq!(decode_shortcut(&written).unwrap(), first.shortcut);

        let second = runtime
            .export_shortcut(
                id,
                Some(1),
                "com.apple.Safari".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap();
        assert!(!second.created);
        assert_eq!(second.path, first.path);

        fs::write(&path, b"not a shortcut").unwrap();
        let error = runtime
            .export_shortcut(
                id,
                Some(1),
                "com.apple.Safari".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert_eq!(fs::read(&path).unwrap(), b"not a shortcut");
    }

    /// A catalog label change creates a new descriptor file and leaves the old
    /// one untouched; it does not fail with “content differs”.
    #[test]
    fn label_change_exports_a_new_file_without_overwriting() {
        let (_temp, _channel, runtime) = fixture_runtime("shortcut-label-change");
        let id = machine();
        runtime.refresh(id, Some(1)).unwrap();
        runtime
            .add(
                id,
                Some(1),
                GroupKind::DetachedWindow,
                vec!["com.apple.Safari".to_owned()],
            )
            .unwrap();
        let first = runtime
            .export_shortcut(
                id,
                Some(1),
                "com.apple.Safari".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap();
        let renamed = HostShortcut::new(
            id,
            BundleId::parse("com.apple.Safari").unwrap(),
            OpenMode::DetachedWindow,
            "Safari Beta",
        )
        .unwrap();
        let second = ShortcutStore::in_root(&_temp.0).export(&renamed).unwrap();
        assert!(second.created);
        assert_ne!(first.path, second.path);
        assert!(Path::new(&first.path).exists());
        assert_eq!(
            ShortcutStore::read(Path::new(&first.path)).unwrap().label(),
            "Safari"
        );
        assert_eq!(
            ShortcutStore::read(Path::new(&second.path))
                .unwrap()
                .label(),
            "Safari Beta"
        );
    }

    /// Reading is bounded and strict; an extra field cannot become a command and an
    /// oversized file is refused before parsing. The files live inside
    /// `shortcuts/` so this exercises the parser rather than the ownership check.
    #[test]
    fn shortcut_read_rejects_unknown_fields_and_oversize() {
        let temp = TempDir::new("shortcut-read");
        let directory = temp.0.join("shortcuts");
        fs::create_dir_all(&directory).unwrap();
        let runtime = AppsRuntime::new(&temp.0, AppsChannelMode::Fixture);
        let id = machine();
        let shortcut = HostShortcut::new(
            id,
            BundleId::parse("com.apple.Safari").unwrap(),
            OpenMode::DetachedWindow,
            "Safari",
        )
        .unwrap();
        let mut document: serde_json::Value =
            serde_json::from_slice(&encode_shortcut(&shortcut).unwrap()).unwrap();
        document["command"] = serde_json::Value::String("do something".to_owned());
        let path = directory.join("extra.json");
        fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
        let error = runtime.read_shortcut(&path).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);

        let oversized = directory.join("oversized.json");
        fs::write(&oversized, vec![b' '; MAX_HOST_SHORTCUT_BYTES as usize + 1]).unwrap();
        let error = runtime.read_shortcut(&oversized).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);

        // Schema, version, id and label are checked before a route is built.
        for mutate in [
            |doc: &mut serde_json::Value| doc["schema"] = "other".into(),
            |doc: &mut serde_json::Value| doc["version"] = 2.into(),
            |doc: &mut serde_json::Value| doc["id"] = "0000000000000000".into(),
            |doc: &mut serde_json::Value| doc["label"] = "bad\nlabel".into(),
        ] {
            let mut document =
                serde_json::from_slice::<serde_json::Value>(&encode_shortcut(&shortcut).unwrap())
                    .unwrap();
            mutate(&mut document);
            assert!(decode_shortcut(&serde_json::to_vec(&document).unwrap()).is_err());
        }
    }

    /// One ownership rule for every stage: a descriptor from another data root is
    /// refused by the cold-start read **and** by the second-launch hand-off, so it
    /// can never be queued (a banner that could only fail at confirmation is worse
    /// than an honest refusal).
    #[test]
    fn a_descriptor_from_another_data_root_is_never_read_or_queued() {
        let mine = TempDir::new("owner-mine");
        let other = TempDir::new("owner-other");
        let runtime = AppsRuntime::new(&mine.0, AppsChannelMode::Fixture);
        let id = machine();
        let foreign = export_descriptor(&other.0, id, "com.apple.Safari", "Safari");

        let error = runtime.read_shortcut(&foreign).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert!(
            error.message().contains("不属于当前数据根"),
            "{}",
            error.message()
        );

        let error = runtime.accept_handoff(&foreign).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert!(
            runtime.take_pending_shortcut().is_none(),
            "a foreign descriptor must never enter the queue"
        );

        // The same file is accepted under its own root.
        let owner = AppsRuntime::new(&other.0, AppsChannelMode::Fixture);
        assert_eq!(owner.read_shortcut(&foreign).unwrap().label(), "Safari");
        owner.accept_handoff(&foreign).unwrap();
        assert!(owner.take_pending_shortcut().is_some());
    }

    /// A `shortcuts` entry that is a regular file is refused instead of being read
    /// through or replaced: the directory is the manager's own, and a file there is a
    /// visible misconfiguration, not a shortcut.
    #[test]
    fn a_shortcuts_file_instead_of_a_directory_is_refused() {
        let temp = TempDir::new("owner-not-dir");
        let shortcuts = temp.0.join("shortcuts");
        fs::write(&shortcuts, b"not a directory").unwrap();
        let runtime = AppsRuntime::new(&temp.0, AppsChannelMode::Fixture);
        let id = machine();
        let shortcut = HostShortcut::new(
            id,
            BundleId::parse("com.apple.Safari").unwrap(),
            OpenMode::DetachedWindow,
            "Safari",
        )
        .unwrap();
        let error = runtime
            .read_shortcut(&shortcuts.join(shortcut.file_name()))
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert!(error.message().contains("不是目录"), "{}", error.message());
        assert_eq!(fs::read(&shortcuts).unwrap(), b"not a directory");
    }

    /// A file inside the root but outside `shortcuts/` is refused too: the manager
    /// owns one directory, and a hand-copied document next to the profile is not part
    /// of it. Nothing is queued and no directory is created.
    #[test]
    fn a_descriptor_outside_the_shortcuts_directory_is_refused() {
        let temp = TempDir::new("owner-loose");
        let runtime = AppsRuntime::new(&temp.0, AppsChannelMode::Fixture);
        let id = machine();
        let exported = export_descriptor(&temp.0, id, "com.apple.Safari", "Safari");
        let loose = temp.0.join("loose.taovm-shortcut.json");
        fs::copy(&exported, &loose).unwrap();

        let error = runtime.accept_handoff(&loose).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert!(runtime.take_pending_shortcut().is_none());

        // A root without a shortcuts directory reports the same ownership refusal
        // instead of creating one just to reject the file.
        let empty = TempDir::new("owner-empty");
        let bare = AppsRuntime::new(&empty.0, AppsChannelMode::Fixture);
        let error = bare.read_shortcut(&loose).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert!(
            error.message().contains("不属于当前数据根"),
            "{}",
            error.message()
        );
        assert!(!empty.0.join("shortcuts").exists());
    }

    /// A panic inside an activation must not poison the machine forever. The
    /// recovered snapshot is invalidated, and open is refused until an explicit
    /// reconnect; no second launch is attempted for the unknown result.
    #[test]
    fn panic_invalidates_the_session_and_blocks_automatic_relaunch() {
        let (_temp, channel, runtime) = fixture_runtime("shortcut-panic");
        let id = machine();
        runtime.refresh(id, Some(1)).unwrap();
        channel.panic_next_open();
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.open(
                id,
                Some(1),
                "com.apple.Safari".to_owned(),
                OpenMode::DetachedWindow,
            )
        }));
        assert!(panic.is_err(), "测试夹具应在 open 中 panic");

        // The next call recovers the poisoned lock and invalidates guest state
        // instead of returning “应用会话锁不可用” forever.
        let snapshot = runtime.snapshot(id, Some(1)).unwrap();
        assert_eq!(snapshot.session_state, SessionState::Reconnecting);
        assert!(snapshot.windows.is_empty());
        assert!(
            snapshot
                .notice
                .as_deref()
                .is_some_and(|notice| notice.contains("已作废"))
        );
        let error = runtime
            .open(
                id,
                Some(1),
                "com.apple.Safari".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
        assert_eq!(channel.launch_count(), 0, "未知结果不得自动重试启动");

        // Only an explicit reconnect clears the invalidation. The catalog was
        // dropped with the untrusted session, so the user refreshes it before the
        // next open; that open starts a new app only after the user asked.
        runtime.reconnect(id, Some(1)).unwrap();
        runtime.refresh(id, Some(1)).unwrap();
        let opened = runtime
            .open(
                id,
                Some(1),
                "com.apple.Safari".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap();
        assert!(matches!(
            opened.step,
            AppsOpenStep::Attach { launched: true, .. }
        ));
        assert_eq!(channel.launch_count(), 1);
    }

    /// The startup path cannot dispatch a shortcut without confirmation; the
    /// confirmed path launches once and still goes through the normal gates.
    #[test]
    fn shortcut_activation_requires_confirmation_and_launches_once() {
        let (_temp, channel, runtime) = fixture_runtime("shortcut-activate");
        let id = machine();
        runtime.refresh(id, Some(1)).unwrap();
        runtime
            .add(
                id,
                Some(1),
                GroupKind::DetachedWindow,
                vec!["com.apple.Safari".to_owned()],
            )
            .unwrap();
        let export = runtime
            .export_shortcut(
                id,
                Some(1),
                "com.apple.Safari".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap();
        let error = runtime
            .activate_shortcut(
                &export.shortcut,
                ShortcutDispatch::PendingUserConfirmation,
                Some(1),
            )
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
        assert_eq!(channel.launch_count(), 0);

        let opened = runtime
            .activate_shortcut(&export.shortcut, ShortcutDispatch::Confirmed, Some(1))
            .unwrap();
        assert!(matches!(
            opened.step,
            AppsOpenStep::Attach { launched: true, .. }
        ));
        assert_eq!(channel.launch_count(), 1);
    }

    /// Two overlapping activations for the same machine/app/mode share one
    /// leader result; the follower is marked and never runs its own operation.
    #[test]
    fn concurrent_activations_coalesce_on_one_flight() {
        let (_temp, _channel, runtime) = fixture_runtime("shortcut-flight");
        let id = machine();
        runtime.refresh(id, Some(1)).unwrap();
        let snapshot = runtime.snapshot(id, Some(1)).unwrap();
        let runtime = std::sync::Arc::new(runtime);
        let key = ActivationKey::new(id, "com.apple.Safari", OpenMode::DetachedWindow, Some(1));
        let entered =
            std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let release =
            std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));

        let leader_runtime = runtime.clone();
        let leader_key = key.clone();
        let leader_entered = entered.clone();
        let leader_release = release.clone();
        let leader_snapshot = snapshot.clone();
        let leader = std::thread::spawn(move || {
            leader_runtime.run_activation(leader_key, || {
                *leader_entered.0.lock().unwrap() = true;
                leader_entered.1.notify_all();
                let mut released = leader_release.0.lock().unwrap();
                while !*released {
                    released = leader_release.1.wait(released).unwrap();
                }
                Ok(AppsOpenResult {
                    step: AppsOpenStep::Focus { key: 7 },
                    notice: None,
                    snapshot: leader_snapshot,
                    deduplicated: false,
                })
            })
        });
        let mut started = entered.0.lock().unwrap();
        while !*started {
            started = entered.1.wait(started).unwrap();
        }
        drop(started);

        let follower_runtime = runtime.clone();
        let follower_key = key.clone();
        let follower = std::thread::spawn(move || {
            follower_runtime.run_activation(follower_key, || {
                panic!("follower must reuse the leader result")
            })
        });
        // Wait until the follower has actually joined the flight instead of
        // relying on a scheduler-dependent sleep.
        let flight = loop {
            if let Some(flight) = runtime.activations.lock().unwrap().get(&key).cloned() {
                break flight;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        while flight.waiters.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        *release.0.lock().unwrap() = true;
        release.1.notify_all();

        let leader_result = leader.join().unwrap().unwrap();
        let follower_result = follower.join().unwrap().unwrap();
        assert!(!leader_result.deduplicated);
        assert!(follower_result.deduplicated);
        assert_eq!(leader_result.step, follower_result.step);
        assert!(follower_result.notice.is_some());
    }

    /// Two real open calls for the same machine/app reuse one guest window. The
    /// second call may focus or coalesce, but it must never start a second app
    /// process or create a second proxy record.
    #[test]
    fn concurrent_open_requests_reuse_one_window() {
        let (_temp, channel, runtime) = fixture_runtime("shortcut-open-concurrent");
        let id = machine();
        runtime.refresh(id, Some(1)).unwrap();
        let runtime = std::sync::Arc::new(runtime);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let runtime = runtime.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                runtime.open(
                    id,
                    Some(1),
                    "com.apple.Safari".to_owned(),
                    OpenMode::DetachedWindow,
                )
            }));
        }
        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap().unwrap())
            .collect();
        assert_eq!(channel.launch_count(), 1, "并发激活只能启动一次应用");
        assert_eq!(results[0].snapshot.windows.len(), 1);
        assert_eq!(results[1].snapshot.windows.len(), 1);
        assert!(results.iter().any(|result| matches!(
            result.step,
            AppsOpenStep::Attach { .. } | AppsOpenStep::Focus { .. }
        )));
    }

    /// Reconnect keeps the host window and does not start another guest app.
    #[test]
    fn reconnect_does_not_relaunch_the_app() {
        let (_temp, channel, runtime) = fixture_runtime("shortcut-reconnect");
        let id = machine();
        runtime.refresh(id, Some(1)).unwrap();
        let opened = runtime
            .open(
                id,
                Some(1),
                "com.apple.Safari".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap();
        assert!(matches!(
            opened.step,
            AppsOpenStep::Attach { launched: true, .. }
        ));
        assert_eq!(channel.launch_count(), 1);

        runtime.reconnect(id, Some(1)).unwrap();
        let again = runtime
            .open(
                id,
                Some(1),
                "com.apple.Safari".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap();
        assert!(matches!(again.step, AppsOpenStep::Focus { .. }));
        assert_eq!(channel.launch_count(), 1, "重连后不得再次启动应用");
    }

    /// 宿主窗口请求也使用同一个唤醒：新入队一次、去重不重复。
    ///
    /// 两个 UI 消费器（快捷方式确认与窗口展示）共用容量为 1 的通道；
    /// 一次重复点击不能制造第二帧。
    #[test]
    fn host_window_enqueue_notifies_once_per_new_request() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (_temp, _channel, runtime) = fixture_runtime("host-window-notify");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        let wakeups = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = wakeups.clone();
        runtime.set_request_notifier(std::sync::Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }));
        runtime
            .launch(&AppOpenCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.Safari",
                mode: OpenMode::DetachedWindow,
                expect_generation: None,
                wait_millis: 0,
                requested_by: "codex",
                client_id: "codex",
                cancel: &CancelToken::new(),
            })
            .unwrap();
        assert_eq!(wakeups.load(Ordering::SeqCst), 1, "a new request wakes");
        // 同一路由仍在排队：去重后不再唤醒。
        runtime
            .launch(&AppOpenCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.Safari",
                mode: OpenMode::DetachedWindow,
                expect_generation: None,
                wait_millis: 0,
                requested_by: "claude",
                client_id: "claude",
                cancel: &CancelToken::new(),
            })
            .unwrap();
        assert_eq!(wakeups.load(Ordering::SeqCst), 1, "a dedup must not wake");
        // 取走并结算后，同一条路由是新的工作。
        let taken = runtime.take_host_window_requests(|_| Ok(None)).requests;
        runtime.report_host_window(taken[0].id, AppWindowOutcome::Presented);
        runtime
            .launch(&AppOpenCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.Safari",
                mode: OpenMode::DetachedWindow,
                expect_generation: None,
                wait_millis: 0,
                requested_by: "codex",
                client_id: "codex",
                cancel: &CancelToken::new(),
            })
            .unwrap();
        assert_eq!(wakeups.load(Ordering::SeqCst), 2, "taken work wakes again");
    }

    /// 取走请求直到出现目标窗口；用有限轮询代替固定 sleep，避免调度依赖。
    fn take_request_for(runtime: &AppsRuntime, key: WindowKey) -> AppWindowRequest {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            // 每个轮询周期只应有一条请求；多于一条说明去重失效。
            if let Some(request) = runtime
                .take_host_window_requests(|_| Ok(None))
                .requests
                .into_iter()
                .next()
            {
                assert_eq!(request.key(), key, "取到了非目标窗口的请求：{request:?}");
                return request;
            }
            assert!(
                Instant::now() < deadline,
                "五秒内没有出现窗口 {key} 的宿主请求"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// 一次打开会排队一条宿主窗口请求；只有工作台回报后才变成“已展示”。
    #[test]
    fn launch_waits_for_the_workbench_and_reports_presented() {
        let (_temp, channel, runtime) = fixture_runtime("host-window-present");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        let cancel = CancelToken::new();
        let runtime = std::sync::Arc::new(runtime);
        let worker = {
            let runtime = runtime.clone();
            std::thread::spawn(move || {
                runtime.launch(&AppOpenCommand {
                    machine: id,
                    generation: None,
                    bundle: "com.apple.Safari",
                    mode: OpenMode::DetachedWindow,
                    expect_generation: None,
                    wait_millis: 2_000,
                    requested_by: "codex",
                    client_id: "codex",
                    cancel: &cancel,
                })
            })
        };
        let request = take_request_for(&runtime, 1_000 + 3);
        assert_eq!(request.kind, AppWindowRequestKind::Ensure);
        assert_eq!(request.requested_by, "codex");
        // 交接点已经合并权威身份，不再依赖视图缓存。
        assert_eq!(request.identity.bundle_id.as_str(), "com.apple.Safari");
        assert!(request.identity.display_name.is_some());
        runtime.report_host_window(request.id, AppWindowOutcome::Presented);
        let outcome = worker.join().unwrap().unwrap();
        assert_eq!(outcome.status, AppControlStatus::Presented);
        assert_eq!(
            outcome.request.as_ref().map(|view| view.status),
            Some(AppWindowRecordStatus::Presented)
        );
        assert_eq!(channel.launch_count(), 1);

        // 已展示的窗口再次被请求时复用同一代理（计划为 focus_open_proxy），
        // 不启动第二个进程；控制路径不会因此抢焦点。
        let second = runtime
            .launch(&AppOpenCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.Safari",
                mode: OpenMode::DetachedWindow,
                expect_generation: None,
                wait_millis: 0,
                requested_by: "cli",
                client_id: "cli",
                cancel: &CancelToken::new(),
            })
            .unwrap();
        assert_eq!(second.step, AppOpenStepKind::FocusProxy);
        assert!(!second.launched);
        assert_eq!(channel.launch_count(), 1);
    }

    /// 工作台未处理时返回“已受理”，`window_list` 仍能看到排队记录。
    #[test]
    fn an_unconsumed_request_stays_accepted_and_visible() {
        let (_temp, _channel, runtime) = fixture_runtime("host-window-pending");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        let outcome = runtime
            .launch(&AppOpenCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.Terminal",
                mode: OpenMode::DetachedWindow,
                expect_generation: None,
                wait_millis: 0,
                requested_by: "codex",
                client_id: "codex",
                cancel: &CancelToken::new(),
            })
            .unwrap();
        assert_eq!(outcome.status, AppControlStatus::Accepted);
        let view = outcome.request.expect("request view");
        assert_eq!(view.status, AppWindowRecordStatus::Queued);
        let records = runtime.host_window_records(id);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, AppWindowRecordStatus::Queued);
    }

    /// 取走即进入“有回报期限”的 dispatching；未回报到期后必须结算为过期。
    #[test]
    fn a_taken_request_is_not_left_queued_forever() {
        let (_temp, _channel, runtime) = fixture_runtime("host-window-dispatching");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        runtime
            .launch(&AppOpenCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.Safari",
                mode: OpenMode::DetachedWindow,
                expect_generation: None,
                wait_millis: 0,
                requested_by: "codex",
                client_id: "codex",
                cancel: &CancelToken::new(),
            })
            .unwrap();
        let taken = runtime.take_host_window_requests(|_| Ok(None)).requests;
        assert_eq!(taken.len(), 1);
        assert_eq!(
            runtime.host_window_records(id)[0].status,
            AppWindowRecordStatus::Dispatching
        );
        runtime.force_host_window_expiry_for_test();
        let records = runtime.host_window_records(id);
        assert_eq!(records[0].status, AppWindowRecordStatus::Expired);
        assert!(records[0].detail.is_some());
    }

    /// 交接时机器列表/快照暂时读不到：有限重试后恢复；恢复后只交付一次。
    #[test]
    fn a_transient_snapshot_failure_recovers_on_retry() {
        let (_temp, _channel, runtime) = fixture_runtime("host-window-retry-recover");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        runtime
            .launch(&AppOpenCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.Safari",
                mode: OpenMode::DetachedWindow,
                expect_generation: None,
                wait_millis: 0,
                requested_by: "codex",
                client_id: "codex",
                cancel: &CancelToken::new(),
            })
            .unwrap();
        let unavailable = |_machine: MachineId| {
            Err(ServiceError::new(
                ServiceErrorCode::Internal,
                "测试：仓储暂时不可读",
            ))
        };
        let first = runtime.take_host_window_requests(unavailable);
        assert!(first.requests.is_empty());
        // 第一次失败按 150 ms 退避；记录仍是可重试的排队态。
        assert_eq!(first.retry_in_millis, Some(150));
        assert_eq!(
            runtime.host_window_records(id)[0].status,
            AppWindowRecordStatus::Queued
        );

        runtime.force_host_window_retry_due_for_test();
        let recovered = runtime.take_host_window_requests(|_| Ok(None));
        assert_eq!(recovered.requests.len(), 1);
        assert_eq!(recovered.retry_in_millis, None);
        assert_eq!(
            runtime.host_window_records(id)[0].status,
            AppWindowRecordStatus::Dispatching
        );
    }

    /// 一直读不到时不得永久滞留：三次有限重试后明确失败，队列清空。
    #[test]
    fn snapshot_read_failures_end_with_a_clear_failure_after_bounded_retries() {
        let (_temp, _channel, runtime) = fixture_runtime("host-window-retry-exhausted");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        runtime
            .launch(&AppOpenCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.Safari",
                mode: OpenMode::DetachedWindow,
                expect_generation: None,
                wait_millis: 0,
                requested_by: "codex",
                client_id: "codex",
                cancel: &CancelToken::new(),
            })
            .unwrap();
        let unavailable = |_machine: MachineId| {
            Err(ServiceError::new(
                ServiceErrorCode::Internal,
                "测试：仓储暂时不可读",
            ))
        };
        let mut retry_hints = Vec::new();
        for _ in 0..4 {
            runtime.force_host_window_retry_due_for_test();
            let pull = runtime.take_host_window_requests(unavailable);
            assert!(pull.requests.is_empty());
            retry_hints.push(pull.retry_in_millis);
        }
        // 150 → 400 → 900 → 用尽；总等待 1.45 s，远小于请求生存期。
        assert_eq!(retry_hints, vec![Some(150), Some(400), Some(900), None]);
        let records = runtime.host_window_records(id);
        assert_eq!(records[0].status, AppWindowRecordStatus::Failed);
        assert!(
            records[0]
                .detail
                .as_deref()
                .unwrap_or_default()
                .contains("已重试 3 次"),
            "{:?}",
            records[0].detail
        );
        let after = runtime.take_host_window_requests(|_| Ok(None));
        assert!(after.requests.is_empty());
        assert_eq!(after.retry_in_millis, None);
    }

    /// 停止请求时重试状态一并清除：既不能再唤醒工作台，也不能事后重试。
    #[test]
    fn stopping_requests_clears_pending_retries() {
        let (_temp, _channel, runtime) = fixture_runtime("host-window-retry-stop");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        runtime
            .launch(&AppOpenCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.Safari",
                mode: OpenMode::DetachedWindow,
                expect_generation: None,
                wait_millis: 0,
                requested_by: "codex",
                client_id: "codex",
                cancel: &CancelToken::new(),
            })
            .unwrap();
        let first = runtime.take_host_window_requests(|_| {
            Err(ServiceError::new(
                ServiceErrorCode::Internal,
                "测试：仓储暂时不可读",
            ))
        });
        assert_eq!(first.retry_in_millis, Some(150));
        assert_eq!(runtime.stop_host_window_requests("测试接管"), 1);
        let after = runtime.take_host_window_requests(|_| Ok(None));
        assert!(after.requests.is_empty());
        assert_eq!(after.retry_in_millis, None);
        assert_eq!(
            runtime.host_window_records(id)[0].status,
            AppWindowRecordStatus::Cancelled
        );
    }

    /// 撤销单个客户端：只停它自己创建且无人共享的请求，其他客户端的请求不动。
    #[test]
    fn revoking_a_client_stops_only_its_own_accepted_request() {
        let (_temp, _channel, runtime) = fixture_runtime("host-window-revoke-own");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        let launch = |bundle: &str, requested_by: &str, client_id: &str| {
            runtime
                .launch(&AppOpenCommand {
                    machine: id,
                    generation: None,
                    bundle,
                    mode: OpenMode::DetachedWindow,
                    expect_generation: None,
                    wait_millis: 0,
                    requested_by,
                    client_id,
                    cancel: &CancelToken::new(),
                })
                .unwrap()
        };
        launch("com.apple.Safari", "codex", "client-a");
        launch("com.apple.Terminal", "claude", "client-b");
        assert_eq!(runtime.stop_host_window_requests_for_client("client-a"), 1);
        let records = runtime.host_window_records(id);
        let a = records
            .iter()
            .find(|record| record.client_id == "client-a")
            .expect("client a record");
        let b = records
            .iter()
            .find(|record| record.client_id == "client-b")
            .expect("client b record");
        assert_eq!(a.status, AppWindowRecordStatus::Cancelled);
        assert_eq!(b.status, AppWindowRecordStatus::Queued);
        let taken = runtime.take_host_window_requests(|_| Ok(None)).requests;
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].client_id, "client-b");
    }

    /// 撤销创建者不能撤掉其他客户端正在等待的共享请求。
    #[test]
    fn revoking_one_client_keeps_a_shared_request() {
        let (_temp, _channel, runtime) = fixture_runtime("host-window-revoke-shared");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        // A 先受理并立即返回（没有等待者），B 随后共享同一请求并等待。
        runtime
            .launch(&AppOpenCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.Safari",
                mode: OpenMode::DetachedWindow,
                expect_generation: None,
                wait_millis: 0,
                requested_by: "codex",
                client_id: "client-a",
                cancel: &CancelToken::new(),
            })
            .unwrap();
        let runtime = std::sync::Arc::new(runtime);
        let worker = {
            let runtime = runtime.clone();
            std::thread::spawn(move || {
                runtime
                    .launch(&AppOpenCommand {
                        machine: id,
                        generation: None,
                        bundle: "com.apple.Safari",
                        mode: OpenMode::DetachedWindow,
                        expect_generation: None,
                        wait_millis: 2_000,
                        requested_by: "claude",
                        client_id: "client-b",
                        cancel: &CancelToken::new(),
                    })
                    .unwrap()
            })
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let request_id = loop {
            if let Some(record) = runtime.host_window_records(id).first()
                && runtime.host_window_waiters_for_test(record.id) >= 1
            {
                break record.id;
            }
            assert!(Instant::now() < deadline, "B's wait did not register");
            std::thread::sleep(Duration::from_millis(1));
        };
        // 创建者是 A，但唯一等待者是 B；撤销 A 不得停掉共享请求。
        assert_eq!(runtime.stop_host_window_requests_for_client("client-a"), 0);
        assert_eq!(runtime.host_window_waiters_for_test(request_id), 1);
        let taken = runtime.take_host_window_requests(|_| Ok(None)).requests;
        assert_eq!(taken.len(), 1);
        runtime.report_host_window(taken[0].id, AppWindowOutcome::Presented);
        let outcome = worker.join().unwrap();
        assert_eq!(outcome.status, AppControlStatus::Presented);
    }

    /// 撤销单个客户端时，它自己的待重试请求同样结束（不会事后弹出）。
    #[test]
    fn revoking_a_client_clears_its_pending_retries() {
        let (_temp, _channel, runtime) = fixture_runtime("host-window-revoke-retry");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        runtime
            .launch(&AppOpenCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.Safari",
                mode: OpenMode::DetachedWindow,
                expect_generation: None,
                wait_millis: 0,
                requested_by: "codex",
                client_id: "client-a",
                cancel: &CancelToken::new(),
            })
            .unwrap();
        let first = runtime.take_host_window_requests(|_| {
            Err(ServiceError::new(
                ServiceErrorCode::Internal,
                "测试：仓储暂时不可读",
            ))
        });
        assert_eq!(first.retry_in_millis, Some(150));
        assert_eq!(runtime.stop_host_window_requests_for_client("client-a"), 1);
        let after = runtime.take_host_window_requests(|_| Ok(None));
        assert!(after.requests.is_empty());
        assert_eq!(after.retry_in_millis, None);
    }

    /// 会话结束后旧请求不能在交接点被当成当前窗口交给工作台。
    #[test]
    fn a_session_change_before_handoff_expires_the_request() {
        let (_temp, _channel, runtime) = fixture_runtime("host-window-session");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        runtime
            .launch(&AppOpenCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.Safari",
                mode: OpenMode::DetachedWindow,
                expect_generation: None,
                wait_millis: 0,
                requested_by: "codex",
                client_id: "codex",
                cancel: &CancelToken::new(),
            })
            .unwrap();
        // 重连会换代；旧窗口键属于上一代会话。
        runtime.reconnect(id, None).unwrap();
        assert!(
            runtime
                .take_host_window_requests(|_| Ok(None))
                .requests
                .is_empty()
        );
        let records = runtime.host_window_records(id);
        assert_eq!(records[0].status, AppWindowRecordStatus::Expired);
    }

    /// 过期请求不得在很久之后被工作台补开窗口。
    #[test]
    fn expired_requests_are_not_handed_to_the_workbench() {
        let (_temp, _channel, runtime) = fixture_runtime("host-window-expired");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        runtime
            .launch(&AppOpenCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.finder",
                mode: OpenMode::DetachedWindow,
                expect_generation: None,
                wait_millis: 0,
                requested_by: "codex",
                client_id: "codex",
                cancel: &CancelToken::new(),
            })
            .unwrap();
        runtime.force_host_window_expiry_for_test();
        assert!(
            runtime
                .take_host_window_requests(|_| Ok(None))
                .requests
                .is_empty()
        );
        let records = runtime.host_window_records(id);
        assert_eq!(records[0].status, AppWindowRecordStatus::Expired);
    }

    /// `attach` 在应用未运行时拒绝，且不触达适配器。
    #[test]
    fn attach_refuses_a_missing_app_without_launching() {
        let (_temp, channel, runtime) = fixture_runtime("host-window-attach-refused");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        let error = runtime
            .attach(&AppAttachCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.Safari",
                expect_generation: None,
                wait_millis: 0,
                requested_by: "codex",
                client_id: "codex",
                cancel: &CancelToken::new(),
            })
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::NotFound);
        assert!(
            runtime
                .take_host_window_requests(|_| Ok(None))
                .requests
                .is_empty()
        );
        assert_eq!(channel.launch_count(), 0);
    }

    /// 两个客户端同时启动同一应用：一次启动、一个窗口，两者拿到同一个键。
    #[test]
    fn concurrent_launches_start_once_and_share_one_window() {
        let (_temp, channel, runtime) = fixture_runtime("host-window-concurrent");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        let runtime = std::sync::Arc::new(runtime);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for label in ["codex", "claude"] {
            let runtime = runtime.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                runtime
                    .launch(&AppOpenCommand {
                        machine: id,
                        generation: None,
                        bundle: "com.apple.Safari",
                        mode: OpenMode::DetachedWindow,
                        expect_generation: None,
                        wait_millis: 0,
                        requested_by: label,
                        client_id: label,
                        cancel: &CancelToken::new(),
                    })
                    .unwrap()
            }));
        }
        let outcomes: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        assert_eq!(channel.launch_count(), 1, "并发激活只能启动一次");
        assert_eq!(outcomes[0].window, outcomes[1].window);
        assert_eq!(outcomes[0].snapshot.windows.len(), 1);
        // 同一窗口只排一条请求；两个调用都停在“已受理”。
        assert_eq!(
            runtime
                .take_host_window_requests(|_| Ok(None))
                .requests
                .len(),
            1
        );
        assert!(
            outcomes
                .iter()
                .all(|outcome| outcome.status == AppControlStatus::Accepted)
        );
    }

    /// 代次不匹配必须在打开计划之前拒绝，不能启动应用。
    #[test]
    fn a_stale_generation_never_reaches_the_adapter() {
        let (_temp, channel, runtime) = fixture_runtime("host-window-stale");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        let error = runtime
            .launch(&AppOpenCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.Safari",
                mode: OpenMode::DetachedWindow,
                expect_generation: Some(7),
                wait_millis: 0,
                requested_by: "codex",
                client_id: "codex",
                cancel: &CancelToken::new(),
            })
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::StaleGeneration);
        assert_eq!(channel.launch_count(), 0);
    }

    /// 最后一位等待者取消时必须撤回尚未交付的请求。
    #[test]
    fn cancelling_the_wait_withdraws_the_queued_request() {
        let (_temp, _channel, runtime) = fixture_runtime("host-window-cancel");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        let runtime = std::sync::Arc::new(runtime);
        let cancel = CancelToken::new();
        let worker = {
            let runtime = runtime.clone();
            let cancel = cancel.clone();
            std::thread::spawn(move || {
                runtime.launch(&AppOpenCommand {
                    machine: id,
                    generation: None,
                    bundle: "com.apple.Safari",
                    mode: OpenMode::DetachedWindow,
                    expect_generation: None,
                    wait_millis: 5_000,
                    requested_by: "codex",
                    client_id: "codex",
                    cancel: &cancel,
                })
            })
        };
        // 等到请求真的入队再取消，否则会测到“取消早于入队”的另一条分支。
        let deadline = Instant::now() + Duration::from_secs(5);
        while runtime.host_window_records(id).is_empty() {
            assert!(Instant::now() < deadline, "三秒内没有排队记录");
            std::thread::sleep(Duration::from_millis(1));
        }
        cancel.cancel();
        let error = worker.join().unwrap().unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::Cancelled);
        assert!(
            runtime
                .take_host_window_requests(|_| Ok(None))
                .requests
                .is_empty()
        );
        let records = runtime.host_window_records(id);
        assert_eq!(records[0].status, AppWindowRecordStatus::Cancelled);
    }

    /// 共享同一条请求的两个客户端：一个取消只清除自己的等待，另一个仍能得到展示。
    #[test]
    fn a_co_waiter_cancel_does_not_withdraw_the_shared_request() {
        let (_temp, _channel, runtime) = fixture_runtime("host-window-co-waiter");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        let runtime = std::sync::Arc::new(runtime);
        let first_cancel = CancelToken::new();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let first = {
            let runtime = runtime.clone();
            let barrier = barrier.clone();
            let cancel = first_cancel.clone();
            std::thread::spawn(move || {
                barrier.wait();
                runtime.launch(&AppOpenCommand {
                    machine: id,
                    generation: None,
                    bundle: "com.apple.Safari",
                    mode: OpenMode::DetachedWindow,
                    expect_generation: None,
                    wait_millis: 5_000,
                    requested_by: "codex",
                    client_id: "codex",
                    cancel: &cancel,
                })
            })
        };
        let second = {
            let runtime = runtime.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                runtime.launch(&AppOpenCommand {
                    machine: id,
                    generation: None,
                    bundle: "com.apple.Safari",
                    mode: OpenMode::DetachedWindow,
                    expect_generation: None,
                    wait_millis: 5_000,
                    requested_by: "claude",
                    client_id: "claude",
                    cancel: &CancelToken::new(),
                })
            })
        };
        // 等到两个等待者都登记在同一请求上，再取消第一个。
        let deadline = Instant::now() + Duration::from_secs(5);
        let request_id = loop {
            let records = runtime.host_window_records(id);
            if let Some(record) = records.first()
                && runtime.host_window_waiters_for_test(record.id) >= 2
            {
                break record.id;
            }
            assert!(Instant::now() < deadline, "两位等待者没有登记到同一请求");
            std::thread::sleep(Duration::from_millis(1));
        };
        first_cancel.cancel();
        let first_error = first.join().unwrap().unwrap_err();
        assert_eq!(first_error.code(), ServiceErrorCode::Cancelled);
        // 请求仍在队列里，第二个调用方继续等。
        assert_eq!(runtime.host_window_waiters_for_test(request_id), 1);
        let taken = runtime.take_host_window_requests(|_| Ok(None)).requests;
        assert_eq!(taken.len(), 1);
        runtime.report_host_window(taken[0].id, AppWindowOutcome::Presented);
        let presented = second.join().unwrap().unwrap();
        assert_eq!(presented.status, AppControlStatus::Presented);
    }

    /// 用户接管/全部撤销：排队中与已取走的请求都停止，已展示的窗口不动。
    #[test]
    fn stopping_control_work_cancels_queued_and_dispatching_requests() {
        let (_temp, _channel, runtime) = fixture_runtime("host-window-stop");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        for bundle in ["com.apple.Safari", "com.apple.Terminal"] {
            runtime
                .launch(&AppOpenCommand {
                    machine: id,
                    generation: None,
                    bundle,
                    mode: OpenMode::DetachedWindow,
                    expect_generation: None,
                    wait_millis: 0,
                    requested_by: "codex",
                    client_id: "codex",
                    cancel: &CancelToken::new(),
                })
                .unwrap();
        }
        // 工作台一次会把队列里可交付的请求全取走（这里是两条）。
        assert_eq!(
            runtime
                .take_host_window_requests(|_| Ok(None))
                .requests
                .len(),
            2
        );
        // 再来一条仍在排队中的请求，覆盖“排队 + 已取走”两种非终态。
        runtime
            .launch(&AppOpenCommand {
                machine: id,
                generation: None,
                bundle: "com.apple.finder",
                mode: OpenMode::DetachedWindow,
                expect_generation: None,
                wait_millis: 0,
                requested_by: "claude",
                client_id: "claude",
                cancel: &CancelToken::new(),
            })
            .unwrap();
        assert_eq!(runtime.stop_host_window_requests("测试接管"), 3);
        assert!(
            runtime
                .take_host_window_requests(|_| Ok(None))
                .requests
                .is_empty()
        );
        for record in runtime.host_window_records(id) {
            assert_eq!(record.status, AppWindowRecordStatus::Cancelled);
        }
    }

    /// `window_focus` 必须等宿主窗口确认；首帧前只能报告“已展示”。
    #[test]
    fn focus_requires_a_presented_host_window() {
        let (_temp, _channel, runtime) = fixture_runtime("host-window-focus");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        let opened = runtime
            .open(
                id,
                None,
                "com.apple.TextEdit".to_owned(),
                OpenMode::DetachedWindow,
            )
            .unwrap();
        let AppsOpenStep::Attach { key, .. } = opened.step else {
            panic!("期望附着独立窗口");
        };
        let runtime = std::sync::Arc::new(runtime);
        let error = runtime
            .focus_window(&AppWindowFocusCommand {
                machine: id,
                generation: None,
                key,
                expect_generation: None,
                wait_millis: 0,
                requested_by: "codex",
                client_id: "codex",
                cancel: &CancelToken::new(),
            })
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::OperationInProgress);
        assert!(runtime.snapshot(id, None).unwrap().focused.is_none());

        // 先结算第一条未处理的请求：否则下一步会取到它，而不是新调用排的请求。
        let stale = take_request_for(&runtime, key);
        runtime.report_host_window(stale.id, AppWindowOutcome::failed("测试：工作台未显示窗口"));

        // 工作台确认置前后仍未收到首帧：只能报“已展示”，不能声称已聚焦。
        let worker = {
            let runtime = runtime.clone();
            std::thread::spawn(move || {
                runtime.focus_window(&AppWindowFocusCommand {
                    machine: id,
                    generation: None,
                    key,
                    expect_generation: None,
                    wait_millis: 2_000,
                    requested_by: "codex",
                    client_id: "codex",
                    cancel: &CancelToken::new(),
                })
            })
        };
        let request = take_request_for(&runtime, key);
        assert_eq!(request.kind, AppWindowRequestKind::Focus);
        runtime.report_host_window(request.id, AppWindowOutcome::Focused);
        let outcome = worker.join().unwrap().unwrap();
        assert_eq!(outcome.status, AppControlStatus::Presented);
        assert!(runtime.snapshot(id, None).unwrap().focused.is_none());

        // 首帧到达后，同一窗口的聚焦才真正交接输入焦点。
        runtime.next_frame(id, None, key, 0, 100).unwrap();
        assert!(
            runtime
                .snapshot(id, None)
                .unwrap()
                .window(key)
                .is_some_and(|window| window.first_frame_seen)
        );
        let worker = {
            let runtime = runtime.clone();
            std::thread::spawn(move || {
                runtime.focus_window(&AppWindowFocusCommand {
                    machine: id,
                    generation: None,
                    key,
                    expect_generation: None,
                    wait_millis: 2_000,
                    requested_by: "codex",
                    client_id: "codex",
                    cancel: &CancelToken::new(),
                })
            })
        };
        let request = take_request_for(&runtime, key);
        runtime.report_host_window(request.id, AppWindowOutcome::Focused);
        let outcome = worker.join().unwrap().unwrap();
        assert_eq!(outcome.status, AppControlStatus::Focused);
        assert_eq!(runtime.snapshot(id, None).unwrap().focused, Some(key));
    }

    /// 宿主快捷方式与工作台磁贴同时打开同一应用：只启动一次、只有一个窗口。
    ///
    /// 两条入口走同一单飞键（机器 + bundle + 模式 + 代次），所以交错的确认与
    /// 点击不会变成两次启动。快捷方式仍必须先经用户确认。
    #[test]
    fn shortcut_and_tile_activation_share_one_launch() {
        let (temp, channel, runtime) = fixture_runtime("shortcut-tile-interleave");
        let id = machine();
        runtime.refresh(id, None).unwrap();
        runtime
            .add(
                id,
                None,
                GroupKind::DetachedWindow,
                vec!["com.apple.Safari".to_owned()],
            )
            .unwrap();
        let path = export_descriptor(&temp.0, id, "com.apple.Safari", "Safari");
        runtime.accept_handoff(&path).unwrap();
        let shortcut = runtime.take_pending_shortcut().unwrap();
        // 未确认的交接不能启动；确认后才与磁贴争同一个单飞。
        let refused = runtime
            .activate_shortcut(&shortcut, ShortcutDispatch::PendingUserConfirmation, None)
            .unwrap_err();
        assert_eq!(refused.code(), ServiceErrorCode::InvalidState);
        assert_eq!(channel.launch_count(), 0);

        let runtime = std::sync::Arc::new(runtime);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let shortcut_runtime = runtime.clone();
        let shortcut_barrier = barrier.clone();
        let shortcut = shortcut.clone();
        let from_shortcut = std::thread::spawn(move || {
            shortcut_barrier.wait();
            shortcut_runtime.activate_shortcut(&shortcut, ShortcutDispatch::Confirmed, None)
        });
        let tile_runtime = runtime.clone();
        let tile_barrier = barrier.clone();
        let from_tile = std::thread::spawn(move || {
            tile_barrier.wait();
            tile_runtime.open(
                id,
                None,
                "com.apple.Safari".to_owned(),
                OpenMode::DetachedWindow,
            )
        });
        let shortcut = from_shortcut.join().unwrap().unwrap();
        let tile = from_tile.join().unwrap().unwrap();
        assert_eq!(channel.launch_count(), 1, "快捷方式与磁贴只能启动一次");
        assert_eq!(shortcut.snapshot.windows.len(), 1);
        assert_eq!(tile.snapshot.windows.len(), 1);
        // 这两条入口都已在工作台主线程里，窗口由视图直接创建/置前，所以不需要
        // 再排一条跨线程的宿主窗口请求（那是 MCP/CLI 才需要的通道）。
        assert!(
            runtime
                .take_host_window_requests(|_| Ok(None))
                .requests
                .is_empty()
        );
    }
}
