// @author kongweiguang
#![allow(unsafe_code)]

//! Constrained Windows Shell Link export and Kerminal link handoff.
//!
//! The only unsafe code in TaoVM is confined to this module and exists because
//! the Shell Link COM interfaces and `ShellExecuteW` are `unsafe fn` in the
//! `windows` crate. The module deliberately exposes no general COM or shell
//! surface:
//!
//! * a link is created only after an explicit user click in the workbench;
//! * the destination comes from a folder picker, must already exist and must not
//!   be the user's Desktop;
//! * the target is the current product executable, not a command interpreter;
//! * the only argument is `--open-shortcut "<validated descriptor path>"`;
//! * an existing `.lnk` is never overwritten (save to a unique temporary name,
//!   then hard-link with create semantics);
//! * no registry write, file association, script or shell invocation exists.
//!
//! The Kerminal handoff below is similarly narrow: it accepts only the
//! application-validated `KerminalSshLink` type and passes its exact text to the
//! system default handler through `ShellExecuteW` as `lpFile`, with no custom
//! verb, parameters, working directory or command interpreter. It runs only
//! after an explicit workbench click and reports failure honestly so the user can
//! copy the standard SSH command instead.
//!
//! The descriptor itself is re-read through `AppsRuntime::read_shortcut`, so a
//! moved or edited descriptor invalidates the link at creation time and later at
//! activation time.

use std::sync::Arc;
use std::sync::atomic::{AtomicIsize, Ordering};

use taovm_application::app_shortcuts::{
    HostShortcut, HostShortcutLinkCallback, HostShortcutLinkExporter, HostShortcutLinkOutcome,
};
use taovm_application::{KerminalLinkOpener, KerminalSshLink, ServiceError};

/// Desktop entry implementation of the Shell Link port.
pub struct PlatformShortcutLinkExporter {
    /// Main-window HWND captured after the workbench opens. The dialog must be
    /// owned so it cannot fall behind the main window; zero means no owner is
    /// available and the export fails closed.
    owner: Arc<AtomicIsize>,
}

impl PlatformShortcutLinkExporter {
    /// Construct the platform exporter with the shared owner-window slot. The
    /// desktop entry fills it after the main window exists; no COM apartment is
    /// opened until the user explicitly requests an export.
    pub fn new(owner: Arc<AtomicIsize>) -> Self {
        Self { owner }
    }
}

impl HostShortcutLinkExporter for PlatformShortcutLinkExporter {
    /// Export one `.lnk` after a user-confirmed directory choice.
    fn export_link(
        &self,
        shortcut: &HostShortcut,
        data_root: &str,
        descriptor_path: &str,
    ) -> Result<HostShortcutLinkOutcome, ServiceError> {
        let owner = self.owner.load(Ordering::SeqCst);
        #[cfg(windows)]
        {
            if owner == 0 {
                return Err(ServiceError::new(
                    taovm_application::ServiceErrorCode::InvalidState,
                    "主窗口句柄尚未注册，拒绝无 owner 的目录选择器",
                )
                .with_hint("等主窗口完成创建后再导出"));
            }
            windows_impl::export(shortcut, data_root, descriptor_path, owner)
        }
        #[cfg(not(windows))]
        {
            let _ = (shortcut, data_root, descriptor_path, owner);
            Ok(HostShortcutLinkOutcome::Unsupported {
                reason: "Windows .lnk 仅在 Windows 宿主上创建".to_owned(),
            })
        }
    }

    /// Start the modal export on a dedicated worker and return immediately.
    /// The worker may block in the STA Shell dialog; the UI callback is invoked
    /// exactly once when the dialog closes or the platform fails.
    fn export_link_async(
        &self,
        shortcut: &HostShortcut,
        data_root: &str,
        descriptor_path: &str,
        callback: HostShortcutLinkCallback,
    ) -> Result<(), ServiceError> {
        let owner = self.owner.clone();
        let shortcut = shortcut.clone();
        let data_root = data_root.to_owned();
        let descriptor_path = descriptor_path.to_owned();
        std::thread::Builder::new()
            .name("taovm-shell-link-request".to_owned())
            .spawn(move || {
                let exporter = PlatformShortcutLinkExporter::new(owner);
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    exporter.export_link(&shortcut, &data_root, &descriptor_path)
                }))
                .unwrap_or_else(|_| {
                    Err(ServiceError::new(
                        taovm_application::ServiceErrorCode::Internal,
                        "Windows 快捷方式创建异常终止；描述文件已保留",
                    ))
                });
                callback(result);
            })
            .map_err(|error| {
                ServiceError::new(
                    taovm_application::ServiceErrorCode::Internal,
                    format!("无法创建 Windows 快捷方式工作线程：{error}"),
                )
            })?;
        Ok(())
    }
}

/// Desktop entry implementation of the Kerminal handoff port.
///
/// Why it shares the reviewed Windows platform module: the workspace permits
/// `unsafe` only in this file, and `ShellExecuteW` is the narrow OS API that
/// invokes the registered `kerminal://` handler without a shell command string.
/// Construction does no I/O and creates no process; only an explicit connection
/// page click reaches the port with an application-validated link.
pub struct PlatformKerminalLinkOpener;

impl PlatformKerminalLinkOpener {
    /// Construct the stateless opener without checking installation, touching the
    /// registry or opening any handler; all work happens on the explicit click.
    pub fn new() -> Self {
        Self
    }
}

impl Default for PlatformKerminalLinkOpener {
    /// Convenience constructor with the same no-side-effect behavior.
    fn default() -> Self {
        Self::new()
    }
}

impl KerminalLinkOpener for PlatformKerminalLinkOpener {
    /// Hand one strictly validated link to the OS default handler. `Ok(())` means
    /// only that the system accepted the request; it never means Kerminal is
    /// installed, opened, authenticated or connected. Non-Windows hosts fail
    /// explicitly so the UI keeps the copy-command fallback available.
    fn open_kerminal_ssh(&self, link: &KerminalSshLink) -> Result<(), ServiceError> {
        #[cfg(windows)]
        {
            windows_impl::open_kerminal_link(link.as_str())
        }
        #[cfg(not(windows))]
        {
            let _ = link;
            Err(ServiceError::new(
                taovm_application::ServiceErrorCode::KerminalOpenFailed,
                "当前宿主尚未接入 Kerminal 链接打开",
            )
            .with_hint("请复制连接页的标准 SSH 命令手动连接；TaoVM 不会退回启动终端或执行命令"))
        }
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::is_windows_reparse;
    use std::ffi::c_void;
    use std::fs::{self, OpenOptions};
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;
    use uuid::Uuid;

    use taovm_application::app_shortcuts::{HostShortcut, HostShortcutLinkOutcome};
    use taovm_application::{ServiceError, ServiceErrorCode};
    use taovm_manager::apps::ShortcutStore;
    use windows::Win32::Foundation::{
        ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, HWND, RPC_E_CHANGED_MODE,
    };
    use windows::Win32::Storage::FileSystem::{MOVE_FILE_FLAGS, MoveFileExW};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoTaskMemFree, CoUninitialize, IPersistFile,
    };
    use windows::Win32::UI::Shell::{
        FILEOPENDIALOGOPTIONS, FOLDERID_Desktop, FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR,
        FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, FileOpenDialog, IFileOpenDialog, IShellLinkW,
        KF_FLAG_DEFAULT, SHGetKnownFolderPath, SIGDN_FILESYSPATH, ShellLink,
    };
    use windows::core::{HRESULT, HSTRING, Interface};

    /// HRESULT_FROM_WIN32(ERROR_CANCELLED). `IFileDialog::Show` reports a user
    /// cancel as an error, which is a normal outcome rather than a failure.
    const HRESULT_CANCELLED: HRESULT = HRESULT(0x8007_04C7_u32 as i32);

    /// COM apartment guard. A successful `CoInitializeEx` (including S_FALSE) must
    /// be balanced. `RPC_E_CHANGED_MODE` is refused: an MTA thread cannot safely
    /// own an apartment-threaded Shell dialog, so the worker must start fresh STA.
    struct ComApartment {
        owns_initialization: bool,
    }

    impl ComApartment {
        fn init() -> Result<Self, ServiceError> {
            // SAFETY: no reserved pointer and no borrowed state; success (including
            // S_FALSE) is balanced by Drop, and a changed mode is refused below.
            let result = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
            if result.is_ok() {
                Ok(Self {
                    owns_initialization: true,
                })
            } else if result == RPC_E_CHANGED_MODE {
                // Fail closed. Creating an apartment-threaded Shell dialog on an
                // MTA thread has undefined ordering; the caller must run this on
                // the dedicated STA worker.
                Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    "当前线程已初始化为其他 COM 单元，无法安全创建 Shell 目录选择器",
                )
                .with_hint("目录选择器必须在专用 STA 线程运行"))
            } else {
                Err(storage_error(format!(
                    "无法初始化 Windows Shell Link 所需的 COM 单元：{}",
                    result.0
                )))
            }
        }
    }

    impl Drop for ComApartment {
        fn drop(&mut self) {
            if self.owns_initialization {
                // SAFETY: this guard owns exactly one successful CoInitializeEx.
                unsafe { CoUninitialize() };
            }
        }
    }

    #[cfg(test)]
    pub(super) fn init_apartment_for_test() -> Result<(), ServiceError> {
        let _ = ComApartment::init()?;
        Ok(())
    }

    /// Run one Shell Link task on a dedicated STA thread.
    ///
    /// The synchronous `recv`/`join` here is intentional and must only run on the
    /// dedicated export worker created by `PlatformShortcutLinkExporter::export_link_async`.
    /// UI/GPUI executor threads must use the async callback path instead. COM
    /// Shell dialogs need an STA with an owner window and must not inherit an
    /// executor thread's apartment. No process is created.
    fn run_in_sta<T, F>(task: F) -> Result<T, ServiceError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, ServiceError> + Send + 'static,
    {
        let (sender, receiver) = mpsc::sync_channel(1);
        let worker = std::thread::Builder::new()
            .name("taovm-shell-link".to_owned())
            .spawn(move || {
                let result = match ComApartment::init() {
                    Ok(_com) => task(),
                    Err(error) => Err(error),
                };
                let _ = sender.send(result);
            })
            .map_err(|error| storage_error(format!("无法创建 Shell Link 工作线程：{error}")))?;
        let result = receiver.recv().map_err(|_| {
            ServiceError::new(
                ServiceErrorCode::Internal,
                "Shell Link 工作线程异常终止，未确认写入结果",
            )
        });
        let _ = worker.join();
        result?
    }

    /// Entry point used by the desktop backend after the export button click.
    pub(super) fn export(
        shortcut: &HostShortcut,
        data_root: &str,
        descriptor_path: &str,
        owner: isize,
    ) -> Result<HostShortcutLinkOutcome, ServiceError> {
        let shortcut = shortcut.clone();
        let root = PathBuf::from(data_root);
        let descriptor = PathBuf::from(descriptor_path);
        run_in_sta(move || {
            let descriptor_text = descriptor
                .to_str()
                .ok_or_else(|| invalid_request("快捷方式描述文件路径不是有效 Unicode 文本"))?;
            let descriptor = validate_descriptor(&shortcut, &root, descriptor_text)?;
            let target = product_executable()?;
            let Some(directory) = pick_directory(owner)? else {
                return Ok(HostShortcutLinkOutcome::Canceled);
            };
            let desktop = known_desktop()?;
            let path = create_link_in_directory_with_desktop(
                &directory,
                &root,
                &shortcut,
                &descriptor,
                &target,
                Some(&desktop),
            )?;
            Ok(HostShortcutLinkOutcome::Created {
                path: path.display().to_string(),
            })
        })
    }

    /// Resolve the current product executable. The Shell Link never targets a
    /// command interpreter or an arbitrary path from the UI.
    fn product_executable() -> Result<PathBuf, ServiceError> {
        let executable = std::env::current_exe()
            .map_err(|error| storage_error(format!("无法确定 TaoVM 可执行文件路径：{error}")))?;
        validate_target(&executable)?;
        Ok(executable)
    }

    /// The target must be an absolute, existing `.exe`. This rejects a relative
    /// name, a directory, a script and a missing file before any COM object is
    /// created.
    fn validate_target(target: &Path) -> Result<(), ServiceError> {
        if !target.is_absolute() || !target.is_file() {
            return Err(invalid_request(
                "快捷方式目标必须是已存在的产品绝对可执行文件",
            ));
        }
        if !target
            .extension()
            .and_then(|value| value.to_str())
            .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
        {
            return Err(invalid_request("快捷方式目标必须是 .exe，不能是脚本或命令"));
        }
        Ok(())
    }

    /// Re-read the descriptor with the same ownership + parser rule the cold start
    /// and the second-launch hand-off use (`ShortcutStore::read_owned_in`). A link
    /// is not created for a missing, moved, malformed or mismatched file, nor for a
    /// file that does not sit directly in `<root>/shortcuts`.
    pub(super) fn validate_descriptor(
        shortcut: &HostShortcut,
        data_root: &Path,
        descriptor_path: &str,
    ) -> Result<PathBuf, ServiceError> {
        let descriptor = Path::new(descriptor_path);
        if !descriptor.is_absolute() {
            return Err(invalid_request("快捷方式描述文件必须是绝对路径"));
        }
        if !data_root.is_absolute() {
            return Err(invalid_request("快捷方式必须绑定一个绝对数据根"));
        }
        // One rule for every stage: ownership (inside `<root>/shortcuts`, no links)
        // and the strict schema are decided by the manager, not duplicated here.
        let parsed = ShortcutStore::read_owned_in(data_root, descriptor)?;
        if parsed != *shortcut {
            return Err(invalid_request(
                "快捷方式描述文件与当前导出目标不一致，未创建 .lnk",
            ));
        }
        Ok(descriptor.to_path_buf())
    }

    /// The only arguments a link may carry: the data root the user exported from
    /// and the descriptor inside it, both quoted.
    ///
    /// Why the root is written into the link: without it a double-click starts the
    /// product with the *default* profile, which does not contain this machine, so
    /// the confirmation banner could never resolve the shortcut. Pinning the root
    /// also means one exported link can only ever reach that one profile. Quote and
    /// control characters are refused so the value cannot escape into a second
    /// argument or a shell fragment. A root ending in a path separator is refused
    /// too: `"C:\"` would have its closing quote escaped by the trailing backslash
    /// and turn one argument into a broken command line.
    pub(super) fn link_arguments(root: &Path, descriptor: &Path) -> Result<String, ServiceError> {
        let root = root
            .to_str()
            .ok_or_else(|| invalid_request("数据根不是有效 UTF-16/Unicode 文本"))?;
        let path = descriptor
            .to_str()
            .ok_or_else(|| invalid_request("快捷方式描述文件路径不是有效 UTF-16/Unicode 文本"))?;
        if root.contains('"') || root.chars().any(char::is_control) {
            return Err(invalid_request("数据根路径包含引号或控制字符，拒绝创建"));
        }
        if path.contains('"') || path.chars().any(char::is_control) {
            return Err(invalid_request(
                "快捷方式描述文件路径包含引号或控制字符，拒绝创建",
            ));
        }
        if root.ends_with('\\') || root.ends_with('/') {
            return Err(
                invalid_request("数据根不能以路径分隔符结尾，未创建快捷方式")
                    .with_hint("把数据根放在一个具名目录下（而不是磁盘根）后再导出"),
            );
        }
        Ok(format!("--data-dir \"{root}\" --open-shortcut \"{path}\""))
    }

    /// Ask the user for one existing directory. The picker has no default path
    /// from the UI, no free-form text, no file creation and no shell execution.
    fn pick_directory(owner: isize) -> Result<Option<PathBuf>, ServiceError> {
        if owner == 0 {
            return Err(invalid_request(
                "没有可用的主窗口句柄，拒绝创建无 owner 的目录选择器",
            ));
        }
        // SAFETY: the CoCreateInstance call uses a documented in-process Shell
        // class with a null outer unknown and no borrowed pointers.
        let dialog: IFileOpenDialog = unsafe {
            CoCreateInstance(
                &FileOpenDialog,
                None::<&windows::core::IUnknown>,
                CLSCTX_INPROC_SERVER,
            )
        }
        .map_err(|error| shell_error("无法创建目录选择器", error))?;
        let options = unsafe { dialog.GetOptions() }
            .map_err(|error| shell_error("无法读取目录选择器选项", error))?;
        let options = FILEOPENDIALOGOPTIONS(
            options.0
                | FOS_PICKFOLDERS.0
                | FOS_FORCEFILESYSTEM.0
                | FOS_PATHMUSTEXIST.0
                | FOS_NOCHANGEDIR.0,
        );
        unsafe { dialog.SetOptions(options) }
            .map_err(|error| shell_error("无法设置目录选择器选项", error))?;
        let title = HSTRING::from("选择 TaoVM 快捷方式导出目录");
        unsafe { dialog.SetTitle(&title) }
            .map_err(|error| shell_error("无法设置目录选择器标题", error))?;
        // SAFETY: owner is a live main-window HWND captured on the UI thread; the
        // dialog is shown modally on this dedicated STA thread.
        match unsafe { dialog.Show(Some(HWND(owner as *mut c_void))) } {
            Ok(()) => {}
            Err(error) if error.code() == HRESULT_CANCELLED => return Ok(None),
            Err(error) => return Err(shell_error("目录选择器失败", error)),
        }
        // SAFETY: the dialog is a live in-process COM object owned by this STA
        // thread; GetResult returns a referenced shell item and GetDisplayName
        // returns a CoTaskMem string that is freed exactly once below.
        let item = unsafe { dialog.GetResult() }
            .map_err(|error| shell_error("无法读取所选目录", error))?;
        let raw = unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) }
            .map_err(|error| shell_error("无法读取所选目录路径", error))?;
        let text = unsafe { raw.to_string() }
            .map_err(|error| invalid_request(format!("所选目录路径无法解析：{error}")));
        // SAFETY: GetDisplayName returned one CoTaskMem allocation; it is freed
        // exactly once here, whether or not UTF-16 conversion succeeded.
        unsafe { CoTaskMemFree(Some(raw.0 as *const c_void)) };
        let text = text?;
        let directory = PathBuf::from(text);
        validate_export_directory(&directory, Some(&known_desktop()?))?;
        Ok(Some(directory))
    }

    /// Resolve the known Desktop folder. Failing closed is intentional: if the
    /// product cannot prove the selected directory is not the Desktop, it should
    /// not create a shortcut there.
    fn known_desktop() -> Result<PathBuf, ServiceError> {
        // SAFETY: known-folder lookup with no token and no borrowed output; the
        // returned PWSTR is freed exactly once below.
        let raw = unsafe { SHGetKnownFolderPath(&FOLDERID_Desktop, KF_FLAG_DEFAULT, None) }
            .map_err(|error| shell_error("无法定位用户桌面目录", error))?;
        let text = unsafe { raw.to_string() }
            .map_err(|error| storage_error(format!("无法解析用户桌面路径：{error}")));
        // SAFETY: SHGetKnownFolderPath transfers a CoTaskMem-allocated string.
        unsafe { CoTaskMemFree(Some(raw.0 as *const c_void)) };
        Ok(PathBuf::from(text?))
    }

    /// Validate the confirmed directory. The Desktop root is refused even when
    /// the user selected it; existing files and links are handled by the caller.
    pub(super) fn validate_export_directory(
        directory: &Path,
        desktop: Option<&Path>,
    ) -> Result<(), ServiceError> {
        let metadata = fs::symlink_metadata(directory).map_err(|error| {
            storage_error(format!(
                "无法检查快捷方式导出目录 `{}`：{error}",
                directory.display()
            ))
        })?;
        if metadata.file_type().is_symlink() || is_windows_reparse(&metadata) {
            return Err(invalid_request(
                "快捷方式导出目录是链接或重解析点，拒绝写入",
            ));
        }
        if !metadata.is_dir() {
            return Err(invalid_request("快捷方式导出目标不是目录"));
        }
        let canonical = fs::canonicalize(directory).map_err(|error| {
            storage_error(format!(
                "无法规范化快捷方式导出目录 `{}`：{error}",
                directory.display()
            ))
        })?;
        if let Some(desktop) = desktop {
            // Fail closed: if the known Desktop path cannot be normalized, the
            // export must not assume the selected directory is safe.
            let desktop = fs::canonicalize(desktop).map_err(|error| {
                storage_error(format!(
                    "无法规范化用户桌面目录 `{}`：{error}",
                    desktop.display()
                ))
            })?;
            if canonical == desktop || canonical.starts_with(&desktop) {
                return Err(invalid_request("不允许把快捷方式写入用户桌面或其子目录"));
            }
        }
        Ok(())
    }

    /// Create the Shell Link in a testable directory with create-new semantics.
    /// This function is `pub(super)` so tests can use a temporary root; the UI
    /// cannot choose the directory.
    #[cfg(test)]
    pub(super) fn create_link_in_directory(
        directory: &Path,
        data_root: &Path,
        shortcut: &HostShortcut,
        descriptor: &Path,
        target: &Path,
    ) -> Result<PathBuf, ServiceError> {
        let directory = directory.to_path_buf();
        let data_root = data_root.to_path_buf();
        let shortcut = shortcut.clone();
        let descriptor = descriptor.to_path_buf();
        let target = target.to_path_buf();
        run_in_sta(move || {
            let desktop = known_desktop()?;
            create_link_in_directory_with_desktop(
                &directory,
                &data_root,
                &shortcut,
                &descriptor,
                &target,
                Some(&desktop),
            )
        })
    }

    /// Shared implementation with an injectable desktop path for the regression
    /// test that proves the Desktop is refused.
    fn create_link_in_directory_with_desktop(
        directory: &Path,
        data_root: &Path,
        shortcut: &HostShortcut,
        descriptor: &Path,
        target: &Path,
        desktop: Option<&Path>,
    ) -> Result<PathBuf, ServiceError> {
        validate_export_directory(directory, desktop)?;
        let descriptor_text = descriptor
            .to_str()
            .ok_or_else(|| invalid_request("快捷方式描述文件路径不是有效 Unicode 文本"))?;
        let descriptor = validate_descriptor(shortcut, data_root, descriptor_text)?;
        validate_target(target)?;
        let directory = fs::canonicalize(directory).map_err(|error| {
            storage_error(format!(
                "无法规范化快捷方式导出目录 `{}`：{error}",
                directory.display()
            ))
        })?;

        let link_path = directory.join(format!("{}.lnk", shortcut.file_stem()));
        match fs::symlink_metadata(&link_path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || is_windows_reparse(&metadata) {
                    return Err(invalid_request(
                        "同名快捷方式路径是链接或重解析点，拒绝覆盖",
                    ));
                }
                return Err(ServiceError::new(
                    ServiceErrorCode::InvalidState,
                    format!("快捷方式 `{}` 已存在，未覆盖", link_path.display()),
                )
                .with_hint("删除或移动原快捷方式后再导出"));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(storage_error(format!(
                    "无法检查快捷方式 `{}`：{error}",
                    link_path.display()
                )));
            }
        }

        let temporary = directory.join(format!(
            ".{}.{}.tmp",
            shortcut.file_stem(),
            Uuid::new_v4().simple()
        ));
        // Reserve the temporary name atomically before COM can write it. This
        // rejects an existing file/link at the chosen name; `create_new` is the
        // only creation primitive used here.
        let reservation = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|error| {
                storage_error(format!(
                    "无法预留快捷方式临时文件 `{}`：{error}",
                    temporary.display()
                ))
            })?;
        drop(reservation);
        let arguments = link_arguments(data_root, &descriptor)?;
        let working_directory = target
            .parent()
            .ok_or_else(|| invalid_request("产品可执行文件没有可用的父目录"))?;
        let before_save = fs::symlink_metadata(&temporary).map_err(|error| {
            storage_error(format!(
                "无法检查快捷方式临时文件 `{}`：{error}",
                temporary.display()
            ))
        })?;
        if before_save.file_type().is_symlink()
            || is_windows_reparse(&before_save)
            || !before_save.is_file()
        {
            let _ = fs::remove_file(&temporary);
            return Err(invalid_request(
                "快捷方式临时路径在写入前被替换为链接或非普通文件",
            ));
        }
        write_shell_link(
            &temporary,
            target,
            &arguments,
            working_directory,
            "TaoVM 应用快捷方式",
        )
        .inspect_err(|_| {
            // A failed COM save may leave a partial temporary file; remove only
            // this call's unique name and leave every existing user file alone.
            let _ = fs::remove_file(&temporary);
        })?;

        // Do not publish a path that was replaced by a link after the save. A
        // fully race-free path-based COM save is impossible in a directory that
        // another principal can write; the owner-confirmed directory is the
        // trust boundary, and publication below still never replaces a target.
        let metadata = fs::symlink_metadata(&temporary).map_err(|error| {
            storage_error(format!(
                "无法检查快捷方式临时文件 `{}`：{error}",
                temporary.display()
            ))
        })?;
        if metadata.file_type().is_symlink() || is_windows_reparse(&metadata) || !metadata.is_file()
        {
            let _ = fs::remove_file(&temporary);
            return Err(invalid_request(
                "快捷方式临时路径被替换为链接或非普通文件，拒绝发布",
            ));
        }

        publish_link(&temporary, &link_path)?;
        Ok(link_path)
    }

    /// Publish the temporary link without replacing an existing file.
    ///
    /// Hard links are preferred because the kernel guarantees create-if-absent.
    /// FAT32/exFAT and some network shares do not support them, so the fallback
    /// is `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING`; that is a
    /// same-directory rename that fails if the destination appeared.
    fn publish_link(temporary: &Path, final_path: &Path) -> Result<(), ServiceError> {
        match fs::hard_link(temporary, final_path) {
            Ok(()) => {
                let _ = fs::remove_file(temporary);
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(temporary);
                Err(no_overwrite(final_path))
            }
            Err(_hard_error) => publish_via_rename_only(temporary, final_path),
        }
    }

    /// Fallback for filesystems without hard links. The rename never replaces a
    /// destination because `MOVEFILE_REPLACE_EXISTING` is omitted.
    pub(super) fn publish_via_rename_only(
        temporary: &Path,
        final_path: &Path,
    ) -> Result<(), ServiceError> {
        let (Some(temporary_text), Some(final_text)) = (temporary.to_str(), final_path.to_str())
        else {
            let _ = fs::remove_file(temporary);
            return Err(invalid_request(
                "快捷方式临时或最终路径不是有效 Unicode 文本",
            ));
        };
        let temporary_string = HSTRING::from(temporary_text);
        let final_string = HSTRING::from(final_text);
        // SAFETY: both paths are absolute strings in the same confirmed
        // directory. Flags deliberately omit MOVEFILE_REPLACE_EXISTING, so an
        // existing destination is never replaced.
        match unsafe { MoveFileExW(&temporary_string, &final_string, MOVE_FILE_FLAGS(0)) } {
            Ok(()) => Ok(()),
            Err(move_error) => {
                let _ = fs::remove_file(temporary);
                let code = move_error.code();
                if code == HRESULT::from_win32(ERROR_ALREADY_EXISTS.0)
                    || code == HRESULT::from_win32(ERROR_FILE_EXISTS.0)
                {
                    Err(no_overwrite(final_path))
                } else {
                    Err(storage_error(format!(
                        "无法发布快捷方式 `{}`：rename 失败（{move_error}）",
                        final_path.display()
                    )))
                }
            }
        }
    }

    fn no_overwrite(path: &Path) -> ServiceError {
        ServiceError::new(
            ServiceErrorCode::InvalidState,
            format!("快捷方式 `{}` 已存在，未覆盖", path.display()),
        )
        .with_hint("删除或移动原快捷方式后再导出")
    }

    /// Write a Shell Link to a temporary name using IShellLinkW + IPersistFile.
    /// The target, working directory and single argument are all absolute and
    /// validated before this point. Icon index zero refers to the bundled group.
    fn write_shell_link(
        path: &Path,
        target: &Path,
        arguments: &str,
        working_directory: &Path,
        description: &str,
    ) -> Result<(), ServiceError> {
        let path_text = path
            .to_str()
            .ok_or_else(|| invalid_request("快捷方式临时路径不是有效 Unicode 文本"))?;
        let target_text = target
            .to_str()
            .ok_or_else(|| invalid_request("产品可执行文件路径不是有效 Unicode 文本"))?;
        let working_text = working_directory
            .to_str()
            .ok_or_else(|| invalid_request("快捷方式工作目录不是有效 Unicode 文本"))?;
        // SAFETY: documented in-process Shell Link class, null outer unknown and
        // no borrowed pointers. The COM apartment is initialized by the caller.
        let link: IShellLinkW = unsafe {
            CoCreateInstance(
                &ShellLink,
                None::<&windows::core::IUnknown>,
                CLSCTX_INPROC_SERVER,
            )
        }
        .map_err(|error| shell_error("无法创建 Shell Link 对象", error))?;
        let target_string = HSTRING::from(target_text);
        let arguments_string = HSTRING::from(arguments);
        let working_string = HSTRING::from(working_text);
        let description_string = HSTRING::from(description);
        // SAFETY: the link object is live and each setter receives a
        // null-terminated HSTRING that outlives this call; all strings were
        // validated as absolute and free of quote/control characters.
        unsafe {
            link.SetPath(&target_string)
                .map_err(|error| shell_error("无法设置快捷方式目标", error))?;
            link.SetIconLocation(&target_string, 0)
                .map_err(|error| shell_error("无法设置快捷方式图标", error))?;
            link.SetArguments(&arguments_string)
                .map_err(|error| shell_error("无法设置快捷方式参数", error))?;
            link.SetWorkingDirectory(&working_string)
                .map_err(|error| shell_error("无法设置快捷方式工作目录", error))?;
            link.SetDescription(&description_string)
                .map_err(|error| shell_error("无法设置快捷方式说明", error))?;
        }
        let persist: IPersistFile = link
            .cast()
            .map_err(|error| shell_error("无法获取快捷方式持久化接口", error))?;
        let path_string = HSTRING::from(path_text);
        // SAFETY: IPersistFile::Save writes the link object to the validated
        // absolute temporary path; the final create-new publication happens only
        // after this succeeds.
        unsafe { persist.Save(&path_string, true) }
            .map_err(|error| shell_error("无法写入快捷方式", error))
    }

    /// Read one link for regression tests. It uses the same Shell Link API as
    /// production and never launches the target.
    #[cfg(test)]
    pub(super) fn read_link(path: &Path) -> Result<(PathBuf, String, PathBuf), ServiceError> {
        let path = path.to_path_buf();
        run_in_sta(move || read_link_inner(&path))
    }

    #[cfg(test)]
    fn read_link_inner(path: &Path) -> Result<(PathBuf, String, PathBuf), ServiceError> {
        let path_text = path
            .to_str()
            .ok_or_else(|| invalid_request("快捷方式路径不是有效 Unicode 文本"))?;
        // SAFETY: documented in-process class with a null outer unknown; the
        // caller owns a COM apartment.
        let link: IShellLinkW = unsafe {
            CoCreateInstance(
                &ShellLink,
                None::<&windows::core::IUnknown>,
                CLSCTX_INPROC_SERVER,
            )
        }
        .map_err(|error| shell_error("无法读取 Shell Link 对象", error))?;
        let persist: IPersistFile = link
            .cast()
            .map_err(|error| shell_error("无法获取快捷方式读取接口", error))?;
        let path_string = HSTRING::from(path_text);
        // SAFETY: read-only load of the link file into the in-process Shell Link
        // object; the path is a valid null-terminated HSTRING owned by this call.
        unsafe { persist.Load(&path_string, windows::Win32::System::Com::STGM_READ) }
            .map_err(|error| shell_error("无法加载快捷方式", error))?;
        let mut target = [0u16; 32_768];
        let mut arguments = [0u16; 32_768];
        let mut working = [0u16; 32_768];
        // SAFETY: all three calls only read from the loaded object into distinct
        // fixed-size UTF-16 buffers; `GetPath` receives a null find-data pointer
        // because no filesystem attributes are requested.
        unsafe {
            link.GetPath(
                &mut target,
                std::ptr::null_mut::<windows::Win32::Storage::FileSystem::WIN32_FIND_DATAW>(),
                0,
            )
            .map_err(|error| shell_error("无法读取快捷方式目标", error))?;
            link.GetArguments(&mut arguments)
                .map_err(|error| shell_error("无法读取快捷方式参数", error))?;
            link.GetWorkingDirectory(&mut working)
                .map_err(|error| shell_error("无法读取快捷方式工作目录", error))?;
        }
        Ok((
            PathBuf::from(width_to_string(&target)),
            width_to_string(&arguments),
            PathBuf::from(width_to_string(&working)),
        ))
    }

    #[cfg(test)]
    fn width_to_string(buffer: &[u16]) -> String {
        let length = buffer
            .iter()
            .position(|value| *value == 0)
            .unwrap_or(buffer.len());
        String::from_utf16_lossy(&buffer[..length])
    }

    /// 把已校验的 `kerminal://ssh` 链接交给系统默认处理程序。
    ///
    /// 为什么另起 STA 工作线程：`ShellExecuteW` 属 Windows Shell API，在专用
    /// STA 线程调用可避免继承 GPUI 后台线程未知的 COM 单元状态；调用方在后台
    /// 执行器等待，界面不被阻塞。这里不调用命令行解释器、不拼接参数、不传工作
    /// 目录，`lpFile` 只接收应用层严格校验后的链接文本；verb 留空使用系统默认
    /// open 动作。`ShellExecuteW` 返回值大于 32 只代表系统受理了打开请求，
    /// 不代表 Kerminal 已启动、认证或建立 SSH 会话；失败时返回稳定错误供界面
    /// 提示复制标准 SSH 命令回退。系统 Shell 分发阶段本身不可取消，因此只在
    /// 独立工作线程中执行，不在 UI 线程调用。
    pub(super) fn open_kerminal_link(link: &str) -> Result<(), ServiceError> {
        // 类型边界已经保证链接只含 kerminal://ssh?host&port&user；这里再做一次
        // 防御性复核，确保平台模块永远不会把任意 scheme/action 交给系统处理器。
        let expected_prefix = link
            .strip_prefix(taovm_application::KERMINAL_SSH_URL)
            .is_some_and(|rest| rest.starts_with('?'));
        if !expected_prefix
            || link
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
        {
            return Err(kerminal_open_error("Kerminal 链接未通过平台边界复核"));
        }
        let link = link.to_owned();
        let (sender, receiver) = mpsc::sync_channel(1);
        let worker = std::thread::Builder::new()
            .name("taovm-kerminal-open".to_owned())
            .spawn(move || {
                let result = match ComApartment::init() {
                    Ok(_com) => shell_execute_kerminal_link(&link),
                    Err(error) => Err(kerminal_open_error(format!(
                        "无法初始化系统链接打开所需的 COM 单元：{}",
                        error.message()
                    ))),
                };
                let _ = sender.send(result);
            })
            .map_err(|error| {
                kerminal_open_error(format!("无法创建 Kerminal 打开工作线程：{error}"))
            })?;
        let result = receiver.recv().map_err(|_| {
            kerminal_open_error("Kerminal 打开工作线程异常终止，未确认系统是否受理请求")
        });
        let _ = worker.join();
        result?
    }

    /// 在已初始化的 STA 线程上调用 `ShellExecuteW`。链接只作为 `lpFile` 传入，
    /// 其余可选参数保持为空；返回值按 Win32 约定大于 32 才算系统受理。
    fn shell_execute_kerminal_link(link: &str) -> Result<(), ServiceError> {
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        use windows::core::PCWSTR;

        let wide: Vec<u16> = link.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` is a live NUL-terminated UTF-16 buffer for the duration
        // of the call; optional HWND/verb/parameters/directory are null, so no
        // borrowed pointers are retained and ShellExecuteW copies what it needs.
        let result = unsafe {
            ShellExecuteW(
                None,
                PCWSTR::null(),
                PCWSTR(wide.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        let code = result.0 as isize;
        if code > 32 {
            Ok(())
        } else {
            Err(kerminal_open_error(format!(
                "系统未受理 Kerminal 链接打开请求（ShellExecute 代码 {code}）"
            )))
        }
    }

    /// 构造 Kerminal 打开失败的稳定错误；固定回退提示不包含链接或用户输入，
    /// 避免把主机/用户参数回显到错误文本，同时保证界面始终能引导复制标准命令。
    fn kerminal_open_error(message: impl Into<String>) -> ServiceError {
        ServiceError::new(ServiceErrorCode::KerminalOpenFailed, message).with_hint(
            "确认 Kerminal 已安装、已注册 kerminal:// 协议并在设置中启用外部启动后重试；也可以复制连接页的标准 SSH 命令手动连接",
        )
    }

    fn invalid_request(message: impl Into<String>) -> ServiceError {
        ServiceError::new(ServiceErrorCode::InvalidRequest, message)
    }

    fn storage_error(message: impl Into<String>) -> ServiceError {
        ServiceError::new(ServiceErrorCode::Storage, message)
    }

    fn shell_error(action: &str, error: windows::core::Error) -> ServiceError {
        ServiceError::new(ServiceErrorCode::Storage, format!("{action}：{error}"))
            .with_hint("检查导出目录权限后重试；不会写入脚本、注册表或文件关联")
    }
}

#[cfg(windows)]
fn is_windows_reparse(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(all(test, windows))]
mod tests {
    use super::windows_impl::create_link_in_directory;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};
    use taovm_application::MachineId;
    use taovm_application::ServiceErrorCode;
    use taovm_application::app_shortcuts::{HostShortcut, HostShortcutLinkExporter};
    use taovm_application::apps::{BundleId, OpenMode};
    use taovm_manager::apps::ShortcutStore;

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(label: &str) -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "taovm-shell-link-{label}-{}-{stamp}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn shortcut() -> HostShortcut {
        HostShortcut::new(
            MachineId::new_v4(),
            BundleId::parse("com.apple.Safari").unwrap(),
            OpenMode::DetachedWindow,
            "Safari",
        )
        .unwrap()
    }

    /// Build a target with spaces and an ampersand so argument quoting is
    /// exercised; it is a dummy file, never executed.
    fn target(root: &Path) -> PathBuf {
        let directory = root.join("Product & Tools");
        fs::create_dir_all(&directory).unwrap();
        let target = directory.join("TaoVM product.exe");
        fs::write(&target, b"not executed").unwrap();
        target
    }

    /// A link stores the product absolute exe and exactly one quoted descriptor
    /// argument; no command interpreter or script is present.
    #[test]
    fn link_target_and_arguments_are_constrained() {
        let root = TempRoot::new("target");
        let shortcut = shortcut();
        let descriptor = ShortcutStore::in_root(&root.0).export(&shortcut).unwrap();
        let export_dir = root.0.join("Export & Links");
        fs::create_dir_all(&export_dir).unwrap();
        let target = target(&root.0);
        let path = create_link_in_directory(
            &export_dir,
            &root.0,
            &shortcut,
            Path::new(&descriptor.path),
            &target,
        )
        .unwrap();
        assert!(path.exists());
        let (stored_target, arguments, working) = super::windows_impl::read_link(&path).unwrap();
        assert_eq!(
            fs::canonicalize(stored_target).unwrap(),
            fs::canonicalize(&target).unwrap()
        );
        // The link carries the profile it was exported from and the
        // descriptor inside it; without the root a double-click would open the
        // default profile, which does not know this machine.
        assert_eq!(
            arguments,
            format!(
                "--data-dir \"{}\" --open-shortcut \"{}\"",
                root.0.display(),
                descriptor.path
            )
        );
        assert!(arguments.starts_with("--data-dir \""));
        assert!(!arguments.contains("cmd") && !arguments.contains("powershell"));
        assert_eq!(arguments.matches('"').count(), 4);
        assert!(arguments.starts_with("--data-dir \""));
        assert_eq!(
            fs::canonicalize(working).unwrap(),
            fs::canonicalize(target.parent().unwrap()).unwrap()
        );
    }

    /// An existing `.lnk` is never replaced; the original bytes remain.
    #[test]
    fn existing_link_is_not_overwritten() {
        let root = TempRoot::new("no-overwrite");
        let shortcut = shortcut();
        let descriptor = ShortcutStore::in_root(&root.0).export(&shortcut).unwrap();
        let export_dir = root.0.join("export");
        fs::create_dir_all(&export_dir).unwrap();
        let target = target(&root.0);
        let link = export_dir.join(format!("{}.lnk", shortcut.file_stem()));
        fs::write(&link, b"sentinel").unwrap();
        let error = create_link_in_directory(
            &export_dir,
            &root.0,
            &shortcut,
            Path::new(&descriptor.path),
            &target,
        )
        .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
        assert_eq!(fs::read(&link).unwrap(), b"sentinel");
    }

    /// The link argument is an absolute descriptor path; moving that descriptor
    /// makes activation fail instead of silently resolving another file.
    #[test]
    fn moved_descriptor_invalidates_the_export() {
        let root = TempRoot::new("moved-descriptor");
        let shortcut = shortcut();
        let descriptor = ShortcutStore::in_root(&root.0).export(&shortcut).unwrap();
        let export_dir = root.0.join("export");
        fs::create_dir_all(&export_dir).unwrap();
        let target = target(&root.0);
        let link = create_link_in_directory(
            &export_dir,
            &root.0,
            &shortcut,
            Path::new(&descriptor.path),
            &target,
        )
        .unwrap();
        let (_, arguments, _) = super::windows_impl::read_link(&link).unwrap();
        assert!(arguments.contains(&descriptor.path));

        let moved = root.0.join("moved-descriptor.json");
        fs::rename(&descriptor.path, &moved).unwrap();
        let error = ShortcutStore::read_owned_in(&root.0, Path::new(&descriptor.path)).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::NotFound);
        // Re-creation also refuses the now-missing descriptor.
        let error = create_link_in_directory(
            &export_dir,
            &root.0,
            &shortcut,
            Path::new(&descriptor.path),
            &target,
        )
        .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::NotFound);
    }

    /// A fake desktop path is refused by the same validator production uses; a
    /// normal temporary directory is accepted.
    #[test]
    fn desktop_directory_is_refused() {
        let root = TempRoot::new("desktop");
        let desktop = root.0.join("Desktop");
        let other = root.0.join("Elsewhere");
        fs::create_dir_all(&desktop).unwrap();
        fs::create_dir_all(&other).unwrap();
        let error =
            super::windows_impl::validate_export_directory(&desktop, Some(&desktop)).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        let subdirectory = desktop.join("Sub");
        fs::create_dir_all(&subdirectory).unwrap();
        let error = super::windows_impl::validate_export_directory(&subdirectory, Some(&desktop))
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert!(super::windows_impl::validate_export_directory(&other, Some(&desktop)).is_ok());
    }

    /// Without a registered owner window the exporter must not create an
    /// ownerless, potentially hidden folder dialog.
    #[test]
    fn export_without_owner_is_refused() {
        let owner = std::sync::Arc::new(std::sync::atomic::AtomicIsize::new(0));
        let exporter = super::PlatformShortcutLinkExporter::new(owner);

        let error = super::PlatformShortcutLinkExporter::export_link(
            &exporter,
            &shortcut(),
            "C:\\tmp\\taovm-root",
            "C:\\tmp\\shortcut.json",
        )
        .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
    }

    /// The async export path starts a worker and reports through the callback
    /// instead of blocking the caller; an unregistered owner is reported on the
    /// worker.
    #[test]
    fn async_export_reports_through_callback() {
        let owner = std::sync::Arc::new(std::sync::atomic::AtomicIsize::new(0));
        let exporter = super::PlatformShortcutLinkExporter::new(owner);
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        exporter
            .export_link_async(
                &shortcut(),
                "C:\\tmp\\taovm-root",
                "C:\\tmp\\shortcut.json",
                Box::new(move |result| {
                    let _ = sender.send(result);
                }),
            )
            .unwrap();
        let error = receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("worker should report exactly once")
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
    }

    /// An already-MTA thread must be refused rather than used for an STA Shell
    /// dialog; the production worker always starts a fresh STA thread.
    #[test]
    fn com_apartment_fails_closed_on_mta() {
        std::thread::spawn(|| {
            use windows::Win32::System::Com::{
                COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize,
            };
            let initialized = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            assert!(initialized.is_ok());
            let error = super::windows_impl::init_apartment_for_test().unwrap_err();
            assert_eq!(error.code(), ServiceErrorCode::InvalidState);
            unsafe { CoUninitialize() };
        })
        .join()
        .unwrap();
    }

    /// A rename-only publish (FAT32/exFAT/network fallback) creates a new file
    /// and refuses an existing destination without replacing its bytes.
    #[test]
    fn rename_fallback_never_overwrites() {
        let root = TempRoot::new("rename-fallback");
        let first_temp = root.0.join("first.tmp");
        let final_path = root.0.join("result.lnk");
        fs::write(&first_temp, b"first").unwrap();
        super::windows_impl::publish_via_rename_only(&first_temp, &final_path).unwrap();
        assert_eq!(fs::read(&final_path).unwrap(), b"first");
        assert!(!first_temp.exists());

        let second_temp = root.0.join("second.tmp");
        fs::write(&second_temp, b"second").unwrap();
        let error =
            super::windows_impl::publish_via_rename_only(&second_temp, &final_path).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidState);
        assert_eq!(fs::read(&final_path).unwrap(), b"first");
    }

    /// Quotes and control characters in the descriptor path are refused instead
    /// of being escaped with shell rules; the only accepted form is one quoted
    /// path argument.
    #[test]
    fn link_arguments_refuse_quotes_and_controls() {
        let root = Path::new("C:\\tmp\\taovm-root");
        let error =
            super::windows_impl::link_arguments(root, Path::new("C:\\bad\"name")).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        let error =
            super::windows_impl::link_arguments(root, Path::new("C:\\bad\nname")).unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        // A quote in the root is refused too: it could escape into a second
        // argument when the shell parses the .lnk command line.
        let error =
            super::windows_impl::link_arguments(Path::new("C:\\bad\"root"), Path::new("C:\\ok"))
                .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        // A drive root would make the closing quote escape: `--data-dir "C:\"`.
        let error = super::windows_impl::link_arguments(Path::new("C:\\"), Path::new("C:\\ok"))
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert!(error.message().contains("分隔符"));
    }

    /// A descriptor from another profile is refused: one root's link must never
    /// hand a request to a machine the exporting profile does not own.
    #[test]
    fn descriptor_outside_the_data_root_is_refused() {
        let root = TempRoot::new("contain-root");
        let other = TempRoot::new("contain-other");
        let shortcut = shortcut();
        let descriptor = ShortcutStore::in_root(&other.0).export(&shortcut).unwrap();
        let error = super::windows_impl::validate_descriptor(&shortcut, &root.0, &descriptor.path)
            .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert!(
            error.message().contains("不属于当前数据根"),
            "{}",
            error.message()
        );
        // The same descriptor is valid under its own root.
        super::windows_impl::validate_descriptor(&shortcut, &other.0, &descriptor.path).unwrap();
    }

    /// A file inside the root but outside `<root>/shortcuts` is refused: the export
    /// path uses the same ownership rule as the cold start and the hand-off.
    #[test]
    fn descriptor_outside_the_shortcuts_directory_is_refused() {
        let root = TempRoot::new("contain-loose");
        let shortcut = shortcut();
        let descriptor = ShortcutStore::in_root(&root.0).export(&shortcut).unwrap();
        let loose = root.0.join("loose.taovm-shortcut.json");
        fs::copy(&descriptor.path, &loose).unwrap();
        let error = super::windows_impl::validate_descriptor(
            &shortcut,
            &root.0,
            &loose.display().to_string(),
        )
        .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert!(
            error.message().contains("不属于当前数据根"),
            "{}",
            error.message()
        );
    }

    /// 平台入口在创建线程或调用 Shell 前拒绝任意 scheme/action 与带控制字符的
    /// 伪造字符串；该测试不触发任何系统处理程序或外部进程。
    #[test]
    fn kerminal_handoff_rejects_arbitrary_scheme_before_shell_execute() {
        for invalid in [
            "https://example.invalid/",
            "kerminal://sftp?host=127.0.0.1&port=22&user=developer",
            "kerminal://ssh-other?host=127.0.0.1&port=22&user=developer",
            "kerminal://ssh?host=127.0.0.1\n",
        ] {
            let error = super::windows_impl::open_kerminal_link(invalid).unwrap_err();
            assert_eq!(
                error.code(),
                ServiceErrorCode::KerminalOpenFailed,
                "{invalid}"
            );
            assert!(error.message().contains("复核"), "{invalid}");
        }
    }

    /// A non-exe target is refused before COM writes anything.
    #[test]
    fn non_exe_target_is_refused() {
        let root = TempRoot::new("target-kind");
        let shortcut = shortcut();
        let descriptor = ShortcutStore::in_root(&root.0).export(&shortcut).unwrap();
        let script = root.0.join("script.cmd");
        fs::write(&script, b"echo nope").unwrap();
        let error = create_link_in_directory(
            &root.0,
            &root.0,
            &shortcut,
            Path::new(&descriptor.path),
            &script,
        )
        .unwrap_err();
        assert_eq!(error.code(), ServiceErrorCode::InvalidRequest);
        assert!(error.message().contains(".exe"));
    }
}
