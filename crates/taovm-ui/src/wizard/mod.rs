// @author kongweiguang

//! Four-step native new-machine wizard.
//!
//! This window creates a real, persisted, not-yet-installed machine
//! configuration. It does not create an install task, write a disk or claim a
//! system was installed. Step 2 can bind a real local IPSW reference from the
//! image library or import one file through the same background worker; "save for
//! later" remains valid and never fakes an installed system.
//!
//! Back/next never rebuild the draft from scratch: every input is an entity that
//! survives a step change, so returning to a previous step keeps the user's
//! values. Domain validation is performed on the candidate `MachineSpec`, not
//! duplicated as UI-only ranges.

use crate::{
    components,
    error::UiError,
    shortcuts, titlebar,
    workbench::{
        Workbench, dialog_width,
        images::{
            ImageRetryJob, ImageTask, TaskPhase, TaskProgress, TaskProgressSnapshot,
            applicable_images, binding_still_selectable, image_task_running, spawn_image_worker,
        },
    },
};
use ::gpui::{
    AnyElement, AnyWindowHandle, App, Context, Entity, FocusHandle, Focusable, IntoElement,
    ParentElement as _, Render, ScrollHandle, Styled as _, Subscription, WeakEntity, Window, div,
    point, px,
};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, IconName, StyledExt as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{InputEvent, InputState},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use std::sync::Arc;
use taovm_application::{NetworkScope, NewMachineDefaults, WorkbenchBackend};
use taovm_domain::{
    ClipboardPolicy, GuestArch, GuestFamily, GuestProfile, HostPlatform, ImageBinding, MachineSpec,
    NetworkMode, SupportLevel,
};

mod steps;

/// Suggested names are deterministic and unique within the current list.
const FAMILY_LABELS: [GuestFamily; 3] =
    [GuestFamily::Windows, GuestFamily::Macos, GuestFamily::Linux];

/// Preflight severity. Only `Fail` blocks saving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckLevel {
    Pass,
    Warn,
    Fail,
}

impl CheckLevel {
    /// 状态同时有图标和文字，不依赖颜色。
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "通过",
            Self::Warn => "注意",
            Self::Fail => "失败",
        }
    }

    /// 稳定的图标选择，避免每种状态各写一遍。
    fn icon(self) -> IconName {
        match self {
            Self::Pass => IconName::CircleCheck,
            Self::Warn => IconName::TriangleAlert,
            Self::Fail => IconName::CircleX,
        }
    }
}

/// One preflight row.
struct Check {
    label: &'static str,
    level: CheckLevel,
    detail: String,
}

/// Where the install medium comes from in step 2. `Later` is always valid and
/// saves configuration only; the other two require a real image snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImageSource {
    Library,
    LocalFile,
    Later,
}

impl ImageSource {
    /// 稳定的界面展示文本，不用于持久化或分支判断。
    fn label(self) -> &'static str {
        match self {
            Self::Library => "从镜像库选择",
            Self::LocalFile => "选择本地文件",
            Self::Later => "稍后安装（仅保存配置）",
        }
    }
}

/// The wizard view and its editable draft.
pub struct WizardView {
    backend: Arc<dyn WorkbenchBackend>,
    parent: WeakEntity<Workbench>,
    parent_window: AnyWindowHandle,
    host: HostPlatform,
    defaults: NewMachineDefaults,
    cpu_edited: bool,
    memory_edited: bool,
    disk_edited: bool,
    network_edited: bool,
    last_auto_cpu: String,
    last_auto_memory: String,
    last_auto_disk: String,
    existing_names: Vec<String>,
    step: usize,
    family: GuestFamily,
    arch: GuestArch,
    name: Entity<InputState>,
    cpu: Entity<InputState>,
    memory_gb: Entity<InputState>,
    disk_gb: Entity<InputState>,
    bridge: Entity<InputState>,
    network: NetworkMode,
    clipboard: ClipboardPolicy,
    clipboard_images: bool,
    guest_tools: bool,
    /// Ubuntu Continue 固定受限 guestfwd 的显式启用位；旧机默认关闭。
    ubuntu_tools_network: bool,
    /// 用户是否主动改过 Tools 开关；未改过时跟随新系统默认（Ubuntu x64 默认关）。
    tools_edited: bool,
    advanced_open: bool,
    error: Option<UiError>,
    busy: bool,
    saved: bool,
    last_suggested: String,
    name_user_edited: bool,
    image_source: ImageSource,
    images: Vec<taovm_application::ImageRecord>,
    images_loading: bool,
    images_loaded: bool,
    images_error: Option<UiError>,
    selected_image: Option<ImageBinding>,
    local_path: Entity<InputState>,
    /// Optional managed copy for a local import from the wizard. It is off by
    /// default; the wizard must not copy a 25 GB file into the data root silently.
    managed_copy: bool,
    import_task: Option<ImageTask>,
    image_notice: Option<::gpui::SharedString>,
    focus_handle: FocusHandle,
    scroll: ScrollHandle,
    _subscriptions: Vec<Subscription>,
}

impl WizardView {
    /// Build the draft from the current host and the names already in the list.
    /// The initial name is unique when a default would collide.
    ///
    /// GPUI constructors already take both `window` and `cx`; the remaining
    /// explicit seeds keep the window, parent, host, defaults and existing-name
    /// snapshot visible at the single call site instead of hiding them in a
    /// mutable builder.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        backend: Arc<dyn WorkbenchBackend>,
        parent: WeakEntity<Workbench>,
        parent_window: AnyWindowHandle,
        host: HostPlatform,
        mut defaults: NewMachineDefaults,
        existing_names: Vec<String>,
    ) -> Self {
        let family = GuestFamily::Windows;
        let arch = GuestArch::X86_64;
        let suggested = suggest_name(family, &existing_names);
        let name = text_input(window, cx, "虚拟机名称", &suggested);
        // The persisted global defaults are resolved through host/guest/backend
        // availability before they become the draft. A saved value that would
        // be rejected (e.g. NAT on Ubuntu x64) is never shown as an initial draft.
        defaults.normalize();
        let guest = GuestProfile::new(family, arch);
        let network_scope = backend.network_scope_for(guest);
        let resolved = defaults.resolved_for(host, guest, network_scope);
        let cpu_value = resolved.cpu_count.to_string();
        let memory_value = (resolved.memory_mib / 1024).to_string();
        let disk_value = resolved.disk_gib.to_string();
        let cpu = text_input(window, cx, "核", &cpu_value);
        let memory_gb = text_input(window, cx, "GiB", &memory_value);
        let disk_gb = text_input(window, cx, "GB", &disk_value);
        let bridge = text_input(window, cx, "网卡名称", "");
        let network = resolved.network.clone();
        let local_path = text_input(
            window,
            cx,
            "本地 IPSW、Ubuntu 或 Windows 11 ISO 的绝对路径",
            "",
        );
        let focus_handle = cx.focus_handle();

        let subscription = cx.subscribe_in(
            &name,
            window,
            |this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    let value = this.name.read(cx).value().to_owned();
                    if value != this.last_suggested {
                        this.name_user_edited = true;
                    }
                    cx.notify();
                }
            },
        );
        let cpu_subscription = cx.subscribe_in(
            &cpu,
            window,
            |this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    if this.cpu.read(cx).value() != this.last_auto_cpu {
                        this.cpu_edited = true;
                    }
                    cx.notify();
                }
            },
        );
        let memory_subscription = cx.subscribe_in(
            &memory_gb,
            window,
            |this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    if this.memory_gb.read(cx).value() != this.last_auto_memory {
                        this.memory_edited = true;
                    }
                    cx.notify();
                }
            },
        );
        let disk_subscription = cx.subscribe_in(
            &disk_gb,
            window,
            |this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    if this.disk_gb.read(cx).value() != this.last_auto_disk {
                        this.disk_edited = true;
                    }
                    cx.notify();
                }
            },
        );

        let initial_focus = focus_handle.clone();
        window.defer(cx, move |window, cx| {
            window.focus(&initial_focus, cx);
        });

        let weak = cx.entity().downgrade();
        window.on_window_should_close(cx, move |window, cx| {
            weak.update(cx, |this, cx| this.should_close(window, cx))
                .unwrap_or(true)
        });

        let view = Self {
            backend,
            parent,
            parent_window,
            host,
            defaults,
            cpu_edited: false,
            memory_edited: false,
            disk_edited: false,
            network_edited: false,
            last_auto_cpu: cpu_value,
            last_auto_memory: memory_value,
            last_auto_disk: disk_value,
            existing_names,
            step: 0,
            family,
            arch,
            name,
            cpu,
            memory_gb,
            disk_gb,
            bridge,
            network,
            clipboard: ClipboardPolicy::Bidirectional,
            clipboard_images: false,
            guest_tools: MachineSpec::default_guest_tools(guest),
            ubuntu_tools_network: false,
            tools_edited: false,
            advanced_open: false,
            error: None,
            busy: false,
            saved: false,
            last_suggested: suggested,
            name_user_edited: false,
            image_source: ImageSource::Later,
            images: Vec::new(),
            images_loading: false,
            images_loaded: false,
            images_error: None,
            selected_image: None,
            local_path,
            managed_copy: false,
            import_task: None,
            image_notice: None,
            focus_handle,
            scroll: ScrollHandle::new(),
            _subscriptions: vec![
                subscription,
                cpu_subscription,
                memory_subscription,
                disk_subscription,
            ],
        };
        // The catalog is read after the entity exists, so a slow or broken library
        // never blocks the window from opening. Step 2 shows loading/error state.
        cx.defer_in(window, |this, _window, cx| this.reload_images(cx));
        view
    }

    /// Ask before discarding a draft. The OS close button is intercepted through
    /// `on_window_should_close`; Esc and the Cancel button call the same path.
    fn should_close(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if self.saved {
            let _ = self
                .parent_window
                .update(cx, |_, window, _| window.activate_window());
            return true;
        }
        if self.busy {
            self.error = Some(UiError::new(
                "TAOVM_WIZARD_BUSY",
                "正在保存配置，请稍候",
                None::<String>,
            ));
            cx.notify();
            return false;
        }
        if self.importing() {
            self.error = Some(UiError::new(
                "TAOVM_WIZARD_IMAGE_BUSY",
                "镜像仍在导入",
                Some("等待导入完成，或先取消；取消不会写入任何引用"),
            ));
            cx.notify();
            return false;
        }
        self.request_close(window, cx);
        false
    }

    /// Show the discard confirmation. "Continue editing" is the safe default.
    fn request_close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.importing() {
            return;
        }
        let parent_window = self.parent_window;
        let width = dialog_width(window.bounds().size.width, 420.);
        window.open_dialog(cx, move |dialog, _window, cx| {
            dialog.title("放弃新建虚拟机？").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(12.))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child("当前步骤的输入还没有保存。放弃后不会保存这台虚拟机。"),
                    )
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("wizard-keep-editing")
                                    .secondary()
                                    .label("继续编辑")
                                    .on_click(|_, window, cx| window.close_dialog(cx)),
                            )
                            .child(
                                Button::new("wizard-discard")
                                    .danger()
                                    .label("放弃")
                                    .on_click(move |_, window, cx| {
                                        let _ = parent_window
                                            .update(cx, |_, window, _| window.activate_window());
                                        window.close_dialog(cx);
                                        window.remove_window();
                                    }),
                            ),
                    ),
            )
        });
    }

    /// Select a family and update the suggested name only while the user has not
    /// taken over the name field. macOS is forced to ARM64 by the product rule.
    fn set_family(&mut self, family: GuestFamily, window: &mut Window, cx: &mut Context<Self>) {
        self.family = family;
        self.arch = if family == GuestFamily::Macos {
            GuestArch::Aarch64
        } else {
            GuestArch::X86_64
        };
        if !self.name_user_edited {
            let suggested = suggest_name(family, &self.existing_names);
            self.last_suggested = suggested.clone();
            self.name
                .update(cx, |state, cx| state.set_value(suggested, window, cx));
        }
        self.reconcile_resources_for_guest(window, cx);
        self.reconcile_image_selection();
        self.error = None;
        cx.notify();
    }

    /// Switch the architecture for non-macOS families. macOS never exposes this.
    fn set_arch(&mut self, arch: GuestArch, window: &mut Window, cx: &mut Context<Self>) {
        if self.family != GuestFamily::Macos {
            self.arch = arch;
            self.reconcile_resources_for_guest(window, cx);
            self.reconcile_image_selection();
            self.error = None;
            cx.notify();
        }
    }

    /// Choose a network mode explicitly in step 3. This marks the field as
    /// user-edited so later family/arch changes keep a supported explicit mode
    /// instead of replacing it with the global default again.
    fn select_network(&mut self, network: NetworkMode, cx: &mut Context<Self>) {
        self.network = network;
        self.network_edited = true;
        self.error = None;
        cx.notify();
    }

    /// Reconcile the wizard draft after a family/arch change. Unedited fields
    /// follow the resolved global defaults; explicit user values stay unless
    /// unavailable for the selected guest (macOS memory floor, unsupported
    /// network). Applying values updates `last_auto_*` first so the Change
    /// subscription does not mistake programmatic writes for user edits.
    fn reconcile_resources_for_guest(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let guest = GuestProfile::new(self.family, self.arch);
        let scope = self.backend.network_scope_for(guest);
        let resolved = self.defaults.resolved_for(self.host, guest, scope);
        let current = WizardResources {
            cpu: self.cpu.read(cx).value().to_string(),
            memory_gb: self.memory_gb.read(cx).value().to_string(),
            disk_gb: self.disk_gb.read(cx).value().to_string(),
            network: self.network.clone(),
        };
        let edited = WizardEditedResources {
            cpu: self.cpu_edited,
            memory: self.memory_edited,
            disk: self.disk_edited,
            network: self.network_edited,
        };
        let next = reconcile_wizard_resources(&current, edited, &resolved, scope, self.family);
        if next.cpu != current.cpu {
            if !self.cpu_edited {
                self.last_auto_cpu = next.cpu.clone();
            }
            let value = next.cpu.clone();
            self.cpu
                .update(cx, |state, cx| state.set_value(value, window, cx));
        } else if !self.cpu_edited {
            self.last_auto_cpu = next.cpu;
        }
        if next.memory_gb != current.memory_gb {
            if !self.memory_edited {
                self.last_auto_memory = next.memory_gb.clone();
            }
            let value = next.memory_gb.clone();
            self.memory_gb
                .update(cx, |state, cx| state.set_value(value, window, cx));
        } else if !self.memory_edited {
            self.last_auto_memory = next.memory_gb;
        }
        if next.disk_gb != current.disk_gb {
            if !self.disk_edited {
                self.last_auto_disk = next.disk_gb.clone();
            }
            let value = next.disk_gb.clone();
            self.disk_gb
                .update(cx, |state, cx| state.set_value(value, window, cx));
        } else if !self.disk_edited {
            self.last_auto_disk = next.disk_gb;
        }
        self.network = next.network;
        // Ubuntu x64 的 Tools 网络入口默认关闭，必须由用户主动启用；其它
        // 系统保持原有推荐默认。用户手动改过后不再被切换系统覆盖。
        if !self.tools_edited {
            self.guest_tools = MachineSpec::default_guest_tools(guest);
        }
        if !(self.family == GuestFamily::Linux && self.arch == GuestArch::X86_64) {
            self.ubuntu_tools_network = false;
        }
    }

    /// Read the catalog for step 2. Runs in the background; only the read model is
    /// stored, never a catalog handle or a path read on the UI thread.
    fn reload_images(&mut self, cx: &mut Context<Self>) {
        self.images_loading = true;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.image_library() })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.images_loading = false;
                this.images_loaded = true;
                match result {
                    Ok(library) => {
                        this.images = library.images;
                        this.images_error = None;
                        this.reconcile_image_selection();
                    }
                    Err(error) => this.images_error = Some(error.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Clear a selection that stopped being applicable.
    ///
    /// Two cases matter: the user changed family/architecture after choosing an
    /// image, or the reference disappeared/changed while the wizard stayed open.
    /// Keeping the old binding would let the summary show an image that cannot
    /// install the selected guest, so the draft is cleared and says why.
    fn reconcile_image_selection(&mut self) {
        let Some(selected) = self.selected_image.clone() else {
            return;
        };
        let guest = GuestProfile::new(self.family, self.arch);
        if !binding_still_selectable(&selected, &self.images, guest) {
            self.selected_image = None;
            self.image_notice = Some(
                format!(
                    "已清除不再适用的镜像「{}」；请为当前系统重新选择",
                    selected.display_name
                )
                .into(),
            );
        }
    }

    /// Choose the source card. Choosing "later" drops a binding so the saved
    /// configuration cannot carry an image the summary no longer shows.
    fn select_image_source(&mut self, source: ImageSource, cx: &mut Context<Self>) {
        if self.importing() || source == self.image_source {
            return;
        }
        // Changing source changes which medium the summary will save. Keeping a
        // library selection while the card says "local file" (or the reverse)
        // would make the confirm step contradict the visible choice.
        self.selected_image = None;
        self.image_source = source;
        self.image_notice = None;
        self.error = None;
        cx.notify();
    }

    /// Select a specific library image. Only callable for an applicable record.
    fn select_library_image(&mut self, binding: ImageBinding, cx: &mut Context<Self>) {
        self.selected_image = Some(binding);
        self.image_source = ImageSource::Library;
        self.image_notice = None;
        self.error = None;
        cx.notify();
    }

    /// Images that can install the currently selected guest.
    fn applicable_images(&self) -> Vec<&taovm_application::ImageRecord> {
        applicable_images(&self.images, GuestProfile::new(self.family, self.arch))
    }

    /// Windows install-volume evidence of the selected image, taken from the
    /// live catalog row; `None` when the selection is not a Windows ISO.
    fn selected_image_windows_media(&self) -> Option<String> {
        let selected = self.selected_image.as_ref()?;
        self.images
            .iter()
            .find(|record| {
                record.reference_id == selected.reference_id
                    && record.content_sha256 == selected.content_sha256
            })
            .and_then(|record| record.windows_label())
    }

    /// Boot modes of the selected image, taken from the live catalog row.
    ///
    /// The machine binding snapshot deliberately carries no boot field (it is a
    /// domain value shared with records written before ISO support). Reading the
    /// live row keeps the summary correct for the current file and shows no boot
    /// claim when the catalog is unavailable.
    fn selected_image_boot(&self) -> Option<String> {
        let selected = self.selected_image.as_ref()?;
        self.images
            .iter()
            .find(|record| {
                record.reference_id == selected.reference_id
                    && record.content_sha256 == selected.content_sha256
            })
            .and_then(|record| record.boot_label())
    }

    /// Whether the current task is still reading the image.
    fn importing(&self) -> bool {
        image_task_running(&self.import_task)
    }

    /// Step 2 gate. Later is valid; a selected image must still be present,
    /// recognized and compatible, and a local import must have finished.
    fn image_step_error(&self) -> Option<UiError> {
        if self.importing() {
            return Some(UiError::new(
                "TAOVM_WIZARD_IMAGE_BUSY",
                "镜像仍在导入",
                Some("等待导入完成，或先取消；取消不会写入任何引用"),
            ));
        }
        match self.image_source {
            ImageSource::Later => None,
            ImageSource::Library => {
                let guest = GuestProfile::new(self.family, self.arch);
                match self.selected_image.as_ref() {
                    Some(binding) if binding.supports(guest) => None,
                    _ => Some(UiError::new(
                        "TAOVM_WIZARD_IMAGE_REQUIRED",
                        "从镜像库选择一个与系统匹配的镜像",
                        Some("也可以改为“稍后安装（仅保存配置）”"),
                    )),
                }
            }
            ImageSource::LocalFile => {
                let guest = GuestProfile::new(self.family, self.arch);
                match self.selected_image.as_ref() {
                    Some(binding) if binding.supports(guest) => None,
                    _ => Some(UiError::new(
                        "TAOVM_WIZARD_IMAGE_LOCAL",
                        "先导入并选择一个本地镜像",
                        Some(
                            "选择 IPSW、Ubuntu 或 Windows 11 ISO 后点击“导入并选择”；也可以改为稍后安装",
                        ),
                    )),
                }
            }
        }
    }

    /// File picker for a local import. The path is written into the visible input;
    /// the import itself starts only after the user confirms.
    fn pick_local_image(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.importing() {
            return;
        }
        let receiver = cx.prompt_for_paths(::gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择 IPSW、Ubuntu 或 Windows 11 ISO 安装镜像".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let picked = receiver.await;
            let _ = this.update_in(cx, |this, window, cx| match picked {
                Ok(Ok(Some(paths))) => {
                    if let Some(path) = paths.first() {
                        let path = path.to_string_lossy().into_owned();
                        this.local_path
                            .update(cx, |state, cx| state.set_value(path, window, cx));
                        this.image_notice =
                            Some("已选择文件；点击“导入并选择”读取内容并计算 SHA-256".into());
                    }
                    cx.notify();
                }
                Ok(Ok(None)) => {}
                Ok(Err(error)) => {
                    this.error = Some(UiError::new(
                        "TAOVM_WIZARD_IMAGE_PICKER",
                        format!("无法打开文件选择器：{error}"),
                        None::<String>,
                    ));
                    cx.notify();
                }
                Err(error) => {
                    this.error = Some(UiError::new(
                        "TAOVM_WIZARD_IMAGE_PICKER",
                        format!("文件选择器已关闭：{error}"),
                        None::<String>,
                    ));
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Import the path in the local input and select the real result.
    fn start_local_import(&mut self, cx: &mut Context<Self>) {
        if self.importing() {
            return;
        }
        let path = self.local_path.read(cx).value().trim().to_owned();
        if path.is_empty() {
            self.error = Some(UiError::new(
                "TAOVM_WIZARD_IMAGE_PATH",
                "先选择或填写镜像文件",
                Some("支持 Apple IPSW、Ubuntu ISO 与 Windows 11 ISO；文件不会被复制或修改"),
            ));
            cx.notify();
            return;
        }
        let tracker = Arc::new(TaskProgressSnapshot::new());
        let cancel = taovm_application::CancelToken::new();
        let job = ImageRetryJob::Import {
            path,
            expected_sha256: None,
            replace_changed: false,
            managed_copy: self.managed_copy,
        };
        self.import_task = Some(ImageTask {
            job: job.clone(),
            cancel: cancel.clone(),
            pause: None,
            progress: TaskProgress::new(TaskPhase::ImportInspecting, 0, None),
            running: true,
            error: None,
            summary: None,
            cancelled: false,
            paused: false,
        });
        self.error = None;
        let backend = self.backend.clone();
        spawn_image_worker(
            cx,
            backend,
            // The wizard never starts a download; the pause token is unused for
            // an import and exists only to share the worker signature.
            job.worker_job(taovm_application::CancelToken::new(), cancel.clone()),
            cancel,
            tracker,
            |this, cx, progress| {
                if let Some(task) = this.import_task.as_mut() {
                    task.progress = progress;
                }
                cx.notify();
            },
            |this, cx, result| this.finish_local_import(result, cx),
        );
        cx.notify();
    }

    /// Apply the real import result. A record is selected only when it supports
    /// the current guest; otherwise the imported row is offered through the library
    /// option and the notice says why it was not selected.
    fn finish_local_import(
        &mut self,
        result: Result<
            crate::workbench::images::ImageWorkerResult,
            taovm_application::ServiceError,
        >,
        cx: &mut Context<Self>,
    ) {
        let Some(task) = self.import_task.as_mut() else {
            return;
        };
        task.running = false;
        task.error = None;
        task.summary = None;
        task.cancelled = false;
        task.paused = false;
        match result {
            Ok(crate::workbench::images::ImageWorkerResult::Imported(result)) => {
                let guest = GuestProfile::new(self.family, self.arch);
                if let Some(binding) = result
                    .record
                    .binding
                    .clone()
                    .filter(|binding| binding.supports(guest))
                {
                    self.selected_image = Some(binding);
                    self.image_source = ImageSource::LocalFile;
                    self.image_notice = Some(
                        format!(
                            "已导入并选择「{}」· {}",
                            result.record.display_name,
                            result.record.version_label()
                        )
                        .into(),
                    );
                } else {
                    self.image_notice = Some(
                        format!(
                            "已导入「{}」，但它不适用于 {} {}；请选择其他镜像",
                            result.record.display_name,
                            self.family.label(),
                            self.arch.label()
                        )
                        .into(),
                    );
                }
                task.summary = Some("镜像引用已写入镜像库".into());
                self.reload_images(cx);
                // The library page may be open behind this child window; refresh
                // its read model instead of waiting for a manual page reload.
                if let Some(parent) = self.parent.upgrade() {
                    parent.update(cx, |workbench, cx| workbench.load_images(cx));
                }
            }
            Ok(crate::workbench::images::ImageWorkerResult::Verified(_)) => {}
            // The wizard only starts imports; a download result is not expected
            // here and must not be shown as a selected image if it ever arrives.
            Ok(crate::workbench::images::ImageWorkerResult::Downloaded(_)) => {}
            Err(error) => {
                if error.code() == taovm_application::ServiceErrorCode::Cancelled {
                    task.cancelled = true;
                    task.summary = Some("已取消；未写入任何引用".into());
                } else {
                    task.error = Some(error.into());
                }
            }
        }
        cx.notify();
    }

    /// Cancel the local import; the task reports Cancelled only after the worker
    /// observes the token, so no reference row is written early.
    fn cancel_local_import(&mut self, cx: &mut Context<Self>) {
        if let Some(task) = self.import_task.as_mut()
            && task.running
        {
            task.cancel.cancel();
            task.summary = Some("正在取消；当前读取结束后停止".into());
            cx.notify();
        }
    }

    /// Retry the failed local import with the same path.
    fn retry_local_import(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.importing() {
            return;
        }
        let Some(job) = self.import_task.as_ref().map(|task| task.job.clone()) else {
            return;
        };
        let ImageRetryJob::Import { path, .. } = job else {
            return;
        };
        self.local_path
            .update(cx, |state, cx| state.set_value(path, window, cx));
        self.start_local_import(cx);
    }

    /// Move one step forward only after the current step validates.
    fn next(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.importing() {
            if self.importing() {
                self.error = Some(UiError::new(
                    "TAOVM_WIZARD_IMAGE_BUSY",
                    "镜像仍在导入",
                    Some("等待导入完成，或先取消；取消不会写入任何引用"),
                ));
                cx.notify();
            }
            return;
        }
        match self.step {
            0 => {
                if self
                    .host
                    .support_level(GuestProfile::new(self.family, self.arch))
                    == SupportLevel::Unsupported
                {
                    self.error = Some(UiError::new(
                        "TAOVM_WIZARD_HOST",
                        "当前宿主不支持所选系统与架构",
                        Some("返回上一步选择受支持的系统"),
                    ));
                } else {
                    self.step = 1;
                    self.error = None;
                }
            }
            1 => match self.image_step_error() {
                None => {
                    self.step = 2;
                    self.error = None;
                }
                Some(error) => self.error = Some(error),
            },
            2 => match self.build_spec(cx) {
                Ok(_) => {
                    self.step = 3;
                    self.error = None;
                }
                Err(error) => self.error = Some(error),
            },
            3 => self.save(window, cx),
            _ => {}
        }
        self.scroll.set_offset(point(px(0.), px(0.)));
        cx.notify();
    }

    /// Back never mutates the draft, so every input is still present. A running
    /// import is not hidden by navigating away; it must finish or be cancelled.
    fn back(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.importing() {
            if self.importing() {
                self.error = Some(UiError::new(
                    "TAOVM_WIZARD_IMAGE_BUSY",
                    "镜像仍在导入",
                    Some("先取消或等待导入完成，再切换步骤"),
                ));
                cx.notify();
            }
            return;
        }
        if self.step > 0 {
            self.step -= 1;
            self.error = None;
            self.scroll.set_offset(point(px(0.), px(0.)));
            cx.notify();
        }
    }

    /// Parse the current inputs into a candidate spec and validate it through the
    /// domain. Name uniqueness is checked here for immediate feedback; the store
    /// still enforces it atomically.
    fn build_spec(&self, cx: &App) -> Result<MachineSpec, UiError> {
        let name_text = self.name.read(cx).value().to_owned();
        let name = taovm_domain::MachineName::parse(&name_text).map_err(|error| {
            UiError::new(
                "TAOVM_WIZARD_NAME",
                error.message().to_owned(),
                error.hint().map(str::to_owned),
            )
        })?;
        if self
            .existing_names
            .iter()
            .any(|existing| existing == &name.key())
        {
            return Err(UiError::new(
                "TAOVM_WIZARD_NAME_CONFLICT",
                format!("名称「{}」已存在", name.as_str()),
                Some("名称不区分大小写和多余空格；换一个名称"),
            ));
        }

        let cpu = parse_number::<u16>(self.cpu.read(cx).value().as_str(), "处理器")?;
        let memory_gb = parse_number::<u64>(self.memory_gb.read(cx).value().as_str(), "内存")?;
        let memory_mib = memory_gb.checked_mul(1024).ok_or_else(|| {
            UiError::new("TAOVM_WIZARD_RANGE", "内存容量超出范围", None::<String>)
        })?;
        let disk_gib = parse_number::<u64>(self.disk_gb.read(cx).value().as_str(), "磁盘")?;
        let network = match &self.network {
            NetworkMode::Bridged { .. } => {
                NetworkMode::bridged(self.bridge.read(cx).value().to_owned()).map_err(|error| {
                    UiError::new(
                        "TAOVM_WIZARD_NETWORK",
                        error.message().to_owned(),
                        error.hint().map(str::to_owned),
                    )
                })?
            }
            other => other.clone(),
        };

        let mut spec = MachineSpec::new(name, GuestProfile::new(self.family, self.arch))
            .with_cpu_count(cpu)
            .with_memory_mib(memory_mib)
            .with_disk_gib(disk_gib)
            .with_network(network)
            .with_clipboard(self.clipboard)
            .with_clipboard_images(self.clipboard_images)
            .with_guest_tools(self.guest_tools)
            .with_ubuntu_tools_network(self.ubuntu_tools_network);
        spec.display = taovm_domain::DisplayMode::Auto;
        // Only a real, applicable selection becomes a binding. "Later" leaves the
        // spec image-free, which the domain accepts and the store persists as an
        // absent field (compatible with P04 records).
        if self.image_source != ImageSource::Later
            && let Some(binding) = &self.selected_image
        {
            let guest = GuestProfile::new(self.family, self.arch);
            if !binding.supports(guest) {
                return Err(UiError::new(
                    "TAOVM_WIZARD_IMAGE_MISMATCH",
                    format!(
                        "镜像「{}」不适用于 {} {}",
                        binding.display_name,
                        self.family.label(),
                        self.arch.label()
                    ),
                    Some("返回第二步重新选择；切回“稍后安装”也会清除镜像选择"),
                ));
            }
            spec.image = Some(binding.clone());
        }
        spec.validate(self.host).map_err(|error| {
            UiError::new(
                "TAOVM_WIZARD_INVALID",
                error.message().to_owned(),
                error.hint().map(str::to_owned),
            )
        })?;
        Ok(spec)
    }

    /// Preflight is derived from the same candidate spec. The runtime and image
    /// rows are warnings because this operation saves configuration only; they do
    /// not turn into a fake install.
    fn preflight(&self, cx: &App) -> Vec<Check> {
        let mut checks = Vec::new();
        let spec = match self.build_spec(cx) {
            Ok(spec) => Some(spec),
            Err(error) => {
                checks.push(Check {
                    label: "配置",
                    level: CheckLevel::Fail,
                    detail: error.message.to_string(),
                });
                None
            }
        };
        let support = self
            .host
            .support_level(GuestProfile::new(self.family, self.arch));
        let arm_unverified = self.arch == GuestArch::Aarch64 && self.family != GuestFamily::Macos;
        checks.push(Check {
            label: "宿主支持",
            level: if arm_unverified {
                CheckLevel::Warn
            } else {
                match support {
                    SupportLevel::Supported => CheckLevel::Pass,
                    SupportLevel::Experimental | SupportLevel::Planned => CheckLevel::Warn,
                    SupportLevel::Unsupported => CheckLevel::Fail,
                }
            },
            detail: if arm_unverified {
                format!("{} · ARM64 目标尚未实机验证", self.host.label())
            } else {
                format!("{} · {}", self.host.label(), support.label())
            },
        });
        if let Some(spec) = &spec {
            checks.push(Check {
                label: "名称与资源",
                level: CheckLevel::Pass,
                detail: format!(
                    "{} 核 · {} · {} GB",
                    spec.cpu_count,
                    crate::model::memory_gib_label(spec.memory_mib),
                    spec.disk_gib
                ),
            });
            checks.push(Check {
                label: "网络",
                level: CheckLevel::Pass,
                detail: network_label(&spec.network),
            });
        }
        checks.push(Check {
            label: "安装介质",
            level: match (&self.image_source, &self.selected_image) {
                (ImageSource::Later, _) => CheckLevel::Warn,
                (_, Some(binding))
                    if binding.supports(GuestProfile::new(self.family, self.arch)) =>
                {
                    CheckLevel::Pass
                }
                _ => CheckLevel::Fail,
            },
            detail: match (&self.image_source, &self.selected_image) {
                (ImageSource::Later, _) => "未选择镜像；本次只保存配置，不安装系统".to_owned(),
                (_, Some(binding)) => format!(
                    "{} · {} · {} · {}{}{}",
                    binding.display_name,
                    binding.product_version,
                    binding.product_build,
                    binding.trust.label(),
                    self.selected_image_boot()
                        .map(|boot| format!(" · {boot} 启动"))
                        .unwrap_or_default(),
                    self.selected_image_windows_media()
                        .map(|media| format!(" · {media}"))
                        .unwrap_or_default()
                ),
                _ => "尚未选择或导入可用的镜像".to_owned(),
            },
        });
        if self.family == GuestFamily::Windows {
            checks.push(Check {
                label: "Windows 11 安装前置",
                level: CheckLevel::Warn,
                detail: "仅保存配置，不安装系统；Windows 11 x64 需要经核验的 UEFI 固件、Secure Boot 与 TPM 2.0 组件。当前 preview.3 仅含 Ubuntu EDK2，不能冒用为 Windows 固件；概览预检会列出缺口与下一步，不会把仅配置称可安装"
                    .to_owned(),
            });
        } else {
            checks.push(Check {
                label: "运行环境",
                level: CheckLevel::Warn,
                detail: "尚未配置；保存后虚拟机保持已关机，安装或启动前需要先配置运行环境"
                    .to_owned(),
            });
        }
        checks.push(Check {
            label: "目标磁盘",
            level: CheckLevel::Pass,
            detail: "不会创建或删除虚拟磁盘；已有目录不会被覆盖".to_owned(),
        });
        if self.family == GuestFamily::Macos {
            checks.push(Check {
                label: "许可与实验性",
                level: CheckLevel::Warn,
                detail: "Windows 上的 macOS ARM 属于实验性，Apple 许可与硬件范围尚未核验"
                    .to_owned(),
            });
        }
        checks
    }

    /// Persist the configuration. Success closes the wizard; failure keeps every
    /// input and shows the structured error. No install task is created.
    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.saved || self.importing() {
            if self.importing() {
                self.error = Some(UiError::new(
                    "TAOVM_WIZARD_IMAGE_BUSY",
                    "镜像仍在导入",
                    Some("等待导入完成，或先取消；取消不会写入任何引用"),
                ));
                cx.notify();
            }
            return;
        }
        let spec = match self.build_spec(cx) {
            Ok(spec) => spec,
            Err(error) => {
                self.error = Some(error);
                cx.notify();
                return;
            }
        };
        self.busy = true;
        self.error = None;
        let backend = self.backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.create_machine(spec) })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(machine) => {
                        this.saved = true;
                        if let Some(parent) = this.parent.upgrade() {
                            // Use the main window handle so the success callback can
                            // inspect the actual 790×600 width and collapse only its
                            // narrow overlay drawer; the wizard window is closing.
                            let _ = this.parent_window.update(cx, |_, main_window, app_cx| {
                                parent.update(app_cx, |workbench, cx| {
                                    workbench.on_machine_created(machine, main_window, cx)
                                });
                            });
                        }
                        let _ = this
                            .parent_window
                            .update(cx, |_, window, _| window.activate_window());
                        window.remove_window();
                    }
                    Err(error) => {
                        // A stale binding means the catalog changed while the
                        // wizard was open. Reload it so the invalid selection is
                        // cleared and the user sees which image disappeared.
                        let stale =
                            error.code() == taovm_application::ServiceErrorCode::ImageStaleBinding;
                        this.error = Some(error.into());
                        if stale {
                            this.reload_images(cx);
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Title bar for the child window. Uses the shared Windows-safe bar so the
    /// drag region never swallows clicks on interactive controls.
    fn render_title_bar(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let left = h_flex()
            .items_center()
            .gap_2()
            .child(components::themed_brand_mark(::gpui::rems(1.5), cx))
            .child(div().text_size(px(13.)).font_semibold().child("新建虚拟机"))
            .into_any_element();
        titlebar::window_title_bar("wizard-titlebar", left, None, window, cx)
    }

    /// Step header with numbered circles. Labels collapse to numbers in a narrow
    /// window, but the sequence remains visible.
    fn render_steps(&self, cx: &mut Context<Self>, narrow: bool) -> impl IntoElement {
        let labels = ["操作系统", "安装镜像", "硬件配置", "确认"];
        let mut row = h_flex().w_full().items_center().gap_2();
        for (index, label) in labels.into_iter().enumerate() {
            let active = index == self.step;
            let done = index < self.step;
            row = row.child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .size(px(22.))
                            .rounded(px(11.))
                            .bg(if active || done {
                                cx.theme().primary
                            } else {
                                cx.theme().muted
                            })
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(11.5))
                            .font_semibold()
                            .text_color(if active || done {
                                cx.theme().primary_foreground
                            } else {
                                cx.theme().muted_foreground
                            })
                            .child(if done {
                                "✓".to_owned()
                            } else {
                                (index + 1).to_string()
                            }),
                    )
                    .when(!narrow, |this| {
                        this.child(
                            div()
                                .text_size(px(11.5))
                                .when(active, |this| this.font_semibold())
                                .text_color(if active {
                                    cx.theme().foreground
                                } else {
                                    cx.theme().muted_foreground
                                })
                                .child(label),
                        )
                    }),
            );
            if index < labels.len() - 1 {
                row = row.child(div().flex_1().h(px(1.)).bg(cx.theme().border));
            }
        }
        row
    }
}

impl Focusable for WizardView {
    /// 根焦点是 Esc 与步骤切换后的稳定回退目标。
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for WizardView {
    /// Render one step, the error panel and the fixed footer. The body scrolls;
    /// the footer never moves off-screen.
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let narrow = window.bounds().size.width < px(760.);
        let body = match self.step {
            0 => self.render_family_step(cx),
            1 => self.render_source_step(cx),
            2 => self.render_hardware_step(window, cx),
            _ => self.render_confirm_step(cx),
        };
        let error = self.render_error(cx);
        let fatal = self
            .preflight(cx)
            .iter()
            .any(|check| check.level == CheckLevel::Fail);

        let footer = h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_3()
            .px(px(24.))
            .py_3()
            .border_t_1()
            .border_color(cx.theme().border)
            .child(
                Button::new("wizard-cancel")
                    .ghost()
                    .label("取消")
                    .disabled(self.busy)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.should_close(window, cx);
                    })),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .when(self.step > 0, |this| {
                        this.child(
                            Button::new("wizard-back")
                                .secondary()
                                .label("上一步")
                                .disabled(self.busy)
                                .on_click(cx.listener(|this, _, _window, cx| this.back(cx))),
                        )
                    })
                    .child(if self.step == 3 {
                        Button::new("wizard-save")
                            .primary()
                            .label("保存配置")
                            .disabled(self.busy || fatal)
                            .on_click(cx.listener(|this, _, window, cx| this.save(window, cx)))
                    } else {
                        Button::new("wizard-next")
                            .primary()
                            .label("下一步")
                            .disabled(self.busy)
                            .on_click(cx.listener(|this, _, window, cx| this.next(window, cx)))
                    }),
            );

        v_flex()
            .id("taovm-wizard")
            .key_context(shortcuts::CONTEXT_WIZARD)
            .size_full()
            .track_focus(&self.focus_handle)
            .on_action(
                cx.listener(|this, _: &crate::actions::CloseOverlay, window, cx| {
                    this.should_close(window, cx);
                }),
            )
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.render_title_bar(window, cx))
            .child(
                v_flex()
                    .w_full()
                    .gap_4()
                    .px(px(24.))
                    .pt(px(16.))
                    .pb_3()
                    .child(self.render_steps(cx, narrow)),
            )
            .child(
                div()
                    .id("wizard-scroll")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scroll()
                    .track_scroll(&self.scroll)
                    .child(
                        v_flex()
                            .w_full()
                            .max_w(px(860.))
                            .mx_auto()
                            .px(px(24.))
                            .pb_4()
                            .gap_4()
                            .when(self.error.is_some(), |this| this.child(error))
                            .child(body),
                    ),
            )
            .child(footer)
    }
}

/// Raw resource fields before they are parsed into a `MachineSpec`. Keeping
/// them as text preserves invalid user input for inline validation.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WizardResources {
    cpu: String,
    memory_gb: String,
    disk_gb: String,
    network: NetworkMode,
}

/// Which resource fields the user changed explicitly. Unedited fields follow
/// the resolved global/system defaults; explicit values survive family/arch
/// changes as long as they remain available for the selected guest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct WizardEditedResources {
    cpu: bool,
    memory: bool,
    disk: bool,
    network: bool,
}

/// Compute the next draft resource values for a guest change.
///
/// Precedence: explicit user input is kept when valid; only a hard system
/// constraint (macOS memory floor, network unavailable for the guest) replaces
/// it. Untouched fields follow the resolved global defaults, which already
/// applied host/guest availability.
fn reconcile_wizard_resources(
    current: &WizardResources,
    edited: WizardEditedResources,
    resolved: &NewMachineDefaults,
    scope: NetworkScope,
    family: GuestFamily,
) -> WizardResources {
    let mut next = current.clone();
    if !edited.cpu {
        next.cpu = resolved.cpu_count.to_string();
    }
    if !edited.memory {
        next.memory_gb = (resolved.memory_mib / 1024).to_string();
    } else if family == GuestFamily::Macos {
        // Even an explicit memory value below the macOS hard floor cannot be
        // saved; move to the resolved recommendation/minimum instead of letting
        // the user discover it only on the final preflight.
        if let Ok(value) = current.memory_gb.trim().parse::<u64>()
            && value < 12
        {
            next.memory_gb = (resolved.memory_mib / 1024).max(12).to_string();
        }
    }
    if !edited.disk {
        next.disk_gb = resolved.disk_gib.to_string();
    }
    next.network = if edited.network {
        if scope.supports(&current.network) {
            current.network.clone()
        } else {
            scope.preferred_mode()
        }
    } else {
        resolved.network.clone()
    };
    next
}

/// Small label/help/control block used by the hardware step.
fn parse_number<T>(value: &str, field: &'static str) -> Result<T, UiError>
where
    T: std::str::FromStr,
{
    value.trim().parse::<T>().map_err(|_| {
        UiError::new(
            "TAOVM_WIZARD_NUMBER",
            format!("「{field}」需要整数"),
            Some("输入范围内的整数后再继续"),
        )
    })
}

/// Suggest a name that does not collide with an existing machine. The suffix
/// stays readable and remains within the domain's 64-character limit.
fn suggest_name(family: GuestFamily, existing: &[String]) -> String {
    let base = format!("{} 虚拟机", family.label());
    if !existing.iter().any(|name| name == &base.to_lowercase()) {
        return base;
    }
    for index in 2..1000 {
        let candidate = format!("{base} {index}");
        if !existing
            .iter()
            .any(|name| name == &candidate.to_lowercase())
        {
            return candidate;
        }
    }
    base
}

/// Network display shared with the summary.
fn network_label(network: &NetworkMode) -> String {
    match network {
        NetworkMode::Nat => "NAT".to_owned(),
        NetworkMode::Bridged { interface } => format!("桥接 · {interface}"),
        NetworkMode::HostOnly => "仅主机".to_owned(),
        NetworkMode::Disconnected => "断开".to_owned(),
    }
}

/// Text input helper with a placeholder.
fn text_input(
    window: &mut Window,
    cx: &mut Context<WizardView>,
    placeholder: &'static str,
    value: &str,
) -> Entity<InputState> {
    let input = cx.new(|cx| InputState::new(window, cx).placeholder(placeholder));
    if !value.is_empty() {
        input.update(cx, |state, cx| state.set_value(value, window, cx));
    }
    input
}

#[cfg(test)]
mod tests {
    use super::{
        GuestFamily, NetworkMode, NetworkScope, NewMachineDefaults, WizardEditedResources,
        WizardResources, parse_number, reconcile_wizard_resources, suggest_name,
    };

    /// A family/arch change updates untouched fields from the resolved defaults,
    /// while explicit fields stay put unless a hard availability rule applies.
    #[test]
    fn family_change_keeps_explicit_choices_and_reconciles_unavailable_ones() {
        let resolved = NewMachineDefaults {
            cpu_count: 8,
            memory_mib: 16 * 1024,
            disk_gib: 100,
            network: NetworkMode::Nat,
        };
        let current = WizardResources {
            cpu: "6".to_owned(),
            memory_gb: "8".to_owned(),
            disk_gb: "64".to_owned(),
            network: NetworkMode::HostOnly,
        };
        // Explicit CPU/disk/network stay; explicit macOS memory below 12 GB is
        // raised to the resolved floor; everything else follows defaults.
        let edited = WizardEditedResources {
            cpu: true,
            memory: true,
            disk: true,
            network: true,
        };
        let next = reconcile_wizard_resources(
            &current,
            edited,
            &resolved,
            NetworkScope::nat_only(),
            GuestFamily::Macos,
        );
        assert_eq!(next.cpu, "6");
        assert_eq!(next.memory_gb, "16");
        assert_eq!(next.disk_gb, "64");
        assert_eq!(next.network, NetworkMode::Nat);

        // Untouched fields follow the resolved defaults for a fresh guest.
        let next = reconcile_wizard_resources(
            &current,
            WizardEditedResources::default(),
            &resolved,
            NetworkScope::nat_only(),
            GuestFamily::Macos,
        );
        assert_eq!(next.cpu, "8");
        assert_eq!(next.memory_gb, "16");
        assert_eq!(next.disk_gb, "100");
        assert_eq!(next.network, NetworkMode::Nat);

        // An explicit network mode supported by the new guest is preserved.
        let current = WizardResources {
            network: NetworkMode::Disconnected,
            ..current
        };
        let next = reconcile_wizard_resources(
            &current,
            WizardEditedResources {
                network: true,
                ..WizardEditedResources::default()
            },
            &resolved,
            NetworkScope::nat_only(),
            GuestFamily::Windows,
        );
        assert_eq!(next.network, NetworkMode::Nat);
    }

    /// Numeric parsing is shared by the wizard's CPU, memory and disk fields; an
    /// empty or non-numeric value must produce a field-specific error rather than
    /// an accidental zero.
    #[test]
    fn numeric_fields_reject_empty_and_text() {
        assert_eq!(parse_number::<u16>(" 4 ", "处理器").unwrap(), 4);
        assert!(parse_number::<u16>("", "处理器").is_err());
        assert!(parse_number::<u16>("abc", "处理器").is_err());
        assert!(parse_number::<u64>("-1", "内存").is_err());
    }

    /// Suggested names must not collide with an existing key and must stay
    /// readable for repeated creations.
    #[test]
    fn suggested_names_avoid_existing_keys() {
        let existing = vec!["windows 虚拟机".to_owned()];
        let first = suggest_name(GuestFamily::Windows, &existing);
        assert_eq!(first, "Windows 虚拟机 2");
        let mut existing = existing;
        existing.push(first.to_lowercase());
        assert_eq!(
            suggest_name(GuestFamily::Windows, &existing),
            "Windows 虚拟机 3"
        );
        assert_eq!(suggest_name(GuestFamily::Linux, &[]), "Linux 虚拟机");
    }
}
