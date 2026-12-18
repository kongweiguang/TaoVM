// @author kongweiguang

//! Native settings window.
//!
//! Settings is a separate GPUI window with its own focus domain. Appearance is
//! the only setting that is fully persisted in this phase; every other category
//! either shows a real read-only fact (data root, shortcuts, host) or names the
//! missing backend. There are no decorative switches that do nothing.

use crate::{actions::CloseOverlay, components, error::UiError, shortcuts, titlebar};
use ::gpui::{
    AnyElement, AnyWindowHandle, App, Context, Entity, FocusHandle, Focusable, Global, IntoElement,
    ParentElement as _, Render, Styled as _, Subscription, Task, Window, div, px,
};
use gpui_kit::component::{
    ActiveTheme as _, IconName, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    v_flex,
};
use gpui_kit::*;
use std::sync::Arc;
use taovm_application::host::HostProbeRequest;
use taovm_application::runtime::RuntimeImportRequest;
use taovm_application::{CancelToken, ControlFeedback, LocalControlHost, WorkbenchBackend};
use taovm_domain::HostPlatform;

mod control;
pub(crate) mod defaults;
mod host_environment;
mod runtime_setup;
mod sections;

/// Latest user-edited probe inputs.
///
/// The settings window publishes them before each run; the workbench observes the
/// global and persists the value into `ui-state.json`. That keeps the view free
/// of filesystem access while still restoring explicitly supplied paths.
#[derive(Clone, Default)]
pub struct HostProbeInputs(pub HostProbeRequest);

impl Global for HostProbeInputs {}

/// Fixed settings categories from the reviewed design. The order is the nav
/// order and the search walks the same list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsSection {
    General,
    Appearance,
    Defaults,
    Storage,
    Runtime,
    Network,
    Interop,
    Input,
    Mcp,
    Privacy,
    Updates,
    Diagnostics,
    About,
}

impl SettingsSection {
    /// 全部分类，顺序与设计稿一致。
    pub const ALL: [Self; 13] = [
        Self::General,
        Self::Appearance,
        Self::Defaults,
        Self::Storage,
        Self::Runtime,
        Self::Network,
        Self::Interop,
        Self::Input,
        Self::Mcp,
        Self::Privacy,
        Self::Updates,
        Self::Diagnostics,
        Self::About,
    ];

    /// 稳定的界面展示文本，不用于持久化或分支判断。
    pub fn label(self) -> &'static str {
        match self {
            Self::General => "通用",
            Self::Appearance => "外观",
            Self::Defaults => "默认配置",
            Self::Storage => "存储",
            Self::Runtime => "运行环境",
            Self::Network => "网络",
            Self::Interop => "宿主互通",
            Self::Input => "输入与快捷键",
            Self::Mcp => "AI 与 MCP",
            Self::Privacy => "安全与隐私",
            Self::Updates => "下载与更新",
            Self::Diagnostics => "开发与诊断",
            Self::About => "关于",
        }
    }

    /// 分类用同一套线性图标，固定槽位由导航组件提供。
    fn icon(self) -> gpui_kit::assets::IconName {
        use gpui_kit::assets::IconName as Glyph;
        match self {
            Self::General => Glyph::Settings2,
            Self::Appearance => Glyph::Palette,
            Self::Defaults => Glyph::SlidersHorizontal,
            Self::Storage => Glyph::HardDrive,
            Self::Runtime => Glyph::Cpu,
            Self::Network => Glyph::Network,
            Self::Interop => Glyph::Cable,
            Self::Input => Glyph::Keyboard,
            Self::Mcp => Glyph::Bot,
            Self::Privacy => Glyph::Shield,
            Self::Updates => Glyph::Download,
            Self::Diagnostics => Glyph::Activity,
            Self::About => Glyph::Info,
        }
    }

    /// 搜索关键词；只用于分类过滤，不参与持久化。
    fn keywords(self) -> &'static str {
        match self {
            Self::General => "启动 窗口 语言 托盘 恢复",
            Self::Appearance => "浅色 深色 跟随系统 主题 减少动画 密度",
            Self::Defaults => "默认配置 全局 新建 处理器 内存 磁盘 网络 保存",
            Self::Storage => "数据目录 存储 磁盘 清理 迁移",
            Self::Runtime => "运行环境 运行时 固件 驱动 加速 诊断",
            Self::Network => "nat 桥接 网卡 端口 代理 网络",
            Self::Interop => "tools 剪贴板 共享 文件夹 ssh kerminal",
            Self::Input => "快捷键 键盘 组合键 输入法 焦点",
            Self::Mcp => "mcp 客户端 配对 授权 配置 记事 权限",
            Self::Privacy => "安全 隐私 凭据 密钥库 操作记录 授权",
            Self::Updates => "更新 下载 版本 升级",
            Self::Diagnostics => "诊断 日志 恢复 性能 故障 导出",
            Self::About => "版本 构建 许可 项目 关于",
        }
    }

    /// 搜索同时匹配分类名和关键词。
    fn matches(self, query: &str) -> bool {
        if query.is_empty() {
            return true;
        }
        let query = query.to_lowercase();
        self.label().to_lowercase().contains(&query)
            || self.keywords().to_lowercase().contains(&query)
    }
}

/// Everything the workbench hands to a new settings window.
///
/// Grouping the arguments keeps the constructor readable and makes the source of
/// each value explicit: the view receives loaded preferences, the display-only
/// data root and the backend handle, and never reads those itself.
pub struct SettingsSeed {
    pub host: HostPlatform,
    pub section: SettingsSection,
    pub data_root: String,
    pub notices: Vec<String>,
    pub parent_window: AnyWindowHandle,
    pub backend: Arc<dyn WorkbenchBackend>,
    /// User channel of the local AI control host. Missing pipe/secret code never
    /// enters the view: every action goes through this contract.
    pub control: Arc<dyn LocalControlHost>,
    pub host_probe_request: HostProbeRequest,
}

/// The settings view. It holds no machine mutation path; the only writable
/// setting here is the global appearance preference.
pub struct SettingsView {
    host: HostPlatform,
    section: SettingsSection,
    search: Entity<InputState>,
    data_root: String,
    notices: Vec<String>,
    parent_window: AnyWindowHandle,
    focus_handle: FocusHandle,
    clear_search_pending: bool,
    backend: Arc<dyn WorkbenchBackend>,
    /// Local control host; the MCP page and conditional titlebar pill read the same object.
    control: Arc<dyn LocalControlHost>,
    control_page: control::ControlPageState,
    control_poll: Option<Task<()>>,
    _control_window_closed: Subscription,
    /// Cached client snippet: computing it checks the sibling executable on disk,
    /// which must not happen on every render. It is rebuilt when the client-name
    /// field changes, because the name is part of the snippet's identity selector.
    client_config: taovm_application::ControlClientConfig,
    /// Name of the MCP client this snippet is for. Each client needs its own name
    /// so it gets its own identity and can be approved and revoked separately.
    client_name_input: Entity<InputState>,
    /// Pairing code typed by the user. It is never filled from the client and is
    /// cleared after a completed approval.
    pair_code_input: Entity<InputState>,
    /// Set after a successful approval so the next frame clears the code field
    /// without this module needing the window handle.
    clear_pair_code_pending: bool,
    host_probe: host_environment::HostEnvironmentState,
    runtime_setup: runtime_setup::RuntimeSetupState,
    runtime_dir_input: Entity<InputState>,
    firmware_input: Entity<InputState>,
    defaults: defaults::DefaultsEditor,
    defaults_cpu_input: Entity<InputState>,
    defaults_memory_input: Entity<InputState>,
    defaults_disk_input: Entity<InputState>,
    available_default_networks: Vec<taovm_domain::NetworkMode>,
    /// Committed defaults received while this window was open; applied to the
    /// input entities on the next render, which is the only place with a Window.
    defaults_sync_pending: Option<taovm_application::NewMachineDefaults>,
    _search_subscription: Subscription,
    _pair_code_subscription: Subscription,
    _client_name_subscription: Subscription,
    _defaults_cpu_subscription: Subscription,
    _defaults_memory_subscription: Subscription,
    _defaults_disk_subscription: Subscription,
    _defaults_feedback_subscription: Subscription,
    _defaults_snapshot_subscription: Subscription,
}

impl SettingsView {
    /// Build the window with the requested category preselected. The caller
    /// supplies a [`SettingsSeed`] so the probe runs through the application
    /// contract and the explicit asset paths come from preferences.
    pub fn new(window: &mut Window, cx: &mut Context<Self>, seed: SettingsSeed) -> Self {
        let SettingsSeed {
            host,
            section,
            data_root,
            notices,
            parent_window,
            backend,
            control,
            host_probe_request,
        } = seed;
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("搜索设置"));
        // The pairing code is typed by the user. It is deliberately a plain input
        // that is cleared after approval: the client's own window shows the code,
        // and prefilling it would turn "user confirms" into a click-through.
        let pair_code_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("例如 ABCD-EFGH（显示在客户端窗口）")
        });
        // The client name is the identity selector in the copied snippet. Empty by
        // default: a shared default name is exactly what lets one approval cover
        // every MCP host, so the user has to name each client explicitly.
        let client_name_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("例如 codex、claude-desktop（每个客户端不同）")
        });
        let control_snapshot = control.snapshot();
        let client_config = control.client_config(None);
        let runtime_dir_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("例如 D:\\TaoVM\\runtimes\\stambha-hosted\\preview.3")
        });
        if let Some(runtime_dir) = host_probe_request.runtime_dir.clone() {
            runtime_dir_input.update(cx, |state, cx| state.set_value(runtime_dir, window, cx));
        }
        let firmware_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("例如 D:\\firmware\\stambha-amd-wire3.efi")
        });
        if let Some(firmware) = host_probe_request.firmware_paths.first().cloned() {
            firmware_input.update(cx, |state, cx| state.set_value(firmware, window, cx));
        }
        // Global new-machine defaults came from the same preferences snapshot the
        // workbench already loaded. Read it here instead of seeding another copy
        // through SettingsSeed, so old callers need no extra argument and the
        // values cannot diverge from the persisted file.
        let persisted_defaults = cx
            .try_global::<crate::workbench::PreferencesSnapshot>()
            .map(|snapshot| snapshot.0.new_machine_defaults.clone())
            .unwrap_or_default();
        let guest_scopes = defaults::host_guest_scopes(backend.as_ref());
        let available_default_networks = defaults::available_networks(host, &guest_scopes);
        let defaults_editor =
            defaults::DefaultsEditor::new(persisted_defaults, &available_default_networks);
        let defaults_cpu_input = cx.new(|cx| InputState::new(window, cx).placeholder("核"));
        defaults_cpu_input.update(cx, |state, cx| {
            state.set_value(defaults_editor.baseline.cpu_count.to_string(), window, cx)
        });
        let defaults_memory_input = cx.new(|cx| InputState::new(window, cx).placeholder("GiB"));
        defaults_memory_input.update(cx, |state, cx| {
            state.set_value(
                (defaults_editor.baseline.memory_mib / 1024).to_string(),
                window,
                cx,
            )
        });
        let defaults_disk_input = cx.new(|cx| InputState::new(window, cx).placeholder("GB"));
        defaults_disk_input.update(cx, |state, cx| {
            state.set_value(defaults_editor.baseline.disk_gib.to_string(), window, cx)
        });
        // The settings window only observes the workbench-owned result; creating a
        // default here lets the page open in isolation without panicking on the
        // first render, while the workbench replaces it when the save settles.
        if cx.try_global::<defaults::DefaultsSaveFeedback>().is_none() {
            cx.set_global(defaults::DefaultsSaveFeedback::default());
        }
        if cx
            .try_global::<crate::workbench::PreferencesSnapshot>()
            .is_none()
        {
            cx.set_global(crate::workbench::PreferencesSnapshot(
                taovm_application::WorkbenchPreferences::default(),
            ));
        }
        let defaults_cpu_subscription = cx.subscribe_in(
            &defaults_cpu_input,
            window,
            |this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.defaults.on_edit();
                    cx.notify();
                }
            },
        );
        let defaults_memory_subscription = cx.subscribe_in(
            &defaults_memory_input,
            window,
            |this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.defaults.on_edit();
                    cx.notify();
                }
            },
        );
        let defaults_disk_subscription = cx.subscribe_in(
            &defaults_disk_input,
            window,
            |this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.defaults.on_edit();
                    cx.notify();
                }
            },
        );
        let defaults_feedback_subscription =
            cx.observe_global::<defaults::DefaultsSaveFeedback>(|this, cx| {
                let feedback = cx.global::<defaults::DefaultsSaveFeedback>().clone();
                let current = this.parsed_defaults(cx).ok();
                if this.defaults.apply_feedback(&feedback, current.as_ref()) {
                    cx.notify();
                }
            });
        // A save started before this window opened may commit later; observe the
        // durable snapshot so a reopened settings window never stays on an old
        // baseline and never treats an uncommitted value as saved.
        let defaults_snapshot_subscription = cx
            .observe_global::<crate::workbench::PreferencesSnapshot>(|this, cx| {
                let committed = cx
                    .global::<crate::workbench::PreferencesSnapshot>()
                    .0
                    .new_machine_defaults
                    .clone();
                if this.defaults.baseline == committed {
                    return;
                }
                let current = this.parsed_defaults(cx).ok();
                if this
                    .defaults
                    .sync_from_store(committed.clone(), current.as_ref())
                {
                    this.defaults_sync_pending = Some(committed);
                }
                cx.notify();
            });
        let subscription = cx.subscribe_in(
            &search,
            window,
            |this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.sync_control_poll(cx);
                    cx.notify();
                }
            },
        );
        let pair_code_subscription = cx.subscribe_in(
            &pair_code_input,
            window,
            |this, _input, event: &InputEvent, _window, cx| match event {
                InputEvent::PressEnter { .. } => this.approve_pairing(cx),
                // The approve button is disabled until a code is present, so the
                // frame has to follow the field.
                InputEvent::Change => cx.notify(),
                _ => {}
            },
        );
        // Rebuild the snippet for the name being typed. The name is the identity
        // selector, so the preview must follow the field; rebuilding on change
        // keeps render free of the sibling-executable check.
        let client_name_subscription = cx.subscribe_in(
            &client_name_input,
            window,
            |this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.refresh_client_config(cx);
                    cx.notify();
                }
            },
        );
        let focus_handle = cx.focus_handle();
        let initial_focus = focus_handle.clone();
        window.defer(cx, move |window, cx| {
            window.focus(&initial_focus, cx);
        });
        // Start the first probe after the first frame instead of inside the
        // constructor or render: the window opens immediately and the PowerShell
        // call/hashing happens on the background executor.
        let probe_weak = cx.entity().downgrade();
        window.defer(cx, move |_window, cx| {
            if let Some(this) = probe_weak.upgrade() {
                this.update(cx, |this, cx| this.maybe_start_probe(cx));
            }
        });
        let control_weak = cx.entity().downgrade();
        window.defer(cx, move |_window, cx| {
            let _ = control_weak.update(cx, |this, cx| this.sync_control_poll(cx));
        });
        // The workbench can retain the view entity after its window closes.
        // Tie cancellation to window closure, including direct removal via Esc.
        let settings_id = window.window_handle().window_id();
        let control_weak = cx.entity().downgrade();
        let control_window_closed = cx.on_window_closed(move |cx, closed_id| {
            if closed_id == settings_id {
                let _ = control_weak.update(cx, |this, _| this.control_poll = None);
            }
        });
        let parent_for_close = parent_window;
        // Closing the settings window must not leave a probe running against a
        // dead view; the worker observes this token between stages and hashes.
        let weak = cx.entity().downgrade();
        window.on_window_should_close(cx, move |_window, cx| {
            // An import copies and registers a runtime; closing the settings window
            // must not hide a job that is still writing under the data root. Host
            // probing is cancelled immediately; the window stays open until the
            // import returns.
            let allow = weak
                .update(cx, |this, cx| {
                    this.cancel_probe(cx);
                    this.runtime_setup.task == runtime_setup::RuntimeTask::Idle
                })
                .unwrap_or(true);
            if allow {
                let _ = parent_for_close.update(cx, |_, window, _| window.activate_window());
            }
            allow
        });
        Self {
            host,
            section,
            search,
            data_root,
            notices,
            parent_window,
            focus_handle,
            clear_search_pending: false,
            backend,
            control,
            control_page: control::ControlPageState {
                snapshot: control_snapshot,
                ..control::ControlPageState::default()
            },
            control_poll: None,
            _control_window_closed: control_window_closed,
            client_config,
            client_name_input,
            pair_code_input,
            clear_pair_code_pending: false,
            host_probe: host_environment::HostEnvironmentState::default(),
            runtime_setup: runtime_setup::RuntimeSetupState::default(),
            runtime_dir_input,
            firmware_input,
            defaults: defaults_editor,
            defaults_cpu_input,
            defaults_memory_input,
            defaults_disk_input,
            available_default_networks,
            defaults_sync_pending: None,
            _search_subscription: subscription,
            _pair_code_subscription: pair_code_subscription,
            _client_name_subscription: client_name_subscription,
            _defaults_cpu_subscription: defaults_cpu_subscription,
            _defaults_memory_subscription: defaults_memory_subscription,
            _defaults_disk_subscription: defaults_disk_subscription,
            _defaults_feedback_subscription: defaults_feedback_subscription,
            _defaults_snapshot_subscription: defaults_snapshot_subscription,
        }
    }

    /// Rebuild the MCP snippet for the client name currently in the field.
    ///
    /// Calls into the host so the executable lookup and the JSON stay in one place
    /// (the page never builds a launch command itself). An empty field keeps the
    /// `<客户端名称>` template, which `taovm-mcp` rejects, so copying it before
    /// naming the client fails loudly instead of sharing one identity.
    fn refresh_client_config(&mut self, cx: &mut Context<Self>) {
        let name = self.client_name_input.read(cx).value().trim().to_owned();
        let label = if name.is_empty() {
            None
        } else {
            Some(name.as_str())
        };
        self.client_config = self.control.client_config(label);
    }

    /// Start one read-only probe on the background executor.
    ///
    /// The request is built from the two explicit path fields, published to the
    /// workbench through [`HostProbeInputs`] for persistence, and executed by the
    /// backend. The generation returned by `begin` discards a late result from an
    /// older run; render stays responsive because nothing here blocks.
    pub(super) fn start_probe(&mut self, cx: &mut Context<Self>) {
        if self.host_probe.is_running() {
            return;
        }
        let request = host_environment::request_from_inputs(
            self.runtime_dir_input.read(cx).value().as_ref(),
            self.firmware_input.read(cx).value().as_ref(),
        );
        cx.set_global(HostProbeInputs(request.clone()));
        let cancel = CancelToken::new();
        let generation = self.host_probe.begin(cancel.clone());
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.probe_host_environment(request, &cancel) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this
                    .host_probe
                    .apply(generation, result.map_err(UiError::from))
                {
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    /// Whether a runtime import is still writing under the data root. The main
    /// window uses this to block exit; the settings window uses it to stay open.
    pub(crate) fn runtime_task_running(&self) -> bool {
        self.runtime_setup.task != runtime_setup::RuntimeTask::Idle
    }

    /// Start one read-only runtime inspection on the background executor.
    ///
    /// The field value is the user's explicit directory; there is no scan. The
    /// result is applied through a generation so a late run cannot overwrite a
    /// newer import.
    pub(super) fn start_runtime_inspect(&mut self, cx: &mut Context<Self>) {
        if self.runtime_setup.task != runtime_setup::RuntimeTask::Idle {
            return;
        }
        let source = self.runtime_dir_input.read(cx).value().trim().to_owned();
        if source.is_empty() {
            self.runtime_setup.error = Some(UiError::new(
                "TAOVM_UI_RUNTIME_PATH",
                "请先填写运行时目录",
                Some("指向已解包的 stambha-arm64-preview.3，TaoVM 不会自动扫描"),
            ));
            cx.notify();
            return;
        }
        let generation = self.runtime_setup.begin_inspect();
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.inspect_runtime_source(&source) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this
                    .runtime_setup
                    .apply_inspection(generation, result.map_err(UiError::from))
                {
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    /// Stage and register the inspected runtime. The UI only asks; verification,
    /// copying and registry writes happen in the manager.
    pub(super) fn start_runtime_import(&mut self, cx: &mut Context<Self>) {
        if !self.runtime_setup.can_import() {
            return;
        }
        let source = self.runtime_dir_input.read(cx).value().trim().to_owned();
        let firmware = self.firmware_input.read(cx).value().trim().to_owned();
        // The same explicit paths are the bind-time firmware source. Publishing
        // them here lets the machine page's AMD toggle work even when the user
        // did not run the host probe first; the workbench persists the value.
        cx.set_global(HostProbeInputs(host_environment::request_from_inputs(
            &source, &firmware,
        )));
        let request = RuntimeImportRequest {
            source_dir: source,
            trusted_source_confirmed: true,
            user_firmware_path: (!firmware.is_empty()).then_some(firmware),
        };
        let cancel = CancelToken::new();
        let generation = self.runtime_setup.begin_import();
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.import_runtime(request, &cancel) })
                .await;
            let _ = this.update(cx, |this, cx| {
                if this
                    .runtime_setup
                    .apply_import(generation, result.map_err(UiError::from))
                {
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    /// Request cancellation of the running probe.
    ///
    /// The status stays "正在取消" until the worker returns `Cancelled`, so the
    /// page never claims the probe stopped while PowerShell is still exiting.
    pub(super) fn cancel_probe(&mut self, cx: &mut Context<Self>) {
        if self.host_probe.request_cancel() {
            cx.notify();
        }
    }

    /// Start the first probe when the active category needs it.
    ///
    /// Failure and cancellation are not retried here: the reason stays visible
    /// and `start_probe` is only reachable from the user's "检测" action.
    fn maybe_start_probe(&mut self, cx: &mut Context<Self>) {
        if host_environment::should_auto_start(self.section, &self.host_probe) {
            self.start_probe(cx);
        }
    }

    /// Refresh on page entry, after a local action and on each visible poll.
    /// The snapshot is in-process, and only a changed snapshot needs a repaint.
    fn refresh_control(&mut self, cx: &mut Context<Self>) {
        let snapshot = self.control.snapshot();
        if self.control_page.apply_snapshot(snapshot) {
            cx.notify();
        }
    }

    /// Own one polling task while the MCP content is visible. Dropping the
    /// handle cancels it immediately when the category or search hides the page.
    fn sync_control_poll(&mut self, cx: &mut Context<Self>) {
        let query = if self.clear_search_pending {
            String::new()
        } else {
            self.query(cx)
        };
        let visible = control::mcp_visible(self.section, &query);
        let started = control::sync_poll_task(&mut self.control_poll, visible, || {
            cx.spawn(async move |this, cx| {
                loop {
                    cx.background_executor()
                        .timer(control::REFRESH_INTERVAL)
                        .await;
                    if this
                        .update(cx, |this, cx| this.refresh_control(cx))
                        .is_err()
                    {
                        break;
                    }
                }
            })
        });
        if started {
            self.refresh_control(cx);
        }
    }

    /// Store one action result and refresh the snapshot it may have changed.
    fn apply_control_feedback(&mut self, feedback: ControlFeedback, cx: &mut Context<Self>) {
        self.control_page.apply_feedback(feedback);
        self.refresh_control(cx);
        cx.notify();
    }

    /// Run one control action that only touches in-memory flags (enable, disable,
    /// takeover, resume). It is called directly because these are lock/store
    /// operations, not file writes.
    fn run_control_toggle(
        &mut self,
        action: fn(&dyn LocalControlHost) -> ControlFeedback,
        cx: &mut Context<Self>,
    ) {
        let feedback = action(self.control.as_ref());
        self.apply_control_feedback(feedback, cx);
    }

    /// Run one control action that may write the protected authorization file on a
    /// background executor, so the window never waits on DPAPI or disk I/O.
    fn run_control_io<F>(&mut self, action: F, cx: &mut Context<Self>)
    where
        F: FnOnce(Arc<dyn LocalControlHost>) -> ControlFeedback + Send + 'static,
    {
        let control = self.control.clone();
        cx.spawn(async move |this, cx| {
            let feedback = cx.background_spawn(async move { action(control) }).await;
            let _ = this.update(cx, |this, cx| this.apply_control_feedback(feedback, cx));
        })
        .detach();
    }

    /// Open the AI entry after the user explicitly asked for it.
    pub(super) fn enable_control(&mut self, cx: &mut Context<Self>) {
        self.run_control_toggle(|control| control.enable(), cx);
    }

    /// Close the entry; already issued requests are cancelled before committing.
    pub(super) fn disable_control(&mut self, cx: &mut Context<Self>) {
        self.run_control_toggle(|control| control.disable(), cx);
    }

    /// One-click stop: pause AI writes and cancel in-flight requests.
    pub(super) fn takeover_control(&mut self, cx: &mut Context<Self>) {
        self.run_control_toggle(|control| control.takeover(), cx);
    }

    /// Resume AI writes after a takeover.
    pub(super) fn resume_control(&mut self, cx: &mut Context<Self>) {
        self.run_control_toggle(|control| control.resume_control(), cx);
    }

    /// Approve the pending pairing with the code the user typed in this window.
    ///
    /// The code is read from the input at the moment of the click; it is never
    /// taken from a client message or the host snapshot.
    pub(super) fn approve_pairing(&mut self, cx: &mut Context<Self>) {
        let code = self.pair_code_input.read(cx).value().trim().to_owned();
        if !control::can_approve(&self.control_page.snapshot, &code) {
            return;
        }
        let control = self.control.clone();
        cx.spawn(async move |this, cx| {
            let feedback = cx
                .background_spawn(async move { control.approve_pairing(&code) })
                .await;
            let _ = this.update(cx, |this, cx| {
                let ok = feedback.ok;
                this.apply_control_feedback(feedback, cx);
                if ok {
                    // Clearing needs the window handle, so it is deferred to the
                    // next render. A wrong code stays visible for correction.
                    this.clear_pair_code_pending = true;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Decline the pending pairing.
    pub(super) fn deny_pairing_control(&mut self, cx: &mut Context<Self>) {
        self.run_control_io(|control| control.deny_pairing(), cx);
    }

    /// Revoke one client's long-term grant.
    pub(super) fn revoke_client_control(&mut self, client_id: String, cx: &mut Context<Self>) {
        self.run_control_io(move |control| control.revoke_client(&client_id), cx);
    }

    /// First click arms the revoke-all confirmation; the second performs it.
    pub(super) fn revoke_all_control(&mut self, cx: &mut Context<Self>) {
        if !self.control_page.revoke_all_armed {
            self.control_page.revoke_all_armed = true;
            cx.notify();
            return;
        }
        self.run_control_io(|control| control.revoke_all(), cx);
    }

    /// Drop the armed revoke-all confirmation without changing any grant.
    pub(super) fn cancel_revoke_all(&mut self, cx: &mut Context<Self>) {
        if self.control_page.revoke_all_armed {
            self.control_page.revoke_all_armed = false;
            cx.notify();
        }
    }

    /// Select a category from another window, such as the titlebar AI pill.
    /// Clear the search on the next frame so the requested category is visible
    /// and start the host probe when this category needs it.
    pub(crate) fn set_section(&mut self, section: SettingsSection, cx: &mut Context<Self>) {
        self.section = section;
        self.clear_search_pending = true;
        self.maybe_start_probe(cx);
        self.sync_control_poll(cx);
    }

    /// Parse the current defaults form using the same validation rules as the
    /// domain. Rendering calls this to show an inline error and disable Save;
    /// the click handler uses it again right before sending the request.
    fn parsed_defaults(&self, cx: &App) -> Result<taovm_application::NewMachineDefaults, UiError> {
        let cpu = self.defaults_cpu_input.read(cx).value().to_string();
        let memory = self.defaults_memory_input.read(cx).value().to_string();
        let disk = self.defaults_disk_input.read(cx).value().to_string();
        self.defaults.parse(&cpu, &memory, &disk)
    }

    /// Send the current draft to the workbench-owned preferences queue. The
    /// result arrives later through [`defaults::DefaultsSaveFeedback`]; the UI
    /// shows a saving state immediately so double clicks cannot queue twice.
    pub(super) fn save_defaults(&mut self, cx: &mut Context<Self>) {
        if self.defaults.save_state == defaults::DefaultsSaveState::Saving {
            return;
        }
        let Ok(draft) = self.parsed_defaults(cx) else {
            cx.notify();
            return;
        };
        let request_id = self.defaults.begin_save(draft.clone());
        cx.set_global(defaults::DefaultsSaveRequest {
            request_id,
            defaults: draft,
        });
        cx.notify();
    }

    /// Retry the exact last submitted defaults after a visible save failure.
    pub(super) fn retry_defaults(&mut self, cx: &mut Context<Self>) {
        if self.defaults.save_state == defaults::DefaultsSaveState::Saving {
            return;
        }
        if let Some((request_id, defaults)) = self.defaults.retry() {
            cx.set_global(defaults::DefaultsSaveRequest {
                request_id,
                defaults,
            });
            cx.notify();
        }
    }

    /// Choose one default network mode; availability is filtered in rendering,
    /// and the editor remembers the explicit choice against later family changes.
    pub(super) fn choose_defaults_network(
        &mut self,
        network: taovm_domain::NetworkMode,
        cx: &mut Context<Self>,
    ) {
        if self.defaults.save_state == defaults::DefaultsSaveState::Saving {
            return;
        }
        self.defaults.choose_network(network);
        cx.notify();
    }

    /// 当前搜索词；空值表示按分类显示。
    fn query(&self, cx: &App) -> String {
        self.search.read(cx).value().trim().to_lowercase()
    }

    /// Select a category and clear the search so its content is visible.
    fn select(&mut self, section: SettingsSection, window: &mut Window, cx: &mut Context<Self>) {
        self.section = section;
        self.search
            .update(cx, |state, cx| state.set_value("", window, cx));
        self.maybe_start_probe(cx);
        self.sync_control_poll(cx);
        cx.notify();
    }

    /// Title bar for the independent settings window. Uses the shared
    /// Windows-safe bar so interactive controls are never inside the drag
    /// region.
    fn render_title_bar(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let left = h_flex()
            .items_center()
            .gap_2()
            .child(components::themed_brand_mark(px(20.), cx))
            .child(div().text_size(px(13.)).font_semibold().child("设置"))
            .into_any_element();
        titlebar::window_title_bar("settings-titlebar", left, None, window, cx)
    }

    /// Left navigation with a search field at the top. At narrow widths the nav
    /// stays readable because this window has a 720px minimum.
    fn render_nav(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let query = self.query(cx);
        let mut nav = v_flex()
            .id("settings-nav")
            .w(::gpui::rems(13.))
            .h_full()
            .flex_shrink_0()
            .overflow_y_scroll()
            .gap_1()
            .p_3()
            .bg(cx.theme().sidebar)
            .border_r_1()
            .border_color(cx.theme().sidebar_border)
            .child(
                div().pb_2().child(
                    Input::new(&self.search)
                        .w_full()
                        .px_2()
                        .gap_2()
                        .prefix(components::nav_icon(IconName::Search, cx)),
                ),
            );
        for section in SettingsSection::ALL {
            if !section.matches(&query) {
                continue;
            }
            nav = nav.child(
                components::navigation_row(
                    format!("settings-nav-{}", section.label()),
                    section.icon(),
                    section.label(),
                    self.section == section && query.is_empty(),
                    cx,
                )
                .on_click(cx.listener(move |this, _, window, cx| this.select(section, window, cx))),
            );
        }
        if query.is_empty() {
            nav = nav.child(div().flex_1()).child(
                div()
                    .text_size(px(11.5))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child("设置窗口与工作台并存；关闭设置不会停止虚拟机。"),
            );
        } else {
            nav = nav.child(div().flex_1()).child(
                Button::new("settings-clear-search")
                    .secondary()
                    .small()
                    .w_full()
                    .label("清除搜索")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.search
                            .update(cx, |state, cx| state.set_value("", window, cx));
                        cx.notify();
                    })),
            );
        }
        nav
    }

    /// Content for one category. Search mode renders every matching category with
    /// a heading so the result keeps its context.
    fn render_content(&self, cx: &mut Context<Self>) -> AnyElement {
        let query = self.query(cx);
        let mut content = v_flex().w_full().max_w(px(700.)).gap_4();
        if query.is_empty() {
            content = content.child(self.render_section(self.section, cx));
        } else {
            let sections: Vec<_> = SettingsSection::ALL
                .into_iter()
                .filter(|section| section.matches(&query))
                .collect();
            if sections.is_empty() {
                return components::empty_state(
                    cx,
                    IconName::Search,
                    "没有匹配的设置",
                    "清除搜索词，或从左侧选择分类。",
                    None,
                )
                .into_any_element();
            }
            for section in sections {
                content = content
                    .child(
                        div()
                            .text_size(px(11.5))
                            .font_semibold()
                            .text_color(cx.theme().muted_foreground)
                            .child(section.label()),
                    )
                    .child(self.render_section(section, cx));
            }
        }
        content.into_any_element()
    }

    /// Dispatch one category body.
    fn render_section(&self, section: SettingsSection, cx: &mut Context<Self>) -> AnyElement {
        match section {
            SettingsSection::General => self.render_general(cx),
            SettingsSection::Appearance => self.render_appearance(cx),
            SettingsSection::Defaults => self.render_defaults(cx),
            SettingsSection::Storage => self.render_storage(cx),
            SettingsSection::Runtime => self.render_runtime(cx),
            SettingsSection::Network => self.render_network(cx),
            SettingsSection::Interop => self.render_interop(cx),
            SettingsSection::Input => self.render_input(cx),
            SettingsSection::Mcp => self.render_mcp(cx),
            SettingsSection::Privacy => self.render_privacy(cx),
            SettingsSection::Updates => self.render_updates(cx),
            SettingsSection::Diagnostics => self.render_diagnostics(cx),
            SettingsSection::About => self.render_about(cx),
        }
    }
}

impl Focusable for SettingsView {
    /// 设置窗口的独立焦点域；Esc 关闭时回到主窗口的打开入口。
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Drop for SettingsView {
    /// 所有销毁路径都要停止探测：Esc 的 `remove_window` 不会触发
    /// `on_window_should_close`，父窗口退出也可能直接丢弃视图。取消令牌是共享的，
    /// 后台 PowerShell/哈希在下一个阶段或分块边界看到后就会停止。
    fn drop(&mut self) {
        self.host_probe.request_cancel();
    }
}

impl Render for SettingsView {
    /// Compose title bar, nav and one scrolling content column.
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if std::mem::take(&mut self.clear_search_pending) {
            self.search
                .update(cx, |state, cx| state.set_value("", window, cx));
        }
        if std::mem::take(&mut self.clear_pair_code_pending) {
            self.pair_code_input
                .update(cx, |state, cx| state.set_value("", window, cx));
        }
        if let Some(defaults) = self.defaults_sync_pending.take() {
            self.defaults.network = defaults.network.clone();
            self.defaults_cpu_input.update(cx, |state, cx| {
                state.set_value(defaults.cpu_count.to_string(), window, cx)
            });
            self.defaults_memory_input.update(cx, |state, cx| {
                state.set_value((defaults.memory_mib / 1024).to_string(), window, cx)
            });
            self.defaults_disk_input.update(cx, |state, cx| {
                state.set_value(defaults.disk_gib.to_string(), window, cx)
            });
        }
        // First-frame probe start happens in the deferred callback registered by
        // the constructor, so render never spawns a task.
        v_flex()
            .id("taovm-settings")
            .key_context(shortcuts::CONTEXT_SETTINGS)
            .size_full()
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(|this, _: &CloseOverlay, window, cx| {
                // Esc calls `remove_window` directly, which does not run the
                // platform close hook; cancel here as well as in `Drop` so the
                // probe stops on every close path.
                this.cancel_probe(cx);
                let _ = this
                    .parent_window
                    .update(cx, |_, window, _| window.activate_window());
                window.remove_window();
            }))
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.render_title_bar(window, cx))
            .child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .child(self.render_nav(cx))
                    .child(
                        div()
                            .id("settings-scroll")
                            .flex_1()
                            .min_w_0()
                            .h_full()
                            .overflow_y_scroll()
                            .child(
                                div()
                                    .w_full()
                                    .max_w(px(760.))
                                    .mx_auto()
                                    .p_6()
                                    .child(self.render_content(cx)),
                            ),
                    ),
            )
    }
}
