// @author kongweiguang

//! Searchable configuration editor.
//!
//! The editor never invents a second validation table: values are parsed into a
//! candidate `MachineSpec`, the domain validates it against the host matrix, and
//! only changed fields are submitted. Effect badges come from `ConfigField`, so
//! the UI cannot claim a field is immediate when the domain defers it.

use super::{BusyKind, RetryAction, ShownError, ToastKind, Workbench};
use ::gpui::{
    App, AppContext as _, Context, Entity, FocusHandle, Focusable as _, Subscription, Window,
};
use gpui_kit::component::input::{InputEvent, InputState};
use taovm_application::ServiceErrorCode;
use taovm_domain::{
    ChangeEffect, ClipboardPolicy, ConfigChange, ConfigField, DisplayMode, Machine, MachineId,
    MachineName, MachineSpec, NetworkMode, PortForward, SharedFolder,
};

mod form;

use crate::error::UiError;

/// One editable category. The nav is intentionally smaller than the plan's
/// long-term 17 categories: only categories backed by real fields are shown, and
/// the advanced page explains what is not yet modeled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConfigCategory {
    General,
    Cpu,
    Memory,
    Disk,
    Display,
    Network,
    Clipboard,
    Shares,
    Tools,
    Advanced,
}

impl ConfigCategory {
    /// 导航顺序与配置页一致。
    const ALL: [Self; 10] = [
        Self::General,
        Self::Cpu,
        Self::Memory,
        Self::Disk,
        Self::Display,
        Self::Network,
        Self::Clipboard,
        Self::Shares,
        Self::Tools,
        Self::Advanced,
    ];

    /// 稳定的界面展示文本，不用于持久化或分支判断。
    fn label(self) -> &'static str {
        match self {
            Self::General => "常规",
            Self::Cpu => "处理器",
            Self::Memory => "内存",
            Self::Disk => "磁盘",
            Self::Display => "显示",
            Self::Network => "网络",
            Self::Clipboard => "剪贴板",
            Self::Shares => "共享",
            Self::Tools => "来宾工具",
            Self::Advanced => "高级",
        }
    }
}

/// One editable field. Immutable and firmware fields are shown read-only rather
/// than hidden, so the user does not conclude the setting does not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldId {
    Name,
    Description,
    Guest,
    Cpu,
    Memory,
    Disk,
    Display,
    Network,
    PortForwards,
    Clipboard,
    ClipboardImages,
    Shares,
    Tools,
    UbuntuToolsNetwork,
    Firmware,
}

impl FieldId {
    /// 所有字段按分类顺序排列，搜索会跨分类匹配。
    const ALL: [Self; 15] = [
        Self::Name,
        Self::Description,
        Self::Guest,
        Self::Cpu,
        Self::Memory,
        Self::Disk,
        Self::Display,
        Self::Network,
        Self::PortForwards,
        Self::Clipboard,
        Self::ClipboardImages,
        Self::Shares,
        Self::Tools,
        Self::UbuntuToolsNetwork,
        Self::Firmware,
    ];

    /// 字段所属分类；导航与搜索结果都使用同一映射。
    fn category(self) -> ConfigCategory {
        match self {
            Self::Name | Self::Description | Self::Guest => ConfigCategory::General,
            Self::Cpu => ConfigCategory::Cpu,
            Self::Memory => ConfigCategory::Memory,
            Self::Disk => ConfigCategory::Disk,
            Self::Display => ConfigCategory::Display,
            Self::Network => ConfigCategory::Network,
            Self::PortForwards => ConfigCategory::Network,
            Self::Clipboard | Self::ClipboardImages => ConfigCategory::Clipboard,
            Self::Shares => ConfigCategory::Shares,
            Self::Tools | Self::UbuntuToolsNetwork => ConfigCategory::Tools,
            Self::Firmware => ConfigCategory::Advanced,
        }
    }

    /// 对应的领域字段。标签、生效时机与待生效对照都走同一映射，否则字段改名或
    /// 改生效时机时界面会自相矛盾。
    fn config_field(self) -> ConfigField {
        match self {
            Self::Name => ConfigField::Name,
            Self::Description => ConfigField::Description,
            Self::Guest => ConfigField::Guest,
            Self::Cpu => ConfigField::CpuCount,
            Self::Memory => ConfigField::MemoryMib,
            Self::Disk => ConfigField::DiskGib,
            Self::Display => ConfigField::Display,
            Self::Network => ConfigField::Network,
            Self::PortForwards => ConfigField::PortForwards,
            Self::Clipboard => ConfigField::Clipboard,
            Self::ClipboardImages => ConfigField::ClipboardImages,
            Self::Shares => ConfigField::Shares,
            Self::Tools => ConfigField::GuestTools,
            Self::UbuntuToolsNetwork => ConfigField::UbuntuToolsNetwork,
            Self::Firmware => ConfigField::Firmware,
        }
    }

    /// 稳定的界面展示文本，不用于持久化或分支判断。
    fn label(self) -> &'static str {
        self.config_field().label()
    }

    /// 生效时机由领域字段决定；只读字段也走同一张表。
    fn effect(self) -> ChangeEffect {
        self.config_field().effect()
    }

    /// 说明解释影响，而不是复述字段名。
    fn help(self) -> &'static str {
        match self {
            Self::Name => "立即生效。名称不区分大小写和多余空格，重名会在保存时就地拒绝。",
            Self::Description => "立即生效。最多 512 个字符，不包含控制字符。",
            Self::Guest => "创建后不可修改。系统与架构由建机向导决定；需要其他架构时新建一台。",
            Self::Cpu => "保存后写入期望配置；运行中的改动会进入待生效列表。",
            Self::Memory => "运行中的改动在下次启动生效。macOS ARM 至少需要 12 GB。",
            Self::Disk => "运行中的改动在下次启动生效。这里不会删除或改写现有磁盘。",
            Self::Display => {
                "运行中的改动在下次启动生效。固定分辨率需在 320×240 至 8192×8192 之间。"
            }
            Self::Network => "桥接必须选择具体网卡；当前不会猜测或静默回退到 NAT。",
            Self::PortForwards => {
                "只在 NAT 下生效，且只绑定宿主回环地址。宿主端口固定、不可重复；启动前会用真实绑定检查冲突。"
            }
            Self::Clipboard => "保存剪贴板方向；实际复制粘贴需要 Tools 与已安装的系统。",
            Self::ClipboardImages => {
                "独立开启图片剪贴板（默认关闭）。仅同步有界 PNG；需双方协商能力、平台适配器就绪与当前焦点；未验证平台不会显示可用。"
            }
            Self::Shares => {
                "在「共享」页选择目录、确认权限或撤销访问；这里移除只改配置，不会撤销已确认的共享。"
            }
            Self::Tools => {
                "下次启动生效。Ubuntu 从系统盘启动时只有同时启用受限 Tools 通道才建立受限网络连接；仍须在来宾内真实配对。"
            }
            Self::UbuntuToolsNetwork => {
                "仅 Ubuntu x86_64 的从系统盘启动生效；旧机器默认关闭。使用固定受限网络与本机回环端口，真实隔离与配对仍待实机验收。"
            }
            Self::Firmware => "固件由运行环境管理，不能直接改写；需要重新选择运行环境。",
        }
    }

    /// Search matches the category label, field label and help text.
    fn matches(self, query: &str) -> bool {
        if query.is_empty() {
            return true;
        }
        let query = query.to_lowercase();
        self.category().label().to_lowercase().contains(&query)
            || self.label().to_lowercase().contains(&query)
            || self.help().to_lowercase().contains(&query)
    }
}

/// 一条端口转发的草稿。输入是子实体，聚焦不会重建整页。
///
/// 为什么存两个输入而不是直接存 `PortForward`：端口是文本编辑，用户打字过程中
/// 会出现空串/半截数字，领域值必须等保存时才解析校验。
struct ForwardDraft {
    host: Entity<InputState>,
    guest: Entity<InputState>,
}

/// A live draft. Inputs are child entities, so focusing a field does not rebuild
/// the whole workbench and the text caret survives a redraw.
pub(super) struct ConfigEditor {
    machine_id: MachineId,
    base_revision: u64,
    base_spec: MachineSpec,
    category: ConfigCategory,
    search: Entity<InputState>,
    name: Entity<InputState>,
    description: Entity<InputState>,
    cpu: Entity<InputState>,
    memory_gb: Entity<InputState>,
    disk_gb: Entity<InputState>,
    bridge: Entity<InputState>,
    display_width: Entity<InputState>,
    display_height: Entity<InputState>,
    network: NetworkMode,
    /// 端口转发行；空列表表示“没有转发”，不是“未修改”。
    forwards: Vec<ForwardDraft>,
    clipboard: ClipboardPolicy,
    clipboard_images: bool,
    display_auto: bool,
    shares: Vec<SharedFolder>,
    guest_tools: bool,
    ubuntu_tools_network: bool,
    _search_subscription: Option<Subscription>,
}

impl ConfigEditor {
    /// Build inputs from the authoritative spec and subscribe to search changes.
    fn new(window: &mut Window, cx: &mut Context<Workbench>, machine: &Machine) -> Self {
        let spec = machine.spec().clone();
        let name = text_input(window, cx, "虚拟机名称", spec.name.as_str());
        let description = text_input(window, cx, "描述（可选）", &spec.description);
        let cpu = text_input(window, cx, "核", &spec.cpu_count.to_string());
        let memory_gb = text_input(window, cx, "GB", &(spec.memory_mib / 1024).to_string());
        let disk_gb = text_input(window, cx, "GB", &spec.disk_gib.to_string());
        let bridge = text_input(
            window,
            cx,
            "网卡名称",
            match &spec.network {
                NetworkMode::Bridged { interface } => interface,
                _ => "",
            },
        );
        let (display_auto, width, height) = match spec.display {
            DisplayMode::Auto => (true, 1280, 800),
            DisplayMode::Fixed { width, height } => (false, width, height),
        };
        let display_width = text_input(window, cx, "宽", &width.to_string());
        let display_height = text_input(window, cx, "高", &height.to_string());
        let search = text_input(window, cx, "搜索配置", "");

        let mut forwards = Vec::with_capacity(spec.port_forwards.len());
        for forward in &spec.port_forwards {
            forwards.push(ForwardDraft {
                host: text_input(window, cx, "宿主端口", &forward.host_port().to_string()),
                guest: text_input(window, cx, "来宾端口", &forward.guest_port().to_string()),
            });
        }

        let mut editor = Self {
            machine_id: machine.id(),
            base_revision: machine.revision(),
            base_spec: spec.clone(),
            category: ConfigCategory::General,
            search,
            name,
            description,
            cpu,
            memory_gb,
            disk_gb,
            bridge,
            display_width,
            display_height,
            network: spec.network.clone(),
            forwards,
            clipboard: spec.clipboard,
            clipboard_images: spec.clipboard_images,
            display_auto,
            shares: spec.shares.clone(),
            guest_tools: spec.guest_tools,
            ubuntu_tools_network: spec.ubuntu_tools_network,
            _search_subscription: None,
        };

        let search = editor.search.clone();
        editor._search_subscription = Some(cx.subscribe_in(
            &search,
            window,
            |_this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            },
        ));
        editor
    }

    /// 编辑器绑定的机器标识；选择变化时据此重建草稿。
    pub(super) fn machine_id(&self) -> MachineId {
        self.machine_id
    }

    /// 配置页搜索框的焦点句柄。
    ///
    /// 保存或放弃待应用后，被点的按钮会消失或变灰；把焦点交还给这个稳定入口比
    /// 让焦点掉回窗口根更可预测。输入框是私有实现，外部模块不应直接读字段。
    pub(super) fn search_focus(&self, cx: &App) -> FocusHandle {
        self.search.read(cx).focus_handle(cx).clone()
    }
}

/// Create a small single-line input with a stable starting value.
fn text_input(
    window: &mut Window,
    cx: &mut Context<Workbench>,
    placeholder: &'static str,
    value: &str,
) -> Entity<InputState> {
    let input = cx.new(|cx| InputState::new(window, cx).placeholder(placeholder));
    if !value.is_empty() {
        input.update(cx, |state, cx| state.set_value(value, window, cx));
    }
    input
}

impl Workbench {
    /// Create the config draft when the tab is opened or the machine revision
    /// changed. Keeping the same editor while switching tabs preserves unsaved
    /// edits; a revision change deliberately discards them because the base is
    /// no longer authoritative.
    pub(super) fn ensure_config_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(machine) = self.selected_machine() else {
            self.config = None;
            return;
        };
        if self.config.as_ref().is_some_and(|editor| {
            editor.machine_id == machine.id() && editor.base_revision == machine.revision()
        }) {
            return;
        }
        let dirty_reload = self.config.as_ref().is_some_and(|editor| {
            editor.machine_id != machine.id() || editor.base_revision != machine.revision()
        }) && self.config_has_unsaved_changes(cx);
        if dirty_reload {
            self.error = Some(ShownError {
                error: UiError::new(
                    "TAOVM_CONFIG_RELOADED",
                    "配置已在别处更新，当前草稿已重新载入",
                    Some("核对当前值后再保存"),
                ),
                retry: None,
            });
        }
        self.config = Some(ConfigEditor::new(window, cx, &machine));
    }

    /// Category switching clears the search so the selected section is visible.
    fn set_config_category(
        &mut self,
        category: ConfigCategory,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(editor) = self.config.as_mut() {
            editor.category = category;
            editor
                .search
                .update(cx, |state, cx| state.set_value("", window, cx));
        }
        cx.notify();
    }

    /// Network choice is editor state; bridge validation happens on save.
    fn set_config_network(&mut self, network: NetworkMode, cx: &mut Context<Self>) {
        if let Some(editor) = self.config.as_mut() {
            editor.network = network;
        }
        cx.notify();
    }

    /// Clipboard choice is editor state; the actual sync capability is reported
    /// separately on the interop page.
    fn set_config_clipboard(&mut self, policy: ClipboardPolicy, cx: &mut Context<Self>) {
        if let Some(editor) = self.config.as_mut() {
            editor.clipboard = policy;
        }
        cx.notify();
    }

    /// 图片剪贴板独立开关；只改草稿，保存后才写入机器配置。
    fn set_config_clipboard_images(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if let Some(editor) = self.config.as_mut() {
            editor.clipboard_images = enabled;
        }
        cx.notify();
    }

    /// Toggle the display mode without discarding the remembered fixed size.
    fn set_config_display_auto(&mut self, auto: bool, cx: &mut Context<Self>) {
        if let Some(editor) = self.config.as_mut() {
            editor.display_auto = auto;
        }
        cx.notify();
    }

    /// Tools intent is part of the config, not a claim that Tools is installed.
    fn set_config_tools(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if let Some(editor) = self.config.as_mut() {
            editor.guest_tools = enabled;
            if !enabled {
                // 关闭 Tools 时同时撤销 Ubuntu 受限通道启用位，避免下次启动
                // 仍因旧位保留而意外预绑定宿主端口。
                editor.ubuntu_tools_network = false;
            }
        }
        cx.notify();
    }

    /// 显式切换 Ubuntu Continue 的固定受限 Tools 通道启用位。
    fn set_config_ubuntu_tools_network(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if let Some(editor) = self.config.as_mut() {
            editor.ubuntu_tools_network = enabled;
        }
        cx.notify();
    }

    /// Remove one existing share. Adding is blocked until a system directory
    /// picker exists; removing an existing entry is a real edit.
    fn remove_config_share(&mut self, index: usize, cx: &mut Context<Self>) {
        if let Some(editor) = self.config.as_mut()
            && index < editor.shares.len()
        {
            editor.shares.remove(index);
            cx.notify();
        }
    }

    /// 新增一条空白转发。端口解析与校验统一在保存时进行，这里只追加输入框。
    ///
    /// 条目上限来自领域（`MAX_PORT_FORWARDS`）：每条规则都要进入 argv 与启动证据，
    /// 无上限列表会让命令与证据不可核对。达到上限后按钮禁用，这里再兜底一次。
    fn add_config_forward(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(editor) = self.config.as_mut() else {
            return;
        };
        if editor.forwards.len() >= MachineSpec::MAX_PORT_FORWARDS {
            return;
        }
        editor.forwards.push(ForwardDraft {
            host: text_input(window, cx, "宿主端口", ""),
            guest: text_input(window, cx, "来宾端口", ""),
        });
        cx.notify();
    }

    /// 移除一条转发；只影响草稿，保存后才写入配置。
    fn remove_config_forward(&mut self, index: usize, cx: &mut Context<Self>) {
        if let Some(editor) = self.config.as_mut()
            && index < editor.forwards.len()
        {
            editor.forwards.remove(index);
            cx.notify();
        }
    }

    /// Restore the reviewed defaults while keeping user identity and shares.
    fn restore_recommended_config(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(editor) = self.config.as_mut() else {
            return;
        };
        let is_macos = editor.base_spec.guest.family == taovm_domain::GuestFamily::Macos;
        let memory = if is_macos { 16_384 } else { 8_192 };
        set_input(&editor.cpu, "4", window, cx);
        set_input(&editor.memory_gb, &(memory / 1024).to_string(), window, cx);
        set_input(&editor.disk_gb, "64", window, cx);
        set_input(&editor.bridge, "", window, cx);
        set_input(&editor.display_width, "1280", window, cx);
        set_input(&editor.display_height, "800", window, cx);
        editor.network = NetworkMode::Nat;
        // 恢复推荐配置会切换回 NAT；非 NAT 下的转发本就不合法，旧条目保留下来
        // 只会让下一次保存悄悄失败，所以这里显式清空并让用户重新确认转发。
        editor.forwards.clear();
        editor.clipboard = ClipboardPolicy::Bidirectional;
        editor.clipboard_images = false;
        editor.display_auto = true;
        editor.guest_tools = MachineSpec::default_guest_tools(editor.base_spec.guest);
        editor.ubuntu_tools_network = false;
        cx.notify();
    }

    /// Discard the draft and recreate it from the current persisted spec.
    fn reset_config_draft(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.config = None;
        self.error = None;
        self.ensure_config_editor(window, cx);
        cx.notify();
    }

    /// Parse the draft, validate it through the domain, and submit only fields
    /// that changed. The candidate spec is validated as a whole so cross-field
    /// rules (macOS memory floor, bridge interface) cannot be bypassed by field
    /// edits that each look locally valid.
    fn collect_config_changes(&self, cx: &App) -> Result<Vec<ConfigChange>, UiError> {
        let Some(editor) = self.config.as_ref() else {
            return Err(UiError::new(
                "TAOVM_FORM_MISSING",
                "配置草稿尚未准备",
                None::<String>,
            ));
        };
        let base = &editor.base_spec;

        let name = MachineName::parse(&editor.name.read(cx).value()).map_err(|error| {
            UiError::new(
                "TAOVM_FORM_NAME",
                error.message().to_owned(),
                error.hint().map(str::to_owned),
            )
        })?;
        let description = editor.description.read(cx).value().to_string();
        let cpu = parse_u16(editor.cpu.read(cx).value().as_str(), "处理器")?;
        let memory_gb = parse_u64(editor.memory_gb.read(cx).value().as_str(), "内存")?;
        let memory_mib = memory_gb.checked_mul(1024).ok_or_else(|| {
            UiError::new("TAOVM_FORM_RANGE", "内存容量超出可表示范围", None::<String>)
        })?;
        let disk_gib = parse_u64(editor.disk_gb.read(cx).value().as_str(), "磁盘")?;

        // 转发逐条解析：空行不是“没有转发”，而是输入未完成；重复端口/0 端口由
        // 领域校验统一拒绝，界面不另写一套规则。
        let mut port_forwards = Vec::with_capacity(editor.forwards.len());
        for (index, draft) in editor.forwards.iter().enumerate() {
            let host = parse_u16(draft.host.read(cx).value().as_str(), "转发宿主端口")?;
            let guest = parse_u16(draft.guest.read(cx).value().as_str(), "转发来宾端口")?;
            let forward = PortForward::new(host, guest).map_err(|error| {
                UiError::new(
                    "TAOVM_FORM_PORT_FORWARD",
                    format!("第 {} 条转发：{}", index + 1, error.message()),
                    error.hint().map(str::to_owned),
                )
            })?;
            port_forwards.push(forward);
        }

        let network = match &editor.network {
            NetworkMode::Bridged { .. } => NetworkMode::bridged(
                editor.bridge.read(cx).value().to_owned(),
            )
            .map_err(|error| {
                UiError::new(
                    "TAOVM_FORM_NETWORK",
                    error.message().to_owned(),
                    error.hint().map(str::to_owned),
                )
            })?,
            other => other.clone(),
        };

        let display = if editor.display_auto {
            DisplayMode::Auto
        } else {
            let width = parse_u32(editor.display_width.read(cx).value().as_str(), "显示宽度")?;
            let height = parse_u32(editor.display_height.read(cx).value().as_str(), "显示高度")?;
            DisplayMode::fixed(width, height).map_err(|error| {
                UiError::new(
                    "TAOVM_FORM_DISPLAY",
                    error.message().to_owned(),
                    error.hint().map(str::to_owned),
                )
            })?
        };

        let mut candidate = base.clone();
        candidate.name = name.clone();
        candidate.description = description.clone();
        candidate.cpu_count = cpu;
        candidate.memory_mib = memory_mib;
        candidate.disk_gib = disk_gib;
        candidate.network = network.clone();
        candidate.port_forwards = port_forwards.clone();
        candidate.display = display;
        candidate.clipboard = editor.clipboard;
        candidate.clipboard_images = editor.clipboard_images;
        candidate.shares = editor.shares.clone();
        candidate.guest_tools = editor.guest_tools;
        candidate.ubuntu_tools_network = editor.ubuntu_tools_network;

        candidate.validate(self.host).map_err(|error| {
            UiError::new(
                "TAOVM_FORM_INVALID",
                error.message().to_owned(),
                error.hint().map(str::to_owned),
            )
        })?;

        let mut changes = Vec::new();
        if name.as_str() != base.name.as_str() {
            changes.push(ConfigChange::name(name));
        }
        if description != base.description {
            changes.push(ConfigChange::description(description));
        }
        if cpu != base.cpu_count {
            changes.push(ConfigChange::cpu_count(cpu));
        }
        if memory_mib != base.memory_mib {
            changes.push(ConfigChange::memory_mib(memory_mib));
        }
        if disk_gib != base.disk_gib {
            changes.push(ConfigChange::disk_gib(disk_gib));
        }
        if network != base.network {
            changes.push(ConfigChange::network(network));
        }
        if editor.forwards.len() != base.port_forwards.len() || port_forwards != base.port_forwards
        {
            changes.push(ConfigChange::port_forwards(port_forwards));
        }
        if editor.clipboard != base.clipboard {
            changes.push(ConfigChange::clipboard(editor.clipboard));
        }
        if editor.clipboard_images != base.clipboard_images {
            changes.push(ConfigChange::clipboard_images(editor.clipboard_images));
        }
        if display != base.display {
            changes.push(ConfigChange::display(display));
        }
        if editor.shares != base.shares {
            changes.push(ConfigChange::shares(editor.shares.clone()));
        }
        if editor.guest_tools != base.guest_tools {
            changes.push(ConfigChange::guest_tools(editor.guest_tools));
        }
        if editor.ubuntu_tools_network != base.ubuntu_tools_network {
            changes.push(ConfigChange::ubuntu_tools_network(
                editor.ubuntu_tools_network,
            ));
        }
        Ok(changes)
    }

    /// Whether the current config draft differs from the last committed spec.
    /// Invalid input counts as dirty so a selection change cannot discard a
    /// partially typed value without telling the user.
    pub(super) fn config_has_unsaved_changes(&self, cx: &App) -> bool {
        if self.config.is_none() {
            return false;
        }
        match self.collect_config_changes(cx) {
            Ok(changes) => !changes.is_empty(),
            Err(_) => true,
        }
    }

    /// 展开/收起“热更新限制”详情。首屏只留一行状态摘要，逐项分类按需展开。
    fn toggle_config_limits(&mut self, cx: &mut Context<Self>) {
        self.config_limits_open = !self.config_limits_open;
        cx.notify();
    }

    /// 撤销全部待生效更改。
    ///
    /// 必须走专用的应用层用例：运行中再次提交当前值只会重新记一条待生效项，
    /// 用户因此永远清不掉它。成功之后只刷新草稿的比对基准，不动用户正在编辑的
    /// 输入：待生效值只是“下次启动的投影”，它与当前草稿是两件事，一并丢掉会让
    /// 用户无法理解的输入凭空消失。
    pub(super) fn discard_pending_changes(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.selected_machine() else {
            return;
        };
        let count = machine.pending().len();
        if count == 0 {
            self.show_toast("没有待应用的更改", ToastKind::Info, cx);
            return;
        }
        let id = machine.id();
        let revision = machine.revision();
        self.busy = Some(BusyKind::Mutation);
        self.error = None;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.discard_pending(id, revision) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                match result {
                    Ok(updated) => {
                        this.invalidate_list_requests();
                        this.replace_machine(updated.machine.clone());
                        // 只把草稿的比对基准换成新的权威记录；旧修订的待生效项
                        // 已不存在，保留草稿才能让用户接着改别的字段。
                        if let Some(editor) = this.config.as_mut()
                            && editor.machine_id == updated.machine.id()
                        {
                            editor.base_revision = updated.machine.revision();
                            editor.base_spec = updated.machine.spec().clone();
                        }
                        this.config_focus_pending = true;
                        this.error = None;
                        this.show_toast(
                            format!("已放弃 {count} 项待应用更改；当前配置未改动"),
                            ToastKind::Success,
                            cx,
                        );
                    }
                    Err(error) => {
                        // 旧修订意味着列表已过时，其他错误则来自真实写入失败；两种
                        // 情况都以重新读取权威记录为安全恢复路径。
                        this.error = Some(ShownError::with_retry(
                            error.into(),
                            RetryAction::ReloadMachines,
                        ));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Submit the batch. The draft stays on failure so the user can correct it;
    /// a successful save invalidates the editor and reloads from the committed
    /// machine revision.
    pub(super) fn save_config(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let changes = match self.collect_config_changes(cx) {
            Ok(changes) => changes,
            Err(error) => {
                self.error = Some(ShownError { error, retry: None });
                cx.notify();
                return;
            }
        };
        if changes.is_empty() {
            self.show_toast("没有需要保存的更改", ToastKind::Info, cx);
            return;
        }
        let Some(editor) = self.config.as_ref() else {
            return;
        };
        let id = editor.machine_id;
        let revision = editor.base_revision;
        self.busy = Some(BusyKind::Mutation);
        self.error = None;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.update_config(id, revision, changes) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                match result {
                    Ok(updated) => {
                        let deferred = updated
                            .outcomes
                            .iter()
                            .filter(|outcome| !outcome.applied)
                            .count();
                        this.invalidate_list_requests();
                        this.replace_machine(updated.machine);
                        this.config = None;
                        this.config_focus_pending = true;
                        this.error = None;
                        if deferred == 0 {
                            this.show_toast("配置已保存", ToastKind::Success, cx);
                        } else {
                            this.show_toast(
                                format!("配置已保存；{deferred} 项将在下次启动生效"),
                                ToastKind::Success,
                                cx,
                            );
                        }
                    }
                    Err(error) => {
                        let retry = if error.code() == ServiceErrorCode::StaleRevision {
                            RetryAction::ReloadMachines
                        } else {
                            RetryAction::SaveConfig
                        };
                        let shown = ShownError {
                            error: error.into(),
                            retry: Some(retry),
                        };
                        this.error = Some(shown);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}

/// Parse a u16 with a field name in the error, so the user knows which control
/// to correct.
fn parse_u16(value: &str, field: &'static str) -> Result<u16, UiError> {
    value.trim().parse::<u16>().map_err(|_| {
        UiError::new(
            "TAOVM_FORM_NUMBER",
            format!("「{field}」需要整数"),
            Some("输入范围内的整数后再保存"),
        )
    })
}

/// Parse a u64 with a field name in the error.
fn parse_u64(value: &str, field: &'static str) -> Result<u64, UiError> {
    value.trim().parse::<u64>().map_err(|_| {
        UiError::new(
            "TAOVM_FORM_NUMBER",
            format!("「{field}」需要正整数"),
            Some("输入范围内的整数后再保存"),
        )
    })
}

/// Parse a u32 for display dimensions.
fn parse_u32(value: &str, field: &'static str) -> Result<u32, UiError> {
    value.trim().parse::<u32>().map_err(|_| {
        UiError::new(
            "TAOVM_FORM_NUMBER",
            format!("「{field}」需要整数"),
            Some("输入 320×240 至 8192×8192"),
        )
    })
}

/// Replace an input's value and notify its editor.
fn set_input(
    input: &Entity<InputState>,
    value: &str,
    window: &mut Window,
    cx: &mut Context<Workbench>,
) {
    input.update(cx, |state, cx| state.set_value(value, window, cx));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 配置分类不能再声称共享新增不可用：应指向真实的「共享」页并说明移除配置
    /// 不会撤销已确认授权。
    #[test]
    fn shares_config_help_points_to_the_live_shares_page() {
        let help = FieldId::Shares.help();
        assert!(help.contains("「共享」页"));
        assert!(help.contains("不会撤销"));
        assert!(!help.contains("暂不可用"));
        assert!(!help.contains("目录选择器"));
    }
}
