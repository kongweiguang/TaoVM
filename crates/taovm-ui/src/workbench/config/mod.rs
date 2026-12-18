// @author kongweiguang

//! Searchable configuration editor.
//!
//! The editor never invents a second validation table: values are parsed into a
//! candidate `MachineSpec`, the domain validates it against the host matrix, and
//! only changed fields are submitted. Effect badges come from `ConfigField`, so
//! the UI cannot claim a field is immediate when the domain defers it.

use super::{BusyKind, PendingApplyState, RetryAction, ShownError, ToastKind, Workbench};
use ::gpui::{
    App, AppContext as _, Context, Entity, FocusHandle, Focusable as _, Subscription, Window,
};
use gpui_kit::component::input::{InputEvent, InputState};
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use taovm_application::{CancelToken, ServiceErrorCode};
use taovm_domain::{
    ChangeEffect, ClipboardPolicy, ConfigChange, ConfigField, DisplayMode, GuestArch, GuestFamily,
    GuestProfile, Machine, MachineId, MachineName, MachineSpec, NetworkMode, PortForward,
    SharedFolder,
};

/// 每个编辑器实例的唯一编号，用于辨认后台任务完成时草稿还是发起时那一份。
///
/// 只按机器 id 判断不够：保存/重启期间用户可能点“放弃更改”或切换后再回来，
/// 新建的同机编辑器不能被旧后台回调误清空，否则会丢掉新一轮输入。
static NEXT_EDITOR_INSTANCE: AtomicU64 = AtomicU64::new(1);

/// 分配编辑器实例编号。
fn next_editor_instance() -> u64 {
    NEXT_EDITOR_INSTANCE.fetch_add(1, Ordering::Relaxed)
}

mod form;

use crate::error::UiError;

/// Four task-oriented groups mirror Apple System Settings instead of exposing
/// one navigation item per tiny field. The mapping is shared by navigation,
/// search and pending-change indicators so those views cannot drift apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConfigCategory {
    General,
    Hardware,
    DisplayAndNetwork,
    IntegrationAndAdvanced,
}

impl ConfigCategory {
    /// 导航顺序与配置页一致。
    const ALL: [Self; 4] = [
        Self::General,
        Self::Hardware,
        Self::DisplayAndNetwork,
        Self::IntegrationAndAdvanced,
    ];

    /// 稳定的界面展示文本，不用于持久化或分支判断。
    fn label(self) -> &'static str {
        match self {
            Self::General => "常规",
            Self::Hardware => "硬件",
            Self::DisplayAndNetwork => "显示与网络",
            Self::IntegrationAndAdvanced => "互通与高级",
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
            Self::Cpu | Self::Memory | Self::Disk => ConfigCategory::Hardware,
            Self::Display | Self::Network | Self::PortForwards => ConfigCategory::DisplayAndNetwork,
            Self::Clipboard
            | Self::ClipboardImages
            | Self::Shares
            | Self::Tools
            | Self::UbuntuToolsNetwork
            | Self::Firmware => ConfigCategory::IntegrationAndAdvanced,
        }
    }

    /// Inapplicable controls are omitted rather than rendered as dead-end
    /// "not applicable" cards. In particular Ubuntu's restricted Tools network
    /// is meaningful only for the Ubuntu x86_64 guest family.
    fn is_applicable(self, guest: GuestProfile) -> bool {
        self != Self::UbuntuToolsNetwork
            || (guest.family == GuestFamily::Linux && guest.arch == GuestArch::X86_64)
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

    /// One crisp caption per field; detailed recovery stays beside the action
    /// that needs it instead of turning every row into a paragraph.
    fn help(self) -> &'static str {
        match self {
            Self::Name => "用于识别虚拟机，保存时检查重名。",
            Self::Description => "可选备注，最多 512 个字符。",
            Self::Guest => "系统与架构在创建后不可修改。",
            Self::Cpu => "运行中的修改在下次启动生效。",
            Self::Memory => "macOS ARM 至少需要 12 GiB。",
            Self::Disk => "仅保存容量配置，不改写现有磁盘。",
            Self::Display => "自动适配窗口，或设置固定分辨率。",
            Self::Network => "桥接需要填写具体网卡名称。",
            Self::PortForwards => "仅 NAT 可用，宿主侧只绑定回环地址。",
            Self::Clipboard => "实际同步需要 TaoVM Tools 与来宾能力。",
            Self::ClipboardImages => "独立同步有界 PNG，默认关闭。",
            Self::Shares => "在「互通」页管理共享文件夹，这里不会撤销已确认的共享。",
            Self::Tools => "保存引导意向，不代表 Tools 已安装。",
            Self::UbuntuToolsNetwork => "需先启用 Tools，仅 Ubuntu x86_64 显示。",
            Self::Firmware => "由运行环境管理，无法在此直接修改。",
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

/// 一次保存/重启发起瞬间的草稿快照，只用于完成回调识别在途新增编辑。
///
/// 输入框是共享实体，完成后必须按“相对提交时是否又被用户改过”逐字段决定
/// 采用新权威值还是保留用户输入，不能只按旧基准重放提交前的值。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ConfigDraftSnapshot {
    name: String,
    description: String,
    cpu: String,
    memory_gb: String,
    disk_gb: String,
    bridge: String,
    display_width: String,
    display_height: String,
    network: NetworkMode,
    forwards: Vec<(String, String)>,
    clipboard: ClipboardPolicy,
    clipboard_images: bool,
    display_auto: bool,
    shares: Vec<SharedFolder>,
    guest_tools: bool,
    ubuntu_tools_network: bool,
}

/// A live draft. Inputs are child entities, so focusing a field does not rebuild
/// the whole workbench and the text caret survives a redraw.
pub(super) struct ConfigEditor {
    instance_id: u64,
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
    /// One owned handle per live input. Reconciliation drops handles for rows
    /// that no longer exist, so removing a port forward also removes its subscriptions.
    _input_subscriptions: HashMap<::gpui::EntityId, Subscription>,
}

impl ConfigEditor {
    /// Build every input from the authoritative spec, then attach the same
    /// change subscriptions used by all later reconstruction paths.
    fn new(window: &mut Window, cx: &mut Context<Workbench>, machine: &Machine) -> Self {
        let spec = machine.spec().clone();
        let name = text_input(window, cx, "虚拟机名称", spec.name.as_str());
        let description = text_input(window, cx, "描述（可选）", &spec.description);
        let cpu = text_input(window, cx, "核", &spec.cpu_count.to_string());
        let memory_gb = text_input(window, cx, "GiB", &(spec.memory_mib / 1024).to_string());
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
            instance_id: next_editor_instance(),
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
            _input_subscriptions: HashMap::new(),
        };
        editor.subscribe_editor_inputs(window, cx);
        editor
    }

    /// Return every live editor input, including both controls in every forward
    /// row. Keeping this list in one place prevents a newly added field from
    /// silently missing dirty-state notifications.
    fn input_entities(&self) -> Vec<Entity<InputState>> {
        let mut inputs = vec![
            self.search.clone(),
            self.name.clone(),
            self.description.clone(),
            self.cpu.clone(),
            self.memory_gb.clone(),
            self.disk_gb.clone(),
            self.bridge.clone(),
            self.display_width.clone(),
            self.display_height.clone(),
        ];
        for forward in &self.forwards {
            inputs.push(forward.host.clone());
            inputs.push(forward.guest.clone());
        }
        inputs
    }

    /// Reconcile subscriptions with the live inputs after every construction or
    /// reconstruction path. Existing handles are retained, new inputs are subscribed
    /// exactly once, and handles belonging to removed forward rows are dropped.
    /// `InputEvent::Change` notifies the workbench immediately so dirty state and
    /// the Save button never wait for another unrelated UI event.
    fn subscribe_editor_inputs(&mut self, window: &mut Window, cx: &mut Context<Workbench>) {
        let inputs = self.input_entities();
        let missing = reconcile_subscription_keys(
            &mut self._input_subscriptions,
            inputs.iter().map(|input| input.entity_id()),
        );
        for input in inputs {
            let id = input.entity_id();
            if !missing.contains(&id) {
                continue;
            }
            let subscription = cx.subscribe_in(
                &input,
                window,
                |_this, _input, event: &InputEvent, _window, cx| {
                    if is_input_change(event) {
                        cx.notify();
                    }
                },
            );
            self._input_subscriptions.insert(id, subscription);
        }
    }

    /// 读取当前原始输入与控制状态，供后台保存/重启回来后做在途编辑合并。
    fn snapshot(&self, cx: &App) -> ConfigDraftSnapshot {
        ConfigDraftSnapshot {
            name: self.name.read(cx).value().to_string(),
            description: self.description.read(cx).value().to_string(),
            cpu: self.cpu.read(cx).value().to_string(),
            memory_gb: self.memory_gb.read(cx).value().to_string(),
            disk_gb: self.disk_gb.read(cx).value().to_string(),
            bridge: self.bridge.read(cx).value().to_string(),
            display_width: self.display_width.read(cx).value().to_string(),
            display_height: self.display_height.read(cx).value().to_string(),
            network: self.network.clone(),
            forwards: self
                .forwards
                .iter()
                .map(|draft| {
                    (
                        draft.host.read(cx).value().to_string(),
                        draft.guest.read(cx).value().to_string(),
                    )
                })
                .collect(),
            clipboard: self.clipboard,
            clipboard_images: self.clipboard_images,
            display_auto: self.display_auto,
            shares: self.shares.clone(),
            guest_tools: self.guest_tools,
            ubuntu_tools_network: self.ubuntu_tools_network,
        }
    }

    /// 把旧草稿按三方向合并到新的权威配置上：仅迁移用户相对旧基准真正改过/
    /// 非法的输入，未改动的字段采用新权威值。
    ///
    /// 为什么不能只把 `base_spec` 推进到新配置：旧输入框仍保留上一版当前值，
    /// 例如待生效内存 16→32 GB 已应用后，旧输入框仍是“16”，保存会把刚应用的内存
    /// 静默改回 16。这里以旧 `base_spec` 为共同祖先，逐字段比较原始输入文本，
    /// 只把用户动过的输入（包括暂时非法的文本）复制到新编辑器；其余控件直接采用
    /// 新编辑器按新权威配置生成的值。
    fn rebase_preserving_draft(
        window: &mut Window,
        cx: &mut Context<Workbench>,
        old: ConfigEditor,
        machine: &Machine,
    ) -> Self {
        let old_base = &old.base_spec;
        let mut fresh = Self::new(window, cx, machine);

        let copy_if_changed = |old_value: &str,
                               old_expected: &str,
                               fresh_input: &Entity<InputState>,
                               window: &mut Window,
                               cx: &mut Context<Workbench>| {
            let new_base = fresh_input.read(cx).value().to_string();
            let merged = crate::model::rebase_draft_value(old_expected, old_value, &new_base);
            if merged != new_base {
                set_input(fresh_input, &merged, window, cx);
            }
        };

        let raw = old.name.read(cx).value().to_string();
        copy_if_changed(&raw, old_base.name.as_str(), &fresh.name, window, cx);
        let raw = old.description.read(cx).value().to_string();
        copy_if_changed(
            &raw,
            old_base.description.as_str(),
            &fresh.description,
            window,
            cx,
        );
        let raw = old.cpu.read(cx).value().to_string();
        copy_if_changed(
            &raw,
            &old_base.cpu_count.to_string(),
            &fresh.cpu,
            window,
            cx,
        );
        let raw = old.memory_gb.read(cx).value().to_string();
        copy_if_changed(
            &raw,
            &(old_base.memory_mib / 1024).to_string(),
            &fresh.memory_gb,
            window,
            cx,
        );
        let raw = old.disk_gb.read(cx).value().to_string();
        copy_if_changed(
            &raw,
            &old_base.disk_gib.to_string(),
            &fresh.disk_gb,
            window,
            cx,
        );

        let (old_width, old_height) = match old_base.display {
            DisplayMode::Auto => (1280, 800),
            DisplayMode::Fixed { width, height } => (width, height),
        };
        let old_bridge_expected = match &old_base.network {
            NetworkMode::Bridged { interface } => interface.as_str(),
            _ => "",
        };
        let raw = old.bridge.read(cx).value().to_string();
        copy_if_changed(&raw, old_bridge_expected, &fresh.bridge, window, cx);
        if old.network != old_base.network {
            fresh.network = old.network.clone();
        }
        let raw = old.display_width.read(cx).value().to_string();
        copy_if_changed(
            &raw,
            &old_width.to_string(),
            &fresh.display_width,
            window,
            cx,
        );
        let raw = old.display_height.read(cx).value().to_string();
        copy_if_changed(
            &raw,
            &old_height.to_string(),
            &fresh.display_height,
            window,
            cx,
        );
        if old.display_auto != matches!(old_base.display, DisplayMode::Auto) {
            fresh.display_auto = old.display_auto;
        }
        if old.clipboard != old_base.clipboard {
            fresh.clipboard = old.clipboard;
        }
        rebase_draft_flag(
            old.clipboard_images,
            old_base.clipboard_images,
            &mut fresh.clipboard_images,
        );
        if old.shares != old_base.shares {
            fresh.shares = old.shares.clone();
        }
        if old.guest_tools != old_base.guest_tools {
            fresh.guest_tools = old.guest_tools;
        }
        if old.ubuntu_tools_network != old_base.ubuntu_tools_network {
            fresh.ubuntu_tools_network = old.ubuntu_tools_network;
        }
        let old_forwards: Vec<(String, String)> = old
            .forwards
            .iter()
            .map(|draft| {
                (
                    draft.host.read(cx).value().to_string(),
                    draft.guest.read(cx).value().to_string(),
                )
            })
            .collect();
        let base_forwards: Vec<(String, String)> = old_base
            .port_forwards
            .iter()
            .map(|forward| {
                (
                    forward.host_port().to_string(),
                    forward.guest_port().to_string(),
                )
            })
            .collect();
        if old_forwards != base_forwards {
            fresh.forwards = old_forwards
                .into_iter()
                .map(|(host, guest)| ForwardDraft {
                    host: text_input(window, cx, "宿主端口", &host),
                    guest: text_input(window, cx, "来宾端口", &guest),
                })
                .collect();
        }
        fresh.category = old.category;
        let search = old.search.read(cx).value().to_string();
        if !search.is_empty() {
            set_input(&fresh.search, &search, window, cx);
        }
        fresh.subscribe_editor_inputs(window, cx);
        fresh
    }

    /// 以新权威配置为底稿，只保留相对提交快照又被用户改过的字段。
    ///
    /// 保存成功时原提交的字段已经进入当前配置或待生效记录；如果直接按旧基准做
    /// 三方向合并，会把刚提交的值继续当成“未保存草稿”。以提交瞬间为共同祖先，
    /// 既能让刚保存字段采用新权威值，又能保留保存期间用户继续输入的其它修改。
    fn new_preserving_inflight_edits(
        window: &mut Window,
        cx: &mut Context<Workbench>,
        machine: &Machine,
        submitted: &ConfigDraftSnapshot,
        current: &ConfigEditor,
    ) -> Self {
        let now = current.snapshot(cx);
        let category = current.category;
        let search = current.search.read(cx).value().to_string();
        let mut fresh = Self::new(window, cx, machine);
        if now.name != submitted.name {
            set_input(&fresh.name, &now.name, window, cx);
        }
        if now.description != submitted.description {
            set_input(&fresh.description, &now.description, window, cx);
        }
        if now.cpu != submitted.cpu {
            set_input(&fresh.cpu, &now.cpu, window, cx);
        }
        if now.memory_gb != submitted.memory_gb {
            set_input(&fresh.memory_gb, &now.memory_gb, window, cx);
        }
        if now.disk_gb != submitted.disk_gb {
            set_input(&fresh.disk_gb, &now.disk_gb, window, cx);
        }
        if now.bridge != submitted.bridge {
            set_input(&fresh.bridge, &now.bridge, window, cx);
        }
        if now.display_width != submitted.display_width {
            set_input(&fresh.display_width, &now.display_width, window, cx);
        }
        if now.display_height != submitted.display_height {
            set_input(&fresh.display_height, &now.display_height, window, cx);
        }
        if now.network != submitted.network {
            fresh.network = now.network.clone();
        }
        if now.display_auto != submitted.display_auto {
            fresh.display_auto = now.display_auto;
        }
        if now.clipboard != submitted.clipboard {
            fresh.clipboard = now.clipboard;
        }
        preserve_inflight_flag(
            now.clipboard_images,
            submitted.clipboard_images,
            &mut fresh.clipboard_images,
        );
        if now.shares != submitted.shares {
            fresh.shares = now.shares.clone();
        }
        if now.guest_tools != submitted.guest_tools {
            fresh.guest_tools = now.guest_tools;
        }
        if now.ubuntu_tools_network != submitted.ubuntu_tools_network {
            fresh.ubuntu_tools_network = now.ubuntu_tools_network;
        }
        if now.forwards != submitted.forwards {
            fresh.forwards = now
                .forwards
                .into_iter()
                .map(|(host, guest)| ForwardDraft {
                    host: text_input(window, cx, "宿主端口", &host),
                    guest: text_input(window, cx, "来宾端口", &guest),
                })
                .collect();
        }
        fresh.category = category;
        if !search.is_empty() {
            set_input(&fresh.search, &search, window, cx);
        }
        fresh.subscribe_editor_inputs(window, cx);
        fresh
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

/// Remove stale handles and return the active keys that still need one. This
/// pure bookkeeping keeps reconstruction idempotent and is unit-tested with
/// fake handles; the production map stores the real GPUI subscriptions.
fn reconcile_subscription_keys<K, V>(
    subscriptions: &mut HashMap<K, V>,
    active: impl IntoIterator<Item = K>,
) -> HashSet<K>
where
    K: Eq + Hash,
{
    let active: HashSet<K> = active.into_iter().collect();
    subscriptions.retain(|id, _| active.contains(id));
    active
        .into_iter()
        .filter(|id| !subscriptions.contains_key(id))
        .collect()
}

/// Only content changes invalidate the draft; focus and Enter have their own
/// behavior and must not cause spurious dirty-state recalculation.
fn is_input_change(event: &InputEvent) -> bool {
    matches!(event, InputEvent::Change)
}

/// Three-way merge for a Boolean draft flag: only a value changed relative to
/// the old authoritative spec overrides the fresh authoritative value.
fn rebase_draft_flag(old: bool, old_base: bool, fresh: &mut bool) {
    if old != old_base {
        *fresh = old;
    }
}

/// In-flight save merge for a Boolean flag: the submitted snapshot, not the
/// older machine revision, is the common ancestor for edits typed during save.
fn preserve_inflight_flag(now: bool, submitted: bool, fresh: &mut bool) {
    if now != submitted {
        *fresh = now;
    }
}

/// Recommended networking follows the guest family because Ubuntu's currently
/// supported form modes do not include the macOS/Windows NAT recommendation.
fn recommended_network_for(guest: GuestProfile) -> NetworkMode {
    match guest.family {
        GuestFamily::Linux => NetworkMode::Disconnected,
        GuestFamily::Macos | GuestFamily::Windows => NetworkMode::Nat,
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
    /// Create or refresh the config draft when the tab is opened or the machine
    /// revision changed. Keeping the same editor while switching tabs preserves
    /// unsaved edits; a same-machine revision change rebases user-edited fields
    /// onto the new authoritative config instead of discarding a draft or
    /// overwriting the real operation error with a synthetic reload notice.
    pub(super) fn ensure_config_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(machine) = self.selected_machine() else {
            self.config = None;
            return;
        };
        let Some(editor) = self.config.as_ref() else {
            self.config = Some(ConfigEditor::new(window, cx, &machine));
            return;
        };
        if editor.machine_id == machine.id() && editor.base_revision == machine.revision() {
            return;
        }
        if editor.machine_id == machine.id() && self.config_has_unsaved_changes(cx) {
            // 重启失败/取消、保存后的权威刷新等会推进修订号；同机草稿如果已有
            // 用户输入，按三方向合并到新权威值，而不是整份丢弃并覆盖错误提示。
            if let Some(old) = self.config.take() {
                self.config = Some(ConfigEditor::rebase_preserving_draft(
                    window, cx, old, &machine,
                ));
            }
        } else {
            self.config = Some(ConfigEditor::new(window, cx, &machine));
        }
    }

    /// 运行中是否禁止编辑该下次启动字段。
    ///
    /// 引擎未声明消费的字段不能在运行中进入 pending：否则会先被说成“下次启动生效”，
    /// 之后启动/重启又拒绝，机器卡在无法启动。这里按引擎契约禁用控件并给出原因，
    /// 服务层仍会再次拒绝绕过界面的写入；关机后可正常编辑。
    fn config_field_locked(&self, field: ConfigField) -> bool {
        let Some(machine) = self.selected_machine() else {
            return false;
        };
        machine.state().is_active()
            && field.effect() == ChangeEffect::NextStart
            && !self
                .backend
                .supported_pending_fields_for(machine.spec().guest)
                .contains(&field)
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

    /// 新增一条空白转发。端口解析与校验统一在保存时进行，这里只追加输入框。
    ///
    /// 条目上限来自领域（`MAX_PORT_FORWARDS`）：每条规则都要进入 argv 与启动证据，
    /// 无上限列表会让命令与证据不可核对。达到上限后按钮禁用，这里再兜底一次。
    /// 新行立即复用统一订阅入口，避免动态控件成为脏状态盲区。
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
        editor.subscribe_editor_inputs(window, cx);
        cx.notify();
    }

    /// 移除一条转发；同时 reconcile 掉该行两个输入的订阅，避免已删除控件仍触发脏状态重算。
    fn remove_config_forward(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(editor) = self.config.as_mut()
            && index < editor.forwards.len()
        {
            editor.forwards.remove(index);
            editor.subscribe_editor_inputs(window, cx);
            cx.notify();
        }
    }

    /// Restore reviewed defaults while keeping identity and shares. Network
    /// recommendation is family-aware so Ubuntu never receives an invalid NAT draft.
    fn restore_recommended_config(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(editor) = self.config.as_mut() else {
            return;
        };
        let is_macos = editor.base_spec.guest.family == GuestFamily::Macos;
        let memory = if is_macos { 16_384 } else { 8_192 };
        set_input(&editor.cpu, "4", window, cx);
        set_input(&editor.memory_gb, &(memory / 1024).to_string(), window, cx);
        set_input(&editor.disk_gb, "64", window, cx);
        set_input(&editor.bridge, "", window, cx);
        set_input(&editor.display_width, "1280", window, cx);
        set_input(&editor.display_height, "800", window, cx);
        editor.network = recommended_network_for(editor.base_spec.guest);
        // 推荐配置不保留旧转发；Linux 使用断开网络，macOS/Windows 使用 NAT，
        // 旧规则都需要用户根据新网络重新确认，避免保存时才发现跨字段冲突。
        editor.forwards.clear();
        editor.clipboard = ClipboardPolicy::Bidirectional;
        editor.clipboard_images = false;
        editor.display_auto = true;
        editor.guest_tools = MachineSpec::default_guest_tools(editor.base_spec.guest);
        editor.ubuntu_tools_network = false;
        editor.subscribe_editor_inputs(window, cx);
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

    /// Toggle only the concrete pending-value comparison. The old generic
    /// hot-update banner is intentionally gone; this disclosure exists solely
    /// when real pending records need progressive disclosure.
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

    /// 打开“重启并应用”的风险确认框。
    ///
    /// 只有在机器运行/暂停、存在真实差异且能力与引擎均证明可重启时才进入确认；
    /// 确认框明确写出这是完整关机再启动、来宾未保存数据可能丢失，并说明失败或取消
    /// 时待应用配置不会丢失。关闭确认框只是不发起任何动作，不会停止虚拟机。
    pub(super) fn confirm_pending_restart(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(machine) = self.selected_machine() else {
            return;
        };
        let pending = crate::model::pending_rows(&machine);
        if pending.is_empty() {
            self.show_toast("当前值与待应用值一致，无需重启", ToastKind::Info, cx);
            return;
        }
        let supported_fields = self
            .backend
            .supported_pending_fields_for(machine.spec().guest);
        let readiness = crate::model::pending_restart_state(
            &machine,
            self.backend.engine_availability(),
            supported_fields,
        );
        if !readiness.can_restart_apply() {
            self.show_toast(
                readiness
                    .reason()
                    .unwrap_or("当前引擎不支持重启并应用配置")
                    .to_owned(),
                ToastKind::Info,
                cx,
            );
            return;
        }
        if self.config_has_unsaved_changes(cx) {
            self.show_toast("请先保存或放弃配置更改，再重启并应用", ToastKind::Info, cx);
            return;
        }
        let Some(generation) = machine.session_generation() else {
            self.show_toast("没有可确认的运行会话；先刷新状态", ToastKind::Info, cx);
            return;
        };
        let id = machine.id();
        let revision = machine.revision();
        let (applicable, ignored) = crate::model::pending_rows_split(&machine, supported_fields);
        if applicable.is_empty() {
            self.show_toast(
                readiness
                    .reason()
                    .unwrap_or("当前引擎不会在下次启动应用这些配置"),
                ToastKind::Info,
                cx,
            );
            return;
        }
        let labels = applicable
            .iter()
            .map(|row| row.field.label())
            .collect::<Vec<_>>()
            .join("、");
        let ignored_note = if ignored.is_empty() {
            String::new()
        } else {
            let names = ignored
                .iter()
                .map(|field| field.label())
                .collect::<Vec<_>>()
                .join("、");
            format!("\n\n以下待应用字段当前运行引擎不会消费，本次不会生效并保持待应用：{names}。")
        };
        let body = format!(
            "将先正常关闭虚拟机，再重新启动以应用以下 {} 项配置：{labels}。{ignored_note}\n\n重启风险：来宾中未保存的文件或正在运行的程序可能丢失，请先保存在来宾中打开的文件。此操作需要一次完整关机与重新启动，不是来宾内重启。\n\n若关机失败、重新启动失败或取消发生在下次启动之前，待应用配置都会保留；重新启动失败时虚拟机保持已关机，可稍后从概览启动以应用配置。",
            applicable.len()
        );
        // 先把真实启动预检放到后台执行，通过后才弹出风险确认框；失败时不展示
        // 会关机的确认，也不依赖持久化的旧 MachineStart 报告。
        self.busy = Some(BusyKind::Mutation);
        self.error = None;
        self.show_toast("正在检查重启条件…", ToastKind::Info, cx);
        let backend = self.backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    backend.preflight_restart_apply(id, revision, generation, &CancelToken::new())
                })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = None;
                match result {
                    Ok(()) => {
                        this.error = None;
                        if this.selected != Some(id) {
                            this.show_toast("已切换虚拟机，未执行重启并应用", ToastKind::Info, cx);
                        } else if this.config_has_unsaved_changes(cx) {
                            this.show_toast(
                                "配置草稿已有新修改，请先保存或放弃后再重启并应用",
                                ToastKind::Info,
                                cx,
                            );
                        } else {
                            this.open_confirmation(
                                "重启并应用配置？",
                                body,
                                "重启并应用",
                                move |this, window, cx| {
                                    this.apply_pending_restart(
                                        id, revision, generation, window, cx,
                                    );
                                },
                                window,
                                cx,
                            );
                        }
                    }
                    Err(error) => {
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

    /// 发起真正的关机再启动流程。
    ///
    /// 后台任务持有取消令牌，前端只负责请求取消并重读权威记录；成功、失败、取消都
    /// 以后端返回和重新读取为准，不在本地捏造已应用或已关机。
    ///
    /// 不关闭输入框：用户在重启在途期间仍可编辑同一台机器的草稿。成功时按编辑器
    /// 实例号识别发起时那一份草稿，若已有新输入就做三方向合并，不能把在途编辑清掉；
    /// 失败/取消时通过权威刷新保留草稿，并保留真实错误，不用“草稿已重载”覆盖。
    fn apply_pending_restart(
        &mut self,
        id: MachineId,
        expected_revision: u64,
        expected_generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() {
            return;
        }
        let editor_instance = self
            .config
            .as_ref()
            .filter(|editor| editor.machine_id == id)
            .map(|editor| editor.instance_id);
        self.busy = Some(BusyKind::Mutation);
        self.error = None;
        let cancel = CancelToken::new();
        self.pending_apply = Some(PendingApplyState {
            machine_id: id,
            cancel: cancel.clone(),
        });
        let worker_cancel = cancel;
        let backend = self.backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    backend.restart_and_apply_pending(
                        id,
                        expected_revision,
                        expected_generation,
                        &worker_cancel,
                    )
                })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = None;
                this.pending_apply = None;
                match result {
                    Ok(started) => {
                        let applied = started.applied_pending.len();
                        let started_id = started.machine.id();
                        let same_editor = editor_instance.is_some_and(|instance_id| {
                            this.config.as_ref().is_some_and(|editor| {
                                editor.instance_id == instance_id
                                    && crate::model::config_editor_belongs_to(
                                        Some(editor.machine_id),
                                        started_id,
                                    )
                            })
                        });
                        let draft_dirty = same_editor && this.config_has_unsaved_changes(cx);
                        this.invalidate_list_requests();
                        this.replace_machine(started.machine.clone());
                        // 只处理发起时那一份同机编辑器：用户期间新建/切换的草稿
                        // 必须完整保留。同机若在重启期间又编辑了输入，做三方向合并：
                        // 只迁移用户动过的输入，未改动字段采用新权威值，避免旧输入
                        // 把已应用字段保存回旧值。
                        if same_editor {
                            if draft_dirty {
                                if let Some(old) = this.config.take() {
                                    let merged = ConfigEditor::rebase_preserving_draft(
                                        window,
                                        cx,
                                        old,
                                        &started.machine,
                                    );
                                    this.config = Some(merged);
                                }
                            } else {
                                this.config = None;
                                if this.selected == Some(started_id) {
                                    this.config_focus_pending = true;
                                }
                            }
                        }
                        this.error = None;
                        this.show_toast(
                            if applied == 0 {
                                "虚拟机已重启".to_owned()
                            } else {
                                format!("已重启并应用 {applied} 项配置")
                            },
                            ToastKind::Success,
                            cx,
                        );
                    }
                    Err(error) if error.code() == ServiceErrorCode::Cancelled => {
                        this.error = None;
                        this.show_toast("已取消重启；待应用配置仍保留", ToastKind::Info, cx);
                    }
                    Err(error) => {
                        this.pending_error_after_reload = Some(ShownError::with_retry(
                            error.into(),
                            RetryAction::ReloadMachines,
                        ));
                    }
                }
                let preferred = this.selected;
                this.reload_machines(cx, preferred);
                this.reset_text_focus(cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// 请求安全取消正在进行的“重启并应用”。
    ///
    /// 取消只是设置共享标志，不直接改机器状态或丢弃待应用配置：应用层会在关机前
    /// 拒绝整个动作，或在关机确认后、下一次启动前停止；已交给引擎的阶段会完成并由
    /// 最终权威结果结算（成功即应用，不伪造成取消）。
    pub(super) fn cancel_pending_restart(&mut self, cx: &mut Context<Self>) {
        let Some(state) = self.pending_apply.as_ref() else {
            return;
        };
        if state.cancel.is_cancelled() {
            return;
        }
        state.cancel.cancel();
        self.show_toast(
            "已请求取消；已开始的阶段会完成，下次启动前生效",
            ToastKind::Info,
            cx,
        );
        cx.notify();
    }

    /// Submit the batch. The draft stays on failure so the user can correct it;
    /// a successful save refreshes the authoritative machine and preserves any
    /// edits typed on the same editor while the save was in flight.
    pub(super) fn save_config(&mut self, window: &mut Window, cx: &mut Context<Self>) {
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
        let editor_instance = editor.instance_id;
        let submitted = editor.snapshot(cx);
        self.busy = Some(BusyKind::Mutation);
        self.error = None;
        let backend = self.backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.update_config(id, revision, changes) })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                let save_succeeded = result.is_ok();
                this.busy = None;
                match result {
                    Ok(updated) => {
                        let deferred = updated
                            .outcomes
                            .iter()
                            .filter(|outcome| !outcome.applied)
                            .count();
                        let saved_id = updated.machine.id();
                        let editor_is_saved = this.config.as_ref().is_some_and(|editor| {
                            editor.instance_id == editor_instance
                                && crate::model::config_editor_belongs_to(
                                    Some(editor.machine_id),
                                    saved_id,
                                )
                        });
                        this.invalidate_list_requests();
                        this.replace_machine(updated.machine.clone());
                        // 后台保存期间用户可继续编辑同一份草稿。只处理发起时
                        // 那一份编辑器；若输入相对提交快照有新改动，以新权威配置
                        // 为底稿保留这些在途修改，否则按原行为重建干净编辑器。
                        if editor_is_saved {
                            let edited_in_flight = this
                                .config
                                .as_ref()
                                .is_some_and(|editor| editor.snapshot(cx) != submitted);
                            if edited_in_flight {
                                if let Some(current) = this.config.take() {
                                    let merged = ConfigEditor::new_preserving_inflight_edits(
                                        window,
                                        cx,
                                        &updated.machine,
                                        &submitted,
                                        &current,
                                    );
                                    this.config = Some(merged);
                                }
                            } else {
                                this.config = None;
                            }
                            if this.selected == Some(saved_id) {
                                this.config_focus_pending = true;
                            }
                        }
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
                if this.pending_navigation.is_some() {
                    if save_succeeded && !this.config_is_dirty(cx) {
                        // The exact target captured before opening the dialog is
                        // resumed only after the authoritative save succeeds.
                        this.resume_pending_navigation(window, cx);
                    } else if save_succeeded {
                        // Edits typed while the write was in flight are still dirty;
                        // do not strand them by navigating away underneath the user.
                        // This checks the draft itself, not just visible-tab state,
                        // because a machine-switch guard can own a hidden editor.
                        this.config_navigation_error = Some(UiError::new(
                            "TAOVM_CONFIG_EDITED_DURING_SAVE",
                            "配置已保存，但保存期间又有新修改",
                            Some("请再次保存，或选择继续编辑"),
                        ));
                    } else {
                        this.config_navigation_error =
                            this.error.as_ref().map(|shown| shown.error.clone());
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

    /// Build a complete snapshot so equality checks cover the same ownership
    /// boundary as the asynchronous save path, including image clipboard state.
    fn snapshot(clipboard_images: bool) -> ConfigDraftSnapshot {
        ConfigDraftSnapshot {
            name: "测试虚拟机".to_owned(),
            description: String::new(),
            cpu: "4".to_owned(),
            memory_gb: "8".to_owned(),
            disk_gb: "64".to_owned(),
            bridge: String::new(),
            display_width: "1280".to_owned(),
            display_height: "800".to_owned(),
            network: NetworkMode::Nat,
            forwards: Vec::new(),
            clipboard: ClipboardPolicy::Bidirectional,
            clipboard_images,
            display_auto: true,
            shares: Vec::new(),
            guest_tools: true,
            ubuntu_tools_network: false,
        }
    }

    /// Apply the same key reconciliation as the editor with fake handles. The
    /// markers verify that unchanged inputs keep their original subscription.
    fn sync_fake(subscriptions: &mut HashMap<u32, &'static str>, active: &[u32]) {
        for id in reconcile_subscription_keys(subscriptions, active.iter().copied()) {
            subscriptions.insert(id, "live");
        }
    }

    /// The quiet shares link must point to the real interop ownership page.
    #[test]
    fn shares_config_help_points_to_the_live_interop_page() {
        let help = FieldId::Shares.help();
        assert!(help.contains("「互通」页"));
        assert!(help.contains("共享文件夹"));
        assert!(help.contains("不会撤销"));
        assert!(!help.contains("暂不可用"));
        assert!(!help.contains("目录选择器"));
    }

    /// Image clipboard state participates in snapshot equality and both merges.
    #[test]
    fn clipboard_images_round_trips_through_rebase_and_inflight_save() {
        let base = snapshot(false);
        let mut old = base.clone();
        old.clipboard_images = true;
        assert_ne!(old, base, "the snapshot must detect image-clipboard edits");

        let mut rebased = snapshot(false);
        rebase_draft_flag(
            old.clipboard_images,
            base.clipboard_images,
            &mut rebased.clipboard_images,
        );
        assert!(rebased.clipboard_images);

        // An unchanged old flag must not overwrite a newer authoritative value.
        let mut authoritative = snapshot(true);
        rebase_draft_flag(
            base.clipboard_images,
            base.clipboard_images,
            &mut authoritative.clipboard_images,
        );
        assert!(authoritative.clipboard_images);

        let submitted = snapshot(false);
        let mut current = submitted.clone();
        current.clipboard_images = true;
        assert_ne!(
            current, submitted,
            "in-flight detection must include this flag"
        );
        let mut merged = snapshot(false);
        preserve_inflight_flag(
            current.clipboard_images,
            submitted.clipboard_images,
            &mut merged.clipboard_images,
        );
        assert!(merged.clipboard_images);

        // No new edit during save leaves the fresh authoritative value alone.
        let mut authoritative = snapshot(true);
        preserve_inflight_flag(
            submitted.clipboard_images,
            submitted.clipboard_images,
            &mut authoritative.clipboard_images,
        );
        assert!(authoritative.clipboard_images);
    }

    /// Recommended networking must be valid for Ubuntu as well as macOS/Windows.
    #[test]
    fn recommended_network_is_valid_for_each_guest_family() {
        assert_eq!(
            recommended_network_for(GuestProfile::new(GuestFamily::Linux, GuestArch::X86_64)),
            NetworkMode::Disconnected,
            "Ubuntu x86_64 must not receive the invalid NAT recommendation"
        );
        assert_eq!(
            recommended_network_for(GuestProfile::new(GuestFamily::Linux, GuestArch::Aarch64)),
            NetworkMode::Disconnected
        );
        assert_eq!(
            recommended_network_for(GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64)),
            NetworkMode::Nat
        );
        assert_eq!(
            recommended_network_for(GuestProfile::new(GuestFamily::Windows, GuestArch::X86_64)),
            NetworkMode::Nat
        );
    }

    /// All four construction paths reconcile handles without duplicates or leaks.
    #[test]
    fn subscription_bookkeeping_covers_all_reconstruction_paths_and_row_removal() {
        let mut subscriptions = HashMap::new();

        // ConfigEditor::new: regular inputs plus the initial forward row.
        sync_fake(&mut subscriptions, &[1, 2, 10, 11]);
        subscriptions.insert(1, "original");
        assert_eq!(subscriptions.len(), 4);

        // rebase_preserving_draft: replacement row inputs are added and stale
        // handles from the discarded fresh row are released.
        sync_fake(&mut subscriptions, &[1, 2, 20, 21]);
        assert_eq!(subscriptions.get(&1), Some(&"original"));
        assert!(!subscriptions.contains_key(&10));
        assert!(subscriptions.contains_key(&20));

        // new_preserving_inflight_edits reconciles another replacement row.
        sync_fake(&mut subscriptions, &[1, 2, 30, 31]);
        assert_eq!(subscriptions.get(&1), Some(&"original"));
        assert!(!subscriptions.contains_key(&20));
        assert!(subscriptions.contains_key(&30));

        // add_config_forward adds both inputs; removing the row drops both.
        sync_fake(&mut subscriptions, &[1, 2, 30, 31, 40, 41]);
        assert_eq!(subscriptions.len(), 6);
        sync_fake(&mut subscriptions, &[1, 2, 30, 31]);
        assert!(!subscriptions.contains_key(&40));
        assert!(!subscriptions.contains_key(&41));
        assert_eq!(subscriptions.len(), 4);

        assert!(is_input_change(&InputEvent::Change));
        assert!(!is_input_change(&InputEvent::Focus));
        assert!(!is_input_change(&InputEvent::PressEnter {
            secondary: false,
            shift: false,
        }));
    }
}
