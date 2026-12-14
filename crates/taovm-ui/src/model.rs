// @author kongweiguang

//! Pure workbench presentation logic.
//!
//! List ordering, search matching, selection movement and formatting are kept
//! here so they can be tested without a window. The view still owns rendering,
//! but it must not reimplement these rules in a callback.

use ::gpui::{Pixels, Size, px};
use taovm_application::{MachineSort, WorkbenchPreferences};
use taovm_domain::{
    ChangeEffect, ConfigChange, ConfigField, ConfigValue, DisplayMode, Machine, MachineId,
    MachineSpec, NetworkMode, Timestamp,
};

/// 网络模式的唯一文案来源。总览与配置对照必须用同一种说法，否则同一台机器
/// 会在两个页面显示不同的网络名称。
pub fn network_label(network: &NetworkMode) -> String {
    match network {
        NetworkMode::Nat => "NAT".to_owned(),
        NetworkMode::Bridged { interface } => format!("桥接 · {interface}"),
        NetworkMode::HostOnly => "仅主机".to_owned(),
        NetworkMode::Disconnected => "断开".to_owned(),
    }
}

/// 显示模式文案。“自动适配”不附带具体尺寸，避免把期望值说成当前分辨率。
pub fn display_label(display: DisplayMode) -> String {
    match display {
        DisplayMode::Auto => "自动适配".to_owned(),
        DisplayMode::Fixed { width, height } => format!("{width}×{height}"),
    }
}

/// Layout breakpoints from the reviewed interaction spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayoutMetrics {
    pub narrow: bool,
    pub tight: bool,
    pub compact_height: bool,
    pub very_compact_height: bool,
}

impl LayoutMetrics {
    /// Derive all breakpoints from logical viewport pixels. Logical pixels keep
    /// the thresholds stable across 100%-200% DPI.
    pub fn for_size(size: Size<Pixels>) -> Self {
        Self {
            narrow: size.width < px(900.),
            tight: size.width < px(1150.),
            compact_height: size.height < px(780.),
            very_compact_height: size.height < px(660.),
        }
    }

    /// The information column stacks under the main column below 1150px, which
    /// is also the point where the page uses narrower outer margins.
    pub fn stacked_detail(self) -> bool {
        self.tight
    }
}

/// Search name, family, architecture and description. Empty input returns true
/// so clearing the query restores the whole list in one step.
pub fn matches_query(machine: &Machine, query: &str) -> bool {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return true;
    }
    let spec = machine.spec();
    let haystack = format!(
        "{} {} {} {}",
        spec.name.as_str(),
        spec.guest.family.label(),
        spec.guest.arch.label(),
        spec.description
    )
    .to_lowercase();
    haystack.contains(&query)
}

/// Return filtered machines in display order. Sorting is stable through the
/// machine id tie-breaker, which prevents rows from jumping when timestamps match.
pub fn ordered_machines<'a>(
    machines: &'a [Machine],
    query: &str,
    sort: MachineSort,
    manual_order: &[MachineId],
) -> Vec<&'a Machine> {
    let mut filtered: Vec<&Machine> = machines
        .iter()
        .filter(|machine| matches_query(machine, query))
        .collect();

    filtered.sort_by(|left, right| {
        let order = match sort {
            MachineSort::Name => left.name().key().cmp(&right.name().key()),
            MachineSort::Recent => right
                .updated_at()
                .cmp(&left.updated_at())
                .then_with(|| left.name().key().cmp(&right.name().key())),
            MachineSort::Created => right
                .created_at()
                .cmp(&left.created_at())
                .then_with(|| left.name().key().cmp(&right.name().key())),
            MachineSort::Manual => {
                let left_position = manual_order
                    .iter()
                    .position(|id| *id == left.id())
                    .unwrap_or(usize::MAX);
                let right_position = manual_order
                    .iter()
                    .position(|id| *id == right.id())
                    .unwrap_or(usize::MAX);
                left_position
                    .cmp(&right_position)
                    .then_with(|| left.name().key().cmp(&right.name().key()))
            }
        };
        order.then_with(|| left.id().cmp(&right.id()))
    });
    filtered
}

/// The favorites group keeps the same filtered order as the main list, so a
/// favorite never changes position just because it is starred.
pub fn favorite_machines<'a>(
    ordered: &[&'a Machine],
    preferences: &WorkbenchPreferences,
) -> Vec<&'a Machine> {
    ordered
        .iter()
        .copied()
        .filter(|machine| preferences.is_favorite(machine.id()))
        .collect()
}

/// 侧栏分组。拖放落点与收藏规则都按分组区分：设计稿规定拖到收藏组即收藏，
/// 从收藏组拖回主列表即取消收藏，所以“第几行”不能代替分组。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidebarGroup {
    Favorites,
    Machines,
}

/// 拖放后的收藏状态。
///
/// “拖回我的虚拟机即取消收藏”只适用于从收藏组拖回的机器：收藏行同时出现在两个
/// 分组里，如果主列表内的普通重排也取消收藏，用户只是换个顺序就会丢掉收藏。
pub fn drop_favorite_state(target: SidebarGroup, from: SidebarGroup, was_favorite: bool) -> bool {
    match (target, from) {
        (SidebarGroup::Favorites, _) => true,
        (SidebarGroup::Machines, SidebarGroup::Favorites) => false,
        (SidebarGroup::Machines, SidebarGroup::Machines) => was_favorite,
    }
}

/// 让持久化的手动顺序覆盖全部可见机器。隐藏（被搜索过滤掉的）机器的相对位置保留，
/// 新机器按可见顺序补在后面。拖拽与键盘移动都先走这一步，否则第一条命令会让
/// 未列出的机器全部落到末尾。
pub fn materialized_manual_order(
    manual_order: &[MachineId],
    visible: &[MachineId],
) -> Vec<MachineId> {
    let mut order: Vec<MachineId> = Vec::with_capacity(manual_order.len() + visible.len());
    for id in manual_order {
        if !order.contains(id) {
            order.push(*id);
        }
    }
    for id in visible {
        if !order.contains(id) {
            order.push(*id);
        }
    }
    order
}

/// 把一次拖放投射到手动顺序上，返回新顺序；不可能有变化时返回 `None`。
///
/// `insert_before` 是**含拖动项的当前可见列表**里的下标，语义是“放到这一项之前”；
/// 大于等于列表长度表示放到末尾。用含拖动项的坐柙是故意的：调用方（拖拽落点、
/// 键盘移动）只需回答“放在哪一项前面”，不必先自己减掉拖动项，也就不会因为
/// 减错一位而把一项搬到相邻位置的错误一侧。
///
/// 先把手动顺序补全为完整顺序，再把拖动项移到新的可见邻居旁边：这样被过滤掉的
/// 机器不会因为一次拖拽而整体换位，落点也与拖动时看到的 1px 插入线一致。
pub fn reorder_for_drop(
    manual_order: &[MachineId],
    visible: &[MachineId],
    dragged: MachineId,
    insert_before: usize,
) -> Option<Vec<MachineId>> {
    if visible.len() < 2 || !visible.contains(&dragged) {
        return None;
    }
    let before = materialized_manual_order(manual_order, visible);
    let mut ordered: Vec<MachineId> = before.iter().copied().filter(|id| *id != dragged).collect();
    match visible
        .get(insert_before)
        .copied()
        .filter(|id| *id != dragged)
    {
        Some(anchor) => {
            let position = ordered.iter().position(|id| *id == anchor)?;
            ordered.insert(position, dragged);
        }
        // 越过列表/组末尾：放到最后。
        None if insert_before >= visible.len() => ordered.push(dragged),
        // 锚点就是被拖动项自身：落到原位，回填后由下面的相等判断归为无变化。
        None => {
            let position = before.iter().position(|id| *id == dragged)?;
            ordered.insert(position, dragged);
        }
    }
    if ordered == before {
        None
    } else {
        Some(ordered)
    }
}

/// Move the selection in the navigation order. `delta` is -1/1 for arrow keys;
/// `None` means nothing is selected and the first row should be chosen.
pub fn move_selection(
    ordered: &[&Machine],
    current: Option<MachineId>,
    delta: isize,
) -> Option<MachineId> {
    if ordered.is_empty() {
        return None;
    }
    let Some(current) = current else {
        return Some(ordered[0].id());
    };
    let Some(position) = ordered.iter().position(|machine| machine.id() == current) else {
        return Some(ordered[0].id());
    };
    let next = (position as isize + delta).clamp(0, ordered.len() as isize - 1) as usize;
    Some(ordered[next].id())
}

/// Select the first or last row for Home/End.
pub fn edge_selection(ordered: &[&Machine], end: bool) -> Option<MachineId> {
    if end {
        ordered.last().map(|machine| machine.id())
    } else {
        ordered.first().map(|machine| machine.id())
    }
}

/// Resolve a restored selection: keep it only when the record still exists.
pub fn restored_selection(machines: &[Machine], restore: Option<MachineId>) -> Option<MachineId> {
    restore.filter(|id| machines.iter().any(|machine| machine.id() == *id))
}

/// One guard for every user-driven selection change. Re-selecting the current
/// row is always allowed; switching away while a config draft is dirty is not,
/// so list keyboard movement, context-menu edit/rename and wizard completion all
/// share the same no-loss rule.
pub fn selection_change_allowed(
    current: Option<MachineId>,
    target: MachineId,
    draft_dirty: bool,
) -> bool {
    current.is_none() || current == Some(target) || !draft_dirty
}

/// Selection after wizard completion. A dirty main-window draft keeps the
/// current selection; only a clean view may jump to the new machine.
pub fn selection_after_create(
    current: Option<MachineId>,
    created: MachineId,
    draft_dirty: bool,
) -> Option<MachineId> {
    if selection_change_allowed(current, created, draft_dirty) {
        Some(created)
    } else {
        current
    }
}

/// 键盘/菜单移动的插入下标（含被移动项的可见坐标，“放到哪一项之前”）。
///
/// 返回 `None` 表示已在可见首尾或该机器不在可见列表中：键盘移动不得把焦点
/// 送出列表，也不能让过滤后的列表把隐藏机器当作邻居。拖拽与键盘共用同一套
/// 插入语义，两者才不会给出不同的排序结果。
pub fn move_insertion(visible: &[MachineId], id: MachineId, delta: isize) -> Option<usize> {
    if delta == 0 {
        return None;
    }
    let position = visible.iter().position(|candidate| *candidate == id)?;
    if delta > 0 {
        // 下移一位 = 放到“再下一项”之前；已经是最后一项则无法移动。
        (position + 1 < visible.len()).then(|| (position + 2).min(visible.len()))
    } else {
        // 上移一位 = 放到上一项之前；已经在最前则无法移动。
        (position > 0).then(|| position - 1)
    }
}

/// 边缘自动滚动的下一拍偏移。
///
/// GPUI 的滚动偏移向下更负，合法区间是 `[-max_y, 0]`；`direction` 为 1 表示向
/// 底部滚、-1 表示向顶部滚。返回 `None` 表示已经到边界：调用方必须据此停止，
/// 否则拖拽停在尽头时定时任务会一直空转。
pub fn edge_scroll_next(current_y: f32, max_y: f32, direction: i32, step: f32) -> Option<f32> {
    if max_y <= 0. || direction == 0 {
        return None;
    }
    let next = (current_y - step * direction as f32).clamp(-max_y, 0.);
    if (next - current_y).abs() < f32::EPSILON {
        None
    } else {
        Some(next)
    }
}

/// 配置页“热更新限制”的一行摘要。
///
/// 首屏只讲数量与当前状态，逐项字段名放在可展开的详情里：一整块分组说明长期
/// 占着首屏，会把用户正要改的控件挤到折叠线以下。数字全部由 `effect_groups()`
/// 推出，不另维护一张表。
pub fn effect_summary(active: bool) -> String {
    let groups = effect_groups();
    let count = |effect: ChangeEffect| {
        groups
            .iter()
            .find(|(candidate, _)| *candidate == effect)
            .map(|(_, labels)| labels.len())
            .unwrap_or(0)
    };
    let immediate = count(ChangeEffect::Immediate);
    let next_start = count(ChangeEffect::NextStart);
    let requires_stopped = count(ChangeEffect::RequiresStopped);
    let immutable = count(ChangeEffect::Immutable);
    if active {
        format!(
            "运行中：立即生效 {immediate} 项，{next_start} 项下次启动生效；{requires_stopped} 项需关机后改，{immutable} 项不可改"
        )
    } else {
        format!(
            "已关机：保存后即写入当前配置；{requires_stopped} 项需关机后改，{immutable} 项不可改"
        )
    }
}

/// 一个待生效字段的“当前值 / 待应用值”对照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRow {
    pub field: ConfigField,
    pub current: String,
    pub pending: String,
}

/// 从机器投影生成待应用对照。
///
/// 当前值只取已提交的 `MachineSpec`，待应用值只取 `PendingChanges`：两者都是 P04
/// 已持久化的状态，视图不自行推断“启动后大概会变成什么”。顺序跟随待生效列表
/// （同字段去重后保留最后一次写入），所以界面与重启后的真实结果一致。
pub fn pending_rows(machine: &Machine) -> Vec<PendingRow> {
    machine
        .pending()
        .changes()
        .iter()
        .map(|change| PendingRow {
            field: change.field,
            current: spec_value(machine.spec(), change.field),
            pending: change_value(change),
        })
        .collect()
}

/// 已提交配置字段的展示值。未建模或不可比较的字段给占位符，避免表格出现空行。
fn spec_value(spec: &MachineSpec, field: ConfigField) -> String {
    match field {
        ConfigField::Name => spec.name.as_str().to_owned(),
        ConfigField::Description => text_or_placeholder(&spec.description),
        ConfigField::Guest => spec.guest.to_string(),
        ConfigField::CpuCount => format!("{} 核", spec.cpu_count),
        ConfigField::MemoryMib => memory_gib_label(spec.memory_mib),
        ConfigField::DiskGib => format!("{} GB", spec.disk_gib),
        ConfigField::Network => network_label(&spec.network),
        ConfigField::PortForwards => forwards_label(&spec.port_forwards),
        ConfigField::Clipboard => spec.clipboard.label().to_owned(),
        ConfigField::Display => display_label(spec.display),
        ConfigField::Shares => shares_label(&spec.shares),
        ConfigField::GuestTools => tools_label(spec.guest_tools),
        ConfigField::Firmware => "由运行环境管理".to_owned(),
        ConfigField::Image => spec
            .image
            .as_ref()
            .map(|image| image.display_name.clone())
            .unwrap_or_else(|| "未绑定".to_owned()),
    }
}

/// 待应用条目的展示值。单位由字段决定，不靠猜测；类型不符时给占位符，
/// 因为损坏的待生效记录会在保存/启动时被领域拒绝，界面不应自行修正它。
fn change_value(change: &ConfigChange) -> String {
    match (&change.value, change.field) {
        (ConfigValue::Text(text), _) => text_or_placeholder(text),
        (ConfigValue::Count(value), ConfigField::MemoryMib) => memory_gib_label(*value),
        (ConfigValue::Count(value), ConfigField::CpuCount) => format!("{value} 核"),
        (ConfigValue::Count(value), ConfigField::DiskGib) => format!("{value} GB"),
        (ConfigValue::Count(value), _) => value.to_string(),
        (ConfigValue::Network(mode), _) => network_label(mode),
        (ConfigValue::PortForwards(forwards), _) => forwards_label(forwards),
        (ConfigValue::Clipboard(policy), _) => policy.label().to_owned(),
        (ConfigValue::Display(mode), _) => display_label(*mode),
        (ConfigValue::Shares(shares), _) => shares_label(shares),
        (ConfigValue::Toggle(enabled), _) => tools_label(*enabled),
        (ConfigValue::Firmware(_), _) => "由运行环境管理".to_owned(),
        (ConfigValue::Guest(guest), _) => guest.to_string(),
        (ConfigValue::Image(image), _) => image
            .as_ref()
            .map(|image| image.display_name.clone())
            .unwrap_or_else(|| "未绑定".to_owned()),
    }
}

/// 空描述显示为占位符，而不是让对照表出现看不出差别的空行。
fn text_or_placeholder(text: &str) -> String {
    if text.trim().is_empty() {
        "（空）".to_owned()
    } else {
        text.to_owned()
    }
}

/// 端口转发对照只列“宿主 → 来宾”端口对。
///
/// 为什么要显式写出 `127.0.0.1`：配置里没有宿主地址字段（地址固定为回环），
/// 对照表若只写端口，用户会误以为它可能是对外监听。
fn forwards_label(forwards: &[taovm_domain::PortForward]) -> String {
    if forwards.is_empty() {
        return "未配置端口转发".to_owned();
    }
    forwards
        .iter()
        .map(|forward| format!("127.0.0.1:{}→{}", forward.host_port(), forward.guest_port()))
        .collect::<Vec<_>>()
        .join("、")
}

/// 共享目录对照只列挂载名：路径过长会挤掉“当前/待应用”两列的比较意义。
fn shares_label(shares: &[taovm_domain::SharedFolder]) -> String {
    if shares.is_empty() {
        return "未配置共享目录".to_owned();
    }
    shares
        .iter()
        .map(|share| share.guest_name.clone())
        .collect::<Vec<_>>()
        .join("、")
}

/// Tools 的存储值是“意图”，不能显示成已安装。
fn tools_label(enabled: bool) -> String {
    if enabled {
        "启用引导（未安装）".to_owned()
    } else {
        "未启用".to_owned()
    }
}

/// 配置字段按生效时机分组，直接由 `ConfigField::effect()` 推导。
///
/// “哪些项能热更新”只能来自领域契约：视图若自建第二张表，就会在某个字段改效果
/// 时静默说错话。空分组不返回，界面只展示实际存在的分类。
pub fn effect_groups() -> Vec<(ChangeEffect, Vec<&'static str>)> {
    const EDITABLE: [ConfigField; 14] = [
        ConfigField::Name,
        ConfigField::Description,
        ConfigField::Guest,
        ConfigField::CpuCount,
        ConfigField::MemoryMib,
        ConfigField::DiskGib,
        ConfigField::Network,
        ConfigField::PortForwards,
        ConfigField::Clipboard,
        ConfigField::Display,
        ConfigField::Shares,
        ConfigField::GuestTools,
        ConfigField::Firmware,
        ConfigField::Image,
    ];
    let mut groups = Vec::new();
    for effect in [
        ChangeEffect::Immediate,
        ChangeEffect::NextStart,
        ChangeEffect::RequiresStopped,
        ChangeEffect::Immutable,
    ] {
        let labels: Vec<&'static str> = EDITABLE
            .iter()
            .filter(|field| field.effect() == effect)
            .map(|field| field.label())
            .collect();
        if !labels.is_empty() {
            groups.push((effect, labels));
        }
    }
    groups
}

/// 当前窗口里可能吃掉输入、但不在工作台元素树内的弹层状态。
///
/// 模态对话框、菜单/下拉浮层与拖拽各自拥有输入：前两者是不同机制——对话框是
/// `WindowState` 的模态层，菜单是 deferred popover，按 dialog 判定会让菜单期间的
/// 快捷键穿透到底层。拖拽不是弹层，但它独占 Esc。把这些判断集中到一个值里，
/// 适配器不必各写一份条件，也能在不建窗口的前提下单测。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OverlayState {
    pub modal_open: bool,
    /// 菜单、下拉等 deferred 浮层。由库自己的登记判定，不逐个菜单记账。
    pub popup_open: bool,
    /// 工作台自己持有实体的右键菜单（侧栏行与 58px 图标栏共用）。
    ///
    /// 它单独一项，而不是并进 `popup_open`：库的 raw deferred 层不一定能把焦点
    /// 交给菜单，而工作台手上有菜单实体，可以不等焦点就直接关掉。
    pub context_menu_open: bool,
    pub dragging: bool,
}

/// Esc 应当先交给谁。顺序本身就是产品规则。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscOwner {
    /// 正在拖拽行：先取消拖拽，不关闭任何层。
    Drag,
    /// 工作台自己的右键菜单：直接关，不依赖菜单是否持焦。
    ContextMenu,
    /// 库渲染的对话框/下拉：把 `Cancel` 转交焦点路径，由库关闭并还焦点。
    LibraryLayer,
    /// 没有弹层：按重命名 → 抽屉 → 搜索 → 提示的顺序关闭最内层。
    Workbench,
}

impl OverlayState {
    /// 弹层打开时根级快捷键整体让路，避免同一次按键同时作用于弹层与底层页面。
    pub fn blocks_shortcuts(self) -> bool {
        self.modal_open || self.popup_open || self.context_menu_open
    }

    /// Esc 的所有权判定。拖拽优先于弹层：拖拽期间的 Esc 不应关掉浮层。
    ///
    /// 右键菜单排在库弹层之前：它是工作台自己打开的，实体在手，能在菜单没有
    /// 拿到键盘焦点时也可靠关闭（否则那次 Esc 会穿到底层的搜索/抽屉）。
    pub fn esc_owner(self) -> EscOwner {
        if self.dragging {
            EscOwner::Drag
        } else if self.context_menu_open {
            EscOwner::ContextMenu
        } else if self.modal_open || self.popup_open {
            EscOwner::LibraryLayer
        } else {
            EscOwner::Workbench
        }
    }
}

/// 列表自身的导航键是否生效：只有列表容器自己持焦、且没有弹层时。
///
/// 内联重命名输入框是列表的子元素，键事件会冒泡到列表容器；不判断持焦者就会把
/// “在输入框内移动光标”变成“切换选中并丢弃已输入内容”。搜索框、配置输入框同理。
pub fn list_shortcuts_allowed(list_focused: bool, overlay: OverlayState) -> bool {
    list_focused && !overlay.blocks_shortcuts()
}

/// Decision for closing the main window. Busy mutations and an open wizard are
/// hard blocks; a dirty config draft asks before discarding; only a clean view
/// can close directly. The order is deliberate: a busy save must not be
/// interrupted even if the draft also looks dirty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseDecision {
    Allow,
    Block,
    ConfirmDiscard,
}

impl CloseDecision {
    /// Derive the close path from the three independent guards.
    pub fn for_state(busy: bool, wizard_open: bool, draft_dirty: bool) -> Self {
        if busy || wizard_open {
            Self::Block
        } else if draft_dirty {
            Self::ConfirmDiscard
        } else {
            Self::Allow
        }
    }
}

/// Background work that must finish (or be cancelled) before the process exits.
///
/// The window-close guard and the "discard and quit" confirmation must agree: a
/// dialog opened while the view was idle can outlive a settings-window runtime
/// import that starts afterwards. Keeping the signals in one value lets the real
/// exit path re-evaluate them instead of trusting the state when the dialog was
/// built. Each field is a separate observable job so the message can name the
/// one that blocks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BackgroundWork {
    /// Image import, verification or download worker.
    pub image_task: bool,
    /// Installation, preflight, media preparation, diskless check or abandon.
    pub installation: bool,
    /// Runtime import/probe started from the independent settings window.
    pub runtime_probe: bool,
    /// A preferences write is queued or already in flight.
    pub preferences_write: bool,
    /// A short mutation (rename, delete, rebind) is waiting for its result.
    pub busy_mutation: bool,
    /// The rename dialog owns an input that must not be discarded.
    pub rename_open: bool,
}

impl BackgroundWork {
    /// Whether any signal requires blocking an exit.
    pub fn running(self) -> bool {
        self.image_task
            || self.installation
            || self.runtime_probe
            || self.preferences_write
            || self.busy_mutation
            || self.rename_open
    }

    /// Short label of the first blocking job, for the toast that explains why
    /// the process did not quit. Ordering follows the close decision: an image
    /// download is the job a user is most likely to pause first.
    pub fn describe(self) -> Option<&'static str> {
        if self.image_task {
            Some("镜像下载或导入")
        } else if self.installation {
            Some("安装、预检或恢复准备")
        } else if self.runtime_probe {
            Some("设置窗口的运行环境导入")
        } else if self.preferences_write {
            Some("偏好保存")
        } else if self.busy_mutation {
            Some("正在执行的界面操作")
        } else if self.rename_open {
            Some("重命名对话框")
        } else {
            None
        }
    }
}

/// Human memory label in GiB. Domain stores MiB, so the conversion belongs in one
/// place instead of being repeated by the overview and the wizard.
pub fn memory_gib_label(mib: u64) -> String {
    let gib = mib as f64 / 1024.;
    if (gib - gib.round()).abs() < f64::EPSILON {
        format!("{} GB", gib.round() as u64)
    } else {
        format!("{gib:.1} GB")
    }
}

/// File name for compact notices. The view never needs to parse a path to show
/// which file was dropped; it must not derive version information from it either,
/// so this helper deliberately returns only the final component.
pub fn short_file_name(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or(path)
        .to_owned()
}

/// Relative timestamp with a stable "较早" floor. The UI never claims a precise
/// local time it cannot format without a date-time dependency.
pub fn relative_time(timestamp: Timestamp, now: Timestamp) -> String {
    let delta = now.millis().saturating_sub(timestamp.millis());
    if delta <= 0 {
        return "刚刚".to_owned();
    }
    let seconds = delta / 1000;
    if seconds < 60 {
        "刚刚".to_owned()
    } else if seconds < 3_600 {
        format!("{} 分钟前", seconds / 60)
    } else if seconds < 86_400 {
        format!("{} 小时前", seconds / 3_600)
    } else if seconds < 2_592_000 {
        format!("{} 天前", seconds / 86_400)
    } else {
        "较早".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_domain::{
        GuestArch, GuestFamily, GuestProfile, HostPlatform, MachineName, MachineSpec,
    };

    /// Build deterministic machines without touching a store. Creation time and
    /// update time are derived from the seed so ordering is reproducible.
    fn machine(name: &str, family: GuestFamily, seed: i64) -> Machine {
        let arch = if family == GuestFamily::Macos {
            GuestArch::Aarch64
        } else {
            GuestArch::X86_64
        };
        let mut spec = MachineSpec::new(
            MachineName::parse(name).unwrap(),
            GuestProfile::new(family, arch),
        );
        if family == GuestFamily::Macos {
            spec = spec.with_memory_mib(16_384);
        }
        taovm_domain::Machine::create(
            taovm_domain::MachineId::new_v4(),
            spec,
            HostPlatform::WindowsX64,
            Timestamp::from_millis(seed),
        )
        .unwrap()
    }

    /// Search matches the displayed family/arch labels and the description.
    #[test]
    fn search_covers_name_family_arch_and_description() {
        let mut windows = machine("Build Box", GuestFamily::Windows, 10);
        windows
            .apply_changes(
                vec![taovm_domain::ConfigChange::description("CI 环境")],
                Timestamp::from_millis(20),
            )
            .unwrap();
        assert!(matches_query(&windows, "build"));
        assert!(matches_query(&windows, "windows"));
        assert!(matches_query(&windows, "x86_64"));
        assert!(matches_query(&windows, "CI 环境"));
        assert!(!matches_query(&windows, "macos"));
        assert!(matches_query(&windows, "  "));
    }

    /// Name order is the default; recent and created order use the real
    /// timestamps, not list insertion order.
    #[test]
    fn all_sort_modes_are_deterministic() {
        let first = machine("Beta", GuestFamily::Linux, 30);
        let second = machine("alpha", GuestFamily::Windows, 10);
        let machines = vec![first.clone(), second.clone()];

        let by_name = ordered_machines(&machines, "", MachineSort::Name, &[]);
        assert_eq!(by_name[0].name().as_str(), "alpha");

        let by_created = ordered_machines(&machines, "", MachineSort::Created, &[]);
        assert_eq!(by_created[0].id(), first.id());

        let manual = vec![first.id(), second.id()];
        let by_manual = ordered_machines(&machines, "", MachineSort::Manual, &manual);
        assert_eq!(by_manual[0].id(), first.id());
    }

    /// Favorites filter the already-ordered list and keep the same selection id.
    #[test]
    fn favorites_keep_the_main_order() {
        let first = machine("Alpha", GuestFamily::Linux, 10);
        let second = machine("Beta", GuestFamily::Windows, 20);
        let machines = vec![first.clone(), second.clone()];
        let ordered = ordered_machines(&machines, "", MachineSort::Name, &[]);
        let mut preferences = WorkbenchPreferences::default();
        preferences.toggle_favorite(second.id());
        let favorites = favorite_machines(&ordered, &preferences);
        assert_eq!(favorites.len(), 1);
        assert_eq!(favorites[0].id(), second.id());
        assert_eq!(favorites[0].id(), ordered[1].id());
    }

    /// Arrow movement clamps at both ends and starts at the first row.
    #[test]
    fn selection_movement_is_clamped() {
        let first = machine("Alpha", GuestFamily::Linux, 10);
        let second = machine("Beta", GuestFamily::Windows, 20);
        let machines = vec![first.clone(), second.clone()];
        let ordered = ordered_machines(&machines, "", MachineSort::Name, &[]);
        assert_eq!(move_selection(&ordered, None, 1), Some(first.id()));
        assert_eq!(
            move_selection(&ordered, Some(first.id()), -1),
            Some(first.id())
        );
        assert_eq!(
            move_selection(&ordered, Some(first.id()), 1),
            Some(second.id())
        );
        assert_eq!(
            move_selection(&ordered, Some(second.id()), 1),
            Some(second.id())
        );
        assert_eq!(edge_selection(&ordered, true), Some(second.id()));
        assert_eq!(edge_selection(&ordered, false), Some(first.id()));
        assert_eq!(
            restored_selection(&machines, Some(first.id())),
            Some(first.id())
        );
        assert_eq!(restored_selection(&machines, None), None);
    }

    /// The same no-loss guard must be used by list clicks, keyboard movement and
    /// wizard completion: a dirty draft may not switch away, but reselecting the
    /// current row is harmless.
    #[test]
    fn selection_guard_preserves_dirty_drafts() {
        let first = machine("Alpha", GuestFamily::Linux, 10);
        let second = machine("Beta", GuestFamily::Windows, 20);
        assert!(!selection_change_allowed(
            Some(first.id()),
            second.id(),
            true
        ));
        assert!(selection_change_allowed(Some(first.id()), first.id(), true));
        assert!(selection_change_allowed(
            Some(first.id()),
            second.id(),
            false
        ));
        assert!(selection_change_allowed(None, second.id(), true));
    }

    /// Wizard completion must not jump selections while the main window has a
    /// dirty draft; a clean window still selects the created machine.
    #[test]
    fn wizard_completion_keeps_a_dirty_draft_selection() {
        let current = MachineId::new_v4();
        let created = MachineId::new_v4();
        assert_eq!(
            selection_after_create(Some(current), created, true),
            Some(current)
        );
        assert_eq!(
            selection_after_create(Some(current), created, false),
            Some(created)
        );
    }

    /// Close ordering: busy/wizard outrank a dirty draft, and only a clean view
    /// can close without asking.
    #[test]
    fn close_decision_protects_busy_and_draft() {
        assert_eq!(
            CloseDecision::for_state(true, false, true),
            CloseDecision::Block
        );
        assert_eq!(
            CloseDecision::for_state(false, true, true),
            CloseDecision::Block
        );
        assert_eq!(
            CloseDecision::for_state(false, false, true),
            CloseDecision::ConfirmDiscard
        );
        assert_eq!(
            CloseDecision::for_state(false, false, false),
            CloseDecision::Allow
        );
    }

    /// Every background signal must block the real quit path, and the label must
    /// name the first one. This is the regression guard for the exit-confirmation
    /// window: a settings-window runtime import started afterwards must still
    /// stop `cx.quit()` instead of being killed.
    #[test]
    fn every_background_signal_blocks_an_exit_after_confirmation() {
        assert!(!BackgroundWork::default().running());
        assert_eq!(BackgroundWork::default().describe(), None);
        let signals = [
            BackgroundWork {
                image_task: true,
                ..BackgroundWork::default()
            },
            BackgroundWork {
                installation: true,
                ..BackgroundWork::default()
            },
            BackgroundWork {
                runtime_probe: true,
                ..BackgroundWork::default()
            },
            BackgroundWork {
                preferences_write: true,
                ..BackgroundWork::default()
            },
            BackgroundWork {
                busy_mutation: true,
                ..BackgroundWork::default()
            },
            BackgroundWork {
                rename_open: true,
                ..BackgroundWork::default()
            },
        ];
        for signal in signals {
            assert!(signal.running(), "{signal:?} must block the exit");
            assert!(signal.describe().is_some());
        }
        // The first active signal wins, so the message names the job the user
        // should stop rather than an unrelated one.
        let both = BackgroundWork {
            image_task: true,
            runtime_probe: true,
            ..BackgroundWork::default()
        };
        assert_eq!(both.describe(), Some("镜像下载或导入"));
    }

    /// The reviewed breakpoints must stack the information column below 1150 and
    /// switch to the rail below 900.
    #[test]
    fn layout_breakpoints_match_the_spec() {
        let desktop = LayoutMetrics::for_size(::gpui::size(px(1280.), px(800.)));
        assert!(!desktop.narrow);
        assert!(!desktop.tight);
        assert!(!desktop.stacked_detail());

        let stacked = LayoutMetrics::for_size(::gpui::size(px(1100.), px(800.)));
        assert!(!stacked.narrow);
        assert!(stacked.stacked_detail());

        let narrow = LayoutMetrics::for_size(::gpui::size(px(720.), px(560.)));
        assert!(narrow.narrow);
        assert!(narrow.tight);
        assert!(narrow.compact_height);
        assert!(narrow.very_compact_height);

        // 验收最小窗口 790×600 必须走图标轨 + 抽屉侧栏，且高度进入紧凑区；
        // 菜单/“去安装/恢复状态”都是弹层，不依赖宽侧栏展开。
        let minimum = LayoutMetrics::for_size(::gpui::size(px(790.), px(600.)));
        assert!(minimum.narrow);
        assert!(minimum.tight);
        assert!(minimum.compact_height);
        assert!(minimum.very_compact_height);
    }

    /// 待应用对照必须从两个已持久化来源取值，并按字段单位格式化：
    /// 原始数字冒充 GB/核会让用户在保存前就做出错误的判断。
    #[test]
    fn pending_values_are_formatted_per_field() {
        use taovm_domain::{ClipboardPolicy, ConfigChange, DisplayMode, NetworkMode, SharedFolder};

        assert_eq!(change_value(&ConfigChange::memory_mib(32_768)), "32 GB");
        assert_eq!(change_value(&ConfigChange::cpu_count(6)), "6 核");
        assert_eq!(change_value(&ConfigChange::disk_gib(128)), "128 GB");
        assert_eq!(
            change_value(&ConfigChange::network(NetworkMode::bridged("en0").unwrap())),
            "桥接 · en0"
        );
        assert_eq!(
            change_value(&ConfigChange::clipboard(ClipboardPolicy::GuestToHost)),
            ClipboardPolicy::GuestToHost.label()
        );
        assert_eq!(
            change_value(&ConfigChange::display(
                DisplayMode::fixed(2560, 1440).unwrap()
            )),
            "2560×1440"
        );
        assert_eq!(change_value(&ConfigChange::description("")), "（空）");
        assert_eq!(
            change_value(&ConfigChange::guest_tools(true)),
            "启用引导（未安装）"
        );
        assert_eq!(
            change_value(&ConfigChange::shares(vec![
                SharedFolder::new("共享盘", "D:\\share", true).unwrap()
            ])),
            "共享盘"
        );

        // 没有待生效项时对照表为空：界面不得凭空造出“待应用”行。
        let stopped = machine("暂存", GuestFamily::Linux, 10);
        assert!(pending_rows(&stopped).is_empty());
    }

    /// 热更新说明只能由领域生效时机推导，且四个分类都要真实存在。
    #[test]
    fn effect_groups_follow_the_domain_table() {
        let groups = effect_groups();
        let labels = |effect: ChangeEffect| {
            groups
                .iter()
                .find(|(candidate, _)| *candidate == effect)
                .map(|(_, labels)| labels.clone())
                .unwrap_or_default()
        };
        assert!(labels(ChangeEffect::Immediate).contains(&"名称"));
        assert!(labels(ChangeEffect::Immediate).contains(&"剪贴板"));
        assert!(labels(ChangeEffect::NextStart).contains(&"内存"));
        assert!(labels(ChangeEffect::NextStart).contains(&"处理器"));
        assert!(labels(ChangeEffect::RequiresStopped).contains(&"固件"));
        assert!(labels(ChangeEffect::RequiresStopped).contains(&"安装镜像"));
        assert!(labels(ChangeEffect::Immutable).contains(&"系统与架构"));
        // 分类顺序固定：说明文字先讲“立即生效”，再讲限制。
        assert_eq!(
            groups.first().map(|(effect, _)| *effect),
            Some(ChangeEffect::Immediate)
        );
    }

    /// 拖放投射：过滤后的列表只能重排可见邻居，隐藏机器保持相对位置。
    #[test]
    fn drop_projection_keeps_hidden_machines_in_place() {
        let a = MachineId::new_v4();
        let b = MachineId::new_v4();
        let c = MachineId::new_v4();
        let all = [a, b, c];

        // 未持久化手动顺序时先补全，再做移动（首条命令不应跳到末尾）。
        // insert_before=2 表示放到 C 之前，所以结果是 [B, A, C]。
        let order = reorder_for_drop(&[], &all, a, 2).expect("moving is a change");
        assert_eq!(order, vec![b, a, c]);

        // 搜索过滤掉 B：把 C 拖到最前，B 仍留在 A 之后。
        let visible = [a, c];
        let order = reorder_for_drop(&all, &visible, c, 0).expect("moving is a change");
        assert_eq!(order, vec![c, a, b]);

        // 拖到自己上方与放到末尾（已在末尾）都是空操作：不得写入相同顺序。
        assert_eq!(reorder_for_drop(&all, &all, a, 0), None);
        assert_eq!(reorder_for_drop(&all, &all, c, 3), None);
        // 从收藏组拖回主列表末尾仍然有效（C 不在末尾时）。
        assert_eq!(
            reorder_for_drop(&all, &all, b, 3),
            Some(vec![a, c, b]),
            "dropping after the last row appends"
        );
        // 拖动项不在可见列表里（例如已被删除）时什么都不做。
        assert_eq!(reorder_for_drop(&all, &visible, b, 0), None);
    }

    /// 拖放后的收藏状态：拖到收藏组即收藏；只有从收藏组拖回主列表才取消收藏；
    /// 主列表内的普通重排保持现状。
    #[test]
    fn drop_into_favorites_only_toggles_from_the_favorites_group() {
        use SidebarGroup::{Favorites, Machines};
        assert!(drop_favorite_state(Favorites, Machines, false));
        assert!(drop_favorite_state(Favorites, Favorites, true));
        assert!(!drop_favorite_state(Machines, Favorites, true));
        // 非收藏行在主列表内重排：保持“非收藏”，不能被顺手收藏。
        assert!(!drop_favorite_state(Machines, Machines, false));
        // 收藏行在主列表内重排：保留收藏。
        assert!(drop_favorite_state(Machines, Machines, true));
    }

    /// 键盘替代与拖放共用插入语义，并在首尾拒绝移动。
    #[test]
    fn keyboard_move_insertion_matches_the_drag_rules() {
        let a = MachineId::new_v4();
        let b = MachineId::new_v4();
        let c = MachineId::new_v4();
        let all = [a, b, c];

        // 插入下标是“放到哪一项之前”，越过末尾即追加。
        assert_eq!(move_insertion(&all, b, -1), Some(0));
        assert_eq!(move_insertion(&all, b, 1), Some(3));
        // 首尾与零位移都是无操作，不能把选中送出列表。
        assert_eq!(move_insertion(&all, a, -1), None);
        assert_eq!(move_insertion(&all, c, 1), None);
        assert_eq!(move_insertion(&all, b, 0), None);
        // 过滤后只剩一台时无法移动。
        assert_eq!(move_insertion(&[b], b, 1), None);

        let down = move_insertion(&all, b, 1).expect("B can move down");
        assert_eq!(
            reorder_for_drop(&all, &all, b, down),
            Some(vec![a, c, b]),
            "one visible step down swaps with the next row only"
        );
        let up = move_insertion(&all, c, -1).expect("C can move up");
        assert_eq!(
            reorder_for_drop(&all, &all, c, up),
            Some(vec![a, c, b]),
            "one visible step up swaps with the previous row only"
        );
    }

    /// 边缘自动滚动的方向与边界：向下偏移更负，滚到尽头必须返回 None 以停任务。
    #[test]
    fn edge_scroll_moves_toward_the_requested_edge_and_stops_there() {
        // 向下：偏移从 0 变负。
        assert_eq!(edge_scroll_next(0., 100., 1, 14.), Some(-14.));
        assert_eq!(edge_scroll_next(-14., 100., 1, 14.), Some(-28.));
        // 向上：偏移向 0 回。
        assert_eq!(edge_scroll_next(-28., 100., -1, 14.), Some(-14.));
        // 已在两端：停止，不产生空转的一拍。
        assert_eq!(edge_scroll_next(0., 100., -1, 14.), None);
        assert_eq!(edge_scroll_next(-100., 100., 1, 14.), None);
        // 内容不足一屏（max=0）或方向非法：没有可滚动空间。
        assert_eq!(edge_scroll_next(0., 0., 1, 14.), None);
        assert_eq!(edge_scroll_next(-8., 100., 0, 14.), None);
        // 最后一拍夹在边界上，不越过无效区间。
        assert_eq!(edge_scroll_next(-95., 100., 1, 14.), Some(-100.));
    }

    /// 热更新限制摘要随状态变化，且数字必须与分组一致；逐项名称只在详情里。
    #[test]
    fn effect_summary_reflects_the_machine_state() {
        let running = effect_summary(true);
        assert!(running.starts_with("运行中："));
        assert!(running.contains("立即生效 3 项"));
        assert!(running.contains("下次启动生效"));
        assert!(running.contains("需关机后改"));
        assert!(running.contains("不可改"));
        // 摘要不列具体字段名：那是详情的内容，列出来又会把首屏撑高。
        assert!(!running.contains("处理器"));

        let stopped = effect_summary(false);
        assert!(stopped.starts_with("已关机："));
        assert!(stopped.contains("保存后即写入当前配置"));
        // 同一份分组数据：两个状态的不可改项数量一致。
        let immutable = effect_groups()
            .iter()
            .find(|(effect, _)| *effect == ChangeEffect::Immutable)
            .map(|(_, labels)| labels.len())
            .unwrap_or(0);
        assert!(stopped.contains(&format!("{immutable} 项不可改")));
    }

    /// 弹层打开时根级快捷键让路；Esc 总是先取消拖拽，再交给弹层自己处理。
    #[test]
    fn overlays_block_shortcuts_and_own_escape_first() {
        let idle = OverlayState::default();
        assert!(!idle.blocks_shortcuts());
        assert_eq!(idle.esc_owner(), EscOwner::Workbench);

        let dragging = OverlayState {
            dragging: true,
            ..OverlayState::default()
        };
        assert!(!dragging.blocks_shortcuts());
        assert_eq!(dragging.esc_owner(), EscOwner::Drag);

        let modal = OverlayState {
            modal_open: true,
            ..OverlayState::default()
        };
        assert!(modal.blocks_shortcuts());
        assert_eq!(modal.esc_owner(), EscOwner::LibraryLayer);

        // 菜单/下拉是 deferred popover，不是 dialog；它也必须让快捷键让路，
        // 否则同样的组合键会同时命中菜单与底层侧栏。
        let popup = OverlayState {
            popup_open: true,
            ..OverlayState::default()
        };
        assert!(popup.blocks_shortcuts());
        assert_eq!(popup.esc_owner(), EscOwner::LibraryLayer);

        // 工作台自己的右键菜单优先于其它库弹层：它手上持有菜单实体，即使菜单
        // 没拿到键盘焦点也能关闭，所以不能只当作“库自己会处理”。
        let context_menu = OverlayState {
            context_menu_open: true,
            ..OverlayState::default()
        };
        assert!(context_menu.blocks_shortcuts());
        assert_eq!(context_menu.esc_owner(), EscOwner::ContextMenu);

        // 拖拽优先：在拖拽中打开不了对话框，但顺序仍是产品规则。
        let both = OverlayState {
            modal_open: true,
            dragging: true,
            ..OverlayState::default()
        };
        assert!(both.blocks_shortcuts());
        assert_eq!(both.esc_owner(), EscOwner::Drag);

        // 拖拽中的 Esc 也不能先关右键菜单。
        let drag_over_menu = OverlayState {
            context_menu_open: true,
            dragging: true,
            ..OverlayState::default()
        };
        assert_eq!(drag_over_menu.esc_owner(), EscOwner::Drag);
    }

    /// 列表导航只在列表容器自己持焦时生效：内联重命名/搜索框是列表后代，
    /// 键事件会冒泡上来，不判断持焦者就会把编辑中的方向键变成切换选中。
    #[test]
    fn list_navigation_requires_the_list_itself_to_hold_focus() {
        let idle = OverlayState::default();
        assert!(list_shortcuts_allowed(true, idle));
        assert!(!list_shortcuts_allowed(false, idle));
        // 弹层打开时即使列表还持有旧焦点也不得响应。
        let popup = OverlayState {
            popup_open: true,
            ..OverlayState::default()
        };
        assert!(!list_shortcuts_allowed(true, popup));
        let context_menu = OverlayState {
            context_menu_open: true,
            ..OverlayState::default()
        };
        assert!(!list_shortcuts_allowed(true, context_menu));
        let modal = OverlayState {
            modal_open: true,
            ..OverlayState::default()
        };
        assert!(!list_shortcuts_allowed(true, modal));
        // 拖拽不算弹层，列表仍需自己持焦；取消拖拽由 Esc 单独处理。
        let dragging = OverlayState {
            dragging: true,
            ..OverlayState::default()
        };
        assert!(list_shortcuts_allowed(true, dragging));
    }

    /// Formatting is shared by overview and config; the labels must not imply
    /// more precision than the stored integer.
    #[test]
    fn memory_and_time_labels_are_stable() {
        assert_eq!(memory_gib_label(16_384), "16 GB");
        assert_eq!(memory_gib_label(12_288), "12 GB");
        assert_eq!(memory_gib_label(8_192), "8 GB");
        assert_eq!(
            relative_time(
                Timestamp::from_millis(1_000),
                Timestamp::from_millis(4_601_000)
            ),
            "1 小时前"
        );
        assert_eq!(
            relative_time(Timestamp::from_millis(1_000), Timestamp::from_millis(2_000)),
            "刚刚"
        );
    }
}
