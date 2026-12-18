// @author kongweiguang

//! Pure workbench presentation logic.
//!
//! List ordering, search matching, selection movement and formatting are kept
//! here so they can be tested without a window. The view still owns rendering,
//! but it must not reimplement these rules in a callback.

use crate::error::UiError;
use ::gpui::{Pixels, Size, px};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use taovm_application::{
    EngineAvailability, MachineMetrics, MachineSort, MetricsReading, WorkbenchPreferences,
};
use taovm_domain::{
    CapabilityId, ChangeEffect, ConfigChange, ConfigField, ConfigValue, DisplayMode,
    LifecycleState, Machine, MachineId, MachineSpec, NetworkMode, Timestamp,
};

/// A keyed asynchronous read's public state. `Failed` is deliberately a settled
/// state: rendering the same key must not turn a permanent error into a render
/// loop, while an explicit stale/retry transition can reopen the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadState<T> {
    Idle,
    Loading,
    Ready(T),
    Failed(UiError),
}

/// Single-flight load state for one replaceable key (for example a MachineId).
///
/// The three public fields are the frozen Wave 2 contract. `refreshing` is
/// private so callers cannot accidentally forge an in-flight state with a struct
/// literal; use `begin_refresh` when the last Ready value must remain visible
/// during stale-while-revalidate. Results for an old key are ignored by the
/// finish methods, which prevents a slow A response from overwriting B.
#[derive(Debug, Clone)]
pub struct KeyedLoadState<K, T> {
    pub key: Option<K>,
    pub state: LoadState<T>,
    pub stale: bool,
    refreshing: bool,
}

impl<K, T> Default for KeyedLoadState<K, T> {
    /// Start with no key and no request; no K/T Default bound is needed.
    fn default() -> Self {
        Self {
            key: None,
            state: LoadState::Idle,
            stale: false,
            refreshing: false,
        }
    }
}

impl<K: PartialEq, T> KeyedLoadState<K, T> {
    /// Whether this key needs a new request. Loading and a settled error for the
    /// same non-stale key are single-flight/closed respectively; Ready is also
    /// served from cache until marked stale. A different key always starts clean.
    pub fn should_fetch(&self, key: &K) -> bool {
        // A new key is allowed to supersede an old key's refresh; only the
        // same key is single-flight. This keeps A's slow request from blocking B.
        if self.key.as_ref() != Some(key) {
            return true;
        }
        if self.refreshing {
            return false;
        }
        match &self.state {
            LoadState::Loading => false,
            LoadState::Ready(_) => self.stale,
            LoadState::Failed(_) => self.stale,
            LoadState::Idle => true,
        }
    }

    /// Begin an ordinary fetch. This intentionally replaces the visible state
    /// with Loading; callers that want to keep the last Ready value choose
    /// begin_refresh instead, making the SWR decision explicit at the call site.
    pub fn begin_fetch(&mut self, key: K) {
        self.key = Some(key);
        self.state = LoadState::Loading;
        self.stale = false;
        self.refreshing = false;
    }

    /// Begin stale-while-revalidate without discarding the last Ready value.
    /// A key change or a non-Ready state falls back to an ordinary fetch because
    /// there is no same-key value that would be honest to display for the new key.
    pub fn begin_refresh(&mut self, key: K) {
        if self.key.as_ref() == Some(&key) && matches!(self.state, LoadState::Ready(_)) {
            self.stale = true;
            self.refreshing = true;
            return;
        }
        self.begin_fetch(key);
    }

    /// Accept a successful response only for the currently requested key.
    pub fn finish_ok(&mut self, key: K, value: T) {
        if self.key.as_ref() != Some(&key) {
            return;
        }
        self.state = LoadState::Ready(value);
        self.stale = false;
        self.refreshing = false;
    }

    /// Accept an error only for the current key. The settled Failed state stops
    /// automatic refetching; callers can use mark_stale for an explicit retry.
    pub fn finish_err(&mut self, key: K, err: UiError) {
        if self.key.as_ref() != Some(&key) {
            return;
        }
        self.state = LoadState::Failed(err);
        self.stale = false;
        self.refreshing = false;
    }

    /// Invalidate the current key for an explicit retry or revalidation. The
    /// last Ready value remains available until the caller begins the request.
    pub fn mark_stale(&mut self) {
        self.stale = true;
    }

    /// Whether a same-key Ready value is currently being revalidated.
    pub fn is_refreshing(&self) -> bool {
        self.refreshing
    }

    /// Forget the key, value, error and in-flight marker together.
    pub fn reset(&mut self) {
        self.key = None;
        self.state = LoadState::Idle;
        self.stale = false;
        self.refreshing = false;
    }
}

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

/// Result of the titlebar/Ctrl+B sidebar action. Narrow drawer state is
/// ephemeral and never writes the persisted wide-window preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SidebarToggleState {
    pub sidebar_collapsed: bool,
    pub narrow_drawer_open: bool,
    pub persist: bool,
}

/// Apply the Kerminal-style split: wide windows persist collapse; narrow
/// windows toggle only the occluding drawer and leave disk state untouched.
pub fn toggle_sidebar_state(
    narrow: bool,
    sidebar_collapsed: bool,
    narrow_drawer_open: bool,
) -> SidebarToggleState {
    if narrow {
        SidebarToggleState {
            sidebar_collapsed,
            narrow_drawer_open: !narrow_drawer_open,
            persist: false,
        }
    } else {
        SidebarToggleState {
            sidebar_collapsed: !sidebar_collapsed,
            narrow_drawer_open: false,
            persist: true,
        }
    }
}

/// Apply a toggle to the real preference and ephemeral drawer values. The
/// returned `persist` flag is the only permission to schedule a disk write;
/// narrow transitions deliberately leave `preferences` byte-for-byte untouched.
pub fn apply_sidebar_toggle(
    narrow: bool,
    preferences: &mut WorkbenchPreferences,
    narrow_drawer_open: &mut bool,
) -> SidebarToggleState {
    let next = toggle_sidebar_state(narrow, preferences.sidebar_collapsed, *narrow_drawer_open);
    if !narrow {
        preferences.sidebar_collapsed = next.sidebar_collapsed;
    }
    *narrow_drawer_open = next.narrow_drawer_open;
    next
}

/// Return the actual sidebar width, or None when it must be completely hidden.
/// There is intentionally no collapsed rail width in this contract.
pub fn visible_sidebar_width(
    narrow: bool,
    sidebar_collapsed: bool,
    narrow_drawer_open: bool,
    expanded_width: f32,
) -> Option<f32> {
    if narrow {
        narrow_drawer_open.then_some(expanded_width)
    } else if sidebar_collapsed {
        None
    } else {
        Some(expanded_width)
    }
}

/// 列表移除/永久删除在界面上可提前判断的阻断原因；真正的活动会话、写入、
/// 路径归属与外部引用仍由后端在锁内复核，菜单只负责不给出明显无效的动作。
/// 返回 `None` 表示界面允许发起（后端仍可能因更细的事实阻断）。
pub fn list_management_unavailable_reason(
    machine: &Machine,
    console_active: bool,
) -> Option<String> {
    if !machine.state().is_settled() {
        return Some(format!("当前为{}；需先停机", machine.state().label()));
    }
    if machine
        .operations()
        .any(|operation| !operation.status().is_terminal())
    {
        return Some("有未结束的任务，先在顶部任务面板处理".to_owned());
    }
    if console_active {
        return Some("有活动会话；先等待或停止".to_owned());
    }
    None
}

/// Search name, family, architecture and description. Empty input returns true
/// so clearing the query restores the whole list in one step.
pub fn matches_query(machine: &Machine, query: &str) -> bool {
    let query = query.trim().to_lowercase();
    let mut haystack = String::new();
    matches_query_lower(machine, &query, &mut haystack)
}

/// Linear-time matching against a query already trimmed/lowercased once per
/// render. Reusing one lowercase buffer avoids O(n) temporary haystack strings
/// on every sidebar frame (search, selection and scroll all re-render the list).
fn matches_query_lower(machine: &Machine, query_lower: &str, haystack: &mut String) -> bool {
    if query_lower.is_empty() {
        return true;
    }
    haystack.clear();
    let spec = machine.spec();
    for (index, part) in [
        spec.name.as_str(),
        spec.guest.family.label(),
        spec.guest.arch.label(),
        spec.description.as_str(),
    ]
    .into_iter()
    .enumerate()
    {
        if index > 0 {
            haystack.push(' ');
        }
        for character in part.chars().flat_map(char::to_lowercase) {
            haystack.push(character);
        }
    }
    haystack.contains(query_lower)
}

/// Return filtered machines in display order. Sorting is stable through the
/// machine id tie-breaker, which prevents rows from jumping when timestamps match.
pub fn ordered_machines<'a>(
    machines: &'a [Machine],
    query: &str,
    sort: MachineSort,
    manual_order: &[MachineId],
) -> Vec<&'a Machine> {
    let query_lower = query.trim().to_lowercase();
    let mut manual_positions: HashMap<MachineId, usize> = HashMap::new();
    if sort == MachineSort::Manual {
        // 与旧 `.position` 保持一致：重复 id 取第一次出现的位置。
        for (index, id) in manual_order.iter().enumerate() {
            manual_positions.entry(*id).or_insert(index);
        }
    }
    let mut haystack = String::new();
    let mut filtered: Vec<(&'a Machine, String)> = machines
        .iter()
        .filter(|machine| matches_query_lower(machine, &query_lower, &mut haystack))
        .map(|machine| (machine, machine.name().key()))
        .collect();

    filtered.sort_by(|(left, left_key), (right, right_key)| {
        let order = match sort {
            MachineSort::Name => left_key.as_str().cmp(right_key.as_str()),
            MachineSort::Recent => right
                .updated_at()
                .cmp(&left.updated_at())
                .then_with(|| left_key.as_str().cmp(right_key.as_str())),
            MachineSort::Created => right
                .created_at()
                .cmp(&left.created_at())
                .then_with(|| left_key.as_str().cmp(right_key.as_str())),
            MachineSort::Manual => {
                let left_position = manual_positions
                    .get(&left.id())
                    .copied()
                    .unwrap_or(usize::MAX);
                let right_position = manual_positions
                    .get(&right.id())
                    .copied()
                    .unwrap_or(usize::MAX);
                left_position
                    .cmp(&right_position)
                    .then_with(|| left_key.as_str().cmp(right_key.as_str()))
            }
        };
        order.then_with(|| left.id().cmp(&right.id()))
    });
    filtered.into_iter().map(|(machine, _)| machine).collect()
}

/// The favorites group keeps the same filtered order as the main list, so a
/// favorite never changes position just because it is starred. Build the lookup
/// set once instead of scanning favorites for every row on every render.
pub fn favorite_machines<'a>(
    ordered: &[&'a Machine],
    preferences: &WorkbenchPreferences,
) -> Vec<&'a Machine> {
    let favorites: HashSet<MachineId> = preferences.favorites.iter().copied().collect();
    ordered
        .iter()
        .copied()
        .filter(|machine| favorites.contains(&machine.id()))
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
    let mut seen: HashSet<MachineId> = HashSet::with_capacity(manual_order.len() + visible.len());
    for id in manual_order.iter().chain(visible) {
        if seen.insert(*id) {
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

/// 窄窗建机成功后是否收起遮罩式侧栏：只处理“窄窗且抽屉当前展开”这一
/// 情形；宽窗的侧栏偏好、其它选择状态与未保存草稿保护都不在这里改动。
/// 抽屉状态是临时的，不能在这里读取或修改持久化的 sidebar_collapsed。
pub fn collapse_narrow_sidebar_after_create(narrow: bool, drawer_open: bool) -> bool {
    narrow && drawer_open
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
        // 停机时“需关机后改”的字段已经可编辑；再提示需要关机既自相矛盾，
        // 也会让用户误以为当前保存不会写入。
        format!("已关机：保存后即写入当前配置；{immutable} 项不可改")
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
/// （同字段去重后保留最后一次写入），所以界面与重启后的真实结果一致。与当前
/// 配置完全相同的空操作记录不会出现在差异表里，避免界面显示“当前 8 GiB / 待应用
/// 8 GiB”并给用户一个没有实际作用的重启入口；后端仍会保留/清除原始记录。
pub fn pending_rows(machine: &Machine) -> Vec<PendingRow> {
    machine
        .pending()
        .changes()
        .iter()
        .filter(|change| {
            !matches!(
                change.apply_to(machine.spec()),
                Ok(projected) if projected == *machine.spec()
            )
        })
        .map(|change| PendingRow {
            field: change.field,
            current: spec_value(machine.spec(), change.field),
            pending: change_value(change),
        })
        .collect()
}

/// 把待应用差异按引擎实际消费字段拆分：可应用行与仅保留的未消费字段。
///
/// 为什么要拆开而不是整单拒绝：旧版本可能留下混合 pending（例如 CPU + 磁盘），
/// 全部拒绝会让机器无法启动或必须丢失合法更改；服务层现在会在运行中阻止新写入
/// 未消费字段，并对旧记录只应用支持字段、保留未消费项。
pub fn pending_rows_split(
    machine: &Machine,
    supported_fields: &[ConfigField],
) -> (Vec<PendingRow>, Vec<ConfigField>) {
    let mut applicable = Vec::new();
    let mut ignored = Vec::new();
    for row in pending_rows(machine) {
        if supported_fields.contains(&row.field) {
            applicable.push(row);
        } else {
            ignored.push(row.field);
        }
    }
    (applicable, ignored)
}

/// “重启并应用”在界面上的可用性结论。
///
/// 支持与否不能由界面猜测：只有待生效差异中存在引擎声明消费的字段、机器处于已确认
/// 的运行/暂停会话、可控制且构建层引擎可用时才允许发起“预检后再确认”。未消费字段
/// 不参与本次应用并在界面明确保留为待应用；若只有未消费字段则不可重启。这里不再
/// 把持久化的 `MachineStart` 报告当成新投影可启动的证明：那份报告描述上一次探测
/// 的配置，宿主资源/临时分区等条件必须在点击后用后端完整预检重新确认，且预检失败
/// 时不会关机。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingRestartState {
    /// 当前值与待应用值一致，或没有待应用记录。
    InSync,
    /// 机器不在运行中/已暂停的可确认状态，不能执行关机再启动。
    Inactive(String),
    /// 没有可应用的消费字段，或控制能力不支持本次重启，不能先关机再失败。
    Unsupported(String),
    /// 静态准入通过，可向后端提交完整启动预检；预检通过后才展示风险确认。
    Ready,
}

impl PendingRestartState {
    /// 只有 Ready 才允许展示可点击的“重启并应用”。
    pub fn can_restart_apply(&self) -> bool {
        matches!(self, Self::Ready)
    }

    /// 不可用时给用户看的明确原因；Ready/InSync 没有阻断原因。
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Inactive(reason) | Self::Unsupported(reason) => Some(reason.as_str()),
            Self::InSync | Self::Ready => None,
        }
    }
}

/// 判断运行中的待生效配置能否安全地发起“重启前预检”。
///
/// 先复用 `pending_rows` 过滤空操作，再按引擎声明的消费字段拒绝未支持字段：
/// 磁盘、显示、共享、Tools、网络、端口转发等未进入启动参数的字段不能先关机再
/// 被冒用为已生效。之后核对运行/暂停、已确认会话、构建层引擎可用性、运行时绑定与
/// 当前进程控制能力（`MachineStop`），但不再信任持久化的 `MachineStart` 报告，
/// 真正的宿主/资源预检由后端在点击后执行。
pub fn pending_restart_state(
    machine: &Machine,
    engine: EngineAvailability,
    supported_fields: &[ConfigField],
) -> PendingRestartState {
    let (applicable, ignored) = pending_rows_split(machine, supported_fields);
    if applicable.is_empty() && ignored.is_empty() {
        return PendingRestartState::InSync;
    }
    if applicable.is_empty() {
        let names = ignored
            .iter()
            .map(|field| field.label())
            .collect::<Vec<_>>()
            .join("、");
        let supported_names = if supported_fields.is_empty() {
            "无".to_owned()
        } else {
            supported_fields
                .iter()
                .map(|field| field.label())
                .collect::<Vec<_>>()
                .join("、")
        };
        return PendingRestartState::Unsupported(format!(
            "当前运行引擎不会在下次启动应用这些配置：{names}；不会执行关机，请先关机后修改或放弃这些待应用更改（引擎支持：{supported_names}）"
        ));
    }
    match machine.state() {
        LifecycleState::Running | LifecycleState::Paused => {}
        LifecycleState::Stopped | LifecycleState::Crashed => {
            return PendingRestartState::Inactive(
                "虚拟机已关机：没有可直接重启的应用会话；启动前仍会重新检查引擎能力".to_owned(),
            );
        }
        LifecycleState::Unknown => {
            return PendingRestartState::Inactive(
                "状态待确认：先刷新或恢复状态，再重启并应用".to_owned(),
            );
        }
        state => {
            return PendingRestartState::Inactive(format!(
                "虚拟机{}，请等待当前操作结算后再重启并应用",
                state.label()
            ));
        }
    }
    if machine.session_generation().is_none() {
        return PendingRestartState::Unsupported("没有可确认的运行会话；先刷新状态".to_owned());
    }
    if !engine.available {
        let reason = match engine.hint.as_deref() {
            Some(hint) if !hint.trim().is_empty() => format!("{}；{hint}", engine.message),
            _ => engine.message,
        };
        return PendingRestartState::Unsupported(reason);
    }
    if machine.runtime().is_none() {
        return PendingRestartState::Unsupported("尚未绑定运行时，不能重启并应用配置".to_owned());
    }
    let control = machine.capabilities().status(CapabilityId::MachineStop);
    if let Some(reason) = control.blocking_text() {
        return PendingRestartState::Unsupported(format!(
            "没有可确认的控制会话，不能安全关机：{reason}"
        ));
    }
    PendingRestartState::Ready
}

/// 配置编辑器是否属于刚完成的后台动作所操作的机器。
///
/// 重启/保存后台任务期间用户仍可切换到另一台机器编辑草稿；回调必须只重置同一台
/// 机器的编辑器，不能无条件清空 `config`，否则另一台机器的未保存输入会被静默丢弃。
pub fn config_editor_belongs_to(editor_machine: Option<MachineId>, machine: MachineId) -> bool {
    editor_machine == Some(machine)
}

/// 三方向合并单行文本草稿：旧基准、用户当前输入、新权威值。
///
/// 用户输入与旧基准不同时保留用户输入（包括暂未通过校验的文本）；相等说明用户
/// 没改过该字段，采用刚应用的新权威值。这样可以避免旧输入框在重启应用后把新
/// 配置保存回旧值，同时不丢失用户在重启期间编辑的其他字段。
pub fn rebase_draft_value(old_base: &str, draft: &str, new_base: &str) -> String {
    if draft == old_base {
        new_base.to_owned()
    } else {
        draft.to_owned()
    }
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
        ConfigField::ClipboardImages => {
            if spec.clipboard_images {
                "已开启".to_owned()
            } else {
                "关闭".to_owned()
            }
        }
        ConfigField::Display => display_label(spec.display),
        ConfigField::Shares => shares_label(&spec.shares),
        ConfigField::GuestTools => tools_label(spec.guest_tools),
        ConfigField::UbuntuToolsNetwork => tools_label(spec.ubuntu_tools_network),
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
        (ConfigValue::Toggle(enabled), ConfigField::ClipboardImages) => {
            if *enabled {
                "已开启".to_owned()
            } else {
                "关闭".to_owned()
            }
        }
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
    const EDITABLE: [ConfigField; 16] = [
        ConfigField::Name,
        ConfigField::Description,
        ConfigField::Guest,
        ConfigField::CpuCount,
        ConfigField::MemoryMib,
        ConfigField::DiskGib,
        ConfigField::Network,
        ConfigField::PortForwards,
        ConfigField::Clipboard,
        ConfigField::ClipboardImages,
        ConfigField::Display,
        ConfigField::Shares,
        ConfigField::GuestTools,
        ConfigField::UbuntuToolsNetwork,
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
    /// 工作台自己持有实体的右键菜单（侧栏行与页头共用）。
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
/// place instead of being repeated by the overview, config and wizard. The unit
/// is explicitly GiB because 4096 MiB must read as 4 GiB rather than 4 GB.
pub fn memory_gib_label(mib: u64) -> String {
    let gib = mib as f64 / 1024.;
    if (gib - gib.round()).abs() < f64::EPSILON {
        format!("{} GiB", gib.round() as u64)
    } else {
        format!("{gib:.1} GiB")
    }
}

/// 资源卡的字节文案。
///
/// 为什么单独写：进程指标是字节数，卡片空间很小；同一个值在折叠行、三列指标与
/// 其它界面必须一致。按 1024 进位并保留二进制单位缩写，避免与内存的 GiB
/// 口径混淆（资源卡本身沿用紧凑字节后缀）。
pub fn metrics_bytes_label(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        return format!("{bytes} B");
    }
    // 大数不显示多余小数，小数保留足够精度；单位只有 5 档，不需要科学计数。
    if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else if value >= 10.0 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

/// CPU 文案。`None` 表示该进程的第一个采样点没有区间，显示破折号而不是 0%。
pub fn metrics_cpu_label(percent: Option<f32>) -> String {
    match percent.filter(|value| value.is_finite() && *value >= 0.0) {
        Some(value) if value >= 100.0 => format!("{value:.0}%"),
        Some(value) => format!("{value:.1}%"),
        None => "—".to_owned(),
    }
}

/// CPU 迷你图高度比例：单核百分比对整机逻辑核数的占比，限制在 0..=1。
///
/// 为什么不直接按 100% 归一：一台 8 核虚拟机跑满时进程 CPU 可达 800%，按 100%
/// 归一会让曲线长期顶格；按 vCPU 总数归一才能看出“还剩多少余量”。
pub fn metrics_cpu_fraction(percent: Option<f32>, vcpus: u16) -> f32 {
    let Some(percent) = percent.filter(|value| value.is_finite() && *value >= 0.0) else {
        return 0.0;
    };
    let capacity = 100.0 * f32::from(vcpus.max(1));
    (percent / capacity).clamp(0.0, 1.0)
}

/// 可读性未知的计数显示为破折号，而不是 0 B。
///
/// `None` 的语义是“系统没提供可读的计数”（见采样适配器）；把它渲染成 0 B
/// 会让界面看起来像“进程没有任何占用”，与实测事实相反。
pub fn metrics_counter_label(value: Option<u64>) -> String {
    value
        .map(metrics_bytes_label)
        .unwrap_or_else(|| "—".to_owned())
}

/// 内存占配置上限的比例；超出上限（来宾超分或统计口径）时仍按满格显示。
pub fn metrics_memory_fraction(bytes: u64, memory_mib: u64) -> f32 {
    if memory_mib == 0 {
        return 0.0;
    }
    let capacity = memory_mib.saturating_mul(1024 * 1024);
    (bytes as f64 / capacity as f64).clamp(0.0, 1.0) as f32
}

/// 采样年龄。与 `relative_time` 分开：资源值的新鲜度以秒计，不能显示“刚刚”
/// 而实际是 50 秒前的读数。
pub fn metrics_age_label(observed_at: Timestamp, now: Timestamp) -> String {
    let delta = now.millis().saturating_sub(observed_at.millis()).max(0);
    if delta < 1_000 {
        "刚刚".to_owned()
    } else if delta < 60_000 {
        format!("{} 秒前", delta / 1_000)
    } else if delta < 3_600_000 {
        format!("{} 分钟前", delta / 60_000)
    } else {
        "1 小时前以上".to_owned()
    }
}

/// 折叠成一行时的摘要。没有数值时只写原因，绝不用 0 或旧值填充。
pub fn metrics_compact_line(metrics: Option<&MachineMetrics>, now: Timestamp) -> String {
    let Some(metrics) = metrics else {
        return "暂无采样：虚拟机未运行，或工作台尚未取得首个采样点".to_owned();
    };
    match &metrics.reading {
        MetricsReading::Unavailable { reason } => reason.message().to_owned(),
        MetricsReading::Usage {
            cpu_percent,
            memory_bytes,
            disk_read_bytes,
            disk_written_bytes,
            ..
        } => format!(
            "CPU {} · 内存 {} · 磁盘 读 {} / 写 {} · {}",
            metrics_cpu_label(*cpu_percent),
            metrics_counter_label(*memory_bytes),
            metrics_counter_label(*disk_read_bytes),
            metrics_counter_label(*disk_written_bytes),
            metrics_age_label(metrics.sampled_at, now),
        ),
    }
}

/// 打开资源卡时的展开状态。
///
/// 用户显式选择（`Some`）永远优先，包括窄窗/低高度窗口；只有从未选择过
/// （旧偏好文件或全新数据根）才按布局自动折叠。把默认值和用户选择分开，
/// 才能避免“1280×800@150% 下展开一次，下次启动又被强制折叠”的回归。
pub fn metrics_expanded_on_open(preference: Option<bool>, compact_layout: bool) -> bool {
    preference.unwrap_or(!compact_layout)
}

/// 资源卡是否采用这个样本。
///
/// - 只接受当前代次（`expected_generation` 为 `None` 表示领域不记录代次，例如 Ubuntu）；
/// - Linux 来宾不依赖领域生命周期：Ubuntu 会话不写领域状态，样本存在本身就表示
///   后端仍确认许可/引擎在运行，会话停止后下一次心跳会把样本清掉；
/// - 其他系统要求领域状态仍在运行范围内。
///
/// 这个判定不再读 `ubuntu` 面板的一次性状态；用 CLI/MCP 暂停或来宾自行关机后，
/// 卡片随缓存的样本（以及随样本到达的 `paused`）变化。
pub fn metrics_sample_visible(
    linux: bool,
    domain_active: bool,
    expected_generation: Option<u64>,
    sample_generation: u64,
) -> bool {
    let generation_ok =
        expected_generation.map_or(linux, |generation| generation == sample_generation);
    (domain_active || linux) && generation_ok
}

/// 资源卡是否显示“已暂停”。领域状态描述正常运行的暂停；Ubuntu 会话不写领域
/// 状态，暂停事实来自引擎观察（随缓存样本的 `paused` 字段到达）。
pub fn metrics_is_paused(domain_paused: bool, sample: Option<&MachineMetrics>) -> bool {
    domain_paused || sample.is_some_and(|metrics| metrics.paused)
}

/// 资源卡在窗口层的关闭闸门与最近样本。
///
/// 为什么单独成一个类型：心跳任务在后台线程检查停止标记、在 UI 线程写回样本；
/// 关窗（包括未保存草稿确认框里的“放弃并退出”）后，不仅不再发起新一轮采样，
/// 已经发起、晚到的在途采样结果也必须被拒绝写入。把这个判断集中在这里，才能
/// 不用真实窗口就固定“关窗后不可再采样、不可再回写”的行为。
#[derive(Debug)]
pub struct MetricsPanelState {
    stop: Arc<AtomicBool>,
    sample: Option<MachineMetrics>,
}

impl Default for MetricsPanelState {
    /// 新窗口：未停止，还没有任何样本。
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsPanelState {
    /// 创建一个可采样的资源卡状态。
    pub fn new() -> Self {
        Self {
            stop: Arc::new(AtomicBool::new(false)),
            sample: None,
        }
    }

    /// 共享给心跳任务的停止标记（后台线程只读）。
    pub fn stop_flag(&self) -> Arc<AtomicBool> {
        self.stop.clone()
    }

    /// 是否已请求停止采样（正常关窗或“放弃并退出”）。
    pub fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    /// 关窗：置停止标记并立即清掉视图样本。可重复调用。
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.sample = None;
    }

    /// 当前样本（只读）；已停止后总是 `None`。
    pub fn sample(&self) -> Option<&MachineMetrics> {
        self.sample.as_ref()
    }

    /// 是否仍允许发起采样/拉取（心跳与聚焦补采在异步调用前后都检查它）。
    pub fn sampling_allowed(&self) -> bool {
        !self.is_stopped()
    }

    /// 应用一次样本或缓存读取结果；已停止时一律拒绝并返回 `false`。
    /// 返回 `true` 表示值发生变化，调用方需要重绘。
    pub fn apply_sample(&mut self, sample: Option<MachineMetrics>) -> bool {
        if self.is_stopped() {
            return false;
        }
        if self.sample == sample {
            return false;
        }
        self.sample = sample;
        true
    }
}

/// 合并一次“读取缓存”的结果，避免乱序的后台读取把界面状态改回去。
///
/// 规则：
/// - 只接受仍然选中的机器（调用方已按此过滤时返回恒等）；
/// - 同一台机器的新样本更旧时不覆盖；
/// - 空的读取结果只在“当前缓存属于另一台机器”时清空，否则保留已有样本，
///   等下一次心跳给出权威结果。
///
/// 为什么需要它：切换机器/标签会立即发起一次缓存读取，而周期心跳也在更新
/// 同一个字段；先发后到的旧读取可能把新值覆盖成旧值或 `None`。
pub fn merge_metrics_pull(
    current: Option<&MachineMetrics>,
    incoming: Option<MachineMetrics>,
    selected: MachineId,
) -> Option<MachineMetrics> {
    let current = current.filter(|metrics| metrics.machine_id == selected);
    // 不属于选中机器的读取结果一律丢弃：它只能来自已经过期的请求。
    let incoming = incoming.filter(|metrics| metrics.machine_id == selected);
    match (current, incoming) {
        (Some(existing), Some(new)) => {
            if existing.sampled_at > new.sampled_at {
                Some(existing.clone())
            } else {
                Some(new)
            }
        }
        (Some(existing), None) => Some(existing.clone()),
        (None, incoming) => incoming,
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

    /// Construct a stable error for load-state transitions without a backend.
    fn load_error() -> UiError {
        UiError::new("TAOVM_TEST_LOAD", "读取失败", Some("显式重试"))
    }

    /// A new key fetches once, then Loading and Ready are both single-flight.
    #[test]
    fn keyed_load_starts_and_finishes_without_duplicate_fetches() {
        let mut state = KeyedLoadState::<&str, u32>::default();
        assert!(state.should_fetch(&"machine-a"));
        state.begin_fetch("machine-a");
        assert_eq!(state.state, LoadState::Loading);
        assert!(!state.should_fetch(&"machine-a"));
        state.finish_ok("machine-a", 7);
        assert_eq!(state.state, LoadState::Ready(7));
        assert!(!state.should_fetch(&"machine-a"));
        state.begin_fetch("machine-a");
        assert_eq!(state.state, LoadState::Loading);
        state.finish_ok("machine-a", 8);
    }

    /// A settled error cannot cause an infinite render/fetch loop, but an
    /// explicit stale marker is a deliberate retry path.
    #[test]
    fn keyed_load_error_requires_explicit_retry() {
        let mut state = KeyedLoadState::<&str, u32>::default();
        state.begin_fetch("machine-a");
        state.finish_err("machine-a", load_error());
        assert!(matches!(state.state, LoadState::Failed(_)));
        assert!(!state.should_fetch(&"machine-a"));
        state.mark_stale();
        assert!(state.should_fetch(&"machine-a"));
        state.begin_fetch("machine-a");
        assert_eq!(state.state, LoadState::Loading);
        assert!(!state.should_fetch(&"machine-a"));
    }

    /// Changing keys invalidates the old request and late responses cannot
    /// overwrite the new key's state.
    #[test]
    fn keyed_load_key_change_and_late_results_are_isolated() {
        let mut state = KeyedLoadState::<&str, u32>::default();
        state.begin_fetch("machine-a");
        assert!(state.should_fetch(&"machine-b"));
        state.begin_fetch("machine-b");
        state.finish_ok("machine-a", 1);
        assert_eq!(state.state, LoadState::Loading);
        state.finish_err("machine-a", load_error());
        assert_eq!(state.state, LoadState::Loading);
        state.finish_ok("machine-b", 2);
        assert_eq!(state.key, Some("machine-b"));
        assert_eq!(state.state, LoadState::Ready(2));
        assert!(state.should_fetch(&"machine-a"));
    }

    /// Stale-while-revalidate keeps the last Ready value visible and prevents a
    /// second request until the refresh settles.
    #[test]
    fn keyed_load_refresh_preserves_ready_value() {
        let mut state = KeyedLoadState::<&str, u32>::default();
        state.begin_fetch("machine-a");
        state.finish_ok("machine-a", 10);
        state.mark_stale();
        assert!(state.should_fetch(&"machine-a"));
        state.begin_refresh("machine-a");
        assert!(state.is_refreshing());
        assert_eq!(state.state, LoadState::Ready(10));
        assert!(!state.should_fetch(&"machine-a"));
        assert!(state.should_fetch(&"machine-b"));
        state.finish_ok("machine-a", 11);
        assert!(!state.is_refreshing());
        assert_eq!(state.state, LoadState::Ready(11));
        assert!(!state.stale);
        state.reset();
        assert_eq!(state.key, None);
        assert_eq!(state.state, LoadState::Idle);
        state.begin_fetch("machine-a");
        state.reset();
        state.finish_ok("machine-a", 99);
        state.finish_err("machine-a", load_error());
        assert_eq!(state.key, None);
        assert_eq!(state.state, LoadState::Idle);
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

    /// 100 台规模的纯列表规则回归：手动排序按预计算名次执行、搜索按同一套
    /// 大小写/描述规则过滤、收藏保持主列表顺序；不依赖实际耗时波动断言。
    #[test]
    fn large_manual_order_search_and_favorites_stay_consistent() {
        let machines: Vec<Machine> = (0..100)
            .map(|index| {
                machine(
                    &format!("Node {index:03}"),
                    if index % 2 == 0 {
                        GuestFamily::Linux
                    } else {
                        GuestFamily::Windows
                    },
                    index,
                )
            })
            .collect();
        let mut manual: Vec<MachineId> = machines.iter().map(Machine::id).rev().collect();
        // 重复项与不在列表中的 id 不得改变已列机器的相对顺序。
        manual.push(manual[0]);
        manual.push(MachineId::new_v4());
        let ordered = ordered_machines(&machines, "", MachineSort::Manual, &manual);
        assert_eq!(ordered.len(), machines.len());
        assert_eq!(ordered[0].id(), machines[99].id());
        assert_eq!(ordered[99].id(), machines[0].id());

        let filtered = ordered_machines(&machines, "linux", MachineSort::Name, &[]);
        assert_eq!(filtered.len(), 50);
        assert!(
            filtered
                .iter()
                .all(|machine| machine.spec().guest.family == GuestFamily::Linux)
        );

        let mut preferences = WorkbenchPreferences::default();
        for machine in machines.iter().step_by(7) {
            preferences.toggle_favorite(machine.id());
        }
        let favorites = favorite_machines(&ordered, &preferences);
        assert_eq!(favorites.len(), preferences.favorites.len());
        for pair in favorites.windows(2) {
            let left = ordered.iter().position(|m| m.id() == pair[0].id()).unwrap();
            let right = ordered.iter().position(|m| m.id() == pair[1].id()).unwrap();
            assert!(left < right);
        }

        let visible: Vec<MachineId> = machines.iter().take(10).map(Machine::id).collect();
        let materialized = materialized_manual_order(&manual, &visible);
        assert_eq!(materialized[0], manual[0]);
        assert_eq!(
            materialized.iter().filter(|id| **id == manual[0]).count(),
            1
        );
        assert_eq!(materialized.len(), 101);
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

    /// 窄窗建机成功只关闭临时抽屉；宽窗和已关闭抽屉都不产生副作用。
    #[test]
    fn narrow_creation_only_collapses_an_open_overlay_drawer() {
        assert!(!collapse_narrow_sidebar_after_create(true, false));
        assert!(collapse_narrow_sidebar_after_create(true, true));
        assert!(!collapse_narrow_sidebar_after_create(false, false));
        assert!(!collapse_narrow_sidebar_after_create(false, true));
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

    /// Narrow toggles never mutate the persisted preference; wide collapse
    /// removes the sidebar entirely instead of leaving an icon rail.
    #[test]
    fn sidebar_toggle_separates_ephemeral_drawer_from_persisted_collapse() {
        let mut preferences = WorkbenchPreferences::default();
        let mut drawer_open = false;
        let narrow = apply_sidebar_toggle(true, &mut preferences, &mut drawer_open);
        assert!(!narrow.sidebar_collapsed);
        assert!(narrow.narrow_drawer_open);
        assert!(!narrow.persist);
        assert!(!preferences.sidebar_collapsed);
        assert!(drawer_open);
        let narrow_closed = apply_sidebar_toggle(true, &mut preferences, &mut drawer_open);
        assert!(!narrow_closed.sidebar_collapsed);
        assert!(!narrow_closed.narrow_drawer_open);
        assert!(!narrow_closed.persist);
        assert!(!preferences.sidebar_collapsed);
        assert!(!drawer_open);

        let wide = apply_sidebar_toggle(false, &mut preferences, &mut drawer_open);
        assert!(wide.sidebar_collapsed);
        assert!(wide.persist);
        assert!(preferences.sidebar_collapsed);
        assert_eq!(visible_sidebar_width(false, true, false, 236.), None);
        assert_eq!(visible_sidebar_width(false, false, false, 236.), Some(236.));
        assert_eq!(visible_sidebar_width(true, false, true, 236.), Some(236.));
        assert_eq!(visible_sidebar_width(true, false, false, 236.), None);
    }

    /// The reviewed breakpoints must stack the information column below 1150 and
    /// switch to the occluding drawer below 900.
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

        // 验收最小窗口 790×600 必须走遮罩抽屉，且高度进入紧凑区；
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

        assert_eq!(change_value(&ConfigChange::memory_mib(32_768)), "32 GiB");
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
            change_value(&ConfigChange::clipboard_images(true)),
            "已开启"
        );
        assert_eq!(change_value(&ConfigChange::clipboard_images(false)), "关闭");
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

    /// 构造已确认运行、带指定待生效修改的测试机器，复用于差异与可用性判定。
    fn running_with_pending(changes: Vec<ConfigChange>) -> Machine {
        let spec = MachineSpec::new(
            MachineName::parse("运行配置").unwrap(),
            GuestProfile::new(GuestFamily::Macos, GuestArch::Aarch64),
        )
        .with_memory_mib(16_384);
        let mut machine = Machine::create(
            MachineId::new_v4(),
            spec,
            HostPlatform::WindowsX64,
            Timestamp::from_millis(1),
        )
        .unwrap();
        let digest = |byte: &str| {
            taovm_domain::Sha256Hex::parse(&byte.repeat(64)).expect("synthetic digest")
        };
        let runtime = taovm_domain::RuntimeDescriptor {
            id: taovm_domain::RuntimeId::new_v4(),
            kind: taovm_domain::RuntimeKind::Stambha,
            version: taovm_domain::RuntimeVersion::parse("preview.3").unwrap(),
            build: "synthetic".to_owned(),
            api: taovm_domain::RuntimeApiVersion::parse("0.1.0").unwrap(),
            channel: taovm_domain::RuntimeChannel::Alpha,
            manifest_sha256: digest("a"),
            install_rel: "stambha/preview.3".to_owned(),
            verified: true,
            registered_at: Timestamp::from_millis(1),
        };
        machine
            .bind_runtime(
                &runtime,
                taovm_domain::FirmwareSelection::RuntimeDefault,
                taovm_domain::FirmwareDigests {
                    edk2_code: digest("b"),
                    edk2_vars: Some(digest("c")),
                    boot_efi: Some(digest("d")),
                },
                taovm_domain::RebindPolicy::refuse(),
                Timestamp::from_millis(2),
            )
            .unwrap();
        let report = taovm_domain::CapabilityReport::from_engine(
            taovm_domain::CapabilitySource::new("test-engine", "0.0.0").unwrap(),
            vec![
                taovm_domain::CapabilityEntry {
                    id: CapabilityId::MachineStart,
                    status: taovm_domain::CapabilityStatus::available("test verified").unwrap(),
                },
                taovm_domain::CapabilityEntry {
                    id: CapabilityId::MachinePause,
                    status: taovm_domain::CapabilityStatus::available("test control").unwrap(),
                },
                taovm_domain::CapabilityEntry {
                    id: CapabilityId::MachineStop,
                    status: taovm_domain::CapabilityStatus::available("test control").unwrap(),
                },
            ],
        )
        .unwrap();
        machine
            .set_capabilities(report, Timestamp::from_millis(3))
            .unwrap();
        let holder =
            taovm_domain::ClientHolder::new(taovm_domain::ClientKind::Desktop, "测试").unwrap();
        let plan = machine
            .begin_start(holder, machine.revision(), Timestamp::from_millis(4))
            .unwrap();
        let observation = taovm_domain::EngineObservation::from_engine(
            taovm_domain::EngineState::Running,
            plan.generation,
            "test-engine",
        );
        machine
            .confirm_running(&observation, Timestamp::from_millis(5))
            .unwrap();
        machine
            .apply_changes(changes, Timestamp::from_millis(6))
            .unwrap();
        machine
    }

    /// 当前值与待生效值相同的记录不能显示成差异，也不能让概览显示虚假的
    /// 待应用项；真实差异仍逐字段保留。
    #[test]
    fn pending_rows_omit_values_equal_to_current_spec() {
        let unchanged = running_with_pending(vec![ConfigChange::memory_mib(16_384)]);
        assert_eq!(unchanged.pending().len(), 1);
        assert!(pending_rows(&unchanged).is_empty());

        let mixed = running_with_pending(vec![
            ConfigChange::memory_mib(16_384),
            ConfigChange::cpu_count(6),
        ]);
        let rows = pending_rows(&mixed);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].field, ConfigField::CpuCount);
        assert_eq!(rows[0].current, "4 核");
        assert_eq!(rows[0].pending, "6 核");
    }

    /// 静态准入要求消费字段受支持、已确认运行/暂停且存在控制会话；不再把
    /// 持久化 `MachineStart` 报告当成新投影可启动证明，真正的宿主预检在点击后。
    #[test]
    fn pending_restart_state_requires_supported_fields_and_control() {
        let supported = &[ConfigField::CpuCount, ConfigField::MemoryMib];
        let machine = running_with_pending(vec![ConfigChange::memory_mib(32_768)]);
        let available = EngineAvailability {
            available: true,
            message: "运行引擎已接入".to_owned(),
            hint: None,
        };
        assert_eq!(
            pending_restart_state(&machine, available.clone(), supported),
            PendingRestartState::Ready
        );
        assert!(PendingRestartState::Ready.can_restart_apply());

        let unavailable = EngineAvailability::unavailable(
            "当前构建未接入运行引擎",
            "需要引擎适配器才能启动或控制虚拟机",
        );
        let unsupported = pending_restart_state(&machine, unavailable, supported);
        assert!(!unsupported.can_restart_apply());
        assert!(unsupported.reason().unwrap_or_default().contains("未接入"));

        // 旧版混合 pending：支持的 CPU/内存仍可预检重启，未消费字段拆分出来并
        // 在界面明确不参与本次应用、继续保留；不能在混合时让整个重启不可用。
        let with_forward = running_with_pending(vec![
            ConfigChange::memory_mib(32_768),
            ConfigChange::port_forwards(vec![taovm_domain::PortForward::new(2_200, 22).unwrap()]),
        ]);
        let (applicable, ignored) = pending_rows_split(&with_forward, supported);
        assert_eq!(applicable.len(), 1);
        assert_eq!(applicable[0].field, ConfigField::MemoryMib);
        assert_eq!(ignored, vec![ConfigField::PortForwards]);
        assert_eq!(
            pending_restart_state(&with_forward, available.clone(), supported),
            PendingRestartState::Ready
        );

        // 只有未消费字段时没有可应用项：必须明确拒绝且不能关机。
        let only_forward = running_with_pending(vec![ConfigChange::port_forwards(vec![
            taovm_domain::PortForward::new(2_200, 22).unwrap(),
        ])]);
        let blocked_fields = pending_restart_state(&only_forward, available.clone(), supported);
        assert!(!blocked_fields.can_restart_apply());
        let reason = blocked_fields.reason().unwrap_or_default();
        assert!(reason.contains("端口转发"), "{reason}");
        assert!(reason.contains("不会执行关机"), "{reason}");

        // 持久化 MachineStart 报告可能描述上一次启动；界面不得据此直接判定新投影
        // Ready 或不可用，而应由点击后的完整启动预检回答。
        let mut stale_start_report = machine.clone();
        let report = taovm_domain::CapabilityReport::from_engine(
            taovm_domain::CapabilitySource::new("test-engine", "0.0.0").unwrap(),
            vec![
                taovm_domain::CapabilityEntry {
                    id: CapabilityId::MachineStart,
                    status: taovm_domain::CapabilityStatus::unavailable(
                        "旧投影的宿主资源不足",
                        Some("由新的预检重新判断".to_owned()),
                    ),
                },
                taovm_domain::CapabilityEntry {
                    id: CapabilityId::MachineStop,
                    status: taovm_domain::CapabilityStatus::available("本进程仍持有控制").unwrap(),
                },
            ],
        )
        .unwrap();
        stale_start_report
            .set_capabilities(report, Timestamp::from_millis(8))
            .unwrap();
        assert_eq!(
            pending_restart_state(&stale_start_report, available.clone(), supported),
            PendingRestartState::Ready
        );

        // 失去控制会话时不能假装能安全关机。
        let mut control_blocked = machine.clone();
        let report = taovm_domain::CapabilityReport::from_engine(
            taovm_domain::CapabilitySource::new("test-engine", "0.0.0").unwrap(),
            vec![
                taovm_domain::CapabilityEntry {
                    id: CapabilityId::MachineStart,
                    status: taovm_domain::CapabilityStatus::available("引擎可用").unwrap(),
                },
                taovm_domain::CapabilityEntry {
                    id: CapabilityId::MachineStop,
                    status: taovm_domain::CapabilityStatus::unavailable(
                        "重开后没有控制句柄",
                        Some("在系统中关闭该 QEMU 后刷新".to_owned()),
                    ),
                },
            ],
        )
        .unwrap();
        control_blocked
            .set_capabilities(report, Timestamp::from_millis(9))
            .unwrap();
        let blocked = pending_restart_state(&control_blocked, available.clone(), supported);
        assert!(!blocked.can_restart_apply());
        assert!(blocked.reason().unwrap_or_default().contains("控制会话"));

        let same = running_with_pending(vec![ConfigChange::memory_mib(16_384)]);
        assert_eq!(
            pending_restart_state(&same, available.clone(), supported),
            PendingRestartState::InSync
        );

        let mut unknown = machine.clone();
        unknown.recover(Timestamp::from_millis(10)).unwrap();
        let unknown_state = pending_restart_state(&unknown, available.clone(), supported);
        assert!(!unknown_state.can_restart_apply());
        assert!(
            unknown_state
                .reason()
                .unwrap_or_default()
                .contains("待确认")
        );

        let generation = machine.session_generation().unwrap();
        let mut stopped = unknown;
        stopped
            .observe(
                &taovm_domain::EngineObservation::from_engine(
                    taovm_domain::EngineState::Stopped,
                    generation,
                    "test-engine",
                ),
                Timestamp::from_millis(11),
            )
            .unwrap();
        let inactive = pending_restart_state(&stopped, available, supported);
        assert!(!inactive.can_restart_apply());
        assert!(inactive.reason().unwrap_or_default().contains("已关机"));
        assert!(!config_editor_belongs_to(
            Some(machine.id()),
            MachineId::new_v4()
        ));
        assert!(config_editor_belongs_to(Some(machine.id()), machine.id()));
        assert!(!config_editor_belongs_to(None, machine.id()));

        // 三方向合并：未改过的旧输入采用新权威值，用户改过的输入（含暂未校验通过
        // 的文本）保留，避免重启成功后的旧输入把已应用字段改回旧值。
        assert_eq!(rebase_draft_value("16", "16", "32"), "32");
        assert_eq!(rebase_draft_value("8", "6", "8"), "6");
        assert_eq!(rebase_draft_value("8", "abc", "8"), "abc");
        assert_eq!(rebase_draft_value("8", "8", "12"), "12");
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
        assert!(labels(ChangeEffect::Immediate).contains(&"图片剪贴板"));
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
        assert!(running.contains("立即生效 4 项"));
        assert!(running.contains("下次启动生效"));
        assert!(running.contains("需关机后改"));
        assert!(running.contains("不可改"));
        // 摘要不列具体字段名：那是详情的内容，列出来又会把首屏撑高。
        assert!(!running.contains("处理器"));

        let stopped = effect_summary(false);
        assert!(stopped.starts_with("已关机："));
        assert!(stopped.contains("保存后即写入当前配置"));
        // 已关机时“需关机后改”的字段已经可编辑，摘要不能再自相矛盾。
        assert!(!stopped.contains("需关机后改"));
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
        assert_eq!(memory_gib_label(16_384), "16 GiB");
        assert_eq!(memory_gib_label(12_288), "12 GiB");
        assert_eq!(memory_gib_label(8_192), "8 GiB");
        assert_eq!(memory_gib_label(4096), "4 GiB");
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
    /// 资源卡的单位、比例与“无数据”文案。重点锁住两点：
    /// 1. 首个 CPU 点没有区间时显示“—”，不是 0%；
    /// 2. 不可用原因不做成数值，折叠行也不能出现 0 B。
    #[test]
    fn resource_metric_labels_keep_unknowns_unknown() {
        assert_eq!(metrics_bytes_label(0), "0 B");
        assert_eq!(metrics_bytes_label(512), "512 B");
        assert_eq!(metrics_bytes_label(4 * 1024), "4.00 KB");
        assert_eq!(metrics_bytes_label(64 * 1024 * 1024), "64.0 MB");
        assert_eq!(metrics_bytes_label(3 * 1024 * 1024 * 1024), "3.00 GB");

        assert_eq!(metrics_cpu_label(None), "—");
        assert_eq!(metrics_cpu_label(Some(12.34)), "12.3%");
        assert_eq!(metrics_cpu_label(Some(213.0)), "213%");
        assert_eq!(metrics_cpu_label(Some(f32::NAN)), "—");
        assert_eq!(metrics_cpu_label(Some(-1.0)), "—");

        // 8 核跑满 200% 只占四分之一余量；单核 50% 在 4 核上占八分之一。
        assert!((metrics_cpu_fraction(Some(200.0), 8) - 0.25).abs() < 1e-6);
        assert!((metrics_cpu_fraction(Some(50.0), 4) - 0.125).abs() < 1e-6);
        assert_eq!(metrics_cpu_fraction(Some(900.0), 8), 1.0);
        assert_eq!(metrics_cpu_fraction(None, 8), 0.0);
        assert!((metrics_memory_fraction(4 * 1024 * 1024 * 1024, 8_192) - 0.5).abs() < 1e-6);
        assert_eq!(metrics_memory_fraction(1, 0), 0.0);

        let sampled_at = Timestamp::from_millis(1_000);
        assert_eq!(
            metrics_age_label(sampled_at, Timestamp::from_millis(1_500)),
            "刚刚"
        );
        assert_eq!(
            metrics_age_label(sampled_at, Timestamp::from_millis(9_000)),
            "8 秒前"
        );
        assert_eq!(
            metrics_age_label(sampled_at, Timestamp::from_millis(121_000)),
            "2 分钟前"
        );

        let metrics = MachineMetrics {
            machine_id: MachineId::new_v4(),
            generation: 2,
            pid: 4321,
            paused: false,
            sampled_at,
            reading: MetricsReading::Usage {
                cpu_percent: Some(24.5),
                memory_bytes: Some(3 * 1024 * 1024 * 1024),
                disk_read_bytes: Some(2048),
                disk_written_bytes: Some(4096),
                cpu_history: vec![1.0, 24.5],
            },
        };
        let line = metrics_compact_line(Some(&metrics), Timestamp::from_millis(3_000));
        assert!(line.contains("CPU 24.5%"), "{line}");
        assert!(line.contains("3.00 GB"), "{line}");
        assert!(line.contains("2 秒前"), "{line}");

        let unavailable = MachineMetrics {
            reading: MetricsReading::Unavailable {
                reason: taovm_application::MetricsUnavailable::IdentityMismatch,
            },
            ..metrics
        };
        let line = metrics_compact_line(Some(&unavailable), Timestamp::from_millis(3_000));
        assert!(line.contains("复用"), "{line}");
        assert!(!line.contains("0 B"), "no placeholder values: {line}");
        assert!(metrics_compact_line(None, sampled_at).contains("暂无采样"));
    }

    /// 切换机器/标签会立即读一次缓存，周期心跳也在写同一字段；乱序返回的旧
    /// 读取不能把新样本改回去，也不能把上一台机器的值留在新页面上。
    #[test]
    fn metrics_pulls_merge_without_regressing() {
        let id = MachineId::new_v4();
        let other = MachineId::new_v4();
        let base = MachineMetrics {
            machine_id: id,
            generation: 1,
            pid: 77,
            paused: false,
            sampled_at: Timestamp::from_millis(2_000),
            reading: MetricsReading::Unavailable {
                reason: taovm_application::MetricsUnavailable::NotRunning,
            },
        };
        let mut older = base.clone();
        older.sampled_at = Timestamp::from_millis(1_000);
        let mut newer = base.clone();
        newer.sampled_at = Timestamp::from_millis(3_000);

        assert_eq!(
            merge_metrics_pull(Some(&base), Some(older), id)
                .unwrap()
                .sampled_at,
            base.sampled_at,
            "an older read must not replace a newer sample"
        );
        assert_eq!(
            merge_metrics_pull(Some(&base), Some(newer), id)
                .unwrap()
                .sampled_at,
            Timestamp::from_millis(3_000)
        );
        assert!(
            merge_metrics_pull(Some(&base), None, id).is_some(),
            "a stale empty read must not clear the current sample"
        );
        assert!(
            merge_metrics_pull(Some(&base), None, other).is_none(),
            "switching machines must drop the previous value"
        );
        let foreign = MachineMetrics {
            machine_id: other,
            ..base.clone()
        };
        assert!(
            merge_metrics_pull(None, Some(foreign), id).is_none(),
            "a result for another machine is not this machine's value"
        );
    }

    /// 读不到的内存/磁盘计数显示破折号，折叠行也不能把它们写成 0 B；暂停状态
    /// 合并领域事实与引擎观察，不依赖一次性 UI 面板状态。
    #[test]
    fn unknown_counters_and_paused_state_are_rendered_honestly() {
        let id = MachineId::new_v4();
        assert_eq!(metrics_counter_label(None), "—");
        assert_eq!(metrics_counter_label(Some(0)), "0 B");

        let unknown = MachineMetrics {
            machine_id: id,
            generation: 1,
            pid: 9,
            paused: false,
            sampled_at: Timestamp::from_millis(1_000),
            reading: MetricsReading::Usage {
                cpu_percent: Some(2.0),
                memory_bytes: None,
                disk_read_bytes: None,
                disk_written_bytes: None,
                cpu_history: vec![2.0],
            },
        };
        let line = metrics_compact_line(Some(&unknown), Timestamp::from_millis(2_000));
        assert!(line.contains("CPU 2.0%"), "{line}");
        assert!(line.contains("内存 —"), "{line}");
        assert!(line.contains("读 — / 写 —"), "{line}");
        assert!(
            !line.contains("0 B"),
            "unknown counters must not become 0 B: {line}"
        );

        let mut paused = unknown.clone();
        paused.paused = true;
        assert!(
            metrics_is_paused(false, Some(&paused)),
            "the engine observation is authoritative when the domain does not track the session"
        );
        assert!(metrics_is_paused(true, Some(&unknown)));
        assert!(!metrics_is_paused(false, Some(&unknown)));
    }

    /// 资源卡采纳样本的条件：Linux 不靠领域状态（Ubuntu 不写它），但代次必须
    /// 一致；非 Linux 在停止/崩溃后即使缓存还有旧样本也不能再画。
    #[test]
    fn metrics_sample_visibility_follows_lifecycle_without_stale_ui_state() {
        // Ubuntu 运行中：领域状态仍是已关机（active=false），从未记录代次。
        assert!(metrics_sample_visible(true, false, None, 0));
        // 非 Linux 的已关机/崩溃：旧样本不可见。
        assert!(!metrics_sample_visible(false, false, Some(3), 3));
        assert!(metrics_sample_visible(false, true, Some(3), 3));
        // 重启换代：上一代的样本不画到新会话上。
        assert!(!metrics_sample_visible(false, true, Some(4), 3));
        assert!(!metrics_sample_visible(false, true, None, 0));
    }

    /// 用户的显式折叠选择永远优先于布局；只有从未选择过才按窗口自动折叠。
    #[test]
    fn metrics_expansion_prefers_an_explicit_user_choice() {
        // 窄窗/低高度首次打开自动折叠（1280×800@150% 逻辑高 < 780 也属于这一类）。
        assert!(!metrics_expanded_on_open(None, true));
        assert!(metrics_expanded_on_open(None, false));
        // 用户在窄窗里显式展开后，下次启动不被布局覆盖。
        assert!(metrics_expanded_on_open(Some(true), true));
        // 用户在宽窗里显式折叠后，下次启动不被布局覆盖。
        assert!(!metrics_expanded_on_open(Some(false), false));
    }

    /// 关窗（含“放弃并退出”）后：停止标记对外可见，在途采样/拉取的结果一律
    /// 拒绝回写，避免关闭中的窗口又出现新的资源值或发起下一轮采样。
    #[test]
    fn closed_window_metrics_rejects_late_samples_and_blocks_sampling() {
        let id = MachineId::new_v4();
        let sample = MachineMetrics {
            machine_id: id,
            generation: 1,
            pid: 4321,
            paused: false,
            sampled_at: Timestamp::from_millis(1_000),
            reading: MetricsReading::Unavailable {
                reason: taovm_application::MetricsUnavailable::NotRunning,
            },
        };
        let mut state = MetricsPanelState::new();
        assert!(state.sampling_allowed());
        assert!(!state.is_stopped());
        assert!(
            state.apply_sample(Some(sample.clone())),
            "first sample applies"
        );
        assert!(
            !state.apply_sample(Some(sample.clone())),
            "identical sample needs no redraw"
        );
        assert_eq!(state.sample(), Some(&sample));

        // 模拟正常关窗与“放弃并退出”共用的停止入口。
        state.stop();
        assert!(state.is_stopped());
        assert!(
            !state.sampling_allowed(),
            "no new beat/pull may start after close"
        );
        assert!(
            state.sample().is_none(),
            "closing drops the view sample immediately"
        );
        // 在途采样晚到：必须被丢弃，且不会重新变成可见/可采样。
        assert!(
            !state.apply_sample(Some(sample)),
            "late in-flight sample is rejected"
        );
        assert!(state.sample().is_none());
        assert!(!state.sampling_allowed());
        // 心跳任务拿到的共享标记同样为 true。
        assert!(
            state.stop_flag().load(std::sync::atomic::Ordering::Acquire),
            "the background heartbeat must observe the stop"
        );
        // 重复关窗是幂等的。
        state.stop();
        assert!(state.is_stopped());
    }

    /// 列表管理菜单只在停机、无未结束任务、无活动会话时启用；真实路径与
    /// 写入检查仍由后端在锁内复核。
    #[test]
    fn management_menu_reason_matches_lifecycle_and_tasks() {
        let mut machine = machine("菜单", GuestFamily::Windows, 10);
        assert_eq!(list_management_unavailable_reason(&machine, false), None);
        assert!(list_management_unavailable_reason(&machine, true).is_some());
        let revision = machine.revision();
        let operation = machine
            .begin_operation(
                taovm_domain::OperationKind::Install,
                Timestamp::from_millis(20),
            )
            .unwrap();
        assert!(
            list_management_unavailable_reason(&machine, false)
                .as_deref()
                .is_some_and(|reason| reason.contains("任务"))
        );
        machine
            .fail_operation(operation, "结束", Timestamp::from_millis(21))
            .unwrap();
        assert_eq!(list_management_unavailable_reason(&machine, false), None);
        // 移除后的记录仍按已结算停机判断；菜单入口本身只用于活动列表。
        machine
            .remove_from_list(Timestamp::from_millis(22))
            .unwrap();
        assert!(machine.revision() > revision);
        assert!(machine.is_removed());
    }
}
