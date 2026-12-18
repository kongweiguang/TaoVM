// @author kongweiguang

//! Sidebar: search, favorites, real machine rows, drag-width handle and the
//! bottom navigation entries.
//!
//! The sidebar never queries storage. It renders the snapshot held by the parent
//! and sends every action through the parent's use-case methods. Favorites and
//! ordering are view preferences persisted by the parent, not fields on the
//! machine aggregate.

use super::{DetailTab, LifecycleAction, ToastKind, Workbench, WorkspacePage};
use crate::model::LayoutMetrics;
use crate::{components, model::ordered_machines, shortcuts};
use ::gpui::{
    AnyElement, App, Bounds, ClickEvent, Context, DismissEvent, DragMoveEvent, IntoElement,
    ListOffset, MouseButton, ParentElement as _, Pixels, Render, SharedString, Styled as _,
    Subscription, Window, div, list, px,
};
use gpui_kit::component::{
    ActiveTheme as _, IconName, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::Input,
    menu::{ContextMenuExt as _, DropdownMenu as _, PopupMenu, PopupMenuItem},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use std::collections::HashSet;
use taovm_application::{MAX_SIDEBAR_WIDTH, MIN_SIDEBAR_WIDTH, MachineSort, UbuntuMode};
use taovm_domain::{LifecycleState, Machine, MachineId};

/// Marker payload for the sidebar drag. The actual start position lives on the
/// workbench because `DragMoveEvent` does not carry the press point.
#[derive(Clone)]
struct SidebarDrag;

/// An empty drag preview: resizing must not show a ghost card.
struct SidebarDragGhost;

impl Render for SidebarDragGhost {
    /// An empty rect keeps the drag alive without covering the interface.
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div().size(px(1.))
    }
}

/// 侧栏分组直接取自 model：拖拽落点与收藏规则必须和可单测的规则用同一个类型。
use crate::model::SidebarGroup;

/// 虚拟列表每一项的初始高度提示。真实高度由 GPUI `List` 在首次可见时测量，
/// 这里只让未渲染行的滚动条比例与远端滚入估算从第一帧起可用；
/// 行内改名的错误/输入编辑后，可见行会在下一帧被重新测量。
const SIDEBAR_ROW_HEIGHT_HINT: f32 = 49.;

/// 侧栏分组标题类型。单独枚举是为了虚拟列表重建时按标题身份对齐滚动锚点，
/// 而不是把标题当成普通机器行或依赖渲染顺序。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SidebarHeader {
    Favorites,
    Machines,
    Removed,
}

impl SidebarHeader {
    /// 稳定的元素 id 与折叠/无障碍共享。
    fn id(self) -> &'static str {
        match self {
            Self::Favorites => "favorites",
            Self::Machines => "machines",
            Self::Removed => "removed",
        }
    }

    /// 用户可见的分组名称。
    fn label(self) -> &'static str {
        match self {
            Self::Favorites => "收藏",
            Self::Machines => "我的虚拟机",
            Self::Removed => "已移除",
        }
    }
}

/// 侧栏虚拟列表的一行。机器行只保存 id 与分组位置；真正渲染时按 id 从当前
/// 权威快照查找，避免把整份 `Machine` 克隆进每个不可见条目导致 O(n) 堆分配。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SidebarRow {
    Header {
        header: SidebarHeader,
        count: usize,
        collapsed: bool,
    },
    Machine {
        group: SidebarGroup,
        index: usize,
        group_len: usize,
        id: MachineId,
        favorite: bool,
    },
    Removed {
        id: MachineId,
    },
    SearchEmpty,
}

/// 重建列表时用于恢复滚动锚点的稳定身份；选中变化不改变行模型，因此不会
/// reset 虚拟列表或丢失滚动位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SidebarRowKey {
    Header(SidebarHeader),
    Machine(SidebarGroup, MachineId),
    Removed(MachineId),
    SearchEmpty,
}

impl SidebarRow {
    /// 行内容内部身份；分组计数/收藏标记变化不影响同一条机器/标题锚定。
    fn key(&self) -> SidebarRowKey {
        match self {
            Self::Header { header, .. } => SidebarRowKey::Header(*header),
            Self::Machine { group, id, .. } => SidebarRowKey::Machine(*group, *id),
            Self::Removed { id } => SidebarRowKey::Removed(*id),
            Self::SearchEmpty => SidebarRowKey::SearchEmpty,
        }
    }
}

/// 完整侧栏保存一次性滚入请求。抽屉或宽窗收起时不消费请求，
/// 重新展开后仍能定位到选中行。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SidebarRevealRequest {
    id: MachineId,
    /// 用户点/右键的行所在分组；键盘与菜单选中为 None，使用唯一投影行。
    preferred_group: Option<SidebarGroup>,
}

#[derive(Debug, Default)]
pub(super) struct SidebarRevealQueue {
    full: Option<SidebarRevealRequest>,
}

impl SidebarRevealQueue {
    /// 选中变化或创建/重载定位时排队，待完整侧栏实际渲染时消费。
    pub(super) fn request(&mut self, id: MachineId) {
        self.full = Some(SidebarRevealRequest {
            id,
            preferred_group: None,
        });
    }

    /// 点击/右键某一行时记录该行所属分组，部分可见时滚回被操作的行；
    /// 每台机器只有一行，不会跳到另一份收藏副本。
    pub(super) fn prefer_full_group(&mut self, id: MachineId, group: SidebarGroup) {
        if let Some(request) = self.full.as_mut()
            && request.id == id
        {
            request.preferred_group = Some(group);
        }
    }

    /// 完整侧栏消费自己的份；隐藏期间请求保持不变。
    pub(super) fn take_full(&mut self) -> Option<SidebarRevealRequest> {
        self.full.take()
    }
}

/// 侧栏元素 id 带分组作用域：行在收藏与普通分组之间移动时，GPUI 不会把旧行的
/// `pending_mouse_down`/点击/焦点状态复用到新分组，拖拽和收藏按钮也保持独立。
fn sidebar_group_scope(group: SidebarGroup) -> &'static str {
    match group {
        SidebarGroup::Favorites => "favorites",
        SidebarGroup::Machines => "machines",
    }
}

/// 机器行根元素 id：组作用域 + 机器 id，保证分组切换时交互状态不会串用。
fn machine_row_element_id(group: SidebarGroup, id: MachineId) -> String {
    format!(
        "machine-row-{}-{}",
        sidebar_group_scope(group),
        id.canonical()
    )
}

/// 收藏按钮 id 同样按分组隔离，避免 `use_keyed_state` 复用同一个 FocusHandle。
fn favorite_button_element_id(group: SidebarGroup, id: MachineId) -> String {
    format!("favorite-{}-{}", sidebar_group_scope(group), id.canonical())
}

/// 返回某台机器在完整侧栏行模型中的下标；当前投影中每台机器最多一行。
fn sidebar_row_indices(rows: &[SidebarRow], id: MachineId) -> Vec<usize> {
    rows.iter()
        .enumerate()
        .filter_map(|(index, row)| match row {
            SidebarRow::Machine { id: row_id, .. } | SidebarRow::Removed { id: row_id }
                if *row_id == id =>
            {
                Some(index)
            }
            _ => None,
        })
        .collect()
}

/// 远端滚入优先用户点击/右键的分组；没有指定分组时使用当前唯一机器行，
/// 或已移除行，避免键盘导航跳到不可见的重复收藏行。
fn preferred_sidebar_reveal_index(
    rows: &[SidebarRow],
    id: MachineId,
    preferred_group: Option<SidebarGroup>,
) -> Option<usize> {
    let indices = sidebar_row_indices(rows, id);
    if let Some(group) = preferred_group
        && let Some(index) = indices.iter().copied().find(|index| {
            matches!(
                rows[*index],
                SidebarRow::Machine {
                    group: row_group,
                    ..
                } if row_group == group
            )
        })
    {
        return Some(index);
    }
    indices.first().copied()
}

/// 当前行相对视口的最小滚动距离：完全可见返回 None；上方部分露出返回负值
/// （向上滚以把行顶推回视口），下方露出返回正值。`ListState::scroll_by` 用
/// 该像素增量只滚必要距离，不把邻近/部分可见行强制置顶。
fn minimal_sidebar_scroll_delta(viewport: Bounds<Pixels>, row: Bounds<Pixels>) -> Option<Pixels> {
    if row.top() < viewport.top() {
        Some(row.top() - viewport.top())
    } else if row.bottom() > viewport.bottom() {
        Some(row.bottom() - viewport.bottom())
    } else {
        None
    }
}

/// 没有任何已测量 bounds 可用时的可靠滚动锚点。
///
/// GPUI `List` 在行模型 reset/宽度变化后尚未测量新行，无法判断目标是否已
/// 在当前视口；此时若目标紧跟在分组标题后（典型为启动首屏第一台机器），
/// 把锚点放到该标题上，标题与首行自然一起可见，不会把分组标题滚出；其他
/// 未测量目标仍直接锚定目标行自身，保证远端选中必然进入布局视口，不依赖
/// 任何像素高度估算。
fn unmeasured_sidebar_reveal_anchor_index(rows: &[SidebarRow], target_index: usize) -> usize {
    if target_index > 0 && matches!(rows.get(target_index - 1), Some(SidebarRow::Header { .. })) {
        target_index - 1
    } else {
        target_index
    }
}

/// 行模型变化时恢复滚动锚点：优先原顶部行；若该行被折叠/筛选移除，则向
/// 下再向上找最近仍存在的行，避免折叠切换后直接跳回顶部。
fn restored_sidebar_anchor(
    old_rows: &[SidebarRow],
    old_top: ListOffset,
    new_rows: &[SidebarRow],
) -> Option<ListOffset> {
    if let Some(key) = old_rows.get(old_top.item_ix).map(SidebarRow::key)
        && let Some(index) = new_rows.iter().position(|row| row.key() == key)
    {
        return Some(ListOffset {
            item_ix: index,
            offset_in_item: old_top.offset_in_item.min(px(SIDEBAR_ROW_HEIGHT_HINT)),
        });
    }
    old_rows
        .iter()
        .skip(old_top.item_ix.saturating_add(1))
        .chain(
            old_rows
                .iter()
                .take(old_top.item_ix.min(old_rows.len()))
                .rev(),
        )
        .find_map(|row| {
            new_rows
                .iter()
                .position(|candidate| candidate.key() == row.key())
                .map(|item_ix| ListOffset {
                    item_ix,
                    offset_in_item: px(0.),
                })
        })
}

/// The single visual/navigation projection for the sidebar.
///
/// Favorites are pinned once at the top; every other machine follows in the
/// ordinary sorted order. All interaction paths must use this function rather
/// than independently sorting a second copy of the list.
pub(super) fn sidebar_projection<'a>(
    machines: &'a [Machine],
    query: &str,
    preferences: &taovm_application::WorkbenchPreferences,
) -> Vec<&'a Machine> {
    let ordered = ordered_machines(machines, query, preferences.sort, &preferences.manual_order);
    let favorite_ids: HashSet<MachineId> = preferences.favorites.iter().copied().collect();
    let mut projected = Vec::with_capacity(ordered.len());
    projected.extend(
        ordered
            .iter()
            .copied()
            .filter(|machine| favorite_ids.contains(&machine.id())),
    );
    projected.extend(
        ordered
            .iter()
            .copied()
            .filter(|machine| !favorite_ids.contains(&machine.id())),
    );
    projected
}

/// Visible interaction projection derived from the same pinned ordering as the
/// row model. Collapsed groups must not remain keyboard or drag targets merely
/// because their machines are still present in the underlying library.
pub(super) fn sidebar_visible_projection<'a>(
    machines: &'a [Machine],
    query: &str,
    preferences: &taovm_application::WorkbenchPreferences,
) -> Vec<&'a Machine> {
    sidebar_projection(machines, query, preferences)
        .into_iter()
        .filter(|machine| {
            if preferences.is_favorite(machine.id()) {
                !preferences.favorites_collapsed
            } else {
                !preferences.machines_collapsed
            }
        })
        .collect()
}

/// 把当前机器/收藏/折叠/搜索状态折叠成虚拟列表行模型。
///
/// 每台机器只出现一次。收藏组和普通组共享上面的投射，因此渲染、键盘、拖放和
/// 滚动定位不可能对同一台机器生成两份互相矛盾的行。
pub(super) fn build_sidebar_rows(
    machines: &[Machine],
    removed_machines: &[Machine],
    query: &str,
    preferences: &taovm_application::WorkbenchPreferences,
) -> Vec<SidebarRow> {
    let projected = sidebar_projection(machines, query, preferences);
    let favorite_count = projected
        .iter()
        .filter(|machine| preferences.is_favorite(machine.id()))
        .count();
    let regular_count = projected.len().saturating_sub(favorite_count);
    let mut rows = Vec::with_capacity(3 + projected.len() + removed_machines.len());
    if favorite_count > 0 {
        rows.push(SidebarRow::Header {
            header: SidebarHeader::Favorites,
            count: favorite_count,
            collapsed: preferences.favorites_collapsed,
        });
        if !preferences.favorites_collapsed {
            for (index, machine) in projected.iter().take(favorite_count).enumerate() {
                rows.push(SidebarRow::Machine {
                    group: SidebarGroup::Favorites,
                    index,
                    group_len: favorite_count,
                    id: machine.id(),
                    favorite: true,
                });
            }
        }
    }
    // An empty ordinary section is useful for the search empty state, but an
    // all-favorite library does not need a second empty heading.
    if regular_count > 0 || projected.is_empty() {
        rows.push(SidebarRow::Header {
            header: SidebarHeader::Machines,
            count: regular_count,
            collapsed: preferences.machines_collapsed,
        });
        if !preferences.machines_collapsed {
            for (index, machine) in projected.iter().skip(favorite_count).enumerate() {
                rows.push(SidebarRow::Machine {
                    group: SidebarGroup::Machines,
                    index,
                    group_len: regular_count,
                    id: machine.id(),
                    favorite: false,
                });
            }
        }
    }
    if !removed_machines.is_empty() {
        rows.push(SidebarRow::Header {
            header: SidebarHeader::Removed,
            count: removed_machines.len(),
            collapsed: preferences.removed_collapsed,
        });
        if !preferences.removed_collapsed {
            rows.extend(
                removed_machines
                    .iter()
                    .map(|machine| SidebarRow::Removed { id: machine.id() }),
            );
        }
    }
    if projected.is_empty() && !query.is_empty() {
        rows.push(SidebarRow::SearchEmpty);
    }
    rows
}

/// 当前拖拽的可视落点：分组内插入下标（0..=该组行数）。
///
/// 只记录“插到第几行之前”而不是目标机器 id：靠后落点（最后一行之后）没有下一台
/// 机器可引用，用下标才能同时表达“最前”与“最后”。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SidebarDropTarget {
    pub group: SidebarGroup,
    pub index: usize,
}

/// Pure result of a drop gesture. `order == None` is allowed when only the
/// favorite bit changes; callers must not confuse that with a cancelled drop.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SidebarDropResolution {
    order: Option<Vec<MachineId>>,
    favorite: bool,
}

/// Resolve ordering and favorite mutation together so a boundary crossing
/// cannot be lost merely because the visible order stayed the same.
fn resolve_sidebar_drop(
    manual_order: &[MachineId],
    visible: &[MachineId],
    dragged: MachineId,
    insert_before: usize,
    target: SidebarDropTarget,
    from: SidebarGroup,
    was_favorite: bool,
) -> Option<SidebarDropResolution> {
    let order = crate::model::reorder_for_drop(manual_order, visible, dragged, insert_before);
    let favorite = crate::model::drop_favorite_state(target.group, from, was_favorite);
    (order.is_some() || favorite != was_favorite)
        .then_some(SidebarDropResolution { order, favorite })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SidebarRowActivation {
    Select,
    Open,
}

/// Row double-click has one primary-action meaning; rename is intentionally a
/// separate F2/menu path. Nested buttons stop propagation before this gate.
fn sidebar_row_activation(double_click: bool) -> SidebarRowActivation {
    if double_click {
        SidebarRowActivation::Open
    } else {
        SidebarRowActivation::Select
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SidebarEventTarget {
    Row,
    NestedControl,
}

/// Nested controls have no row activation route. The native handlers also stop
/// propagation; keeping this pure gate beside them makes the routing contract
/// executable without requiring GPUI's optional test-support feature.
fn sidebar_activation_for_target(
    target: SidebarEventTarget,
    double_click: bool,
) -> Option<SidebarRowActivation> {
    match target {
        SidebarEventTarget::Row => Some(sidebar_row_activation(double_click)),
        SidebarEventTarget::NestedControl => None,
    }
}

/// 被拖动的行。名称只用于跟随指针的 ghost：拖拽过程中不得回查列表，
/// 否则列表刷新时 ghost 会变成另一台机器的名称。`from` 记住拖动从哪个分组开始，
/// 因为“拖回我的虚拟机即取消收藏”只适用于从收藏组拖回的机器，
/// 主列表内的普通重排不能静默取消收藏。
#[derive(Clone)]
struct SidebarRowDrag {
    id: MachineId,
    name: SharedString,
    from: SidebarGroup,
}

/// 拖动行时跟随指针的签，证明拖的是哪一台机器。
struct SidebarRowGhost {
    name: SharedString,
}

impl Render for SidebarRowGhost {
    /// 签使用浮层表面与卡片阴影，不包含状态点或按钮：拖拽时只需确认“哪一行”。
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        h_flex()
            .px_3()
            .py_1p5()
            .rounded(px(8.))
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().popover)
            .shadow_md()
            .child(
                div()
                    .max_w(px(180.))
                    .truncate()
                    .text_size(px(12.))
                    .text_color(cx.theme().foreground)
                    .child(self.name.clone()),
            )
    }
}

/// 右键菜单的浮层登记槽：菜单实体 + 令牌 + 关闭监听 + 代次。
///
/// 右键菜单由 gpui-kit 的 `ContextMenu` 用 raw deferred 层渲染，库不把它登记进
/// “打开的浮层”表，按键可能沿旧焦点路径回到列表。工作台在菜单实体建好后立即补登记
/// （不等下一帧、也不要求菜单已拿到焦点），关闭事件一到就释放。
///
/// 菜单实体存在不等于“菜单开着”：重开另一行会丢掉旧实体而不发关闭事件。所以判定
/// 一律经过 `is_open`，它按实体存活与菜单是否为空回收过期登记，避免把快捷键永久卡在
/// “有浮层打开”的状态。
#[derive(Clone, Default)]
pub(super) struct ContextMenuSlot {
    shared: std::rc::Rc<std::cell::RefCell<ContextMenuSession>>,
}

#[derive(Default)]
struct ContextMenuSession {
    /// 当前菜单实体。工作台借此直接关闭，不依赖菜单是否持焦。
    menu: Option<::gpui::WeakEntity<PopupMenu>>,
    /// 库认的“有 deferred 浮层打开”令牌，只在菜单存续期间存在。
    token: Option<gpui_kit::base::DeferredPopover>,
    /// 关闭监听。必须被持有：GPUI 会在订阅被丢弃时注销回调，令牌随之滞留。
    watch: Option<Subscription>,
    /// 登记代次：旧菜单迟到的关闭事件不得清掉新菜单的登记。
    generation: u64,
}

impl ContextMenuSlot {
    /// 菜单实体刚建好时登记。
    ///
    /// 在 `ContextMenu` 的构造回调里同步登记，而不是延后一帧：延后会把“菜单已经
    /// 画出来、但还没登记”的窗口留给根级快捷键，并且一旦焦点判定失败就干脆不登记，
    /// 结果是菜单开着而快捷键照旧穿透。登记与关闭监听成对建立，所以任何关闭路径
    /// （Esc、点外、选中项、菜单被替换）都会释放令牌。
    pub(super) fn attach(&self, menu: ::gpui::WeakEntity<PopupMenu>, cx: &mut Context<PopupMenu>) {
        gpui_kit::base::GlobalState::init(cx);
        let token = gpui_kit::base::GlobalState::register_deferred_popover(cx);
        let generation = {
            let mut session = self.shared.borrow_mut();
            session.generation = session.generation.wrapping_add(1);
            session.generation
        };
        let shared = self.shared.clone();
        let subscription = cx.subscribe_self(move |_, _: &DismissEvent, _cx| {
            let mut session = shared.borrow_mut();
            if session.generation == generation {
                session.token = None;
                session.menu = None;
            }
        });
        let mut session = self.shared.borrow_mut();
        session.menu = Some(menu);
        session.token = Some(token);
        // 订阅只替换、不在回调里丢弃自己：代次判定已经保证旧监听影响不到新菜单。
        session.watch = Some(subscription);
    }

    /// 菜单是否真的开着：实体存活且菜单非空。
    ///
    /// `ContextMenu` 重开另一台机器时直接丢掉旧实体而不 emit `DismissEvent`，空菜单
    /// 也不会被绘制；只看令牌会把“有浮层”永久留在视图里，让所有快捷键失效。
    pub(super) fn is_open(&self, cx: &App) -> bool {
        let registered = self.shared.borrow().menu.clone();
        let Some(menu) = registered else {
            return false;
        };
        let live = menu.upgrade().is_some_and(|menu| !menu.read(cx).is_empty());
        if !live {
            let mut session = self.shared.borrow_mut();
            session.token = None;
            session.menu = None;
        }
        live
    }

    /// 关闭菜单：让菜单实体自己 emit 关闭事件，`ContextMenu` 订阅到就撤掉这一层。
    ///
    /// 不复制库的关闭流程：库的 Esc、点外与选中项走的是同一个事件，工作台只需触发它，
    /// 菜单与子菜单的收尾仍由库负责。焦点回位由调用方决定，因为菜单没持焦时库记录的
    /// “关闭后恢复目标”可能就是那个已经不在渲染树里的控件。
    pub(super) fn dismiss(&self, cx: &mut App) -> bool {
        let menu = self.shared.borrow().menu.clone();
        let Some(menu) = menu.and_then(|menu| menu.upgrade()) else {
            return false;
        };
        menu.update(cx, |_, cx| cx.emit(DismissEvent));
        true
    }
}

/// Whether a completed resizer gesture changed the width enough to persist.
/// Keeping this pure makes the plain-click and no-op-drag cases executable
/// without constructing a GPUI window or touching the preferences store.
fn should_persist_sidebar_resize(
    start: Option<super::SidebarDragStart>,
    current_width: f32,
) -> bool {
    start.is_some_and(|start| (current_width - start.start_width).abs() > f32::EPSILON)
}

impl Workbench {
    /// 同步虚拟列表的行模型。行序列变化（搜索/折叠/收藏/排序/移除）时才
    /// reset 并重填统一高度提示；普通选中变化不改行模型，因此不重置滚动锚点，
    /// 由 `List` 在下一帧只重绘可见行。旧顶部行若仍存在则恢复到新下标，避免
    /// 拖放/改名/收藏切换时无故跳回顶部；不保留任何可能过期的尺寸事实。
    fn sync_sidebar_rows(&mut self, rows: Vec<SidebarRow>) {
        if self.sidebar_rows == rows {
            return;
        }
        let old_rows = std::mem::take(&mut self.sidebar_rows);
        let old_top = self.sidebar_list.logical_scroll_top();
        let anchor = restored_sidebar_anchor(&old_rows, old_top, &rows);
        self.sidebar_rows = rows;
        self.sidebar_list
            .reset_with_uniform_height(self.sidebar_rows.len(), px(SIDEBAR_ROW_HEIGHT_HINT));
        if let Some(anchor) = anchor {
            self.sidebar_list.scroll_to(anchor);
        }
    }

    /// 让选中机器在完整侧栏中滚入视区，并尽量只滚必要距离。
    ///
    /// 1. 目标行已完整可见（bounds 四边都在视口内）时不滚动；只露出几个像素
    ///    不算完整可见。
    /// 2. 目标有已测量 bounds 时用 `minimal_sidebar_scroll_delta` 只滚到完整
    ///    露出：邻近下一行/部分可见行滚几像素到一行，不翻页置顶。
    /// 3. 目标未测量（异步空列表变百台、宽度变化清空 height hint、列表 reset
    ///    后尚无 bounds）或侧栏刚重新显示时不能信任旧 bounds：若目标紧跟分组
    ///    标题则锚定该标题（首屏标题+首行一起显示），否则锚定目标行自身，
    ///    远端选中仍必然进入视口。
    fn reveal_machine_in_full_sidebar(
        &self,
        id: MachineId,
        preferred_group: Option<SidebarGroup>,
        force: bool,
    ) {
        let Some(index) = preferred_sidebar_reveal_index(&self.sidebar_rows, id, preferred_group)
        else {
            return;
        };
        let viewport = self.sidebar_list.viewport_bounds();
        if !force
            && viewport.size.height > px(0.)
            && let Some(bounds) = self.sidebar_list.bounds_for_item(index)
        {
            if let Some(delta) = minimal_sidebar_scroll_delta(viewport, bounds) {
                self.sidebar_list.scroll_by(delta);
            }
            return;
        }
        let anchor = unmeasured_sidebar_reveal_anchor_index(&self.sidebar_rows, index);
        self.sidebar_list.scroll_to(ListOffset {
            item_ix: anchor,
            offset_in_item: px(0.),
        });
    }

    /// Full sidebar with labels. `width` is passed by the caller so the narrow
    /// drawer can use 236px even when the persisted wide width is larger.
    ///
    /// 使用 GPUI 原生 `list` 虚拟列表：只构建可见范围及 96px 过扫描带内的行，
    /// 实际高度由 `List` 逐项测量；分组标题、搜索空态、折叠与删改行都作为
    /// 同一行模型参与布局，不再每次交互为 100 台机器构造整套元素树。
    pub(super) fn render_sidebar_full(
        &mut self,
        cx: &mut Context<Self>,
        _metrics: LayoutMetrics,
        width: Pixels,
    ) -> impl IntoElement {
        let query = self.query(cx);
        let rows = build_sidebar_rows(
            &self.machines,
            &self.removed_machines,
            &query,
            &self.preferences,
        );
        self.sync_sidebar_rows(rows);
        let width_changed = self
            .sidebar_full_width
            .is_some_and(|last| (last - width.as_f32()).abs() > f32::EPSILON);
        let force_reveal = self.sidebar_full_hidden || width_changed;
        self.sidebar_full_hidden = false;
        self.sidebar_full_width = Some(width.as_f32());
        if let Some(request) = self.sidebar_reveal.take_full() {
            self.reveal_machine_in_full_sidebar(request.id, request.preferred_group, force_reveal);
        }
        let weak = cx.entity().downgrade();
        let current_sort = self.preferences.sort;
        let machine_list = list(
            self.sidebar_list.clone(),
            cx.processor(|this, ix: usize, _window, cx| this.render_sidebar_row(ix, cx)),
        )
        .w_full()
        .flex_1()
        .min_h_0()
        .px_2()
        .pb_2();
        let list_container = div()
            .id("sidebar-machine-list")
            .w_full()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .track_focus(&self.list_focus)
            .on_key_down(cx.listener(Self::on_sidebar_list_key_down))
            // 容器级 drop 是空区域与组头的兜底；行内 drop 已处理真实落点。
            .on_drop::<SidebarRowDrag>(cx.listener(|this, drag: &SidebarRowDrag, _window, cx| {
                this.sidebar_row_dropped(drag.clone(), cx)
            }))
            .child(machine_list);

        v_flex()
            .w(width)
            .h_full()
            .flex_shrink_0()
            .bg(cx.theme().sidebar)
            .border_r_1()
            .border_color(cx.theme().sidebar_border)
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_1()
                    .px_2()
                    .pt_3()
                    .pb_2()
                    .child(
                        Input::new(&self.search)
                            .flex_1()
                            .min_w_0()
                            .px_2()
                            .gap_2()
                            .prefix(components::nav_icon(IconName::Search, cx)),
                    )
                    .child(
                        components::icon_button(
                            "sidebar-sort",
                            IconName::SortAscending,
                            "排序方式",
                            format!("排序：{}；手动排序可拖动行", current_sort.label()),
                        )
                        .dropdown_menu(move |menu, _, _| {
                            sort_menu(menu, weak.clone(), current_sort)
                        }),
                    ),
            )
            .child(list_container)
            .child(self.render_sidebar_footer(cx))
    }

    /// 渲染虚拟列表中的一个侧栏行。只对可见索引调用；机器按 id 从当前权威
    /// 列表查找，因此选中高亮/状态更新只需下一次可见行渲染，不重建整份列表。
    fn render_sidebar_row(&self, index: usize, cx: &mut Context<Self>) -> AnyElement {
        let Some(row) = self.sidebar_rows.get(index) else {
            return div().into_any_element();
        };
        match row {
            SidebarRow::Header {
                header,
                count,
                collapsed,
            } => div()
                .w_full()
                .pb(px(4.))
                .child(self.render_group_header(
                    header.id(),
                    header.label(),
                    *count,
                    *collapsed,
                    cx,
                ))
                .into_any_element(),
            SidebarRow::Machine {
                group,
                index,
                group_len,
                id,
                favorite,
            } => {
                let Some(machine) = self.machines.iter().find(|machine| machine.id() == *id) else {
                    return div().into_any_element();
                };
                self.render_machine_row(cx, machine, *favorite, *group, *index, *group_len)
            }
            SidebarRow::Removed { id } => {
                let Some(machine) = self
                    .removed_machines
                    .iter()
                    .find(|machine| machine.id() == *id)
                else {
                    return div().into_any_element();
                };
                div()
                    .w_full()
                    .pb(px(4.))
                    .child(self.render_removed_row(cx, machine))
                    .into_any_element()
            }
            SidebarRow::SearchEmpty => div()
                .w_full()
                .pb(px(4.))
                .child(self.render_sidebar_empty("", cx))
                .into_any_element(),
        }
    }

    /// Keyboard navigation uses the exact same pinned projection as the rows.
    /// The older generic handler remains the fallback for unrelated keys, while
    /// all navigation keys are consumed here so they cannot use a second order.
    fn on_sidebar_list_key_down(
        &mut self,
        event: &::gpui::KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !crate::model::list_shortcuts_allowed(
            self.list_focus.is_focused(window),
            self.overlay_state(window, cx),
        ) {
            return;
        }
        let modifiers = event.keystroke.modifiers;
        let key = event.keystroke.key.as_str();
        if modifiers == ::gpui::Modifiers::alt() {
            match key {
                "up" => self.move_selected_manual(-1, cx),
                "down" => self.move_selected_manual(1, cx),
                _ => {}
            }
            return;
        }
        if modifiers != ::gpui::Modifiers::default() {
            self.on_list_key_down(event, window, cx);
            return;
        }
        let ordered =
            sidebar_visible_projection(&self.machines, &self.query(cx), &self.preferences);
        if matches!(key, "enter" | "return") {
            cx.stop_propagation();
            if let Some(id) = self.selected.filter(|_| !event.is_held)
                && ordered.iter().any(|machine| machine.id() == id)
            {
                self.open_desktop_id(id, window, cx);
            }
            return;
        }
        if !matches!(key, "up" | "down" | "home" | "end") {
            self.on_list_key_down(event, window, cx);
            return;
        }
        cx.stop_propagation();
        let next = match key {
            "up" => crate::model::move_selection(&ordered, self.selected, -1),
            "down" => crate::model::move_selection(&ordered, self.selected, 1),
            "home" => crate::model::edge_selection(&ordered, false),
            "end" => crate::model::edge_selection(&ordered, true),
            _ => None,
        };
        if let Some(id) = next {
            self.select_machine(id, window, cx);
        }
    }

    /// Finish a resize only when the live width actually changed. `sidebar_drag`
    /// is armed on mouse-down, so testing only `is_some()` would still persist a
    /// plain click; comparing with the captured width avoids that spurious write.
    fn finish_sidebar_resize(&mut self, cx: &mut Context<Self>) {
        let start = self.sidebar_drag.take();
        if should_persist_sidebar_resize(start, self.preferences.sidebar_width) {
            self.persist_preferences(cx);
        }
    }

    /// Draggable divider. The 6px band gives a usable hit target while the 1px
    /// line remains the visible separator. Double-click restores 236px.
    pub(super) fn render_sidebar_resizer(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .id("sidebar-resizer")
            .w(px(6.))
            .h_full()
            .flex_shrink_0()
            .flex()
            .justify_center()
            .cursor_col_resize()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, event: &::gpui::MouseDownEvent, _window, _cx| {
                    this.sidebar_drag = Some(super::SidebarDragStart {
                        start_x: event.position.x.as_f32(),
                        start_width: this.preferences.sidebar_width,
                    });
                }),
            )
            .on_drag(SidebarDrag, |_, _, _, cx| cx.new(|_| SidebarDragGhost))
            .on_drag_move(
                cx.listener(|this, event: &DragMoveEvent<SidebarDrag>, _window, cx| {
                    let Some(start) = this.sidebar_drag.as_ref() else {
                        return;
                    };
                    let delta = event.event.position.x.as_f32() - start.start_x;
                    this.preferences.sidebar_width =
                        (start.start_width + delta).clamp(MIN_SIDEBAR_WIDTH, MAX_SIDEBAR_WIDTH);
                    // Drag frames only update the live projection. Persist once
                    // on mouse-up/out (or double-click reset), not on every
                    // pointer sample and never for a plain resizer click.
                    cx.notify();
                }),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    this.finish_sidebar_resize(cx);
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    this.finish_sidebar_resize(cx);
                }),
            )
            .on_click(cx.listener(|this, event: &ClickEvent, _window, cx| {
                if matches!(event, ClickEvent::Mouse(mouse) if mouse.up.click_count >= 2) {
                    this.preferences.sidebar_width = taovm_application::DEFAULT_SIDEBAR_WIDTH;
                    this.sidebar_drag = None;
                    this.persist_preferences(cx);
                    cx.notify();
                }
            }))
            .child(div().w(px(1.)).h_full().bg(cx.theme().sidebar_border))
    }

    /// Group header with a real collapse state persisted in preferences.
    fn render_group_header(
        &self,
        id: &'static str,
        label: &'static str,
        count: usize,
        collapsed: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        Button::new(format!("group-{id}"))
            .ghost()
            .compact()
            .w_full()
            .aria_expanded(!collapsed)
            .icon(if collapsed {
                IconName::ChevronRight
            } else {
                IconName::ChevronDown
            })
            .child(
                h_flex()
                    .flex_1()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .font_semibold()
                            .text_color(cx.theme().muted_foreground)
                            .child(label),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child(count.to_string()),
                    ),
            )
            .on_click(cx.listener(move |this, _, _window, cx| {
                match id {
                    "favorites" => {
                        this.preferences.favorites_collapsed = !this.preferences.favorites_collapsed
                    }
                    "removed" => {
                        this.preferences.removed_collapsed = !this.preferences.removed_collapsed
                    }
                    _ => this.preferences.machines_collapsed = !this.preferences.machines_collapsed,
                }
                this.persist_preferences(cx);
                cx.notify();
            }))
    }

    /// Render a sidebar row or its inline editor. The group and index keep the drag target local.
    /// Fixed icon and favorite slots give long names one flexible lane.
    fn render_machine_row(
        &self,
        cx: &mut Context<Self>,
        machine: &Machine,
        favorite: bool,
        group: SidebarGroup,
        index: usize,
        group_len: usize,
    ) -> AnyElement {
        let id = machine.id();
        let selected = self.selected == Some(id);
        let install_entry = self.install_entry(id);
        let ubuntu_menu = self.ubuntu_menu_state(id);
        // There is exactly one row per machine now. Do not require the rename
        // state's old group hint to match: F2 chooses a group before the row is
        // rendered, and a stale hint must not make the editor disappear.
        let renaming = self
            .rename
            .as_ref()
            .is_some_and(|rename| rename.machine_id == id);

        if renaming {
            let rename = self.rename.as_ref().expect("checked above");
            let input = rename.input.clone();
            // The group remains part of the editor identity for focus restoration,
            // but is not allowed to hide the sole editor for this machine.
            let editor_id = format!(
                "rename-{}-{}",
                sidebar_group_scope(rename.group),
                id.canonical()
            );
            return div()
                .id(editor_id)
                .w_full()
                .pb(px(4.))
                .child(
                    v_flex()
                        .w_full()
                        .gap_1()
                        .p_1()
                        .rounded(px(8.))
                        .bg(cx.theme().list_active)
                        .border_1()
                        .border_color(cx.theme().list_active_border)
                        .child(Input::new(&input).small().w_full())
                        .when_some(self.rename_error.clone(), |this, error| {
                            this.child(
                                div()
                                    .text_size(px(components::TEXT_CONTROL))
                                    .text_color(cx.theme().danger)
                                    .child(error.message),
                            )
                        }),
                )
                .into_any_element();
        }

        let weak = cx.entity().downgrade();
        let menu_weak = weak.clone();
        // 右键菜单是 raw deferred 层，gpui-kit 不会把它登记成“打开的浮层”；
        // 菜单实体创建时由这份槽位同步补登记，关闭事件到达即释放。
        let menu_slot = self.context_menu.clone();
        let state = machine.state();
        let context_machine = machine.clone();
        // Ubuntu 试用/安装仍不写领域生命周期，Continue+Tools 会写领域 Running；
        // 只在领域尚未反映活动会话时叠加显示，避免重复或把 Continue 称为安装会话。
        let ubuntu_session = self
            .ubuntu_session_indicator(id)
            .filter(|_| !matches!(state, LifecycleState::Running | LifecycleState::Paused));
        let display_state = match ubuntu_session {
            Some(indicator) if indicator.paused => LifecycleState::Paused,
            Some(indicator) if indicator.running => LifecycleState::Running,
            _ => state,
        };
        let status_text: &'static str = match ubuntu_session {
            Some(indicator) if indicator.paused => "已暂停 · Ubuntu 会话",
            Some(_) => "运行中 · Ubuntu 会话",
            None => state.label(),
        };
        let sort = self.preferences.sort;
        // 名称与静态状态用引用计数的 SharedString：每行无需为拖拽 ghost 再复制
        // 一份堆字符串，100 行列表每帧可少掉上百次分配。
        let name: SharedString = machine.name().as_str().into();
        let family = machine.spec().guest.family;
        let meta = machine.spec().guest.arch.label();

        let row = div()
            .id(::gpui::ElementId::Name(
                machine_row_element_id(group, id).into(),
            ))
            .w_full()
            .h(px(45.))
            .px_2()
            .py_1()
            .rounded(cx.theme().radius)
            .bg(if selected {
                cx.theme().sidebar_accent
            } else {
                cx.theme().transparent
            })
            .when(!selected, |this| {
                this.hover(|this| this.bg(cx.theme().list_hover))
            })
            .cursor_default()
            // A row drag reorders the manual order. The payload carries the name so
            // the ghost never has to look the machine up again mid-drag.
            .on_drag(
                SidebarRowDrag {
                    id,
                    name: name.clone(),
                    from: group,
                },
                |drag: &SidebarRowDrag, _offset, _window, cx| {
                    cx.new(|_| SidebarRowGhost {
                        name: drag.name.clone(),
                    })
                },
            )
            .on_drag_move::<SidebarRowDrag>(cx.listener(
                move |this, event: &DragMoveEvent<SidebarRowDrag>, _window, cx| {
                    let position = event.event.position;
                    // 边缘自动滚动先于落点判定：指针在组头或行间缝隙时也应能滚动。
                    this.update_edge_autoscroll(position, cx);
                    // `on_drag_move` 对同类型的每次移动都会回调到所有注册行，并不仅限
                    // 悬停行；不先确认指针真在这一行内，落点会被最后一行覆盖。
                    if !event.bounds.contains(&position) {
                        return;
                    }
                    // 指针在行的下半部分时插到该行之后，这样上下两行之间的缝隙
                    // 也能被命中，落点判断不依赖像素级的精度。
                    let middle = event.bounds.origin.y + event.bounds.size.height / 2.;
                    let after = position.y > middle;
                    this.update_sidebar_drop(
                        SidebarDropTarget {
                            group,
                            index: index + usize::from(after),
                        },
                        cx,
                    );
                },
            ))
            .on_drop::<SidebarRowDrag>(cx.listener(|this, drag: &SidebarRowDrag, _window, cx| {
                this.sidebar_row_dropped(drag.clone(), cx)
            }))
            .on_click(cx.listener(move |this, event: &ClickEvent, window, cx| {
                let double = matches!(event, ClickEvent::Mouse(mouse) if mouse.up.click_count >= 2);
                if this.select_machine(id, window, cx) {
                    this.sidebar_reveal.prefer_full_group(id, group);
                    if sidebar_activation_for_target(SidebarEventTarget::Row, double)
                        == Some(SidebarRowActivation::Open)
                    {
                        // Double-click is the same primary open action as Enter;
                        // inline rename remains available through F2 and the menu.
                        this.open_desktop_id(id, window, cx);
                    }
                }
            }))
            // Right-click opens a menu for this row's captured MachineId; it
            // must not silently change selection or make a dirty A draft become
            // the target of B's lifecycle commands.
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, _, _window, cx| {
                    this.sidebar_reveal.prefer_full_group(id, group);
                    cx.notify();
                }),
            )
            .context_menu(move |menu, _window, cx| {
                let menu = machine_menu(
                    menu,
                    menu_weak.clone(),
                    &context_machine,
                    MachineMenuContext {
                        favorite,
                        sort,
                        state,
                        install_entry,
                        ubuntu: ubuntu_menu,
                    },
                    cx,
                );
                // 菜单项齐了再登记：空菜单不会被绘制，也不会发关闭事件。
                menu_slot.attach(cx.entity().downgrade(), cx);
                menu
            })
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_2()
                    .child(components::guest_tile(family, px(26.), cx))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_0p5()
                            .child(
                                div()
                                    .truncate()
                                    .text_size(px(components::TEXT_CONTROL))
                                    .when(selected, |this| this.font_semibold())
                                    .when(!selected, |this| this.font_medium())
                                    .text_color(cx.theme().foreground)
                                    .child(name),
                            )
                            .child(
                                h_flex()
                                    .min_w_0()
                                    .items_center()
                                    .gap_1()
                                    .child(components::status_dot(components::status_color(
                                        cx,
                                        display_state,
                                    )))
                                    .child(
                                        div()
                                            .min_w_0()
                                            .truncate()
                                            .text_size(px(components::TEXT_CAPTION))
                                            .text_color(cx.theme().muted_foreground)
                                            .child(status_text),
                                    )
                                    .child(
                                        div()
                                            .min_w_0()
                                            .truncate()
                                            .text_size(px(components::TEXT_CAPTION))
                                            .text_color(cx.theme().muted_foreground)
                                            .child(format!("· {meta}")),
                                    ),
                            ),
                    )
                    .child(
                        components::icon_button(
                            favorite_button_element_id(group, id),
                            if favorite {
                                IconName::StarFill
                            } else {
                                IconName::Star
                            },
                            if favorite { "取消收藏" } else { "收藏" },
                            if favorite { "取消收藏" } else { "收藏" },
                        )
                        .small()
                        .selected(favorite)
                        .when(favorite, |this| this.text_color(cx.theme().link))
                        // Nested controls must not select the row, arm its drag,
                        // or turn a rapid second star click into row rename/open.
                        .on_mouse_down(MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        .on_click(cx.listener(
                            move |this, _, _window, cx| {
                                debug_assert_eq!(
                                    sidebar_activation_for_target(
                                        SidebarEventTarget::NestedControl,
                                        false
                                    ),
                                    None
                                );
                                cx.stop_propagation();
                                this.toggle_favorite(id, cx);
                            },
                        )),
                    ),
            );

        // 虚拟列表要求每个可见项高度稳定：插入线用绝对定位画在固定 49px
        // 行槽（45px 行 + 4px 间隔）内，不改变行高，拖动时不触发整表重测。
        // 顶线画在目标行上沿，组末线画在最后一行下沿，语义与旧列表一致。
        let top_line = self.sidebar_drop == Some(SidebarDropTarget { group, index });
        let end_line = index + 1 == group_len
            && self.sidebar_drop
                == Some(SidebarDropTarget {
                    group,
                    index: group_len,
                });
        div()
            .w_full()
            .relative()
            .pb(px(4.))
            .when(top_line, |this| {
                this.child(
                    div()
                        .absolute()
                        .top_0()
                        .left_0()
                        .right_0()
                        .h(px(1.))
                        .bg(cx.theme().ring),
                )
            })
            .when(end_line, |this| {
                this.child(
                    div()
                        .absolute()
                        .top(px(45.))
                        .left_0()
                        .right_0()
                        .h(px(1.))
                        .bg(cx.theme().ring),
                )
            })
            .child(row)
            .into_any_element()
    }

    /// 已移除机器行：不参与主列表选择/拖拽/排序，只提供打开目录、恢复与单独
    /// 确认的永久删除。右键菜单与可见按钮共用同一组用例，避免隐藏入口。
    fn render_removed_row(&self, cx: &mut Context<Self>, machine: &Machine) -> AnyElement {
        let id = machine.id();
        let revision = machine.revision();
        let name = machine.name().as_str().to_owned();
        let family = machine.spec().guest.family;
        let weak = cx.entity().downgrade();
        let menu_weak = weak.clone();
        let menu_machine = machine.clone();
        let menu_slot = self.context_menu.clone();
        let row = div()
            .id(::gpui::ElementId::Name(
                format!("removed-row-{}", id.canonical()).into(),
            ))
            .w_full()
            .min_h(px(45.))
            .px_2()
            .py_1()
            .rounded(cx.theme().radius)
            .bg(cx.theme().transparent)
            .hover(|this| this.bg(cx.theme().list_hover))
            .context_menu(move |menu, _window, cx| {
                let menu = removed_machine_menu(menu, menu_weak.clone(), &menu_machine);
                menu_slot.attach(cx.entity().downgrade(), cx);
                menu
            })
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .gap_2()
                    .child(components::guest_tile(family, px(26.), cx))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_0p5()
                            .child(
                                div()
                                    .truncate()
                                    .text_size(px(components::TEXT_CONTROL))
                                    .font_medium()
                                    .text_color(cx.theme().foreground)
                                    .child(name),
                            )
                            .child(
                                div()
                                    .truncate()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .text_color(cx.theme().muted_foreground)
                                    .child("已移除 · 配置与文件保留"),
                            ),
                    )
                    .child(
                        components::icon_button(
                            format!("removed-open-{}", id.canonical()),
                            IconName::FolderOpen,
                            "打开所在目录",
                            "打开所在目录",
                        )
                        .on_mouse_down(MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        .on_click(cx.listener(
                            move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.open_machine_directory_id(id, window, cx)
                            },
                        )),
                    )
                    .child(
                        components::icon_button(
                            format!("removed-restore-{}", id.canonical()),
                            IconName::Undo2,
                            "恢复到列表",
                            "恢复到虚拟机列表",
                        )
                        .on_mouse_down(MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        .on_click(cx.listener(
                            move |this, _, _window, cx| {
                                cx.stop_propagation();
                                this.restore_machine_from_list(id, revision, cx)
                            },
                        )),
                    )
                    .child(
                        components::icon_button(
                            format!("removed-delete-{}", id.canonical()),
                            IconName::Delete,
                            "永久删除…",
                            "永久删除…",
                        )
                        .on_mouse_down(MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        .on_click(cx.listener(
                            move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.prepare_machine_deletion_flow(id, window, cx)
                            },
                        )),
                    ),
            );
        row.into_any_element()
    }

    /// Empty sidebar state. Search-empty gets its own clear action; a truly empty
    /// library points at the page-level primary action instead of repeating it.
    /// Search-empty gets one clear action. A truly empty library is represented by
    /// the group count and the centered page empty state, not a second title here.
    fn render_sidebar_empty(&self, _query: &str, cx: &mut Context<Self>) -> impl IntoElement {
        v_flex()
            .w_full()
            .p_4()
            .gap_2()
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(cx.theme().muted_foreground)
                    .child("没有匹配的虚拟机"),
            )
            .child(
                Button::new("sidebar-clear-search")
                    .secondary()
                    .small()
                    .label("清除搜索")
                    .on_click(cx.listener(|this, _, window, cx| this.clear_search(window, cx))),
            )
    }
    /// Bottom navigation intentionally contains only Images and Settings. Tasks
    /// live in the conditional titlebar pill and its on-demand dialog.
    fn render_sidebar_footer(&self, cx: &mut Context<Self>) -> impl IntoElement {
        v_flex()
            .w_full()
            .p_2()
            .gap_1()
            .border_t_1()
            .border_color(cx.theme().sidebar_border)
            .child(
                components::navigation_row(
                    "nav-images",
                    IconName::GalleryVerticalEnd,
                    "镜像库",
                    self.page == WorkspacePage::Images,
                    cx,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.set_page(WorkspacePage::Images, window, cx)
                })),
            )
            .child(
                components::navigation_row("nav-settings", IconName::Settings2, "设置", false, cx)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.open_settings(crate::settings::SettingsSection::General, window, cx)
                    })),
            )
    }

    /// Toggle a favorite. No toast: the star and the group count are immediate
    /// feedback, and a notification for every star would be noise.
    pub(super) fn toggle_favorite(&mut self, id: MachineId, cx: &mut Context<Self>) {
        self.preferences.toggle_favorite(id);
        self.persist_preferences(cx);
        cx.notify();
    }

    /// Change the visible ordering and persist it. Manual ordering keeps the
    /// last user sequence; the other modes derive from the machine record.
    fn set_sort(&mut self, sort: MachineSort, cx: &mut Context<Self>) {
        self.preferences.sort = sort;
        self.persist_preferences(cx);
        cx.notify();
    }

    /// 记录新的拖拽落点。指针每次移动都会回调，只有落点真正变化时才请求重绘，
    /// 否则 60Hz 的拖动会把整列行重新布局；虚拟列表只在拖动经过可见行时重绘，
    /// 插入线作为行槽内绝对定位元素不改变已测量行高。
    fn update_sidebar_drop(&mut self, target: SidebarDropTarget, cx: &mut Context<Self>) {
        if self.sidebar_drop != Some(target) {
            self.sidebar_drop = Some(target);
            cx.notify();
        }
    }

    /// 完成一次行拖放。落点缺失（拖到窗口外松手）时什么都不做，
    /// 不能把“取消拖拽”当成“移到末尾”。
    fn sidebar_row_dropped(&mut self, drag: SidebarRowDrag, cx: &mut Context<Self>) {
        // 放下即停滚：否则视口会在已经结束的拖拽上继续移动。
        self.stop_edge_autoscroll();
        let Some(target) = self.sidebar_drop.take() else {
            return;
        };
        cx.notify();
        self.apply_sidebar_drop(drag, target, cx);
    }

    /// 拖到列表上下边缘时滚动视口。
    ///
    /// 虚拟列表没有外部 `ScrollHandle`：直接读取 `ListState` 最后一次布局的
    /// 视口边界判定上/下 28px 区域，不依赖行坐标，组头、行间缝隙或底部空白都
    /// 能触发；滚动本身通过 `scroll_by` 写回同一份列表滚动锚点。
    pub(super) fn update_edge_autoscroll(
        &mut self,
        pointer: ::gpui::Point<Pixels>,
        cx: &mut Context<Self>,
    ) {
        if !cx.has_active_drag() {
            self.stop_edge_autoscroll();
            return;
        }
        let bounds = self.sidebar_list.viewport_bounds();
        let edge = px(28.);
        let direction = if bounds.size.height <= px(0.) {
            None
        } else if pointer.y < bounds.origin.y + edge {
            Some(-1)
        } else if pointer.y > bounds.bottom() - edge {
            Some(1)
        } else {
            None
        };
        match direction {
            Some(direction) => {
                if self.edge_scroll_direction != Some(direction) {
                    self.start_edge_autoscroll(direction, cx);
                }
            }
            None => self.stop_edge_autoscroll(),
        }
    }

    /// 启动一个 32ms 的边缘滚动任务。
    ///
    /// 任务每拍自带三重安全停止：代次不符（已停止/换方向）、拖拽已结束、或偏移
    /// 已达边界。任务因此不会在拖拽结束后继续存在，也不会在边界上空转。
    fn start_edge_autoscroll(&mut self, direction: i32, cx: &mut Context<Self>) {
        self.edge_scroll_generation = self.edge_scroll_generation.wrapping_add(1);
        let generation = self.edge_scroll_generation;
        self.edge_scroll_direction = Some(direction);
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(std::time::Duration::from_millis(32))
                    .await;
                let keep = this.update(cx, |this, cx| {
                    if this.edge_scroll_generation != generation || !cx.has_active_drag() {
                        return false;
                    }
                    let current = this.sidebar_list.scroll_px_offset_for_scrollbar().y;
                    let max = this.sidebar_list.max_offset_for_scrollbar().y;
                    // 偏移向下更负；边界或不可滚动时返回 None，任务立即结束。
                    let Some(next_y) = crate::model::edge_scroll_next(
                        current.as_f32(),
                        max.as_f32(),
                        direction,
                        14.,
                    ) else {
                        // 已到边：清掉方向并推进代次，下一拍不会再进来。
                        this.edge_scroll_direction = None;
                        this.edge_scroll_generation = this.edge_scroll_generation.wrapping_add(1);
                        return false;
                    };
                    // `scroll_by` 的正方向向下：旧偏移与下一拍的差即本次滚动像素。
                    this.sidebar_list.scroll_by(px(current.as_f32() - next_y));
                    cx.notify();
                    true
                });
                if !matches!(keep, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }

    /// 停止边缘滚动。只在实际有方向时推进代次，避免每次鼠标移动都递增。
    pub(super) fn stop_edge_autoscroll(&mut self) {
        if self.edge_scroll_direction.take().is_some() {
            self.edge_scroll_generation = self.edge_scroll_generation.wrapping_add(1);
        }
    }

    /// 把一次拖放写入手动顺序并持久化。
    ///
    /// 任意排序方式下都允许拖动，拖完自动切到“手动”：否则列表顺序不变，
    /// 用户会以为拖动失败。落点按当前可见（搜索/收藏过滤后）的顺序解释，
    /// 被隐藏的机器保持原有相对位置。“拖到收藏组即收藏”与“从收藏组拖回主
    /// 列表即取消收藏”只在这里实现，收藏本身仍是视图状态，不改机器记录。
    fn apply_sidebar_drop(
        &mut self,
        drag: SidebarRowDrag,
        target: SidebarDropTarget,
        cx: &mut Context<Self>,
    ) {
        let query = self.query(cx);
        let ordered = sidebar_visible_projection(&self.machines, &query, &self.preferences);
        let visible: Vec<MachineId> = ordered.iter().map(|machine| machine.id()).collect();
        let group_ids: Vec<MachineId> = match target.group {
            SidebarGroup::Favorites => ordered
                .iter()
                .filter(|machine| self.preferences.is_favorite(machine.id()))
                .map(|machine| machine.id())
                .collect(),
            SidebarGroup::Machines => ordered
                .iter()
                .filter(|machine| !self.preferences.is_favorite(machine.id()))
                .map(|machine| machine.id())
                .collect(),
        };
        // 落点下标换算成完整可见顺序里的插入位置：组内第 N 行之前；
        // 越过组末尾时放在该组最后一项之后，而不是整份列表末尾——
        // 收藏组末尾拖进去应该落在最后一个收藏旁边。
        let insert_before = match group_ids.get(target.index) {
            Some(anchor) => visible
                .iter()
                .position(|id| id == anchor)
                .unwrap_or(visible.len()),
            None => group_ids
                .last()
                .and_then(|last| visible.iter().position(|id| id == last))
                .map(|position| position + 1)
                .unwrap_or(visible.len()),
        };
        let switched = self.preferences.sort != MachineSort::Manual;
        let was_favorite = self.preferences.is_favorite(drag.id);
        // Reordering and favorite mutation are independent outcomes. In
        // particular, crossing the favorites boundary can produce no order
        // delta while still requiring the star change to be committed.
        let Some(resolution) = resolve_sidebar_drop(
            &self.preferences.manual_order,
            &visible,
            drag.id,
            insert_before,
            target,
            drag.from,
            was_favorite,
        ) else {
            return;
        };
        let order_changed = resolution.order.is_some();
        let favorite = resolution.favorite;
        // A favorite-only drop must not rewrite the user's sort mode or
        // materialize a new manual order just to persist the star bit.
        if let Some(order) = resolution.order {
            self.preferences.manual_order = order;
            self.preferences.sort = MachineSort::Manual;
        }
        if was_favorite != favorite {
            self.preferences.favorites.retain(|id| *id != drag.id);
            if favorite {
                self.preferences.favorites.push(drag.id);
            }
        }
        self.persist_preferences(cx);
        cx.notify();
        if was_favorite != favorite {
            self.show_toast(
                match (favorite, order_changed) {
                    (true, true) => "已加入收藏并更新手动顺序",
                    (false, true) => "已取消收藏并更新手动顺序",
                    (true, false) => "已加入收藏",
                    (false, false) => "已取消收藏",
                },
                ToastKind::Success,
                cx,
            );
        } else if switched && order_changed {
            self.show_toast("已切换为手动排序", ToastKind::Info, cx);
        }
    }

    /// 用键盘或右键菜单移动一台机器。
    ///
    /// 与拖放共用同一套投射规则：按可见顺序找新邻居，隐藏机器保持相对位置，
    /// 并自动切到手动排序。这样 Alt+↑/↓ 在没有手动顺序的首次使用中也有真实
    /// 的前后邻居，而不是按名称跳到最后一行。
    fn move_machine_manual(&mut self, id: MachineId, delta: isize, cx: &mut Context<Self>) {
        let query = self.query(cx);
        let ordered = sidebar_visible_projection(&self.machines, &query, &self.preferences);
        let visible: Vec<MachineId> = ordered.iter().map(|machine| machine.id()).collect();
        let Some(insert_at) = crate::model::move_insertion(&visible, id, delta) else {
            return;
        };
        let Some(order) =
            crate::model::reorder_for_drop(&self.preferences.manual_order, &visible, id, insert_at)
        else {
            return;
        };
        let switched = self.preferences.sort != MachineSort::Manual;
        self.preferences.manual_order = order;
        self.preferences.sort = MachineSort::Manual;
        self.persist_preferences(cx);
        cx.notify();
        if switched {
            self.show_toast("已切换为手动排序", ToastKind::Info, cx);
        }
    }

    /// Alt+↑/↓：列表获得焦点时的无鼠标排序替代，避免必须用指针拖拽。
    pub(super) fn move_selected_manual(&mut self, delta: isize, cx: &mut Context<Self>) {
        if let Some(id) = self.selected {
            self.move_machine_manual(id, delta, cx);
        }
    }

    /// Select and open the config tab for a row from a menu.
    pub(super) fn on_edit_config(
        &mut self,
        id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.select_machine_for_destination(
            id,
            WorkspacePage::Machines,
            DetailTab::Config,
            window,
            cx,
        ) {
            return;
        }
        self.set_page(WorkspacePage::Machines, window, cx);
        self.set_tab(DetailTab::Config, window, cx);
    }

    /// Start a row by its captured id without requiring selection first.
    fn start_machine_id(&mut self, id: MachineId, _window: &mut Window, cx: &mut Context<Self>) {
        self.start_machine_for(id, cx);
    }

    /// 刷新指定行的权威状态；菜单里的“刷新状态”不需要先选中，
    /// 也不会在另一台机器有脏草稿时改投给当前选中项。
    fn observe_machine_id(&mut self, id: MachineId, _window: &mut Window, cx: &mut Context<Self>) {
        self.observe_machine_for(id, cx);
    }

    /// Select a row and begin inline rename.
    fn begin_rename_id(&mut self, id: MachineId, window: &mut Window, cx: &mut Context<Self>) {
        if !self.select_machine(id, window, cx) {
            return;
        }
        self.begin_rename(window, cx);
    }

    /// Keep the row visible when a menu action targets it.
    fn edit_machine_from_menu(
        &mut self,
        id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.on_edit_config(id, window, cx);
    }

    /// 从右键菜单打开指定机器的快照页。需要导航时先通过选择守卫；若另一台
    /// 机器有脏草稿，先显示保存/放弃/继续编辑确认，绝不能把快照动作落到当前选中机器上。
    pub(super) fn open_snapshots_for(
        &mut self,
        machine_id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.select_machine_for_destination(
            machine_id,
            WorkspacePage::Machines,
            DetailTab::Snapshots,
            window,
            cx,
        ) {
            return;
        }
        self.set_page(WorkspacePage::Machines, window, cx);
        self.set_tab(DetailTab::Snapshots, window, cx);
    }
}

/// 已移除机器行的右键菜单：与可见按钮使用同一组动作，打开目录不要求先恢复。
fn removed_machine_menu(
    menu: PopupMenu,
    weak: ::gpui::WeakEntity<Workbench>,
    machine: &Machine,
) -> PopupMenu {
    let id = machine.id();
    let revision = machine.revision();
    let open_weak = weak.clone();
    let restore_weak = weak.clone();
    let delete_weak = weak;
    menu.item(
        PopupMenuItem::new("打开所在目录").on_click(move |_, window, cx| {
            let _ = open_weak.update(cx, |this, cx| {
                this.open_machine_directory_id(id, window, cx)
            });
        }),
    )
    .item(
        PopupMenuItem::new("恢复到列表").on_click(move |_, _window, cx| {
            let _ = restore_weak.update(cx, |this, cx| {
                this.restore_machine_from_list(id, revision, cx)
            });
        }),
    )
    .separator()
    .item(
        PopupMenuItem::new("永久删除…").on_click(move |_, window, cx| {
            let _ = delete_weak.update(cx, |this, cx| {
                this.prepare_machine_deletion_flow(id, window, cx)
            });
        }),
    )
}

/// Management actions are grouped at the end of the menu. Unavailable
/// destructive actions are omitted rather than filling the menu with disabled
/// explanations; the backend still performs the authoritative safety check.
fn append_management_items(
    menu: PopupMenu,
    weak: ::gpui::WeakEntity<Workbench>,
    machine: &Machine,
    console_active: bool,
) -> PopupMenu {
    let id = machine.id();
    let revision = machine.revision();
    let open_weak = weak.clone();
    let menu = menu.item(
        PopupMenuItem::new("打开所在目录").on_click(move |_, window, cx| {
            let _ = open_weak.update(cx, |this, cx| {
                this.open_machine_directory_id(id, window, cx)
            });
        }),
    );
    if crate::model::list_management_unavailable_reason(machine, console_active).is_some() {
        return menu;
    }
    let remove_weak = weak.clone();
    let delete_weak = weak;
    menu.separator()
        .item(
            PopupMenuItem::new("从列表移除").on_click(move |_, _window, cx| {
                let _ = remove_weak.update(cx, |this, cx| {
                    this.remove_machine_from_list(id, revision, cx)
                });
            }),
        )
        .item(
            PopupMenuItem::new("删除虚拟机…").on_click(move |_, window, cx| {
                let _ = delete_weak.update(cx, |this, cx| {
                    this.prepare_machine_deletion_flow(id, window, cx)
                });
            }),
        )
}

/// Sort menu for the sidebar. Changing the mode is a view preference, not a
/// machine edit, so it is kept out of the context menu.
fn sort_menu(
    menu: PopupMenu,
    weak: gpui::WeakEntity<Workbench>,
    current: MachineSort,
) -> PopupMenu {
    let mut menu = menu;
    for sort in MachineSort::ALL {
        let weak = weak.clone();
        menu = menu.item(
            PopupMenuItem::new(sort.label())
                .checked(current == sort)
                .on_click(move |_, _window, cx| {
                    let _ = weak.update(cx, |this, cx| this.set_sort(sort, cx));
                }),
        );
    }
    menu
}

/// Shared machine menu for right-click and the header "more" button.
pub(super) struct MachineMenuContext {
    pub favorite: bool,
    pub sort: MachineSort,
    pub state: LifecycleState,
    /// 持久化阶段对应的导航入口，供菜单与页头共用。
    pub install_entry: Option<&'static str>,
    /// Ubuntu 机器的入口事实；其它家族为 None。
    pub ubuntu: Option<super::ubuntu::UbuntuMenuState>,
}

/// Build both menus from the desktop entry at open time, using the machine ID captured by the row.
pub(super) fn machine_menu(
    menu: PopupMenu,
    weak: ::gpui::WeakEntity<Workbench>,
    machine: &Machine,
    context: MachineMenuContext,
    cx: &App,
) -> PopupMenu {
    let MachineMenuContext {
        favorite,
        sort,
        state,
        install_entry,
        ubuntu,
    } = context;
    let id = machine.id();
    let chain = super::installation_chain_for(machine.spec().guest.family);
    let macos_installation = matches!(chain, Some(super::InstallChain::Macos));
    let ubuntu_installation = matches!(chain, Some(super::InstallChain::Ubuntu));
    let desktop = weak.upgrade().map_or(Err("虚拟机不在列表中"), |workbench| {
        let workbench = workbench.read(cx);
        workbench
            .machines
            .iter()
            .find(|machine| machine.id() == id)
            .ok_or("虚拟机不在列表中")
            .and_then(|machine| workbench.desktop_entry(machine))
    });
    let desktop_available = desktop.is_ok();
    let mut menu = menu;
    // Open/Power: only applicable actions, always targeted by the captured id.
    if desktop_available {
        let open_weak = weak.clone();
        let label = if ubuntu_installation {
            "打开控制台"
        } else {
            "打开桌面"
        };
        menu = menu.item(PopupMenuItem::new(label).on_click(move |_, window, cx| {
            let _ = open_weak.update(cx, |this, cx| this.open_desktop_id(id, window, cx));
        }));
    }
    if ubuntu_installation {
        return ubuntu_machine_menu(menu, weak, machine, favorite, sort, ubuntu);
    }
    let can_start = macos_installation && state.is_settled() && machine.runtime().is_some();
    let install_entry = install_entry.filter(|_| macos_installation && state.is_settled());
    let running = state == LifecycleState::Running;
    let paused = state == LifecycleState::Paused;
    let can_control = machine
        .capabilities()
        .is_available(taovm_domain::CapabilityId::MachinePause);
    let can_stop = machine
        .capabilities()
        .is_available(taovm_domain::CapabilityId::MachineStop);
    if let Some(label) = install_entry {
        let action_weak = weak.clone();
        menu = menu.item(PopupMenuItem::new(label).on_click(move |_, window, cx| {
            let _ = action_weak.update(cx, |this, cx| this.guide_to_install(id, window, cx));
        }));
    } else if can_start {
        let action_weak = weak.clone();
        menu = menu.item(PopupMenuItem::new("启动").on_click(move |_, window, cx| {
            let _ = action_weak.update(cx, |this, cx| this.start_machine_id(id, window, cx));
        }));
    }
    if running && can_control {
        let action_weak = weak.clone();
        menu = menu.item(PopupMenuItem::new("暂停").on_click(move |_, _window, cx| {
            let _ = action_weak.update(cx, |this, cx| {
                this.run_lifecycle_for(id, LifecycleAction::Pause, cx)
            });
        }));
    } else if paused && can_control {
        let action_weak = weak.clone();
        menu = menu.item(PopupMenuItem::new("继续").on_click(move |_, _window, cx| {
            let _ = action_weak.update(cx, |this, cx| {
                this.run_lifecycle_for(id, LifecycleAction::Resume, cx)
            });
        }));
    }
    if running && can_control {
        let action_weak = weak.clone();
        menu = menu.item(PopupMenuItem::new("重启").on_click(move |_, _window, cx| {
            let _ = action_weak.update(cx, |this, cx| {
                this.run_lifecycle_for(id, LifecycleAction::Restart, cx)
            });
        }));
    }
    if (running || paused) && can_stop {
        let action_weak = weak.clone();
        menu = menu.item(
            PopupMenuItem::new("正常关机").on_click(move |_, _window, cx| {
                let _ = action_weak.update(cx, |this, cx| {
                    this.run_lifecycle_for(id, LifecycleAction::Stop, cx)
                });
            }),
        );
    }
    let observe_weak = weak.clone();
    menu = menu.item(
        PopupMenuItem::new("刷新状态").on_click(move |_, window, cx| {
            let _ = observe_weak.update(cx, |this, cx| this.observe_machine_id(id, window, cx));
        }),
    );
    if state.is_intent() {
        let action_weak = weak.clone();
        menu = menu.item(
            PopupMenuItem::new("恢复状态…").on_click(move |_, window, cx| {
                let _ = action_weak.update(cx, |this, cx| this.recover_machine_id(id, window, cx));
            }),
        );
    }
    if state.needs_observation() || state == LifecycleState::Starting {
        let action_weak = weak.clone();
        menu = menu.item(
            PopupMenuItem::new("放弃未确认运行…").on_click(move |_, window, cx| {
                let _ =
                    action_weak.update(cx, |this, cx| this.abandon_unconfirmed_for(id, window, cx));
            }),
        );
    }
    menu = menu.separator();
    let edit_weak = weak.clone();
    menu = menu.item(
        PopupMenuItem::new("编辑配置").on_click(move |_, window, cx| {
            let _ = edit_weak.update(cx, |this, cx| this.edit_machine_from_menu(id, window, cx));
        }),
    );
    let snapshot_weak = weak.clone();
    menu = menu.item(
        PopupMenuItem::new("创建快照…").on_click(move |_, window, cx| {
            let _ = snapshot_weak.update(cx, |this, cx| this.open_snapshots_for(id, window, cx));
        }),
    );
    let rename_weak = weak.clone();
    menu = menu.item(PopupMenuItem::new("重命名").on_click(move |_, window, cx| {
        let _ = rename_weak.update(cx, |this, cx| this.begin_rename_id(id, window, cx));
    }));
    let favorite_weak = weak.clone();
    menu = menu.item(
        PopupMenuItem::new(if favorite { "取消收藏" } else { "收藏" }).on_click(
            move |_, _window, cx| {
                let _ = favorite_weak.update(cx, |this, cx| this.toggle_favorite(id, cx));
            },
        ),
    );
    let up_weak = weak.clone();
    let down_weak = weak.clone();
    let suffix = if sort == MachineSort::Manual {
        ""
    } else {
        "，将切换为手动"
    };
    menu = menu
        .item(
            PopupMenuItem::new(format!(
                "上移（{}{suffix}）",
                shortcuts::MOVE_MACHINE_UP_LABEL
            ))
            .on_click(move |_, _window, cx| {
                let _ = up_weak.update(cx, |this, cx| this.move_machine_manual(id, -1, cx));
            }),
        )
        .item(
            PopupMenuItem::new(format!(
                "下移（{}{suffix}）",
                shortcuts::MOVE_MACHINE_DOWN_LABEL
            ))
            .on_click(move |_, _window, cx| {
                let _ = down_weak.update(cx, |this, cx| this.move_machine_manual(id, 1, cx));
            }),
        );
    let activity_weak = weak.clone();
    menu = menu
        .separator()
        .item(
            PopupMenuItem::new("查看活动与日志").on_click(move |_, window, cx| {
                let _ = activity_weak.update(cx, |this, cx| {
                    this.open_activity_for_machine(id, window, cx)
                });
            }),
        );
    append_management_items(menu, weak, machine, desktop_available)
}

/// Ubuntu 机器的右键/更多菜单。只显示当前会话真正支持的动作。
fn ubuntu_machine_menu(
    menu: PopupMenu,
    weak: ::gpui::WeakEntity<Workbench>,
    machine: &Machine,
    favorite: bool,
    sort: MachineSort,
    ubuntu: Option<super::ubuntu::UbuntuMenuState>,
) -> PopupMenu {
    let state = ubuntu.unwrap_or(super::ubuntu::UbuntuMenuState {
        entry: None,
        active: false,
        paused: false,
        can_trial: false,
        can_install: false,
        can_continue: false,
        needs_attention: false,
        session: None,
    });
    let id = machine.id();
    let revision = machine.revision();
    let active = state.active;
    let session = state.session.unwrap_or(0);
    let mut menu = menu;
    if let Some(entry) = state.entry {
        for action in super::ubuntu::ubuntu_actions(entry) {
            match action {
                super::ubuntu::UbuntuAction::BootFromDisk if state.can_continue && !active => {
                    let action_weak = weak.clone();
                    menu = menu.item(PopupMenuItem::new("从系统盘启动").on_click(
                        move |_, window, cx| {
                            let _ = action_weak.update(cx, |this, cx| {
                                this.confirm_ubuntu_continue(id, revision, window, cx)
                            });
                        },
                    ));
                }
                super::ubuntu::UbuntuAction::Install if state.can_install && !active => {
                    let action_weak = weak.clone();
                    menu = menu.item(PopupMenuItem::new("安装 Ubuntu…").on_click(
                        move |_, window, cx| {
                            let _ = action_weak
                                .update(cx, |this, cx| this.guide_to_ubuntu_card(id, window, cx));
                        },
                    ));
                }
                super::ubuntu::UbuntuAction::Trial if state.can_trial && !active => {
                    let action_weak = weak.clone();
                    menu = menu.item(PopupMenuItem::new("只读试用（无磁盘、无网络）").on_click(
                        move |_, window, cx| {
                            let _ = action_weak.update(cx, |this, cx| {
                                this.select_and_start_ubuntu(id, UbuntuMode::Trial, window, cx)
                            });
                        },
                    ));
                }
                _ => {}
            }
        }
    } else {
        let action_weak = weak.clone();
        menu = menu.item(PopupMenuItem::new("在概览中查看 Ubuntu 操作").on_click(
            move |_, window, cx| {
                let _ =
                    action_weak.update(cx, |this, cx| this.guide_to_ubuntu_card(id, window, cx));
            },
        ));
    }
    if active && session != 0 {
        let action_weak = weak.clone();
        menu = menu.item(
            PopupMenuItem::new("停止 Ubuntu 会话").on_click(move |_, window, cx| {
                let _ = action_weak.update(cx, |this, cx| {
                    this.select_and_stop_ubuntu(id, session, window, cx)
                });
            }),
        );
    }
    let refresh_weak = weak.clone();
    menu = menu.item(
        PopupMenuItem::new("刷新状态").on_click(move |_, window, cx| {
            let _ = refresh_weak.update(cx, |this, cx| this.refresh_ubuntu_for(id, window, cx));
        }),
    );
    menu = menu.separator();
    let edit_weak = weak.clone();
    menu = menu.item(
        PopupMenuItem::new("编辑配置").on_click(move |_, window, cx| {
            let _ = edit_weak.update(cx, |this, cx| this.edit_machine_from_menu(id, window, cx));
        }),
    );
    let rename_weak = weak.clone();
    menu = menu.item(PopupMenuItem::new("重命名").on_click(move |_, window, cx| {
        let _ = rename_weak.update(cx, |this, cx| this.begin_rename_id(id, window, cx));
    }));
    let favorite_weak = weak.clone();
    menu = menu.item(
        PopupMenuItem::new(if favorite { "取消收藏" } else { "收藏" }).on_click(
            move |_, _window, cx| {
                let _ = favorite_weak.update(cx, |this, cx| this.toggle_favorite(id, cx));
            },
        ),
    );
    let up_weak = weak.clone();
    let down_weak = weak.clone();
    let suffix = if sort == MachineSort::Manual {
        ""
    } else {
        "，将切换为手动"
    };
    menu = menu
        .item(
            PopupMenuItem::new(format!(
                "上移（{}{suffix}）",
                shortcuts::MOVE_MACHINE_UP_LABEL
            ))
            .on_click(move |_, _window, cx| {
                let _ = up_weak.update(cx, |this, cx| this.move_machine_manual(id, -1, cx));
            }),
        )
        .item(
            PopupMenuItem::new(format!(
                "下移（{}{suffix}）",
                shortcuts::MOVE_MACHINE_DOWN_LABEL
            ))
            .on_click(move |_, _window, cx| {
                let _ = down_weak.update(cx, |this, cx| this.move_machine_manual(id, 1, cx));
            }),
        );
    let activity_weak = weak.clone();
    menu = menu
        .separator()
        .item(
            PopupMenuItem::new("查看活动与日志").on_click(move |_, window, cx| {
                let _ = activity_weak.update(cx, |this, cx| {
                    this.open_activity_for_machine(id, window, cx)
                });
            }),
        );
    append_management_items(menu, weak, machine, active)
}

#[cfg(test)]
mod tests {
    use super::{
        SidebarDropTarget, SidebarEventTarget, SidebarHeader, SidebarRevealQueue, SidebarRow,
        SidebarRowActivation, build_sidebar_rows, favorite_button_element_id,
        machine_row_element_id, minimal_sidebar_scroll_delta, preferred_sidebar_reveal_index,
        resolve_sidebar_drop, restored_sidebar_anchor, should_persist_sidebar_resize,
        sidebar_activation_for_target, sidebar_projection, sidebar_row_activation,
        sidebar_visible_projection, unmeasured_sidebar_reveal_anchor_index,
    };
    use crate::model::SidebarGroup;
    use ::gpui::{Bounds, ListAlignment, ListOffset, ListState, point, px, size};
    use taovm_application::WorkbenchPreferences;
    use taovm_domain::{
        GuestArch, GuestFamily, GuestProfile, HostPlatform, Machine, MachineId, MachineName,
        MachineSpec, Timestamp,
    };

    /// 构造不触碰文件系统的合成机器，用于虚拟列表行模型和分组顺序回归。
    fn test_machine(name: &str, family: GuestFamily, seed: i64) -> Machine {
        let arch = if family == GuestFamily::Macos {
            GuestArch::Aarch64
        } else {
            GuestArch::X86_64
        };
        Machine::create(
            MachineId::new_v4(),
            MachineSpec::new(
                MachineName::parse(name).unwrap(),
                GuestProfile::new(family, arch),
            ),
            HostPlatform::WindowsX64,
            Timestamp::from_millis(seed),
        )
        .unwrap()
    }

    /// 虚拟行模型必须保持收藏置顶且每机一行、分组折叠、搜索空态与已移除分组；
    /// 选中变化不参与行模型，因此同步时不会重置滚动位置。
    #[test]
    fn virtual_rows_preserve_groups_collapse_search_and_removed() {
        let linux = test_machine("Alpha Linux", GuestFamily::Linux, 10);
        let windows = test_machine("Beta Windows", GuestFamily::Windows, 20);
        let mut removed = test_machine("Gamma Removed", GuestFamily::Linux, 30);
        removed
            .remove_from_list(Timestamp::from_millis(40))
            .unwrap();
        let machines = vec![linux.clone(), windows.clone()];
        let removed_machines = vec![removed.clone()];

        let preferences = WorkbenchPreferences {
            favorites: vec![windows.id()],
            ..Default::default()
        };
        let rows = build_sidebar_rows(&machines, &removed_machines, "", &preferences);
        assert!(matches!(
            rows[0],
            SidebarRow::Header {
                header: SidebarHeader::Favorites,
                count: 1,
                collapsed: false
            }
        ));
        assert!(matches!(
            rows[1],
            SidebarRow::Machine {
                group: SidebarGroup::Favorites,
                index: 0,
                group_len: 1,
                id,
                favorite: true
            } if id == windows.id()
        ));
        assert!(matches!(
            rows[2],
            SidebarRow::Header {
                header: SidebarHeader::Machines,
                count: 1,
                collapsed: false
            }
        ));
        assert_eq!(rows.len(), 6);
        assert!(matches!(
            rows[3],
            SidebarRow::Machine {
                group: SidebarGroup::Machines,
                index: 0,
                favorite: false,
                id,
                ..
            } if id == linux.id()
        ));
        assert!(matches!(
            rows[4],
            SidebarRow::Header {
                header: SidebarHeader::Removed,
                count: 1,
                collapsed: false
            }
        ));
        assert!(matches!(rows[5], SidebarRow::Removed { id } if id == removed.id()));
        let machine_rows: Vec<MachineId> = rows
            .iter()
            .filter_map(|row| match row {
                SidebarRow::Machine { id, .. } => Some(*id),
                _ => None,
            })
            .collect();
        assert_eq!(machine_rows, vec![windows.id(), linux.id()]);

        let collapsed_preferences = WorkbenchPreferences {
            favorites: vec![windows.id()],
            favorites_collapsed: true,
            machines_collapsed: true,
            removed_collapsed: true,
            ..Default::default()
        };
        let collapsed =
            build_sidebar_rows(&machines, &removed_machines, "", &collapsed_preferences);
        assert_eq!(collapsed.len(), 3);
        assert!(collapsed.iter().all(|row| matches!(
            row,
            SidebarRow::Header {
                collapsed: true,
                ..
            }
        )));

        let no_favorites = WorkbenchPreferences::default();
        let filtered = build_sidebar_rows(&machines, &removed_machines, "linux", &no_favorites);
        assert!(matches!(
            filtered[0],
            SidebarRow::Header {
                header: SidebarHeader::Machines,
                count: 1,
                ..
            }
        ));
        assert!(matches!(
            filtered[1],
            SidebarRow::Machine { id, .. } if id == linux.id()
        ));

        let empty = build_sidebar_rows(
            &machines,
            &removed_machines,
            "no-such-machine",
            &no_favorites,
        );
        assert!(matches!(empty.last(), Some(SidebarRow::SearchEmpty)));
        assert_eq!(
            empty
                .iter()
                .filter(|row| matches!(row, SidebarRow::SearchEmpty))
                .count(),
            1
        );
    }

    /// 100 台合成配置只生成一台一条的轻量行模型：分组标题 + 100 行，
    /// 收藏只复制标记不把 Machine 元素复制到不可见项；折叠/搜索计数仍准确。
    #[test]
    fn hundred_machines_keep_row_model_linear() {
        let machines: Vec<Machine> = (0..100)
            .map(|index| test_machine(&format!("Node {index:03}"), GuestFamily::Linux, index))
            .collect();
        let preferences = WorkbenchPreferences::default();
        let rows = build_sidebar_rows(&machines, &[], "", &preferences);
        assert_eq!(rows.len(), 101);
        assert!(matches!(
            rows[0],
            SidebarRow::Header {
                header: SidebarHeader::Machines,
                count: 100,
                ..
            }
        ));
        assert!(matches!(
            rows[1],
            SidebarRow::Machine {
                index: 0,
                group_len: 100,
                ..
            }
        ));
        assert!(matches!(
            rows[100],
            SidebarRow::Machine {
                index: 99,
                group_len: 100,
                ..
            }
        ));
        let favorites: Vec<MachineId> = machines.iter().step_by(2).map(Machine::id).collect();
        let preferences = WorkbenchPreferences {
            favorites,
            ..Default::default()
        };
        let rows = build_sidebar_rows(&machines, &[], "", &preferences);
        assert_eq!(rows.len(), 102);
        assert_eq!(
            rows.iter()
                .filter(|row| matches!(row, SidebarRow::Machine { favorite: true, .. }))
                .count(),
            50
        );
        let ids: std::collections::HashSet<MachineId> = rows
            .iter()
            .filter_map(|row| match row {
                SidebarRow::Machine { id, .. } => Some(*id),
                _ => None,
            })
            .collect();
        assert_eq!(ids.len(), 100, "each VM must have exactly one row");
    }

    /// Row and star element ids remain group-scoped and stable even though
    /// there is no longer a duplicate favorite copy.
    #[test]
    fn favorite_rows_have_stable_scoped_element_ids() {
        let machine = test_machine("Shared", GuestFamily::Linux, 10);
        let id = machine.id();
        assert_ne!(
            machine_row_element_id(SidebarGroup::Favorites, id),
            machine_row_element_id(SidebarGroup::Machines, id)
        );
        assert_ne!(
            favorite_button_element_id(SidebarGroup::Favorites, id),
            favorite_button_element_id(SidebarGroup::Machines, id)
        );
        assert!(machine_row_element_id(SidebarGroup::Favorites, id).contains("favorites"));
        assert!(favorite_button_element_id(SidebarGroup::Machines, id).contains("machines"));
    }

    /// 远端滚入使用唯一投影行，并可直接用目标行下标设置锚点；不依赖未测量
    /// 行的汇总高度（宽度变化/首次布局清空 size_hint 后仍有效）。
    #[test]
    fn remote_reveal_target_uses_stable_row_index() {
        let machines: Vec<Machine> = (0..100)
            .map(|index| test_machine(&format!("Node {index:03}"), GuestFamily::Linux, index))
            .collect();
        let target = machines[98].id();
        let preferences = WorkbenchPreferences {
            favorites: vec![target],
            ..Default::default()
        };
        let rows = build_sidebar_rows(&machines, &[], "", &preferences);
        let preferred = preferred_sidebar_reveal_index(&rows, target, None).unwrap();
        assert!(matches!(
            rows[preferred],
            SidebarRow::Machine {
                group: SidebarGroup::Favorites,
                ..
            }
        ));
        let favorite_copy =
            preferred_sidebar_reveal_index(&rows, target, Some(SidebarGroup::Favorites)).unwrap();
        assert!(matches!(
            rows[favorite_copy],
            SidebarRow::Machine {
                group: SidebarGroup::Favorites,
                ..
            }
        ));
        assert_eq!(favorite_copy, preferred, "there is only one target row");
        let state = ListState::new(rows.len(), ListAlignment::Top, px(96.));
        state.scroll_to(ListOffset {
            item_ix: preferred,
            offset_in_item: px(0.),
        });
        assert_eq!(state.logical_scroll_top().item_ix, preferred);
    }

    /// 邻近/部分可见行只计算补齐到视口边界的像素距离，不强制置顶；
    /// 完全可见返回 None，视口上方部分露出返回负距离、下方返回正距离。
    #[test]
    fn minimal_scroll_only_reveals_partial_rows() {
        let viewport = Bounds::new(point(px(0.), px(100.)), size(px(200.), px(300.)));
        let fully_visible = Bounds::new(point(px(8.), px(180.)), size(px(184.), px(49.)));
        assert_eq!(minimal_sidebar_scroll_delta(viewport, fully_visible), None);
        let peeking_bottom = Bounds::new(point(px(8.), px(371.)), size(px(184.), px(49.)));
        assert_eq!(
            minimal_sidebar_scroll_delta(viewport, peeking_bottom),
            Some(px(20.))
        );
        let peeking_top = Bounds::new(point(px(8.), px(80.)), size(px(184.), px(49.)));
        assert_eq!(
            minimal_sidebar_scroll_delta(viewport, peeking_top),
            Some(px(-20.))
        );
    }

    /// 按真实启动顺序回归：空列表首帧→异步加载百台→全局选中首台机器排队
    /// reveal；未测量时锚定“我的虚拟机”标题而非机器行，保证标题与首行一起
    /// 可见。远端选中仍锚定目标行；短搜索结果清空恢复到同一 Header 顶部。
    #[test]
    fn initial_async_reveal_keeps_header_visible_while_remote_still_scrolls() {
        let machines: Vec<Machine> = (0..100)
            .map(|index| test_machine(&format!("Node {index:03}"), GuestFamily::Linux, index))
            .collect();
        let preferences = WorkbenchPreferences::default();
        let empty_rows = build_sidebar_rows(&[], &[], "", &preferences);
        assert!(matches!(
            empty_rows.as_slice(),
            [SidebarRow::Header {
                header: SidebarHeader::Machines,
                count: 0,
                ..
            }]
        ));
        let rows = build_sidebar_rows(&machines, &[], "", &preferences);

        let mut queue = SidebarRevealQueue::default();
        queue.request(machines[0].id());
        let request = queue.take_full().expect("initial selection queues reveal");
        let first_machine =
            preferred_sidebar_reveal_index(&rows, request.id, request.preferred_group).unwrap();
        assert_eq!(first_machine, 1);
        let anchor = unmeasured_sidebar_reveal_anchor_index(&rows, first_machine);
        assert_eq!(anchor, 0);
        assert!(matches!(rows[anchor], SidebarRow::Header { .. }));

        queue.request(machines[99].id());
        let request = queue.take_full().expect("remote selection queues reveal");
        let remote =
            preferred_sidebar_reveal_index(&rows, request.id, request.preferred_group).unwrap();
        assert_eq!(
            unmeasured_sidebar_reveal_anchor_index(&rows, remote),
            remote
        );
        let state = ListState::new(rows.len(), ListAlignment::Top, px(96.));
        state.scroll_to(ListOffset {
            item_ix: remote,
            offset_in_item: px(0.),
        });
        assert_eq!(state.logical_scroll_top().item_ix, remote);

        let top = ListOffset {
            item_ix: 0,
            offset_in_item: px(0.),
        };
        let filtered = build_sidebar_rows(&machines, &[], "Node 042", &preferences);
        assert_eq!(filtered.len(), 2);
        let restored = restored_sidebar_anchor(&filtered, top, &rows).unwrap();
        assert_eq!(restored.item_ix, 0);
        assert_eq!(restored.offset_in_item, px(0.));
    }

    /// 折叠移除原顶部行时向后续行回退锚点；原顶部仍在时保留行与像素偏移。
    #[test]
    fn row_model_changes_restore_or_fallback_scroll_anchor() {
        let first = test_machine("Alpha", GuestFamily::Linux, 10);
        let second = test_machine("Beta", GuestFamily::Windows, 20);
        let third = test_machine("Gamma", GuestFamily::Linux, 30);
        let old_rows = vec![
            SidebarRow::Header {
                header: SidebarHeader::Favorites,
                count: 1,
                collapsed: false,
            },
            SidebarRow::Machine {
                group: SidebarGroup::Favorites,
                index: 0,
                group_len: 1,
                id: second.id(),
                favorite: true,
            },
            SidebarRow::Header {
                header: SidebarHeader::Machines,
                count: 2,
                collapsed: false,
            },
            SidebarRow::Machine {
                group: SidebarGroup::Machines,
                index: 0,
                group_len: 2,
                id: first.id(),
                favorite: false,
            },
            SidebarRow::Machine {
                group: SidebarGroup::Machines,
                index: 1,
                group_len: 2,
                id: third.id(),
                favorite: false,
            },
        ];
        let new_rows = vec![
            SidebarRow::Header {
                header: SidebarHeader::Favorites,
                count: 1,
                collapsed: true,
            },
            SidebarRow::Header {
                header: SidebarHeader::Machines,
                count: 2,
                collapsed: false,
            },
            old_rows[3].clone(),
            old_rows[4].clone(),
        ];
        let fallback = restored_sidebar_anchor(
            &old_rows,
            ListOffset {
                item_ix: 1,
                offset_in_item: px(20.),
            },
            &new_rows,
        )
        .unwrap();
        assert_eq!(fallback.item_ix, 1);
        assert_eq!(fallback.offset_in_item, px(0.));
        let exact = restored_sidebar_anchor(
            &old_rows,
            ListOffset {
                item_ix: 4,
                offset_in_item: px(12.),
            },
            &new_rows,
        )
        .unwrap();
        assert_eq!(exact.item_ix, 3);
        assert_eq!(exact.offset_in_item, px(12.));
    }

    #[test]
    fn projection_is_the_keyboard_and_visual_order() {
        let first = test_machine("Alpha", GuestFamily::Linux, 10);
        let second = test_machine("Beta", GuestFamily::Linux, 20);
        let third = test_machine("Gamma", GuestFamily::Linux, 30);
        let machines = vec![first.clone(), second.clone(), third.clone()];
        let preferences = WorkbenchPreferences {
            favorites: vec![second.id()],
            ..Default::default()
        };
        let projected = sidebar_projection(&machines, "", &preferences);
        let expected = vec![second.id(), first.id(), third.id()];
        assert_eq!(
            projected
                .iter()
                .map(|machine| machine.id())
                .collect::<Vec<_>>(),
            expected
        );
        let rows = build_sidebar_rows(&machines, &[], "", &preferences);
        let rendered: Vec<MachineId> = rows
            .iter()
            .filter_map(|row| match row {
                SidebarRow::Machine { id, .. } => Some(*id),
                _ => None,
            })
            .collect();
        assert_eq!(rendered, expected);
        assert_eq!(
            crate::model::move_selection(&projected, Some(second.id()), 1),
            Some(first.id())
        );
    }

    #[test]
    fn collapsed_groups_are_not_keyboard_or_drag_targets() {
        let first = test_machine("Alpha", GuestFamily::Linux, 10);
        let second = test_machine("Beta", GuestFamily::Linux, 20);
        let machines = vec![first.clone(), second.clone()];
        let preferences = WorkbenchPreferences {
            favorites: vec![second.id()],
            favorites_collapsed: true,
            machines_collapsed: false,
            ..Default::default()
        };
        let visible = sidebar_visible_projection(&machines, "", &preferences);
        assert_eq!(
            visible
                .iter()
                .map(|machine| machine.id())
                .collect::<Vec<_>>(),
            vec![first.id()]
        );
        assert_eq!(
            crate::model::move_selection(&visible, Some(second.id()), 1),
            Some(first.id())
        );
    }

    #[test]
    fn drag_boundary_applies_favorite_even_when_order_is_unchanged() {
        let first = MachineId::new_v4();
        let second = MachineId::new_v4();
        let visible = vec![first, second];
        let resolution = resolve_sidebar_drop(
            &[],
            &visible,
            first,
            0,
            SidebarDropTarget {
                group: SidebarGroup::Favorites,
                index: 0,
            },
            SidebarGroup::Machines,
            false,
        )
        .expect("favorite-only drop must not be discarded");
        assert!(resolution.order.is_none());
        assert!(resolution.favorite);

        let resolution = resolve_sidebar_drop(
            &[],
            &[first],
            first,
            0,
            SidebarDropTarget {
                group: SidebarGroup::Machines,
                index: 0,
            },
            SidebarGroup::Favorites,
            true,
        )
        .expect("unfavorite-only drop must not be discarded");
        assert!(resolution.order.is_none());
        assert!(!resolution.favorite);
    }

    #[test]
    fn resizer_persistence_requires_a_real_width_change() {
        let start = || super::super::SidebarDragStart {
            start_x: 10.,
            start_width: 236.,
        };
        assert!(!should_persist_sidebar_resize(None, 300.));
        assert!(!should_persist_sidebar_resize(Some(start()), 236.));
        assert!(should_persist_sidebar_resize(Some(start()), 237.));
    }

    #[test]
    fn double_click_opens_instead_of_starting_rename() {
        assert_eq!(sidebar_row_activation(false), SidebarRowActivation::Select);
        assert_eq!(sidebar_row_activation(true), SidebarRowActivation::Open);
    }

    #[test]
    fn star_event_route_never_activates_row_or_rename() {
        assert_eq!(
            sidebar_activation_for_target(SidebarEventTarget::NestedControl, false),
            None
        );
        assert_eq!(
            sidebar_activation_for_target(SidebarEventTarget::NestedControl, true),
            None
        );
        assert_eq!(
            sidebar_activation_for_target(SidebarEventTarget::Row, true),
            Some(SidebarRowActivation::Open)
        );
    }
}
