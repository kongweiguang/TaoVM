// @author kongweiguang

//! Sidebar: search, favorites, real machine rows, drag-width handle and the
//! bottom navigation entries.
//!
//! The sidebar never queries storage. It renders the snapshot held by the parent
//! and sends every action through the parent's use-case methods. Favorites and
//! ordering are view preferences persisted by the parent, not fields on the
//! machine aggregate.

use super::installation::TaskStatus;
use super::{DetailTab, LifecycleAction, ToastKind, Workbench, WorkspacePage, disabled_menu_item};
use crate::model::LayoutMetrics;
use crate::{
    components,
    model::{favorite_machines, ordered_machines},
    shortcuts,
};
use ::gpui::{
    AnyElement, App, ClickEvent, Context, DismissEvent, DragMoveEvent, IntoElement, MouseButton,
    ParentElement as _, Pixels, Render, SharedString, Styled as _, Subscription, Window, div, px,
};
use gpui_kit::component::{
    ActiveTheme as _, Icon, IconName, Selectable as _, Sizable as _, StyledExt as _,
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

/// 当前拖拽的可视落点：分组内插入下标（0..=该组行数）。
///
/// 只记录“插到第几行之前”而不是目标机器 id：靠后落点（最后一行之后）没有下一台
/// 机器可引用，用下标才能同时表达“最前”与“最后”。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SidebarDropTarget {
    pub group: SidebarGroup,
    pub index: usize,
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

impl Workbench {
    /// Full sidebar with labels. `width` is passed by the caller so the narrow
    /// drawer can use 236px even when the persisted wide width is larger.
    pub(super) fn render_sidebar_full(
        &self,
        cx: &mut Context<Self>,
        _metrics: LayoutMetrics,
        width: Pixels,
    ) -> impl IntoElement {
        let query = self.query(cx);
        let ordered = ordered_machines(
            &self.machines,
            &query,
            self.preferences.sort,
            &self.preferences.manual_order,
        );
        // 收藏查找集合每次渲染只建一次；逐行 `Vec::contains` 在 100 台且
        // 多收藏时是 O(n²)，而侧栏在搜索/滚动/选择/菜单每帧都会重建。
        let favorite_ids: HashSet<MachineId> = self.preferences.favorites.iter().copied().collect();
        let favorites: Vec<&Machine> = ordered
            .iter()
            .copied()
            .filter(|machine| favorite_ids.contains(&machine.id()))
            .collect();
        let tasks = self.active_task_count();
        let weak = cx.entity().downgrade();
        let current_sort = self.preferences.sort;

        let mut list = v_flex()
            .id("sidebar-machine-list")
            .w_full()
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .px_2()
            .pb_2()
            .gap_1();

        if !favorites.is_empty() {
            let count = favorites.len();
            list = list.child(self.render_group_header(
                "favorites",
                "收藏",
                count,
                self.preferences.favorites_collapsed,
                cx,
            ));
            if !self.preferences.favorites_collapsed {
                list = list.children(favorites.iter().enumerate().map(|(index, machine)| {
                    self.render_machine_row(
                        cx,
                        machine,
                        favorite_ids.contains(&machine.id()),
                        SidebarGroup::Favorites,
                        index,
                    )
                }));
                // 最后一行之后的落点也要有插入线，否则「拖到组末尾」看不见预览。
                if let Some(line) = self.drop_line(SidebarGroup::Favorites, count, cx) {
                    list = list.child(line);
                }
            }
        }

        let machine_count = ordered.len();
        list = list.child(self.render_group_header(
            "machines",
            "我的虚拟机",
            machine_count,
            self.preferences.machines_collapsed,
            cx,
        ));
        if !self.preferences.machines_collapsed {
            list = list.children(ordered.iter().enumerate().map(|(index, machine)| {
                self.render_machine_row(
                    cx,
                    machine,
                    favorite_ids.contains(&machine.id()),
                    SidebarGroup::Machines,
                    index,
                )
            }));
            if let Some(line) = self.drop_line(SidebarGroup::Machines, machine_count, cx) {
                list = list.child(line);
            }
        }

        let removed_count = self.removed_machines.len();
        if removed_count > 0 {
            list = list.child(self.render_group_header(
                "removed",
                "已移除",
                removed_count,
                self.preferences.removed_collapsed,
                cx,
            ));
            if !self.preferences.removed_collapsed {
                list = list.children(
                    self.removed_machines
                        .iter()
                        .map(|machine| self.render_removed_row(cx, machine)),
                );
            }
        }

        if ordered.is_empty() && !query.is_empty() {
            list = list.child(self.render_sidebar_empty(&query, cx));
        }

        list = list
            .track_focus(&self.list_focus)
            // 行拖动时按这个句柄滚动视口（边缘自动滚动），也供“滚到可见”使用。
            .track_scroll(&self.list_scroll)
            .on_key_down(cx.listener(Self::on_list_key_down))
            // 容器级 drop 是空区域与组头的兜底；行内 drop 已处理真实落点。
            .on_drop::<SidebarRowDrag>(cx.listener(|this, drag: &SidebarRowDrag, _window, cx| {
                this.sidebar_row_dropped(drag.clone(), cx)
            }));

        v_flex()
            .w(width)
            .h_full()
            .flex_shrink_0()
            .bg(cx.theme().sidebar)
            .border_r_1()
            .border_color(cx.theme().sidebar_border)
            .child(
                v_flex()
                    .w_full()
                    .p_3()
                    .gap_2()
                    .child(Input::new(&self.search).small().w_full())
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().muted_foreground)
                                    .child("排序"),
                            )
                            .child(
                                Button::new("sidebar-sort")
                                    .ghost()
                                    .compact()
                                    .icon(IconName::SortAscending)
                                    .label(current_sort.label())
                                    .tooltip("排序方式；手动排序可拖动行，或用 Alt+↑ / Alt+↓ 调整")
                                    .dropdown_menu(move |menu, _, _| {
                                        sort_menu(menu, weak.clone(), current_sort)
                                    }),
                            ),
                    ),
            )
            .child(list)
            .child(self.render_sidebar_footer(tasks, cx))
    }

    /// Icon-only rail used when the sidebar is collapsed or the window is narrow.
    pub(super) fn render_sidebar_rail(
        &self,
        cx: &mut Context<Self>,
        _metrics: LayoutMetrics,
    ) -> impl IntoElement {
        let query = self.query(cx);
        let ordered = ordered_machines(
            &self.machines,
            &query,
            self.preferences.sort,
            &self.preferences.manual_order,
        );
        let favorite_ids: HashSet<MachineId> = self.preferences.favorites.iter().copied().collect();

        let mut tiles = v_flex()
            .id("sidebar-rail-list")
            .flex_1()
            .min_h_0()
            .w_full()
            .items_center()
            .overflow_y_scroll()
            .gap_1()
            .py_1();
        for machine in &ordered {
            let id = machine.id();
            let selected = self.selected == Some(id);
            let state = machine.state();
            let favorite = favorite_ids.contains(&id);
            let sort = self.preferences.sort;
            let console_active = self.console_active(id);
            let install_ready = self.install_ready(id);
            let ubuntu_menu = self.ubuntu_menu_state(id);
            // `for machine in &ordered` 给出 `&&Machine`；直接 `.clone()` 会把
            // 引用克隆一份并借出 `self`，菜单闭包需要 `'static` 的拥有值。
            let context_machine = (*machine).clone();
            let menu_weak = cx.entity().downgrade();
            // 图标栏与行共用同一份菜单与同一套浮层登记。
            let menu_slot = self.context_menu.clone();
            tiles = tiles.child(
                Button::new(format!("rail-machine-{}", id.canonical()))
                    .ghost()
                    .compact()
                    .w(px(40.))
                    .h(px(36.))
                    .selected(selected)
                    .tooltip(format!(
                        "{} · {}",
                        machine.name().as_str(),
                        machine.state().label()
                    ))
                    .accessibility_label(format!(
                        "{} {}",
                        machine.name().as_str(),
                        machine.state().label()
                    ))
                    .child(components::guest_tile(
                        machine.spec().guest.family,
                        px(22.),
                        cx,
                    ))
                    // 图标栏没有行内名称，右键必须能打开与完整侧栏一致的操作菜单：
                    // 只有 tooltip 时用户只能看到提示，拿不到“编辑配置/重命名”等入口。
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.select_machine(id, window, cx);
                    }))
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, _, window, cx| {
                            this.select_machine(id, window, cx);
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
                                console_active,
                                install_ready,
                                ubuntu: ubuntu_menu,
                            },
                        );
                        // 菜单项齐了再登记：空菜单不会被绘制，也不会发关闭事件。
                        // 登记不等焦点：菜单没拿到键盘焦点时，Esc 仍得由工作台关掉它。
                        menu_slot.attach(cx.entity().downgrade(), cx);
                        menu
                    }),
            );
        }

        v_flex()
            .w(px(58.))
            .h_full()
            .flex_shrink_0()
            .items_center()
            .bg(cx.theme().sidebar)
            .border_r_1()
            .border_color(cx.theme().sidebar_border)
            .child(
                v_flex().w_full().items_center().py_3().child(
                    components::icon_button(
                        "rail-search",
                        IconName::Search,
                        "展开侧栏并搜索",
                        "展开侧栏并搜索",
                    )
                    .on_click(cx.listener(|this, _, window, cx| this.focus_search(window, cx))),
                ),
            )
            .child(tiles)
            .child(
                v_flex()
                    .w_full()
                    .items_center()
                    .gap_1()
                    .p_2()
                    .border_t_1()
                    .border_color(cx.theme().sidebar_border)
                    .child(
                        components::icon_button(
                            "rail-images",
                            IconName::GalleryVerticalEnd,
                            "镜像库",
                            "镜像库",
                        )
                        .selected(self.page == WorkspacePage::Images)
                        .on_click(cx.listener(|this, _, _window, cx| {
                            this.set_page(WorkspacePage::Images, cx)
                        })),
                    )
                    .child(
                        components::icon_button(
                            "rail-tasks",
                            IconName::Inbox,
                            "任务中心",
                            "任务中心",
                        )
                        .selected(self.page == WorkspacePage::Tasks)
                        .on_click(cx.listener(|this, _, _window, cx| {
                            this.set_page(WorkspacePage::Tasks, cx)
                        })),
                    )
                    .child(
                        components::icon_button(
                            "rail-settings",
                            IconName::Settings2,
                            "设置",
                            "设置",
                        )
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.open_settings(
                                crate::settings::SettingsSection::General,
                                window,
                                cx,
                            )
                        })),
                    ),
            )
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
                    this.persist_preferences(cx);
                    cx.notify();
                }),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    this.sidebar_drag = None;
                    this.persist_preferences(cx);
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _, _window, cx| {
                    this.sidebar_drag = None;
                    this.persist_preferences(cx);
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
            .justify_start()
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
                            .text_size(px(11.5))
                            .font_semibold()
                            .text_color(cx.theme().muted_foreground)
                            .child(label),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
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

    /// 这台机器是否有活动桌面/安装会话。
    ///
    /// 侧栏行、图标栏与页头都要据此决定“打开桌面”是否可用；集中一处避免三份
    /// 表达式各自漂移（已有实现里就出现过只看安装任务、漏掉桌面会话的写法）。
    pub(super) fn console_active(&self, id: MachineId) -> bool {
        self.installation.view(id).is_some_and(|view| {
            view.status
                .value
                .as_ref()
                .is_some_and(|status| status.active)
                || view.install.status == TaskStatus::Running
        })
    }

    /// One machine row, or the inline rename editor when this row is being
    /// renamed. `group`/`index` describe the rendered position so a drag shows its
    /// 1px insertion line in exactly the group the pointer is over.
    fn render_machine_row(
        &self,
        cx: &mut Context<Self>,
        machine: &Machine,
        favorite: bool,
        group: SidebarGroup,
        index: usize,
    ) -> AnyElement {
        let id = machine.id();
        let selected = self.selected == Some(id);
        let console_active = self.console_active(id);
        let install_ready = self.install_ready(id);
        let ubuntu_menu = self.ubuntu_menu_state(id);
        let renaming = self
            .rename
            .as_ref()
            .is_some_and(|rename| rename.machine_id == id && rename.group == group);

        if renaming {
            let input = self.rename.as_ref().expect("checked above").input.clone();
            return v_flex()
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
                            .text_size(px(11.5))
                            .text_color(cx.theme().danger)
                            .child(error.message),
                    )
                })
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
        let meta = format!(
            "{} · {}",
            machine.spec().guest.family.label(),
            machine.spec().guest.arch.label()
        );

        let row = div()
            .id(::gpui::ElementId::Name(
                format!("machine-row-{}", id.canonical()).into(),
            ))
            .w_full()
            .h(px(45.))
            .px_2()
            .py_1()
            .rounded(px(8.))
            .border_1()
            .border_color(if selected {
                cx.theme().list_active_border
            } else {
                cx.theme().transparent
            })
            .bg(if selected {
                cx.theme().list_active
            } else {
                cx.theme().transparent
            })
            .when(!selected, |this| {
                this.hover(|this| this.bg(cx.theme().list_hover))
            })
            .cursor_pointer()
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
                if this.select_machine(id, window, cx) && double {
                    // 记住双击发生在哪个分组：收藏行会在两组各渲染一份，
                    // 不记住就会出现两个同步输入框。
                    this.begin_rename_in(group, window, cx);
                }
            }))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, _, window, cx| {
                    this.select_machine(id, window, cx);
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
                        console_active,
                        install_ready,
                        ubuntu: ubuntu_menu,
                    },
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
                                    .text_size(px(12.))
                                    .when(selected, |this| this.font_semibold())
                                    .when(!selected, |this| this.font_medium())
                                    .text_color(cx.theme().foreground)
                                    .child(name),
                            )
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        div()
                                            .size(px(5.))
                                            .rounded(px(2.5))
                                            .bg(components::status_color(cx, display_state)),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(cx.theme().muted_foreground)
                                            .child(status_text),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(cx.theme().muted_foreground)
                                            .child(meta),
                                    ),
                            ),
                    )
                    .child(
                        components::icon_button(
                            format!("favorite-{}", id.canonical()),
                            if favorite {
                                IconName::StarFill
                            } else {
                                IconName::Star
                            },
                            if favorite { "取消收藏" } else { "收藏" },
                            if favorite { "取消收藏" } else { "收藏" },
                        )
                        .selected(favorite)
                        .on_click(
                            cx.listener(move |this, _, _window, cx| this.toggle_favorite(id, cx)),
                        ),
                    ),
            );

        v_flex()
            .w_full()
            .when_some(self.drop_line(group, index, cx), |this, line| {
                // 插入线只画在目标行上方；组末尾由列表尾部的同一函数补上，
                // 避免相邻两行同时画线看起来很粗。
                this.child(line)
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
            .rounded(px(8.))
            .border_1()
            .border_color(cx.theme().transparent)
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
                                    .text_size(px(12.))
                                    .font_medium()
                                    .text_color(cx.theme().foreground)
                                    .child(name),
                            )
                            .child(
                                div()
                                    .truncate()
                                    .text_size(px(11.5))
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
                        .on_click(cx.listener(
                            move |this, _, window, cx| {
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
                        .on_click(cx.listener(
                            move |this, _, _window, cx| {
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
                        .on_click(cx.listener(
                            move |this, _, window, cx| {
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
    /// Bottom navigation. Task count is real and only shown when non-zero.
    fn render_sidebar_footer(&self, tasks: usize, cx: &mut Context<Self>) -> impl IntoElement {
        v_flex()
            .w_full()
            .p_2()
            .gap_1()
            .border_t_1()
            .border_color(cx.theme().sidebar_border)
            .child(
                Button::new("nav-images")
                    .ghost()
                    .small()
                    .w_full()
                    .accessibility_label("镜像库")
                    .selected(self.page == WorkspacePage::Images)
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap_2()
                            .child(
                                Icon::new(IconName::GalleryVerticalEnd)
                                    .size(px(15.))
                                    .text_color(cx.theme().muted_foreground),
                            )
                            .child(div().text_size(px(12.)).child("镜像库")),
                    )
                    .on_click(
                        cx.listener(|this, _, _window, cx| {
                            this.set_page(WorkspacePage::Images, cx)
                        }),
                    ),
            )
            .child(
                Button::new("nav-tasks")
                    .ghost()
                    .small()
                    .w_full()
                    .accessibility_label(if tasks == 0 {
                        "任务中心"
                    } else {
                        "任务中心，有待处理任务"
                    })
                    .selected(self.page == WorkspacePage::Tasks)
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap_2()
                            .child(
                                Icon::new(IconName::Inbox)
                                    .size(px(15.))
                                    .text_color(cx.theme().muted_foreground),
                            )
                            .child(div().text_size(px(12.)).child(if tasks == 0 {
                                "任务中心".to_owned()
                            } else {
                                format!("任务中心 ({tasks})")
                            })),
                    )
                    .on_click(
                        cx.listener(|this, _, _window, cx| this.set_page(WorkspacePage::Tasks, cx)),
                    ),
            )
            .child(
                Button::new("nav-settings")
                    .ghost()
                    .small()
                    .w_full()
                    .accessibility_label("设置")
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap_2()
                            .child(
                                Icon::new(IconName::Settings2)
                                    .size(px(15.))
                                    .text_color(cx.theme().muted_foreground),
                            )
                            .child(div().text_size(px(12.)).child("设置")),
                    )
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

    /// 1px 插入线。落点等于这一行的下标时返回线，否则 `None`；
    /// 普通渲染不产生额外节点，拖动时也只重绘受影响的行。
    fn drop_line(&self, group: SidebarGroup, index: usize, cx: &App) -> Option<AnyElement> {
        (self.sidebar_drop == Some(SidebarDropTarget { group, index })).then(|| {
            div()
                .h(px(1.))
                .w_full()
                .flex_shrink_0()
                .bg(cx.theme().ring)
                .into_any_element()
        })
    }

    /// 记录新的拖拽落点。指针每次移动都会回调，只有落点真正变化时才请求重绘，
    /// 否则 60Hz 的拖动会把整列行重新布局。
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
    /// 只按 `ScrollHandle` 的视口边界判定，不依赖行坐标：指针在组头、行间缝隙或
    /// 列表底部空白处都能触发。向下滚动时偏移更负，合法区间是 `[-max.y, 0]`，
    /// 走到边界立即停止，避免拖动结束前空转。
    pub(super) fn update_edge_autoscroll(
        &mut self,
        pointer: ::gpui::Point<Pixels>,
        cx: &mut Context<Self>,
    ) {
        if !cx.has_active_drag() {
            self.stop_edge_autoscroll();
            return;
        }
        let bounds = self.list_scroll.bounds();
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
                    let current = this.list_scroll.offset();
                    let max = this.list_scroll.max_offset();
                    // 偏移向下更负；边界或不可滚动时返回 None，任务立即结束。
                    let Some(next_y) = crate::model::edge_scroll_next(
                        current.y.as_f32(),
                        max.y.as_f32(),
                        direction,
                        14.,
                    ) else {
                        // 已到边：清掉方向并推进代次，下一拍不会再进来。
                        this.edge_scroll_direction = None;
                        this.edge_scroll_generation = this.edge_scroll_generation.wrapping_add(1);
                        return false;
                    };
                    this.list_scroll
                        .set_offset(::gpui::point(current.x, px(next_y)));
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
        let ordered = ordered_machines(
            &self.machines,
            &query,
            self.preferences.sort,
            &self.preferences.manual_order,
        );
        let visible: Vec<MachineId> = ordered.iter().map(|machine| machine.id()).collect();
        let group_ids: Vec<MachineId> = match target.group {
            SidebarGroup::Favorites => favorite_machines(&ordered, &self.preferences)
                .iter()
                .map(|machine| machine.id())
                .collect(),
            SidebarGroup::Machines => visible.clone(),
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
        let Some(order) = crate::model::reorder_for_drop(
            &self.preferences.manual_order,
            &visible,
            drag.id,
            insert_before,
        ) else {
            return;
        };
        let switched = self.preferences.sort != MachineSort::Manual;
        let was_favorite = self.preferences.is_favorite(drag.id);
        let favorite = crate::model::drop_favorite_state(target.group, drag.from, was_favorite);
        self.preferences.manual_order = order;
        self.preferences.sort = MachineSort::Manual;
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
                if favorite {
                    "已加入收藏并更新手动顺序"
                } else {
                    "已取消收藏并更新手动顺序"
                },
                ToastKind::Success,
                cx,
            );
        } else if switched {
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
        let ordered = ordered_machines(
            &self.machines,
            &query,
            self.preferences.sort,
            &self.preferences.manual_order,
        );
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
        if !self.select_machine(id, window, cx) {
            return;
        }
        self.set_page(WorkspacePage::Machines, cx);
        self.set_tab(DetailTab::Config, window, cx);
    }

    /// Select and start a row without requiring the row to be selected first.
    fn start_machine_id(&mut self, id: MachineId, window: &mut Window, cx: &mut Context<Self>) {
        if !self.select_machine(id, window, cx) {
            return;
        }
        self.start_selected(cx);
    }

    /// 选择一行并刷新它的权威状态；菜单里的“刷新状态”不需要先选中。
    fn observe_machine_id(&mut self, id: MachineId, window: &mut Window, cx: &mut Context<Self>) {
        if !self.select_machine(id, window, cx) {
            return;
        }
        self.observe_selected(cx);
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

    /// 从右键菜单直接打开快照页。
    ///
    /// 为什么不再弹“快照暂不可用”：快照页现在有真实动作与真实门禁。菜单只需要
    /// 把用户带到那里，由页面逐条说明缺什么，而不是用一个不可跳转的对话框
    /// 把用户挡在外面。
    fn open_snapshot_page(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.page = WorkspacePage::Machines;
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

/// 活跃机器右键/更多菜单尾部的管理项。打开目录只读且始终可用；移除与永久
/// 删除在界面层按停机/任务/会话给出禁用原因，后端仍会做完整复核。
fn append_management_items(
    menu: PopupMenu,
    weak: ::gpui::WeakEntity<Workbench>,
    machine: &Machine,
    console_active: bool,
) -> PopupMenu {
    let id = machine.id();
    let revision = machine.revision();
    let blocker = crate::model::list_management_unavailable_reason(machine, console_active);
    let open_weak = weak.clone();
    let remove_weak = weak.clone();
    let delete_weak = weak;
    let menu =
        menu.separator().item(
            PopupMenuItem::new("打开所在目录").on_click(move |_, window, cx| {
                let _ = open_weak.update(cx, |this, cx| {
                    this.open_machine_directory_id(id, window, cx)
                });
            }),
        );
    let mut remove_item = PopupMenuItem::new("从列表移除");
    let mut delete_item = PopupMenuItem::new("删除虚拟机…");
    match blocker {
        None => {
            remove_item = remove_item.on_click(move |_, _window, cx| {
                let _ = remove_weak.update(cx, |this, cx| {
                    this.remove_machine_from_list(id, revision, cx)
                });
            });
            delete_item = delete_item.on_click(move |_, window, cx| {
                let _ = delete_weak.update(cx, |this, cx| {
                    this.prepare_machine_deletion_flow(id, window, cx)
                });
            });
        }
        Some(reason) => {
            remove_item = PopupMenuItem::new(format!("从列表移除（{reason}）")).disabled(true);
            delete_item = PopupMenuItem::new(format!("删除虚拟机…（{reason}）")).disabled(true);
        }
    }
    menu.item(remove_item).item(delete_item)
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
    pub console_active: bool,
    /// `None` = 安装状态尚未读取/读取失败；`Some(false)` 才把启动改成“去安装”。
    pub install_ready: Option<bool>,
    /// Ubuntu 机器的入口事实；其它家族为 None。
    pub ubuntu: Option<super::ubuntu::UbuntuMenuState>,
}

/// Shared machine menu for right-click and the header "more" button.
pub(super) fn machine_menu(
    menu: PopupMenu,
    weak: ::gpui::WeakEntity<Workbench>,
    machine: &Machine,
    context: MachineMenuContext,
) -> PopupMenu {
    let MachineMenuContext {
        favorite,
        sort,
        state,
        console_active,
        install_ready,
        ubuntu,
    } = context;
    let id = machine.id();
    let settled = state.is_settled();
    let chain = super::installation_chain_for(machine.spec().guest.family);
    let macos_installation = matches!(chain, Some(super::InstallChain::Macos));
    let ubuntu_installation = matches!(chain, Some(super::InstallChain::Ubuntu));
    if ubuntu_installation {
        return ubuntu_machine_menu(menu, weak, machine, favorite, sort, ubuntu);
    }
    // 启动入口只做结构性判断：运行时已绑定、状态已结算。真正的证据（安装 Ready、
    // 介质/运行时闸门、WHPX）由引擎在启动前重新探测；这里不能先替它下结论。
    let can_start = macos_installation && settled && machine.runtime().is_some();
    // 已经读到安装状态且未到 Ready：入口改为“去安装”，不直接发起一次注定失败
    // 的启动。`None` 表示尚未读/读取失败，不能据此把入口藏起来。
    let needs_install = macos_installation && settled && install_ready == Some(false);
    // 意图态由正在执行的用例拥有；引擎仍在执行时后端会拒绝恢复。
    let intent = state.is_intent();
    let running = state == LifecycleState::Running;
    let paused = state == LifecycleState::Paused;
    // 控制能力必须来自引擎证据：重开后一个仍在运行、但没有控制句柄的会话不能被
    // 菜单报成可暂停/可关机。能力报告在启动前与每次运行观测后刷新。
    let can_control = machine
        .capabilities()
        .is_available(taovm_domain::CapabilityId::MachinePause);
    let can_stop = machine
        .capabilities()
        .is_available(taovm_domain::CapabilityId::MachineStop);
    let control_reason = machine
        .capabilities()
        .status(taovm_domain::CapabilityId::MachinePause)
        .blocking_text()
        .unwrap_or_else(|| "引擎未报告可控制".to_owned());
    let stop_reason = machine
        .capabilities()
        .status(taovm_domain::CapabilityId::MachineStop)
        .blocking_text()
        .unwrap_or_else(|| "引擎未报告可关机".to_owned());

    // 安装会话优先；运行中的机器也可能有可观察的控制台（即使重开后只能看）。
    let console_active = console_active || running || paused;

    let start_weak = weak.clone();
    let guide_weak = weak.clone();
    let recover_weak = weak.clone();
    let open_weak = weak.clone();
    let edit_weak = weak.clone();
    let snapshot_weak = weak.clone();
    let rename_weak = weak.clone();
    let favorite_weak = weak.clone();
    let up_weak = weak.clone();
    let down_weak = weak.clone();
    let pause_weak = weak.clone();
    let resume_weak = weak.clone();
    let restart_weak = weak.clone();
    let stop_weak = weak.clone();
    let observe_weak = weak.clone();
    let abandon_weak = weak.clone();
    let activity_weak = weak.clone();

    let mut menu = menu
        .item(if console_active {
            PopupMenuItem::new("打开桌面").on_click(move |_, window, cx| {
                let _ = open_weak.update(cx, |this, cx| this.open_desktop_id(id, window, cx));
            })
        } else {
            disabled_menu_item("打开桌面", "没有正在运行的控制台会话")
        })
        .item(if needs_install {
            PopupMenuItem::new("去安装…").on_click(move |_, window, cx| {
                let _ = guide_weak.update(cx, |this, cx| this.guide_to_install(id, window, cx));
            })
        } else if can_start {
            PopupMenuItem::new("启动").on_click(move |_, window, cx| {
                let _ = start_weak.update(cx, |this, cx| this.start_machine_id(id, window, cx));
            })
        } else if settled {
            disabled_menu_item(
                "启动",
                if macos_installation {
                    "需先配置运行环境"
                } else if ubuntu_installation {
                    "在概览里选择只读试用或从系统盘启动"
                } else {
                    "当前系统安装执行尚未接入"
                },
            )
        } else if state.needs_observation() {
            disabled_menu_item("启动", "当前状态需要先确认")
        } else {
            disabled_menu_item("启动", "当前状态不能启动")
        })
        .item(if running && can_control {
            PopupMenuItem::new("暂停").on_click(move |_, _window, cx| {
                let _ = pause_weak.update(cx, |this, cx| {
                    this.run_lifecycle(LifecycleAction::Pause, cx)
                });
            })
        } else if paused && can_control {
            PopupMenuItem::new("继续").on_click(move |_, _window, cx| {
                let _ = resume_weak.update(cx, |this, cx| {
                    this.run_lifecycle(LifecycleAction::Resume, cx)
                });
            })
        } else if running || paused {
            disabled_menu_item("暂停 / 继续", control_reason.clone())
        } else {
            disabled_menu_item("暂停 / 继续", "虚拟机未运行")
        })
        .item(if running && can_control {
            PopupMenuItem::new("重启").on_click(move |_, _window, cx| {
                let _ = restart_weak.update(cx, |this, cx| {
                    this.run_lifecycle(LifecycleAction::Restart, cx)
                });
            })
        } else if running {
            disabled_menu_item("重启", control_reason.clone())
        } else {
            disabled_menu_item("重启", "只有运行中的虚拟机能重启")
        })
        .item(if (running || paused) && can_stop {
            PopupMenuItem::new("正常关机").on_click(move |_, _window, cx| {
                let _ =
                    stop_weak.update(cx, |this, cx| this.run_lifecycle(LifecycleAction::Stop, cx));
            })
        } else if running || paused {
            disabled_menu_item("正常关机", stop_reason.clone())
        } else {
            disabled_menu_item("正常关机", "虚拟机未运行")
        })
        .item(
            PopupMenuItem::new("刷新状态").on_click(move |_, window, cx| {
                let _ = observe_weak.update(cx, |this, cx| this.observe_machine_id(id, window, cx));
            }),
        )
        .item(if intent {
            PopupMenuItem::new("恢复状态…").on_click(move |_, window, cx| {
                let _ = recover_weak.update(cx, |this, cx| this.recover_machine_id(id, window, cx));
            })
        } else {
            disabled_menu_item("恢复状态…", "只在启动/暂停/关机等待确认时可用")
        })
        .item(
            if state.needs_observation() || state == LifecycleState::Starting {
                PopupMenuItem::new("放弃未确认运行…").on_click(move |_, window, cx| {
                    let _ = abandon_weak
                        .update(cx, |this, cx| this.abandon_unconfirmed_selected(window, cx));
                })
            } else {
                disabled_menu_item("放弃未确认运行…", "只在状态待确认时可用")
            },
        )
        .separator()
        .item(
            PopupMenuItem::new("编辑配置").on_click(move |_, window, cx| {
                let _ =
                    edit_weak.update(cx, |this, cx| this.edit_machine_from_menu(id, window, cx));
            }),
        )
        .item(
            PopupMenuItem::new("创建快照…").on_click(move |_, window, cx| {
                let _ = snapshot_weak.update(cx, |this, cx| this.open_snapshot_page(window, cx));
            }),
        )
        .item(PopupMenuItem::new("重命名").on_click(move |_, window, cx| {
            let _ = rename_weak.update(cx, |this, cx| this.begin_rename_id(id, window, cx));
        }))
        .item(
            PopupMenuItem::new(if favorite { "取消收藏" } else { "收藏" }).on_click(
                move |_, _window, cx| {
                    let _ = favorite_weak.update(cx, |this, cx| this.toggle_favorite(id, cx));
                },
            ),
        )
        .separator();

    if sort == MachineSort::Manual {
        menu = menu
            .item(
                PopupMenuItem::new(format!("上移（{}）", shortcuts::MOVE_MACHINE_UP_LABEL))
                    .on_click(move |_, _window, cx| {
                        let _ = up_weak.update(cx, |this, cx| this.move_machine_manual(id, -1, cx));
                    }),
            )
            .item(
                PopupMenuItem::new(format!("下移（{}）", shortcuts::MOVE_MACHINE_DOWN_LABEL))
                    .on_click(move |_, _window, cx| {
                        let _ =
                            down_weak.update(cx, |this, cx| this.move_machine_manual(id, 1, cx));
                    }),
            );
    } else {
        menu = menu
            .item(
                PopupMenuItem::new(format!(
                    "上移（{}，将切换为手动）",
                    shortcuts::MOVE_MACHINE_UP_LABEL
                ))
                .on_click(move |_, _window, cx| {
                    let _ = up_weak.update(cx, |this, cx| this.move_machine_manual(id, -1, cx));
                }),
            )
            .item(
                PopupMenuItem::new(format!(
                    "下移（{}，将切换为手动）",
                    shortcuts::MOVE_MACHINE_DOWN_LABEL
                ))
                .on_click(move |_, _window, cx| {
                    let _ = down_weak.update(cx, |this, cx| this.move_machine_manual(id, 1, cx));
                }),
            );
    }

    let menu = append_management_items(menu, weak, machine, console_active);
    menu.separator()
        .item(
            PopupMenuItem::new("查看日志").on_click(move |_, window, cx| {
                let _ = activity_weak.update(cx, |this, cx| this.open_activity_for(id, window, cx));
            }),
        )
        .item(disabled_menu_item("复制 SSH 命令", "远程登录暂不可用"))
}

/// Ubuntu 机器的右键/更多菜单。
///
/// 与 macOS 菜单分开：这里没有恢复、安装 Ready、正常关机或重启等 P09 语义；
/// 只提供只读试用、打开安装卡片、从系统盘启动、打开/停止本次控制台。安装永远
/// 只打开卡片，不在这里直接创建磁盘。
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
        console_ready: false,
        can_trial: false,
        can_install: false,
        can_continue: false,
        needs_attention: false,
        session: None,
    });
    let id = machine.id();
    let revision = machine.revision();
    let active = state.active;
    let console_ready = state.console_ready;
    let session = state.session.unwrap_or(0);
    let open_weak = weak.clone();
    let stop_weak = weak.clone();
    let refresh_weak = weak.clone();
    let edit_weak = weak.clone();
    let snapshot_weak = weak.clone();
    let rename_weak = weak.clone();
    let favorite_weak = weak.clone();
    let up_weak = weak.clone();
    let down_weak = weak.clone();
    let activity_weak = weak.clone();

    let mut menu = menu.item(if active && console_ready {
        PopupMenuItem::new("打开控制台").on_click(move |_, window, cx| {
            let _ = open_weak.update(cx, |this, cx| this.open_desktop_id(id, window, cx));
        })
    } else {
        disabled_menu_item(
            "打开控制台",
            if active {
                "控制台正在准备；稍后刷新状态"
            } else {
                "先启动 Ubuntu 会话"
            },
        )
    });

    // 动作顺序由归一入口决定：已有系统盘时先“从系统盘启动”、不提供安装；
    // 只在状态尚未读取时保留“去概览确认”的引导项。
    if let Some(entry) = state.entry {
        for action in super::ubuntu::ubuntu_actions(entry) {
            match action {
                super::ubuntu::UbuntuAction::BootFromDisk if state.can_continue && !active => {
                    let continue_weak = weak.clone();
                    menu = menu.item(PopupMenuItem::new("从系统盘启动").on_click(
                        move |_, window, cx| {
                            let _ = continue_weak.update(cx, |this, cx| {
                                this.confirm_ubuntu_continue(id, revision, window, cx)
                            });
                        },
                    ));
                }
                super::ubuntu::UbuntuAction::Install if state.can_install && !active => {
                    let install_weak = weak.clone();
                    menu = menu.item(PopupMenuItem::new("安装 Ubuntu…").on_click(
                        move |_, window, cx| {
                            let _ = install_weak
                                .update(cx, |this, cx| this.guide_to_ubuntu_card(id, window, cx));
                        },
                    ));
                }
                super::ubuntu::UbuntuAction::Trial if state.can_trial && !active => {
                    let trial_weak = weak.clone();
                    menu = menu.item(PopupMenuItem::new("只读试用（无磁盘、无网络）").on_click(
                        move |_, window, cx| {
                            let _ = trial_weak.update(cx, |this, cx| {
                                this.select_and_start_ubuntu(id, UbuntuMode::Trial, window, cx)
                            });
                        },
                    ));
                }
                _ => {}
            }
        }
    } else {
        let trial_weak = weak.clone();
        let install_weak = weak.clone();
        let continue_weak = weak.clone();
        menu = menu
            .item(
                PopupMenuItem::new("只读试用…（在概览中确认）").on_click(move |_, window, cx| {
                    let _ =
                        trial_weak.update(cx, |this, cx| this.guide_to_ubuntu_card(id, window, cx));
                }),
            )
            .item(
                PopupMenuItem::new("安装 Ubuntu…").on_click(move |_, window, cx| {
                    let _ = install_weak
                        .update(cx, |this, cx| this.guide_to_ubuntu_card(id, window, cx));
                }),
            )
            .item(
                PopupMenuItem::new("从系统盘启动…（在概览中确认）").on_click(
                    move |_, window, cx| {
                        let _ = continue_weak
                            .update(cx, |this, cx| this.guide_to_ubuntu_card(id, window, cx));
                    },
                ),
            );
    }

    let mut menu = menu
        .item(if active && session != 0 {
            PopupMenuItem::new("停止 Ubuntu 会话").on_click(move |_, window, cx| {
                let _ = stop_weak.update(cx, |this, cx| {
                    this.select_and_stop_ubuntu(id, session, window, cx)
                });
            })
        } else {
            disabled_menu_item("停止 Ubuntu 会话", "本次会话未运行")
        })
        .item(
            PopupMenuItem::new("刷新状态").on_click(move |_, window, cx| {
                let _ = refresh_weak.update(cx, |this, cx| this.refresh_ubuntu_for(id, window, cx));
            }),
        )
        .separator()
        .item(
            PopupMenuItem::new("编辑配置").on_click(move |_, window, cx| {
                let _ =
                    edit_weak.update(cx, |this, cx| this.edit_machine_from_menu(id, window, cx));
            }),
        )
        .item(
            PopupMenuItem::new("快照…（Ubuntu 暂不支持）").on_click(move |_, window, cx| {
                let _ = snapshot_weak.update(cx, |this, cx| this.open_snapshot_page(window, cx));
            }),
        )
        .item(PopupMenuItem::new("重命名").on_click(move |_, window, cx| {
            let _ = rename_weak.update(cx, |this, cx| this.begin_rename_id(id, window, cx));
        }))
        .item(
            PopupMenuItem::new(if favorite { "取消收藏" } else { "收藏" }).on_click(
                move |_, _window, cx| {
                    let _ = favorite_weak.update(cx, |this, cx| this.toggle_favorite(id, cx));
                },
            ),
        )
        .separator();

    if sort == MachineSort::Manual {
        menu = menu
            .item(
                PopupMenuItem::new(format!("上移（{}）", shortcuts::MOVE_MACHINE_UP_LABEL))
                    .on_click(move |_, _window, cx| {
                        let _ = up_weak.update(cx, |this, cx| this.move_machine_manual(id, -1, cx));
                    }),
            )
            .item(
                PopupMenuItem::new(format!("下移（{}）", shortcuts::MOVE_MACHINE_DOWN_LABEL))
                    .on_click(move |_, _window, cx| {
                        let _ =
                            down_weak.update(cx, |this, cx| this.move_machine_manual(id, 1, cx));
                    }),
            );
    } else {
        menu = menu
            .item(
                PopupMenuItem::new(format!(
                    "上移（{}，将切换为手动）",
                    shortcuts::MOVE_MACHINE_UP_LABEL
                ))
                .on_click(move |_, _window, cx| {
                    let _ = up_weak.update(cx, |this, cx| this.move_machine_manual(id, -1, cx));
                }),
            )
            .item(
                PopupMenuItem::new(format!(
                    "下移（{}，将切换为手动）",
                    shortcuts::MOVE_MACHINE_DOWN_LABEL
                ))
                .on_click(move |_, _window, cx| {
                    let _ = down_weak.update(cx, |this, cx| this.move_machine_manual(id, 1, cx));
                }),
            );
    }

    let menu = append_management_items(menu, weak, machine, state.active);
    menu.separator()
        .item(
            PopupMenuItem::new("查看日志").on_click(move |_, window, cx| {
                let _ = activity_weak.update(cx, |this, cx| this.open_activity_for(id, window, cx));
            }),
        )
        .item(disabled_menu_item("复制 SSH 命令", "远程登录暂不可用"))
}
