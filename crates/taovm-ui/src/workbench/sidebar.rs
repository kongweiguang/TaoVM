// @author kongweiguang

//! Sidebar: search, favorites, real machine rows, drag-width handle and the
//! bottom navigation entries.
//!
//! The sidebar never queries storage. It renders the snapshot held by the parent
//! and sends every action through the parent's use-case methods. Favorites and
//! ordering are view preferences persisted by the parent, not fields on the
//! machine aggregate.

use super::installation::TaskStatus;
use super::{DetailTab, LifecycleAction, Workbench, WorkspacePage, disabled_menu_item};
use crate::model::LayoutMetrics;
use crate::{
    components,
    model::{favorite_machines, ordered_machines},
};
use ::gpui::{
    AnyElement, ClickEvent, Context, DragMoveEvent, IntoElement, MouseButton, ParentElement as _,
    Pixels, Render, Styled as _, Window, div, px,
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
use taovm_application::{MAX_SIDEBAR_WIDTH, MIN_SIDEBAR_WIDTH, MachineSort};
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
        let favorites = favorite_machines(&ordered, &self.preferences);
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
            list = list.child(self.render_group_header(
                "favorites",
                "收藏",
                favorites.len(),
                self.preferences.favorites_collapsed,
                cx,
            ));
            if !self.preferences.favorites_collapsed {
                list = list.children(favorites.iter().map(|machine| {
                    self.render_machine_row(cx, machine, self.preferences.is_favorite(machine.id()))
                }));
            }
        }

        list = list.child(self.render_group_header(
            "machines",
            "我的虚拟机",
            ordered.len(),
            self.preferences.machines_collapsed,
            cx,
        ));
        if !self.preferences.machines_collapsed {
            list = list.children(ordered.iter().map(|machine| {
                self.render_machine_row(cx, machine, self.preferences.is_favorite(machine.id()))
            }));
        }

        if ordered.is_empty() && !query.is_empty() {
            list = list.child(self.render_sidebar_empty(&query, cx));
        }

        list = list
            .track_focus(&self.list_focus)
            .on_key_down(cx.listener(Self::on_list_key_down));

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
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.select_machine(id, window, cx);
                    })),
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
                    _ => this.preferences.machines_collapsed = !this.preferences.machines_collapsed,
                }
                this.persist_preferences(cx);
                cx.notify();
            }))
    }

    /// One machine row, or the inline rename editor when this row is being
    /// renamed. Status is shown as dot plus text, never color alone.
    fn render_machine_row(
        &self,
        cx: &mut Context<Self>,
        machine: &Machine,
        favorite: bool,
    ) -> AnyElement {
        let id = machine.id();
        let selected = self.selected == Some(id);
        let console_active = self.installation.view(id).is_some_and(|view| {
            view.status
                .value
                .as_ref()
                .is_some_and(|status| status.active)
                || view.install.status == TaskStatus::Running
        });
        let install_ready = self.install_ready(id);
        let renaming = self
            .rename
            .as_ref()
            .is_some_and(|rename| rename.machine_id == id);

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
        let state = machine.state();
        let context_machine = machine.clone();
        let sort = self.preferences.sort;
        let name = machine.name().as_str().to_owned();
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
            .on_click(cx.listener(move |this, event: &ClickEvent, window, cx| {
                let double = matches!(event, ClickEvent::Mouse(mouse) if mouse.up.click_count >= 2);
                if this.select_machine(id, window, cx) && double {
                    this.begin_rename(window, cx);
                }
            }))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |this, _, window, cx| {
                    this.select_machine(id, window, cx);
                }),
            )
            .context_menu(move |menu, _, _| {
                machine_menu(
                    menu,
                    menu_weak.clone(),
                    &context_machine,
                    MachineMenuContext {
                        favorite,
                        sort,
                        state,
                        console_active,
                        install_ready,
                    },
                )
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
                                            .bg(components::status_color(cx, state)),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(cx.theme().muted_foreground)
                                            .child(state.label()),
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

    /// Move a machine in manual order and persist. Selecting manual sort is an
    /// explicit menu action; without it a move would not change the display.
    fn move_manual(&mut self, id: MachineId, delta: isize, cx: &mut Context<Self>) {
        // Materialize the currently displayed order before moving so the first
        // "up" on a machine that was never dragged has a real previous neighbor
        // instead of falling back to name order or jumping to the top.
        let ordered = ordered_machines(
            &self.machines,
            "",
            self.preferences.sort,
            &self.preferences.manual_order,
        );
        for machine in ordered {
            if !self.preferences.manual_order.contains(&machine.id()) {
                self.preferences.manual_order.push(machine.id());
            }
        }
        self.preferences.move_manual(id, delta);
        self.persist_preferences(cx);
        cx.notify();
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

    /// Open the snapshot limitation from a row menu. The page itself carries the
    /// same explanation, so this is consistent from both entry points.
    fn snapshot_limitation(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_limitation(
            "快照暂不可用",
            "快照暂不可用。安装系统并配置运行环境后，才能创建或恢复快照。",
            window,
            cx,
        );
    }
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
    } = context;
    let id = machine.id();
    let settled = state.is_settled();
    // 启动入口只做结构性判断：运行时已绑定、状态已结算。真正的证据（安装 Ready、
    // 介质/运行时闸门、WHPX）由引擎在启动前重新探测；这里不能先替它下结论。
    let can_start = settled && machine.runtime().is_some();
    // 已经读到安装状态且未到 Ready：入口改为“去安装”，不直接发起一次注定失败
    // 的启动。`None` 表示尚未读/读取失败，不能据此把入口藏起来。
    let needs_install = settled && install_ready == Some(false);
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
            disabled_menu_item("启动", "需先配置运行环境")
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
                let _ = snapshot_weak.update(cx, |this, cx| this.snapshot_limitation(window, cx));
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
            .item(PopupMenuItem::new("上移").on_click(move |_, _window, cx| {
                let _ = up_weak.update(cx, |this, cx| this.move_manual(id, -1, cx));
            }))
            .item(PopupMenuItem::new("下移").on_click(move |_, _window, cx| {
                let _ = down_weak.update(cx, |this, cx| this.move_manual(id, 1, cx));
            }));
    } else {
        menu = menu
            .item(disabled_menu_item("上移", "先切换到手动排序"))
            .item(disabled_menu_item("下移", "先切换到手动排序"));
    }

    menu.separator()
        .item(disabled_menu_item("打开所在目录", "系统文件夹入口暂不可用"))
        .item(disabled_menu_item(
            "从列表移除",
            "当前版本不提供永久删除；不会改动磁盘",
        ))
        .item(disabled_menu_item(
            "删除虚拟机",
            "删除需要独立确认与磁盘清理设计",
        ))
        .item(disabled_menu_item("查看日志", "配置运行环境后才有日志"))
        .item(disabled_menu_item("复制 SSH 命令", "远程登录暂不可用"))
}
