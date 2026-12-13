// @author kongweiguang

//! Native settings window.
//!
//! Settings is a separate GPUI window with its own focus domain. Appearance is
//! the only setting that is fully persisted in this phase; every other category
//! either shows a real read-only fact (data root, shortcuts, host) or names the
//! missing backend. There are no decorative switches that do nothing.

use crate::{actions::CloseOverlay, components};
use ::gpui::{
    AnyElement, AnyWindowHandle, App, Context, Entity, FocusHandle, Focusable, IntoElement,
    ParentElement as _, Render, Styled as _, Subscription, Window, div, px,
};
use gpui_kit::component::{
    ActiveTheme as _, IconName, Selectable as _, Sizable as _, StyledExt as _, TitleBar,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    v_flex,
};
use gpui_kit::*;
use taovm_domain::HostPlatform;

mod sections;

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

    /// 搜索关键词；只用于分类过滤，不参与持久化。
    fn keywords(self) -> &'static str {
        match self {
            Self::General => "启动 窗口 语言 托盘 恢复",
            Self::Appearance => "浅色 深色 跟随系统 主题 减少动画 密度",
            Self::Defaults => "默认 处理器 内存 磁盘 网络 新建",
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
    _search_subscription: Subscription,
}

impl SettingsView {
    /// Build the window with the requested category preselected. The caller
    /// supplies already-loaded startup notices and the data-root label.
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        host: HostPlatform,
        section: SettingsSection,
        data_root: String,
        notices: Vec<String>,
        parent_window: AnyWindowHandle,
    ) -> Self {
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("搜索设置"));
        let subscription = cx.subscribe_in(
            &search,
            window,
            |_this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    cx.notify();
                }
            },
        );
        let focus_handle = cx.focus_handle();
        let initial_focus = focus_handle.clone();
        window.defer(cx, move |window, cx| {
            window.focus(&initial_focus, cx);
        });
        let parent_for_close = parent_window;
        window.on_window_should_close(cx, move |_window, cx| {
            let _ = parent_for_close.update(cx, |_, window, _| window.activate_window());
            true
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
            _search_subscription: subscription,
        }
    }

    /// Select a category from another window, such as the status-bar MCP entry.
    /// Clear the search on the next frame so the requested category is visible.
    pub(crate) fn set_section(&mut self, section: SettingsSection) {
        self.section = section;
        self.clear_search_pending = true;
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
        cx.notify();
    }

    /// Title bar for the independent settings window.
    fn render_title_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        TitleBar::new().child(
            h_flex()
                .w_full()
                .h_full()
                .items_center()
                .gap_2()
                .pr_2()
                .child(components::themed_brand_mark(px(20.), cx))
                .child(div().text_size(px(13.)).font_semibold().child("设置")),
        )
    }

    /// Left navigation with a search field at the top. At narrow widths the nav
    /// stays readable because this window has a 720px minimum.
    fn render_nav(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let query = self.query(cx);
        let mut nav = v_flex()
            .id("settings-nav")
            .w(px(208.))
            .h_full()
            .flex_shrink_0()
            .overflow_y_scroll()
            .gap_1()
            .p_3()
            .bg(cx.theme().sidebar)
            .border_r_1()
            .border_color(cx.theme().sidebar_border)
            .child(Input::new(&self.search).small().w_full());
        for section in SettingsSection::ALL {
            if !query.is_empty() && !section.matches(&query) {
                continue;
            }
            nav = nav.child(
                Button::new(format!("settings-nav-{}", section.label()))
                    .ghost()
                    .small()
                    .w_full()
                    .justify_start()
                    .label(section.label())
                    .selected(self.section == section && query.is_empty())
                    .on_click(
                        cx.listener(move |this, _, window, cx| this.select(section, window, cx)),
                    ),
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

impl Render for SettingsView {
    /// Compose title bar, nav and one scrolling content column.
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if std::mem::take(&mut self.clear_search_pending) {
            self.search
                .update(cx, |state, cx| state.set_value("", window, cx));
        }
        v_flex()
            .id("taovm-settings")
            .size_full()
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(|this, _: &CloseOverlay, window, _cx| {
                let _ = this
                    .parent_window
                    .update(_cx, |_, window, _| window.activate_window());
                window.remove_window();
            }))
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.render_title_bar(cx))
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
