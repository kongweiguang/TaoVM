// @author kongweiguang

//! Dialogs and child native windows.
//!
//! The wizard and settings are real GPUI windows, not page overlays: they own
//! their focus domain and can be moved independently. About, limitation and
//! diagnostics are modal dialogs because they are short and must return focus to
//! the action that opened them.

use super::installation::TaskStatus;
use super::{ToastKind, Workbench, about_scroll_height, dialog_width, shortcut_row};
use crate::{
    PRODUCT_NAME, components, desktop::DesktopView, settings, shortcuts, wizard::WizardView,
};
use ::gpui::{
    AnyWindowHandle, App, Bounds, Context, ParentElement as _, Styled as _, Window, WindowBounds,
    WindowOptions, div, point, px, size,
};
use gpui_kit::component::{
    ActiveTheme as _, StyledExt as _, TitleBar, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use taovm_application::WorkspaceDiagnostics;

impl Workbench {
    /// P10：打开这台机器的桌面观察窗口。只有活动安装/恢复任务才允许打开；
    /// 窗口会显示 QMP 单帧，不可用时给出原因与重试，不伪造画面。
    pub(super) fn open_desktop_id(
        &mut self,
        id: taovm_domain::MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(machine) = self.machines.iter().find(|machine| machine.id() == id) else {
            self.show_toast("先选择一台虚拟机", ToastKind::Info, cx);
            return;
        };
        let ubuntu_session = self
            .ubuntu
            .status
            .as_ref()
            .filter(|status| status.machine_id == id)
            .and_then(|status| status.session.clone());
        let available = self.installation.view(id).is_some_and(|view| {
            view.status
                .value
                .as_ref()
                .is_some_and(|status| status.active)
                || view.install.status == TaskStatus::Running
        }) || ubuntu_session
            .as_ref()
            .is_some_and(|view| view.console_session > 0);
        if !available {
            self.show_toast(
                if machine.spec().guest.family == taovm_domain::GuestFamily::Linux {
                    if ubuntu_session.is_some() {
                        "控制台正在准备；稍后刷新状态后再打开"
                    } else {
                        "先开始只读试用；控制台就绪后可打开"
                    }
                } else {
                    "后台恢复/首次启动任务未运行；先开始安装并等待 QEMU 启动，桌面窗口不会自行启动进程"
                },
                ToastKind::Info,
                cx,
            );
            return;
        }
        if let Some(handle) = self
            .desktop_windows
            .get(&id)
            .copied()
            .filter(|handle| window_exists(cx, *handle))
        {
            let _ = handle.update(cx, |_, window, _| window.activate_window());
            self.show_toast("桌面窗口已打开", ToastKind::Info, cx);
            return;
        }
        self.desktop_windows.remove(&id);
        let backend = self.backend.clone();
        let machine_id = id;
        let name = machine.name().as_str().to_owned();
        let parent = window.bounds();
        let options =
            child_window_options(parent, &format!("{name} — 桌面"), 1120., 760., 790., 560.);
        match gpui_kit::open_window(options, cx, move |window, cx| {
            cx.new(|cx| DesktopView::new(window, cx, backend, machine_id, name))
        }) {
            Ok((handle, view)) => {
                self.desktop_windows.insert(id, handle);
                view.update(cx, |view, cx| view.start(cx));
            }
            Err(error) => {
                self.show_toast(format!("无法打开桌面窗口：{error}"), ToastKind::Info, cx);
            }
        }
    }

    /// Open the four-step wizard as a separate window. If it is already open, do
    /// not create a second draft; the existing window stays where it is.
    pub(super) fn open_wizard(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.config_has_unsaved_changes(cx) {
            self.show_toast("请先保存或放弃配置更改", ToastKind::Info, cx);
            return;
        }
        if let Some(handle) = self
            .wizard_window
            .filter(|handle| window_exists(cx, *handle))
        {
            let _ = handle.update(cx, |_, window, _| window.activate_window());
            self.show_toast("新建虚拟机窗口已打开", ToastKind::Info, cx);
            return;
        }
        self.wizard_window = None;

        let backend = self.backend.clone();
        let host = self.host;
        let names = self
            .machines
            .iter()
            .map(|machine| machine.name().key())
            .collect::<Vec<_>>();
        let parent = window.bounds();
        let options = child_window_options(parent, "新建虚拟机", 900., 716., 640., 560.);
        let weak = cx.entity().downgrade();
        let parent_window = window.window_handle();
        let defaults = self.preferences.new_machine_defaults.clone();
        match gpui_kit::open_window(options, cx, move |window, cx| {
            cx.new(|cx| {
                WizardView::new(
                    window,
                    cx,
                    backend,
                    weak,
                    parent_window,
                    host,
                    defaults,
                    names,
                )
            })
        }) {
            Ok((handle, _)) => {
                self.wizard_window = Some(handle);
            }
            Err(error) => {
                self.show_toast(
                    format!("无法打开新建虚拟机窗口：{error}"),
                    ToastKind::Info,
                    cx,
                );
            }
        }
    }

    /// Open settings as a separate native window at the requested category.
    pub(super) fn open_settings(
        &mut self,
        section: settings::SettingsSection,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(handle) = self
            .settings_window
            .filter(|handle| window_exists(cx, *handle))
        {
            if let Some(entity) = self.settings_entity.clone() {
                entity.update(cx, |view, cx| {
                    view.set_section(section, cx);
                    cx.notify();
                });
            }
            let _ = handle.update(cx, |_, window, _| window.activate_window());
            self.show_toast("设置窗口已打开", ToastKind::Info, cx);
            return;
        }
        self.settings_window = None;
        self.settings_entity = None;

        let data_root = self.backend.data_root_display();
        let host = self.host;
        let notices = self.startup_notices.clone();
        let parent = window.bounds();
        let options = child_window_options(parent, "设置", 950., 680., 720., 560.);
        let parent_window = window.window_handle();
        // The probe runs through the application backend, never from the view.
        // The explicit asset paths come from preferences so a user does not have
        // to retype them after every restart.
        let backend = self.backend.clone();
        let host_probe = self.preferences.host_probe.clone();
        // The settings page is the user channel for AI control. It gets the
        // desktop's local control host, not a second pipe or a second registry.
        let control = self.control.clone();
        match gpui_kit::open_window(options, cx, move |window, cx| {
            cx.new(|cx| {
                settings::SettingsView::new(
                    window,
                    cx,
                    settings::SettingsSeed {
                        host,
                        section,
                        data_root,
                        notices,
                        parent_window,
                        backend,
                        control,
                        host_probe_request: host_probe,
                    },
                )
            })
        }) {
            Ok((handle, settings)) => {
                self.settings_window = Some(handle);
                self.settings_entity = Some(settings);
            }
            Err(error) => {
                self.show_toast(format!("无法打开设置窗口：{error}"), ToastKind::Info, cx);
            }
        }
    }

    /// About panel doubles as the keyboard reference. It is the only in-app
    /// place besides menus where shortcut labels appear. The identity/summary
    /// and footer stay outside the scroll viewport so the close button never sits
    /// against the last shortcut row at 790×600 or 960×700.
    pub(super) fn open_about(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let width = dialog_width(window.bounds().size.width, 470.);
        let shortcuts_max_height = about_scroll_height(window.bounds().size.height);
        let weak = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let close_weak = weak.clone();
            dialog
                .title(format!("关于 {PRODUCT_NAME}"))
                .width(width)
                .child(
                    v_flex()
                        .gap_3()
                        .w_full()
                        .child(about_identity(cx))
                        .child(
                            div()
                                .w_full()
                                .text_size(px(12.))
                                .line_height(px(18.))
                                .text_color(cx.theme().muted_foreground)
                                .child(ABOUT_SUMMARY),
                        )
                        .child(div().h(px(1.)).w_full().bg(cx.theme().border))
                        .child(
                            v_flex()
                                .w_full()
                                .gap_2()
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .font_semibold()
                                        .text_color(cx.theme().muted_foreground)
                                        .child("快捷键"),
                                )
                                .child(
                                    div()
                                        .id("about-scroll")
                                        .w_full()
                                        .max_h(shortcuts_max_height)
                                        .overflow_y_scroll()
                                        .pr_1()
                                        .pb_1()
                                        .child(about_shortcuts(cx)),
                                ),
                        )
                        .child(div().h(px(1.)).w_full().bg(cx.theme().border))
                        .child(h_flex().w_full().justify_end().child(
                            Button::new("about-close").primary().label("关闭").on_click(
                                move |_, window, cx| {
                                    Workbench::close_dialog_with_focus(&close_weak, window, cx)
                                },
                            ),
                        )),
                )
        });
    }

    /// Short, explicit limitation dialog. It names the missing backend and the
    /// next step instead of leaving a clicked control without feedback.
    pub(super) fn open_limitation(
        &mut self,
        title: impl Into<SharedString>,
        body: impl Into<SharedString>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let title = title.into();
        let body = body.into();
        let width = dialog_width(window.bounds().size.width, 520.);
        let weak = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let close_weak = weak.clone();
            dialog.title(title.clone()).width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(12.))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child(body.clone()),
                    )
                    .child(
                        h_flex().justify_end().child(
                            Button::new("limitation-close")
                                .primary()
                                .label("知道了")
                                .on_click(move |_, window, cx| {
                                    Workbench::close_dialog_with_focus(&close_weak, window, cx)
                                }),
                        ),
                    ),
            )
        });
    }

    /// 通用确认对话框。
    ///
    /// 为什么需要专用入口而不复用“知道了”提示：放弃未确认运行是不可撤销的状态
    /// 写回，必须让用户明确读到检查范围后主动确认；默认操作为“取消”。
    pub(super) fn open_confirmation<F>(
        &mut self,
        title: impl Into<SharedString>,
        body: impl Into<SharedString>,
        confirm_label: &'static str,
        on_confirm: F,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) where
        F: Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
    {
        let title = title.into();
        let body = body.into();
        let width = dialog_width(window.bounds().size.width, 520.);
        let weak = cx.entity().downgrade();
        let on_confirm = std::rc::Rc::new(on_confirm);
        window.open_dialog(cx, move |dialog, _window, cx| {
            let weak = weak.clone();
            let on_confirm = on_confirm.clone();
            dialog.title(title.clone()).width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(12.))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child(body.clone()),
                    )
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("confirm-cancel")
                                    .secondary()
                                    .label("取消")
                                    .on_click(|_, window, cx| window.close_dialog(cx)),
                            )
                            .child(
                                Button::new("confirm-ok")
                                    .primary()
                                    .label(confirm_label)
                                    .on_click(move |_, window, cx| {
                                        window.close_dialog(cx);
                                        let _ = weak.update(cx, |this, cx| {
                                            on_confirm(this, window, cx);
                                        });
                                    }),
                            ),
                    ),
            )
        });
    }

    /// Fetch storage diagnostics off the UI thread, then open a dialog with the
    /// result. The busy flag prevents repeated clicks from queuing several reads.
    pub(super) fn open_diagnostics(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            self.show_toast("请等待当前操作完成", ToastKind::Info, cx);
            return;
        }
        self.busy = Some(super::BusyKind::Diagnostics);
        let backend = self.backend.clone();
        let mut notices = self.startup_notices.clone();
        notices.extend(
            self.load_issues
                .iter()
                .map(|issue| format!("读取记录失败：{}", issue.message)),
        );
        let pref_error = self.pref_error.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.diagnostics() })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = None;
                let result = result.map_err(crate::error::UiError::from);
                this.open_diagnostics_dialog(result, notices, pref_error, window, cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// Render the diagnostics result. Absolute paths are limited to the data root
    /// label; record payloads and credentials never enter this panel.
    fn open_diagnostics_dialog(
        &mut self,
        result: Result<WorkspaceDiagnostics, crate::error::UiError>,
        notices: Vec<String>,
        pref_error: Option<crate::error::UiError>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let width = dialog_width(window.bounds().size.width, 560.);
        let data_root = self.backend.data_root_display();
        // The host probe has its own cancellable surface in settings. The dialog
        // links there instead of starting a second worker whose lifetime would be
        // tied to a modal that can be dismissed mid-run.
        let weak = cx.entity().downgrade();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let mut body = v_flex().w_full().gap_2();
            let close_weak = weak.clone();
            body = body.child(row(cx, "数据目录", data_root.clone(), true));
            body = body.child(row(cx, "宿主探测", "设置 → 运行环境", false));
            match &result {
                Ok(diagnostics) => {
                    body = body
                        .child(row(
                            cx,
                            "格式版本",
                            diagnostics.schema_version.to_string(),
                            false,
                        ))
                        .child(row(cx, "日志模式", diagnostics.journal_mode.clone(), true))
                        .child(row(
                            cx,
                            "虚拟机记录",
                            diagnostics.machine_count.to_string(),
                            false,
                        ))
                        .child(row(
                            cx,
                            "运行时记录",
                            diagnostics.runtime_count.to_string(),
                            false,
                        ))
                        .child(row(cx, "完整性检查", diagnostics.quick_check.clone(), true));
                }
                Err(error) => {
                    body = body.child(
                        v_flex()
                            .gap_1()
                            .p_3()
                            .rounded(px(8.))
                            .bg(cx.theme().danger.alpha(0.08))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_semibold()
                                    .text_color(cx.theme().danger)
                                    .child(error.message.clone()),
                            )
                            .when_some(error.hint.clone(), |this, hint| {
                                this.child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(hint),
                                )
                            }),
                    );
                }
            }
            if !notices.is_empty() {
                body = body.child(
                    div()
                        .text_size(px(11.5))
                        .font_semibold()
                        .text_color(cx.theme().muted_foreground)
                        .child(format!("诊断提示（{}）", notices.len())),
                );
                for notice in &notices {
                    body = body.child(
                        div()
                            .text_size(px(11.5))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(notice.clone()),
                    );
                }
            }
            if let Some(error) = &pref_error {
                body = body.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().warning)
                        .child(format!("工作台偏好保存失败：{}", error.message)),
                );
            }
            let retry = result.is_err();
            dialog.title("诊断").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .id("diagnostics-scroll")
                            .max_h(px(380.))
                            .overflow_y_scroll()
                            .child(body),
                    )
                    .when(retry, |this| {
                        this.child(
                            div()
                                .text_size(px(11.5))
                                .text_color(cx.theme().muted_foreground)
                                .child("关闭后从状态栏再次打开诊断即可重试。"),
                        )
                    })
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child({
                                let weak = weak.clone();
                                Button::new("diagnostics-open-runtime")
                                    .secondary()
                                    .label("打开运行环境")
                                    .tooltip("宿主探测结果、取消与重试在设置 → 运行环境")
                                    .on_click(move |_, window, cx| {
                                        window.close_dialog(cx);
                                        if let Some(this) = weak.upgrade() {
                                            this.update(cx, |this, cx| {
                                                this.open_settings(
                                                    settings::SettingsSection::Runtime,
                                                    window,
                                                    cx,
                                                );
                                            });
                                        }
                                    })
                            })
                            .child(
                                Button::new("diagnostics-close")
                                    .primary()
                                    .label("关闭")
                                    .on_click(move |_, window, cx| {
                                        Workbench::close_dialog_with_focus(&close_weak, window, cx)
                                    }),
                            ),
                    ),
            )
        });
    }
}

/// One diagnostics label/value row.
fn row(
    cx: &App,
    label: impl Into<SharedString>,
    value: impl Into<SharedString>,
    mono: bool,
) -> impl IntoElement {
    components::info_row(cx, label, value, mono)
}

/// Durable one-sentence product summary shared by the F1 About dialog. It must
/// not enumerate current capabilities or unready subsystems: those lists go stale
/// quickly and already contradicted the shipped implementation.
pub(super) const ABOUT_SUMMARY: &str = crate::PRODUCT_SUMMARY;

/// Brand, product name and version block. Kept separate from the scroll viewport
/// so the product identity remains visible while longer shortcut lists scroll.
fn about_identity(cx: &App) -> impl IntoElement {
    h_flex()
        .items_center()
        .gap_3()
        .child(components::themed_brand_mark(px(48.), cx))
        .child(
            v_flex()
                .gap_1()
                .child(div().text_size(px(16.)).font_semibold().child(PRODUCT_NAME))
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child(format!("版本 {}", env!("CARGO_PKG_VERSION"))),
                ),
        )
}

/// Compact shortcut reference inside About. Rows use the same labels as the
/// registered bindings so the reference cannot drift from actual shortcuts.
fn about_shortcuts(cx: &App) -> impl IntoElement {
    v_flex()
        .w_full()
        .gap_1()
        .child(shortcut_row(cx, "新建虚拟机", shortcuts::NEW_MACHINE_LABEL))
        .child(shortcut_row(
            cx,
            "重命名所选虚拟机",
            shortcuts::RENAME_SELECTED_LABEL,
        ))
        .child(shortcut_row(
            cx,
            "收起 / 展开侧栏",
            shortcuts::TOGGLE_SIDEBAR_LABEL,
        ))
        .child(shortcut_row(cx, "聚焦搜索", shortcuts::FOCUS_SEARCH_LABEL))
        .child(shortcut_row(
            cx,
            "列表中上移（手动排序）",
            shortcuts::MOVE_MACHINE_UP_LABEL,
        ))
        .child(shortcut_row(
            cx,
            "列表中下移（手动排序）",
            shortcuts::MOVE_MACHINE_DOWN_LABEL,
        ))
        .child(shortcut_row(
            cx,
            "循环切换外观",
            shortcuts::CYCLE_APPEARANCE_LABEL,
        ))
        .child(shortcut_row(cx, "关于", shortcuts::SHOW_ABOUT_LABEL))
        .child(shortcut_row(
            cx,
            "关闭弹窗 / 清除搜索",
            shortcuts::CLOSE_OVERLAY_LABEL,
        ))
}

/// Whether a stored window handle still refers to a live window.
pub(super) fn window_exists(cx: &App, handle: AnyWindowHandle) -> bool {
    cx.windows()
        .iter()
        .any(|candidate| candidate.window_id() == handle.window_id())
}

/// Create window options centered on the parent, bounded so the child always fits
/// inside the caller's window even at the minimum size.
fn child_window_options(
    parent: Bounds<Pixels>,
    title: &str,
    preferred_width: f32,
    preferred_height: f32,
    min_width: f32,
    min_height: f32,
) -> WindowOptions {
    let width = preferred_width.min((parent.size.width.as_f32() - 40.).max(320.));
    let height = preferred_height.min((parent.size.height.as_f32() - 24.).max(240.));
    let origin = point(
        px(parent.origin.x.as_f32() + (parent.size.width.as_f32() - width) / 2.),
        px(parent.origin.y.as_f32() + (parent.size.height.as_f32() - height) / 2.),
    );
    let mut options = TitleBar::window_options();
    options.window_bounds = Some(WindowBounds::Windowed(Bounds::new(
        origin,
        size(px(width), px(height)),
    )));
    options.window_min_size = Some(size(px(min_width.min(width)), px(min_height.min(height))));
    options.titlebar = Some(TitlebarOptions {
        title: Some(title.into()),
        ..TitleBar::title_bar_options()
    });
    options
}

#[cfg(test)]
mod tests {
    use super::ABOUT_SUMMARY;

    /// F1 About is a durable one-sentence product description: no stale
    /// not-ready list, no stale capability inventory and no internal enum names.
    #[test]
    fn about_summary_is_one_durable_sentence() {
        assert_eq!(ABOUT_SUMMARY.matches('。').count(), 1);
        assert!(ABOUT_SUMMARY.ends_with('。'));
        for stale in [
            "只读桌面观察",
            "尚未就绪",
            "图片/文件剪贴板",
            "文件传输",
            "独立应用窗口",
            "MCP",
            "Ready",
        ] {
            assert!(!ABOUT_SUMMARY.contains(stale), "stale phrase: {stale}");
        }
    }
}
