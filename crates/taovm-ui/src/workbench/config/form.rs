// @author kongweiguang

//! Config form rendering. The editor state and persistence path stay in the
//! parent module; this file only maps fields to controls and effects.

use super::super::{DetailTab, WorkspacePage};
use super::{ConfigCategory, ConfigEditor, FieldId, Workbench};
use crate::{
    components,
    model::{self, LayoutMetrics},
};
use ::gpui::{AnyElement, App, Context, IntoElement, ParentElement as _, Styled as _, div, px};
use gpui_kit::assets::IconName as AssetIconName;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, IconName, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::Input,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use taovm_domain::{
    ChangeEffect, ClipboardPolicy, ConfigField, GuestFamily, LifecycleState, Machine, NetworkMode,
};

impl Workbench {
    /// Render the four task-oriented groups with one dirty-state action bar.
    /// Field applicability and effect badges come from the machine/domain state,
    /// not from separate UI-only capability tables.
    pub(crate) fn render_config(
        &self,
        machine: &Machine,
        cx: &mut Context<Self>,
        metrics: LayoutMetrics,
    ) -> AnyElement {
        let Some(editor) = self.config.as_ref() else {
            return v_flex()
                .w_full()
                .p_6()
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child("正在准备配置…"),
                )
                .into_any_element();
        };
        let query = editor.search.read(cx).value().trim().to_lowercase();
        let fields: Vec<FieldId> = FieldId::ALL
            .into_iter()
            .filter(|field| field.is_applicable(machine.spec().guest))
            .filter(|field| {
                if query.is_empty() {
                    field.category() == editor.category
                } else {
                    field.matches(&query)
                }
            })
            .collect();

        let narrow = metrics.narrow;
        // 三个派生值都直接来自 P04 状态：dirty 来自草稿与已提交 spec 的对比，
        // pending 来自待生效列表。界面不再自建“大概改了什么”的判断。
        let dirty = self.config_has_unsaved_changes(cx);
        let pending = model::pending_rows(machine);
        let pending_fields: Vec<ConfigField> = pending.iter().map(|row| row.field).collect();
        let has_pending_records = !machine.pending().is_empty();
        let nav = self.render_config_nav(editor, &query, narrow, &pending_fields, cx);

        let mut form = v_flex().flex_1().min_w_0().gap_4();
        // Pending values remain visible when present, but the old generic
        // hot-update banner is gone; only constrained running fields get badges.
        if has_pending_records {
            form = form.child(self.render_pending_panel(machine, &pending, cx));
        }
        form = form.child(
            h_flex()
                .items_center()
                .justify_between()
                .gap_3()
                .child(components::section_heading(
                    cx,
                    if query.is_empty() {
                        editor.category.label().to_owned()
                    } else {
                        format!("搜索结果 · {}", machine.name().as_str())
                    },
                ))
                .when(dirty, |this| {
                    this.child(
                        div()
                            .flex_shrink_0()
                            .px_2()
                            .py_0p5()
                            .rounded(px(9999.))
                            .bg(cx.theme().warning.alpha(0.14))
                            .text_size(px(components::TEXT_CAPTION))
                            .font_medium()
                            .text_color(cx.theme().warning)
                            .child("未保存"),
                    )
                }),
        );
        form = form.child(
            h_flex()
                .items_center()
                .gap_2()
                .child(Input::new(&editor.search).small().w_full())
                .when(!query.is_empty(), |this| {
                    this.child(
                        Button::new("config-search-clear")
                            .secondary()
                            .small()
                            .label("清除")
                            .on_click(cx.listener(|this, _, window, cx| {
                                if let Some(editor) = this.config.as_ref() {
                                    editor
                                        .search
                                        .update(cx, |state, cx| state.set_value("", window, cx));
                                }
                                cx.notify();
                            })),
                    )
                }),
        );

        if fields.is_empty() {
            form = form.child(components::empty_state(
                cx,
                IconName::Search,
                "没有匹配的配置项",
                "清除搜索词或选择其他分类。",
                None,
            ));
        }

        for field in fields {
            if !query.is_empty() {
                form = form.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .font_semibold()
                        .text_color(cx.theme().muted_foreground)
                        .child(field.category().label()),
                );
            }
            form = form.child(self.render_config_field(editor, field, &pending, cx));
        }

        // The action bar stays visually anchored at the end of the form. The
        // primary action and discard action appear together only for a dirty draft;
        // recommendation remains a quiet, always-available secondary action.
        form = form.child(
            h_flex()
                .w_full()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_3()
                .mt_2()
                .px_3()
                .py_3()
                .border_t_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().group_box)
                .child(
                    Button::new("config-recommended")
                        .ghost()
                        .small()
                        .label("恢复推荐配置")
                        .disabled(self.busy.is_some())
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.restore_recommended_config(window, cx)
                        })),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .justify_end()
                        .gap_2()
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(if dirty {
                                    cx.theme().warning
                                } else {
                                    cx.theme().muted_foreground
                                })
                                .child(if dirty {
                                    "有未保存的更改"
                                } else {
                                    "所有更改已保存"
                                }),
                        )
                        .when(dirty, |this| {
                            this.child(
                                Button::new("config-reset")
                                    .ghost()
                                    .small()
                                    .label("放弃更改")
                                    .disabled(self.busy.is_some())
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.reset_config_draft(window, cx)
                                    })),
                            )
                        })
                        .child(
                            Button::new("config-save")
                                .primary()
                                .small()
                                .label("保存更改")
                                .disabled(self.busy.is_some() || !dirty)
                                .when(!dirty, |this| this.tooltip("没有未保存的更改"))
                                .when(self.busy.is_some(), |this| {
                                    this.tooltip("请等待当前操作完成")
                                })
                                .on_click(
                                    cx.listener(|this, _, window, cx| this.save_config(window, cx)),
                                ),
                        ),
                ),
        );

        if narrow {
            // 窄窗口把分类导航换成可换行的横向条，避免 164px 导航与字段控件
            // 互相挤压造成裁切。
            v_flex()
                .w_full()
                .gap_3()
                .child(nav)
                .child(form)
                .into_any_element()
        } else {
            h_flex()
                .w_full()
                .items_start()
                .gap_4()
                .child(nav)
                .child(form)
                .into_any_element()
        }
    }

    /// 配置分类导航。宽窗竖排、窄窗横向换行，两者复用 Settings 的左对齐
    /// 图标行、选中态与同一份分类表，避免分叉出两套导航行为或居中标签。
    fn render_config_nav(
        &self,
        editor: &ConfigEditor,
        query: &str,
        narrow: bool,
        pending: &[ConfigField],
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let selected = |category: ConfigCategory| editor.category == category && query.is_empty();
        let mut buttons = Vec::new();
        for category in ConfigCategory::ALL {
            // 分类导航的待应用圆点与字段对照表共用同一份待生效列表，
            // 不会出现“导航上有圆点、列表里找不到对应项”。
            let deferred = category_has_pending(category, pending);
            buttons.push(
                components::navigation_row(
                    format!("config-cat-{}", category.label()),
                    config_category_icon(category),
                    category.label(),
                    selected(category),
                    cx,
                )
                .when(narrow, |this| this.w_auto())
                .accessibility_label(if deferred {
                    format!("{}，有待应用更改", category.label())
                } else {
                    category.label().to_owned()
                })
                .when(deferred, |this| {
                    this.child(div().size(px(5.)).rounded(px(2.5)).bg(cx.theme().warning))
                })
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.set_config_category(category, window, cx)
                })),
            );
        }
        if narrow {
            h_flex()
                .w_full()
                .flex_wrap()
                .gap_1()
                .children(buttons)
                .into_any_element()
        } else {
            v_flex()
                .w(px(164.))
                .flex_shrink_0()
                .gap_1()
                .p_2()
                .rounded(px(10.))
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().group_box)
                .children(buttons)
                .into_any_element()
        }
    }

    /// 待应用对照：逐项列出当前值与重启后才会写入的值，并提供风险明确的重启
    /// 并应用、可安全取消以及只删除待应用记录的放弃入口。
    ///
    /// 按钮不按“有启动引擎”一概而论：只有当前值与待应用值确有差异、机器处于已确认
    /// 的运行/暂停会话、构建层引擎可用且机器级启动能力可用时才出现“重启并应用”；
    /// 其它状态只显示原因与放弃。当前值与待应用值一致时也说明无需重启，不用一个
    /// 假差异诱导用户关机。
    fn render_pending_panel(
        &self,
        machine: &Machine,
        pending: &[model::PendingRow],
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let details_open = self.config_limits_open;
        let mut rows = v_flex().w_full().gap_1();
        if !pending.is_empty() && details_open {
            rows = rows.child(
                h_flex()
                    .w_full()
                    .gap_2()
                    .child(
                        div()
                            .w(px(96.))
                            .flex_shrink_0()
                            .text_size(px(components::TEXT_CAPTION))
                            .font_semibold()
                            .text_color(cx.theme().muted_foreground)
                            .child("配置项"),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(components::TEXT_CAPTION))
                            .font_semibold()
                            .text_color(cx.theme().muted_foreground)
                            .child("当前值"),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(components::TEXT_CAPTION))
                            .font_semibold()
                            .text_color(cx.theme().muted_foreground)
                            .child("待应用（下次启动）"),
                    ),
            );
            for row in pending {
                rows = rows.child(
                    h_flex()
                        .w_full()
                        .items_start()
                        .gap_2()
                        .py_1()
                        .border_t_1()
                        .border_color(cx.theme().border.alpha(0.55))
                        .child(
                            div()
                                .w(px(96.))
                                .flex_shrink_0()
                                .text_size(px(components::TEXT_CAPTION))
                                .font_semibold()
                                .text_color(cx.theme().foreground)
                                .child(row.field.label()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child(row.current.clone()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(px(components::TEXT_CAPTION))
                                .font_medium()
                                .text_color(cx.theme().ring)
                                .child(row.pending.clone()),
                        ),
                );
            }
        }
        let busy = self.busy.is_some();
        let applying = self
            .pending_apply
            .as_ref()
            .is_some_and(|state| state.machine_id == machine.id());
        let cancel_requested = self
            .pending_apply
            .as_ref()
            .is_some_and(|state| state.cancel.is_cancelled());
        let dirty = self.config_has_unsaved_changes(cx);
        let supported_fields = self
            .backend
            .supported_pending_fields_for(machine.spec().guest);
        let (applicable, ignored) = model::pending_rows_split(machine, supported_fields);
        let readiness = model::pending_restart_state(
            machine,
            self.backend.engine_availability(),
            supported_fields,
        );
        let (title, body) = if pending.is_empty() {
            (
                "待应用值与当前值一致".to_owned(),
                "待应用记录与当前配置完全相同，无需重启；清除只删除待应用记录，不影响当前配置和草稿。"
                    .to_owned(),
            )
        } else if ignored.is_empty() {
            (
                format!("有 {} 项配置待下次启动生效", pending.len()),
                "下表对照当前已生效值与待应用值；放弃只删除待应用记录，不改当前配置和草稿。"
                    .to_owned(),
            )
        } else {
            (
                format!(
                    "有 {} 项待应用配置当前引擎不支持，{} 项可应用",
                    ignored.len(),
                    applicable.len()
                ),
                "未支持字段不会参与启动/重启，也不会被标为已生效；请关机后修改或放弃这些记录。"
                    .to_owned(),
            )
        };
        let status_text = if pending.is_empty() {
            "当前值与待应用值一致，无需重启。".to_owned()
        } else if applying {
            if cancel_requested {
                "正在取消…已开始的关机/启动阶段会完成，待应用配置不会丢失。".to_owned()
            } else {
                "正在重启并应用；已开始的阶段不可中断，取消会在下次启动前生效。".to_owned()
            }
        } else {
            match &readiness {
                model::PendingRestartState::Ready => {
                    if ignored.is_empty() {
                        "点击后先检查宿主启动条件，通过后再确认关机重启；来宾中未保存的数据可能丢失，配置仅在启动成功后生效。"
                            .to_owned()
                    } else {
                        let applicable_names = applicable
                            .iter()
                            .map(|row| row.field.label())
                            .collect::<Vec<_>>()
                            .join("、");
                        let ignored_names = ignored
                            .iter()
                            .map(|field| field.label())
                            .collect::<Vec<_>>()
                            .join("、");
                        format!(
                            "本次只会应用：{applicable_names}；{ignored_names} 当前引擎不会消费，重启后仍保持待应用。点击后先检查宿主启动条件再确认。"
                        )
                    }
                }
                model::PendingRestartState::InSync => "当前值与待应用值一致，无需重启。".to_owned(),
                model::PendingRestartState::Inactive(reason)
                | model::PendingRestartState::Unsupported(reason) => reason.clone(),
            }
        };
        let discard_blocked = matches!(
            machine.state(),
            LifecycleState::Starting | LifecycleState::Stopping
        );
        let mut actions = h_flex().items_center().gap_2();
        if !pending.is_empty() {
            actions = actions.child(
                Button::new("config-limits-toggle")
                    .ghost()
                    .small()
                    .label(if details_open {
                        "收起对照"
                    } else {
                        "查看对照"
                    })
                    .on_click(cx.listener(|this, _, _window, cx| this.toggle_config_limits(cx))),
            );
        }
        if applying {
            actions = actions.child(
                Button::new("config-cancel-pending-restart")
                    .secondary()
                    .small()
                    .label(if cancel_requested {
                        "正在取消…"
                    } else {
                        "取消重启"
                    })
                    .disabled(cancel_requested)
                    .when(cancel_requested, |this| {
                        this.tooltip("取消请求已记录；等待当前阶段确认")
                    })
                    .on_click(cx.listener(|this, _, _window, cx| this.cancel_pending_restart(cx))),
            );
        } else {
            if !pending.is_empty() && readiness.can_restart_apply() {
                actions = actions.child(
                    Button::new("config-apply-pending")
                        .secondary()
                        .small()
                        .label("重启并应用")
                        .disabled(busy || dirty)
                        .when(busy, |this| this.tooltip("请等待当前操作完成"))
                        .when(!busy && dirty, |this| {
                            this.tooltip("请先保存或放弃配置更改，再重启并应用")
                        })
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.confirm_pending_restart(window, cx)
                        })),
                );
            }
            actions = actions.child(
                Button::new("config-discard-pending")
                    .secondary()
                    .small()
                    .label(if pending.is_empty() {
                        "清除待应用记录"
                    } else {
                        "放弃待应用更改"
                    })
                    .disabled(busy || discard_blocked)
                    .when(busy, |this| this.tooltip("请等待当前操作完成"))
                    .when(!busy && discard_blocked, |this| {
                        this.tooltip("启动或关机进行中，暂不能放弃待应用配置")
                    })
                    .on_click(cx.listener(|this, _, _window, cx| this.discard_pending_changes(cx))),
            );
        }
        let panel = components::notice_panel(cx, title, body)
            .when(!pending.is_empty() && details_open, |this| this.child(rows))
            .child(
                v_flex()
                    .w_full()
                    .gap_2()
                    .child(
                        div()
                            .min_w_0()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child(status_text),
                    )
                    .child(h_flex().w_full().justify_end().child(actions)),
            );
        panel.into_any_element()
    }

    /// Render one field, or the quiet shares link without a card wrapper.
    /// Effect badges are limited to constraints that apply to a running VM;
    /// stopped machines see the controls without a wall of timing badges.
    fn render_config_field(
        &self,
        editor: &ConfigEditor,
        field: FieldId,
        pending: &[model::PendingRow],
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let label = field.label();
        let effect = field.effect();
        let help = field.help();
        let locked = self.config_field_locked(field.config_field());
        let deferred = pending.iter().find(|row| row.field == field.config_field());
        let running = self
            .selected_machine()
            .is_some_and(|machine| machine.state().is_active());
        let show_effect =
            running && (locked || deferred.is_some() || effect != ChangeEffect::Immediate);

        let control: AnyElement = match field {
            FieldId::Name => Input::new(&editor.name).small().w_full().into_any_element(),
            FieldId::Description => Input::new(&editor.description)
                .small()
                .w_full()
                .into_any_element(),
            FieldId::Guest => readonly_value(cx, editor.base_spec.guest.to_string()),
            FieldId::Cpu => h_flex()
                .w(px(140.))
                .items_center()
                .gap_2()
                .child(Input::new(&editor.cpu).small().w_full().disabled(locked))
                .child(suffix(cx, "核"))
                .into_any_element(),
            FieldId::Memory => h_flex()
                .w(px(160.))
                .items_center()
                .gap_2()
                .child(
                    Input::new(&editor.memory_gb)
                        .small()
                        .w_full()
                        .disabled(locked),
                )
                .child(suffix(cx, "GiB"))
                .into_any_element(),
            FieldId::Disk => h_flex()
                .w(px(160.))
                .items_center()
                .gap_2()
                .child(
                    Input::new(&editor.disk_gb)
                        .small()
                        .w_full()
                        .disabled(locked),
                )
                .child(suffix(cx, "GB"))
                .into_any_element(),
            FieldId::Display => {
                let mut controls = v_flex().items_end().gap_2();
                controls = controls.child(
                    h_flex()
                        .gap_1()
                        .child(
                            components::segment(
                                "config-display-auto",
                                "自动适配",
                                editor.display_auto,
                            )
                            .disabled(locked)
                            .on_click(cx.listener(
                                |this, _, _window, cx| this.set_config_display_auto(true, cx),
                            )),
                        )
                        .child(
                            components::segment(
                                "config-display-fixed",
                                "固定",
                                !editor.display_auto,
                            )
                            .disabled(locked)
                            .on_click(cx.listener(
                                |this, _, _window, cx| this.set_config_display_auto(false, cx),
                            )),
                        ),
                );
                if !editor.display_auto {
                    controls = controls.child(
                        h_flex()
                            .gap_1()
                            .items_center()
                            .child(
                                Input::new(&editor.display_width)
                                    .small()
                                    .w(px(90.))
                                    .disabled(locked),
                            )
                            .child(suffix(cx, "×"))
                            .child(
                                Input::new(&editor.display_height)
                                    .small()
                                    .w(px(90.))
                                    .disabled(locked),
                            ),
                    );
                }
                controls.into_any_element()
            }
            FieldId::Network => {
                let mut controls = v_flex().items_end().gap_2();
                // 能力闸门来自后端按来宾家族返回的网络能力，不在界面里自建
                // “哪些模式能用”的判断：Ubuntu 只支持断开，macOS 只支持 NAT。
                let network_scope = self.backend.network_scope_for(editor.base_spec.guest);
                let choices = [
                    (NetworkMode::Nat, "NAT"),
                    (
                        NetworkMode::Bridged {
                            interface: String::new(),
                        },
                        "桥接",
                    ),
                    (NetworkMode::HostOnly, "仅主机"),
                    (NetworkMode::Disconnected, "断开"),
                ];
                let mut segments = h_flex().gap_1();
                for (choice, label) in choices {
                    let selected =
                        std::mem::discriminant(&editor.network) == std::mem::discriminant(&choice);
                    let supported = network_scope.supports(&choice) && !locked;
                    let segment =
                        components::segment(format!("config-network-{label}"), label, selected);
                    segments = segments.child(segment.disabled(!supported).on_click(cx.listener(
                        move |this, _, _window, cx| this.set_config_network(choice.clone(), cx),
                    )));
                }
                controls = controls.child(segments);
                if !network_scope.supports(&editor.network) {
                    let preferred = network_scope.preferred_mode().label();
                    controls = controls.child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .text_color(cx.theme().danger)
                            .child(format!("当前模式不受支持，请改为「{preferred}」。")),
                    );
                }
                if matches!(editor.network, NetworkMode::Bridged { .. }) {
                    controls = controls.child(
                        Input::new(&editor.bridge)
                            .small()
                            .w(px(220.))
                            .disabled(locked),
                    );
                }
                controls.into_any_element()
            }
            FieldId::Clipboard => {
                let choices = [
                    (ClipboardPolicy::Disabled, "关闭"),
                    (ClipboardPolicy::HostToGuest, "传入"),
                    (ClipboardPolicy::GuestToHost, "传出"),
                    (ClipboardPolicy::Bidirectional, "双向"),
                ];
                let mut segments = h_flex().gap_1();
                for (choice, label) in choices {
                    segments = segments.child(
                        components::segment(
                            format!("config-clipboard-{label}"),
                            label,
                            editor.clipboard == choice,
                        )
                        .on_click(cx.listener(
                            move |this, _, _window, cx| this.set_config_clipboard(choice, cx),
                        )),
                    );
                }
                segments.into_any_element()
            }
            FieldId::ClipboardImages => {
                let enabled = editor.clipboard_images;
                Button::new("config-clipboard-images")
                    .small()
                    .compact()
                    .selected(enabled)
                    .label(if enabled { "已开启" } else { "关闭" })
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.set_config_clipboard_images(!enabled, cx)
                    }))
                    .into_any_element()
            }
            FieldId::PortForwards => {
                let mut controls = v_flex().w_full().max_w(px(420.)).items_end().gap_2();
                if editor.forwards.is_empty() {
                    controls = controls.child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child("未配置端口转发。"),
                    );
                }
                for (index, forward) in editor.forwards.iter().enumerate() {
                    controls = controls.child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap_2()
                            .p_2()
                            .rounded(px(7.))
                            .bg(cx.theme().muted)
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .text_color(cx.theme().muted_foreground)
                                    .child("127.0.0.1 :"),
                            )
                            .child(
                                Input::new(&forward.host)
                                    .small()
                                    .w(px(84.))
                                    .disabled(locked),
                            )
                            .child(suffix(cx, "→ 来宾"))
                            .child(
                                Input::new(&forward.guest)
                                    .small()
                                    .w(px(84.))
                                    .disabled(locked),
                            )
                            .child(div().flex_1())
                            .child(
                                Button::new(format!("forward-remove-{index}"))
                                    .ghost()
                                    .compact()
                                    .icon(IconName::Delete)
                                    .tooltip("移除端口转发")
                                    .disabled(locked)
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.remove_config_forward(index, window, cx)
                                    })),
                            ),
                    );
                }
                let at_limit =
                    editor.forwards.len() >= taovm_domain::MachineSpec::MAX_PORT_FORWARDS;
                controls = controls.child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(
                            Button::new("forward-add")
                                .secondary()
                                .small()
                                .label("添加端口转发")
                                .disabled(at_limit || locked)
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.add_config_forward(window, cx)
                                })),
                        )
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child(if matches!(editor.network, NetworkMode::Nat) {
                                    "仅回环地址；启动前检查端口冲突"
                                } else {
                                    "仅 NAT 支持端口转发"
                                }),
                        ),
                );
                controls.into_any_element()
            }
            FieldId::Shares => {
                let machine_id = editor.machine_id;
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .py_1()
                    .child(
                        v_flex()
                            .min_w_0()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CONTROL))
                                    .font_medium()
                                    .child("共享文件夹"),
                            )
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .text_color(cx.theme().muted_foreground)
                                    .child("目录、权限与撤销访问都在「互通」页管理"),
                            ),
                    )
                    .child(
                        Button::new("share-open-page")
                            .ghost()
                            .small()
                            .label("管理共享文件夹")
                            .on_click(cx.listener(move |this, _, window, cx| {
                                if this.select_machine_for_destination(
                                    machine_id,
                                    WorkspacePage::Machines,
                                    DetailTab::Interop,
                                    window,
                                    cx,
                                ) {
                                    this.set_tab(DetailTab::Interop, window, cx);
                                }
                            })),
                    )
                    .into_any_element()
            }
            FieldId::Tools => {
                let enabled = editor.guest_tools;
                Button::new("config-tools")
                    .small()
                    .compact()
                    .selected(enabled)
                    .disabled(locked)
                    .label(if enabled { "启用引导" } else { "关闭" })
                    .on_click(
                        cx.listener(move |this, _, _window, cx| {
                            this.set_config_tools(!enabled, cx)
                        }),
                    )
                    .into_any_element()
            }
            FieldId::UbuntuToolsNetwork => {
                let supported = self.selected_machine().is_some_and(|machine| {
                    machine.spec().guest.family == GuestFamily::Linux
                        && machine.spec().guest.arch == taovm_domain::GuestArch::X86_64
                });
                if !supported {
                    // The field filter normally removes this row entirely.
                    div().into_any_element()
                } else if !editor.guest_tools {
                    // 领域不变量要求受限通道位必须与 Tools 同时启用；关闭 Tools
                    // 时禁止仅打开网络位，避免以后重新开启 Tools 自动带入网络。
                    readonly_value(cx, "先启用 TaoVM Tools".to_owned())
                } else {
                    let enabled = editor.ubuntu_tools_network;
                    Button::new("config-ubuntu-tools-network")
                        .small()
                        .compact()
                        .selected(enabled)
                        .disabled(locked)
                        .label(if enabled { "已启用" } else { "关闭" })
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            this.set_config_ubuntu_tools_network(!enabled, cx)
                        }))
                        .into_any_element()
                }
            }
            FieldId::Firmware => {
                let text = self
                    .selected_machine()
                    .map(|machine| {
                        if machine.runtime().is_some() {
                            "由运行环境管理".to_owned()
                        } else {
                            "尚未绑定运行时".to_owned()
                        }
                    })
                    .unwrap_or_else(|| "尚未绑定运行时".to_owned());
                readonly_value(cx, text)
            }
        };

        // Shares is a navigation link, not another dead-end settings card.
        if field == FieldId::Shares {
            return control;
        }

        v_flex()
            .w_full()
            .gap_2()
            .p_4()
            .rounded(px(10.))
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().group_box)
            .child(
                h_flex()
                    .flex_wrap()
                    .items_start()
                    .justify_between()
                    .gap_3()
                    .child(
                        v_flex()
                            .min_w(px(220.))
                            .gap_0p5()
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_size(px(components::TEXT_CONTROL))
                                            .font_semibold()
                                            .child(label),
                                    )
                                    .when(show_effect, |this| {
                                        this.child(components::effect_badge(cx, effect))
                                    }),
                            )
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .line_height(px(18.))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(help),
                            ),
                    )
                    .child(div().w_full().max_w(px(420.)).child(control)),
            )
            .when(locked, |this| {
                this.child(
                    div()
                        .w_full()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(18.))
                        .text_color(cx.theme().warning)
                        .child("运行中不可修改：当前引擎不会在下次启动应用此项；请先正常关机后再编辑。"),
                )
            })
            .when_some(deferred, |this, row| {
                this.child(
                    div()
                        .w_full()
                        .px_2()
                        .py_1()
                        .rounded(px(6.))
                        .bg(cx.theme().muted)
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(18.))
                        .text_color(cx.theme().muted_foreground)
                        .child(format!(
                            "当前 {} · 待应用（下次启动） {}",
                            row.current, row.pending
                        )),
                )
            })
            .into_any_element()
    }
}

/// Give each Config category the same fixed leading icon lane as Settings.
/// Keeping the mapping beside the shared navigation row prevents a return to
/// Kit Button's centered label-only content during future form edits.
fn config_category_icon(category: ConfigCategory) -> AssetIconName {
    match category {
        ConfigCategory::General => AssetIconName::Settings2,
        ConfigCategory::Hardware => AssetIconName::Cpu,
        ConfigCategory::DisplayAndNetwork => AssetIconName::Monitor,
        ConfigCategory::IntegrationAndAdvanced => AssetIconName::Cable,
    }
}

/// 分类是否含待生效字段。
///
/// 导航圆点与字段行的“当前/待应用”提示都调用这里，避免两处各写一遍匹配逻辑后
/// 出现“导航说有、列表里找不到”的矛盾。待生效列表是已持久化的字段集合，
/// 不从草稿推断。
pub(super) fn category_has_pending(category: ConfigCategory, pending: &[ConfigField]) -> bool {
    FieldId::ALL
        .iter()
        .any(|field| field.category() == category && pending.contains(&field.config_field()))
}

/// Read-only values use the same control typography as editable fields so the
/// form does not imply that an immutable value is a disabled input.
fn readonly_value(cx: &App, text: String) -> AnyElement {
    div()
        .w_full()
        .max_w(px(320.))
        .px_3()
        .py_2()
        .rounded(px(7.))
        .bg(cx.theme().muted)
        .border_1()
        .border_color(cx.theme().border)
        .text_size(px(components::TEXT_CONTROL))
        .text_color(cx.theme().muted_foreground)
        .child(text)
        .into_any_element()
}

/// Units stay at the readable caption size instead of shrinking below 12px.
fn suffix(cx: &App, text: &'static str) -> impl IntoElement {
    div()
        .text_size(px(components::TEXT_CAPTION))
        .text_color(cx.theme().muted_foreground)
        .child(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use taovm_domain::ConfigField;

    /// Every category keeps a deliberate icon in the shared left-aligned row.
    #[test]
    fn config_categories_have_navigation_icons() {
        assert!(matches!(
            config_category_icon(ConfigCategory::General),
            AssetIconName::Settings2
        ));
        assert!(matches!(
            config_category_icon(ConfigCategory::Hardware),
            AssetIconName::Cpu
        ));
        assert!(matches!(
            config_category_icon(ConfigCategory::DisplayAndNetwork),
            AssetIconName::Monitor
        ));
        assert!(matches!(
            config_category_icon(ConfigCategory::IntegrationAndAdvanced),
            AssetIconName::Cable
        ));
    }

    /// 待应用圆点只能出现在真正含有待生效字段的分类上，而且字段必须能对应到
    /// 它是哪个分类的——这条映射错一位，导航就会提示错误的分类。
    #[test]
    fn pending_dot_follows_the_field_category_mapping() {
        let pending = [ConfigField::MemoryMib, ConfigField::CpuCount];
        assert!(category_has_pending(ConfigCategory::Hardware, &pending));
        assert!(!category_has_pending(
            ConfigCategory::DisplayAndNetwork,
            &pending
        ));
        assert!(!category_has_pending(
            ConfigCategory::IntegrationAndAdvanced,
            &pending
        ));
        assert!(!category_has_pending(ConfigCategory::Hardware, &[]));
    }
}
