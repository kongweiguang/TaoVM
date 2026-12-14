// @author kongweiguang

//! Config form rendering. The editor state and persistence path stay in the
//! parent module; this file only maps fields to controls and effects.

use super::{ConfigCategory, ConfigEditor, FieldId, Workbench};
use crate::{components, model::LayoutMetrics};
use ::gpui::{AnyElement, App, Context, IntoElement, ParentElement as _, Styled as _, div, px};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, IconName, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::Input,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use taovm_domain::{ClipboardPolicy, Machine, NetworkMode};

impl Workbench {
    pub(crate) fn render_config(
        &self,
        machine: &Machine,
        cx: &mut Context<Self>,
        _metrics: LayoutMetrics,
    ) -> AnyElement {
        let Some(editor) = self.config.as_ref() else {
            return v_flex()
                .w_full()
                .p_6()
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(cx.theme().muted_foreground)
                        .child("正在准备配置…"),
                )
                .into_any_element();
        };
        let query = editor.search.read(cx).value().trim().to_lowercase();
        let fields: Vec<FieldId> = if query.is_empty() {
            FieldId::ALL
                .into_iter()
                .filter(|field| field.category() == editor.category)
                .collect()
        } else {
            FieldId::ALL
                .into_iter()
                .filter(|field| field.matches(&query))
                .collect()
        };

        let mut nav = v_flex()
            .w(px(164.))
            .flex_shrink_0()
            .gap_1()
            .p_2()
            .rounded(px(10.))
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().popover);
        for category in ConfigCategory::ALL {
            let selected = editor.category == category && query.is_empty();
            nav = nav.child(
                Button::new(format!("config-cat-{}", category.label()))
                    .ghost()
                    .small()
                    .w_full()
                    .justify_start()
                    .label(category.label())
                    .selected(selected)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.set_config_category(category, window, cx)
                    })),
            );
        }

        let mut form = v_flex().flex_1().min_w_0().gap_3();
        if !machine.pending().is_empty() {
            let fields = machine
                .pending()
                .fields()
                .into_iter()
                .map(|field| field.label())
                .collect::<Vec<_>>()
                .join("、");
            form = form.child(components::notice_panel(
                cx,
                "有设置待下次启动生效",
                format!("{fields}；当前显示的是已生效值。"),
            ));
        }
        form = form.child(
            h_flex()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    v_flex()
                        .min_w_0()
                        .gap_1()
                        .child(div().text_size(px(16.)).font_semibold().child(
                            if query.is_empty() {
                                editor.category.label().to_owned()
                            } else {
                                format!("搜索结果 · {}", machine.name().as_str())
                            },
                        ))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(cx.theme().muted_foreground)
                                .child(
                                    "保存时只提交实际变化的字段；运行中的延迟项会进入待生效列表。",
                                ),
                        ),
                )
                .child(
                    Button::new("config-save")
                        .primary()
                        .small()
                        .label("保存")
                        .disabled(self.busy.is_some())
                        .on_click(cx.listener(|this, _, _window, cx| this.save_config(cx))),
                ),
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
                        .text_size(px(11.5))
                        .font_semibold()
                        .text_color(cx.theme().muted_foreground)
                        .child(field.category().label()),
                );
            }
            form = form.child(self.render_config_field(editor, field, cx));
        }

        form = form.child(
            h_flex()
                .items_center()
                .justify_between()
                .gap_2()
                .pt_2()
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            Button::new("config-recommended")
                                .secondary()
                                .small()
                                .label("恢复推荐配置")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.restore_recommended_config(window, cx)
                                })),
                        )
                        .child(
                            Button::new("config-reset")
                                .ghost()
                                .small()
                                .label("放弃更改")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.reset_config_draft(window, cx)
                                })),
                        ),
                )
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child("变更保存到本机数据；运行中的延迟项在下次启动生效"),
                ),
        );

        h_flex()
            .w_full()
            .items_start()
            .gap_4()
            .child(nav)
            .child(form)
            .into_any_element()
    }

    /// One field row with the domain effect badge and the appropriate control.
    fn render_config_field(
        &self,
        editor: &ConfigEditor,
        field: FieldId,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let label = field.label();
        let effect = field.effect();
        let help = field.help();

        let control: AnyElement =
            match field {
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
                    .child(Input::new(&editor.cpu).small().w_full())
                    .child(suffix(cx, "核"))
                    .into_any_element(),
                FieldId::Memory => h_flex()
                    .w(px(160.))
                    .items_center()
                    .gap_2()
                    .child(Input::new(&editor.memory_gb).small().w_full())
                    .child(suffix(cx, "GB"))
                    .into_any_element(),
                FieldId::Disk => h_flex()
                    .w(px(160.))
                    .items_center()
                    .gap_2()
                    .child(Input::new(&editor.disk_gb).small().w_full())
                    .child(suffix(cx, "GB"))
                    .into_any_element(),
                FieldId::Display => {
                    let mut controls = v_flex().items_end().gap_2();
                    controls = controls.child(
                        h_flex()
                            .gap_1()
                            .child(
                                Button::new("display-auto")
                                    .small()
                                    .compact()
                                    .selected(editor.display_auto)
                                    .label("自动适配")
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.set_config_display_auto(true, cx)
                                    })),
                            )
                            .child(
                                Button::new("display-fixed")
                                    .small()
                                    .compact()
                                    .selected(!editor.display_auto)
                                    .label("固定")
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.set_config_display_auto(false, cx)
                                    })),
                            ),
                    );
                    if !editor.display_auto {
                        controls = controls.child(
                            h_flex()
                                .gap_1()
                                .items_center()
                                .child(Input::new(&editor.display_width).small().w(px(90.)))
                                .child(suffix(cx, "×"))
                                .child(Input::new(&editor.display_height).small().w(px(90.))),
                        );
                    }
                    controls.into_any_element()
                }
                FieldId::Network => {
                    let mut controls = v_flex().items_end().gap_2();
                    let network_scope = self.backend.network_scope();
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
                        let selected = std::mem::discriminant(&editor.network)
                            == std::mem::discriminant(&choice);
                        let supported = network_scope.supports(&choice);
                        segments = segments.child(
                            Button::new(format!("network-{label}"))
                                .small()
                                .compact()
                                .selected(selected)
                                .disabled(!supported)
                                .label(label)
                                .on_click(cx.listener(move |this, _, _window, cx| {
                                    this.set_config_network(choice.clone(), cx)
                                })),
                        );
                    }
                    controls = controls.child(segments);
                    if !network_scope.supports(&editor.network) {
                        controls = controls.child(
                            div()
                                .text_size(px(11.))
                                .line_height(px(16.))
                                .text_color(cx.theme().danger)
                                .child(
                                    "当前网络模式不被运行引擎支持；启动前请改回 NAT。\
                                     其它字段仍可保存，已有磁盘/安装无需重建。",
                                ),
                        );
                    }
                    if matches!(editor.network, NetworkMode::Bridged { .. }) {
                        controls = controls.child(Input::new(&editor.bridge).small().w(px(220.)));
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
                            Button::new(format!("clipboard-{label}"))
                                .small()
                                .compact()
                                .selected(editor.clipboard == choice)
                                .label(label)
                                .on_click(cx.listener(move |this, _, _window, cx| {
                                    this.set_config_clipboard(choice, cx)
                                })),
                        );
                    }
                    segments.into_any_element()
                }
                FieldId::Shares => {
                    let mut shares = v_flex().w_full().max_w(px(420.)).items_end().gap_2();
                    if editor.shares.is_empty() {
                        shares = shares.child(
                            div()
                                .text_size(px(11.5))
                                .text_color(cx.theme().muted_foreground)
                                .child("未配置共享目录"),
                        );
                    }
                    for (index, share) in editor.shares.iter().enumerate() {
                        shares = shares.child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .p_2()
                                .rounded(px(7.))
                                .bg(cx.theme().muted)
                                .child(
                                    v_flex()
                                        .min_w_0()
                                        .gap_0p5()
                                        .child(
                                            div()
                                                .text_size(px(12.))
                                                .font_medium()
                                                .child(share.guest_name.clone()),
                                        )
                                        .child(
                                            div()
                                                .truncate()
                                                .text_size(px(11.5))
                                                .font_family("Cascadia Mono")
                                                .text_color(cx.theme().muted_foreground)
                                                .child(share.host_path.clone()),
                                        ),
                                )
                                .child(
                                    Button::new(format!("share-remove-{index}"))
                                        .ghost()
                                        .compact()
                                        .icon(IconName::Delete)
                                        .tooltip("移除共享目录")
                                        .on_click(cx.listener(move |this, _, _window, cx| {
                                            this.remove_config_share(index, cx)
                                        })),
                                ),
                        );
                    }
                    shares = shares.child(
                        Button::new("share-add")
                            .secondary()
                            .small()
                            .label("添加共享目录")
                            .disabled(true)
                            .tooltip("需要系统目录选择器；当前版本暂不可用"),
                    );
                    shares.into_any_element()
                }
                FieldId::Tools => {
                    let enabled = editor.guest_tools;
                    Button::new("config-tools")
                        .small()
                        .compact()
                        .selected(enabled)
                        .label(if enabled { "启用引导" } else { "关闭" })
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            this.set_config_tools(!enabled, cx)
                        }))
                        .into_any_element()
                }
                FieldId::Firmware => {
                    let text = self
                        .selected_machine()
                        .and_then(|machine| machine.runtime().map(|_| "由运行环境管理".to_owned()))
                        .unwrap_or_else(|| "尚未绑定运行时".to_owned());
                    readonly_value(cx, text)
                }
            };

        v_flex()
            .w_full()
            .gap_2()
            .p_3()
            .rounded(px(10.))
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().popover)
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
                                    .child(div().text_size(px(12.)).font_semibold().child(label))
                                    .child(components::effect_badge(cx, effect)),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .line_height(px(17.))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(help),
                            ),
                    )
                    .child(div().w_full().max_w(px(420.)).child(control)),
            )
    }
}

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
        .text_size(px(12.))
        .text_color(cx.theme().muted_foreground)
        .child(text)
        .into_any_element()
}

/// Small unit/suffix label.
fn suffix(cx: &App, text: &'static str) -> impl IntoElement {
    div()
        .text_size(px(11.5))
        .text_color(cx.theme().muted_foreground)
        .child(text)
}
