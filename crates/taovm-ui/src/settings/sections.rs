// @author kongweiguang

//! Settings category bodies and rows. Kept apart from window composition so
//! each category can be reviewed without the shell and navigation code.

use super::SettingsView;
use super::control;
use super::defaults::{self, DefaultsSaveState, network_choices, same_mode};
use super::host_environment::{self, ProbeStatus, Row, RowTone};
use crate::{
    appearance::{self, AppearancePreference},
    components,
};
use ::gpui::{
    App, Context, Entity, Hsla, IntoElement, ParentElement as _, SharedString, Styled as _, div, px,
};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, IconName, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputState},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

impl SettingsView {
    /// General combines the real appearance preference and data-root facts. The
    /// segmented ids are stable across selection changes and unique in search mode.
    pub(super) fn render_general(&self, cx: &mut Context<Self>) -> AnyElement {
        let current = appearance::current(cx);
        let mut segments = h_flex().flex_wrap().gap_1();
        for preference in AppearancePreference::ALL {
            let id = match preference {
                AppearancePreference::System => "settings-general-theme-system",
                AppearancePreference::Light => "settings-general-theme-light",
                AppearancePreference::Dark => "settings-general-theme-dark",
            };
            segments = segments.child(
                components::segment(id, preference.label(), current == preference).on_click(
                    move |_, _window, cx| {
                        appearance::set_preference(preference, cx);
                    },
                ),
            );
        }
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(
                cx,
                "通用与外观",
                "选择主题并查看本机数据位置。",
            ))
            .child(
                components::card(cx).child(
                    v_flex()
                        .p_4()
                        .gap_3()
                        .child(
                            div()
                                .text_size(px(components::TEXT_CONTROL))
                                .font_semibold()
                                .child("外观"),
                        )
                        .child(segments)
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child(format!("当前：{}", current.label())),
                        ),
                ),
            )
            .child(self.render_data_directory(cx))
            .into_any_element()
    }

    /// Global new-machine defaults. The form is deliberately compact and wraps
    /// at the 720px minimum window; saving goes through the workbench's single
    /// preferences queue and failures stay inline with an explicit retry. The
    /// submit row has its own separator so it reads as the form commitment.
    pub(super) fn render_defaults(&self, cx: &mut Context<Self>) -> AnyElement {
        let parsed = self.parsed_defaults(cx);
        let save_state = self.defaults.save_state.clone();
        let saving = save_state == DefaultsSaveState::Saving;
        let failed = match &save_state {
            DefaultsSaveState::Failed(error) => Some(error.clone()),
            _ => None,
        };
        let dirty = parsed
            .as_ref()
            .is_ok_and(|draft| self.defaults.is_dirty(draft));
        // Success is shown only while the visible draft still equals the
        // durable baseline; an edit during a slow save stays visibly unsaved.
        let success = save_state == DefaultsSaveState::Saved && !dirty;
        let can_save = !saving && parsed.is_ok() && (dirty || failed.is_some());
        let has_edits = dirty || parsed.is_err();
        let restrict_network = !self.available_default_networks.is_empty();

        let mut network_buttons = h_flex().flex_wrap().items_center().gap_1();
        let mut unavailable = Vec::new();
        for (mode, label) in network_choices() {
            let supported = !restrict_network
                || self
                    .available_default_networks
                    .iter()
                    .any(|available| same_mode(available, &mode));
            if !supported {
                unavailable.push(label);
            }
            let selected = same_mode(&self.defaults.network, &mode);
            // `selected` alone is subtle on compact buttons; the explicit check
            // mark makes the chosen mode readable at a glance without relying on
            // color or a hover tooltip.
            let label_text = if selected {
                format!("✓ {label}")
            } else {
                label.to_owned()
            };
            network_buttons = network_buttons.child(
                Button::new(format!("settings-defaults-network-{label}"))
                    .small()
                    .compact()
                    .selected(selected)
                    .disabled(!supported || saving)
                    .label(label_text)
                    .tooltip(if saving {
                        "正在保存，请稍候"
                    } else if supported {
                        "新建向导的默认网络"
                    } else {
                        "当前宿主不可用"
                    })
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.choose_defaults_network(mode.clone(), cx)
                    })),
            );
        }

        let mut body = v_flex().w_full().gap_4();
        body = body
            .child(
                v_flex()
                    .w_full()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .font_semibold()
                            .child("新建虚拟机存储位置"),
                    )
                    .child(fact_row_mono(
                        cx,
                        "默认存储目录",
                        self.data_root.clone(),
                        "TaoVM 在此数据目录内为每台新虚拟机分配独立文件夹。",
                    )),
            )
            .child(
                div()
                    .text_size(px(components::TEXT_CONTROL))
                    .font_semibold()
                    .child("资源与网络默认值"),
            );
        body = body.child(
            h_flex()
                .w_full()
                .flex_wrap()
                .items_start()
                .gap_3()
                .child(defaults_field(
                    cx,
                    "处理器",
                    &self.defaults_cpu_input,
                    "核",
                    "1–64 核",
                    saving,
                ))
                .child(defaults_field(
                    cx,
                    "内存",
                    &self.defaults_memory_input,
                    "GiB",
                    "macOS 至少 12 GiB",
                    saving,
                ))
                .child(defaults_field(
                    cx,
                    "磁盘",
                    &self.defaults_disk_input,
                    "GB",
                    "仅记录配额",
                    saving,
                )),
        );
        body = body.child(
            v_flex()
                .w_full()
                .gap_1()
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .font_medium()
                        .child("网络"),
                )
                .child(network_buttons)
                .when_some(self.defaults.network_upgraded_from.as_ref(), |this, old| {
                    this.child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(17.))
                            .text_color(cx.theme().warning)
                            .child(format!(
                                "原「{}」不可用，已改用「{}」；保存后生效。",
                                defaults::mode_label(old),
                                defaults::mode_label(&self.defaults.network)
                            )),
                    )
                })
                .when(!unavailable.is_empty(), |this| {
                    this.child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!("当前宿主不可用：{}。", unavailable.join("、"))),
                    )
                })
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child("不同系统会按可用网络调整。"),
                ),
        );
        if let Err(error) = &parsed {
            body = body.child(defaults_error_panel(cx, "输入有误", error, None));
        }
        if let Some(error) = &failed {
            let retry = Button::new("settings-defaults-retry")
                .secondary()
                .small()
                .label("重试保存")
                .disabled(saving)
                .on_click(cx.listener(|this, _, _window, cx| this.retry_defaults(cx)))
                .into_any_element();
            body = body.child(defaults_error_panel(cx, "保存失败", error, Some(retry)));
        }

        let status = if saving {
            ("正在保存…", None)
        } else if failed.is_some() {
            ("保存失败，可重试。", Some(cx.theme().danger))
        } else if success {
            ("已保存。", Some(cx.theme().success))
        } else if parsed.is_err() {
            ("请修正输入。", Some(cx.theme().danger))
        } else if dirty {
            ("有未保存的更改。", Some(cx.theme().warning))
        } else {
            ("与已保存一致。", None)
        };
        let mut save_row = h_flex()
            .w_full()
            .flex_wrap()
            .items_center()
            .gap_3()
            .pt_3()
            .border_t_1()
            .border_color(cx.theme().border);
        save_row = save_row.child(
            Button::new("settings-defaults-save")
                .primary()
                .small()
                .label(if saving {
                    "正在保存…"
                } else {
                    "保存默认配置"
                })
                .disabled(!can_save)
                .tooltip(if saving {
                    "正在保存，请稍候"
                } else if parsed.is_err() {
                    "先修正上方输入"
                } else if !can_save {
                    "没有未保存的更改"
                } else {
                    "保存为新建虚拟机的初始值"
                })
                .on_click(cx.listener(|this, _, _window, cx| this.save_defaults(cx))),
        );
        save_row = save_row
            .child(
                Button::new("settings-defaults-discard")
                    .secondary()
                    .small()
                    .label("放弃更改")
                    .disabled(saving || (!has_edits && failed.is_none()))
                    .tooltip("恢复为已保存的默认配置")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.discard_defaults(window, cx);
                    })),
            )
            .child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(18.))
                    .text_color(status.1.unwrap_or(cx.theme().muted_foreground))
                    .child(status.0),
            );
        body = body.child(save_row).child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child("只影响新建虚拟机，不改变已有配置。"),
        );

        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(cx, "默认配置", "仅作为新建向导的初始值。"))
            .child(components::card(cx).child(v_flex().p_4().gap_3().child(body)))
            .into_any_element()
    }

    /// Real data-root facts shared by General; copying is available without
    /// inventing an open/migration backend that the application does not expose.
    fn render_data_directory(&self, cx: &mut Context<Self>) -> AnyElement {
        components::card(cx)
            .child(
                v_flex()
                    .p_4()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .font_semibold()
                            .child("本机数据"),
                    )
                    .child(fact_row_mono(
                        cx,
                        "数据目录",
                        self.data_root.clone(),
                        "来自启动参数或系统默认本地目录；可复制完整路径。",
                    )),
            )
            .into_any_element()
    }

    /// Runtime settings: a real read-only probe over the machine and the
    /// explicitly supplied runtime/firmware. Nothing is installed or started, and
    /// every unavailable/unknown section keeps the reason it came with.
    pub(super) fn render_runtime(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(
                cx,
                "运行环境",
                "只读检测本机与显式指定的运行时/固件，不会安装、启动或修改系统设置。",
            ))
            .child(self.render_probe_controls(cx))
            .child(self.render_runtime_setup(cx))
            .children(self.render_probe_results(cx, true))
            .into_any_element()
    }

    /// Stambha preview.3 import card. Inspection is read-only; import stages a
    /// verified copy under the data root and registers it. Neither action installs
    /// macOS or makes media execution available.
    fn render_runtime_setup(&self, cx: &mut Context<Self>) -> AnyElement {
        let state = &self.runtime_setup;
        let busy = state.task != super::runtime_setup::RuntimeTask::Idle;
        let source = self.runtime_dir_input.read(cx).value().trim().to_owned();
        let firmware = self.firmware_input.read(cx).value().trim().to_owned();
        let can_import = state.can_import(&source, &firmware);
        let mut body = v_flex()
            .w_full()
            .gap_3()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .font_semibold()
                                    .child("Stambha preview.3"),
                            )
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("阶段：{}", state.status_label())),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                Button::new("stambha-inspect")
                                    .secondary()
                                    .small()
                                    .label("检查来源")
                                    .disabled(busy)
                                    .tooltip("只读核对清单、QEMU 与固件哈希，不复制、不执行")
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.start_runtime_inspect(cx)
                                    })),
                            )
                            .child(
                                Button::new("stambha-import")
                                    .secondary()
                                    .small()
                                    .label("导入并登记")
                                    .disabled(!can_import)
                                    .tooltip(if can_import {
                                        "把已核对副本导入数据根的新目录并登记；不覆盖已有目录"
                                    } else {
                                        "先检查来源，且只有已核对的 preview.3 才能导入"
                                    })
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.start_runtime_import(cx)
                                    })),
                            ),
                    ),
            )
            .child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child(
                        "导入会重新校验并复制到数据根的新目录，已有目录不会被覆盖。\
                         点击即确认来源可信；登记不等于安装 macOS。",
                    ),
            );
        if let Some(error) = state.error.as_ref() {
            body = body.child(probe_error_panel(cx, error));
        }
        if let Some(inspection) = state.inspection.as_ref() {
            let approved = inspection.approved;
            let mut rows = v_flex().w_full().gap_1();
            rows = rows
                .child(setup_row(
                    cx,
                    "运行时",
                    format!("{} · API {}", inspection.kind, inspection.runtime_api),
                ))
                .child(setup_row(
                    cx,
                    "版本 / commit",
                    format!("{} · {}", inspection.version, inspection.full_commit),
                ))
                .child(setup_row(
                    cx,
                    "清单摘要",
                    short_hash(&inspection.manifest_sha256),
                ))
                .child(setup_row(
                    cx,
                    "QEMU 哈希",
                    short_hash(&inspection.engine_sha256),
                ))
                .child(setup_row(
                    cx,
                    "引导固件",
                    if inspection.firmware.official_efi {
                        "官方预览包 EFI".to_owned()
                    } else {
                        "与官方 EFI 哈希不同".to_owned()
                    },
                ))
                .child(setup_row(
                    cx,
                    "完整性",
                    format!(
                        "{} 个文件 / {:.1} MiB 已复核",
                        inspection.verified_files,
                        inspection.total_bytes as f64 / (1024.0 * 1024.0)
                    ),
                ));
            for warning in &inspection.warnings {
                rows = rows.child(setup_row(cx, "提示", warning.clone()));
            }
            if !approved {
                body = body.child(components::notice_panel(
                    cx,
                    "不是已核对的 preview.3",
                    "清单摘要、QEMU 哈希或固件哈希至少一项不同；不会提供导入。不要修改清单去凑哈希。",
                ));
            }
            body = body.child(
                v_flex()
                    .w_full()
                    .gap_2()
                    .pt_3()
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .font_semibold()
                            .child("检查结果"),
                    )
                    .child(rows),
            );
        }
        if let Some(registration) = state.registration.as_ref() {
            let mut extra = v_flex().w_full().gap_1();
            extra = extra
                .child(setup_row(
                    cx,
                    "已登记",
                    format!("{} ({})", registration.version, registration.build),
                ))
                .child(setup_row(
                    cx,
                    "数据根副本",
                    registration.destination.clone(),
                ))
                .child(setup_row(
                    cx,
                    "状态",
                    "已注册；未安装，也不会自动启动".to_owned(),
                ));
            if let Some(firmware) = registration.user_firmware.as_ref() {
                extra = extra.child(setup_row(
                    cx,
                    "用户固件",
                    format!(
                        "{} · {}（只读复用）",
                        firmware.label,
                        short_hash(&firmware.sha256)
                    ),
                ));
            }
            body = body.child(
                v_flex()
                    .w_full()
                    .gap_2()
                    .pt_3()
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .font_semibold()
                            .child("登记结果"),
                    )
                    .child(extra),
            );
        }
        if state.inspection.is_none() && state.registration.is_none() && state.error.is_none() {
            body = body.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().muted_foreground)
                    .child("尚未检查。填写目录后点击“检查来源”；检查不会执行任何运行时程序。"),
            );
        }
        components::card(cx)
            .child(v_flex().p_4().gap_3().child(body))
            .into_any_element()
    }

    /// AI 与 MCP: the real user channel of the local control host.
    ///
    /// Every control here is a real action on the desktop-owned host. Nothing is
    /// enabled just because the build contains the feature: the entry starts
    /// closed and a client still needs a one-time code that the user types in this
    /// window. When the channel could not start, the page prints the reason and
    /// disables the actions instead of pretending they worked.
    pub(super) fn render_mcp(&self, cx: &mut Context<Self>) -> AnyElement {
        let snapshot = &self.control_page.snapshot;
        let mut body = v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(
                cx,
                "AI 与 MCP",
                "启用本机 MCP、管理可信客户端，或暂时接管 AI 写入。",
            ))
            .child(self.render_control_channel(cx, snapshot));
        if snapshot.pending_pairing.is_some() {
            body = body.child(self.render_control_pairing(cx, snapshot));
        }
        body = body
            .child(self.render_control_clients(cx, snapshot))
            .child(self.render_control_client_config(cx));
        if !snapshot.is_running() {
            body = body.child(components::notice_panel(
                cx,
                "控制通道未启动",
                "重新打开工作台可再次尝试；在通道恢复前，这些控件不会修改状态。",
            ));
        }
        body.into_any_element()
    }

    /// Channel card with one enable/disable action and one takeover/resume action.
    /// The paused status uses the same user-facing wording as the workbench titlebar.
    pub(super) fn render_control_channel(
        &self,
        cx: &mut Context<Self>,
        snapshot: &taovm_application::ControlHostSnapshot,
    ) -> AnyElement {
        let toggle_enabled = control::can_enable(snapshot) || control::can_disable(snapshot);
        let takeover_enabled = control::can_takeover(snapshot) || control::can_resume(snapshot);
        let controls = h_flex()
            .flex_wrap()
            .gap_2()
            .child(
                Button::new("control-toggle")
                    .secondary()
                    .small()
                    .label(if snapshot.enabled {
                        "关闭 MCP"
                    } else {
                        "启用 MCP"
                    })
                    .disabled(!toggle_enabled)
                    .tooltip(if snapshot.enabled {
                        "关闭入口并取消在途请求；已配对授权保留"
                    } else {
                        "启用入口不会自动授权客户端"
                    })
                    .on_click(cx.listener(|this, _, _window, cx| {
                        if this.control_page.snapshot.enabled {
                            this.disable_control(cx);
                        } else {
                            this.enable_control(cx);
                        }
                    })),
            )
            .child(
                Button::new("control-takeover-toggle")
                    .secondary()
                    .small()
                    .label(if snapshot.paused {
                        "恢复 AI 写入"
                    } else {
                        "用户接管"
                    })
                    .disabled(!takeover_enabled)
                    .tooltip(if snapshot.paused {
                        "恢复 AI 写入；入口仍需处于启用状态"
                    } else {
                        "暂停 AI 写入并取消在途请求；读取仍可用"
                    })
                    .on_click(cx.listener(|this, _, _window, cx| {
                        if this.control_page.snapshot.paused {
                            this.resume_control(cx);
                        } else {
                            this.takeover_control(cx);
                        }
                    })),
            );

        let mut card = v_flex()
            .p_4()
            .gap_3()
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .font_semibold()
                            .child("本地控制通道"),
                    )
                    .child(settings_status_badge(cx, snapshot.status_label())),
            )
            .child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(18.))
                    .text_color(cx.theme().muted_foreground)
                    .child(control::channel_detail(snapshot)),
            )
            .child(controls);
        if let Some(feedback) = &self.control_page.feedback {
            card = card.child(components::notice_panel(
                cx,
                if feedback.ok {
                    "操作已生效"
                } else {
                    "操作未生效"
                },
                feedback.message.clone(),
            ));
        }
        components::card(cx).child(card).into_any_element()
    }

    /// Pairing appears only for a real pending request; approval always requires
    /// the code typed by the user and never is inferred from the client label.
    pub(super) fn render_control_pairing(
        &self,
        cx: &mut Context<Self>,
        snapshot: &taovm_application::ControlHostSnapshot,
    ) -> AnyElement {
        let Some(pending) = snapshot.pending_pairing.as_ref() else {
            return div().into_any_element();
        };
        let code = self.pair_code_input.read(cx).value().trim().to_owned();
        components::card(cx)
            .child(
                v_flex()
                    .p_4()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .font_semibold()
                            .child("配对客户端"),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_BODY))
                            .line_height(px(20.))
                            .child(format!(
                                "{}（{}）请求操作全部现有和新建虚拟机，剩余 {} 秒。",
                                pending.label, pending.kind, pending.expires_in_seconds
                            )),
                    )
                    .child(Input::new(&self.pair_code_input).small().w_full())
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("control-approve")
                                    .primary()
                                    .small()
                                    .label("批准配对")
                                    .disabled(!control::can_approve(snapshot, &code))
                                    .tooltip("核对客户端窗口中的配对码后批准")
                                    .on_click(
                                        cx.listener(|this, _, _window, cx| {
                                            this.approve_pairing(cx)
                                        }),
                                    ),
                            )
                            .child(
                                Button::new("control-deny")
                                    .secondary()
                                    .small()
                                    .label("拒绝")
                                    .disabled(!control::can_deny(snapshot))
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.deny_pairing_control(cx)
                                    })),
                            ),
                    ),
            )
            .into_any_element()
    }

    /// Paired clients: one grant covers all machines; revocation is immediate.
    pub(super) fn render_control_clients(
        &self,
        cx: &mut Context<Self>,
        snapshot: &taovm_application::ControlHostSnapshot,
    ) -> AnyElement {
        let mut list = v_flex().w_full().gap_1();
        if snapshot.clients.is_empty() {
            list = list.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().muted_foreground)
                    .child("尚无已配对客户端。"),
            );
        } else {
            for client in &snapshot.clients {
                let client_id = client.client_id.clone();
                let revoke_id = client.client_id.clone();
                list = list.child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .py_1()
                        .border_b_1()
                        .border_color(cx.theme().border.alpha(0.55))
                        .child(
                            v_flex()
                                .min_w_0()
                                .gap_0p5()
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .child(format!("{}（{}）", client.label, client.kind)),
                                )
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(client_id),
                                ),
                        )
                        .child(
                            Button::new(format!("control-revoke-{revoke_id}"))
                                .secondary()
                                .small()
                                .label("撤销")
                                .disabled(!control::can_revoke(snapshot, &revoke_id))
                                .tooltip("立即撤销该客户端；在途请求在提交前停止")
                                .on_click(cx.listener(move |this, _, _window, cx| {
                                    this.revoke_client_control(revoke_id.clone(), cx)
                                })),
                        ),
                );
            }
        }
        let mut footer = h_flex().gap_2();
        if snapshot.clients.is_empty() {
            footer = footer.child(
                Button::new("control-revoke-all")
                    .secondary()
                    .small()
                    .label("撤销全部授权")
                    .disabled(true)
                    .tooltip("没有已配对客户端"),
            );
        } else if self.control_page.revoke_all_armed {
            footer = footer
                .child(
                    Button::new("control-revoke-all-armed")
                        .primary()
                        .small()
                        .label("确认撤销全部授权")
                        .on_click(cx.listener(|this, _, _window, cx| this.revoke_all_control(cx))),
                )
                .child(
                    Button::new("control-revoke-all-cancel")
                        .secondary()
                        .small()
                        .label("取消")
                        .on_click(cx.listener(|this, _, _window, cx| this.cancel_revoke_all(cx))),
                );
        } else {
            footer = footer.child(
                Button::new("control-revoke-all")
                    .secondary()
                    .small()
                    .label("撤销全部授权")
                    .on_click(cx.listener(|this, _, _window, cx| this.revoke_all_control(cx))),
            );
        }
        components::card(cx)
            .child(
                v_flex()
                    .p_4()
                    .gap_3()
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .font_semibold()
                                    .child("已配对客户端"),
                            )
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("{} 个", snapshot.paired_clients)),
                            ),
                    )
                    .child(list)
                    .when(self.mcp_details_open, |this| this.child(footer)),
            )
            .into_any_element()
    }

    /// Calm configuration card with one-copy action. Raw JSON, service details and
    /// the verbose policy table are siblings behind one disclosure, never nested cards.
    pub(super) fn render_control_client_config(&self, cx: &mut Context<Self>) -> AnyElement {
        let named = !self.client_name_input.read(cx).value().trim().is_empty();
        let copy = components::card(cx).child(
            v_flex()
                .p_4()
                .gap_3()
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .font_semibold()
                        .child("连接本地客户端"),
                )
                .child(
                    h_flex()
                        .w_full()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(180.))
                                .child(Input::new(&self.client_name_input).small()),
                        )
                        .child(
                            Button::new("control-copy-config")
                                .primary()
                                .small()
                                .icon(IconName::Copy)
                                .label("复制 MCP 配置")
                                .disabled(!named)
                                .tooltip(if named {
                                    "复制当前客户端专用的 JSON 配置"
                                } else {
                                    "先填写每个客户端不同的名称"
                                })
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.copy_mcp_config(cx);
                                })),
                        ),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child("为每个客户端使用不同名称，以便分别批准与撤销。"),
                )
                .child(
                    Button::new("control-details-toggle")
                        .ghost()
                        .small()
                        .icon(if self.mcp_details_open {
                            IconName::ChevronDown
                        } else {
                            IconName::ChevronRight
                        })
                        .label("查看配置与权限说明")
                        .on_click(cx.listener(|this, _, _window, cx| {
                            this.toggle_mcp_details(cx);
                        })),
                ),
        );
        let mut body = v_flex().w_full().gap_4().child(copy);
        if self.mcp_details_open {
            body = body
                .child(
                    components::card(cx).child(
                        v_flex()
                            .p_4()
                            .gap_3()
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CONTROL))
                                    .font_semibold()
                                    .child("MCP 配置 JSON"),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .p_3()
                                    .rounded(cx.theme().radius)
                                    .bg(cx.theme().group_box)
                                    .border_1()
                                    .border_color(cx.theme().border)
                                    .text_size(px(components::TEXT_CAPTION))
                                    .font_family(cx.theme().mono_font_family.clone())
                                    .child(self.client_config.json.clone()),
                            )
                            .child(fact_row_inner(
                                cx,
                                "服务程序",
                                self.client_config.command.clone().unwrap_or_else(|| {
                                    "未找到 taovm-mcp，请确认它与工作台位于同一目录".to_owned()
                                }),
                                "配置通过 stdio 启动本机服务，不经过 TaoVM 服务器。",
                            )),
                    ),
                )
                .child(self.render_control_boundaries(cx));
        }
        body.into_any_element()
    }

    /// Permission boundary: what a grant covers and what it never covers.
    pub(super) fn render_control_boundaries(&self, cx: &mut Context<Self>) -> AnyElement {
        section(
            cx,
            "权限与边界",
            "授权覆盖虚拟机配置、电源请求、任务与能力查询；高影响动作仍由用户单独确认。",
            vec![
                fact_row(
                    cx,
                    "授权范围",
                    "全部现有和新建虚拟机",
                    "一次批准不按机器区分；撤销同样按客户端生效。",
                ),
                fact_row(
                    cx,
                    "授权时效",
                    "长期（重开工作台仍有效）",
                    "入口每次启动默认关闭，需要再次显式启用。",
                ),
                fact_row(
                    cx,
                    "一键停止",
                    "暂停 AI 写入并取消在途请求",
                    "读取类操作仍可用；已提交的写入不会被伪装成取消。",
                ),
                fact_row(
                    cx,
                    "需要用户单独确认",
                    "删除、覆盖写、缩小磁盘、新增共享目录、安装与破坏性重试、恢复/放弃待确认状态",
                    "这些动作不在控制接口目录内；控制通道无法代替用户接受条款或判断进程是否仍在运行。",
                ),
                fact_row(
                    cx,
                    "不提供",
                    "任意宿主命令、来宾命令、截图与键鼠",
                    "来宾命令、截图与键鼠属于受控来宾能力；任意宿主命令永不提供。",
                ),
            ],
        )
    }

    /// Real storage and recovery diagnostics embedded from the same backend as
    /// the old dialog. Host probing stays exclusively in Runtime; this page only
    /// links there and never reuses its element ids.
    pub(super) fn render_diagnostics(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut storage = v_flex()
            .w_full()
            .p_4()
            .gap_3()
            .child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .font_semibold()
                            .child("存储与恢复"),
                    )
                    .child(
                        h_flex()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                Button::new("settings-diagnostics-open-runtime")
                                    .secondary()
                                    .small()
                                    .label("前往运行环境检测")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.select(super::SettingsSection::Runtime, window, cx);
                                    })),
                            )
                            .child(
                                Button::new("settings-diagnostics-refresh")
                                    .secondary()
                                    .small()
                                    .icon(IconName::RefreshCw)
                                    .label(if self.diagnostics.loading {
                                        "正在刷新…"
                                    } else {
                                        "刷新"
                                    })
                                    .disabled(self.diagnostics.loading)
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.refresh_diagnostics(cx);
                                    })),
                            ),
                    ),
            )
            .child(fact_row_mono(
                cx,
                "数据根目录",
                self.data_root.clone(),
                "当前工作台的真实数据位置。",
            ));
        match self.diagnostics.result.as_ref() {
            Some(Ok(diagnostics)) => {
                storage = storage
                    .child(setup_row(
                        cx,
                        "格式版本",
                        diagnostics.schema_version.to_string(),
                    ))
                    .child(setup_row(
                        cx,
                        "SQLite 日志模式（WAL）",
                        diagnostics.journal_mode.clone(),
                    ))
                    .child(setup_row(
                        cx,
                        "虚拟机记录",
                        diagnostics.machine_count.to_string(),
                    ))
                    .child(setup_row(
                        cx,
                        "运行时记录",
                        diagnostics.runtime_count.to_string(),
                    ))
                    .child(setup_row(cx, "完整性检查", diagnostics.quick_check.clone()));
            }
            Some(Err(error)) => {
                storage = storage.child(probe_error_panel(cx, error));
            }
            None => {
                storage = storage.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child(if self.diagnostics.loading {
                            "正在读取存储诊断…"
                        } else {
                            "尚未读取。点击“刷新”获取完整性检查与记录数量。"
                        }),
                );
            }
        }

        let mut notices = v_flex().w_full().gap_2();
        if self.notices.is_empty() {
            notices = notices.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().muted_foreground)
                    .child("启动恢复没有报告问题。"),
            );
        } else {
            for notice in &self.notices {
                notices = notices.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(18.))
                        .text_color(cx.theme().muted_foreground)
                        .child(notice.clone()),
                );
            }
        }
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(
                cx,
                "诊断",
                "查看 SQLite 完整性、记录数量与启动恢复提示。",
            ))
            .child(components::card(cx).child(storage))
            .child(
                components::card(cx).child(
                    v_flex()
                        .p_4()
                        .gap_2()
                        .child(
                            div()
                                .text_size(px(components::TEXT_CONTROL))
                                .font_semibold()
                                .child("启动恢复"),
                        )
                        .child(notices),
                ),
            )
            .into_any_element()
    }

    /// Probe controls owned exclusively by Runtime. The ids come from the same
    /// section metadata covered by the duplicate-id search regression test.
    fn render_probe_controls(&self, cx: &mut Context<Self>) -> AnyElement {
        let running = self.host_probe.is_running();
        let cancelled = self.host_probe.status() == ProbeStatus::Cancelled;
        let status = self.host_probe.status_label();
        let can_cancel = self.host_probe.can_cancel();
        let has_report = self.host_probe.report().is_some();
        let probe_ids = super::SettingsSection::Runtime.probe_element_ids();
        let mut body = v_flex().w_full().gap_3().child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .font_semibold()
                                .child("宿主探测"),
                        )
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child(format!("状态：{status}")),
                        ),
                )
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(
                            Button::new(probe_ids[0])
                                .secondary()
                                .small()
                                .label(if has_report || cancelled {
                                    "重新检测"
                                } else {
                                    "检测"
                                })
                                .disabled(running)
                                .tooltip(if running {
                                    "检测正在进行；先取消或等待完成"
                                } else {
                                    "读取本机情况与已填写的运行时/固件"
                                })
                                .on_click(cx.listener(|this, _, _window, cx| this.start_probe(cx))),
                        )
                        .when(can_cancel, |this| {
                            this.child(
                                Button::new(probe_ids[1])
                                    .ghost()
                                    .small()
                                    .label("取消")
                                    .tooltip("请求取消；当前阶段结束后停止")
                                    .on_click(
                                        cx.listener(|this, _, _window, cx| this.cancel_probe(cx)),
                                    ),
                            )
                        }),
                ),
        );
        body = body.child(
            v_flex()
                .w_full()
                .gap_1()
                .child(
                    h_flex()
                        .w_full()
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child("本机"),
                        )
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .font_medium()
                                .text_color(cx.theme().foreground)
                                .child(self.host.label()),
                        ),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(18.))
                        .text_color(cx.theme().muted_foreground)
                        .child("检测只读取本机信息，不会修改系统设置。"),
                ),
        );
        body = body.child(self.render_probe_path_field(
            cx,
            "运行时目录（可选）",
            &self.runtime_dir_input,
            "留空则不检查运行时。只读取你填写的目录。",
        ));
        body = body.child(self.render_probe_path_field(
            cx,
            "固件文件（可选）",
            &self.firmware_input,
            "留空则不检查固件。只读取这个文件。",
        ));
        if running {
            body = body.child(components::notice_panel(
                cx,
                "正在进行检测",
                if has_report {
                    "上一次结果仍显示在下方，本次完成后替换；可以取消。"
                } else {
                    "首次检测可能需要几秒；最多等待 120 秒，可以随时取消。"
                },
            ));
        }
        if let Some(error) = self.host_probe.error() {
            body = body.child(probe_error_panel(cx, error));
            if has_report {
                body = body.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().warning)
                        .child("下方为上一次检测结果，可能已过时。"),
                );
            }
        } else if cancelled {
            body = body.child(components::notice_panel(
                cx,
                "已取消",
                "已取消，未更改设置。需要时可以重新检测。",
            ));
        } else if !has_report && !running {
            body = body.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child("尚未检测。点击“检测”查看本机情况。"),
            );
        }
        components::card(cx)
            .child(v_flex().p_4().gap_3().child(body))
            .into_any_element()
    }

    /// One explicit asset field with the reason it is optional.
    fn render_probe_path_field(
        &self,
        cx: &mut Context<Self>,
        label: &'static str,
        input: &Entity<InputState>,
        hint: &'static str,
    ) -> AnyElement {
        v_flex()
            .w_full()
            .gap_1()
            .child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .font_medium()
                    .child(label),
            )
            .child(Input::new(input).small().w_full())
            .child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child(hint),
            )
            .into_any_element()
    }

    /// Rendered probe groups. `include_notes` adds the probe's boundary notes;
    /// the runtime category keeps them out so the page stays compact.
    fn render_probe_results(&self, cx: &mut Context<Self>, include_notes: bool) -> Vec<AnyElement> {
        let Some(report) = self.host_probe.report() else {
            return Vec::new();
        };
        let mut elements = Vec::new();
        for group in host_environment::row_groups(report) {
            let mut card = v_flex().p_4().gap_1().child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .font_semibold()
                    .child(group.title),
            );
            for row in &group.rows {
                card = card.child(probe_row(cx, row));
            }
            elements.push(components::card(cx).child(card).into_any_element());
        }
        if include_notes && !report.notes.is_empty() {
            let mut notes = v_flex().p_4().gap_1().child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .font_semibold()
                    .child("探测说明"),
            );
            for note in &report.notes {
                notes = notes.child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(note.clone()),
                );
            }
            elements.push(components::card(cx).child(notes).into_any_element());
        }
        elements
    }

    /// Compact product identity with truthful architecture and license status;
    /// legal texts stay in the repository instead of being duplicated in the UI.
    pub(super) fn render_about(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(cx, "关于", crate::PRODUCT_SUMMARY))
            .child(
                components::card(cx).child(
                    v_flex()
                        .p_5()
                        .gap_4()
                        .child(
                            h_flex()
                                .items_center()
                                .gap_3()
                                .child(components::themed_brand_mark(::gpui::rems(3.), cx))
                                .child(
                                    v_flex()
                                        .gap_1()
                                        .child(
                                            div()
                                                .text_size(px(components::TEXT_TITLE))
                                                .font_semibold()
                                                .child(crate::PRODUCT_NAME),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(components::TEXT_CAPTION))
                                                .text_color(cx.theme().muted_foreground)
                                                .child(format!(
                                                    "版本 {} · {}",
                                                    env!("CARGO_PKG_VERSION"),
                                                    self.host.label()
                                                )),
                                        ),
                                ),
                        )
                        .child(fact_row_inner(
                            cx,
                            "架构",
                            "GPUI · Application · Domain",
                            "原生界面通过应用层用例访问领域模型与本机存储。",
                        ))
                        .child(fact_row_inner(
                            cx,
                            "许可",
                            "Apache-2.0",
                            "开源项目（github.com/kongweiguang/TaoVM），详见仓库 LICENSE 与 THIRD_PARTY_NOTICES.md。",
                        )),
                ),
            )
            .into_any_element()
    }
}

/// One compact numeric input block on the defaults page. `flex_1` with a small
/// min width lets the three blocks wrap at the 720px minimum window instead of
/// squeezing inputs off-screen.
fn defaults_field(
    cx: &App,
    label: &'static str,
    input: &Entity<InputState>,
    suffix: &'static str,
    help: &'static str,
    disabled: bool,
) -> AnyElement {
    v_flex()
        .flex_1()
        .min_w(px(140.))
        .gap_1()
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .font_medium()
                .child(label),
        )
        .child(
            h_flex()
                .items_center()
                .gap_2()
                .child(Input::new(input).small().w(px(96.)).disabled(disabled))
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child(suffix),
                ),
        )
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(16.))
                .text_color(cx.theme().muted_foreground)
                .child(help),
        )
        .into_any_element()
}

/// Inline defaults error panel. The classified code stays visible for bug
/// reports; Retry is appended only for a real save failure, not for bad input.
fn defaults_error_panel(
    cx: &App,
    title: &'static str,
    error: &crate::error::UiError,
    retry: Option<AnyElement>,
) -> AnyElement {
    let mut text = v_flex()
        .flex_1()
        .min_w(px(180.))
        .gap_1()
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .font_medium()
                .text_color(cx.theme().danger)
                .child(title),
        )
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(17.))
                .text_color(cx.theme().danger)
                .child(error.message.clone()),
        )
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .font_family(cx.theme().mono_font_family.clone())
                .text_color(cx.theme().muted_foreground)
                .child(error.code.clone()),
        );
    if let Some(hint) = &error.hint {
        text = text.child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child(hint.clone()),
        );
    }
    let mut panel = h_flex()
        .w_full()
        .items_start()
        .gap_3()
        .p_3()
        .rounded(px(8.))
        .bg(cx.theme().danger.alpha(0.08))
        .child(text);
    if let Some(retry) = retry {
        panel = panel.child(retry);
    }
    panel.into_any_element()
}

/// Compact label/value row for the runtime import card. Values are user data
/// returned by the backend; no path is invented by the view.
fn setup_row(cx: &App, label: &'static str, value: impl Into<SharedString>) -> AnyElement {
    h_flex()
        .w_full()
        .items_start()
        .justify_between()
        .gap_3()
        .py_1()
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .text_color(cx.theme().muted_foreground)
                .child(label),
        )
        .child(
            div()
                .max_w(px(420.))
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(17.))
                .text_color(cx.theme().foreground)
                .child(value.into()),
        )
        .into_any_element()
}

/// Shorten a digest for display; the full value is not needed in the card and
/// a user can re-run the check without reading a 64-character string.
fn short_hash(hash: &str) -> String {
    if hash.len() > 16 {
        format!("{}…{}", &hash[..8], &hash[hash.len() - 8..])
    } else {
        hash.to_owned()
    }
}

/// Standard settings group with one shared card inset and a consistent row rhythm.
fn section(
    cx: &App,
    title: &'static str,
    subtitle: &'static str,
    rows: Vec<AnyElement>,
) -> AnyElement {
    let card = components::card(cx).child(
        v_flex()
            .p_4()
            .gap_3()
            .child(
                v_flex()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CONTROL))
                            .font_semibold()
                            .child(title),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(subtitle),
                    ),
            )
            .children(rows),
    );
    card.into_any_element()
}

/// Page heading built from the frozen Wave 1B primitive plus one calm subtitle.
fn section_heading(cx: &App, title: &'static str, subtitle: &'static str) -> impl IntoElement {
    v_flex()
        .gap_1()
        .child(components::section_heading(cx, title))
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(18.))
                .text_color(cx.theme().muted_foreground)
                .child(subtitle),
        )
}

/// Read-only fact row with no action.
fn fact_row(
    cx: &App,
    label: &'static str,
    value: impl Into<SharedString>,
    description: &'static str,
) -> AnyElement {
    fact_row_inner(cx, label, value, description).into_any_element()
}

/// Plain fact row used inside cards.
fn fact_row_inner(
    cx: &App,
    label: &'static str,
    value: impl Into<SharedString>,
    description: &'static str,
) -> Div {
    v_flex()
        .w_full()
        .gap_1()
        .py_2()
        .border_b_1()
        .border_color(cx.theme().border.alpha(0.55))
        .child(
            h_flex()
                .items_center()
                .justify_between()
                .gap_3()
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .font_medium()
                        .child(label),
                )
                .child(
                    div()
                        .min_w_0()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().foreground)
                        .child(value.into()),
                ),
        )
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child(description),
        )
}

/// Compact neutral status badge used across read-only settings groups.
fn settings_status_badge(cx: &App, label: &'static str) -> Div {
    div()
        .flex_shrink_0()
        .px_2()
        .py_0p5()
        .rounded_full()
        .bg(cx.theme().muted)
        .text_size(px(components::TEXT_CAPTION))
        .text_color(cx.theme().muted_foreground)
        .child(label)
}

/// Mono fact row for paths.
fn fact_row_mono(
    cx: &App,
    label: &'static str,
    value: String,
    description: &'static str,
) -> AnyElement {
    let full = value;
    let short = truncate_path(&full, 64);
    let copy_value = full.clone();
    v_flex()
        .w_full()
        .gap_1()
        .py_2()
        .border_b_1()
        .border_color(cx.theme().border.alpha(0.55))
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .font_medium()
                .child(label),
        )
        .child(
            h_flex()
                .w_full()
                .items_center()
                .gap_2()
                .p_2()
                .rounded(px(6.))
                .bg(cx.theme().muted)
                .child(
                    div()
                        .id(format!("settings-path-{label}"))
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .aria_label(full.clone())
                        .text_size(px(components::TEXT_CAPTION))
                        .font_family(cx.theme().mono_font_family.clone())
                        .text_color(cx.theme().foreground)
                        .child(short),
                )
                .child(
                    components::icon_button(
                        format!("copy-path-{label}"),
                        IconName::Copy,
                        "复制完整路径",
                        full.clone(),
                    )
                    .on_click(move |_, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(copy_value.clone()));
                    }),
                ),
        )
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child(description),
        )
        .into_any_element()
}

/// Keep long paths readable without letting them widen the settings window; the
/// full value remains available through the copy button and accessible label.
fn truncate_path(value: &str, max_chars: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= max_chars {
        return value.to_owned();
    }
    let head: String = chars.iter().take(32).collect();
    let tail: String = chars.iter().skip(chars.len() - 16).collect();
    format!("{head}…{tail}")
}

/// One probe row.
///
/// The tone color only reinforces the text: the value always carries the
/// conclusion (可用/不可用/未知/一致/缺失), so a grayscale screenshot or a
/// color-blind user can still read it. Evidence wraps under the row so a long
/// reason or hash is never clipped.
fn probe_row(cx: &App, row: &Row) -> AnyElement {
    let color = probe_tone(cx, row.tone);
    v_flex()
        .w_full()
        .gap_1()
        .py_2()
        .border_b_1()
        .border_color(cx.theme().border.alpha(0.55))
        .child(
            h_flex()
                .w_full()
                .items_start()
                .justify_between()
                .gap_3()
                .child(
                    div()
                        .flex_shrink_0()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child(row.label.clone()),
                )
                .child(
                    div()
                        .min_w_0()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_right()
                        .font_medium()
                        .text_color(color)
                        .when(row.mono, |this| {
                            this.font_family(cx.theme().mono_font_family.clone())
                                .text_size(px(components::TEXT_CAPTION))
                        })
                        .child(row.value.clone()),
                ),
        )
        .when_some(row.note.clone(), |this, note| {
            this.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child(note),
            )
        })
        .into_any_element()
}

/// Map a semantic row tone to the active theme. No raw color is used here.
fn probe_tone(cx: &App, tone: RowTone) -> Hsla {
    match tone {
        RowTone::Neutral => cx.theme().foreground,
        RowTone::Success => cx.theme().success,
        RowTone::Warning => cx.theme().warning,
        RowTone::Danger => cx.theme().danger,
        RowTone::Muted => cx.theme().muted_foreground,
    }
}

/// Classified probe failure with its wire code and next step.
///
/// The code stays visible because it is what a bug report needs; the page never
/// replaces the classified error with a generic "失败".
fn probe_error_panel(cx: &App, error: &crate::error::UiError) -> AnyElement {
    let mut panel = v_flex()
        .w_full()
        .gap_1()
        .p_3()
        .rounded(px(8.))
        .bg(cx.theme().danger.alpha(0.08))
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .font_semibold()
                .text_color(cx.theme().danger)
                .child(error.message.clone()),
        )
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .font_family(cx.theme().mono_font_family.clone())
                .text_color(cx.theme().muted_foreground)
                .child(error.code.clone()),
        );
    if let Some(hint) = &error.hint {
        panel = panel.child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child(hint.clone()),
        );
    }
    panel
        .child(
            div()
                .text_size(px(components::TEXT_CAPTION))
                .text_color(cx.theme().muted_foreground)
                .child("可以重新检测；检测不会修改任何设置。"),
        )
        .into_any_element()
}
