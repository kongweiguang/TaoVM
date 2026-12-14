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
    pub(super) fn render_general(&self, cx: &mut Context<Self>) -> AnyElement {
        section(
            cx,
            "通用",
            "工作台启动与关闭时的行为。",
            vec![
                fact_row(cx, "语言", "简体中文", "当前构建只提供简体中文界面。"),
                fact_row(
                    cx,
                    "恢复上次选择",
                    "已启用",
                    "主窗口重新打开时会选中上次的虚拟机；记录不存在时回退到第一台。",
                ),
                fact_row(
                    cx,
                    "关闭主窗口",
                    "退出 TaoVM",
                    "关闭主窗口会退出应用；新建与设置窗口不会让应用继续运行。",
                ),
                disabled_row(
                    cx,
                    "系统托盘",
                    "暂不可用",
                    "托盘图标、最小化到托盘与后台驻留暂不支持。",
                ),
                disabled_row(
                    cx,
                    "启动页面",
                    "当前固定为虚拟机列表",
                    "上次打开的页面不会被记住。",
                ),
            ],
        )
    }

    /// Appearance is the one fully implemented setting. Theme buttons write the
    /// global preference; the main workbench observer persists it.
    pub(super) fn render_appearance(&self, cx: &mut Context<Self>) -> AnyElement {
        let current = appearance::current(cx);
        let mut buttons = h_flex().gap_2();
        for preference in AppearancePreference::ALL {
            buttons = buttons.child(
                Button::new(format!("settings-theme-{}", preference.label()))
                    .small()
                    .compact()
                    .selected(current == preference)
                    .label(preference.label())
                    .on_click(move |_, _window, cx| {
                        appearance::set_preference(preference, cx);
                    }),
            );
        }
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(
                cx,
                "外观",
                "浅色、深色和跟随系统共用一套语义令牌；深色不是浅色的反相。",
            ))
            .child(
                components::card(cx).child(
                    v_flex()
                        .p_4()
                        .gap_3()
                        .child(div().text_size(px(12.)).font_semibold().child("主题"))
                        .child(buttons)
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(cx.theme().muted_foreground)
                                .child(format!("当前：{}", current.label())),
                        ),
                ),
            )
            .child(
                components::card(cx).child(
                    v_flex()
                        .p_4()
                        .gap_2()
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_semibold()
                                .child("可读性与动效"),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(cx.theme().muted_foreground)
                                .child(
                                    "正文按 12–13px 渲染，辅助文字不小于 11.5px；\
                                     减少动画与界面密度暂不可用。",
                                ),
                        ),
                ),
            )
            .into_any_element()
    }

    /// Global new-machine defaults. The form is deliberately compact and wraps
    /// at the 720px minimum window; saving goes through the workbench's single
    /// preferences queue and failures stay inline with an explicit retry.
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

        let mut body = v_flex().w_full().gap_3();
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
                    "GB",
                    "macOS 至少 12 GB",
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
                .child(div().text_size(px(12.)).font_medium().child("网络"))
                .child(network_buttons)
                .when_some(self.defaults.network_upgraded_from.as_ref(), |this, old| {
                    this.child(
                        div()
                            .text_size(px(11.5))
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
                            .text_size(px(11.5))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!("当前宿主不可用：{}。", unavailable.join("、"))),
                    )
                })
                .child(
                    div()
                        .text_size(px(11.5))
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
        } else if dirty {
            ("有未保存的更改。", Some(cx.theme().warning))
        } else {
            ("与已保存一致。", None)
        };
        let mut save_row = h_flex().w_full().flex_wrap().items_center().gap_3();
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
        save_row = save_row.child(
            div()
                .text_size(px(11.5))
                .line_height(px(17.))
                .text_color(status.1.unwrap_or(cx.theme().muted_foreground))
                .child(status.0),
        );
        body = body.child(save_row).child(
            div()
                .text_size(px(11.5))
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

    /// Storage facts are real: the path was chosen by the entry point.
    pub(super) fn render_storage(&self, cx: &mut Context<Self>) -> AnyElement {
        section(
            cx,
            "存储",
            "这里显示本机数据目录和存储方式。",
            vec![
                fact_row_mono(
                    cx,
                    "数据目录",
                    self.data_root.clone(),
                    "来自启动参数或系统默认本地目录。",
                ),
                fact_row(
                    cx,
                    "本机数据",
                    "本机文件",
                    "打开时执行完整性检查；更高或更低格式版本会被拒绝。",
                ),
                fact_row(
                    cx,
                    "配置文件",
                    "由 TaoVM 自动维护",
                    "由本机数据生成；手工修改不会改变配置。",
                ),
                disabled_row(
                    cx,
                    "清理与迁移",
                    "当前没有入口",
                    "删除或迁移虚拟机需要显式确认与磁盘影响说明；当前版本不会自动清理。",
                ),
            ],
        )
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
            .child(self.render_probe_controls(cx, true))
            .child(self.render_runtime_setup(cx))
            .children(self.render_probe_results(cx, false))
            .into_any_element()
    }

    /// Stambha preview.3 import card. Inspection is read-only; import stages a
    /// verified copy under the data root and registers it. Neither action installs
    /// macOS or makes media execution available.
    fn render_runtime_setup(&self, cx: &mut Context<Self>) -> AnyElement {
        let state = &self.runtime_setup;
        let busy = state.task != super::runtime_setup::RuntimeTask::Idle;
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
                            .child(div().text_size(px(12.)).font_semibold().child("Stambha preview.3"))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("阶段：{}", state.status_label())),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().muted_foreground)
                                    .child("安装状态：未安装"),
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
                                    .disabled(!state.can_import())
                                    .tooltip(if state.can_import() {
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
                    .text_size(px(11.5))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child(
                        "上方“运行时目录”与“固件文件”同时用于只读探测和导入。导入会重新校验全部文件、\
                         清单摘要、QEMU 哈希与三份固件；已有目录与机器绑定不会被覆盖。\
                         点击“导入并登记”即确认该目录是你信任的来源。",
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
            body = body.child(components::card(cx).child(v_flex().p_4().gap_1().child(rows)));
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
            body = body.child(components::card(cx).child(v_flex().p_4().gap_1().child(extra)));
        }
        if state.inspection.is_none() && state.registration.is_none() && state.error.is_none() {
            body = body.child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().muted_foreground)
                    .child("尚未检查。填写目录后点击“检查来源”；检查不会执行任何运行时程序。"),
            );
        }
        components::card(cx)
            .child(v_flex().p_4().gap_3().child(body))
            .into_any_element()
    }

    /// Network defaults and limitations.
    pub(super) fn render_network(&self, cx: &mut Context<Self>) -> AnyElement {
        section(
            cx,
            "网络",
            "网络模式保存到每台机器的配置；实际连通与桥接组件验证暂不可用。",
            vec![
                fact_row(
                    cx,
                    "默认模式",
                    "按系统能力",
                    "Ubuntu x64 仅断开；macOS 为 NAT。新建向导会按所选系统调整，不可用项保留并说明原因。",
                ),
                fact_row(
                    cx,
                    "可选模式",
                    "按系统能力",
                    "NAT、桥接、仅主机与断开由当前系统的运行引擎决定；保存阶段与启动前都会复核。",
                ),
                fact_row(
                    cx,
                    "桥接",
                    "未验证",
                    "必须选择具体网卡，且不会静默回退到 NAT。",
                ),
                disabled_row(cx, "代理配置", "暂不可用", "全局代理暂不可用。"),
                fact_row(
                    cx,
                    "端口转发",
                    "NAT 回环",
                    "在每台机器的配置页逐条添加；宿主地址固定 127.0.0.1，启动前会做真实绑定检查，默认不开放任何端口。",
                ),
            ],
        )
    }

    /// Host interop is reported per capability, not as one fake status.
    pub(super) fn render_interop(&self, cx: &mut Context<Self>) -> AnyElement {
        section(
            cx,
            "宿主互通",
            "每项功能独立报告；没有 Tools 时，工作台仍可管理配置。",
            vec![
                disabled_row(
                    cx,
                    "TaoVM Tools",
                    "按机器配置",
                    "每台机器在详情页的「互通」启用 Tools 并完成首次配对；文本剪贴板按连接协商。",
                ),
                disabled_row(
                    cx,
                    "文本剪贴板",
                    "按机器状态",
                    "在机器详情「互通」查看真实就绪状态与方向；文件剪贴板尚未接入。",
                ),
                disabled_row(
                    cx,
                    "图片剪贴板",
                    "按机器开关",
                    "在每台机器配置的「剪贴板」中独立开启，默认关闭；仅同步有界 PNG，需双方协商能力且平台适配器就绪，未验证平台不会显示就绪。",
                ),
                disabled_row(
                    cx,
                    "共享文件夹",
                    "按机器确认",
                    "在机器详情「共享」页选择目录并确认；当前通过 TaoVM Tools 访问，不挂载，默认只读。",
                ),
                disabled_row(cx, "SSH / Kerminal", "暂不可用", "远程登录暂不可用。"),
            ],
        )
    }

    /// Shortcuts live in About/menus; this category explains input behavior and
    /// does not repeat the key labels on a second surface.
    pub(super) fn render_input(&self, cx: &mut Context<Self>) -> AnyElement {
        section(
            cx,
            "输入与快捷键",
            "快捷键列表只在菜单与关于页出现一次；绑定编辑暂不可用。",
            vec![
                fact_row(
                    cx,
                    "快捷键参考",
                    "关于页",
                    "打开关于页查看当前实际注册的快捷键。",
                ),
                disabled_row(cx, "编辑快捷键", "暂不可用", "暂不支持编辑快捷键。"),
                fact_row(
                    cx,
                    "输入法",
                    "交给系统",
                    "组合输入期间不触发单键快捷键；Esc 只结束组合。",
                ),
                disabled_row(
                    cx,
                    "释放组合键",
                    "暂不可用",
                    "来宾键鼠可用后才能验证释放与抢占行为。",
                ),
            ],
        )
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
                "本地 MCP 服务经受限命名管道操作同一管理器。入口默认关闭；启用后仍需逐个客户端配对。",
            ))
            .child(self.render_control_channel(cx, snapshot))
            .child(self.render_control_pairing(cx, snapshot))
            .child(self.render_control_clients(cx, snapshot))
            .child(self.render_control_client_config(cx))
            .child(self.render_control_boundaries(cx));
        if !snapshot.is_running() {
            body = body.child(components::notice_panel(
                cx,
                "控制通道未启动",
                "AI 与 MCP 控件仍然可见，但不会修改任何状态。授权记录保存在数据目录中，\
                 关闭并重新打开工作台可再次尝试启动通道。",
            ));
        }
        body.into_any_element()
    }

    /// Channel card: state, counters and the four user decisions.
    pub(super) fn render_control_channel(
        &self,
        cx: &mut Context<Self>,
        snapshot: &taovm_application::ControlHostSnapshot,
    ) -> AnyElement {
        let running = snapshot.is_running();
        let mut controls = h_flex().flex_wrap().gap_2().child(
            Button::new("control-enable")
                .secondary()
                .small()
                .label("启用 AI 控制")
                .disabled(!control::can_enable(snapshot))
                .tooltip(if !running {
                    "控制通道未启动，无法启用"
                } else if snapshot.enabled {
                    "入口已经启用"
                } else {
                    "打开入口；不会因此授权任何客户端"
                })
                .on_click(cx.listener(|this, _, _window, cx| this.enable_control(cx))),
        );
        controls = controls.child(
            Button::new("control-disable")
                .secondary()
                .small()
                .label("关闭入口")
                .disabled(!control::can_disable(snapshot))
                .tooltip("关闭入口并请求取消在途请求；已配对授权保留")
                .on_click(cx.listener(|this, _, _window, cx| this.disable_control(cx))),
        );
        controls = controls.child(
            Button::new("control-takeover")
                .secondary()
                .small()
                .label("一键停止 AI 控制")
                .disabled(!control::can_takeover(snapshot))
                .tooltip("暂停 AI 写入并请求取消在途请求；读取类操作仍可用")
                .on_click(cx.listener(|this, _, _window, cx| this.takeover_control(cx))),
        );
        controls = controls.child(
            Button::new("control-resume")
                .secondary()
                .small()
                .label("恢复 AI 控制")
                .disabled(!control::can_resume(snapshot))
                .tooltip("恢复写入；入口仍需处于启用状态")
                .on_click(cx.listener(|this, _, _window, cx| this.resume_control(cx))),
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
                            .text_size(px(12.))
                            .font_semibold()
                            .child("本地控制通道"),
                    )
                    .child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded(px(9999.))
                            .bg(cx.theme().muted)
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(snapshot.status_label()),
                    ),
            )
            .child(
                div()
                    .text_size(px(11.5))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child(control::channel_detail(snapshot)),
            )
            .child(
                div()
                    .text_size(px(11.5))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child(
                        "通道只在本机：Windows 命名管道，按数据目录派生名称，不监听任何 TCP 端口；\
                         配对密钥由 Windows DPAPI 按当前用户保护。",
                    ),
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

    /// Pairing card: one pending request, one code field, no implicit approval.
    pub(super) fn render_control_pairing(
        &self,
        cx: &mut Context<Self>,
        snapshot: &taovm_application::ControlHostSnapshot,
    ) -> AnyElement {
        let mut card = v_flex()
            .p_4()
            .gap_3()
            .child(div().text_size(px(12.)).font_semibold().child("配对客户端"));
        match &snapshot.pending_pairing {
            Some(pending) => {
                let code = self.pair_code_input.read(cx).value().trim().to_owned();
                card = card
                    .child(
                        div()
                            .text_size(px(11.5))
                            .line_height(px(17.))
                            .text_color(cx.theme().foreground)
                            .child(format!(
                                "{}（{}）请求长期操作全部现有和新建虚拟机，剩余 {} 秒。\
                                 名称来自该客户端的启动配置，只用于区分与撤销；批准依据是下面这个配对码。",
                                pending.label, pending.kind, pending.expires_in_seconds
                            )),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .gap_2()
                            .child(div().flex_1().child(Input::new(&self.pair_code_input).small())),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("control-approve")
                                    .primary()
                                    .small()
                                    .label("批准配对")
                                    .disabled(!control::can_approve(snapshot, &code))
                                    .tooltip("核对客户端窗口中的配对码后批准；批准后该客户端可操作全部虚拟机")
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        this.approve_pairing(cx)
                                    })),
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
                    );
            }
            None => {
                card = card.child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(
                            "当前没有等待批准的配对请求。让该客户端运行 taovm-cli pair --kind mcp \
                             --client-label <它配置里的名称>（显式目录再用 --client-home），\
                             把客户端显示的配对码输入这里并批准；名称只用于区分，授权由配对码决定。",
                        ),
                );
            }
        }
        components::card(cx).child(card).into_any_element()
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
                    .text_size(px(11.5))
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
                                        .text_size(px(12.))
                                        .child(format!("{}（{}）", client.label, client.kind)),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.5))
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
                                    .text_size(px(12.))
                                    .font_semibold()
                                    .child("已配对客户端"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("{} 个", snapshot.paired_clients)),
                            ),
                    )
                    .child(list)
                    .child(footer)
                    .child(
                        div()
                            .text_size(px(11.5))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "撤销立即生效：在途请求在提交前停止，下一次调用需要重新配对。\
                                 一次批准覆盖全部现有和新建虚拟机，不区分目录或机器。",
                            ),
                    ),
            )
            .into_any_element()
    }

    /// Client configuration snippet. Copied to the clipboard, never fetched.
    ///
    /// The name is the identity selector: the snippet carries it as
    /// `--client-label`, so each client gets its own identity and can be approved
    /// and revoked on its own. Two clients deliberately need two names; an empty
    /// field keeps a visible placeholder that the MCP server refuses to run with.
    pub(super) fn render_control_client_config(&self, cx: &mut Context<Self>) -> AnyElement {
        let name = self.client_name_input.read(cx).value().trim().to_owned();
        let named = !name.is_empty();
        let identity_row = if named {
            format!("--client-label {name}")
        } else {
            "--client-label <客户端名称>".to_owned()
        };
        let rows = vec![
            fact_row(
                cx,
                "身份选择",
                identity_row,
                "每个客户端一个名称；名称只用于区分与撤销，不参与授权，授权由配对码与密钥决定。",
            ),
            fact_row(
                cx,
                "数据根",
                self.client_config.data_root.clone(),
                "复制的配置会带上同一数据根；管道名由数据根与当前 Windows 用户的通道令牌派生。",
            ),
            fact_row_mono(
                cx,
                "MCP 配置片段",
                self.client_config.json.clone(),
                "每个客户端单独复制一份；粘贴到该客户端的 mcpServers 配置中。标准输出只承载 MCP 协议帧。",
            ),
            fact_row(
                cx,
                "服务程序",
                self.client_config
                    .command
                    .clone()
                    .unwrap_or_else(|| "未找到 taovm-mcp".to_owned()),
                "与本工作台同目录的 taovm-mcp；未找到时片段中的路径需要换成实际安装位置。",
            ),
        ];
        let mut body = v_flex().w_full().gap_3().child(
            h_flex()
                .w_full()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .w(px(120.))
                        .text_size(px(11.5))
                        .font_semibold()
                        .child("客户端名称"),
                )
                .child(
                    div()
                        .flex_1()
                        .child(Input::new(&self.client_name_input).small()),
                )
                .child(
                    div()
                        .text_size(px(10.5))
                        .text_color(cx.theme().muted_foreground)
                        .child("每个客户端不同"),
                ),
        );
        if !named {
            body = body.child(components::notice_panel(
                cx,
                "先给这个客户端起一个名称",
                "名称是身份选择器：每个 MCP 客户端用不同名称，才能分别批准与撤销。\
                 留空时下面的片段是模板，taovm-mcp 会拒绝启动，不会让多个客户端共用一份授权。",
            ));
        }
        body.child(section(
            cx,
            "连接本地客户端",
            "客户端以 stdio 启动 taovm-mcp；它本身不是第二个管理器，每次调用都经本机通道确认授权。",
            rows,
        ))
        .into_any_element()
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

    /// Privacy facts. No fake key-store toggle.
    pub(super) fn render_privacy(&self, cx: &mut Context<Self>) -> AnyElement {
        let control = &self.control_page.snapshot;
        section(
            cx,
            "安全与隐私",
            "凭据、诊断包与操作记录必须来自实际功能；当前没有需要隐藏的凭据。",
            vec![
                fact_row(
                    cx,
                    "配对密钥",
                    "Windows DPAPI（当前用户）",
                    "客户端身份、已配对记录都由 DPAPI 保护；密钥不出现在命令行、日志或明文配置中。",
                ),
                fact_row(
                    cx,
                    "AI 授权",
                    format!("{} 个已配对客户端", control.paired_clients),
                    "在“AI 与 MCP”中逐个批准或撤销；每次调用都重新认证。",
                ),
                disabled_row(
                    cx,
                    "操作记录",
                    "暂不可用",
                    "控制通道只保留当前连接与在途请求计数，没有持久化操作审计。",
                ),
                disabled_row(
                    cx,
                    "导出诊断包",
                    "暂不可用",
                    "当前诊断只包含存储计数、恢复提示与控制通道状态。",
                ),
            ],
        )
    }

    /// Update checks are not implemented and must not spin forever.
    pub(super) fn render_updates(&self, cx: &mut Context<Self>) -> AnyElement {
        section(
            cx,
            "下载与更新",
            "当前版本只检查本地构建信息，不访问网络。",
            vec![
                fact_row(
                    cx,
                    "当前版本",
                    env!("CARGO_PKG_VERSION"),
                    "来自构建时的包版本。",
                ),
                disabled_row(cx, "检查更新", "暂不可用", "更新源、签名与回滚策略未配置。"),
                disabled_row(
                    cx,
                    "运行时更新",
                    "暂不可用",
                    "运行时包管理与校验属于后续版本。",
                ),
            ],
        )
    }

    /// Development diagnostics: startup recovery findings plus the same host
    /// probe, including its boundary notes and advisory basis. Payloads and
    /// credentials never enter this panel; paths are limited to the data root and
    /// the asset names the user supplied.
    pub(super) fn render_diagnostics(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut notices = v_flex().w_full().gap_2();
        if self.notices.is_empty() {
            notices = notices.child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().muted_foreground)
                    .child("启动恢复没有报告问题。"),
            );
        } else {
            for notice in &self.notices {
                notices = notices.child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(17.))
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
                "开发与诊断",
                "这里显示启动恢复与宿主检测的结果；检测不会修改系统设置。",
            ))
            .child(self.render_probe_controls(cx, false))
            .children(self.render_probe_results(cx, true))
            .child(
                components::card(cx).child(
                    v_flex()
                        .p_4()
                        .gap_2()
                        .child(div().text_size(px(12.)).font_semibold().child("启动恢复"))
                        .child(notices),
                ),
            )
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().muted_foreground)
                    .child("存储计数、日志模式与完整性检查请从主窗口状态栏的“诊断”打开。"),
            )
            .into_any_element()
    }

    /// Probe controls and current state.
    ///
    /// `editable_paths` is true only on the runtime category: diagnostics shows
    /// the same measurements, but the explicit assets are edited in one place so
    /// two fields cannot disagree about what was inspected.
    fn render_probe_controls(&self, cx: &mut Context<Self>, editable_paths: bool) -> AnyElement {
        let running = self.host_probe.is_running();
        let cancelled = self.host_probe.status() == ProbeStatus::Cancelled;
        let status = self.host_probe.status_label();
        let can_cancel = self.host_probe.can_cancel();
        let has_report = self.host_probe.report().is_some();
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
                        .child(div().text_size(px(12.)).font_semibold().child("宿主探测"))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(cx.theme().muted_foreground)
                                .child(format!("状态：{status}")),
                        ),
                )
                .child(
                    h_flex()
                        .items_center()
                        .gap_2()
                        .child(
                            Button::new("host-probe-start")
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
                                Button::new("host-probe-cancel")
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
        if editable_paths {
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
                                    .text_size(px(12.))
                                    .text_color(cx.theme().muted_foreground)
                                    .child("本机"),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_medium()
                                    .text_color(cx.theme().foreground)
                                    .child(self.host.label()),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .line_height(px(17.))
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
        } else {
            body = body.child(
                div()
                    .text_size(px(11.5))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child("运行时与固件路径在「运行环境」中设置；这里显示最近一次检测结果。"),
            );
        }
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
                        .text_size(px(11.5))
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
                    .text_size(px(11.5))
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
            .child(div().text_size(px(12.)).font_medium().child(label))
            .child(Input::new(input).small().w_full())
            .child(
                div()
                    .text_size(px(11.5))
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
            let mut card = v_flex()
                .p_4()
                .gap_1()
                .child(div().text_size(px(12.)).font_semibold().child(group.title));
            for row in &group.rows {
                card = card.child(probe_row(cx, row));
            }
            elements.push(components::card(cx).child(card).into_any_element());
        }
        if include_notes && !report.notes.is_empty() {
            let mut notes = v_flex()
                .p_4()
                .gap_1()
                .child(div().text_size(px(12.)).font_semibold().child("探测说明"));
            for note in &report.notes {
                notes = notes.child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(note.clone()),
                );
            }
            elements.push(components::card(cx).child(notes).into_any_element());
        }
        elements
    }

    /// About page. Version and host are real build facts.
    pub(super) fn render_about(&self, cx: &mut Context<Self>) -> AnyElement {
        v_flex()
            .w_full()
            .gap_4()
            .child(section_heading(cx, "关于", "本地优先的虚拟机工作台。"))
            .child(
                components::card(cx).child(
                    v_flex()
                        .p_4()
                        .gap_3()
                        .child(
                            h_flex()
                                .items_center()
                                .gap_3()
                                .child(components::themed_brand_mark(px(42.), cx))
                                .child(
                                    v_flex()
                                        .gap_1()
                                        .child(
                                            div().text_size(px(15.)).font_semibold().child("TaoVM"),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.5))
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
                            "当前可用功能",
                            "配置与镜像管理、安装与生命周期、文本剪贴板、可选图片剪贴板、本地 CLI/MCP 控制",
                            "文件剪贴板、文件传输与独立应用窗口尚未就绪；图片剪贴板默认关闭且仅验证平台可声明可用；AI 控制默认关闭。",
                        ))
                        .child(fact_row_inner(
                            cx,
                            "数据位置",
                            self.data_root.clone(),
                            "本机用户数据，不进入产品仓库。",
                        ))
                        .child(fact_row_inner(
                            cx,
                            "许可",
                            "尚未附发布许可",
                            "发布前需要补齐许可与第三方组件清单。",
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
        .child(div().text_size(px(12.)).font_medium().child(label))
        .child(
            h_flex()
                .items_center()
                .gap_2()
                .child(Input::new(input).small().w(px(96.)).disabled(disabled))
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child(suffix),
                ),
        )
        .child(
            div()
                .text_size(px(11.))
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
                .text_size(px(12.))
                .font_medium()
                .text_color(cx.theme().danger)
                .child(title),
        )
        .child(
            div()
                .text_size(px(11.5))
                .line_height(px(17.))
                .text_color(cx.theme().danger)
                .child(error.message.clone()),
        )
        .child(
            div()
                .text_size(px(11.))
                .font_family("Cascadia Mono")
                .text_color(cx.theme().muted_foreground)
                .child(error.code.clone()),
        );
    if let Some(hint) = &error.hint {
        text = text.child(
            div()
                .text_size(px(11.5))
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
                .text_size(px(11.5))
                .text_color(cx.theme().muted_foreground)
                .child(label),
        )
        .child(
            div()
                .max_w(px(420.))
                .text_size(px(11.5))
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

fn section(
    cx: &App,
    title: &'static str,
    subtitle: &'static str,
    rows: Vec<AnyElement>,
) -> AnyElement {
    let card = components::card(cx).child(
        v_flex()
            .p_4()
            .gap_2()
            .child(
                v_flex()
                    .gap_1()
                    .child(div().text_size(px(13.)).font_semibold().child(title))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(subtitle),
                    ),
            )
            .children(rows),
    );
    card.into_any_element()
}

/// Section heading without a card, for pages that compose their own cards.
fn section_heading(cx: &App, title: &'static str, subtitle: &'static str) -> impl IntoElement {
    v_flex()
        .gap_1()
        .child(div().text_size(px(18.)).font_semibold().child(title))
        .child(
            div()
                .text_size(px(11.5))
                .line_height(px(17.))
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
                .child(div().text_size(px(12.)).font_medium().child(label))
                .child(
                    div()
                        .min_w_0()
                        .text_size(px(12.))
                        .text_color(cx.theme().foreground)
                        .child(value.into()),
                ),
        )
        .child(
            div()
                .text_size(px(11.5))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child(description),
        )
}

/// A row whose action is unavailable. The reason is visible, not hidden behind a
/// tooltip or an empty click.
fn disabled_row(
    cx: &App,
    label: &'static str,
    status: &'static str,
    reason: &'static str,
) -> AnyElement {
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
                .child(div().text_size(px(12.)).font_medium().child(label))
                .child(
                    div()
                        .px_2()
                        .py_0p5()
                        .rounded(px(9999.))
                        .bg(cx.theme().muted)
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child(status),
                ),
        )
        .child(
            div()
                .text_size(px(11.5))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child(reason),
        )
        .into_any_element()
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
        .child(div().text_size(px(12.)).font_medium().child(label))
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
                        .text_size(px(11.5))
                        .font_family("Cascadia Mono")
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
                .text_size(px(11.5))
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
                        .text_size(px(12.))
                        .text_color(cx.theme().muted_foreground)
                        .child(row.label.clone()),
                )
                .child(
                    div()
                        .min_w_0()
                        .text_size(px(12.))
                        .text_right()
                        .font_medium()
                        .text_color(color)
                        .when(row.mono, |this| {
                            this.font_family("Cascadia Mono").text_size(px(11.5))
                        })
                        .child(row.value.clone()),
                ),
        )
        .when_some(row.note.clone(), |this, note| {
            this.child(
                div()
                    .text_size(px(11.5))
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
                .text_size(px(12.))
                .font_semibold()
                .text_color(cx.theme().danger)
                .child(error.message.clone()),
        )
        .child(
            div()
                .text_size(px(11.5))
                .font_family("Cascadia Mono")
                .text_color(cx.theme().muted_foreground)
                .child(error.code.clone()),
        );
    if let Some(hint) = &error.hint {
        panel = panel.child(
            div()
                .text_size(px(11.5))
                .line_height(px(17.))
                .text_color(cx.theme().muted_foreground)
                .child(hint.clone()),
        );
    }
    panel
        .child(
            div()
                .text_size(px(11.5))
                .text_color(cx.theme().muted_foreground)
                .child("可以重新检测；检测不会修改任何设置。"),
        )
        .into_any_element()
}
