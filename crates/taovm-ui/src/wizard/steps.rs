// @author kongweiguang

//! Wizard step rendering. Kept apart from lifecycle and validation so the
//! transition rules and the visual steps remain independently reviewable.

use super::{
    CheckLevel, FAMILY_LABELS, GuestArch, GuestFamily, MachineSpec, NetworkMode, WizardView,
    network_label,
};
use crate::components;
use ::gpui::{
    AnyElement, App, Context, Div, IntoElement, ParentElement as _, SharedString, Styled as _,
    Window, div, px,
};
use gpui_kit::component::{
    ActiveTheme as _, Icon, IconName, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::Input,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use taovm_domain::{ClipboardPolicy, GuestProfile};

impl WizardView {
    /// One family card. Selected uses the soft accent fill and a 1px border;
    /// unavailable combinations stay visible with a reason.
    fn family_card(&self, family: GuestFamily, cx: &mut Context<Self>) -> impl IntoElement {
        let selected = self.family == family;
        let subtitle = match family {
            GuestFamily::Macos => "ARM64 · 实验性",
            GuestFamily::Windows | GuestFamily::Linux => "x64；ARM64 未验证",
        };
        let detail = match family {
            GuestFamily::Windows => "适用于 Windows 10/11；ARM64 目标尚未验证。",
            GuestFamily::Macos => "仅提供 ARM64；Windows 宿主上的安装仍属实验性。",
            GuestFamily::Linux => "适用于常见发行版；ARM64 目标尚未验证。",
        };
        div()
            .id(::gpui::ElementId::Name(
                format!("wizard-family-{}", family.as_str()).into(),
            ))
            .flex_1()
            .min_w_0()
            .p_4()
            .rounded(px(11.))
            .border_1()
            .border_color(if selected {
                cx.theme().ring
            } else {
                cx.theme().border
            })
            .bg(if selected {
                cx.theme().accent
            } else {
                cx.theme().popover
            })
            .cursor_pointer()
            .when(!selected, |this| {
                this.hover(|this| this.bg(cx.theme().list_hover))
            })
            .on_click(cx.listener(move |this, _, window, cx| this.set_family(family, window, cx)))
            .child(
                v_flex()
                    .gap_3()
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .child(components::guest_tile(family, px(38.), cx))
                            .when(selected, |this| {
                                this.child(
                                    Icon::new(IconName::CircleCheck)
                                        .size(px(16.))
                                        .text_color(cx.theme().ring),
                                )
                            }),
                    )
                    .child(
                        v_flex()
                            .gap_1()
                            .child(
                                div()
                                    .text_size(px(16.))
                                    .font_semibold()
                                    .text_color(cx.theme().foreground)
                                    .child(family.label()),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().accent_foreground)
                                    .child(subtitle),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .line_height(px(17.))
                            .text_color(cx.theme().muted_foreground)
                            .child(detail),
                    ),
            )
    }

    /// Step 1: family first, then architecture. macOS has no architecture choice.
    pub(super) fn render_family_step(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut cards = h_flex().w_full().items_stretch().gap_3();
        for family in FAMILY_LABELS {
            cards = cards.child(self.family_card(family, cx));
        }
        v_flex()
            .w_full()
            .gap_5()
            .child(
                v_flex()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(18.))
                            .font_semibold()
                            .child("选择操作系统"),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child("先选择系统家族；具体镜像版本在下一步处理。"),
                    ),
            )
            .child(cards)
            .when(self.family != GuestFamily::Macos, |this| {
                this.child(
                    h_flex()
                        .items_center()
                        .gap_3()
                        .child(div().text_size(px(12.)).font_medium().child("架构"))
                        .child(
                            Button::new("wizard-arch-x64")
                                .small()
                                .compact()
                                .selected(self.arch == GuestArch::X86_64)
                                .label("x86_64")
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.set_arch(GuestArch::X86_64, cx)
                                })),
                        )
                        .child(
                            Button::new("wizard-arch-arm64")
                                .small()
                                .compact()
                                .selected(self.arch == GuestArch::Aarch64)
                                .label("ARM64 · 未验证")
                                .tooltip("ARM64 目标尚未在 Windows x64 实机验证")
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.set_arch(GuestArch::Aarch64, cx)
                                })),
                        ),
                )
            })
            .child(components::notice_panel(
                cx,
                "本机可用性",
                format!(
                    "在 {} 上可以保存 {} 配置；安装和启动前需要先配置运行环境。",
                    self.host.label(),
                    GuestProfile::new(self.family, self.arch)
                ),
            ))
            .into_any_element()
    }

    /// Step 2: source and version. The mirror backend is not present, so the only
    /// honest choice is to save the configuration for later.
    pub(super) fn render_source_step(&self, cx: &mut Context<Self>) -> AnyElement {
        let selected = div()
            .w_full()
            .p_4()
            .rounded(px(11.))
            .border_1()
            .border_color(cx.theme().ring)
            .bg(cx.theme().accent)
            .child(
                h_flex()
                    .items_start()
                    .gap_3()
                    .child(
                        Icon::new(IconName::CircleCheck)
                            .size(px(16.))
                            .text_color(cx.theme().ring),
                    )
                    .child(
                        v_flex()
                            .gap_1()
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_semibold()
                                    .child("稍后安装（仅保存配置）"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .line_height(px(17.))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(
                                        "保存一份可编辑的虚拟机配置。不会下载镜像、写入磁盘或启动系统。",
                                    ),
                            ),
                    ),
            );

        let disabled = |title: &'static str, body: String| {
            div()
                .w_full()
                .p_4()
                .rounded(px(11.))
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().muted)
                .child(
                    v_flex()
                        .gap_1()
                        .child(
                            h_flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_size(px(13.))
                                        .font_semibold()
                                        .text_color(cx.theme().muted_foreground)
                                        .child(title),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(cx.theme().muted_foreground)
                                        .child("暂不可用"),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .line_height(px(17.))
                                .text_color(cx.theme().muted_foreground)
                                .child(body),
                        ),
                )
        };

        v_flex()
            .w_full()
            .gap_4()
            .child(
                v_flex()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(18.))
                            .font_semibold()
                            .child("选择安装镜像与版本"),
                    )
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "系统家族与具体版本分开。当前没有镜像库，因此不显示虚构的版本、Build 或哈希。",
                            ),
                    ),
            )
            .child(selected)
            .child(disabled(
                "从镜像库选择",
                "镜像导入、内容识别和哈希校验暂不可用；不会显示示例镜像或伪造版本。".to_owned(),
            ))
            .child(disabled(
                "选择本地文件",
                "文件选择和识别将在镜像功能提供后可用；当前版本不会读取或复制本地文件。".to_owned(),
            ))
            .child(components::notice_panel(
                cx,
                "这一步不会安装系统",
                "保存后虚拟机保持已关机。配置运行环境并导入镜像后，才能选择版本和安装系统。",
            ))
            .into_any_element()
    }

    /// Step 3: hardware and host interop. All ranges are checked by the domain
    /// before the step advances.
    pub(super) fn render_hardware_step(
        &self,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let name = field_block(
            cx,
            "虚拟机名称",
            "重名、空白和控制字符会在本步就地拒绝。",
            Input::new(&self.name).small().w_full().into_any_element(),
        );
        let system = field_block(
            cx,
            "系统与架构",
            "由第一步决定；创建后不可修改。",
            div()
                .w_full()
                .px_3()
                .py_2()
                .rounded(px(7.))
                .bg(cx.theme().muted)
                .text_size(px(12.))
                .text_color(cx.theme().muted_foreground)
                .child(format!("{} {}", self.family.label(), self.arch.label()))
                .into_any_element(),
        );
        let cpu = field_block(
            cx,
            "处理器",
            format!("1 至 {} 核；不会默认占满宿主。", MachineSpec::MAX_CPU),
            h_flex()
                .items_center()
                .gap_2()
                .child(Input::new(&self.cpu).small().w(px(110.)))
                .child(suffix(cx, "核"))
                .into_any_element(),
        );
        let memory = field_block(
            cx,
            "内存",
            if self.family == GuestFamily::Macos {
                "macOS ARM 至少 12 GB；分配内存不等于来宾可用内存。"
            } else {
                "按 256 MiB 步进保存；不会占满宿主。"
            },
            h_flex()
                .items_center()
                .gap_2()
                .child(Input::new(&self.memory_gb).small().w(px(110.)))
                .child(suffix(cx, "GB"))
                .into_any_element(),
        );
        let disk = field_block(
            cx,
            "磁盘容量",
            if self.family == GuestFamily::Macos {
                "macOS ARM 建议 100 GB；仅记录配置，当前不会创建或改写虚拟磁盘。"
            } else {
                "仅记录配置；当前不会创建或改写虚拟磁盘。"
            },
            h_flex()
                .items_center()
                .gap_2()
                .child(Input::new(&self.disk_gb).small().w(px(110.)))
                .child(suffix(cx, "GB"))
                .into_any_element(),
        );

        let mut network_controls = h_flex().flex_wrap().gap_1();
        for (choice, label) in [
            (NetworkMode::Nat, "NAT"),
            (
                NetworkMode::Bridged {
                    interface: String::new(),
                },
                "桥接",
            ),
            (NetworkMode::HostOnly, "仅主机"),
            (NetworkMode::Disconnected, "断开"),
        ] {
            let selected = std::mem::discriminant(&self.network) == std::mem::discriminant(&choice);
            network_controls = network_controls.child(
                Button::new(format!("wizard-network-{label}"))
                    .small()
                    .compact()
                    .selected(selected)
                    .label(label)
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.network = choice.clone();
                        this.error = None;
                        cx.notify();
                    })),
            );
        }
        let mut network_body = v_flex().items_end().gap_2().child(network_controls);
        if matches!(self.network, NetworkMode::Bridged { .. }) {
            network_body = network_body.child(Input::new(&self.bridge).small().w(px(240.)));
        }
        let network = field_block(
            cx,
            "网络",
            "桥接必须选择具体网卡；当前不会静默回退或验证实际连通。",
            network_body.into_any_element(),
        );

        let mut clipboard_controls = h_flex().flex_wrap().gap_1();
        for (choice, label) in [
            (ClipboardPolicy::Disabled, "关闭"),
            (ClipboardPolicy::HostToGuest, "传入"),
            (ClipboardPolicy::GuestToHost, "传出"),
            (ClipboardPolicy::Bidirectional, "双向"),
        ] {
            clipboard_controls = clipboard_controls.child(
                Button::new(format!("wizard-clipboard-{label}"))
                    .small()
                    .compact()
                    .selected(self.clipboard == choice)
                    .label(label)
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.clipboard = choice;
                        cx.notify();
                    })),
            );
        }
        let clipboard = field_block(
            cx,
            "剪贴板",
            "保存策略；实际同步需要 Tools 与来宾会话。",
            clipboard_controls.into_any_element(),
        );

        let tools = field_block(
            cx,
            "TaoVM Tools",
            "保存安装引导意图；当前不会安装或配对。",
            Button::new("wizard-tools")
                .small()
                .compact()
                .selected(self.guest_tools)
                .label(if self.guest_tools {
                    "启用引导"
                } else {
                    "关闭"
                })
                .on_click(cx.listener(|this, _, _window, cx| {
                    this.guest_tools = !this.guest_tools;
                    cx.notify();
                }))
                .into_any_element(),
        );

        let mut advanced = v_flex().w_full().gap_2();
        if self.advanced_open {
            advanced = advanced
                .child(components::info_row(
                    cx,
                    "宿主支持",
                    self.host
                        .support_level(GuestProfile::new(self.family, self.arch))
                        .label(),
                    false,
                ))
                .child(components::info_row(
                    cx,
                    "数据目录",
                    short_path(&self.backend.data_root_display()),
                    true,
                ))
                .child(components::info_row(
                    cx,
                    "固件",
                    "默认；由运行环境管理",
                    false,
                ));
        }

        v_flex()
            .w_full()
            .gap_4()
            .child(
                v_flex()
                    .gap_1()
                    .child(div().text_size(px(18.)).font_semibold().child("配置虚拟机"))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child("资源范围与名称会先校验，再允许进入确认步骤。"),
                    ),
            )
            .child(name)
            .child(system)
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_3()
                    .child(div().flex_1().min_w(px(180.)).child(cpu))
                    .child(div().flex_1().min_w(px(180.)).child(memory))
                    .child(div().flex_1().min_w(px(180.)).child(disk)),
            )
            .child(network)
            .child(clipboard)
            .child(tools)
            .child(
                Button::new("wizard-advanced")
                    .ghost()
                    .compact()
                    .icon(if self.advanced_open {
                        IconName::ChevronDown
                    } else {
                        IconName::ChevronRight
                    })
                    .label("高级配置")
                    .on_click(cx.listener(|this, _, _window, cx| {
                        this.advanced_open = !this.advanced_open;
                        cx.notify();
                    })),
            )
            .when(self.advanced_open, |this| this.child(advanced))
            .child(components::notice_panel(
                cx,
                "名称与目录",
                "目标目录由 TaoVM 管理；已有但非 TaoVM 的目录不会被接管或覆盖。",
            ))
            .into_any_element()
    }

    /// Step 4: summary and preflight. Saving is direct because this operation only
    /// writes configuration; license and destructive-risk confirmation belongs to
    /// the future installation flow.
    pub(super) fn render_confirm_step(&self, cx: &mut Context<Self>) -> AnyElement {
        let checks = self.preflight(cx);
        let fatal = checks.iter().any(|check| check.level == CheckLevel::Fail);
        let spec = self.build_spec(cx).ok();

        let mut summary = v_flex().w_full().gap_1();
        if let Some(spec) = &spec {
            summary = summary
                .child(components::info_row(cx, "名称", spec.name.as_str(), false))
                .child(components::info_row(
                    cx,
                    "系统",
                    format!("{} {}", spec.guest.family.label(), spec.guest.arch.label()),
                    false,
                ))
                .child(components::info_row(
                    cx,
                    "处理器与内存",
                    format!(
                        "{} 核 · {}",
                        spec.cpu_count,
                        crate::model::memory_gib_label(spec.memory_mib)
                    ),
                    false,
                ))
                .child(components::info_row(
                    cx,
                    "磁盘",
                    format!("{} GB", spec.disk_gib),
                    false,
                ))
                .child(components::info_row(
                    cx,
                    "网络",
                    network_label(&spec.network),
                    false,
                ))
                .child(components::info_row(
                    cx,
                    "剪贴板",
                    spec.clipboard.label(),
                    false,
                ))
                .child(components::info_row(
                    cx,
                    "镜像来源",
                    "未选择；仅保存配置",
                    false,
                ))
                .child(components::info_row(
                    cx,
                    "数据目录",
                    short_path(&self.backend.data_root_display()),
                    true,
                ));
        }

        let mut check_list = v_flex().w_full().gap_2();
        for check in checks {
            let color = match check.level {
                CheckLevel::Pass => cx.theme().success,
                CheckLevel::Warn => cx.theme().warning,
                CheckLevel::Fail => cx.theme().danger,
            };
            check_list = check_list.child(
                h_flex()
                    .items_start()
                    .gap_2()
                    .p_2()
                    .rounded(px(7.))
                    .bg(cx.theme().muted)
                    .child(
                        Icon::new(check.level.icon())
                            .size(px(14.))
                            .text_color(color),
                    )
                    .child(
                        v_flex()
                            .min_w_0()
                            .gap_0p5()
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div().text_size(px(12.)).font_medium().child(check.label),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(color)
                                            .child(check.level.label()),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .line_height(px(17.))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(check.detail),
                            ),
                    ),
            );
        }

        v_flex()
            .w_full()
            .gap_4()
            .child(
                v_flex()
                    .gap_1()
                    .child(div().text_size(px(18.)).font_semibold().child("确认并保存"))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child("只保存配置。不会安装系统、创建磁盘或启动虚拟机。"),
                    ),
            )
            .when(fatal, |this| {
                this.child(components::notice_panel(
                    cx,
                    "预检未通过",
                    "返回上一步修改标记为失败的项；当前不能保存。",
                ))
            })
            .child(components::card(cx).child(v_flex().p_4().gap_1().child(summary)))
            .child(
                v_flex()
                    .w_full()
                    .gap_2()
                    .child(div().text_size(px(12.)).font_semibold().child("预检"))
                    .child(check_list),
            )
            .child(
                div()
                    .w_full()
                    .text_size(px(11.5))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child("点击保存只会创建这台虚拟机的配置；安装系统时会再确认许可与风险。"),
            )
            .into_any_element()
    }

    /// Shared error panel for the wizard body.
    pub(super) fn render_error(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(error) = self.error.as_ref() else {
            return div().into_any_element();
        };
        h_flex()
            .w_full()
            .items_start()
            .gap_2()
            .p_3()
            .rounded(px(8.))
            .border_1()
            .border_color(cx.theme().danger.alpha(0.35))
            .bg(cx.theme().danger.alpha(0.08))
            .child(
                Icon::new(IconName::CircleAlert)
                    .size(px(15.))
                    .text_color(cx.theme().danger),
            )
            .child(
                v_flex()
                    .min_w_0()
                    .gap_0p5()
                    .child(
                        div()
                            .text_size(px(12.))
                            .font_medium()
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
                    })
                    .child(
                        div()
                            .text_size(px(11.5))
                            .font_family("Cascadia Mono")
                            .text_color(cx.theme().muted_foreground)
                            .child(error.code.clone()),
                    ),
            )
            .into_any_element()
    }
}

/// Keep long paths inside the wizard summary; the settings page offers the full
/// value and a copy action where the user is most likely to need it.
fn short_path(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 64 {
        return value.to_owned();
    }
    let head: String = chars.iter().take(40).collect();
    let tail: String = chars.iter().skip(chars.len() - 16).collect();
    format!("{head}…{tail}")
}

/// Small label/help/control block used by the hardware step.
fn field_block(
    cx: &App,
    label: &'static str,
    help: impl Into<SharedString>,
    control: AnyElement,
) -> Div {
    let help = help.into();
    v_flex()
        .w_full()
        .gap_2()
        .p_3()
        .rounded(px(9.))
        .border_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().popover)
        .child(
            v_flex()
                .gap_0p5()
                .child(div().text_size(px(12.)).font_semibold().child(label))
                .child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(help),
                ),
        )
        .child(control)
}

/// Small suffix label.
fn suffix(cx: &App, text: &'static str) -> impl IntoElement {
    div()
        .text_size(px(11.5))
        .text_color(cx.theme().muted_foreground)
        .child(text)
}
