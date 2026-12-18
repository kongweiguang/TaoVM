// @author kongweiguang

//! Wizard step rendering. Kept apart from lifecycle and validation so the
//! transition rules and the visual steps remain independently reviewable.

use super::{
    CheckLevel, FAMILY_LABELS, GuestArch, GuestFamily, ImageSource, MachineSpec, NetworkMode,
    PreflightResult, WizardView, network_label,
};
use crate::components;
use crate::workbench::images::{format_image_bytes, trust_label};
use ::gpui::{
    AnyElement, App, Context, Div, IntoElement, ParentElement as _, SharedString, Styled as _,
    WeakEntity, Window, div, px,
};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, IconName, Selectable as _, Sizable as _,
    StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::Input,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use taovm_application::OFFICIAL_IMAGE_SOURCES;
use taovm_domain::{ClipboardPolicy, GuestProfile};

impl WizardView {
    /// A real Kit button owns stable keyed focus, calls `track_focus`, and
    /// activates on Enter/Space as well as pointer click. Styling the button
    /// itself makes its full padded area clickable—there is no outer dead zone.
    fn family_card(&self, family: GuestFamily, cx: &mut Context<Self>) -> impl IntoElement {
        let selected = self.family == family;
        let subtitle = match family {
            GuestFamily::Macos => "ARM64 · 实验性",
            GuestFamily::Windows | GuestFamily::Linux => "x64；ARM64 未验证",
        };
        let detail = match family {
            GuestFamily::Windows => "Windows 11 x64；安装组件尚未接入。",
            GuestFamily::Macos => "仅提供 ARM64；Windows 宿主上的安装仍属实验性。",
            GuestFamily::Linux => "适用于常见发行版；ARM64 目标尚未验证。",
        };
        Button::new(format!("wizard-family-{}", family.as_str()))
            .ghost()
            .flex_1()
            .min_w_0()
            .h_auto()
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
                cx.theme().group_box
            })
            .cursor_pointer()
            .selected(selected)
            .toggled(selected)
            .accessibility_label(format!("{}，{}", family.label(), subtitle))
            .on_click(cx.listener(move |this, _, window, cx| this.set_family(family, window, cx)))
            .child(
                v_flex()
                    .w_full()
                    .whitespace_normal()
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
                                    .text_size(px(components::TEXT_SECTION))
                                    .font_semibold()
                                    .text_color(cx.theme().foreground)
                                    .child(family.label()),
                            )
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .text_color(cx.theme().accent_foreground)
                                    .child(subtitle),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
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
        let guest = GuestProfile::new(self.family, self.arch);
        v_flex()
            .w_full()
            .gap_5()
            .child(
                v_flex()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(components::TEXT_TITLE))
                            .font_semibold()
                            .child("选择操作系统"),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child("先选择系统，再选择镜像与硬件。"),
                    ),
            )
            .child(cards)
            .when(self.family != GuestFamily::Macos, |this| {
                this.child(
                    h_flex()
                        .items_center()
                        .gap_3()
                        .child(
                            div()
                                .text_size(px(components::TEXT_CONTROL))
                                .font_medium()
                                .child("架构"),
                        )
                        .child(
                            Button::new("wizard-arch-x64")
                                .small()
                                .compact()
                                .selected(self.arch == GuestArch::X86_64)
                                .label("x86_64")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.set_arch(GuestArch::X86_64, window, cx)
                                })),
                        )
                        .child(
                            Button::new("wizard-arch-arm64")
                                .small()
                                .compact()
                                .selected(self.arch == GuestArch::Aarch64)
                                .label("ARM64 · 未验证")
                                .tooltip("ARM64 目标尚未在 Windows x64 实机验证")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.set_arch(GuestArch::Aarch64, window, cx)
                                })),
                        ),
                )
            })
            .child(components::notice_panel(
                cx,
                "当前选择",
                format!(
                    "{} · {} · {}",
                    guest,
                    self.host.label(),
                    self.host.support_level(guest).label()
                ),
            ))
            .into_any_element()
    }

    /// Step 2: source and version.
    ///
    /// The library card lists only real, present, manifest-compatible records.
    /// The local card imports through the same background worker as the library
    /// page, with visible phase/progress/cancel; "later" stays the honest default
    /// and saves configuration only.
    pub(super) fn render_source_step(&self, cx: &mut Context<Self>) -> AnyElement {
        let guest = GuestProfile::new(self.family, self.arch);
        let applicable = self.applicable_images();
        let weak = cx.entity().downgrade();

        let later_card = source_card(
            weak.clone(),
            ImageSource::Later,
            self.image_source == ImageSource::Later,
            cx,
            "稍后在镜像库或本地文件中选择。",
        );

        let mut library_body = v_flex().w_full().gap_2();
        if self.images_loading && !self.images_loaded {
            library_body = library_body.child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .child(
                        Icon::new(IconName::Loader)
                            .size(px(13.))
                            .text_color(cx.theme().muted_foreground),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child("正在读取镜像库…"),
                    ),
            );
        } else if let Some(error) = &self.images_error {
            library_body = library_body.child(
                v_flex()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().danger)
                            .child(format!("镜像库不可用：{}", error.message)),
                    )
                    .child(
                        Button::new("wizard-images-retry")
                            .secondary()
                            .small()
                            .label("重新读取")
                            .on_click(cx.listener(|this, _, _window, cx| this.reload_images(cx))),
                    ),
            );
        } else if applicable.is_empty() {
            library_body = library_body.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .text_color(cx.theme().muted_foreground)
                    .child(format!(
                        "镜像库还没有适用于 {guest} 的镜像。可导入本地文件或稍后选择。"
                    )),
            );
        } else {
            for record in applicable {
                let Some(binding) = record.binding.clone() else {
                    continue;
                };
                let selected = self.selected_image.as_ref().is_some_and(|current| {
                    current.reference_id == binding.reference_id
                        && current.content_sha256 == binding.content_sha256
                });
                let binding_for_click = binding.clone();
                library_body = library_body.child(
                    Button::new(format!("wizard-image-choose-{}", record.reference_id))
                        .ghost()
                        .w_full()
                        .h_auto()
                        .p_3()
                        .rounded(px(7.))
                        .border_1()
                        .border_color(if selected {
                            cx.theme().ring
                        } else {
                            cx.theme().border
                        })
                        .bg(if selected {
                            cx.theme().accent
                        } else {
                            cx.theme().group_box
                        })
                        .cursor_pointer()
                        .selected(selected)
                        .toggled(selected)
                        .accessibility_label(format!("选择镜像 {}", record.display_name))
                        .on_click(cx.listener(move |this, _, _window, cx| {
                            this.select_library_image(binding_for_click.clone(), cx)
                        }))
                        .child(
                            h_flex()
                                .w_full()
                                .flex_wrap()
                                .items_center()
                                .justify_between()
                                .whitespace_normal()
                                .gap_2()
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w(px(200.))
                                        .gap_0p5()
                                        .child(
                                            div()
                                                .text_size(px(components::TEXT_CONTROL))
                                                .font_medium()
                                                .truncate()
                                                .child(record.display_name.clone()),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(components::TEXT_CAPTION))
                                                .text_color(cx.theme().muted_foreground)
                                                .child(format!(
                                                    "{} · {} · {} · {}{}",
                                                    record.version_label(),
                                                    record.architecture_label(),
                                                    format_image_bytes(record.size_bytes),
                                                    trust_label(record),
                                                    record
                                                        .boot_label()
                                                        .map(|boot| format!(" · {boot}"))
                                                        .unwrap_or_default()
                                                )),
                                        )
                                        .when_some(record.windows_label(), |this, label| {
                                            this.child(
                                                div()
                                                    .text_size(px(components::TEXT_CAPTION))
                                                    .text_color(cx.theme().muted_foreground)
                                                    .child(label),
                                            )
                                        })
                                        .when_some(record.efi_evidence_label(), |this, label| {
                                            this.child(
                                                div()
                                                    .text_size(px(components::TEXT_CAPTION))
                                                    .text_color(cx.theme().muted_foreground)
                                                    .child(label),
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .text_size(px(components::TEXT_CAPTION))
                                        .font_medium()
                                        .text_color(cx.theme().ring)
                                        .child(if selected { "已选择" } else { "选择" }),
                                ),
                        ),
                );
            }
        }

        // The main window can import while this child window is open; an explicit
        // refresh keeps the list from silently going stale.
        library_body = library_body.child(
            Button::new("wizard-images-refresh")
                .ghost()
                .small()
                .label("刷新镜像库")
                .disabled(self.images_loading)
                .on_click(cx.listener(|this, _, _window, cx| this.reload_images(cx))),
        );

        let library_card = v_flex()
            .w_full()
            .rounded(px(11.))
            .border_1()
            .border_color(if self.image_source == ImageSource::Library {
                cx.theme().ring
            } else {
                cx.theme().border
            })
            .bg(if self.image_source == ImageSource::Library {
                cx.theme().accent
            } else {
                cx.theme().group_box
            })
            .child(source_header(
                weak.clone(),
                ImageSource::Library,
                self.image_source == ImageSource::Library,
                cx,
                "只列出已识别、文件存在且架构匹配的镜像。",
            ))
            .when(self.image_source == ImageSource::Library, |this| {
                this.child(div().w_full().px_4().pb_4().child(library_body))
            });

        let mut local_body = v_flex().w_full().gap_2();
        local_body =
            local_body
                .child(
                    h_flex()
                        .flex_wrap()
                        .gap_2()
                        .child(Input::new(&self.local_path).small().w(px(340.)))
                        .child(
                            Button::new("wizard-image-pick")
                                .secondary()
                                .small()
                                .icon(IconName::FolderOpen)
                                .label("选择文件…")
                                .disabled(self.importing())
                                .when(self.importing(), |this| {
                                    this.tooltip("正在导入当前文件；完成或取消后再选择")
                                })
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.pick_local_image(window, cx)
                                })),
                        )
                        .child(
                            Button::new("wizard-image-start")
                                .primary()
                                .small()
                                .label(if self.importing() {
                                    "正在导入…"
                                } else {
                                    "导入并选择"
                                })
                                .disabled(self.importing())
                                .on_click(
                                    cx.listener(|this, _, _window, cx| this.start_local_import(cx)),
                                ),
                        ),
                )
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .child(
                            Button::new("wizard-image-managed")
                                .small()
                                .compact()
                                .selected(self.managed_copy)
                                .label("复制到托管目录（可选）")
                                .disabled(self.importing())
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.managed_copy = !this.managed_copy;
                                    this.notify_draft_changed(cx);
                                })),
                        )
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child("默认不复制；启用后引用托管副本，原文件保留且不覆盖。"),
                        ),
                );
        if let Some(task) = &self.import_task {
            let mut task_body = v_flex()
                .w_full()
                .gap_2()
                .p_3()
                .rounded(px(8.))
                .border_1()
                .border_color(cx.theme().border);
            if let Some(percent) = task.percent() {
                task_body = task_body.child(
                    div()
                        .w_full()
                        .h(px(4.))
                        .rounded(px(2.))
                        .bg(cx.theme().muted)
                        .child(
                            div()
                                .h_full()
                                .rounded(px(2.))
                                .bg(cx.theme().ring)
                                .w(::gpui::relative(f32::from(percent) / 100.)),
                        ),
                );
            }
            task_body = task_body
                .child(
                    h_flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child(format!("{} · {}", task.phase_label(), task.amount_label())),
                        )
                        .child(
                            h_flex()
                                .gap_2()
                                .when(task.running, |this| {
                                    this.child(
                                        Button::new("wizard-image-cancel")
                                            .secondary()
                                            .small()
                                            .label("取消")
                                            .on_click(cx.listener(|this, _, _window, cx| {
                                                this.cancel_local_import(cx)
                                            })),
                                    )
                                })
                                .when(
                                    !task.running && (task.error.is_some() || task.cancelled),
                                    |this| {
                                        this.child(
                                            Button::new("wizard-image-retry")
                                                .secondary()
                                                .small()
                                                .label(if task.cancelled {
                                                    "重新导入"
                                                } else {
                                                    "重试"
                                                })
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    this.retry_local_import(window, cx)
                                                })),
                                        )
                                    },
                                ),
                        ),
                )
                .when_some(task.summary.clone(), |this, summary| {
                    this.child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child(summary),
                    )
                })
                .when_some(task.error.clone(), |this, error| {
                    this.child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().danger)
                            .child(error.message),
                    )
                });
            local_body = local_body.child(task_body);
        }

        let local_card = v_flex()
            .w_full()
            .rounded(px(11.))
            .border_1()
            .border_color(if self.image_source == ImageSource::LocalFile {
                cx.theme().ring
            } else {
                cx.theme().border
            })
            .bg(if self.image_source == ImageSource::LocalFile {
                cx.theme().accent
            } else {
                cx.theme().group_box
            })
            .child(source_header(
                weak,
                ImageSource::LocalFile,
                self.image_source == ImageSource::LocalFile,
                cx,
                "选择本地 IPSW、Ubuntu 或 Windows 11 ISO，后台完成识别与哈希。",
            ))
            .when(self.image_source == ImageSource::LocalFile, |this| {
                this.child(div().w_full().px_4().pb_4().child(local_body))
            });

        v_flex()
            .w_full()
            .gap_4()
            .child(
                v_flex()
                    .gap_1()
                    .child(
                        div()
                            .text_size(px(components::TEXT_TITLE))
                            .font_semibold()
                            .child("选择安装镜像"),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child("版本、架构与校验信息只来自已导入文件的实际内容。"),
                    ),
            )
            .when_some(self.image_notice.clone(), |this, notice| {
                this.child(components::notice_panel(cx, "镜像选择", notice))
            })
            .child(later_card)
            .child(library_card)
            .child(local_card)
            .when_some(
                OFFICIAL_IMAGE_SOURCES
                    .iter()
                    .find(|source| source.family == self.family)
                    .copied(),
                |this, source| {
                    this.child(
                        Button::new("wizard-official")
                            .ghost()
                            .w_full()
                            .h_auto()
                            .p_3()
                            .rounded(px(9.))
                            .border_1()
                            .border_color(cx.theme().border)
                            .bg(cx.theme().group_box)
                            .cursor_pointer()
                            .accessibility_label(format!("打开{}官方页面", source.label))
                            .on_click(move |_, _window, cx| {
                                cx.open_url(source.url);
                            })
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .gap_3()
                                    .child(
                                        Icon::new(IconName::ExternalLink)
                                            .size(px(16.))
                                            .text_color(cx.theme().ring),
                                    )
                                    .child(
                                        v_flex()
                                            .min_w_0()
                                            .gap_0p5()
                                            .child(
                                                div()
                                                    .text_size(px(components::TEXT_CONTROL))
                                                    .font_medium()
                                                    .child(format!("打开{}官方页面", source.label)),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(components::TEXT_CAPTION))
                                                    .text_color(cx.theme().muted_foreground)
                                                    .child("获取镜像后可导入镜像库或直接选择本地文件。"),
                                            ),
                                    ),
                            ),
                    )
                },
            )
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
            "必填，继续前检查重名。",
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
                .text_size(px(components::TEXT_CONTROL))
                .text_color(cx.theme().muted_foreground)
                .child(format!("{} {}", self.family.label(), self.arch.label()))
                .into_any_element(),
        );
        let cpu = field_block(
            cx,
            "处理器",
            format!("1 至 {} 核。", MachineSpec::MAX_CPU),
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
                "macOS ARM 至少 12 GiB。"
            } else {
                "按 256 MiB 步进保存。"
            },
            h_flex()
                .items_center()
                .gap_2()
                .child(Input::new(&self.memory_gb).small().w(px(110.)))
                .child(suffix(cx, "GiB"))
                .into_any_element(),
        );
        let disk = field_block(
            cx,
            "磁盘容量",
            if self.family == GuestFamily::Macos {
                "macOS ARM 建议 100 GB。"
            } else {
                "按需设置虚拟磁盘容量。"
            },
            h_flex()
                .items_center()
                .gap_2()
                .child(Input::new(&self.disk_gb).small().w(px(110.)))
                .child(suffix(cx, "GB"))
                .into_any_element(),
        );

        let display = field_block(
            cx,
            "显示",
            "自动适配窗口，或设置固定分辨率。",
            v_flex()
                .gap_2()
                .child(
                    h_flex()
                        .gap_1()
                        .child(
                            Button::new("wizard-display-auto")
                                .small()
                                .compact()
                                .selected(self.display_auto)
                                .label("自动适配")
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.select_display_auto(true, cx);
                                })),
                        )
                        .child(
                            Button::new("wizard-display-fixed")
                                .small()
                                .compact()
                                .selected(!self.display_auto)
                                .label("固定分辨率")
                                .on_click(cx.listener(|this, _, _window, cx| {
                                    this.select_display_auto(false, cx);
                                })),
                        ),
                )
                .when(!self.display_auto, |this| {
                    this.child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(Input::new(&self.display_width).small().w(px(96.)))
                            .child(suffix(cx, "×"))
                            .child(Input::new(&self.display_height).small().w(px(96.))),
                    )
                })
                .into_any_element(),
        );

        let mut network_controls = h_flex().flex_wrap().gap_1();
        let network_scope = self
            .backend
            .network_scope_for(GuestProfile::new(self.family, self.arch));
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
            let supported = network_scope.supports(&choice);
            network_controls = network_controls.child(
                Button::new(format!("wizard-network-{label}"))
                    .small()
                    .compact()
                    .selected(selected)
                    .disabled(!supported)
                    .label(label)
                    .on_click(cx.listener(move |this, _, _window, cx| {
                        this.select_network(choice.clone(), cx);
                    })),
            );
        }
        let mut network_body = v_flex().items_end().gap_2().child(network_controls);
        if !network_scope.supports(&self.network) {
            let preferred = network_scope.preferred_mode().label();
            network_body = network_body.child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(18.))
                    .text_color(cx.theme().danger)
                    .child(format!("当前模式不受支持，请改为「{preferred}」。")),
            );
        }
        if matches!(self.network, NetworkMode::Bridged { .. }) {
            network_body = network_body.child(Input::new(&self.bridge).small().w(px(240.)));
        }
        let network = field_block(
            cx,
            "网络",
            "桥接需填写具体网卡名称。",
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
                        this.notify_draft_changed(cx);
                    })),
            );
        }
        let mut clipboard_body = v_flex().gap_2().child(clipboard_controls);
        clipboard_body = clipboard_body.child(
            h_flex()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child("图片剪贴板（默认关闭）"),
                )
                .child(
                    Button::new("wizard-clipboard-images")
                        .small()
                        .compact()
                        .selected(self.clipboard_images)
                        .label(if self.clipboard_images {
                            "已开启"
                        } else {
                            "关闭"
                        })
                        .on_click(cx.listener(|this, _, _window, cx| {
                            this.clipboard_images = !this.clipboard_images;
                            this.notify_draft_changed(cx);
                        })),
                ),
        );
        let clipboard = field_block(
            cx,
            "剪贴板",
            "实际同步需要 Tools 与来宾能力。",
            clipboard_body.into_any_element(),
        );

        let tools = field_block(
            cx,
            "TaoVM Tools",
            "保存引导意向；Ubuntu 受限网络需主动启用。",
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
                    this.tools_edited = true;
                    // 新 Ubuntu x64 在向导中主动启用 Tools 时同步开启受限通道；
                    // 旧机器的旧 guest_tools 字段不经过这里，不会静默启用网络。
                    if this.family == GuestFamily::Linux && this.arch == GuestArch::X86_64 {
                        this.ubuntu_tools_network = this.guest_tools;
                    }
                    this.notify_draft_changed(cx);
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
                    "安装镜像",
                    match (&self.image_source, &self.selected_image) {
                        (ImageSource::Later, _) => "未选择镜像".to_owned(),
                        (_, Some(binding)) => format!(
                            "{} · {} ({})",
                            binding.display_name, binding.product_version, binding.product_build
                        ),
                        _ => "尚未选择".to_owned(),
                    },
                    true,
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
                    .child(
                        div()
                            .text_size(px(components::TEXT_TITLE))
                            .font_semibold()
                            .child("配置虚拟机"),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .text_color(cx.theme().muted_foreground)
                            .child("检查名称与资源，然后确认创建。"),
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
            .child(display)
            .child(network)
            .child(clipboard)
            .child(tools)
            .child(
                Button::new("wizard-advanced")
                    .ghost()
                    .small()
                    .aria_expanded(self.advanced_open)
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
            .when(self.advanced_open, |this| {
                this.child(components::card(cx).child(v_flex().p_3().child(advanced)))
            })
            .into_any_element()
    }

    /// Step 4 consumes the same cached result as the footer: no second preflight
    /// or candidate-spec build is performed while rendering the summary.
    pub(super) fn render_confirm_step(
        &self,
        cx: &mut Context<Self>,
        preflight: &PreflightResult,
    ) -> AnyElement {
        let fatal = !preflight.can_advance[3];
        let mut summary = v_flex().w_full().gap_1();
        if let Some(spec) = preflight.spec.as_ref() {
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
                    "显示",
                    match &spec.display {
                        taovm_domain::DisplayMode::Auto => "自动适配".to_owned(),
                        taovm_domain::DisplayMode::Fixed { width, height } => {
                            format!("{width} × {height}")
                        }
                    },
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
                    "图片剪贴板",
                    if spec.clipboard_images {
                        "已开启"
                    } else {
                        "关闭（默认）"
                    },
                    false,
                ))
                .child(components::info_row(
                    cx,
                    "镜像来源",
                    match (&self.image_source, &self.selected_image) {
                        (ImageSource::Later, _) => "未选择镜像".to_owned(),
                        (_, Some(binding)) => format!(
                            "{} · {} ({}) · {}{}",
                            binding.display_name,
                            binding.product_version,
                            binding.product_build,
                            binding.trust.label(),
                            self.selected_image_boot()
                                .map(|boot| format!(" · {boot} 启动"))
                                .unwrap_or_default()
                        ),
                        _ => "未选择镜像".to_owned(),
                    },
                    true,
                ))
                .when_some(self.selected_image_windows_media(), |this, media| {
                    this.child(components::info_row(cx, "Windows 证据", media, true))
                })
                .child(components::info_row(
                    cx,
                    "数据目录",
                    short_path(&self.backend.data_root_display()),
                    true,
                ));
        }

        let mut check_list = v_flex().w_full().gap_2();
        for check in &preflight.checks {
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
                                        div()
                                            .text_size(px(components::TEXT_CONTROL))
                                            .font_medium()
                                            .child(check.label),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(components::TEXT_CAPTION))
                                            .text_color(color)
                                            .child(check.level.label()),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(components::TEXT_CAPTION))
                                    .line_height(px(18.))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(check.detail.clone()),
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
                    .child(
                        div()
                            .text_size(px(components::TEXT_TITLE))
                            .font_semibold()
                            .child("创建虚拟机"),
                    )
                    .child(
                        div()
                            .text_size(px(components::TEXT_BODY))
                            .line_height(px(22.))
                            .text_color(cx.theme().muted_foreground)
                            .child("将保存配置，不会安装系统、创建磁盘或启动虚拟机。"),
                    ),
            )
            .when(fatal, |this| {
                this.child(components::notice_panel(
                    cx,
                    "预检未通过",
                    "返回上一步修改失败项；当前不能创建。",
                ))
            })
            .child(components::card(cx).child(v_flex().p_4().gap_1().child(summary)))
            .child(
                v_flex()
                    .w_full()
                    .gap_2()
                    .child(components::section_heading(cx, "预检"))
                    .child(check_list),
            )
            .into_any_element()
    }

    /// Show actionable message/hint text while keeping internal TAOVM_* codes
    /// out of the primary UI; structured codes remain available to diagnostics.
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
                            .text_size(px(components::TEXT_CONTROL))
                            .font_medium()
                            .text_color(cx.theme().danger)
                            .child(error.message.clone()),
                    )
                    .when_some(error.hint.clone(), |this, hint| {
                        this.child(
                            div()
                                .text_size(px(components::TEXT_CAPTION))
                                .text_color(cx.theme().muted_foreground)
                                .child(hint),
                        )
                    }),
            )
            .into_any_element()
    }
}

/// Presentational content shared by source buttons. Interactive semantics stay
/// on the outer Kit button rather than on a mouse-only div.
fn source_header_content(source: ImageSource, selected: bool, cx: &App, body: &'static str) -> Div {
    h_flex()
        .w_full()
        .items_start()
        .whitespace_normal()
        .gap_3()
        .child(
            div()
                .size(px(14.))
                .flex_shrink_0()
                .rounded(px(7.))
                .border_1()
                .border_color(if selected {
                    cx.theme().ring
                } else {
                    cx.theme().border
                })
                .flex()
                .items_center()
                .justify_center()
                .when(selected, |this| {
                    this.child(div().size(px(6.)).rounded(px(3.)).bg(cx.theme().ring))
                }),
        )
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .gap_1()
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .font_semibold()
                        .child(source.label()),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(18.))
                        .text_color(cx.theme().muted_foreground)
                        .child(body),
                ),
        )
}

/// Expanded library/local cards use this full-width header button. It owns
/// keyed focus and Enter/Space activation; its padding is inside the click target.
fn source_header(
    weak: WeakEntity<WizardView>,
    source: ImageSource,
    selected: bool,
    cx: &App,
    body: &'static str,
) -> Button {
    Button::new(format!("wizard-source-{}", source.label()))
        .ghost()
        .w_full()
        .h_auto()
        .p_4()
        .rounded(px(11.))
        .cursor_pointer()
        .selected(selected)
        .toggled(selected)
        .accessibility_label(source.label())
        .on_click(move |_, _window, cx| {
            let _ = weak.update(cx, |this, cx| this.select_image_source(source, cx));
        })
        .child(source_header_content(source, selected, cx, body))
}

/// The collapsed Later choice is one complete button, including all 16px padding.
fn source_card(
    weak: WeakEntity<WizardView>,
    source: ImageSource,
    selected: bool,
    cx: &App,
    body: &'static str,
) -> Button {
    Button::new(format!("wizard-source-card-{}", source.label()))
        .ghost()
        .w_full()
        .h_auto()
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
            cx.theme().group_box
        })
        .cursor_pointer()
        .selected(selected)
        .toggled(selected)
        .accessibility_label(source.label())
        .on_click(move |_, _window, cx| {
            let _ = weak.update(cx, |this, cx| this.select_image_source(source, cx));
        })
        .child(source_header_content(source, selected, cx, body))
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

/// Hardware fields share one quiet group-box treatment and readable caption
/// scale; advanced diagnostics stay behind the separate disclosure.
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
        .p_4()
        .rounded(px(9.))
        .border_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().group_box)
        .child(
            v_flex()
                .gap_0p5()
                .child(
                    div()
                        .text_size(px(components::TEXT_CONTROL))
                        .font_semibold()
                        .child(label),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(18.))
                        .text_color(cx.theme().muted_foreground)
                        .child(help),
                ),
        )
        .child(control)
}

/// Units use the shared 12px caption token rather than hardcoded small text.
fn suffix(cx: &App, text: &'static str) -> impl IntoElement {
    div()
        .text_size(px(components::TEXT_CAPTION))
        .text_color(cx.theme().muted_foreground)
        .child(text)
}
