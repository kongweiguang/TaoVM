// @author kongweiguang

//! Four-step native new-machine wizard.
//!
//! This window creates a real, persisted, not-yet-installed machine
//! configuration. It does not create an install task, write a disk or claim a
//! system was installed. The source step is explicit about the missing image
//! backend; the only selectable source is "save configuration for later".
//!
//! Back/next never rebuild the draft from scratch: every input is an entity that
//! survives a step change, so returning to a previous step keeps the user's
//! values. Domain validation is performed on the candidate `MachineSpec`, not
//! duplicated as UI-only ranges.

use crate::{
    components,
    error::UiError,
    workbench::{Workbench, dialog_width},
};
use ::gpui::{
    AnyWindowHandle, App, Context, Entity, FocusHandle, Focusable, IntoElement, ParentElement as _,
    Render, ScrollHandle, Styled as _, Subscription, WeakEntity, Window, div, point, px,
};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, IconName, StyledExt as _, TitleBar, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{InputEvent, InputState},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use std::sync::Arc;
use taovm_application::WorkbenchBackend;
use taovm_domain::{
    ClipboardPolicy, GuestArch, GuestFamily, GuestProfile, HostPlatform, MachineSpec, NetworkMode,
    SupportLevel,
};

mod steps;

/// Suggested names are deterministic and unique within the current list.
const FAMILY_LABELS: [GuestFamily; 3] =
    [GuestFamily::Windows, GuestFamily::Macos, GuestFamily::Linux];

/// Preflight severity. Only `Fail` blocks saving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckLevel {
    Pass,
    Warn,
    Fail,
}

impl CheckLevel {
    /// 状态同时有图标和文字，不依赖颜色。
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "通过",
            Self::Warn => "注意",
            Self::Fail => "失败",
        }
    }

    /// 稳定的图标选择，避免每种状态各写一遍。
    fn icon(self) -> IconName {
        match self {
            Self::Pass => IconName::CircleCheck,
            Self::Warn => IconName::TriangleAlert,
            Self::Fail => IconName::CircleX,
        }
    }
}

/// One preflight row.
struct Check {
    label: &'static str,
    level: CheckLevel,
    detail: String,
}

/// The wizard view and its editable draft.
pub struct WizardView {
    backend: Arc<dyn WorkbenchBackend>,
    parent: WeakEntity<Workbench>,
    parent_window: AnyWindowHandle,
    host: HostPlatform,
    existing_names: Vec<String>,
    step: usize,
    family: GuestFamily,
    arch: GuestArch,
    name: Entity<InputState>,
    cpu: Entity<InputState>,
    memory_gb: Entity<InputState>,
    disk_gb: Entity<InputState>,
    bridge: Entity<InputState>,
    network: NetworkMode,
    clipboard: ClipboardPolicy,
    guest_tools: bool,
    advanced_open: bool,
    error: Option<UiError>,
    busy: bool,
    saved: bool,
    last_suggested: String,
    name_user_edited: bool,
    focus_handle: FocusHandle,
    scroll: ScrollHandle,
    _subscriptions: Vec<Subscription>,
}

impl WizardView {
    /// Build the draft from the current host and the names already in the list.
    /// The initial name is unique when a default would collide.
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        backend: Arc<dyn WorkbenchBackend>,
        parent: WeakEntity<Workbench>,
        parent_window: AnyWindowHandle,
        host: HostPlatform,
        existing_names: Vec<String>,
    ) -> Self {
        let family = GuestFamily::Windows;
        let arch = GuestArch::X86_64;
        let suggested = suggest_name(family, &existing_names);
        let name = text_input(window, cx, "虚拟机名称", &suggested);
        let cpu = text_input(window, cx, "核", "4");
        let memory_gb = text_input(window, cx, "GB", "8");
        let disk_gb = text_input(window, cx, "GB", "64");
        let bridge = text_input(window, cx, "网卡名称", "");
        let focus_handle = cx.focus_handle();

        let subscription = cx.subscribe_in(
            &name,
            window,
            |this, _input, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    let value = this.name.read(cx).value().to_owned();
                    if value != this.last_suggested {
                        this.name_user_edited = true;
                    }
                    cx.notify();
                }
            },
        );

        let initial_focus = focus_handle.clone();
        window.defer(cx, move |window, cx| {
            window.focus(&initial_focus, cx);
        });

        let weak = cx.entity().downgrade();
        window.on_window_should_close(cx, move |window, cx| {
            weak.update(cx, |this, cx| this.should_close(window, cx))
                .unwrap_or(true)
        });

        Self {
            backend,
            parent,
            parent_window,
            host,
            existing_names,
            step: 0,
            family,
            arch,
            name,
            cpu,
            memory_gb,
            disk_gb,
            bridge,
            network: NetworkMode::Nat,
            clipboard: ClipboardPolicy::Bidirectional,
            guest_tools: true,
            advanced_open: false,
            error: None,
            busy: false,
            saved: false,
            last_suggested: suggested,
            name_user_edited: false,
            focus_handle,
            scroll: ScrollHandle::new(),
            _subscriptions: vec![subscription],
        }
    }

    /// Ask before discarding a draft. The OS close button is intercepted through
    /// `on_window_should_close`; Esc and the Cancel button call the same path.
    fn should_close(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if self.saved {
            let _ = self
                .parent_window
                .update(cx, |_, window, _| window.activate_window());
            return true;
        }
        if self.busy {
            self.error = Some(UiError::new(
                "TAOVM_WIZARD_BUSY",
                "正在保存配置，请稍候",
                None::<String>,
            ));
            cx.notify();
            return false;
        }
        self.request_close(window, cx);
        false
    }

    /// Show the discard confirmation. "Continue editing" is the safe default.
    fn request_close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let parent_window = self.parent_window;
        let width = dialog_width(window.bounds().size.width, 420.);
        window.open_dialog(cx, move |dialog, _window, cx| {
            dialog.title("放弃新建虚拟机？").width(width).child(
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(12.))
                            .line_height(px(18.))
                            .text_color(cx.theme().muted_foreground)
                            .child("当前步骤的输入还没有保存。放弃后不会保存这台虚拟机。"),
                    )
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("wizard-keep-editing")
                                    .secondary()
                                    .label("继续编辑")
                                    .on_click(|_, window, cx| window.close_dialog(cx)),
                            )
                            .child(
                                Button::new("wizard-discard")
                                    .danger()
                                    .label("放弃")
                                    .on_click(move |_, window, cx| {
                                        let _ = parent_window
                                            .update(cx, |_, window, _| window.activate_window());
                                        window.close_dialog(cx);
                                        window.remove_window();
                                    }),
                            ),
                    ),
            )
        });
    }

    /// Select a family and update the suggested name only while the user has not
    /// taken over the name field. macOS is forced to ARM64 by the product rule.
    fn set_family(&mut self, family: GuestFamily, window: &mut Window, cx: &mut Context<Self>) {
        self.family = family;
        self.arch = if family == GuestFamily::Macos {
            GuestArch::Aarch64
        } else {
            GuestArch::X86_64
        };
        if family == GuestFamily::Macos {
            if self
                .memory_gb
                .read(cx)
                .value()
                .trim()
                .parse::<u64>()
                .is_ok_and(|value| value < 12)
            {
                self.memory_gb
                    .update(cx, |state, cx| state.set_value("16", window, cx));
            }
            let disk = self.disk_gb.read(cx).value().trim().to_owned();
            if disk.is_empty() || disk == "64" {
                self.disk_gb
                    .update(cx, |state, cx| state.set_value("100", window, cx));
            }
        }
        if !self.name_user_edited {
            let suggested = suggest_name(family, &self.existing_names);
            self.last_suggested = suggested.clone();
            self.name
                .update(cx, |state, cx| state.set_value(suggested, window, cx));
        }
        self.error = None;
        cx.notify();
    }

    /// Switch the architecture for non-macOS families. macOS never exposes this.
    fn set_arch(&mut self, arch: GuestArch, cx: &mut Context<Self>) {
        if self.family != GuestFamily::Macos {
            self.arch = arch;
            self.error = None;
            cx.notify();
        }
    }

    /// Move one step forward only after the current step validates.
    fn next(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        match self.step {
            0 => {
                if self
                    .host
                    .support_level(GuestProfile::new(self.family, self.arch))
                    == SupportLevel::Unsupported
                {
                    self.error = Some(UiError::new(
                        "TAOVM_WIZARD_HOST",
                        "当前宿主不支持所选系统与架构",
                        Some("返回上一步选择受支持的系统"),
                    ));
                } else {
                    self.step = 1;
                    self.error = None;
                }
            }
            1 => {
                self.step = 2;
                self.error = None;
            }
            2 => match self.build_spec(cx) {
                Ok(_) => {
                    self.step = 3;
                    self.error = None;
                }
                Err(error) => self.error = Some(error),
            },
            3 => self.save(window, cx),
            _ => {}
        }
        self.scroll.set_offset(point(px(0.), px(0.)));
        cx.notify();
    }

    /// Back never mutates the draft, so every input is still present.
    fn back(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if self.step > 0 {
            self.step -= 1;
            self.error = None;
            self.scroll.set_offset(point(px(0.), px(0.)));
            cx.notify();
        }
    }

    /// Parse the current inputs into a candidate spec and validate it through the
    /// domain. Name uniqueness is checked here for immediate feedback; the store
    /// still enforces it atomically.
    fn build_spec(&self, cx: &App) -> Result<MachineSpec, UiError> {
        let name_text = self.name.read(cx).value().to_owned();
        let name = taovm_domain::MachineName::parse(&name_text).map_err(|error| {
            UiError::new(
                "TAOVM_WIZARD_NAME",
                error.message().to_owned(),
                error.hint().map(str::to_owned),
            )
        })?;
        if self
            .existing_names
            .iter()
            .any(|existing| existing == &name.key())
        {
            return Err(UiError::new(
                "TAOVM_WIZARD_NAME_CONFLICT",
                format!("名称「{}」已存在", name.as_str()),
                Some("名称不区分大小写和多余空格；换一个名称"),
            ));
        }

        let cpu = parse_number::<u16>(self.cpu.read(cx).value().as_str(), "处理器")?;
        let memory_gb = parse_number::<u64>(self.memory_gb.read(cx).value().as_str(), "内存")?;
        let memory_mib = memory_gb.checked_mul(1024).ok_or_else(|| {
            UiError::new("TAOVM_WIZARD_RANGE", "内存容量超出范围", None::<String>)
        })?;
        let disk_gib = parse_number::<u64>(self.disk_gb.read(cx).value().as_str(), "磁盘")?;
        let network = match &self.network {
            NetworkMode::Bridged { .. } => {
                NetworkMode::bridged(self.bridge.read(cx).value().to_owned()).map_err(|error| {
                    UiError::new(
                        "TAOVM_WIZARD_NETWORK",
                        error.message().to_owned(),
                        error.hint().map(str::to_owned),
                    )
                })?
            }
            other => other.clone(),
        };

        let mut spec = MachineSpec::new(name, GuestProfile::new(self.family, self.arch))
            .with_cpu_count(cpu)
            .with_memory_mib(memory_mib)
            .with_disk_gib(disk_gib)
            .with_network(network)
            .with_clipboard(self.clipboard)
            .with_guest_tools(self.guest_tools);
        spec.display = taovm_domain::DisplayMode::Auto;
        spec.validate(self.host).map_err(|error| {
            UiError::new(
                "TAOVM_WIZARD_INVALID",
                error.message().to_owned(),
                error.hint().map(str::to_owned),
            )
        })?;
        Ok(spec)
    }

    /// Preflight is derived from the same candidate spec. The runtime and image
    /// rows are warnings because this operation saves configuration only; they do
    /// not turn into a fake install.
    fn preflight(&self, cx: &App) -> Vec<Check> {
        let mut checks = Vec::new();
        let spec = match self.build_spec(cx) {
            Ok(spec) => Some(spec),
            Err(error) => {
                checks.push(Check {
                    label: "配置",
                    level: CheckLevel::Fail,
                    detail: error.message.to_string(),
                });
                None
            }
        };
        let support = self
            .host
            .support_level(GuestProfile::new(self.family, self.arch));
        let arm_unverified = self.arch == GuestArch::Aarch64 && self.family != GuestFamily::Macos;
        checks.push(Check {
            label: "宿主支持",
            level: if arm_unverified {
                CheckLevel::Warn
            } else {
                match support {
                    SupportLevel::Supported => CheckLevel::Pass,
                    SupportLevel::Experimental | SupportLevel::Planned => CheckLevel::Warn,
                    SupportLevel::Unsupported => CheckLevel::Fail,
                }
            },
            detail: if arm_unverified {
                format!("{} · ARM64 目标尚未实机验证", self.host.label())
            } else {
                format!("{} · {}", self.host.label(), support.label())
            },
        });
        if let Some(spec) = &spec {
            checks.push(Check {
                label: "名称与资源",
                level: CheckLevel::Pass,
                detail: format!(
                    "{} 核 · {} · {} GB",
                    spec.cpu_count,
                    crate::model::memory_gib_label(spec.memory_mib),
                    spec.disk_gib
                ),
            });
            checks.push(Check {
                label: "网络",
                level: CheckLevel::Pass,
                detail: network_label(&spec.network),
            });
        }
        checks.push(Check {
            label: "安装介质",
            level: CheckLevel::Warn,
            detail: "未选择镜像；本次只保存配置，不安装系统".to_owned(),
        });
        checks.push(Check {
            label: "运行环境",
            level: CheckLevel::Warn,
            detail: "尚未配置；保存后虚拟机保持已关机，安装或启动前需要先配置运行环境".to_owned(),
        });
        checks.push(Check {
            label: "目标磁盘",
            level: CheckLevel::Pass,
            detail: "不会创建或删除虚拟磁盘；已有目录不会被覆盖".to_owned(),
        });
        if self.family == GuestFamily::Macos {
            checks.push(Check {
                label: "许可与实验性",
                level: CheckLevel::Warn,
                detail: "Windows 上的 macOS ARM 属于实验性，Apple 许可与硬件范围尚未核验"
                    .to_owned(),
            });
        }
        checks
    }

    /// Persist the configuration. Success closes the wizard; failure keeps every
    /// input and shows the structured error. No install task is created.
    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.saved {
            return;
        }
        let spec = match self.build_spec(cx) {
            Ok(spec) => spec,
            Err(error) => {
                self.error = Some(error);
                cx.notify();
                return;
            }
        };
        self.busy = true;
        self.error = None;
        let backend = self.backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.create_machine(spec) })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(machine) => {
                        this.saved = true;
                        if let Some(parent) = this.parent.upgrade() {
                            parent.update(cx, |workbench, cx| {
                                workbench.on_machine_created(machine, cx)
                            });
                        }
                        let _ = this
                            .parent_window
                            .update(cx, |_, window, _| window.activate_window());
                        window.remove_window();
                    }
                    Err(error) => {
                        this.error = Some(error.into());
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Title bar for the child window.
    fn render_title_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        TitleBar::new().child(
            h_flex()
                .w_full()
                .h_full()
                .items_center()
                .gap_2()
                .pr_2()
                .child(components::themed_brand_mark(px(20.), cx))
                .child(div().text_size(px(13.)).font_semibold().child("新建虚拟机")),
        )
    }

    /// Step header with numbered circles. Labels collapse to numbers in a narrow
    /// window, but the sequence remains visible.
    fn render_steps(&self, cx: &mut Context<Self>, narrow: bool) -> impl IntoElement {
        let labels = ["操作系统", "安装镜像", "硬件配置", "确认"];
        let mut row = h_flex().w_full().items_center().gap_2();
        for (index, label) in labels.into_iter().enumerate() {
            let active = index == self.step;
            let done = index < self.step;
            row = row.child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .size(px(22.))
                            .rounded(px(11.))
                            .bg(if active || done {
                                cx.theme().primary
                            } else {
                                cx.theme().muted
                            })
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(11.5))
                            .font_semibold()
                            .text_color(if active || done {
                                cx.theme().primary_foreground
                            } else {
                                cx.theme().muted_foreground
                            })
                            .child(if done {
                                "✓".to_owned()
                            } else {
                                (index + 1).to_string()
                            }),
                    )
                    .when(!narrow, |this| {
                        this.child(
                            div()
                                .text_size(px(11.5))
                                .when(active, |this| this.font_semibold())
                                .text_color(if active {
                                    cx.theme().foreground
                                } else {
                                    cx.theme().muted_foreground
                                })
                                .child(label),
                        )
                    }),
            );
            if index < labels.len() - 1 {
                row = row.child(div().flex_1().h(px(1.)).bg(cx.theme().border));
            }
        }
        row
    }
}

impl Focusable for WizardView {
    /// 根焦点是 Esc 与步骤切换后的稳定回退目标。
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for WizardView {
    /// Render one step, the error panel and the fixed footer. The body scrolls;
    /// the footer never moves off-screen.
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let narrow = window.bounds().size.width < px(760.);
        let body = match self.step {
            0 => self.render_family_step(cx),
            1 => self.render_source_step(cx),
            2 => self.render_hardware_step(window, cx),
            _ => self.render_confirm_step(cx),
        };
        let error = self.render_error(cx);
        let fatal = self
            .preflight(cx)
            .iter()
            .any(|check| check.level == CheckLevel::Fail);

        let footer = h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_3()
            .px(px(24.))
            .py_3()
            .border_t_1()
            .border_color(cx.theme().border)
            .child(
                Button::new("wizard-cancel")
                    .ghost()
                    .label("取消")
                    .disabled(self.busy)
                    .on_click(cx.listener(|this, _, window, cx| this.request_close(window, cx))),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .when(self.step > 0, |this| {
                        this.child(
                            Button::new("wizard-back")
                                .secondary()
                                .label("上一步")
                                .disabled(self.busy)
                                .on_click(cx.listener(|this, _, _window, cx| this.back(cx))),
                        )
                    })
                    .child(if self.step == 3 {
                        Button::new("wizard-save")
                            .primary()
                            .label("保存配置")
                            .disabled(self.busy || fatal)
                            .on_click(cx.listener(|this, _, window, cx| this.save(window, cx)))
                    } else {
                        Button::new("wizard-next")
                            .primary()
                            .label("下一步")
                            .disabled(self.busy)
                            .on_click(cx.listener(|this, _, window, cx| this.next(window, cx)))
                    }),
            );

        v_flex()
            .id("taovm-wizard")
            .size_full()
            .track_focus(&self.focus_handle)
            .on_action(
                cx.listener(|this, _: &crate::actions::CloseOverlay, window, cx| {
                    this.should_close(window, cx);
                }),
            )
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .child(self.render_title_bar(cx))
            .child(
                v_flex()
                    .w_full()
                    .gap_4()
                    .px(px(24.))
                    .pt(px(16.))
                    .pb_3()
                    .child(self.render_steps(cx, narrow)),
            )
            .child(
                div()
                    .id("wizard-scroll")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scroll()
                    .track_scroll(&self.scroll)
                    .child(
                        v_flex()
                            .w_full()
                            .max_w(px(860.))
                            .mx_auto()
                            .px(px(24.))
                            .pb_4()
                            .gap_4()
                            .when(self.error.is_some(), |this| this.child(error))
                            .child(body),
                    ),
            )
            .child(footer)
    }
}

/// Small label/help/control block used by the hardware step.
fn parse_number<T>(value: &str, field: &'static str) -> Result<T, UiError>
where
    T: std::str::FromStr,
{
    value.trim().parse::<T>().map_err(|_| {
        UiError::new(
            "TAOVM_WIZARD_NUMBER",
            format!("「{field}」需要整数"),
            Some("输入范围内的整数后再继续"),
        )
    })
}

/// Suggest a name that does not collide with an existing machine. The suffix
/// stays readable and remains within the domain's 64-character limit.
fn suggest_name(family: GuestFamily, existing: &[String]) -> String {
    let base = format!("{} 虚拟机", family.label());
    if !existing.iter().any(|name| name == &base.to_lowercase()) {
        return base;
    }
    for index in 2..1000 {
        let candidate = format!("{base} {index}");
        if !existing
            .iter()
            .any(|name| name == &candidate.to_lowercase())
        {
            return candidate;
        }
    }
    base
}

/// Network display shared with the summary.
fn network_label(network: &NetworkMode) -> String {
    match network {
        NetworkMode::Nat => "NAT".to_owned(),
        NetworkMode::Bridged { interface } => format!("桥接 · {interface}"),
        NetworkMode::HostOnly => "仅主机".to_owned(),
        NetworkMode::Disconnected => "断开".to_owned(),
    }
}

/// Text input helper with a placeholder.
fn text_input(
    window: &mut Window,
    cx: &mut Context<WizardView>,
    placeholder: &'static str,
    value: &str,
) -> Entity<InputState> {
    let input = cx.new(|cx| InputState::new(window, cx).placeholder(placeholder));
    if !value.is_empty() {
        input.update(cx, |state, cx| state.set_value(value, window, cx));
    }
    input
}

#[cfg(test)]
mod tests {
    use super::{GuestFamily, parse_number, suggest_name};

    /// Numeric parsing is shared by the wizard's CPU, memory and disk fields; an
    /// empty or non-numeric value must produce a field-specific error rather than
    /// an accidental zero.
    #[test]
    fn numeric_fields_reject_empty_and_text() {
        assert_eq!(parse_number::<u16>(" 4 ", "处理器").unwrap(), 4);
        assert!(parse_number::<u16>("", "处理器").is_err());
        assert!(parse_number::<u16>("abc", "处理器").is_err());
        assert!(parse_number::<u64>("-1", "内存").is_err());
    }

    /// Suggested names must not collide with an existing key and must stay
    /// readable for repeated creations.
    #[test]
    fn suggested_names_avoid_existing_keys() {
        let existing = vec!["windows 虚拟机".to_owned()];
        let first = suggest_name(GuestFamily::Windows, &existing);
        assert_eq!(first, "Windows 虚拟机 2");
        let mut existing = existing;
        existing.push(first.to_lowercase());
        assert_eq!(
            suggest_name(GuestFamily::Windows, &existing),
            "Windows 虚拟机 3"
        );
        assert_eq!(suggest_name(GuestFamily::Linux, &[]), "Linux 虚拟机");
    }
}
