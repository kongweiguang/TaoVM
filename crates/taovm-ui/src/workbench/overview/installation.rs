// @author kongweiguang

//! Machine overview card for runtime binding and restore readiness.
//!
//! The normal view stays compact: one next step, the bound runtime, the
//! diskless result and the restore actions. Hashes, backend notes and check
//! lists are available behind one "详情" toggle. The card never claims an
//! install; it only reports what the backend actually observed.

use super::super::installation::{InstallationPanel, InstallationTask, TaskStatus};
use super::Workbench;
use crate::components;
use crate::error::UiError;
use crate::settings::HostProbeInputs;
use ::gpui::{
    AnyElement, Context, Hsla, IntoElement, ParentElement as _, SharedString, Styled as _, div, px,
};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Selectable as _, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use taovm_application::restore::{RestoreCheckStatus, RestoreMode};
use taovm_application::runtime::MachineRuntimeStatus;
use taovm_domain::Machine;

/// Friendly runtime name for the compact view. Full identity and digest are in
/// the diagnostics section.
fn friendly_runtime_name(label: &str) -> String {
    if label.contains("stambha-arm64-preview.3") {
        "Stambha preview.3".to_owned()
    } else {
        label.split(" (").next().unwrap_or(label).to_owned()
    }
}

/// One short status label for the diskless action.
fn diskless_status_label(panel: &InstallationPanel) -> &'static str {
    match panel.diskless.status {
        TaskStatus::Idle => "未检查",
        TaskStatus::Running if panel.diskless.cancel_requested => "正在取消",
        TaskStatus::Running => "检查中",
        TaskStatus::Ready
            if panel
                .diskless
                .value
                .as_ref()
                .is_some_and(|result| result.ok) =>
        {
            "通过"
        }
        TaskStatus::Ready => "未通过",
        TaskStatus::Failed => "失败",
        TaskStatus::Cancelled => "已取消",
    }
}

/// One sentence telling the user what to do next. It never claims an install.
fn next_step(panel: &InstallationPanel, status: &MachineRuntimeStatus) -> String {
    if !status.bound {
        return "下一步：选择并绑定运行环境。".to_owned();
    }
    if !status.ready {
        return "下一步：处理运行环境问题。".to_owned();
    }
    if panel.diskless.status == TaskStatus::Running {
        return "正在检查后端控制通道…".to_owned();
    }
    let diskless_passed = panel.diskless.status == TaskStatus::Ready
        && panel
            .diskless
            .value
            .as_ref()
            .is_some_and(|result| result.ok);
    if !diskless_passed {
        return "下一步：检查后端控制通道。".to_owned();
    }
    if panel.preflight.status == TaskStatus::Running {
        return "正在恢复预检…".to_owned();
    }
    if panel.prepare.status == TaskStatus::Running {
        return "正在准备恢复目录…".to_owned();
    }
    if panel.mode.is_none() {
        return "下一步：选择恢复模式并预检。".to_owned();
    }
    let Some(preflight) = panel.preflight.value.as_ref() else {
        return "下一步：进行恢复预检。".to_owned();
    };
    if !preflight.prepare_allowed {
        return "下一步：处理预检阻断项。".to_owned();
    }
    if panel.prepare.value.is_none() {
        return "下一步：准备恢复目录。".to_owned();
    }
    "恢复准备完成；系统尚未安装。".to_owned()
}

/// Short hash display, used only when diagnostics are expanded.
fn short_hash(hash: &str) -> String {
    if hash.len() > 16 {
        format!("{}…{}", &hash[..8], &hash[hash.len() - 8..])
    } else {
        hash.to_owned()
    }
}

/// One label/value row for the compact status and diagnostics.
fn info_row(
    cx: &Context<Workbench>,
    label: &'static str,
    value: impl Into<SharedString>,
) -> AnyElement {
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
                .max_w(px(430.))
                .text_size(px(11.5))
                .line_height(px(17.))
                .text_color(cx.theme().foreground)
                .child(value.into()),
        )
        .into_any_element()
}

/// Inline error with the stable code, not a generic "failed".
fn inline_error(cx: &Context<Workbench>, error: &UiError) -> AnyElement {
    v_flex()
        .w_full()
        .gap_1()
        .p_3()
        .rounded(px(8.))
        .bg(cx.theme().danger.alpha(0.08))
        .border_1()
        .border_color(cx.theme().danger.alpha(0.35))
        .child(
            div()
                .text_size(px(11.5))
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
        })
        .child(
            div()
                .text_size(px(10.5))
                .text_color(cx.theme().muted_foreground)
                .child(error.code.clone()),
        )
        .into_any_element()
}

/// Short bytes label for progress; never used for thresholds.
fn progress_bytes(processed: u64, total: Option<u64>) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    match total {
        Some(total) if total > 0 => format!(
            "{:.1} / {:.1} GiB",
            processed as f64 / GIB,
            total as f64 / GIB
        ),
        _ => format!("{:.1} GiB", processed as f64 / GIB),
    }
}

/// Severity color for a restore check. Text labels are always shown beside it.
fn check_color(cx: &Context<Workbench>, status: RestoreCheckStatus) -> Hsla {
    match status {
        RestoreCheckStatus::Pass => cx.theme().success,
        RestoreCheckStatus::Warn => cx.theme().warning,
        RestoreCheckStatus::Fail => cx.theme().danger,
        RestoreCheckStatus::Unverified => cx.theme().muted_foreground,
    }
}

impl Workbench {
    /// Render the "安装与恢复" card. Normal view is deliberately short; one
    /// details toggle reveals hashes and backend diagnostics.
    pub(super) fn render_installation(
        &self,
        machine: &Machine,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let panel = &self.installation;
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
                            .child(div().text_size(px(12.)).font_semibold().child("安装与恢复"))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().warning)
                                    .child("未安装"),
                            ),
                    )
                    .child(
                        Button::new("installation-details")
                            .ghost()
                            .compact()
                            .label(if panel.show_details {
                                "收起详情"
                            } else {
                                "详情"
                            })
                            .tooltip("展开哈希、检查项和底层诊断；默认保持紧凑")
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.installation.show_details = !this.installation.show_details;
                                cx.notify();
                            })),
                    ),
            )
            .child(components::hairline(cx));

        if panel.runtime_loading && panel.runtime_status.is_none() {
            body = body.child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().muted_foreground)
                    .child("正在核对运行环境…"),
            );
        }
        if let Some(error) = panel.runtime_error.as_ref() {
            body = body.child(inline_error(cx, error));
            if panel.runtime_status.is_none() {
                body = body.child(
                    Button::new("runtime-status-retry")
                        .secondary()
                        .small()
                        .label("重新核对运行环境")
                        .on_click(
                            cx.listener(|this, _, _window, cx| this.retry_runtime_status(cx)),
                        ),
                );
            }
        }
        let Some(status) = panel.runtime_status.as_ref() else {
            if !panel.runtime_loading {
                body = body.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child("尚未读取运行环境。"),
                );
            }
            return components::card(cx)
                .child(v_flex().p_4().gap_3().child(body))
                .into_any_element();
        };

        body = body.child(
            div()
                .text_size(px(12.))
                .text_color(cx.theme().foreground)
                .child(next_step(panel, status)),
        );
        body = body.child(self.render_runtime_binding(machine, status, cx));
        if status.bound && status.ready {
            body = body.child(self.render_restore_actions(cx));
        }
        if panel.show_details {
            body = body.child(self.render_installation_details(status, cx));
        }
        components::card(cx)
            .child(v_flex().p_4().gap_3().child(body))
            .into_any_element()
    }

    /// Compact runtime status. Diagnostics (hash/source notes) are not shown
    /// here; they live behind the details toggle.
    fn render_runtime_binding(
        &self,
        machine: &Machine,
        status: &MachineRuntimeStatus,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let panel = &self.installation;
        let mut body = v_flex().w_full().gap_2();
        if let Some(label) = status.runtime_label.as_ref() {
            body = body
                .child(info_row(cx, "运行环境", friendly_runtime_name(label)))
                .child(info_row(cx, "引导固件", status.firmware_label.clone()))
                .child(info_row(
                    cx,
                    "状态",
                    if status.ready {
                        "已就绪"
                    } else {
                        "需要处理"
                    },
                ));
            if status.ready {
                body = body.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().success)
                        .child("版本与固件已锁定。"),
                );
            } else {
                for blocker in status.blockers.iter().take(2) {
                    body = body.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().danger)
                            .child(blocker.clone()),
                    );
                }
                if status.blockers.len() > 2 {
                    body = body.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(format!(
                                "另有 {} 项问题，展开详情查看。",
                                status.blockers.len() - 2
                            )),
                    );
                }
            }
        } else {
            body = body.child(
                div()
                    .text_size(px(12.))
                    .text_color(cx.theme().muted_foreground)
                    .child("尚未绑定运行环境。"),
            );
        }

        if let Some(error) = panel.registered_error.as_ref() {
            body = body.child(inline_error(cx, error)).child(
                Button::new("runtime-list-retry")
                    .secondary()
                    .small()
                    .label("重新读取已登记运行环境")
                    .on_click(
                        cx.listener(|this, _, _window, cx| this.retry_registered_runtimes(cx)),
                    ),
            );
        }
        if !status.bound {
            let registered = panel.registered.clone().unwrap_or_default();
            if panel.registered_loading {
                body = body.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(cx.theme().muted_foreground)
                        .child("正在读取已登记运行环境…"),
                );
            } else if registered.is_empty() {
                body = body.child(components::notice_panel(
                    cx,
                    "还没有可绑定的运行环境",
                    "到设置 → 运行环境导入受信任的 Stambha preview.3，再回到这里绑定。",
                ));
            } else {
                body = body
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child("选择已登记版本："),
                    )
                    .child(h_flex().w_full().flex_wrap().gap_2().children(
                        registered.into_iter().map(|registration| {
                            let id = registration.runtime_id;
                            let machine = machine.clone();
                            Button::new(format!("bind-runtime-{}", registration.runtime_id))
                                .secondary()
                                .small()
                                .label(format!(
                                    "绑定 {}",
                                    friendly_runtime_name(&registration.version)
                                ))
                                .on_click(cx.listener(move |this, _, _window, cx| {
                                    this.bind_runtime(&machine, id, cx)
                                }))
                        }),
                    ));
                let firmware_path = cx
                    .global::<HostProbeInputs>()
                    .0
                    .firmware_paths
                    .first()
                    .cloned()
                    .filter(|value| !value.trim().is_empty());
                body = body.child(
                    Button::new("bind-use-user-firmware")
                        .ghost()
                        .compact()
                        .selected(panel.use_user_firmware)
                        .label(if panel.use_user_firmware {
                            "使用本机 AMD 固件（只读）：是"
                        } else {
                            "使用本机 AMD 固件（只读）：否"
                        })
                        .disabled(firmware_path.is_none())
                        .tooltip(if firmware_path.is_some() {
                            "只读复用已知样本；绑定前会重新核对，实际执行仍需单独批准"
                        } else {
                            "先在设置 → 运行环境填写固件文件"
                        })
                        .on_click(cx.listener(|this, _, _window, cx| {
                            this.installation.use_user_firmware =
                                !this.installation.use_user_firmware;
                            cx.notify();
                        })),
                );
            }
        }

        body.into_any_element()
    }

    /// Diskless check and restore actions. The QMP result is one compact line;
    /// diagnostics are shown only when the user expands details.
    fn render_restore_actions(&self, cx: &mut Context<Self>) -> AnyElement {
        let panel = &self.installation;
        let diskless = &panel.diskless;
        let diskless_status = diskless_status_label(panel);
        let diskless_action = if diskless.status == TaskStatus::Idle {
            "无盘检查"
        } else {
            "重新检查"
        };

        let mut section = v_flex()
            .w_full()
            .gap_2()
            .child(components::hairline(cx))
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
                                    .text_size(px(12.))
                                    .font_semibold()
                                    .child("无盘检查"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("状态：{diskless_status}")),
                            ),
                    )
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                Button::new("diskless-check")
                                    .secondary()
                                    .small()
                                    .label(diskless_action)
                                    .disabled(diskless.status == TaskStatus::Running)
                                    .tooltip(
                                        "确认后端控制通道可用；无盘、无固件、无网络、无显示，不会启动系统",
                                    )
                                    .on_click(cx.listener(|this, _, _window, cx| {
                                        let Some(machine) = this.selected_machine() else {
                                            return;
                                        };
                                        this.start_diskless_check(&machine, cx);
                                    })),
                            )
                            .when(diskless.status == TaskStatus::Running, |this| {
                                this.child(
                                    Button::new("diskless-cancel")
                                        .ghost()
                                        .small()
                                        .label("取消")
                                        .disabled(diskless.cancel_requested)
                                        .on_click(cx.listener(|this, _, _window, cx| {
                                            this.cancel_installation_task(
                                                InstallationTask::Diskless,
                                                cx,
                                            )
                                        })),
                                )
                            }),
                    ),
            );

        if let Some(error) = diskless.error.as_ref() {
            section = section.child(inline_error(cx, error));
        }
        if diskless.status == TaskStatus::Running && diskless.value.is_some() {
            section = section.child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().muted_foreground)
                    .child("正在重新检查…"),
            );
        } else if let Some(result) = diskless.value.as_ref() {
            let line = if result.ok {
                format!(
                    "{} 次状态查询 · {} ms",
                    result.status_queries, result.elapsed_ms
                )
            } else {
                "展开详情查看诊断。".to_owned()
            };
            section = section.child(
                div()
                    .text_size(px(11.5))
                    .text_color(if result.ok {
                        cx.theme().success
                    } else {
                        cx.theme().warning
                    })
                    .child(line),
            );
        } else if diskless.status == TaskStatus::Cancelled {
            section = section.child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().muted_foreground)
                    .child("已取消，可重新检查。"),
            );
        }

        let preflight_running = panel.preflight.status == TaskStatus::Running;
        let prepare_running = panel.prepare.status == TaskStatus::Running;
        let prepare_allowed = panel
            .preflight
            .value
            .as_ref()
            .is_some_and(|value| value.prepare_allowed);
        let preflight_tip = if panel.mode.is_none() {
            "先选择开发恢复或标准恢复"
        } else if preflight_running {
            "预检正在进行"
        } else {
            "只读检查运行环境、安装镜像与磁盘空间；不会制作介质或启动系统"
        };
        let prepare_tip = if panel.mode.is_none() {
            "先选择恢复模式并完成预检"
        } else if preflight_running {
            "等待恢复预检完成"
        } else if panel.preflight.value.is_none() {
            "先完成恢复预检"
        } else if !prepare_allowed {
            "预检未通过或存在未验证项"
        } else if prepare_running {
            "准备正在进行"
        } else {
            "预检通过后创建恢复目录；不会制作介质或安装系统"
        };

        let mut restore = v_flex()
            .w_full()
            .gap_2()
            .child(components::hairline(cx))
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        v_flex()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_semibold()
                                    .child("恢复预检"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().muted_foreground)
                                    .child("只读检查运行环境、安装镜像与磁盘空间；不会制作介质或启动系统。"),
                            ),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .items_center()
                    .gap_2()
                    .child(
                        Button::new("restore-mode-development")
                            .small()
                            .selected(panel.mode == Some(RestoreMode::Development))
                            .label(RestoreMode::Development.label())
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.installation.mode = Some(RestoreMode::Development);
                                this.installation.preflight = Default::default();
                                this.installation.prepare = Default::default();
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("restore-mode-standard")
                            .small()
                            .selected(panel.mode == Some(RestoreMode::Standard))
                            .label(RestoreMode::Standard.label())
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.installation.mode = Some(RestoreMode::Standard);
                                this.installation.preflight = Default::default();
                                this.installation.prepare = Default::default();
                                cx.notify();
                            })),
                    ),
            );

        if let Some(mode) = panel.mode {
            restore = restore.child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().muted_foreground)
                    .child(format!("已选择 {}；TaoVM 不会默认替你选择。", mode.label())),
            );
        } else {
            restore = restore.child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().warning)
                    .child("请先选择恢复模式；TaoVM 不会默认替你选择。"),
            );
        }

        restore = restore.child(
            h_flex()
                .w_full()
                .flex_wrap()
                .items_center()
                .gap_2()
                .child(
                    Button::new("restore-preflight")
                        .secondary()
                        .small()
                        .label("恢复预检")
                        .disabled(panel.mode.is_none() || preflight_running)
                        .tooltip(preflight_tip)
                        .on_click(cx.listener(|this, _, _window, cx| {
                            let Some(machine) = this.selected_machine() else {
                                return;
                            };
                            this.start_restore_preflight(&machine, cx);
                        })),
                )
                .child(
                    Button::new("restore-prepare")
                        .secondary()
                        .small()
                        .label("准备恢复目录")
                        .disabled(
                            panel.mode.is_none()
                                || preflight_running
                                || !prepare_allowed
                                || prepare_running,
                        )
                        .tooltip(prepare_tip)
                        .on_click(cx.listener(|this, _, _window, cx| {
                            let Some(machine) = this.selected_machine() else {
                                return;
                            };
                            this.start_prepare_restore(&machine, cx);
                        })),
                )
                .when(preflight_running, |this| {
                    this.child(
                        Button::new("restore-preflight-cancel")
                            .ghost()
                            .small()
                            .label("取消预检")
                            .disabled(panel.preflight.cancel_requested)
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.cancel_installation_task(InstallationTask::Preflight, cx)
                            })),
                    )
                }),
        );

        if panel.mode.is_some() && panel.preflight.value.is_none() {
            restore = restore.child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().muted_foreground)
                    .child("下一步：进行恢复预检。"),
            );
        }
        if panel.preflight.value.is_some() && !prepare_allowed {
            restore = restore.child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().warning)
                    .child("预检未通过或存在未验证项；准备目录保持禁用，展开详情查看阻断项。"),
            );
        }

        if let Some(error) = panel.preflight.error.as_ref() {
            restore = restore.child(inline_error(cx, error));
        }
        if prepare_running {
            let progress = panel
                .prepare_progress
                .as_ref()
                .map(|snapshot| snapshot.snapshot());
            let detail = match progress {
                Some((phase, processed, total)) => {
                    format!("{} · {}", phase.label(), progress_bytes(processed, total))
                }
                None => "正在准备恢复目录".to_owned(),
            };
            restore = restore.child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(cx.theme().muted_foreground)
                            .child(if panel.prepare.cancel_requested {
                                "正在取消准备；不改动已有文件".to_owned()
                            } else {
                                detail
                            }),
                    )
                    .child(
                        Button::new("restore-prepare-cancel")
                            .ghost()
                            .small()
                            .label("取消准备")
                            .disabled(panel.prepare.cancel_requested)
                            .on_click(cx.listener(|this, _, _window, cx| {
                                this.cancel_installation_task(InstallationTask::Prepare, cx)
                            })),
                    ),
            );
        }

        if let Some(result) = panel.preflight.value.as_ref() {
            let passed = result.prepare_allowed;
            let summary = match (passed, result.overall) {
                (true, RestoreCheckStatus::Pass) => "预检通过 · 准备目录允许 · 实际介质制作关闭",
                (true, RestoreCheckStatus::Warn) => {
                    "预检完成（有提醒） · 准备目录允许 · 实际介质制作关闭"
                }
                (true, RestoreCheckStatus::Unverified) => {
                    "预检完成（有未验证项） · 准备目录允许 · 实际介质制作关闭"
                }
                _ => "预检未通过 · 展开详情查看阻断项",
            };
            restore = restore.child(
                div()
                    .text_size(px(12.))
                    .font_semibold()
                    .text_color(if passed && result.overall == RestoreCheckStatus::Pass {
                        cx.theme().success
                    } else {
                        cx.theme().warning
                    })
                    .child(summary),
            );
        }
        if panel.prepare.value.is_some() {
            restore = restore.child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().success)
                    .child("恢复目录已准备；系统尚未安装。"),
            );
        }
        section.child(restore).into_any_element()
    }

    /// Full technical diagnostics, collapsed by default. This is the only place
    /// that shows hashes, backend notes and every check.
    fn render_installation_details(
        &self,
        status: &MachineRuntimeStatus,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let panel = &self.installation;
        let mut body = v_flex()
            .w_full()
            .gap_2()
            .child(components::hairline(cx))
            .child(div().text_size(px(12.)).font_semibold().child("技术详情"))
            .child(
                div()
                    .text_size(px(11.))
                    .text_color(cx.theme().muted_foreground)
                    .child("哈希、检查项与后端说明；默认折叠。"),
            );
        if let Some(label) = status.runtime_label.as_ref() {
            body = body
                .child(info_row(cx, "完整运行环境", label.clone()))
                .child(info_row(cx, "引导固件", status.firmware_label.clone()));
        }
        if let Some(manifest) = status.manifest_sha256.as_ref() {
            body = body.child(info_row(cx, "清单摘要", short_hash(manifest)));
        }
        for note in &status.notes {
            body = body.child(
                div()
                    .text_size(px(11.))
                    .text_color(cx.theme().muted_foreground)
                    .child(note.clone()),
            );
        }
        for blocker in &status.blockers {
            body = body.child(
                div()
                    .text_size(px(11.))
                    .text_color(cx.theme().danger)
                    .child(blocker.clone()),
            );
        }
        if status.bound {
            body = body.child(
                div()
                    .text_size(px(11.))
                    .text_color(cx.theme().muted_foreground)
                    .child("已有绑定不会被自动替换；更换绑定需显式操作。"),
            );
        }
        if let Some(result) = panel.diskless.value.as_ref() {
            body = body
                .child(div().text_size(px(11.5)).font_semibold().child("无盘检查"))
                .child(info_row(cx, "结果", result.outcome.clone()))
                .child(info_row(
                    cx,
                    "引擎哈希",
                    result
                        .engine_sha256
                        .as_deref()
                        .map(short_hash)
                        .unwrap_or_else(|| "未取得".to_owned()),
                ))
                .child(info_row(
                    cx,
                    "批准引擎",
                    result
                        .expected_engine_sha256
                        .as_deref()
                        .map(short_hash)
                        .unwrap_or_else(|| "未取得".to_owned()),
                ))
                .child(info_row(
                    cx,
                    "已校验文件",
                    result
                        .verified_files
                        .map(|count| count.to_string())
                        .unwrap_or_else(|| "未取得".to_owned()),
                ))
                .child(info_row(cx, "状态查询", result.status_queries.to_string()))
                .child(info_row(cx, "耗时", format!("{} ms", result.elapsed_ms)))
                .child(info_row(
                    cx,
                    "清理",
                    if result.cleaned_up {
                        "已按句柄清理"
                    } else {
                        "未确认"
                    },
                ));
            for note in &result.notes {
                body = body.child(
                    div()
                        .text_size(px(11.))
                        .text_color(cx.theme().muted_foreground)
                        .child(note.clone()),
                );
            }
        }
        if let Some(result) = panel.preflight.value.as_ref() {
            body = body
                .child(div().text_size(px(11.5)).font_semibold().child("恢复预检"))
                .child(info_row(
                    cx,
                    "只读准备",
                    if result.prepare_allowed {
                        "允许"
                    } else {
                        "阻止"
                    },
                ))
                .child(info_row(
                    cx,
                    "介质计划",
                    if result.media_plan_ready {
                        "就绪"
                    } else {
                        "未就绪"
                    },
                ))
                .child(info_row(
                    cx,
                    "实际介质制作",
                    if result.media_execution_allowed {
                        "允许"
                    } else {
                        "关闭（未获用户授权）"
                    },
                ))
                .child(info_row(
                    cx,
                    "历史摘要",
                    if result.historical_digest_matches {
                        "与机器记录绑定一致"
                    } else {
                        "与机器记录绑定不一致"
                    },
                ))
                .child(info_row(
                    cx,
                    "实际摘要",
                    if result.actual_digest_verified {
                        "已流式重算"
                    } else {
                        "未重算；准备时必须重新读取"
                    },
                ))
                .child(info_row(
                    cx,
                    "来源可信",
                    if result.source_trusted {
                        "历史摘要曾与期望值一致"
                    } else {
                        "未确认"
                    },
                ))
                .child(info_row(
                    cx,
                    "真实执行授权",
                    if result.media_execution_authorized {
                        "已授权"
                    } else {
                        "未授权；不得制作或启动"
                    },
                ))
                .child(info_row(
                    cx,
                    "启动前置条件",
                    if result.launch_prerequisites_met {
                        "满足"
                    } else {
                        "未满足/未验证"
                    },
                ));
            for check in &result.checks {
                body = body.child(
                    v_flex()
                        .w_full()
                        .gap_0p5()
                        .child(
                            h_flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .font_semibold()
                                        .text_color(check_color(cx, check.status))
                                        .child(check.status.label()),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.))
                                        .text_color(cx.theme().muted_foreground)
                                        .child(check.id.clone()),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(cx.theme().foreground)
                                        .child(check.summary.clone()),
                                ),
                        )
                        .when_some(check.remediation.clone(), |this, hint| {
                            this.child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(cx.theme().muted_foreground)
                                    .child(hint),
                            )
                        }),
                );
            }
            for note in &result.notes {
                body = body.child(
                    div()
                        .text_size(px(11.))
                        .text_color(cx.theme().muted_foreground)
                        .child(note.clone()),
                );
            }
            for blocking in &result.blocking {
                body = body.child(
                    div()
                        .text_size(px(11.))
                        .text_color(cx.theme().warning)
                        .child(blocking.clone()),
                );
            }
        }
        if let Some(result) = panel.prepare.value.as_ref() {
            body = body
                .child(div().text_size(px(11.5)).font_semibold().child("恢复目录"))
                .child(info_row(cx, "阶段", result.stage.clone()))
                .child(info_row(cx, "下一步", result.next_action.clone()))
                .child(info_row(cx, "安装状态", result.installation_label.clone()));
        }
        body.into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The compact header must not expose the internal build hash.
    #[test]
    fn friendly_runtime_name_hides_build_hash() {
        assert_eq!(
            friendly_runtime_name("Stambha stambha-arm64-preview.3 (c3f40085662c)"),
            "Stambha preview.3"
        );
        assert_eq!(
            friendly_runtime_name("Other engine (build)"),
            "Other engine"
        );
    }

    /// The default state is an explicit "not checked", never a success.
    #[test]
    fn diskless_default_is_not_checked() {
        let panel = InstallationPanel::default();
        assert_eq!(diskless_status_label(&panel), "未检查");
        assert!(panel.mode.is_none());
        assert!(!panel.show_details);
    }
}
