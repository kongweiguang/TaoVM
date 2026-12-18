// @author kongweiguang

//! 工作台的列表管理、打开所在目录与永久删除确认流程。
//!
//! 约束：
//! - 所有动作都把真实用例放到后台执行器，界面线程只读结果/进度快照；
//! - 无损移除与恢复失败时保留可见错误与“重新读取”恢复入口；
//! - 永久删除必须先预检，再把目标名称、UUID、目录与阻塞项完整展示给本机用户；
//!   用户输入完整机器名称并确认后，才把一次性令牌交给后端执行；
//! - 控制通道/MCP 不经过本模块，也不能自动确认。

use super::{BusyKind, RetryAction, ShownError, ToastKind, Workbench, dialog_surface};
use crate::components;
use ::gpui::{App, Context, IntoElement, ParentElement as _, Styled as _, Window, div, px};
use gpui_kit::component::{
    ActiveTheme as _, Icon, IconName, Sizable as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use taovm_application::{MachineDeletionPlan, MachineDeletionRequest, MachineManagementBlocker};
use taovm_domain::MachineId;

/// 字节数摘要只用于确认框，保留一位小数且不伪造精确值。
fn confirmation_bytes_label(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} 字节")
    }
}

/// 本机错误摘要：保留错误消息与处理建议，不把失败包装成成功。
fn error_body(error: &taovm_application::ServiceError) -> String {
    match error.hint() {
        Some(hint) => format!("{}\n\n{}", error.message(), hint),
        None => error.message().to_owned(),
    }
}

/// Explicit confirmation decision shared by the dialog and its regression tests.
/// Only `AllowClose` may dismiss the dialog and start the irreversible backend call.
#[derive(Debug, PartialEq, Eq)]
enum PermanentDeleteConfirmation {
    KeepOpenInline(String),
    AllowClose,
}

/// Validate the typed name without closing the dialog. A mismatch returns the
/// inline message and preserves both the dialog and the user's input for correction.
fn permanent_delete_confirmation(typed: &str, expected: &str) -> PermanentDeleteConfirmation {
    if typed.trim() == expected {
        PermanentDeleteConfirmation::AllowClose
    } else {
        PermanentDeleteConfirmation::KeepOpenInline(format!(
            "名称不匹配，请重新输入「{expected}」。未删除任何内容。"
        ))
    }
}

impl Workbench {
    /// 打开受管机器所在目录。只把机器 id 交给后端解析路径，视图不拼接路径；
    /// 失败保留具体原因与处理建议，不打开任何外部/别名目录。
    pub(super) fn open_machine_directory_id(
        &mut self,
        id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let backend = self.backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.open_machine_directory(id) })
                .await;
            let _ = this.update_in(cx, |this, window, cx| match result {
                Ok(opened) => {
                    this.show_toast(
                        format!("已打开所在目录：{}", opened.directory),
                        ToastKind::Success,
                        cx,
                    );
                }
                Err(error) => {
                    this.open_limitation("无法打开所在目录", error_body(&error), window, cx);
                }
            });
        })
        .detach();
    }

    /// 无损从列表移除；不删文件，不移动目录。成功刷新活动/已移除两个列表。
    pub(super) fn remove_machine_from_list(
        &mut self,
        id: MachineId,
        expected_revision: u64,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() {
            self.show_toast("请等待当前操作完成", ToastKind::Info, cx);
            return;
        }
        self.busy = Some(BusyKind::Mutation);
        self.error = None;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(
                    async move { backend.remove_machine_from_list(id, expected_revision) },
                )
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                match result {
                    Ok(_) => {
                        this.invalidate_list_requests();
                        this.show_toast(
                            "已从列表移除；配置与文件保留，可在“已移除”中恢复",
                            ToastKind::Success,
                            cx,
                        );
                        let preferred = if this.selected == Some(id) {
                            None
                        } else {
                            this.selected
                        };
                        this.reload_machines(cx, preferred);
                    }
                    Err(error) => {
                        this.error = Some(ShownError::with_retry(
                            error.into(),
                            RetryAction::ReloadMachines,
                        ));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 从已移除列表恢复并选中恢复后的机器；只清移除标记，不改任何磁盘。
    pub(super) fn restore_machine_from_list(
        &mut self,
        id: MachineId,
        expected_revision: u64,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() {
            self.show_toast("请等待当前操作完成", ToastKind::Info, cx);
            return;
        }
        self.busy = Some(BusyKind::Mutation);
        self.error = None;
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(
                    async move { backend.restore_machine_to_list(id, expected_revision) },
                )
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                match result {
                    Ok(machine) => {
                        this.invalidate_list_requests();
                        this.show_toast(
                            format!("已恢复「{}」到虚拟机列表", machine.name().as_str()),
                            ToastKind::Success,
                            cx,
                        );
                        this.reload_machines(cx, Some(machine.id()));
                    }
                    Err(error) => {
                        this.error = Some(ShownError::with_retry(
                            error.into(),
                            RetryAction::ReloadMachines,
                        ));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 打开永久删除预检。先读只读事实与阻断项，再由确认对话框决定是否可删；
    /// 预检本身不写日志、不改数据库、不删除文件。
    pub(super) fn prepare_machine_deletion_flow(
        &mut self,
        id: MachineId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() {
            self.show_toast("请等待当前操作完成", ToastKind::Info, cx);
            return;
        }
        self.busy = Some(BusyKind::Mutation);
        self.error = None;
        let backend = self.backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.prepare_machine_deletion(id) })
                .await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = None;
                match result {
                    Ok(plan) => this.open_delete_plan_dialog(plan, window, cx),
                    Err(error) => {
                        this.open_limitation("无法检查删除目标", error_body(&error), window, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// 单个阻断项的展示行：原因与下一步分开，长文本可换行。
    fn blocker_line(cx: &App, blocker: &MachineManagementBlocker) -> impl IntoElement {
        v_flex()
            .w_full()
            .gap_1()
            .p_2()
            .rounded(px(7.))
            .bg(cx.theme().warning.alpha(0.10))
            .child(
                h_flex()
                    .items_start()
                    .gap_2()
                    .child(
                        Icon::new(IconName::CircleAlert)
                            .size(px(13.))
                            .text_color(cx.theme().warning),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .child(blocker.message.clone()),
                    ),
            )
            .child(
                div()
                    .text_size(px(components::TEXT_CAPTION))
                    .line_height(px(17.))
                    .text_color(cx.theme().muted_foreground)
                    .child(blocker.hint.clone()),
            )
    }

    /// 永久删除确认对话框。
    ///
    /// 有阻断项时只显示原因与“关闭”，不提供绕过按钮；无阻断时要求本机用户
    /// 输入完整机器名称，默认焦点/取消路径保持安全。一次性令牌与修订号随
    /// 预检结果一起绑定到请求，旧页面不能重放。
    fn open_delete_plan_dialog(
        &mut self,
        plan: MachineDeletionPlan,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let width = super::dialog_width(window.bounds().size.width, 560.);
        let weak = cx.entity().downgrade();
        let expected_name = plan.machine_name.clone();
        let can_delete = plan.can_delete && plan.blockers.is_empty();
        let name_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(format!("输入「{expected_name}」以确认"))
        });
        let validation = cx.new(|_| None::<String>);
        let validation_for_change = validation.clone();
        // The subscription lives as long as the dialog build closure. Editing the
        // name clears stale inline feedback without dismissing the dialog.
        let _validation_subscription = cx.subscribe_in(
            &name_input,
            window,
            move |_this, _input, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change) && validation_for_change.read(cx).is_some() {
                    validation_for_change.update(cx, |message, _| *message = None);
                    window.refresh();
                }
            },
        );
        let input_for_button = name_input.clone();
        let validation_for_button = validation.clone();
        let plan_for_button = plan.clone();
        let expected_for_button = expected_name.clone();
        window.open_dialog(cx, move |dialog, _window, cx| {
            let dialog = dialog_surface(dialog, cx);
            let _ = &_validation_subscription;
            let mut body = v_flex().gap_3().w_full();
            if !can_delete {
                body = body
                    .child(
                        div()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .text_color(cx.theme().foreground)
                            .child(format!(
                                "当前不能永久删除「{}」（{}）。TaoVM 没有改动任何文件或记录。",
                                plan.machine_name, plan.machine_id
                            )),
                    )
                    .child(
                        v_flex()
                            .gap_2()
                            .children(plan.blockers.iter().map(|blocker| {
                                Self::blocker_line(cx, blocker)
                            })),
                    );
                let close_weak = weak.clone();
                return dialog.title("无法永久删除").width(width).child(
                    body.child(
                        h_flex().justify_end().child(
                            Button::new("machine-delete-blocked-close")
                                .secondary()
                                .label("关闭")
                                .on_click(move |_, window, cx| {
                                    Workbench::close_dialog_with_focus(
                                        &close_weak,
                                        window,
                                        cx,
                                    )
                                }),
                        ),
                    ),
                );
            }
            let directory = plan.directory.clone();
            let summary = format!(
                "将永久删除受管虚拟机「{}」（{}）。\n目录：{}\n将移除 {} 个条目、约 {} 的受管数据。",
                plan.machine_name,
                plan.machine_id,
                directory,
                plan.entry_count,
                confirmation_bytes_label(plan.file_bytes)
            );
            body = body
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(18.))
                        .text_color(cx.theme().foreground)
                        .child(summary),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .line_height(px(17.))
                        .text_color(cx.theme().muted_foreground)
                        .child(
                            "此操作不可撤销。只删除这台受管机器的目录与记录；不会删除外部镜像文件、\
                             共享目录内容、硬链接外部目标、原盘或其它机器。镜像库引用与共享台账不随\
                             本动作清理；若目录含外部路径或仍被共享/任务占用，会先被阻断。",
                        ),
                )
                .child(
                    div()
                        .text_size(px(components::TEXT_CAPTION))
                        .text_color(cx.theme().muted_foreground)
                        .child(format!("请输入完整机器名称「{expected_name}」以确认：")),
                )
                .child(Input::new(&name_input).small().w_full())
                .when_some(validation.read(cx).clone(), |this, message| {
                    this.child(
                        div()
                            .w_full()
                            .text_size(px(components::TEXT_CAPTION))
                            .line_height(px(18.))
                            .text_color(cx.theme().danger)
                            .child(message),
                    )
                });
            let weak_confirm = weak.clone();
            let weak_cancel = weak.clone();
            dialog.title("永久删除虚拟机").width(width).child(
                body.child(
                    h_flex()
                        .justify_end()
                        .gap_2()
                        .child(
                            Button::new("machine-delete-cancel")
                                .secondary()
                                .label("取消")
                                .on_click(move |_, window, cx| {
                                    Workbench::close_dialog_with_focus(
                                        &weak_cancel,
                                        window,
                                        cx,
                                    )
                                }),
                        )
                        .child(
                            Button::new("machine-delete-confirm")
                                .danger()
                                .label("永久删除")
                                .on_click({
                                    let input = input_for_button.clone();
                                    let validation = validation_for_button.clone();
                                    let plan = plan_for_button.clone();
                                    let expected = expected_for_button.clone();
                                    move |_, window, cx| {
                                        let typed = input.read(cx).value().trim().to_owned();
                                        if let PermanentDeleteConfirmation::KeepOpenInline(message) =
                                            permanent_delete_confirmation(&typed, &expected)
                                        {
                                            validation.update(cx, |current, _| {
                                                *current = Some(message);
                                            });
                                            // Keep both the dialog and the typed value intact;
                                            // refresh only so the inline message appears below it.
                                            window.refresh();
                                            return;
                                        }
                                        window.close_dialog(cx);
                                        let plan = plan.clone();
                                        let _ = weak_confirm.update(cx, |this, cx| {
                                            this.start_permanent_delete(plan, typed, cx)
                                        });
                                    }
                                }),
                        ),
                ),
            )
        });
    }

    /// 后台执行永久删除。成功刷新列表；即使清理阶段返回可恢复错误也重新读取
    /// 权威列表，让用户看到记录是否已删除，并保留错误与下一步。
    fn start_permanent_delete(
        &mut self,
        plan: MachineDeletionPlan,
        typed_name: String,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() {
            return;
        }
        self.busy = Some(BusyKind::Mutation);
        self.error = None;
        let backend = self.backend.clone();
        let machine_id = plan.machine_id;
        let request = MachineDeletionRequest {
            machine_id: plan.machine_id,
            expected_revision: plan.expected_revision,
            plan_token: plan.plan_token,
            confirmation_name: typed_name,
            confirmed: true,
        };
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { backend.delete_machine_permanently(request) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                this.invalidate_list_requests();
                match result {
                    Ok(receipt) => {
                        this.show_toast(
                            format!("已永久删除「{}」", receipt.machine_name),
                            ToastKind::Success,
                            cx,
                        );
                        if this.selected == Some(machine_id) {
                            this.selected = None;
                            this.config = None;
                        }
                        let preferred = this.selected;
                        this.reload_machines(cx, preferred);
                    }
                    Err(error) => {
                        if this.selected == Some(machine_id) {
                            this.selected = None;
                            this.config = None;
                        }
                        this.pending_error_after_reload = Some(ShownError::with_retry(
                            error.into(),
                            RetryAction::ReloadMachines,
                        ));
                        let preferred = this.selected;
                        this.reload_machines(cx, preferred);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    // Explicit imports avoid gpui_kit's exported `test` macro shadowing Rust's built-in.
    use super::{PermanentDeleteConfirmation, permanent_delete_confirmation};

    /// A typo produces inline feedback and therefore cannot reach the close/delete path.
    #[test]
    fn permanent_delete_typo_keeps_inline_validation() {
        let decision = permanent_delete_confirmation("Wrong name", "Actual machine");
        assert!(
            matches!(
                decision,
                PermanentDeleteConfirmation::KeepOpenInline(message)
                    if message.contains("名称不匹配")
                        && message.contains("Actual machine")
                        && message.contains("未删除任何内容")
            ),
            "a typo must keep the dialog open with inline feedback"
        );
    }

    /// Only the exact expected name (after the same outer-whitespace trimming used
    /// by the click handler) is allowed to close the dialog and start deletion.
    #[test]
    fn permanent_delete_exact_name_is_the_only_confirmation() {
        assert_eq!(
            permanent_delete_confirmation("Actual machine", "Actual machine"),
            PermanentDeleteConfirmation::AllowClose
        );
        assert_eq!(
            permanent_delete_confirmation("  Actual machine  ", "Actual machine"),
            PermanentDeleteConfirmation::AllowClose
        );
        assert!(matches!(
            permanent_delete_confirmation("Actual machine ", "Actual machine "),
            PermanentDeleteConfirmation::KeepOpenInline(_)
        ));
    }
}
