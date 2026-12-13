// @author kongweiguang

//! Detail pages beyond the overview: snapshots, activity, host interop,
//! image library and task center. They only render snapshots and limitations.

use super::{BusyKind, RetryAction, ShownError, ToastKind, Workbench, now};
use crate::{components, model};
use ::gpui::{AnyElement, Context, IntoElement, ParentElement as _, Styled as _, div, px};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, IconName, Sizable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use taovm_domain::{Machine, Operation};

impl Workbench {
    pub(super) fn render_snapshots(&self, cx: &mut Context<Self>) -> AnyElement {
        let action = Button::new("snapshot-create")
            .secondary()
            .icon(IconName::Plus)
            .label("创建快照")
            .on_click(cx.listener(|this, _, window, cx| {
                this.open_limitation(
                    "快照暂不可用",
                    "快照暂不可用。安装系统并配置运行环境后，才能创建快照。",
                    window,
                    cx,
                )
            }));
        components::empty_state(
            cx,
            IconName::GalleryVerticalEnd,
            "还没有快照",
            "快照的创建、恢复与删除暂不可用。",
            Some(action.into_any_element()),
        )
        .into_any_element()
    }

    /// Activity page: no persisted event reader exists in the UI API, so the page
    /// says exactly that rather than inventing a timeline.
    pub(super) fn render_activity(&self, machine: &Machine, cx: &mut Context<Self>) -> AnyElement {
        components::empty_state(
            cx,
            IconName::Inbox,
            "还没有活动记录",
            format!(
                "「{}」的电源、配置和任务记录会在配置运行环境后显示在这里。",
                machine.name().as_str()
            ),
            None,
        )
        .into_any_element()
    }

    /// Host interop page. Each capability is reported separately; no fixed
    /// "everything unavailable" banner hides the parts that are real.
    pub(super) fn render_interop(&self, machine: &Machine, cx: &mut Context<Self>) -> AnyElement {
        let spec = machine.spec();
        let tools_status = if spec.guest_tools {
            "已请求在安装后引导 Tools；尚未安装或配对"
        } else {
            "未启用 Tools 引导"
        };
        let shares = if spec.shares.is_empty() {
            "未配置共享目录".to_owned()
        } else {
            spec.shares
                .iter()
                .map(|share| {
                    format!(
                        "{} · {} · {}",
                        share.guest_name,
                        if share.read_only { "只读" } else { "读写" },
                        share.host_path
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let card = |title: &'static str, status: &'static str, body: String| {
            components::card(cx).child(
                v_flex()
                    .p_4()
                    .gap_2()
                    .child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .child(div().text_size(px(13.)).font_semibold().child(title))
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
                            .child(body),
                    ),
            )
        };

        let tools = card(
            "TaoVM Tools",
            "暂不可用",
            format!(
                "{tools_status}。Tools 安装与配对暂不可用，剪贴板、\
                 文件共享和 SSH 都不会因为保存了配置而变成可用。"
            ),
        );
        let clipboard = card(
            "剪贴板",
            "暂不可用",
            format!(
                "当前配置：{}。需要 Tools 与已安装的系统；当前不会同步剪贴板内容。",
                spec.clipboard.label()
            ),
        );
        let shared = card(
            "共享文件夹",
            "暂不可用",
            format!(
                "{shares}\n添加共享目录需要系统目录选择器，当前版本暂不可用；已有条目可在配置页移除。"
            ),
        );
        let ssh = card(
            "SSH 与 Kerminal",
            "暂不可用",
            "远程登录、密钥与 Kerminal 联动属于后续版本。当前不能复制连接命令或验证登录。"
                .to_owned(),
        );

        let action = Button::new("interop-tools")
            .secondary()
            .small()
            .label("安装 Tools…")
            .on_click(cx.listener(|this, _, window, cx| {
                this.open_limitation(
                    "TaoVM Tools 暂不可用",
                    "Tools 安装需要已安装的系统和受信任的配对流程。当前版本不会复制安装命令，\
                     也不会显示假的“已安装”状态。",
                    window,
                    cx,
                )
            }));

        v_flex()
            .w_full()
            .gap_4()
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .child(div().text_size(px(16.)).font_semibold().child("宿主互通"))
                    .child(action),
            )
            .child(tools)
            .child(clipboard)
            .child(shared)
            .child(ssh)
            .into_any_element()
    }

    /// Image library: real empty state plus a limitation dialog. There is no
    /// sample image and no fake "validated" badge.
    pub(super) fn render_images_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let action = Button::new("images-import-empty")
            .secondary()
            .icon(IconName::Plus)
            .label("导入镜像")
            .on_click(cx.listener(|this, _, window, cx| {
                this.open_limitation(
                    "镜像导入暂不可用",
                    "导入需要读取文件内容、识别系统与架构、计算哈希并维护引用。\
                     当前版本不会写入镜像库，也不会按文件名猜测镜像信息。",
                    window,
                    cx,
                )
            }));
        components::empty_state(
            cx,
            IconName::GalleryVerticalEnd,
            "镜像库为空",
            "镜像导入与校验暂不可用。镜像库准备好后可在这里查看版本、架构、大小和哈希状态。",
            Some(action.into_any_element()),
        )
        .into_any_element()
    }

    /// Task center built from persisted operations only. Cancellation is a
    /// request; the status remains running until the task reaches a checkpoint.
    pub(super) fn render_tasks_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let mut tasks: Vec<(&Machine, Operation)> = self
            .machines
            .iter()
            .flat_map(|machine| {
                machine
                    .operations()
                    .cloned()
                    .map(move |operation| (machine, operation))
            })
            .collect();
        tasks.sort_by(|left, right| {
            right
                .1
                .updated_at()
                .cmp(&left.1.updated_at())
                .then_with(|| left.1.id().cmp(&right.1.id()))
        });

        if tasks.is_empty() {
            return components::empty_state(
                cx,
                IconName::Inbox,
                "没有任务",
                "安装、镜像导入和快照任务会在这里显示。当前没有任务，不显示示例进度。",
                None,
            )
            .into_any_element();
        }

        let mut list = v_flex().w_full().gap_2();
        for (machine, operation) in tasks {
            let cancellable = operation.is_cancellable()
                && !operation.is_cancel_requested()
                && !operation.status().is_terminal();
            let weak = cx.entity().downgrade();
            let machine_id = machine.id();
            let revision = machine.revision();
            let operation_id = operation.id();
            let progress = operation
                .progress()
                .map(|value| format!("{value}%"))
                .unwrap_or_else(|| operation.stage().label().to_owned());
            let row = h_flex()
                .w_full()
                .items_center()
                .gap_3()
                .p_3()
                .rounded(px(10.))
                .border_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().popover)
                .child(
                    div()
                        .size(px(30.))
                        .rounded(px(8.))
                        .bg(cx.theme().accent)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(
                            Icon::new(IconName::Loader)
                                .size(px(15.))
                                .text_color(cx.theme().ring),
                        ),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap_0p5()
                        .child(div().text_size(px(12.)).font_semibold().child(format!(
                            "{} · {}",
                            operation.kind().label(),
                            machine.name().as_str()
                        )))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(cx.theme().muted_foreground)
                                .child(format!(
                                    "{} · {} · {}",
                                    operation.status().label(),
                                    operation.stage().label(),
                                    model::relative_time(operation.updated_at(), now())
                                )),
                        )
                        .when_some(operation.message(), |this, message| {
                            this.child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(cx.theme().danger)
                                    .child(message.to_owned()),
                            )
                        }),
                )
                .child(
                    div()
                        .text_size(px(11.5))
                        .font_family("Cascadia Mono")
                        .text_color(cx.theme().muted_foreground)
                        .child(progress),
                )
                .when(cancellable, |this| {
                    this.child(
                        Button::new(format!("task-cancel-{}", operation_id.canonical()))
                            .secondary()
                            .small()
                            .disabled(self.busy.is_some())
                            .label("请求取消")
                            .on_click(move |_, _window, cx| {
                                let _ = weak.update(cx, |this, cx| {
                                    this.request_cancel_task(machine_id, revision, operation_id, cx)
                                });
                            }),
                    )
                });
            list = list.child(row);
        }

        v_flex()
            .w_full()
            .gap_3()
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(cx.theme().muted_foreground)
                    .child("取消请求会在当前阶段到达可取消检查点后生效，不会提前显示为已取消。"),
            )
            .child(list)
            .into_any_element()
    }

    /// Request cancellation for a real persisted task.
    fn request_cancel_task(
        &mut self,
        machine_id: taovm_domain::MachineId,
        revision: u64,
        operation: taovm_domain::OperationId,
        cx: &mut Context<Self>,
    ) {
        if self.busy.is_some() {
            return;
        }
        self.busy = Some(BusyKind::Mutation);
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move {
                    backend.request_cancel_operation(machine_id, revision, operation)
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.busy = None;
                match result {
                    Ok(updated) => {
                        this.replace_machine(updated.machine);
                        this.show_toast("已请求取消；当前阶段结束时会停止", ToastKind::Info, cx);
                    }
                    Err(error) => {
                        this.pending_error_after_reload = Some(ShownError::with_retry(
                            error.into(),
                            RetryAction::ReloadMachines,
                        ));
                    }
                }
                let preferred = this.selected;
                this.reload_machines(cx, preferred);
                cx.notify();
            });
        })
        .detach();
    }
}
